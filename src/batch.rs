//! Transactional debugger batches: ordered steps, assertions, and a rollback the **worker** owns.
//!
//! Everything here exists because of one asymmetry. A tool call is a request/response, so a client
//! driving a multi-step debugger transaction has to decide *after* each answer what to do next —
//! and the case that matters is precisely the one where no answer arrives. A call that times out,
//! or a client that disconnects, leaves whatever the earlier calls changed in place: a patched
//! instruction, an armed breakpoint, a target left running. On a kernel target that is not an
//! inconvenience; an un-restored patch or a missed detach costs the VM.
//!
//! So the sequence is submitted as one op and executed inside the session's worker process, where
//! the cleanup block can be run by the same code that ran the mutations, on the same engine
//! thread, before the reply is written. The client's timeout can no longer land between a mutation
//! and its undo, because there is nothing for it to land *between*.
//!
//! Three things follow from that, and they are the whole design:
//!
//! * **The deadline is the worker's.** [`run`] is handed a total budget and reserves part of it for
//!   the `always` block before it starts, so "the steps ran out of time" and "the rollback ran out
//!   of time" are different events. The supervisor sizes that budget from the caller's remaining
//!   patience (`worker::batch_budget`) so the report lands *before* the tool call gives up.
//! * **`always` is reached on every path it can be aimed at.** Success, a debugger error, an
//!   assertion that did not hold, an expired deadline, a panic out of the debugger — all of them
//!   fall through to the same block, cleanup continues past its own failures, and a failure inside
//!   it is recorded beside the original rather than replacing it. What the reserve buys is *time
//!   to run*, not a guarantee: a step that overruns far enough to consume the reserve too leaves
//!   cleanup with no budget, so the block is skipped and the report says the rollback is
//!   incomplete. What it is deliberately **not** reached on is a batch that can no longer certify
//!   what the engine is holding ([`Debuggee::replaced`]) — replaced under it, an engine that
//!   stopped answering, or a session left pointed at another process: a restore that cannot be
//!   aimed at the target the steps ran against is worse than one that is missing, so losing the
//!   cleanup is the safe direction there and running it is not. Stated as the rule rather than as
//!   its causes, because the causes have been one, then two, then three over as many review
//!   rounds. Every edge here is pinned by a test rather than left to be discovered.
//! * **The executor never touches DbgEng.** It drives a [`Debuggee`], which the worker implements
//!   over a real engine and the tests implement over a script. Assertion failure, a command failure
//!   after a mutation, deadline expiry and a rollback that itself fails are therefore all testable
//!   without a debugger — which matters because those four paths are the ones a live target is
//!   least willing to reproduce on demand.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::driver::fmt_addr;
use crate::proto::{Failed, PoolOp};
use crate::server::{
    EXEC_WAIT_MS, Quotes, changes_debug_target, parse_eval, reject_command_breakers,
};

/// The most steps one batch may carry, per block.
///
/// A bound rather than a judgement: the whole batch runs as one indivisible job on the session's
/// engine thread, so its length is also how long every other call to that session waits. Well past
/// the eighteen-step sequence that motivated this (see the `messagemanager` walkthrough), and far
/// short of a batch that could hold a session for its own reasons.
pub const MAX_STEPS: usize = 64;

/// The most assertions one step may carry. An `eval` check costs an engine round trip, so this
/// bounds the hidden work behind a step as much as it bounds the argument.
pub const MAX_CHECKS: usize = 16;

/// How much of the total budget is held back for the `always` block, so a rollback still runs
/// after the steps have used the clock up.
///
/// Reserved *up front* rather than taken from what is left, because "what is left" after a step
/// that ran to its own deadline is nothing. Capped at half the budget so a short batch still
/// spends most of its time on the work it was asked to do.
const ROLLBACK_RESERVE: Duration = Duration::from_secs(30);

/// The smallest watchdog a step is armed with. Zero *disables* dbgscope's watchdog, so a step
/// dequeued at or past the deadline must not round down to it.
const MIN_STEP_BUDGET_MS: u32 = 1_000;

/// How far past its budget a batch can still legitimately be running.
///
/// The budget bounds what may be **started**, not what may be finishing: an operation that begins a
/// moment before the deadline is still armed with [`MIN_STEP_BUDGET_MS`], because a watchdog of
/// zero is no watchdog at all. Three of those can stack at the end of a batch — the last cleanup
/// step's action, an assertion inside it, and the state probe, which runs unconditionally — and
/// dbgscope's watchdog needs a moment beyond that to interrupt and unwind.
///
/// **Which presumes every operation a step starts is armed with something, and one was not.** A
/// `read_memory` step went straight to `ReadVirtual` with no bound of any kind, so a megabyte over
/// a slow KD link could carry a batch past this figure however carefully the rest of it was
/// budgeted — the gap [dbgscope#95](https://github.com/glslang/dbgscope/issues/95) was filed
/// about, and the reason that presumption is stated here rather than assumed. A read is bounded
/// now, a page at a time, so the sentence above is true of every step again.
///
/// Public because it is the difference between the budget and a bound the worker can actually
/// *keep*, and something outside is relying on that bound: a teardown is told when the batch will
/// be done and terminates the worker if it is not. Advertising the bare budget would have it kill
/// a worker in the middle of the restore it was waiting for — which is the whole failure being
/// avoided, arriving three seconds later.
pub const OVERRUN_ALLOWANCE: Duration = Duration::from_millis(4 * MIN_STEP_BUDGET_MS as u64);

/// Default deadline for a whole batch, when the caller names none (ms).
///
/// Comfortably more than a sequence of ordinary commands needs, and comfortably inside the default
/// call budget so the rollback report lands before the caller gives up. A batch that wants longer
/// asks for it; the worker still clamps it to the caller's remaining patience.
pub const DEFAULT_BATCH_MS: u32 = 120_000;

/// The shortest deadline a batch may ask for.
///
/// **Derived, not chosen.** For a short batch the reserve is half the budget, so the steps get the
/// other half — and the floor below means the very first step is armed for [`MIN_STEP_BUDGET_MS`]
/// however little of that half is left. Any budget under twice that floor therefore lets step one
/// run past the steps deadline and spend the reserve the rollback needs, which is the failure this
/// whole module is built to prevent, arriving through the argument meant to bound it.
///
/// At exactly this value the two are equal: the steps get one floor's worth, the reserve keeps
/// one, and a step that overruns can eat into the reserve but cannot exhaust it.
pub const MIN_BATCH_MS: u32 = 2 * MIN_STEP_BUDGET_MS;

/// The budget a batch is built with, from what the caller asked for.
///
/// Separate from [`validate`] because it answers a different question — that one is about the
/// steps, this is about the clock — and because the answer is a value the caller's request is
/// replaced by rather than a yes/no.
pub fn budget_ms(requested: Option<u32>) -> Result<u32, String> {
    match requested {
        None => Ok(DEFAULT_BATCH_MS),
        Some(ms) if ms < MIN_BATCH_MS => Err(format!(
            "`timeout_ms` is {ms}; a batch needs at least {MIN_BATCH_MS} ms. Part of the budget is \
             reserved for the `always` block, and a step is armed with at least \
             {MIN_STEP_BUDGET_MS} ms, so a deadline this short would spend the rollback's reserve \
             on the first step. Omit `timeout_ms` for the {DEFAULT_BATCH_MS} ms default."
        )),
        Some(ms) => Ok(ms),
    }
}

/// How much of a step's output the report carries, and how much it carries for the step that
/// failed. The failing step is what the caller has to act on, so it gets the bigger share; the
/// rest are context.
const STEP_OUTPUT_CHARS: usize = 1_500;
const FAILED_OUTPUT_CHARS: usize = 8_000;

// ---- the step language ----------------------------------------------------

/// What one step does.
///
/// Internally tagged and flattened into [`BatchStep`], so a step reads as one flat object
/// (`{"op": "command", "command": "bp nt!Foo"}`) rather than a wrapper around a wrapper. The
/// vocabulary is deliberately small: almost every typed tool in this server is a thin wrapper over
/// `execute_command`, so [`Self::Command`] already covers them, and the variants that exist beside
/// it are the ones a raw command genuinely cannot express as a single unit — a wait for the target
/// to stop, a run-to verdict, a value this batch can bind a name to.
///
/// The pool variants are the same rule reaching its other end. `pool_find_tag`, `pool_chunk` and
/// `pool_census` are not commands at all — they are dbgscope walks over the allocator's own
/// descriptors, with no `!pool` text a `command` step could stand in for — so a batch without them
/// simply cannot ask what a chunk is, which is what the MessageManager workflow found: its
/// `@chunkt1` sat *inside* the transaction, between a code patch and its restore, so the sequence
/// could not be expressed with it left out. `pool_diagnostics` is deliberately absent: it explains
/// a *walk*, not the target, and belongs to the interactive look that follows a batch rather than
/// to the transaction.
///
/// `refresh` is what makes a pool step expensive — it re-walks every committed page — and inside a
/// batch that walk is bounded by the *step's* share of the budget rather than by dbgscope's own
/// default, which is longer than most batches. A walk cut short says how much of the pool it
/// covered, so the answer stays honest; `pool_find_tag` may also stop deliberately at its
/// `stop_after_matches` threshold. See [`Debuggee::pool`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum StepAction {
    /// Run a raw debugger command to completion and keep its output.
    ///
    /// Note what this does **not** assert: DbgEng prints some failures and returns success, so a
    /// `dt` that says "Symbol nt!_NOPE not found." is a step that *succeeded* with that text.
    /// Assert on it with a `contains` check if it matters.
    Command { command: String },
    /// Run a command that moves the target (`g`, `p`, `t`, `g @$ra`, a TTD reverse) and wait for
    /// the next stop.
    Resume {
        command: String,
        /// How long to wait for the stop, in ms. Clamped to what is left of the batch's budget.
        #[serde(default)]
        timeout_ms: Option<u32>,
    },
    /// Run until `address` and report a verdict: HIT, STOPPED ELSEWHERE, TIMEOUT, or TARGET GONE
    /// (the target ended first). The verdict is text in the step's output, so assert on it with
    /// `contains`.
    RunTo {
        address: String,
        #[serde(default)]
        timeout_ms: Option<u32>,
    },
    /// Evaluate a MASM expression (`@rcx`, `poi(@rsp+0x18)`, `nt!NtCreateFile`) and keep its
    /// value. The only step a `capture` may be attached to.
    Eval { expr: String },
    /// Hex-dump `size` bytes at `address`.
    ///
    /// `address` is a **number** — decimal or `0x`-hex — not a debugger expression. That is not a
    /// limitation in a batch: an `eval` step binds its value as `0x`-hex, so `@rsp` or
    /// `poi(@rbx+8)` is one `eval` with a `capture` and then `{{name}}` here.
    ReadMemory { address: String, size: u32 },
    /// Identify the pool chunk containing `address` and its neighbours.
    ///
    /// The step the transaction shape needs: an `eval` captures a pointer the target just handed
    /// over, and this asks the allocator what it is. `address` takes the forms the pool walk takes,
    /// and a `{{capture}}` is one of them.
    PoolChunk {
        address: String,
        #[serde(default)]
        refresh: Option<bool>,
    },
    /// Allocated chunks carrying `tag`.
    PoolFindTag {
        tag: String,
        /// true = paged only, false = nonpaged only, omitted = both.
        #[serde(default)]
        paged: Option<bool>,
        #[serde(default)]
        refresh: Option<bool>,
        /// Stop a newly started walk after this many matches. Must be nonzero. `limit` controls
        /// only how many rows are printed.
        #[serde(default)]
        stop_after_matches: Option<NonZeroU32>,
        #[serde(default)]
        limit: Option<u32>,
    },
    /// Per-tag totals across the pool, heaviest first.
    PoolCensus {
        #[serde(default)]
        refresh: Option<bool>,
        #[serde(default)]
        limit: Option<u32>,
    },
}

impl StepAction {
    /// Whether `key` is one this variant legitimately occupies in a flattened step.
    ///
    /// Spelled out rather than derived because serde will not tell us: a flattened internally
    /// tagged enum leaves the keys it matched in the shared buffer, so this is the only way to
    /// tell a variant's own field from a caller's typo. `a_well_formed_step_leaves_nothing_in_the
    /// _catch_all` is what stops this list drifting from the variants above.
    fn owns(&self, key: &str) -> bool {
        let fields: &[&str] = match self {
            Self::Command { .. } => &["command"],
            Self::Resume { .. } => &["command", "timeout_ms"],
            Self::RunTo { .. } => &["address", "timeout_ms"],
            Self::Eval { .. } => &["expr"],
            Self::ReadMemory { .. } => &["address", "size"],
            Self::PoolChunk { .. } => &["address", "refresh"],
            Self::PoolFindTag { .. } => &["tag", "paged", "refresh", "stop_after_matches", "limit"],
            Self::PoolCensus { .. } => &["refresh", "limit"],
        };
        key == "op" || fields.contains(&key)
    }

    /// The command line this action runs, for the report. Not what is sent to the engine for the
    /// non-command variants — it is what a reader needs to see to know what the step did.
    fn rendered(&self) -> String {
        match self {
            Self::Command { command } | Self::Resume { command, .. } => command.clone(),
            Self::RunTo { address, .. } => format!("run to {address}"),
            Self::Eval { expr } => format!("? {expr}"),
            Self::ReadMemory { address, size } => format!("read {size} bytes at {address}"),
            // A refreshed walk is the expensive half of a pool step and the one that can dominate
            // a batch's clock, so the report says which kind ran rather than leaving a reader to
            // wonder where the time went.
            Self::PoolChunk { address, refresh } => {
                format!("pool chunk containing {address}{}", walk_kind(*refresh))
            }
            Self::PoolFindTag {
                tag,
                paged,
                refresh,
                stop_after_matches,
                ..
            } => {
                let stop = stop_after_matches.map_or_else(String::new, |matches| {
                    format!(", stop after {} match(es)", matches.get())
                });
                format!(
                    "pool chunks tagged {tag}{}{stop}{}",
                    match paged {
                        Some(true) => " in paged pool",
                        Some(false) => " in nonpaged pool",
                        None => "",
                    },
                    walk_kind(*refresh)
                )
            }
            Self::PoolCensus { refresh, .. } => format!("pool census{}", walk_kind(*refresh)),
        }
    }

    /// This action with every `{{name}}` reference resolved.
    fn substituted(
        &self,
        resolve: &mut impl FnMut(&str) -> Option<String>,
    ) -> Result<Self, String> {
        Ok(match self {
            Self::Command { command } => Self::Command {
                command: substitute(command, resolve)?,
            },
            Self::Resume {
                command,
                timeout_ms,
            } => Self::Resume {
                command: substitute(command, resolve)?,
                timeout_ms: *timeout_ms,
            },
            Self::RunTo {
                address,
                timeout_ms,
            } => Self::RunTo {
                address: substitute(address, resolve)?,
                timeout_ms: *timeout_ms,
            },
            Self::Eval { expr } => Self::Eval {
                expr: substitute(expr, resolve)?,
            },
            Self::ReadMemory { address, size } => Self::ReadMemory {
                address: substitute(address, resolve)?,
                size: *size,
            },
            Self::PoolChunk { address, refresh } => Self::PoolChunk {
                address: substitute(address, resolve)?,
                refresh: *refresh,
            },
            // The tag is substituted too, though no capture can produce a plausible one: a
            // `{{name}}` left to pass through would be sent to the allocator index as four
            // literal bytes and answer "no such tag", which is a wrong answer where an
            // unresolvable reference is meant to be an error.
            Self::PoolFindTag {
                tag,
                paged,
                refresh,
                stop_after_matches,
                limit,
            } => Self::PoolFindTag {
                tag: substitute(tag, resolve)?,
                paged: *paged,
                refresh: *refresh,
                stop_after_matches: *stop_after_matches,
                limit: *limit,
            },
            Self::PoolCensus { refresh, limit } => Self::PoolCensus {
                refresh: *refresh,
                limit: *limit,
            },
        })
    }
}

/// How a pool step's walk is rendered in the report: a fresh walk is worth naming, a cached
/// lookup is not.
fn walk_kind(refresh: Option<bool>) -> &'static str {
    if refresh.unwrap_or(false) {
        " (fresh walk)"
    } else {
        ""
    }
}

/// One assertion over a step's result.
///
/// `eval` is the general one: it evaluates two MASM expressions and compares them numerically, so
/// a register, a memory word, a symbol address and any relation between them are all one check —
/// `{"check": "eval", "expr": "(@rcx > 0x1000)", "equals": "1"}` asserts an inequality without
/// needing a check kind for it. The two text checks exist because verdicts and stop reasons arrive
/// as debugger prose, not as numbers.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "check", rename_all = "snake_case")]
pub enum Check {
    /// The step's output must contain `text` (case-insensitive).
    Contains { text: String },
    /// The step's output must not contain `text` (case-insensitive).
    NotContains { text: String },
    /// `expr` and `equals` must evaluate to the same value. Both are MASM expressions, so
    /// `equals` may be a literal (`0x41414141`) or another expression (`nt!Foo`).
    Eval { expr: String, equals: String },
}

impl Check {
    /// Whether checking this asks the *engine* a question, rather than reading the output the
    /// step already produced.
    ///
    /// A `match` rather than a negation, so a check added later is a compile error here instead
    /// of silently defaulting to "reads the output" — which is the safe-looking answer and the
    /// wrong one: it would send the new check to an engine with no target and read its refusal
    /// back as a failed assertion.
    fn needs_the_engine(&self) -> bool {
        match self {
            Self::Contains { .. } | Self::NotContains { .. } => false,
            Self::Eval { .. } => true,
        }
    }

    fn substituted(
        &self,
        resolve: &mut impl FnMut(&str) -> Option<String>,
    ) -> Result<Self, String> {
        Ok(match self {
            Self::Contains { text } => Self::Contains {
                text: substitute(text, resolve)?,
            },
            Self::NotContains { text } => Self::NotContains {
                text: substitute(text, resolve)?,
            },
            Self::Eval { expr, equals } => Self::Eval {
                expr: substitute(expr, resolve)?,
                equals: substitute(equals, resolve)?,
            },
        })
    }
}

/// One step: an action, what must hold after it, and optionally a name for its value.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BatchStep {
    /// A label for the report. Defaults to the command the step runs.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(flatten)]
    pub action: StepAction,
    /// Assertions evaluated after the action succeeds. The first that does not hold fails the
    /// step — and so the batch.
    #[serde(default)]
    pub expect: Vec<Check>,
    /// Binds this step's value to a name later steps interpolate as `{{name}}`. Only an `eval`
    /// step has a value to bind.
    #[serde(default)]
    pub capture: Option<String>,
    /// Every key the step carried alongside the named fields above — the action's own included.
    ///
    /// Here so [`Self::unknown_fields`] can find the ones that belong to nothing. Serde ignores
    /// unknown fields by default, which is the wrong default for a step: a misspelt `expect` is a
    /// step that asserts nothing while reading as though it asserts, and it fails *open* — the
    /// batch commits. `deny_unknown_fields` cannot say so here, because serde makes that attribute
    /// and `flatten` mutually exclusive and `action` is flattened to keep a step one flat object.
    ///
    /// It collects the action's keys too, rather than only the leftovers: serde hands the same
    /// buffered content to every flattened field, so an internally tagged enum does not consume
    /// what it matched. Subtracting them is [`StepAction::owns`]'s job.
    ///
    /// **Never serialized.** This exists for one check at the supervisor's edge and has no business
    /// on the wire — and writing it there is not merely redundant, it is corrupting: flattening a
    /// map that already holds `op` and the action's fields emits each of them *twice*, and the
    /// worker rejects the duplicate key, discards the request, and answers nobody. That costs the
    /// caller the session, not the call (see [`crate::proto`]).
    #[serde(flatten, skip_serializing)]
    #[schemars(skip)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl BatchStep {
    /// The keys this step carried that nothing in the schema claims — a typo, in practice.
    fn unknown_fields(&self) -> Vec<&str> {
        self.extra
            .keys()
            .map(String::as_str)
            .filter(|key| !self.action.owns(key))
            .collect()
    }

    fn label(&self) -> String {
        match &self.name {
            Some(name) if !name.trim().is_empty() => name.clone(),
            _ => self.action.rendered(),
        }
    }
}

/// The op as it crosses to the worker: both blocks, the deadline the caller asked for, and the
/// deadline the caller's own patience allows.
///
/// `patience_ms` is filled in by the supervisor's pump, exactly as it is for
/// [`crate::proto::EngineOp::BoundedCommand`] — the value a caller constructs is ignored. It is
/// what keeps the reply ahead of the tool call's timeout, which is the only reason the rollback
/// report is worth anything.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchOp {
    pub steps: Vec<BatchStep>,
    pub always: Vec<BatchStep>,
    pub budget_ms: u32,
    pub patience_ms: u32,
}

// ---- capture references ---------------------------------------------------

/// Replaces every `{{name}}` in `text` with what `resolve` returns for it.
///
/// `{{` always opens a reference: no debugger command language in this server's vocabulary uses a
/// doubled brace, so there is nothing to escape and no ambiguity about whether a batch meant to
/// interpolate. A malformed or unresolvable reference is an error rather than a passthrough,
/// because the alternative is running `eb {{orig}} 41` against a target.
fn substitute(
    text: &str,
    resolve: &mut impl FnMut(&str) -> Option<String>,
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            return Err(format!(
                "`{{{{` is never closed by `}}}}` in `{text}`; a capture reference is written \
                 `{{{{name}}}}`"
            ));
        };
        let name = &after[..close];
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!(
                "`{{{{{name}}}}}` is not a capture name — letters, digits and `_` only"
            ));
        }
        let Some(value) = resolve(name) else {
            return Err(format!("`{{{{{name}}}}}` is not bound"));
        };
        out.push_str(&value);
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Whether `name` is usable as a capture name.
fn is_capture_name(name: &str) -> bool {
    !name.is_empty()
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

// ---- validation -----------------------------------------------------------

/// Checks a batch before any of it runs.
///
/// Everything here is decidable without a debugger, and all of it is worth deciding *first*: the
/// failure this rejects is a batch that applies three mutations and then trips over a typo in the
/// fourth step, which is the exact shape the rollback block exists to survive but which nobody
/// should have to survive.
///
/// The reference rule is the interesting part, and it is one rule for both blocks: a `{{name}}`
/// must be captured by an **earlier** step in execution order — `steps` then `always` — so a batch
/// cannot be written that could only work in a different order.
///
/// What that rule deliberately *permits* is the ordinary rollback: `always` runs after every step,
/// so a cleanup step may name a capture from anywhere in `steps`, including one the batch may never
/// reach. Whether it was actually bound is a runtime question, and [`run`] answers it by skipping
/// the step and saying which capture was missing. Refusing it here would reject "restore what step
/// 5 saved" on the grounds that step 5 *might* not run — which is precisely when the restore
/// matters.
pub fn validate(steps: &[BatchStep], always: &[BatchStep]) -> Result<(), String> {
    if steps.is_empty() {
        return Err("`steps` is empty; a batch needs at least one step".to_string());
    }
    for (block, name) in [(steps, "steps"), (always, "always")] {
        if block.len() > MAX_STEPS {
            return Err(format!(
                "`{name}` has {} steps; at most {MAX_STEPS} are allowed. A batch runs as one \
                 indivisible job on its session, so its length is also how long every other call \
                 to that session waits.",
                block.len()
            ));
        }
    }

    let mut bound: BTreeSet<String> = BTreeSet::new();
    for (block, block_name) in [(steps, "steps"), (always, "always")] {
        for (index, step) in block.iter().enumerate() {
            let where_ = format!("`{block_name}` step {}", index + 1);
            // First, because it is the check that catches a batch which *looks* right. Refused
            // rather than ignored: the dangerous typo here is silent and fails open — a misspelt
            // `expect` is a step that asserts nothing and lets the batch commit.
            let unknown = step.unknown_fields();
            if !unknown.is_empty() {
                return Err(format!(
                    "{where_} has field(s) this tool does not know: {}. A step takes `op` and that \
                     op's own fields, plus `name`, `expect` and `capture` — check the spelling.",
                    unknown.join(", ")
                ));
            }
            validate_operands(step, &where_)?;
            if step.expect.len() > MAX_CHECKS {
                return Err(format!(
                    "{where_} has {} checks; at most {MAX_CHECKS} are allowed",
                    step.expect.len()
                ));
            }
            // `bound` accumulates in execution order across both blocks, so it *is* "what an
            // earlier step bound" for either of them — no special case for `always`.
            let visible = &bound;
            let mut resolve = |name: &str| visible.contains(name).then(String::new);
            let unresolved = |e: String| {
                format!(
                    "{where_}: {e}. A step can only use a capture bound by an earlier step; the \
                     captures in scope here are {}.",
                    if visible.is_empty() {
                        "none".to_string()
                    } else {
                        visible
                            .iter()
                            .map(|n| format!("`{{{{{n}}}}}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                )
            };
            step.action.substituted(&mut resolve).map_err(unresolved)?;
            for check in &step.expect {
                check.substituted(&mut resolve).map_err(unresolved)?;
            }

            if let Some(capture) = &step.capture {
                if !is_capture_name(capture) {
                    return Err(format!(
                        "{where_}: `{capture}` is not a capture name — it must start with a \
                         letter or `_` and hold only letters, digits and `_`"
                    ));
                }
                if !matches!(step.action, StepAction::Eval { .. }) {
                    return Err(format!(
                        "{where_} captures `{capture}`, but only an `eval` step has a value to \
                         bind. Add an `eval` step for the value you want — `{{\"op\": \"eval\", \
                         \"expr\": \"@rcx\", \"capture\": \"{capture}\"}}` — and interpolate it \
                         as `{{{{{capture}}}}}`."
                    ));
                }
                if !bound.insert(capture.clone()) {
                    return Err(format!(
                        "{where_} captures `{capture}`, which an earlier step already bound. A \
                         capture names one value for the whole batch."
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Refuses an operand that could end the command this batch builds around it.
///
/// The same reasoning as [`reject_command_breakers`] in the typed tools, applied to the two step
/// fields that are interpolated into a command rather than *being* one: a `;` in an `eval`
/// expression turns `? <expr>` into a command list. Raw `command`/`resume` steps are exempt for
/// the same reason `execute` is — chaining is what they are for — and are scanned for
/// target-changing commands instead ([`retires_handle`]).
///
/// Interpolation cannot re-open this hole: a capture is bound to a `0x`-prefixed number, so no
/// value a batch can produce carries a separator.
fn validate_operands(step: &BatchStep, where_: &str) -> Result<(), String> {
    let operand = |field: &str, value: &str| {
        reject_command_breakers(field, value, Quotes::Rejected)
            .map_err(|e| format!("{where_}: {e}"))
    };
    match &step.action {
        StepAction::RunTo { address, .. }
        | StepAction::ReadMemory { address, .. }
        | StepAction::PoolChunk { address, .. } => {
            operand("address", address)?;
        }
        StepAction::Eval { expr } => operand("expr", expr)?,
        // A pool `tag` is exempt, and deliberately: it is 1..4 arbitrary ASCII bytes handed to an
        // index lookup, never interpolated into a command, so there is no command to break — and
        // refusing a quote here would refuse a tag the `pool_find_tag` tool itself accepts.
        StepAction::Command { .. }
        | StepAction::Resume { .. }
        | StepAction::PoolFindTag { .. }
        | StepAction::PoolCensus { .. } => {}
    }
    for check in &step.expect {
        if let Check::Eval { expr, equals } = check {
            operand("expr", expr)?;
            operand("equals", equals)?;
        }
    }
    Ok(())
}

/// Whether any command in this batch replaces or releases the debug target, and so must retire the
/// session handle before the batch runs.
///
/// Read on the supervisor side, over the batch as written: interpolation only ever substitutes
/// numbers, so a command that looks harmless here cannot become a `.detach` by the time it runs.
pub fn retires_handle(steps: &[BatchStep], always: &[BatchStep]) -> bool {
    steps.iter().chain(always).any(|step| match &step.action {
        StepAction::Command { command } | StepAction::Resume { command, .. } => {
            changes_debug_target(command)
        }
        _ => false,
    })
}

// ---- what a step changed --------------------------------------------------

/// Commands that write target memory. Session-control commands are deliberately absent:
/// [`mutation`] asks [`changes_debug_target`] for those first, so `.detach` is not looked for here.
const MEMORY_WRITES: &[&str] = &[
    "e", "ea", "eb", "ed", "ef", "ep", "eq", "eu", "ew", "ez", "eza", "ezu", "f", "fp", "m",
    ".readmem", ".fillmem",
];
const BREAKPOINTS: &[&str] = &[
    "ba", "bc", "bd", "be", "bm", "bp", "br", "bs", "bsc", "bu", "sxd", "sxe", "sxi", "sxn",
];
const EXECUTION: &[&str] = &[
    "g", "gc", "gh", "gn", "gu", "p", "pa", "pc", "pt", "t", "ta", "tb", "tc", "tt", "wt", "-g",
    "-p", "-t",
];
const ENGINE: &[&str] = &[
    ".load",
    ".loadby",
    ".unload",
    ".unloadall",
    ".reload",
    ".sympath",
    ".sympath+",
    ".symfix",
    ".symfix+",
    ".srcpath",
    ".srcpath+",
    ".exepath",
];

/// What a raw command changes, as far as a first-token match can tell.
///
/// **Best-effort, and biased toward reporting a change.** DbgEng has more ways to touch a target
/// than a name list can enumerate, and the two errors are not symmetric: an over-report costs one
/// line of text in a report, while a missed one leaves a mutation the reader does not know to undo.
/// This is a reporting aid — it decides nothing about what runs — and the `always` block, not this
/// list, is what actually makes a mutation recoverable.
pub fn mutation(command: &str) -> Option<String> {
    let mut kinds: Vec<&'static str> = Vec::new();
    for segment in command.split([';', '\n', '\r']) {
        let Some(first) = segment.split_whitespace().next() else {
            continue;
        };
        let token = first.to_ascii_lowercase();
        let kind = if changes_debug_target(segment) {
            "the debug target"
        } else if MEMORY_WRITES.contains(&token.as_str()) {
            "memory"
        } else if token == "r" && segment.contains('=') {
            "registers"
        } else if BREAKPOINTS.contains(&token.as_str()) {
            "breakpoints"
        } else if EXECUTION.contains(&token.as_str()) {
            "execution"
        } else if ENGINE.contains(&token.as_str()) {
            "engine settings"
        } else {
            continue;
        };
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    (!kinds.is_empty()).then(|| kinds.join(" + "))
}

/// What an action changes, for the report.
fn action_mutation(action: &StepAction) -> Option<String> {
    match action {
        StepAction::Command { command } => mutation(command),
        // A resume moves the target by definition, whatever else its command does.
        StepAction::Resume { command, .. } => Some(match mutation(command) {
            Some(more) if more != "execution" => more,
            _ => "execution".to_string(),
        }),
        StepAction::RunTo { .. } => Some("execution".to_string()),
        // A pool query reads the allocator's own descriptors and writes nothing, however long it
        // takes to do it.
        StepAction::Eval { .. }
        | StepAction::ReadMemory { .. }
        | StepAction::PoolChunk { .. }
        | StepAction::PoolFindTag { .. }
        | StepAction::PoolCensus { .. } => None,
    }
}

// ---- the engine seam ------------------------------------------------------

/// What a step's engine call produced: its output, and whether it actually finished.
///
/// Both, because either alone is a lie in the case that matters. Output alone cannot say a command
/// was cut short, and an interrupted command's output looks exactly like a complete one — a search
/// prints the hits it reached and nothing to say there were more. An error alone throws that output
/// away, which is the whole reason to interrupt a call rather than end its session.
#[derive(Debug, Clone)]
pub struct Ran {
    pub output: String,
    /// The operation was stopped by a break somebody asked for, before it finished.
    ///
    /// A *deadline*-driven abort is deliberately not this: that is the step's own `timeout_ms`
    /// doing its job, the output says so, and the step's assertions are the right place to judge
    /// it. This is the one a caller outside the batch caused.
    pub interrupted: bool,
    /// The step ended the target: the process ran to completion, or the step released it.
    ///
    /// **Terminal, and it has to be a value rather than a sentence in `output`.** The step
    /// *succeeded* — running a program to its end is what a resume is for — so without this the
    /// batch reads an ordinary `Ok`, runs every later step against a session that has nothing to
    /// run them on, and can report `committed` for a batch whose mutations no longer have a
    /// target to stand in and whose rollback could not execute. That is the shape
    /// [issue #242](https://github.com/glslang/windbg-mcp/issues/242) took here, one layer up
    /// from where it was reported.
    pub target_gone: bool,
}

// Deliberately no `Ran::whole` constructor. There was one, used at the dispatch to wrap the actions
// whose calls returned a bare `String` — and it made "this finished" the silent default for three
// of them, including a pool walk, which is genuinely interruptible (dbgscope's walker polls the same
// flag). Every implementor now has to say what it saw, because there is no way to say it without
// deciding.

/// What the host makes of the target between two steps — [`Debuggee::replaced`]'s answer.
///
/// Three values rather than an `Option`, because *"the engine will not say"* and *"nothing has
/// changed"* are opposite news for a rollback and an `Option` spells them the same. Raised by
/// Codex on [#392](https://github.com/glslang/windbg-mcp/pull/392) against the first version of
/// this, which collapsed them; dbgscope says the same thing from the other end, on `has_target`
/// itself: *"an unreadable status is not an answer, and this does not collapse one into `true`:
/// what to do when the engine cannot be asked differs by caller, and each one below decides."*
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// The engine is holding what this batch started against — or is holding nothing, which is
    /// terminal and reported by the step that ended it rather than here.
    Same,
    /// It is holding something else, and the sentence names what kind of change it was.
    Replaced(String),
    /// It cannot be certified as the same one — **and the session is not going away**, which is
    /// the whole of what separates this from [`Self::Replaced`].
    ///
    /// Two causes, and the sentence says which. The engine may refuse to say what it is holding,
    /// where nothing at all may be concluded. Or it may be holding the same target *pointed
    /// somewhere else*: a session with two user-mode processes whose current one moved is still
    /// debugging exactly what it was, and a write now lands in the other address space
    /// (`worker::BatchTarget`).
    ///
    /// **Stops the batch and withholds the cleanup exactly as [`Self::Replaced`] does**, and the
    /// reason is that the two costs are not symmetric. Running cleanup here risks aiming a
    /// restore at something nothing has identified; withholding it leaves the mutation in place
    /// on a target that is very likely still the right one — but *that* is reported, in the
    /// `always` block and in the outcome, while a misdirected write is silent and irreversible.
    ///
    /// **What it must not do is claim a replacement**, and that is not a nicety: the worker
    /// retires a session's handle from the *fingerprint*, which neither of these two causes
    /// moves — so a report saying "replaced, this handle is retired" would be describing a
    /// retirement that is not going to happen. Raised by Codex on
    /// [#392](https://github.com/glslang/windbg-mcp/pull/392) against exactly that.
    ///
    /// The *handle* half of this mechanism ignores both readings
    /// (`worker::replacement_now`: neither is evidence of a replacement, so no session is retired
    /// on one), and that is deliberate rather than an inconsistency to tidy: a wrong retirement
    /// costs a caller one re-open, and a wrong restore costs whatever that address means
    /// somewhere else. Same predicate, different price.
    Uncertain(String),
}

/// Why a batch is closing itself to breaks — [`Debuggee::sealing`]'s argument.
///
/// Two reasons and not a bool, because the host tells an interrupter which it is and the two
/// sentences say opposite things about what is about to happen: one is work that must be allowed
/// to finish, the other is no work at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sealed {
    /// The `always` block is about to run and must not be cut short.
    Rollback,
    /// The batch has stopped because it can no longer say what the engine is holding, and will
    /// send nothing more. A break from here would land on whatever that is.
    TargetLost,
}

/// What [`run`] needs from a debugger. Implemented over a real engine by the worker, and over a
/// script by the tests — see the module docs for why that seam is where it is.
pub trait Debuggee {
    /// Run a command to completion, self-aborting after `budget_ms`.
    fn command(&mut self, command: &str, budget_ms: u32) -> Result<Ran, Failed>;
    /// Run a command that moves the target, waiting up to `timeout_ms` for the next stop.
    fn resume(&mut self, command: &str, timeout_ms: u32) -> Result<Ran, Failed>;
    /// Run to `address` and report a verdict, waiting up to `timeout_ms` for the run and taking no
    /// more than `budget_ms` for that and for looking up the name it was given.
    fn run_to(&mut self, address: &str, timeout_ms: u32, budget_ms: u32) -> Result<Ran, Failed>;
    /// Hex-dump `size` bytes at `address`, self-aborting after `budget_ms`.
    ///
    /// `budget_ms` bounds *a read*, not a command, and it is passed for the reason
    /// [`Self::pool`]'s is: this is the other step that spends its time inside the engine rather
    /// than between calls — a megabyte of target memory over a KD wire — and the deadline the
    /// rollback depends on is what it would spend. Before
    /// [dbgscope#95](https://github.com/glslang/dbgscope/issues/95) there was no bound to pass, so
    /// this was the one operation a step could start that could outrun
    /// [`OVERRUN_ALLOWANCE`]. A read stopped by its budget reports the bytes it reached
    /// and says so, exactly as a walk reports its coverage.
    fn read_memory(&mut self, address: &str, size: u32, budget_ms: u32) -> Result<Ran, Failed>;
    /// Answer a pool question — the one capability here that is not a debugger command at all,
    /// but a walk over the allocator's own descriptors.
    ///
    /// `budget_ms` bounds *the walk*, not a command, and that is why it is passed rather than left
    /// to dbgscope's own default: that default (120s) is longer than a whole ordinary batch, so a
    /// refreshed pool step taking it could overrun the deadline the rollback depends on — and with
    /// it the bound the worker advertises to a teardown, which is what stops a worker being
    /// terminated mid-transaction. A walk stopped by the budget reports how much of the pool it
    /// reached, so a short step degrades to a partial answer that says so rather than to a failure.
    fn pool(&mut self, query: &PoolOp, budget_ms: u32) -> Result<Ran, Failed>;
    /// Whether the session still holds a target at all. `None` when the engine could not be
    /// asked, which is not the same as "no" and must not be read as one.
    ///
    /// Asked on the paths where a step's own answer cannot carry the fact — chiefly a command
    /// that **fails** after an earlier segment resumed the target, where the pump then watches the
    /// process exit: the failure is what the step returns, and the ending would otherwise survive
    /// only in appended prose.
    fn has_target(&mut self) -> Option<bool>;
    /// Whether the engine is holding a **different target** from the one this batch started
    /// against — the sentence to report, or `None` when it is still the same one.
    ///
    /// **Asked between steps, and what it is for is the `always` block.** A target that has
    /// *gone* is already terminal ([`Ran::target_gone`]) and is survivable without this: an engine
    /// holding nothing refuses every cleanup step, so a restore that cannot land is reported as a
    /// step that failed. A target that has been **replaced** accepts one. So a batch whose step
    /// reached `.opendump`, `.attach`, `.create` or `.restart` — inside a `.if`, a `.foreach`, an
    /// alias, or a breakpoint command run at a hit, none of which
    /// [`crate::server::changes_debug_target`] can read in the text — would write its rollback
    /// into somebody else's target, at an address that means something else there. On a live
    /// kernel that is a write into another machine.
    ///
    /// **Against what this batch started with, not what the session was opened for.** The two are
    /// different questions and the difference is a documented route rather than an edge: a call
    /// naming no `session_id` is served by whatever the worker now holds, retired handles and all
    /// (`docs/sessions.md`), so a batch can legitimately be running against a target that already
    /// replaced the session's original — and measuring against the *session's* baseline would
    /// refuse every such batch for the life of the worker. What a rollback needs is narrower and
    /// is exactly this: the target the steps ran against is the target the cleanup runs against.
    ///
    /// [`Held::Same`] for a target that has **gone**, which is terminal and is carried by the
    /// step itself ([`Ran::target_gone`]): an engine holding nothing refuses every cleanup step,
    /// so that path can still attempt one. An engine that will **not say** is
    /// [`Held::Uncertain`] and is not the same answer, for the reason
    /// [`crate::batch::run`] acts on rather than states — see that variant. Engine-local
    /// bookkeeping either way, not a trip over the wire, which is what makes it affordable after
    /// every step.
    ///
    /// **The window between this reading and the seal it may trigger is deliberately left open**,
    /// and it is the one place in this mechanism where that is the answer rather than a gap.
    /// Closing it means holding the worker's interrupt lock across these four DbgEng queries, so
    /// that the request reader blocks on the engine thread — which is the thing `AGENTS.md`'s one
    /// approved cross-thread exception exists to avoid, *"a request routed through it would be
    /// read only once there was nothing left to interrupt"*. And it would buy nothing: this
    /// reading runs immediately after the call that changed the target, so a break that could
    /// land here could have landed a moment earlier, **inside** that call, where nothing in this
    /// process has observed anything yet. The window asked about is strictly contained in one that
    /// cannot be closed at all. Raised by Codex on
    /// [#392](https://github.com/glslang/windbg-mcp/pull/392) and declined for those two reasons
    /// together; what *was* closable — the gap between the final break check and the rollback's
    /// seal, which needs no DbgEng call — is closed, by [`Debuggee::sealing`] answering both.
    ///
    /// **Measured live, and half of the intuition above is wrong about the engine.** On dbgeng
    /// 10.0.26100.1742 (ARM64, 2026-09-26, the dev build driven over stdio): a wrapped `.create`
    /// on a launched process is caught, at the **`g`** rather than at the `.create` — the command
    /// only arms it (*"Create will proceed with next execution"*), so the resume is the step that
    /// changed the process set and the step this names. A wrapped `.opendump` has the same shape,
    /// measured on 10.0.29617.1000 through the service and on 10.0.26100.1742 under `cdb`
    /// (2026-10-13, `FOLLOWUPS.md` item 105): it **adds** a system, with `||` listing two and the
    /// original still current, so the step running it is correctly not caught; the `g` after it
    /// loads the new dump and makes it current, and a batch of the two, run through the service,
    /// stops `TARGET REPLACED` at the `g`. A `||1s` before that `g` is refused (*"Illegal
    /// debuggee"*, as `cdb` prints it), and on a live kernel the `g` never loads it at all. The list above is the class of commands that can *reach* a
    /// replacement, not a list of ones that each make one on their own.
    fn replaced(&mut self) -> Held;

    /// How long this batch has been running.
    fn elapsed(&self) -> Duration;
    /// Whether something outside the batch has asked it to stop early and roll back — a client
    /// disconnect, or an `end_session` for the session it is running on.
    ///
    /// Read between steps, never mid-step: this cannot reach a call already inside DbgEng, and
    /// pretending otherwise would be a promise the mechanism cannot keep. What it *is* is the
    /// difference between a rollback that runs and a worker terminated with the patch still
    /// applied, because the teardown that sets it then waits out the step in flight and the
    /// `always` block after it — the batch's whole remaining budget, which is why nothing here
    /// has to be shortened to fit a teardown.
    fn abandoned(&self) -> bool;
    /// Whether someone has asked this batch's *call* to stop — the `interrupt` tool, aimed at the
    /// job this batch is running as.
    ///
    /// Separate from [`Self::abandoned`] because the two say opposite things about the session: a
    /// teardown means it is going away, this means it is staying.
    ///
    /// Only for a break that landed while **no step was running**. One that lands during a step is
    /// carried back by that step, in [`Ran::interrupted`], which is where it belongs: the step is
    /// what the break actually reached, and a fact travelling with the value it is about cannot be
    /// forgotten at one of the places that reads it.
    fn interrupted(&self) -> bool;
    /// Whether the engine has been told to run and is waiting to be pumped — `None` when it
    /// could not be asked.
    ///
    /// Asked by [`probe_state`], which cannot answer "what does this session hold now?" from
    /// `? @$ip` alone: that command answers *normally* on an engine left in a running state, so a
    /// probe that reads only the instruction pointer reports `Stopped` on a session it has just
    /// wedged. Measured on a `{"op": "command", "command": "g"}` step before this existed — the
    /// report said `committed`, `rollback_complete` and `stopped`, on a session whose every later
    /// `go` failed.
    fn running(&mut self) -> Option<bool>;
    /// Announces that the batch will issue no further work a break may reach, and why.
    ///
    /// A safety boundary, not bookkeeping, and it has two reasons rather than one.
    /// [`Sealed::Rollback`] is the original: cleanup must not be interruptible, because a restore
    /// cut short comes back as a step that ran and would be reported as a rollback that
    /// completed. [`Sealed::TargetLost`] is the sharper one — a break raised after the target
    /// stopped being identifiable reaches the engine through `SetInterrupt`, which acts on
    /// **whatever it is holding now**, so on a live kernel it would break into a machine nobody
    /// asked about.
    ///
    /// Called on every path and exactly once, with the reason as an argument rather than the call
    /// itself being conditional. The conditional version shipped for one review round and left
    /// the replaced path unsealed, which is the window Codex found on
    /// [#392](https://github.com/glslang/windbg-mcp/pull/392): the worker's own latch is not set
    /// until the op *ends*, so until then `worker::refuse_a_break_for_a_replaced_target` lets an
    /// interrupt through and there is nothing else between it and the replacement.
    ///
    /// **Answers whether a break was already pending for this batch's job, read in the same
    /// transition that seals it.** Asking separately leaves a window in which a break is recorded
    /// and then drained by the seal: the host reports it when the job is released, so a batch
    /// whose own verdict was decided before that window says it committed while the reply it
    /// travels on says it was cut short. One transition cannot disagree with itself.
    fn sealing(&mut self, why: Sealed) -> bool;
}

/// Runs one engine call, turning a panic into a step failure so [`run`] still reaches `always`.
///
/// Needed because the only other guard is `worker::engine_thread`'s, which wraps a whole op — an
/// unwind from a step would pass straight through the rollback. Not hypothetical: several dbgscope
/// methods use `.expect`, and a step calls into them.
fn guarded<T>(call: impl FnOnce() -> Result<T, Failed>) -> Result<T, Failed> {
    catch_unwind(AssertUnwindSafe(call)).unwrap_or_else(|payload| {
        // The message, when the payload carries one. A bare "panicked" would tell a caller that
        // their transaction stopped without telling them what stopped it, and this is a report
        // whose whole job is to say which step and why.
        let why = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned());
        match why {
            Some(why) => Err(Failed::from(format!(
                "the debugger operation panicked: {why}"
            ))),
            None => Err(Failed::from("the debugger operation panicked")),
        }
    })
}

/// A failed call as one clause of a sentence: this server's account, then the engine's.
///
/// For the places a failure is quoted inside a reason rather than shown as a step — an assertion
/// whose expression would not evaluate, the probe of where the session stopped — so the line
/// saying why reaches the report there too. Phrased as `printed no value` already is beside it,
/// and with the engine's text trimmed, since it arrives as its own line or lines.
fn answered(why: &Failed) -> String {
    match &why.engine_output {
        Some(printed) => format!("{}; the debugger answered: {}", why.message, printed.trim()),
        None => why.message.clone(),
    }
}

/// [`Debuggee::replaced`] with a panic turned into [`Held::Uncertain`].
///
/// **Every other call into the host on this path goes through [`guarded`], and this one has to for
/// the same reason and one more.** Several dbgscope methods use `.expect`, and this asks four
/// engine queries — so an unwind here would pass through the whole of [`run`] to
/// `worker::engine_thread`'s op-level guard, taking the `always` block *and* the seal with it:
/// the rollback loss that `guarded` exists to prevent, arriving through the check added to prevent
/// a worse one. Raised by Codex on [#392](https://github.com/glslang/windbg-mcp/pull/392).
///
/// A panic answers `Unknown` rather than `Same`, which stops the batch and withholds the cleanup:
/// an identity probe that crashed has told us nothing about what the engine holds, which is
/// exactly what that variant is for.
fn held(d: &mut impl Debuggee) -> Held {
    guarded(|| Ok(d.replaced())).unwrap_or_else(|why| Held::Uncertain(why.message))
}

// ---- results --------------------------------------------------------------

/// How one step ended.
#[derive(Debug, Clone, PartialEq)]
pub enum StepResult {
    Ok,
    /// The debugger refused the operation.
    Failed(String),
    /// The action succeeded and an assertion did not hold.
    Unmet(String),
    /// Never attempted, and why.
    Skipped(String),
}

impl StepResult {
    fn tag(&self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Failed(_) => "FAILED",
            Self::Unmet(_) => "UNMET",
            Self::Skipped(_) => "SKIPPED",
        }
    }

    fn detail(&self) -> Option<&str> {
        match self {
            Self::Ok => None,
            Self::Failed(why) | Self::Unmet(why) | Self::Skipped(why) => Some(why),
        }
    }
}

/// One step, as the report tells it.
#[derive(Debug, Clone)]
pub struct StepOutcome {
    /// 1-based position within its block.
    pub position: usize,
    pub label: String,
    /// The action after interpolation — what actually ran, not what was written.
    pub rendered: String,
    /// What this step changed, if [`mutation`] recognised anything. Recorded whether or not the
    /// step then succeeded: a command that errors may already have written.
    pub changes: Option<String>,
    pub result: StepResult,
    pub output: String,
    /// The debugger refused this step's action, so [`Self::output`] is what the engine printed as
    /// it did — its own reason — rather than an answer (`FOLLOWUPS.md` item 126). Not the same fact
    /// as a [`StepResult::Failed`]: a step whose assertions could not be checked fails too, and its
    /// output is the action's answer. The typed report hands the text on as the engine's only
    /// where this is set.
    pub refused: bool,
    /// A break somebody asked for landed while this step was running, so its output is what the
    /// step had reached rather than what it would have produced.
    ///
    /// Travels with the step rather than being asked for separately, which is the point: this is
    /// the fact that made an interrupted step indistinguishable from a completed one, and carrying
    /// it on the value means every reader of the step has it — the outcome classification, the
    /// renderer, and whatever comes next — instead of each having to remember to ask.
    pub cut_short: bool,
    /// This step ended the target. See [`Ran::target_gone`]: it travels on the step for the same
    /// reason `cut_short` does — a step that ended the target *succeeded*, so every reader that
    /// had to infer it from the text would sooner or later not.
    ///
    /// **At most one step in a report carries it**, and that is the whole of its value: it names
    /// the step that *caused* the ending. Every step after it is running against a target that is
    /// not there and fails accordingly — including the `always` block, which is still attempted —
    /// so "the engine has no target now" is true of all of them and identifies none.
    pub target_gone: bool,
}

impl StepOutcome {
    fn skipped(position: usize, step: &BatchStep, why: impl Into<String>) -> Self {
        Self {
            position,
            label: step.label(),
            rendered: step.action.rendered(),
            changes: None,
            result: StepResult::Skipped(why.into()),
            output: String::new(),
            refused: false,
            cut_short: false,
            target_gone: false,
        }
    }

    fn ok(&self) -> bool {
        self.result == StepResult::Ok
    }
}

/// How the batch as a whole ended.
#[derive(Debug, Clone, PartialEq)]
pub enum BatchOutcome {
    /// Every step ran and every assertion held.
    Committed,
    /// A step failed; `at` is its 1-based position.
    Failed { at: usize },
    /// The deadline expired; `at` is the 1-based position of the first step not attempted.
    TimedOut { at: usize },
    /// The session is being torn down — the client disconnected, or someone ended it — so the
    /// batch stopped and went to its rollback. `at` is the 1-based position of the first step not
    /// attempted.
    ///
    /// Its own outcome rather than a timeout, because nothing about the target or the budget was
    /// wrong: the steps that did not run were not *refused*, they were cut short by something the
    /// batch has no quarrel with. Resubmitting from the top is the right next move, which is not
    /// what a caller should conclude from either of the other two.
    Abandoned { at: usize },
    /// Someone called `interrupt` on this batch's session, so it stopped and went to its rollback.
    /// `at` is the 1-based position of the first step not attempted.
    ///
    /// Distinct from [`Self::Abandoned`] for the same reason that one is distinct from a timeout:
    /// the next move differs. Nothing is wrong with the steps, the budget, or the *session* — which
    /// is still open and still holds its target — so this batch can be resubmitted as it stands, on
    /// the same session, once whatever prompted the interrupt has been dealt with.
    Interrupted { at: usize },
    /// A step ended the target — the process ran to completion, or the step released it — so the
    /// steps from `at` were not attempted. `at` is the 1-based position of the step that ended it.
    ///
    /// Its own outcome, and the reason is the next move again. Nothing failed: the step did what
    /// it was asked. But unlike [`Self::Interrupted`] the session cannot be resubmitted to — it
    /// has no target — and unlike [`Self::Committed`] the batch's mutations have nothing left to
    /// stand in and its `always` block ran against a target that was not there. Open a new
    /// session; `after` says what happened and the `always` block says which cleanup could not
    /// run.
    TargetGone { at: usize },
    /// A step **replaced** the debug target, so the steps from `at` were not attempted and
    /// neither was the rollback. `at` is the 1-based position of the step it was first seen
    /// after — which is the step that did it, the question being asked after every one.
    ///
    /// The one outcome whose `always` block does not run, and the reason is that running it is
    /// worse than losing it: every cleanup step would be applied to a target that never had the
    /// mutation, at an address that means something else in it. Kept apart from
    /// [`Self::TargetGone`] because the two differ in exactly that — an engine holding *nothing*
    /// refuses the cleanup, which is why that path can still attempt it — and because the
    /// original target is still out there, patched, with this session no longer able to reach it.
    /// [`BatchReport::rollback`] says `NotAttempted` rather than `Incomplete` for the same
    /// reason: nothing was undone, and nothing here tried to.
    TargetReplaced { at: usize },
    /// After the step at `at` the batch could **no longer certify** that the debugger is holding
    /// the target its steps ran against — it would not say, or it is pointed at a different
    /// process of the same session. The steps after it were not attempted and neither was the
    /// rollback.
    ///
    /// Distinct from [`Self::TargetReplaced`] because nothing identified a second target, and
    /// because the next move differs: a replaced target is gone for this session and its handle
    /// is retired, while here the session is very likely still exactly what it was — which is
    /// also why this must not be reported as the other. See [`Held::Uncertain`].
    TargetUncertain { at: usize },
}

/// What became of the `always` block — the answer [`BatchReport::rollback_complete`] cannot give
/// on its own.
///
/// A `false` there is two different pieces of news: cleanup that **ran and did not finish**, and
/// cleanup that was **deliberately not run**. They call for opposite next moves — go and look at
/// what is half-restored, against go and look at a target this session can no longer reach — so
/// they are separated here rather than in the prose a reader would have to match on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rollback {
    /// No `always` block was supplied, so there was nothing to run and nothing was undone.
    NotSupplied,
    /// Every `always` step completed.
    Complete,
    /// The block was attempted and at least one step did not complete — it failed, or the budget
    /// ran out before it started.
    Incomplete,
    /// The block was dropped on purpose: the batch could no longer certify that the engine holds
    /// the target its steps ran against — replaced, an engine that would not say, or a session
    /// left pointed at another process — so cleanup could not be aimed.
    NotAttempted,
}

/// What the session holds once the batch is done — the question a caller cannot answer from the
/// step list alone, and the one that decides whether their next call is safe.
#[derive(Debug, Clone, PartialEq)]
pub enum SessionAfter {
    /// The engine answered with a current instruction pointer.
    Stopped { ip: String },
    /// The target was told to run and never reported a stop, and the probe found no stopped
    /// context either.
    Running { why: String },
    /// A step released or replaced the target.
    Detached { by: String },
    /// The target *ended* — it ran to completion. Kept apart from [`Self::Detached`], which is a
    /// debugger verb: a detached process is still running somewhere and could be attached to
    /// again, and on a live kernel the difference is the difference between a machine that is
    /// still up and one that is not.
    Ended { by: String },
    /// The probe failed and nothing in the batch explains it.
    Uncertain { why: String },
}

#[derive(Debug, Clone)]
pub struct BatchReport {
    pub steps: Vec<StepOutcome>,
    pub always: Vec<StepOutcome>,
    pub outcome: BatchOutcome,
    /// What the batch saw when it stopped being able to certify its target, if it stopped.
    ///
    /// On the report rather than on [`BatchOutcome::TargetReplaced`] because the `always` block
    /// can be where it is first seen, and that block's own steps are not what the outcome is
    /// about: a cleanup step reaching `.opendump` leaves the *steps* committed and stops the rest
    /// of the cleanup.
    pub unverified: Option<Unverified>,
    pub after: SessionAfter,
    /// Total budget the worker was given, for the report's header.
    pub budget: Duration,
    pub elapsed: Duration,
}

impl BatchReport {
    pub fn committed(&self) -> bool {
        self.outcome == BatchOutcome::Committed
    }

    /// Whether every `always` step completed. A rollback that did not is the thing a caller most
    /// needs to see, so it gets its own predicate rather than being inferred from the list.
    pub fn rollback_complete(&self) -> bool {
        // **Both halves, and the second is not tidiness.** A cleanup step that ran and returned
        // `Ok` is not evidence that it landed where it was aimed if the target stopped being
        // identifiable while it ran — and when that step is the *last* one there is nothing left
        // to mark skipped, so the step list alone reads "every step completed" and this predicate
        // is what `server::batch_settled` turns into "nothing is owed". See
        // [`Unverified::during_cleanup`].
        self.always.iter().all(StepOutcome::ok)
            && !self
                .unverified
                .as_ref()
                .is_some_and(|seen| seen.during_cleanup)
    }

    /// What became of the `always` block, at the resolution [`Self::rollback_complete`] cannot
    /// reach. See [`Rollback`].
    ///
    /// **Both halves are asked for `NotAttempted`** — the outcome, which says the executor
    /// decided to drop the block, and the step list, which says it actually did. Reading the
    /// outcome alone would let this report a decision rather than what happened, which is the
    /// one thing a rollback verdict must never do.
    pub fn rollback(&self) -> Rollback {
        if self.always.is_empty() {
            return Rollback::NotSupplied;
        }
        if self.rollback_complete() {
            return Rollback::Complete;
        }
        let untouched = self
            .always
            .iter()
            .all(|step| matches!(step.result, StepResult::Skipped(_)));
        let withheld = matches!(
            self.outcome,
            BatchOutcome::TargetReplaced { .. } | BatchOutcome::TargetUncertain { .. }
        );
        match withheld && untouched {
            true => Rollback::NotAttempted,
            false => Rollback::Incomplete,
        }
    }

    fn mutations(&self) -> Vec<&StepOutcome> {
        self.steps
            .iter()
            .chain(&self.always)
            .filter(|s| s.changes.is_some() && !matches!(s.result, StepResult::Skipped(_)))
            .collect()
    }
}

// ---- execution ------------------------------------------------------------

/// What [`run`] saw when it could no longer certify that the engine holds the target this batch
/// started against — because it is holding something else, because it would not say, or because
/// the process a write would land in has moved.
///
/// One value rather than four locals, because they must agree: the sentence explains the
/// decision, the step names where it was taken, and the two flags decide what the report may
/// *claim*. A report carrying one without the others is a rollback that vanished with no
/// attribution.
#[derive(Debug, Clone)]
pub struct Unverified {
    /// Whether the host **identified** a different target. `false` is the engine declining to
    /// answer, where nothing may be concluded — see [`Held::Uncertain`]. Both withhold the cleanup;
    /// they differ in what may be reported and in what the caller does next.
    pub identified: bool,
    /// Whether it was first seen while the **`always` block** was running, which is what stops
    /// the cleanup that *did* run from being called complete.
    ///
    /// Raised by Codex on [#392](https://github.com/glslang/windbg-mcp/pull/392) against the
    /// case with nothing left to skip: when the **last** cleanup step is the one the target
    /// changed under, every `always` step reads `Ok`, so a predicate over the step list alone
    /// answers "complete" and `server::batch_settled` tells the caller nothing is owed — on a
    /// batch whose last restore may have landed in whatever the engine is holding now.
    pub during_cleanup: bool,
    /// The host's sentence, as [`Debuggee::replaced`] gave it.
    pub why: String,
    /// The step that was running when it was first seen, rendered for the report.
    pub by: String,
}

/// Runs a batch to completion and reports what happened.
///
/// Never returns early and never propagates: every path — including an expired deadline — falls
/// through to the state probe, because the report is the product here and a half-written one is
/// the failure mode this tool exists to remove. The `always` block is reached on every path it
/// can be *aimed* at; where nothing can certify the target any more it is dropped on purpose —
/// [`BatchOutcome::TargetReplaced`] and [`BatchOutcome::TargetUncertain`].
pub fn run(d: &mut impl Debuggee, op: &BatchOp, budget: Duration) -> BatchReport {
    // Reserved before a single step runs. Taken from what is left afterwards it would routinely
    // be nothing, which is exactly the case the rollback is for.
    let reserve = ROLLBACK_RESERVE.min(budget / 2);
    let steps_deadline = budget.saturating_sub(reserve);

    let mut bound: BTreeMap<String, String> = BTreeMap::new();
    let mut steps: Vec<StepOutcome> = Vec::with_capacity(op.steps.len());
    let mut outcome = BatchOutcome::Committed;
    // Threaded through both blocks rather than re-derived from the step list each time, because
    // the `always` block needs the main block's answer as well as its own.
    let mut ended = false;
    // Threaded for the same reason and one more: the `always` block is also a place this can
    // *first* be true, and what it decides there is whether the rest of the cleanup runs.
    let mut unverified: Option<Unverified> = None;

    for (index, step) in op.steps.iter().enumerate() {
        let position = index + 1;
        // The reason matters: "an earlier step failed" and "the clock ran out" call for opposite
        // next moves, and a step skipped after a timeout would otherwise be told the wrong one.
        match &outcome {
            BatchOutcome::Committed => {}
            BatchOutcome::Failed { at } => {
                steps.push(StepOutcome::skipped(
                    position,
                    step,
                    format!("step {at} failed, so the batch stopped there"),
                ));
                continue;
            }
            BatchOutcome::TimedOut { at } => {
                steps.push(StepOutcome::skipped(
                    position,
                    step,
                    format!("the batch ran out of time at step {at}"),
                ));
                continue;
            }
            BatchOutcome::Abandoned { at } => {
                steps.push(StepOutcome::skipped(
                    position,
                    step,
                    format!(
                        "the session was torn down while the batch was running, so it stopped at \
                         step {at} and went to its rollback"
                    ),
                ));
                continue;
            }
            BatchOutcome::Interrupted { at } => {
                steps.push(StepOutcome::skipped(
                    position,
                    step,
                    format!(
                        "the batch was interrupted while it was running, so it stopped at step \
                         {at} and went to its rollback"
                    ),
                ));
                continue;
            }
            BatchOutcome::TargetGone { at } => {
                steps.push(StepOutcome::skipped(
                    position,
                    step,
                    format!(
                        "step {at} ended the target, so there was nothing left to run this \
                         against"
                    ),
                ));
                continue;
            }
            // The short form here and the whole sentence on the cleanup steps below, which is
            // where it is owed: these steps were merely not run, while those were *withheld*, and
            // a reader deciding whether to go and undo something by hand needs the reason beside
            // the step that would have done it.
            BatchOutcome::TargetReplaced { at } => {
                steps.push(StepOutcome::skipped(
                    position,
                    step,
                    format!(
                        "step {at} replaced the debug target, so the batch stopped there rather \
                         than running this against something else"
                    ),
                ));
                continue;
            }
            BatchOutcome::TargetUncertain { at } => {
                steps.push(StepOutcome::skipped(
                    position,
                    step,
                    format!(
                        "after step {at} nothing could certify that the debugger is still \
                         holding the target this batch's steps ran against, so it stopped there \
                         rather than running this against something it could not identify"
                    ),
                ));
                continue;
            }
        }
        // Before the deadline check, because the two are not the same news and this one is the
        // more urgent: something is tearing this session down and the rollback is what is left
        // worth doing. Between steps only — a step already inside DbgEng runs to its own end.
        if d.abandoned() {
            outcome = BatchOutcome::Abandoned { at: position };
            steps.push(StepOutcome::skipped(
                position,
                step,
                "the session was torn down before this step started",
            ));
            continue;
        }
        // After the teardown check and before the deadline, which is where it belongs on both
        // sides: a session going away outranks a caller who merely wants this call to stop, and a
        // caller who has asked it to stop outranks a clock that has not run out yet.
        //
        // Checked here rather than inferred from the step's result, because an interrupted step
        // *succeeds*: preserving the output reached up to the break is the whole point of an
        // on-request interrupt, so the debugger returns `Ok` and the batch would otherwise run on
        // through every later mutation. See [`Debuggee::interrupted`].
        if d.interrupted() {
            outcome = BatchOutcome::Interrupted { at: position };
            steps.push(StepOutcome::skipped(
                position,
                step,
                "the batch was interrupted before this step started",
            ));
            continue;
        }
        if d.elapsed() >= steps_deadline {
            outcome = BatchOutcome::TimedOut { at: position };
            steps.push(StepOutcome::skipped(
                position,
                step,
                "the batch ran out of time before this step started",
            ));
            continue;
        }
        let (done, held) = run_step(d, step, position, steps_deadline, &mut bound, ended);
        ended |= done.target_gone;
        // The step carries the reading, taken between its action and its own assertions — see
        // `run_step`, which is also where the seal is taken. Answered for **every** step,
        // including the last one, which is the half that matters: a check only at the top of the
        // loop would see every replacement except the one made by the final step, which is
        // precisely the batch whose next act is its rollback. Mutually exclusive with the ending
        // below rather than ranked against it — the host answers `Same` for a target that has
        // gone — so the order of these two branches is presentation.
        let identified = matches!(held, Held::Replaced(_));
        if let Held::Replaced(why) | Held::Uncertain(why) = held {
            // Outranks every other reading of this step, and for a reason none of them share:
            // the others leave a batch whose remaining work is *pointless*, this one leaves a
            // batch whose remaining work is *harmful*. A step that failed or was cut short still
            // ran against the target the caller meant; everything after this would not — and a
            // target nothing can identify is the same problem with less to say about it.
            unverified = Some(Unverified {
                identified,
                during_cleanup: false,
                why,
                by: format!("`{}`", done.rendered),
            });
            outcome = match identified {
                true => BatchOutcome::TargetReplaced { at: position },
                false => BatchOutcome::TargetUncertain { at: position },
            };
        } else if done.target_gone {
            // Outranks every other reading of the same step, because it is the only one that is
            // terminal: a break can be resubmitted to the same session and a teardown to a fresh
            // one, while a target that has ended leaves nothing for either to be true of. The
            // step itself succeeded — running a program to its end is what a resume is for — so
            // nothing below would otherwise stop the batch.
            outcome = BatchOutcome::TargetGone { at: position };
        } else if done.cut_short {
            // The step says whether a break reached it, so this needs no separate question and
            // covers every shape at once: a step cut short that still succeeded (including the
            // *last* one, which no between-steps check can ever see), and one whose assertions
            // stopped holding *because* the output was truncated — which would otherwise read as
            // `FAILED` and send the caller to debug a step that was fine.
            //
            // A teardown outranks a break that reached the same step: the session is going away,
            // so "resubmit on a fresh session" is the advice, and `Interrupted` would send the
            // caller back to one that will not be there. Only asked here, where both can be true
            // of the same step — an ordinary teardown is still caught before the *next* step.
            outcome = if d.abandoned() {
                BatchOutcome::Abandoned { at: position }
            } else {
                BatchOutcome::Interrupted { at: position }
            };
        } else if !done.ok() {
            outcome = match &done.result {
                // An assertion that did not hold is a verdict about the target, and stays one
                // however long the step took to reach it.
                StepResult::Unmet(_) => BatchOutcome::Failed { at: position },
                // A step that ran out of its own budget is a timeout, not a plain failure: the
                // advice differs (raise `timeout_ms` or narrow the batch, versus fix the step).
                _ if d.elapsed() >= steps_deadline => BatchOutcome::TimedOut { at: position },
                _ => BatchOutcome::Failed { at: position },
            };
        }
        steps.push(done);
    }

    // The rollback block, on every path it can be aimed at. Its own deadline is the *whole*
    // budget, which is what the reserve above bought it — and that holds when the batch is
    // abandoned too, rather than the rollback being cut short to fit a teardown's grace. The grace
    // is sized from this budget instead (`worker::BatchSignal::abandon`), so shortening the block
    // here would only mean skipping cleanup the teardown was already waiting for.
    //
    // Announced first, and this is a safety boundary rather than bookkeeping: from here the host
    // must not let a Ctrl+Break reach the engine. An interrupted command returns `Ok` with whatever
    // it had produced, so a *restore* that is cut short reports success — a patch left applied and
    // reported as undone, which is the one outcome this whole tool exists to prevent. The host
    // refuses interrupts from this point and clears any already pending
    // (`worker::BatchEngine::rolling_back`).
    //
    // **The rollback's own seal, and the only path that still needs one here**: a batch that lost
    // its target sealed at the moment it found out, above, which is earlier than this by every
    // remaining step. Re-sealing would say the same thing again and drain a second time, so the
    // condition is *having already sealed* rather than a reason to skip it — the version that
    // skipped it outright left that path unsealed for the whole of the report, which is what
    // Codex found on [#392](https://github.com/glslang/windbg-mcp/pull/392).
    //
    // **A break that landed after the last step's action** — during the identity probe, or in the
    // gap before this line — stopped nothing: every step ran. It is reported all the same, because
    // the host tells the caller their result was cut short when it releases the job, and a verdict
    // of `committed` printed beside that sentence is a report disagreeing with its own reply. The
    // seal is what answers it, in the same transition that closes the job, so there is no window
    // between asking and sealing for one more to arrive in — which is the second half of the same
    // finding. Only read when nothing else has decided the outcome: every other verdict here was
    // reached by a step, and outranks a break that stopped nothing.
    let broke_late = match unverified.is_none() {
        true => d.sealing(Sealed::Rollback),
        false => false,
    };
    if outcome == BatchOutcome::Committed && broke_late {
        outcome = BatchOutcome::Interrupted {
            at: steps.len().max(1),
        };
    }
    let mut always: Vec<StepOutcome> = Vec::with_capacity(op.always.len());
    for (index, step) in op.always.iter().enumerate() {
        let position = index + 1;
        // The whole sentence, on every withheld step: this is the block a caller reads to decide
        // whether to go and undo something by hand, and "not attempted" without the reason is
        // indistinguishable from the budget case two lines down, which means the opposite.
        if let Some(seen) = &unverified {
            always.push(StepOutcome::skipped(
                position,
                step,
                match seen.identified {
                    true => format!(
                        "the debug target was replaced while this batch was running, so its \
                         cleanup was not attempted: {}. Running it would have applied the restore \
                         to a target that never had the mutation, at an address that means \
                         something else there. Whatever the steps above changed is still in place \
                         on the original target, which this session can no longer reach.",
                        seen.why
                    ),
                    false => format!(
                        "nothing could certify that the debugger is still holding the target this \
                         batch's steps ran against, so its cleanup was not attempted: {}. A \
                         restore that cannot be aimed at the target the steps ran against is \
                         worse than one that is missing, and this is the missing one: nothing was \
                         undone. Whatever the steps above changed is very likely still in place \
                         on a target that is very likely still there.",
                        seen.why
                    ),
                },
            ));
            continue;
        }
        if d.elapsed() >= budget {
            always.push(StepOutcome::skipped(
                position,
                step,
                "the batch ran out of time before this cleanup step started",
            ));
            continue;
        }
        // Cleanup continues past its own failures, deliberately: the steps are ordered, but a
        // patch that cannot be restored must not stop a breakpoint from being cleared.
        let (done, held) = run_step(d, step, position, budget, &mut bound, ended);
        ended |= done.target_gone;
        // And stops outright at a replacement, which is the one thing a failure is not: the
        // remaining cleanup would land somewhere else. The outcome is left alone — a cleanup step
        // that swapped the target says nothing about whether the *steps* committed — so this is
        // reported by the block itself, and `rollback()` reads `Incomplete` because part of it
        // ran.
        let identified = matches!(held, Held::Replaced(_));
        if let Held::Replaced(why) | Held::Uncertain(why) = held {
            unverified = Some(Unverified {
                identified,
                during_cleanup: true,
                why,
                by: format!("`{}`", done.rendered),
            });
        }
        always.push(done);
    }

    let after = match &unverified {
        // Not probed, deliberately. `? @$ip` would answer perfectly well — about the
        // *replacement* — so the probe cannot be asked here without reporting somebody else's
        // target as this session's state. What is still true is what this says: the thing this
        // session named is not what the engine holds.
        Some(seen) if seen.identified => SessionAfter::Detached {
            by: seen.by.clone(),
        },
        // Not probed either, and here the probe is the thing that cannot be trusted rather than
        // its subject: an engine that cannot be certified is not one to ask where it is stopped,
        // and `? @$ip` would answer from wherever it is now pointed. Reported as not knowing,
        // which is what this variant is for — and **not** as detached, because nothing on this
        // path retires this session's handle.
        Some(seen) => SessionAfter::Uncertain {
            why: format!(
                "the batch could no longer certify its target while {} was running: {}",
                seen.by, seen.why
            ),
        },
        None => probe_state(d, &steps, &always, budget),
    };
    BatchReport {
        steps,
        always,
        outcome,
        unverified,
        after,
        budget,
        elapsed: d.elapsed(),
    }
}

/// The watchdog for a step, given the deadline it must finish inside.
fn step_budget_ms(elapsed: Duration, deadline: Duration) -> u32 {
    deadline
        .saturating_sub(elapsed)
        .as_millis()
        .min(u32::MAX as u128) as u32
}

fn run_step(
    d: &mut impl Debuggee,
    step: &BatchStep,
    position: usize,
    deadline: Duration,
    bound: &mut BTreeMap<String, String>,
    // Whether the target had **already** gone before this step started, which is what makes
    // "did this step end it" answerable at all. Without it every refused `always` step reports
    // itself as the ending — each is running against a target that is not there, and asking the
    // engine afterwards cannot tell "it went during this step" from "it was gone before".
    already_gone: bool,
) -> (StepOutcome, Held) {
    let budget_ms = step_budget_ms(d.elapsed(), deadline).max(MIN_STEP_BUDGET_MS);
    let mut resolve = |name: &str| bound.get(name).cloned();

    // Resolved before anything runs, so an unbound reference costs nothing. In `always` this is
    // the ordinary case, not an error in the batch: the step that would have bound it never ran.
    let action = match step.action.substituted(&mut resolve) {
        // Nothing ran, so nothing can have changed: `Same` is a statement about this step rather
        // than a reading, and the caller's own between-steps knowledge is untouched.
        Ok(action) => action,
        Err(why) => return (StepOutcome::skipped(position, step, why), Held::Same),
    };
    let checks: Result<Vec<Check>, String> = step
        .expect
        .iter()
        .map(|check| check.substituted(&mut resolve))
        .collect();
    let checks = match checks {
        Ok(checks) => checks,
        Err(why) => return (StepOutcome::skipped(position, step, why), Held::Same),
    };

    let rendered = action.rendered();
    let changes = action_mutation(&action);
    let wait_ms = |requested: Option<u32>| {
        requested
            .unwrap_or(EXEC_WAIT_MS)
            .min(budget_ms)
            .max(MIN_STEP_BUDGET_MS)
    };
    let ran = guarded(|| match &action {
        StepAction::Command { command } => d.command(command, budget_ms),
        StepAction::Resume {
            command,
            timeout_ms,
        } => d.resume(command, wait_ms(*timeout_ms)),
        StepAction::RunTo {
            address,
            timeout_ms,
        } => d.run_to(address, wait_ms(*timeout_ms), budget_ms),
        StepAction::Eval { expr } => d.command(&format!("? {expr}"), budget_ms),
        StepAction::ReadMemory { address, size } => d.read_memory(address, *size, budget_ms),
        // Through the same constructors the pool *tools* use, so a step and a tool cannot drift
        // apart on what a default or a cap means — see [`PoolOp`].
        StepAction::PoolChunk { address, refresh } => {
            d.pool(&PoolOp::chunk(address.clone(), *refresh), budget_ms)
        }
        StepAction::PoolFindTag {
            tag,
            paged,
            refresh,
            stop_after_matches,
            limit,
        } => d.pool(
            &PoolOp::find_tag(tag.clone(), *paged, *refresh, *stop_after_matches, *limit),
            budget_ms,
        ),
        StepAction::PoolCensus { refresh, limit } => {
            d.pool(&PoolOp::census(*refresh, *limit), budget_ms)
        }
    });

    // **Asked here, between the action and this step's own assertions, and that placement is the
    // end of a run of six review rounds rather than a preference.** Everything a batch does after
    // its target has changed is done to something else, and the question each round asked was
    // *how soon does it find out*: after the loop, then after the step, and now after the one
    // thing that can change it. An `eval` expectation is engine calls too — `? (…)` against the
    // replacement — so a probe after them evaluates a verdict about somebody else's target and
    // reports it as this step's, and leaves the interrupt window open across them.
    //
    // **What is left is inside a single engine call and cannot be closed from here**, which is
    // the same residual `worker::refuse_a_break_for_a_replaced_target` documents: until the call
    // that does the replacing returns, nothing in this process has observed anything. That is the
    // bound; there is no seventh place to move this to.
    let held = held(d);
    if !matches!(held, Held::Same) {
        // Sealed at the discovery, before the step is even finished being classified: from here a
        // break would reach the engine rather than this job, and the worker's own latch is not
        // published until the op ends. See [`Debuggee::sealing`].
        d.sealing(Sealed::TargetLost);
    }

    let (output, mut cut_short, target_gone) = match ran {
        // `already_gone` gates this half too, though nothing can reach it: dbgscope refuses a
        // command outright when the engine holds no debuggee, so a *successful* call cannot have
        // run against a target that was already absent. Gated anyway, so the invariant is one
        // rule — at most one step is the ending — rather than one rule and an argument about why
        // the other branch is exempt.
        Ok(ran) => (
            ran.output,
            ran.interrupted,
            !already_gone && ran.target_gone,
        ),
        Err(why) => {
            let result = StepResult::Failed(why.message);
            // What the engine printed before it failed is this step's output, shown where every
            // other step's is: the `HRESULT` in the detail line says little, and the line saying
            // which failure it was is in here (`FOLLOWUPS.md` item 126). Clipped at the failed
            // step's share for the reason the success path below is.
            let output = clip(
                why.engine_output.as_deref().unwrap_or(""),
                report_cap(&result),
            );
            return (
                StepOutcome {
                    position,
                    label: step.label(),
                    rendered,
                    changes,
                    result,
                    output,
                    refused: true,
                    cut_short: false,
                    // **A step can fail and still have ended the target**, and nothing it returns can
                    // say so: `raw_command`'s own contract is that a command failing part-way may
                    // already have run an earlier segment that resumed the target, and the pump that
                    // follows is where the process then exits. The failure comes back as an error
                    // string with the ending in appended prose, so the engine is what is asked. Left
                    // unread, `probe_state` reaches its "a step resumed and did not report a stop"
                    // arm and reports the session **running** — the most wrong of the answers
                    // available, on a session that has no target at all.
                    target_gone: !already_gone && d.has_target() == Some(false),
                },
                held,
            );
        }
    };

    let mut result = StepResult::Ok;
    for check in &checks {
        // The action ended the target, so anything asking the engine a question now is asking a
        // session that has none. `Check::Eval` does exactly that, and a refusal reads back as
        // `Unmet` — a *false failed assertion* on a step whose action did what it was asked.
        //
        // Reported rather than skipped, and `Failed` rather than `Unmet`, for the reason the
        // deadline case below gives in as many words: nothing was learned about the target, so
        // calling it a failed assertion would report a verdict the batch never reached.
        if target_gone && check.needs_the_engine() {
            result = StepResult::Failed(
                "this step ended the target, so its assertions could not be checked — there is \
                 nothing left to ask"
                    .to_string(),
            );
            break;
        }
        // And the other way of having nothing to ask: the engine is holding something, and not
        // what this step was aimed at. An `eval` check sent now would be answered by the
        // replacement and reported as this step's verdict — a claim about a target the caller
        // never named. Same treatment as the ending above, and for its stated reason: nothing was
        // learned about the target, so this is a failure rather than an assertion that did not
        // hold.
        if !matches!(held, Held::Same) && check.needs_the_engine() {
            result = StepResult::Failed(
                "the debug target changed while this step was running, so its assertions could \
                 not be checked against the target the step was aimed at"
                    .to_string(),
            );
            break;
        }
        // Re-read the clock between checks, not once for the step. An `eval` check is two engine
        // queries, and a step may carry several — arming each of them with the budget computed
        // before the *first* one would let a step's assertions run for a multiple of the time the
        // step was given, and eat the reserve the rollback depends on.
        if d.elapsed() >= deadline {
            result = StepResult::Failed(
                "the batch ran out of time before this step's assertions could be checked"
                    .to_string(),
            );
            break;
        }
        match evaluate(d, check, &output, deadline, &mut cut_short) {
            Ok(()) => {}
            Err(CheckFailed::Unmet(why)) => {
                result = StepResult::Unmet(why);
                break;
            }
            // Not `Unmet`: nothing was learned about the target, so calling it a failed
            // assertion would report a verdict the batch never reached.
            Err(CheckFailed::Expired(why)) => {
                result = StepResult::Failed(why);
                break;
            }
        }
    }

    // The capture binds only on a step that fully succeeded: a value read from a step whose
    // assertions did not hold is a value about a state the batch has already rejected.
    if result == StepResult::Ok
        && let Some(capture) = &step.capture
    {
        match parse_eval(&output) {
            Some(value) => {
                bound.insert(capture.clone(), format!("{value:#x}"));
            }
            None => {
                result = StepResult::Failed(format!(
                    "`{rendered}` printed no value to capture as `{capture}`. The debugger \
                     answered:\n{}",
                    output.trim()
                ));
            }
        }
    }

    // Clipped **here**, not at render time, and the difference is memory rather than presentation.
    // The full text has done its work by now — the assertions read it and the capture parsed it —
    // and a step that keeps it holds it until the whole batch ends. A `read_memory` step may
    // return a megabyte of target memory as some five megabytes of hexdump, and a batch may carry
    // sixty-four steps, so keeping every one whole would let a valid batch exhaust the worker and
    // cost its session — walking straight past the read-size guard that exists to prevent exactly
    // that.
    //
    // Clipping once, against the cap this step will actually be shown at, also keeps the dropped
    // count honest: a second clip in the renderer would count from the first one's remainder and
    // report a fraction of what was really left out.
    let cap = report_cap(&result);
    (
        StepOutcome {
            position,
            label: step.label(),
            rendered,
            changes,
            result,
            output: clip(&output, cap),
            refused: false,
            cut_short,
            target_gone,
        },
        held,
    )
}

/// How much of a step's output survives into the report. The step that did not succeed is the one
/// the caller has to act on, so it gets the larger share; the rest are context.
fn report_cap(result: &StepResult) -> usize {
    if matches!(result, StepResult::Ok) {
        STEP_OUTPUT_CHARS
    } else {
        FAILED_OUTPUT_CHARS
    }
}

/// Why an assertion did not hold, which is not one thing.
///
/// An assertion that was *checked and failed* is a verdict about the target; one that never got
/// checked because the clock ran out is a verdict about the batch. They read the same in a report
/// unless they are kept apart here, and they call for opposite next moves — fix the target, or
/// give the batch more room.
enum CheckFailed {
    Unmet(String),
    Expired(String),
}

/// One side of an [`Check::Eval`] comparison: what the debugger makes of a MASM expression.
///
/// Takes the *deadline* rather than a budget and re-reads the clock itself, because a check is two
/// of these and the second must be told what the first one left. It refuses outright rather than
/// falling back on [`MIN_STEP_BUDGET_MS`] when nothing is left: that floor exists so a query which
/// *has* to run is never armed with a disabled watchdog, and using it to start a query that did
/// not have to run would spend the rollback's reserve on an assertion.
fn eval_value(
    d: &mut impl Debuggee,
    expr: &str,
    deadline: Duration,
    cut_short: &mut bool,
) -> Result<u64, CheckFailed> {
    if d.elapsed() >= deadline {
        return Err(CheckFailed::Expired(format!(
            "the batch ran out of time before `? ({expr})` could be evaluated"
        )));
    }
    let budget_ms = step_budget_ms(d.elapsed(), deadline).max(MIN_STEP_BUDGET_MS);
    // Parenthesized, so a relational expression (`@rcx > 0x1000`) is evaluated as one value
    // rather than losing its precedence against whatever `?` does with the rest of the line.
    let text = guarded(|| {
        d.command(&format!("? ({expr})"), budget_ms).map(|ran| {
            // An assertion is engine calls too, so a break can land in one — and it belongs to the
            // step just as much as one landing in the step's action. Dropped here, an interrupted
            // assertion that still parses reports the step, and the batch, as having succeeded.
            *cut_short |= ran.interrupted;
            ran.output
        })
    })
    .map_err(|why| CheckFailed::Unmet(format!("`? ({expr})` failed: {}", answered(&why))))?;
    parse_eval(&text).ok_or_else(|| {
        CheckFailed::Unmet(format!(
            "`? ({expr})` printed no value; the debugger answered: {}",
            text.trim()
        ))
    })
}

/// Evaluates one assertion, `Ok(())` when it holds.
fn evaluate(
    d: &mut impl Debuggee,
    check: &Check,
    output: &str,
    deadline: Duration,
    // `cut_short` is set when a break landed while this assertion was being evaluated. An
    // out-parameter because an assertion can be *both* interrupted and conclusive — a truncated
    // value that still parses and still matches — so it cannot ride on the `Result`.
    cut_short: &mut bool,
) -> Result<(), CheckFailed> {
    match check {
        Check::Contains { text } => {
            // Case-insensitive: debugger output mixes symbol casing freely, and a check that
            // fails on `Verdict` versus `VERDICT` would be a trap rather than an assertion.
            if output
                .to_ascii_lowercase()
                .contains(&text.to_ascii_lowercase())
            {
                Ok(())
            } else {
                Err(CheckFailed::Unmet(format!(
                    "the output does not contain \"{text}\""
                )))
            }
        }
        Check::NotContains { text } => {
            if output
                .to_ascii_lowercase()
                .contains(&text.to_ascii_lowercase())
            {
                Err(CheckFailed::Unmet(format!(
                    "the output contains \"{text}\", which it must not"
                )))
            } else {
                Ok(())
            }
        }
        Check::Eval { expr, equals } => {
            let left = eval_value(d, expr, deadline, cut_short)?;
            let right = eval_value(d, equals, deadline, cut_short)?;
            if left == right {
                Ok(())
            } else {
                Err(CheckFailed::Unmet(format!(
                    "`{expr}` is {} ({left:#x}), `{equals}` is {} ({right:#x})",
                    fmt_addr(left),
                    fmt_addr(right)
                )))
            }
        }
    }
}

/// Whether this step's command names the *debug target* as what it changes — `.detach`, `q`,
/// `.opendump` and the rest of [`crate::server::changes_debug_target`]'s list.
///
/// Its own function because [`probe_state`] asks it twice and the two asks must not drift: once to
/// find the step that took the target, and once to say which of the two ways it did.
fn releases_the_target(step: &StepOutcome) -> bool {
    step.changes
        .as_deref()
        .is_some_and(|changes| changes.contains("the debug target"))
}

/// Asks what the session holds now.
///
/// The probe is one expression, `? @$ip`, and it is read conservatively. An answer means the
/// engine has a stopped thread context, which is the only claim made. A refusal is *not* read as
/// "detached" — that verdict is drawn from what the batch itself ran, because a probe cannot tell
/// a released target apart from one that is merely running, and turning "could not read" into
/// "detached" would be a verdict this code has not earned.
fn probe_state(
    d: &mut impl Debuggee,
    steps: &[StepOutcome],
    always: &[StepOutcome],
    budget: Duration,
) -> SessionAfter {
    // One ordered scan, not two, and the order is the point: **whichever step took the target
    // away first is the one that did it**, because everything after it ran against nothing. Two
    // scans, release-then-ending, read a `.detach` in the `always` block as the cause of an ending
    // a main step had already caused — and that `.detach` never even ran, since the engine refused
    // it. `changes` is recorded whether or not a step succeeded, deliberately, so it cannot be the
    // tie-break on its own.
    //
    // Each step is then classified by *how* it took the target, and the two are not the same news:
    // a detached or replaced process is still running somewhere and can be attached to again, and
    // on a live kernel that is the difference between a machine that is up and one that is not.
    // `changes` is what separates them — `.detach`, `q` and `.opendump` name the debug target,
    // while a resume that ran a program to its end names execution. Note `.opendump` leaves the
    // old target in place — it adds one, for the next `g` to make current — so it reaches here on
    // `changes` alone with `target_gone` false, which is why that test cannot be dropped in favour
    // of the typed one.
    let took_the_target = steps
        .iter()
        .chain(always)
        .filter(|s| !matches!(s.result, StepResult::Skipped(_)))
        .find(|s| s.target_gone || releases_the_target(s));
    if let Some(step) = took_the_target {
        let by = format!("`{}`", step.rendered);
        return match releases_the_target(step) {
            true => SessionAfter::Detached { by },
            false => SessionAfter::Ended { by },
        };
    }

    // Told to run and never reported a stop: the target may still be running, and the probe below
    // cannot distinguish that from a target that is gone.
    let ran_on = steps.iter().chain(always).any(|s| {
        s.changes
            .as_deref()
            .is_some_and(|c| c.contains("execution"))
            && !s.ok()
    });

    // Asked before `? @$ip`, and not merely beside it: on an engine that has been told to run,
    // `? @$ip` answers with the last position perfectly happily, so reading it first would settle
    // the question wrongly and never reach this.
    if guarded(|| Ok(d.running())) == Ok(Some(true)) {
        return SessionAfter::Running {
            why: "the engine has been told to run and has not been pumped to a stop".to_string(),
        };
    }

    let budget_ms = step_budget_ms(d.elapsed(), budget).max(MIN_STEP_BUDGET_MS);
    match guarded(|| d.command("? @$ip", budget_ms).map(|ran| ran.output)) {
        Ok(text) => match parse_eval(&text) {
            Some(ip) => SessionAfter::Stopped { ip: fmt_addr(ip) },
            None => SessionAfter::Uncertain {
                why: format!(
                    "`? @$ip` printed no address; the debugger answered: {}",
                    text.trim()
                ),
            },
        },
        Err(why) if ran_on => SessionAfter::Running {
            why: format!(
                "a step resumed the target and did not report a stop, and `? @$ip` failed: {}",
                answered(&why)
            ),
        },
        Err(why) => SessionAfter::Uncertain {
            why: format!("`? @$ip` failed: {}", answered(&why)),
        },
    }
}

// ---- rendering ------------------------------------------------------------

/// Truncates `text` to `limit` characters, saying how much it dropped.
fn clip(text: &str, limit: usize) -> String {
    let text = text.trim_end();
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let kept: String = text.chars().take(limit).collect();
    let dropped = text.chars().count() - limit;
    format!("{kept}\n… {dropped} more characters not shown")
}

fn indent(text: &str, prefix: &str) -> String {
    text.lines()
        .map(|line| format!("{prefix}{line}\n"))
        .collect()
}

/// Renders one block of steps.
fn render_block(out: &mut String, title: &str, block: &[StepOutcome]) {
    if block.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n---- {title} ----");
    for step in block {
        let changes = match &step.changes {
            Some(changes) => format!("   [changes {changes}]"),
            None => String::new(),
        };
        // An unlabelled step's label *is* its command, so printing both would say it twice.
        let _ = if step.label == step.rendered {
            writeln!(
                out,
                "{:>3}. {:<8} `{}`{changes}",
                step.position,
                step.result.tag(),
                step.rendered
            )
        } else {
            writeln!(
                out,
                "{:>3}. {:<8} {}\n     `{}`{changes}",
                step.position,
                step.result.tag(),
                step.label,
                step.rendered
            )
        };
        if let Some(detail) = step.result.detail() {
            out.push_str(&indent(detail, "     ! "));
        }
        // Already clipped to this step's cap when the outcome was built, so that the text was not
        // carried whole for the life of the batch — see `run_step`.
        if !step.output.trim().is_empty() {
            out.push_str(&indent(&step.output, "     | "));
        }
    }
}

/// The host's own sentence about why the target could not be certified, or `fallback`.
///
/// Carried rather than restated, so the report cannot come to describe the change differently
/// from the refusal the caller's next call will get.
fn why_unverified<'a>(report: &'a BatchReport, fallback: &'a str) -> &'a str {
    report
        .unverified
        .as_ref()
        .map_or(fallback, |seen| seen.why.as_str())
}

/// The headline's clause about the cleanup, for the two outcomes that drop it.
///
/// Empty when there was no `always` block, because the rollback line below the headline then says
/// "no `always` block was supplied" and a headline claiming one was withheld would contradict it.
/// Raised by CodeRabbit on [#392](https://github.com/glslang/windbg-mcp/pull/392); the
/// [`BatchOutcome::TargetGone`] arm had carried the same kind of conditional since it was written.
fn withheld(report: &BatchReport) -> &'static str {
    match report.always.is_empty() {
        true => "",
        false => {
            " and the `always` block was NOT RUN, deliberately: a restore that cannot be aimed at \
             the target the steps ran against is worse than one that is missing, so the cleanup \
             was dropped rather than misdirected"
        }
    }
}

/// Renders the report as the tool's text output.
pub fn render(report: &BatchReport) -> String {
    let total = report.steps.len();
    let mut out = match &report.outcome {
        BatchOutcome::Committed => format!("BATCH: COMMITTED — all {total} step(s) ran\n"),
        BatchOutcome::Failed { at } => format!("BATCH: FAILED at step {at} of {total}\n"),
        BatchOutcome::TimedOut { at } => format!(
            "BATCH: TIMED OUT at step {at} of {total} — the batch was given {:.0}s and used \
             {:.0}s\n",
            report.budget.as_secs_f64(),
            report.elapsed.as_secs_f64()
        ),
        BatchOutcome::Abandoned { at } => format!(
            "BATCH: ABANDONED at step {at} of {total} — the session was being torn down (the \
             client disconnected, or the session was ended), so the batch stopped there and ran \
             its rollback. Nothing was wrong with the steps or the budget; resubmit the whole \
             batch on a fresh session.\n"
        ),
        // One form, because `at` now has one meaning: the step the break reached — which is the
        // step it landed *during*, or the one it stopped from starting. The step list says which,
        // and says it more precisely than a second sentence here could: that step is either a step
        // with a result and output, or a skipped one.
        BatchOutcome::Interrupted { at } => format!(
            "BATCH: INTERRUPTED at step {at} of {total} — `interrupt` was called on this session, \
             so the batch stopped there and ran its rollback. The step list says whether step {at} \
             was cut short mid-flight, never started, or had already finished when the break \
             landed. Nothing was wrong with the steps or the budget, and the session is still open \
             and still holds its target; resubmit the whole batch on it once whatever prompted the \
             interrupt is dealt with.\n"
        ),
        BatchOutcome::TargetGone { at } => format!(
            "BATCH: TARGET GONE at step {at} of {total} — that step ended the target (it ran to \
             completion, or released it), so the steps after it were not attempted. {} But this \
             session has no target left, so its mutations have nothing to stand in and the \
             `always` block below ran against a target that was not there — read it for what \
             could not be undone. Open a new session; this one only wants ending.\n",
            // **Conditional, because the two can both be true of one step.** The action ended the
            // target *and* an expectation on it did not hold — or could not be checked at all,
            // once there was nothing left to ask. Saying "nothing failed" over the top of a step
            // the list shows as FAILED is a headline contradicting its own report, and the
            // assertion contract is the whole reason a caller reached for a batch.
            match report.steps.get(at - 1) {
                Some(step) if !step.ok() =>
                    "That step did not itself succeed, though — its action failed, or an \
                     expectation on it did not hold, or one could not be checked once the target \
                     was gone. The step list says which.",
                _ => "Nothing failed: the step did what it was asked.",
            }
        ),
        BatchOutcome::TargetReplaced { at } => format!(
            "BATCH: TARGET REPLACED at step {at} of {total} — that step swapped the debug target \
             for another one, so the steps after it were not attempted{}. {} Read `mutations` \
             above for what is still in place on the original target — this session cannot reach \
             it any more, so putting it back means a session opened on it again. This one only \
             wants ending.\n",
            // Conditional for the reason the `TargetGone` arm's clause is: with no `always` block
            // there is no cleanup to have dropped, and the rollback line below says exactly that,
            // so claiming one was withheld would have the report contradict itself two lines on.
            withheld(report),
            // The host's own sentence, which says *what kind* of swap it was. Carried here rather
            // than restated, so the report cannot come to describe the replacement differently
            // from the refusal the caller's next call will get.
            why_unverified(
                report,
                "A command replaced it; the engine no longer holds what this session named."
            )
        ),
        BatchOutcome::TargetUncertain { at } => format!(
            "BATCH: TARGET UNCERTAIN at step {at} of {total} — after that step nothing could \
             certify that the debugger is still holding the target the steps ran against, so the \
             steps after it were not attempted{}. {} Nothing identified a *second* target, which \
             is what separates this from TARGET REPLACED: what the steps changed is very likely \
             still in place on a target that is very likely still there. Read `mutations` above \
             for what that is, and ask `session_status` whether this session's handle still \
             answers before deciding whether to put it back from here or from a new one — this \
             report cannot say, because a batch that *names* a command which retires handles \
             retires this one before its first step runs, whether that step was reached or \
             not.\n",
            withheld(report),
            why_unverified(report, "Nothing said what the debugger is holding now.")
        ),
    };

    let mutations = report.mutations();
    if mutations.is_empty() {
        out.push_str("mutations: none recognised\n");
    } else {
        let _ = writeln!(
            out,
            "mutations: {} step(s) changed state —",
            mutations.len()
        );
        for step in mutations {
            let _ = writeln!(
                out,
                "  {} `{}` [{}]{}",
                step.label,
                step.rendered,
                step.changes.as_deref().unwrap_or(""),
                if step.ok() {
                    ""
                } else {
                    " (the step did not succeed; it may still have changed something)"
                }
            );
        }
    }

    match report.rollback() {
        Rollback::NotSupplied => out.push_str(
            "rollback: no `always` block was supplied, so nothing was undone. Anything listed \
             above is still in place.\n",
        ),
        Rollback::Complete => {
            let _ = writeln!(
                out,
                "rollback: COMPLETE — all {} `always` step(s) ran",
                report.always.len()
            );
        }
        // Its own line rather than a footnote on INCOMPLETE, because the two send a reader to
        // opposite places: an incomplete rollback is a target half put back, and this is a target
        // untouched by cleanup that went somewhere this session can no longer follow.
        Rollback::NotAttempted => {
            let _ = writeln!(
                out,
                "rollback: NOT ATTEMPTED — all {} `always` step(s) were skipped, on purpose. This \
                 batch could no longer certify that the debugger holds the target its steps ran \
                 against, so cleanup could not be aimed. This is not a rollback that failed: \
                 nothing was tried and nothing was undone.",
                report.always.len()
            );
        }
        Rollback::Incomplete => {
            let stuck = report.always.iter().filter(|s| !s.ok()).count();
            // **Nought of them is a real reading here, and it needs its own sentence.** When the
            // target stops being identifiable while the *last* cleanup step runs, every step in
            // the block reports `Ok` and the count below is zero — "0 of 1 step(s) did not
            // complete" would be a line contradicting itself, and worse, it would send a reader
            // looking for a failed step that does not exist.
            let _ = match stuck {
                0 => writeln!(
                    out,
                    "rollback: INCOMPLETE — all {} `always` step(s) ran, but the debug target \
                     stopped being identifiable while the last of them was running, so nothing \
                     here can certify that the restore landed on the target the steps patched: \
                     {}. Treat what the steps changed as still changed until you have looked.",
                    report.always.len(),
                    why_unverified(report, "nothing said what the debugger is holding now")
                ),
                _ => writeln!(
                    out,
                    "rollback: INCOMPLETE — {stuck} of {} `always` step(s) did not complete. See \
                     the `always` block below; this is reported beside the batch's own outcome, \
                     not instead of it.",
                    report.always.len()
                ),
            };
        }
    }

    let _ = writeln!(
        out,
        "session after: {}",
        match &report.after {
            SessionAfter::Stopped { ip } => format!("STOPPED at {ip}"),
            SessionAfter::Running { why } => format!("RUNNING (or gone) — {why}"),
            SessionAfter::Detached { by } =>
                format!("DETACHED/REPLACED by {by}; this session's handle is retired"),
            SessionAfter::Ended { by } => format!(
                "ENDED by {by} — the target ran to completion; this session has nothing left to \
                 run against"
            ),
            SessionAfter::Uncertain { why } => format!("UNCERTAIN — {why}"),
        }
    );

    render_block(&mut out, "steps", &report.steps);
    render_block(&mut out, "always (rollback)", &report.always);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- a scripted debuggee ----------------------------------------------

    /// One scripted answer: what the fake returns, and how long the call "takes".
    struct Answer {
        result: Result<String, Failed>,
        costs: Duration,
    }

    /// A [`Debuggee`] that answers from a script and carries a virtual clock.
    ///
    /// The clock is the point. Deadline expiry is otherwise only reproducible by waiting, and a
    /// test that waits out a 30s reserve is a test nobody runs — so time advances by whatever the
    /// scripted answer says its call cost, and the executor's arithmetic is exercised exactly as
    /// it would be against a slow target.
    struct Script {
        answers: Vec<(String, Answer)>,
        calls: Vec<String>,
        clock: Duration,
        /// Call fragments this script panics on rather than answers; see [`Script::panics`].
        panic_on: Vec<String>,
        /// How many calls this debuggee answers before it starts reporting itself abandoned; see
        /// [`Script::abandoned_after`].
        abandon_after: Option<usize>,
        /// The same, for an interrupt aimed at this batch's own call; see
        /// [`Script::interrupted_after`].
        interrupt_after: Option<usize>,
        /// How many calls before an answered call reports *itself* cut short. Separate from
        /// `interrupt_after` because the two are separately reachable on a real engine: a break
        /// landing during a call comes back on the call, and one landing between calls does not.
        cut_short_after: Option<usize>,
        /// Why the executor sealed the job, if it did — the notification a host turns into "no
        /// break may reach this job any more". Kept as the *reason* rather than a flag, because
        /// the two reasons produce different refusals and the one that seals with no cleanup to
        /// protect is the one that went missing for a review round.
        sealed: Option<Sealed>,
        /// What the engine answers about its own run state; see [`Script::left_running`].
        running: Option<bool>,
        /// Which call ends the target; see [`Script::ends_the_target_on`]. Keyed on the call
        /// rather than on a count, because *which step* ended it is the whole of what the report
        /// has to name.
        ends_target_on: Option<String>,
        /// Whether that call has now been answered, so [`Debuggee::has_target`] can say no.
        ///
        /// Set from the *call*, not from its result: a command that fails can still have ended the
        /// target, which is precisely the case a script that only marked successful calls could
        /// not express.
        target_ended: bool,
        /// Which call swaps the target for another; see [`Script::replaces_the_target_on`]. Keyed
        /// on the call for the reason `ends_target_on` is: which step did it is what the report
        /// has to name.
        replaces_target_on: Option<String>,
        /// Whether that call has now been answered, so [`Debuggee::replaced`] can say so.
        replaced: bool,
        /// Whether the identity probe itself panics, the way a dbgscope `.expect` would; see
        /// [`Script::panics_in_the_identity_probe`].
        panic_on_the_probe: bool,
        /// Which call makes the engine stop saying what it holds; see
        /// [`Script::stops_saying_what_it_holds_on`].
        stops_saying_on: Option<String>,
        /// Whether that call has now been answered.
        silent: bool,
    }

    /// What the scripted host reports when its target has been swapped — the shape of
    /// `worker::replacement_sentence`'s answer, which names the *kind* of change and not the
    /// readings behind it.
    const REPLACED: &str = "a command replaced the debug target with a different dump or trace \
                            file";

    /// What the scripted host reports when its engine will not say what it holds — the shape of
    /// `worker::held_now`'s answer on a failed `has_target`.
    const SILENT: &str = "the debugger would not say whether it is holding a target: \
                          the debugger operation failed (0x80004005)";

    /// The message a scripted panic carries, so the report can be asserted to have kept it.
    const PANIC: &str = "called `Option::unwrap()` on a `None` value";

    impl Script {
        /// A stopped engine that has answered nothing yet.
        ///
        /// Spelled out rather than `#[derive(Default)]`, because the field that decides whether a
        /// report says `stopped` or `running` must not take its value from whatever `Option`
        /// happens to default to: `None` there means "the engine could not be asked", which is a
        /// third state and not the one nearly every test below wants.
        fn new() -> Self {
            Self {
                answers: Vec::new(),
                calls: Vec::new(),
                clock: Duration::ZERO,
                panic_on: Vec::new(),
                abandon_after: None,
                interrupt_after: None,
                cut_short_after: None,
                sealed: None,
                running: Some(false),
                ends_target_on: None,
                target_ended: false,
                replaces_target_on: None,
                replaced: false,
                stops_saying_on: None,
                silent: false,
                panic_on_the_probe: false,
            }
        }

        /// Makes the engine report itself **told to run and not yet pumped** — the state a plain
        /// `Execute` of `g` leaves behind, in which `? @$ip` still answers with the last position
        /// and every later `g` fails.
        fn left_running(mut self) -> Self {
            self.running = Some(true);
            self
        }

        /// Makes the engine refuse to say, which is what a failed `GetExecutionStatus` looks like.
        fn cannot_say_whether_it_is_running(mut self) -> Self {
            self.running = None;
            self
        }

        /// Answers any call whose text contains `matching`.
        fn on(mut self, matching: &str, result: Result<&str, &str>) -> Self {
            self.answers.push((
                matching.to_string(),
                Answer {
                    result: result.map(str::to_string).map_err(Failed::from),
                    costs: Duration::ZERO,
                },
            ));
            self
        }

        /// Fails any call whose text contains `matching`, the way a real engine fails a command it
        /// refuses: `why` is this server's account and `printed` what the engine wrote before it
        /// gave up — its echo, any earlier segment's output, and the line saying why.
        fn fails_printing(mut self, matching: &str, why: &str, printed: &str) -> Self {
            self.answers.push((
                matching.to_string(),
                Answer {
                    result: Err(Failed::printed(why, Some(printed))),
                    costs: Duration::ZERO,
                },
            ));
            self
        }

        /// Answers any call containing `matching` by panicking, the way several dbgscope methods
        /// do (`.expect`).
        fn panics(mut self, matching: &str) -> Self {
            // Not an `answers` entry: the panic fires before the lookup, so one would only be
            // there to look like an answer that is never given.
            self.panic_on.push(matching.to_string());
            self
        }

        /// Reports the batch abandoned once `calls` calls have been answered — the scripted stand-in
        /// for a teardown arriving mid-transaction, which is otherwise only reproducible by
        /// disconnecting a client from a real worker.
        fn abandoned_after(mut self, calls: usize) -> Self {
            self.abandon_after = Some(calls);
            self
        }

        /// Reports the batch interrupted once `calls` calls have been answered — the scripted
        /// stand-in for someone calling `interrupt` mid-transaction. Deliberately *not* expressed
        /// as a failing step, because the whole difficulty is that an interrupted step succeeds:
        /// the debugger returns the output it reached, so a script that answered `Err` here would
        /// be testing the failure path that already worked.
        fn interrupted_after(mut self, calls: usize) -> Self {
            self.interrupt_after = Some(calls);
            self.cut_short_after = Some(calls);
            self
        }

        /// Makes the call containing `matching` report that it **ended the target** — the scripted
        /// stand-in for a `g` whose process runs to completion, or a `.detach`.
        ///
        /// Expressed as a successful call, not a failing one, and that is the whole point: the
        /// step did what it was asked, so nothing about its result stops the batch. Scripting it
        /// as an `Err` would exercise the failure path, which already worked, and would miss the
        /// case this exists for.
        fn ends_the_target_on(mut self, matching: &str) -> Self {
            self.ends_target_on = Some(matching.to_string());
            self
        }

        /// Makes the call containing `matching` **replace** the target — the scripted stand-in
        /// for a wrapped `.opendump`, an alias, or a breakpoint command run at a hit, none of
        /// which the command scan can read. A real `.opendump` only adds a target and the `g`
        /// after it makes that one current (`FOLLOWUPS.md` item 105); scripting the replacement on
        /// the `.opendump` itself folds the two steps into one. That moves which step the report
        /// names, and the batch reads `replaced` after every step whichever one it is.
        ///
        /// A successful call, like [`Self::ends_the_target_on`] and for the same reason: the step
        /// did what it was asked, so nothing in its result stops the batch. That is the whole
        /// difficulty — a replacement is invisible in every value a step returns.
        fn replaces_the_target_on(mut self, matching: &str) -> Self {
            self.replaces_target_on = Some(matching.to_string());
            self
        }

        /// Makes the engine **stop saying what it holds** from the call containing `matching`
        /// onward — a `has_target` that errors rather than answering, which on a real engine is
        /// a failed `GetExecutionStatus` and so an engine in trouble.
        ///
        /// Distinct from [`Self::replaces_the_target_on`] because the executor must treat it
        /// distinctly: nothing has been identified, so the report may claim nothing, and the
        /// cleanup is withheld all the same.
        fn stops_saying_what_it_holds_on(mut self, matching: &str) -> Self {
            self.stops_saying_on = Some(matching.to_string());
            self
        }

        /// Makes the identity probe panic, which is what a dbgscope `.expect` inside one of its
        /// four engine queries would do.
        fn panics_in_the_identity_probe(mut self) -> Self {
            self.panic_on_the_probe = true;
            self
        }

        /// A break that lands in the gap *between* calls: the host knows, but no call carries it.
        /// The narrow case `Debuggee::interrupted` still exists for, now that a break during a call
        /// travels back on the call.
        fn interrupted_between_calls(mut self, calls: usize) -> Self {
            self.interrupt_after = Some(calls);
            self
        }

        /// As [`Self::on`], and the call advances the clock by `costs`.
        fn slow(mut self, matching: &str, result: Result<&str, &str>, costs: Duration) -> Self {
            self.answers.push((
                matching.to_string(),
                Answer {
                    result: result.map(str::to_string).map_err(Failed::from),
                    costs,
                },
            ));
            self
        }

        fn answer(&mut self, call: &str) -> Result<String, Failed> {
            self.calls.push(call.to_string());
            if self.panic_on.iter().any(|m| call.contains(m.as_str())) {
                panic!("{PANIC}");
            }
            let found = self
                .answers
                .iter()
                .find(|(matching, _)| call.contains(matching.as_str()));
            match found {
                Some((_, answer)) => {
                    let (result, costs) = (answer.result.clone(), answer.costs);
                    self.clock += costs;
                    result
                }
                // An unscripted call is a test bug, and a silent empty answer would hide it.
                None => panic!(
                    "the script has no answer for `{call}`; calls so far: {:?}",
                    self.calls
                ),
            }
        }

        /// [`Self::answer`], as the call a *step* makes — carrying whether the break reached this
        /// call, which is how a real engine reports it.
        fn answer_run(&mut self, call: &str) -> Result<Ran, Failed> {
            // Before the `?` below, so a call scripted to *fail* can still have ended the target.
            if self
                .ends_target_on
                .as_deref()
                .is_some_and(|matching| call.contains(matching))
            {
                self.target_ended = true;
            }
            // Before the `?` for the same reason, and it is the sharper case here: a wrapped
            // `.opendump` and a `g` inside one command list can leave the engine on the new target
            // and still report an error from a later segment — measured on dbgeng 10.0.29617.1000
            // (`FOLLOWUPS.md` item 105), where `.if (1) { .opendump … }; g; zzzz` answered
            // `0x80040205` with the second dump current.
            if self
                .replaces_target_on
                .as_deref()
                .is_some_and(|matching| call.contains(matching))
            {
                self.replaced = true;
            }
            if self
                .stops_saying_on
                .as_deref()
                .is_some_and(|matching| call.contains(matching))
            {
                self.silent = true;
            }
            let output = self.answer(call)?;
            let interrupted = self
                .cut_short_after
                .is_some_and(|after| self.calls.len() >= after);
            let target_gone = self.target_ended;
            Ok(Ran {
                output,
                interrupted,
                target_gone,
            })
        }

        fn ran(&self, matching: &str) -> bool {
            self.calls.iter().any(|c| c.contains(matching))
        }
    }

    impl Debuggee for Script {
        fn command(&mut self, command: &str, _budget_ms: u32) -> Result<Ran, Failed> {
            self.answer_run(command)
        }
        fn resume(&mut self, command: &str, _timeout_ms: u32) -> Result<Ran, Failed> {
            self.answer_run(command)
        }
        fn run_to(
            &mut self,
            address: &str,
            timeout_ms: u32,
            budget_ms: u32,
        ) -> Result<Ran, Failed> {
            self.answer_run(&format!(
                "run to {address} for {timeout_ms}ms within {budget_ms}ms"
            ))
        }
        fn read_memory(&mut self, address: &str, size: u32, budget_ms: u32) -> Result<Ran, Failed> {
            // The budget is in the call text for the reason `pool`'s is: a read is bounded now
            // (dbgscope#95), and a double that swallowed what it was armed with could not tell a
            // step given the deadline from one given nothing.
            self.answer_run(&format!("read {size} at {address} within {budget_ms}ms"))
        }
        fn pool(&mut self, query: &PoolOp, budget_ms: u32) -> Result<Ran, Failed> {
            // The budget is part of the call text, not swallowed: a pool step's whole hazard is
            // taking longer than the batch can afford, so a test that could not see what the walk
            // was armed with could not tell the fix from the bug.
            self.answer_run(&format!("pool {query:?} within {budget_ms}ms"))
        }
        fn elapsed(&self) -> Duration {
            self.clock
        }
        fn abandoned(&self) -> bool {
            self.abandon_after
                .is_some_and(|after| self.calls.len() >= after)
        }
        fn interrupted(&self) -> bool {
            self.interrupt_after
                .is_some_and(|after| self.calls.len() >= after)
        }
        fn running(&mut self) -> Option<bool> {
            self.running
        }
        fn has_target(&mut self) -> Option<bool> {
            Some(!self.target_ended)
        }
        fn replaced(&mut self) -> Held {
            // The one call a host makes that is not a step, so the script panics on it by its own
            // flag rather than by matching a call's text.
            if self.panic_on_the_probe {
                panic!("{PANIC}");
            }
            // Deliberately **not** recorded in `calls`: this is the host asking its own engine
            // what it is holding, not a step's command, and the assertion that matters most here
            // is that nothing further was *sent to the debugger* after a replacement.
            //
            // The silence is answered first, for the reason the real host answers it first: a
            // `has_target` that will not answer is read before any fingerprint, so an engine
            // that has stopped saying cannot also be reporting a replacement.
            if self.silent {
                return Held::Uncertain(SILENT.to_string());
            }
            // `Same` once the target has gone, which is the rule the real host follows
            // (`worker::replacement`): a target that is not there has not been replaced.
            match self.replaced && !self.target_ended {
                true => Held::Replaced(REPLACED.to_string()),
                false => Held::Same,
            }
        }
        fn sealing(&mut self, why: Sealed) -> bool {
            // A real host seals the job against further breaks here; the script only records that
            // it was told and which reason it was given, which is what the executor owes it —
            // and answers the same question it does, from the same state, in one call.
            self.sealed = Some(why);
            self.interrupt_after
                .is_some_and(|after| self.calls.len() >= after)
        }
    }

    /// `? @$ip` answers, so every batch below can reach the state probe.
    fn stopped() -> Script {
        Script::new().on("? @$ip", Ok("Evaluate expression: 1 = fffff803`1a2b3c4d"))
    }

    fn step(action: StepAction) -> BatchStep {
        BatchStep {
            name: None,
            action,
            expect: Vec::new(),
            capture: None,
            extra: BTreeMap::new(),
        }
    }

    fn cmd(command: &str) -> BatchStep {
        step(StepAction::Command {
            command: command.to_string(),
        })
    }

    fn op(steps: Vec<BatchStep>, always: Vec<BatchStep>) -> BatchOp {
        BatchOp {
            steps,
            always,
            budget_ms: 60_000,
            patience_ms: 60_000,
        }
    }

    const BUDGET: Duration = Duration::from_secs(60);

    /// What `? (…)` prints for a value of 1.
    const EVAL_ONE: &str = "Evaluate expression: 1 = 00000000`00000001";

    // ---- the four paths the issue asks for --------------------------------

    /// A step that **ends the target** stops the batch, and the report says so rather than
    /// calling it committed.
    ///
    /// Issue [#242](https://github.com/glslang/windbg-mcp/issues/242), one layer up from where it
    /// was reported. Once a resume whose process runs to completion returns `Ok` — which it must,
    /// since running a program to its end is what a resume is for — nothing in the step's *result*
    /// stops the batch: it would run every later step against a session with nothing to run them
    /// on, and a batch whose last step ended the target would report `COMMITTED` with its
    /// mutations no longer standing in anything and its rollback unable to execute.
    ///
    /// Asserted through the whole chain, because each link was separately capable of dropping it:
    /// the outcome, the steps that were not attempted, `committed` being false, and `after`
    /// naming the step. `ENDED` rather than `DETACHED` — a detached process is still running and
    /// can be attached to again, and on a live kernel that is a machine that is up against one
    /// that is not.
    #[test]
    fn a_step_that_ends_the_target_stops_the_batch_rather_than_committing() {
        let mut d = stopped()
            .on("bp nt!Foo", Ok(""))
            .on("g", Ok("the process exited"))
            .on("lm", Ok("modules"))
            .on("bc *", Ok(""))
            .ends_the_target_on("g");

        let report = run(
            &mut d,
            &op(
                vec![
                    cmd("bp nt!Foo"),
                    step(StepAction::Resume {
                        command: "g".to_string(),
                        timeout_ms: None,
                    }),
                    cmd("lm"),
                ],
                vec![cmd("bc *")],
            ),
            BUDGET,
        );

        assert_eq!(
            report.outcome,
            BatchOutcome::TargetGone { at: 2 },
            "a resume that ended the target must stop the batch and name the step: {report:?}"
        );
        assert!(
            !report.committed(),
            "a batch whose target went away has nothing left for its changes to stand in"
        );
        assert!(
            matches!(report.steps[2].result, StepResult::Skipped(_)),
            "the step after the ending must not be attempted: {:?}",
            report.steps[2].result
        );
        assert!(
            report.steps[1].target_gone,
            "the ending travels on the step, so every reader has it: {:?}",
            report.steps[1]
        );
        assert_eq!(
            report.after,
            SessionAfter::Ended {
                by: "`g`".to_string()
            },
            "the session state must name the ending, not report it as uncertain"
        );
        // The rollback is still attempted rather than skipped, which is the fail-safe direction:
        // if the ending were misread, cleanup that could have run would otherwise be dropped.
        assert!(d.ran("bc *"), "the `always` block must still be attempted");

        let text = render(&report);
        assert!(text.contains("TARGET GONE at step 2"), "{text}");
        assert!(text.contains("ENDED by `g`"), "{text}");
    }

    /// A `.detach` keeps saying **detached**, not ended, though both now report the same terminal
    /// fact to the batch.
    ///
    /// The two are not the same news: a detached process is still running somewhere and can be
    /// attached to again.
    #[test]
    fn a_detach_is_still_reported_as_a_detach_rather_than_an_ending() {
        let mut d = stopped()
            .on(".detach", Ok("Detached"))
            .ends_the_target_on(".detach");

        let report = run(&mut d, &op(vec![cmd(".detach")], vec![]), BUDGET);
        assert_eq!(
            report.after,
            SessionAfter::Detached {
                by: "`.detach`".to_string()
            },
            "a released target is detached, not ended: {report:?}"
        );
    }

    /// A step that **replaces** the target stops the batch and the rollback is **not run** —
    /// which is the opposite of what every other path here does, and deliberately.
    ///
    /// `FOLLOWUPS.md` item 102, reached independently by Codex on
    /// [#389](https://github.com/glslang/windbg-mcp/pull/389). Item 81's fingerprint retires the
    /// *handle* when an op ends holding a different target; what it does not do is stop a batch
    /// that is already running, and the sharper half is the `always` block. A replaced target
    /// accepts a restore. So the cleanup would write the saved byte back at an address that means
    /// something else in whatever the engine now holds — on a live kernel, into another machine.
    /// Nothing upstream catches it: `validate` says nothing about command text, and
    /// `retires_handle` reads the first token of each segment, which a `.if` wrapper does not
    /// present.
    ///
    /// Asserted through the whole chain, because each link was separately capable of letting the
    /// cleanup through: the outcome, the steps not attempted, the `always` steps skipped rather
    /// than run, the disposition that says so, and — the one that pins the *safety* claim rather
    /// than the reporting — that no further call reached the debugger at all.
    #[test]
    fn a_step_that_replaces_the_target_stops_the_batch_and_drops_the_rollback() {
        let swap = r".if (1) { .opendump C:\other.dmp }";
        let mut d = stopped()
            .on("eq hevd!Guard 0", Ok(""))
            .on(".opendump", Ok("Loading Dump File"))
            .on("lm", Ok("modules"))
            .on("eq hevd!Guard 0x1", Ok(""))
            .on("bc *", Ok(""))
            .replaces_the_target_on(".opendump");

        let report = run(
            &mut d,
            &op(
                vec![cmd("eq hevd!Guard 0"), cmd(swap), cmd("lm")],
                vec![cmd("eq hevd!Guard 0x1"), cmd("bc *")],
            ),
            BUDGET,
        );

        assert_eq!(
            report.outcome,
            BatchOutcome::TargetReplaced { at: 2 },
            "the step that swapped the target must stop the batch and be named: {report:?}"
        );
        assert!(!report.committed());
        assert!(
            matches!(report.steps[2].result, StepResult::Skipped(_)),
            "the step after the swap must not be attempted: {:?}",
            report.steps[2].result
        );
        assert!(!d.ran("lm"), "and must not have reached the debugger");

        // The half this item is actually about.
        assert_eq!(
            report.rollback(),
            Rollback::NotAttempted,
            "cleanup was withheld on purpose, which is not the same news as cleanup that failed"
        );
        assert!(
            !report.rollback_complete(),
            "nothing was put back, so the predicate every caller branches on must say so"
        );
        assert!(
            report.always.iter().all(|s| matches!(
                &s.result,
                StepResult::Skipped(why) if why.contains("was not attempted")
            )),
            "every cleanup step says it was withheld, and why: {:?}",
            report.always
        );
        assert!(
            report.always[0]
                .result
                .detail()
                .is_some_and(|why| why.contains("replaced")),
            "the reason travels with the step that would have run: {:?}",
            report.always[0]
        );
        assert!(
            !d.ran("eq hevd!Guard 0x1") && !d.ran("bc *"),
            "no cleanup may reach the replacement: {:?}",
            d.calls
        );

        // Nothing further is asked of the engine at all — the state probe included, since
        // `? @$ip` would answer about the *replacement* and be reported as this session's state.
        assert!(
            !d.ran("? @$ip"),
            "the probe must not be sent: {:?}",
            d.calls
        );
        assert_eq!(
            d.sealed,
            Some(Sealed::TargetLost),
            "the job is still sealed, and for the other reason: nothing further runs, but a break \
             from here would reach the engine — which is holding somebody else's target"
        );
        assert_eq!(
            report.after,
            SessionAfter::Detached {
                by: format!("`{swap}`"),
            },
            "the session state names the step that took the target: {report:?}"
        );

        let text = render(&report);
        assert!(text.contains("TARGET REPLACED at step 2"), "{text}");
        assert!(text.contains("rollback: NOT ATTEMPTED"), "{text}");
        assert!(
            text.contains("a different dump or trace file"),
            "the host's own sentence reaches the report: {text}"
        );
    }

    /// The replacement is caught when the **last** step makes it, which is the only placement
    /// that matters and the one a between-steps check alone would miss.
    ///
    /// Mutation-verified against exactly that. Moving the check to the top of the loop, beside
    /// `abandoned` and `interrupted`, fails **both** replacement tests and fails them differently,
    /// which is the useful part: this one comes back `Committed` with its restore written into the
    /// new target — there being no later step for a top-of-loop check to catch it at — while the
    /// test above stops the batch at the wrong step, naming `lm` as what took the target and
    /// reporting `TargetReplaced { at: 3 }`. Two failures, one saying the guard does not hold and
    /// one saying it misattributes. That is also the shape the item describes: a batch whose
    /// second act is its rollback.
    #[test]
    fn a_replacement_made_by_the_last_step_still_drops_the_rollback() {
        let mut d = stopped()
            .on("eq hevd!Guard 0", Ok(""))
            .on(".opendump", Ok("Loading Dump File"))
            .on("eq hevd!Guard 0x1", Ok(""))
            .replaces_the_target_on(".opendump");

        let report = run(
            &mut d,
            &op(
                vec![
                    cmd("eq hevd!Guard 0"),
                    cmd(r".foreach (x { .echo 1 }) { .opendump C:\other.dmp }"),
                ],
                vec![cmd("eq hevd!Guard 0x1")],
            ),
            BUDGET,
        );

        assert_eq!(report.outcome, BatchOutcome::TargetReplaced { at: 2 });
        assert!(
            !d.ran("eq hevd!Guard 0x1"),
            "the restore must not be written into the new target: {:?}",
            d.calls
        );
        assert_eq!(report.rollback(), Rollback::NotAttempted);
    }

    /// A **cleanup** step can replace the target too, and the cleanup behind it stops there.
    ///
    /// The same hazard one block later, and it is not the same news: the steps themselves ran and
    /// committed, so the outcome stays `Committed` and it is the rollback that is short. That
    /// makes it `Incomplete` rather than `NotAttempted` — part of it ran — which is the
    /// distinction the disposition exists to carry.
    #[test]
    fn a_cleanup_step_that_replaces_the_target_stops_the_rest_of_the_cleanup() {
        let mut d = stopped()
            .on("eq hevd!Guard 0", Ok(""))
            .on("bc *", Ok(""))
            .on(".opendump", Ok("Loading Dump File"))
            .on("eq hevd!Guard 0x1", Ok(""))
            .replaces_the_target_on(".opendump");

        let report = run(
            &mut d,
            &op(
                vec![cmd("eq hevd!Guard 0")],
                vec![
                    cmd("bc *"),
                    cmd(r".if (1) { .opendump C:\other.dmp }"),
                    cmd("eq hevd!Guard 0x1"),
                ],
            ),
            BUDGET,
        );

        assert_eq!(
            report.outcome,
            BatchOutcome::Committed,
            "a cleanup step says nothing about whether the steps committed: {report:?}"
        );
        assert!(d.ran("bc *"), "the cleanup before it ran");
        assert!(
            !d.ran("eq hevd!Guard 0x1"),
            "the cleanup after it must not reach the replacement: {:?}",
            d.calls
        );
        assert_eq!(
            report.rollback(),
            Rollback::Incomplete,
            "part of the block ran, so this is a rollback that is short rather than one withheld"
        );
        assert_eq!(
            report.after,
            SessionAfter::Detached {
                by: r"`.if (1) { .opendump C:\other.dmp }`".to_string(),
            },
            "and the session state names the cleanup step that did it: {report:?}"
        );
    }

    /// A target that merely **went away** still gets its rollback attempted — the fail-safe
    /// direction, and the line between the two paths.
    ///
    /// Stated as its own test because the distinction is what makes dropping the cleanup above
    /// defensible rather than lossy: an engine holding nothing *refuses* every restore, so
    /// attempting them costs a failure report, while an engine holding something else *accepts*
    /// them. Mutation-verified by making the host answer a replacement for a gone target, which
    /// this fake refuses to do for the reason `worker::replacement` gives.
    #[test]
    fn a_target_that_has_gone_is_not_a_replacement_and_keeps_its_rollback() {
        let mut d = stopped()
            .on("g", Ok("the process exited"))
            .on("bc *", Err("No active debuggee"))
            .ends_the_target_on("g")
            // Both at once, which is the case the rule is about: the engine answers `has_target`
            // no, so nothing may be concluded about *what* it holds.
            .replaces_the_target_on("g");

        let report = run(
            &mut d,
            &op(
                vec![step(StepAction::Resume {
                    command: "g".to_string(),
                    timeout_ms: None,
                })],
                vec![cmd("bc *")],
            ),
            BUDGET,
        );

        assert_eq!(report.outcome, BatchOutcome::TargetGone { at: 1 });
        assert!(
            d.ran("bc *"),
            "the cleanup is still attempted: {:?}",
            d.calls
        );
        assert_eq!(
            report.rollback(),
            Rollback::Incomplete,
            "and its refusal is reported as a rollback that did not finish: {report:?}"
        );
    }

    /// An engine that **stops saying** what it holds withholds the rollback too, and the report
    /// does not claim a replacement it cannot see.
    ///
    /// Raised by Codex on [#392](https://github.com/glslang/windbg-mcp/pull/392) against the
    /// first version of this: `has_target` failing read back as `None`, which the executor could
    /// not tell from "nothing has changed", so a step that swapped the target while the engine
    /// went quiet would have had its cleanup run against the replacement anyway. The costs are
    /// not symmetric — a withheld restore is reported and a misdirected one is silent — so the
    /// unreadable reading withholds, and says so as a *reading it did not get* rather than as a
    /// target it lost.
    ///
    /// The handle half of the same mechanism decides the other way on the same value
    /// (`worker::replacement_now` retires nothing on an engine that will not answer), which is
    /// the price difference rather than an inconsistency: one costs a re-open, the other costs a
    /// write.
    #[test]
    fn an_engine_that_stops_saying_what_it_holds_also_withholds_the_rollback() {
        let mut d = stopped()
            .on("eq hevd!Guard 0", Ok(""))
            .on("db hevd!Guard", Ok("fffff803`1a2b3c4d  00"))
            .on("lm", Ok("modules"))
            .on("eq hevd!Guard 0x1", Ok(""))
            .stops_saying_what_it_holds_on("db hevd!Guard");

        let report = run(
            &mut d,
            &op(
                vec![cmd("eq hevd!Guard 0"), cmd("db hevd!Guard"), cmd("lm")],
                vec![cmd("eq hevd!Guard 0x1")],
            ),
            BUDGET,
        );

        assert_eq!(
            report.outcome,
            BatchOutcome::TargetUncertain { at: 2 },
            "an unreadable engine stops the batch, and is not reported as a replacement: \
             {report:?}"
        );
        assert_eq!(report.rollback(), Rollback::NotAttempted);
        assert!(
            !d.ran("eq hevd!Guard 0x1"),
            "the restore must not be aimed at a target nothing has identified: {:?}",
            d.calls
        );
        assert!(
            !d.ran("? @$ip"),
            "nor may the probe be asked: {:?}",
            d.calls
        );
        assert_eq!(
            d.sealed,
            Some(Sealed::TargetLost),
            "and the job is sealed for that reason rather than for a rollback it will not run"
        );
        assert!(
            matches!(&report.after, SessionAfter::Uncertain { why }
                if why.contains("could no longer certify") && why.contains("would not say")),
            "the session state reports not knowing rather than guessing, and carries the host's \
             own reason: {:?}",
            report.after
        );
        assert!(
            report.always[0]
                .result
                .detail()
                .is_some_and(|why| why.contains("would not say")),
            "and the withheld cleanup carries which of the reasons it was: {:?}",
            report.always[0]
        );

        let text = render(&report);
        assert!(text.contains("TARGET UNCERTAIN at step 2"), "{text}");
        assert!(text.contains("rollback: NOT ATTEMPTED"), "{text}");
        // The headline names the other outcome to say what this one is *not*, so the check is on
        // the verdict rather than on the word.
        let headline = text.lines().next().unwrap_or_default();
        assert!(
            !headline.starts_with("BATCH: TARGET REPLACED"),
            "nothing may claim a replacement here: {headline}"
        );
        // **And it may claim nothing either way about the handle**, which is the second thing
        // Codex found in this sentence ([#392](https://github.com/glslang/windbg-mcp/pull/392),
        // after the merge): `server::debug_batch` reads `retires_handle` over *every* step
        // including `always` and marks the whole call retiring, and the supervisor's pump retires
        // the session before the worker starts — so a batch that stops at step 2 with a
        // `.opendump` waiting at step 4 has a retired handle and an unreached command. This
        // report is written in the worker, which cannot see that, so the fix is to stop claiming
        // and to name what can answer.
        assert!(
            !text.contains("DETACHED/REPLACED") && !text.contains("handle is not"),
            "the report may neither say this session is finished nor promise it is not: {text}"
        );
        assert!(
            text.contains("`session_status`"),
            "and must send the caller to the one thing that answers it: {text}"
        );
    }

    /// With no `always` block there is no cleanup to have withheld, and the headline must not say
    /// there was.
    ///
    /// Raised by CodeRabbit on [#392](https://github.com/glslang/windbg-mcp/pull/392): the
    /// headline said the block "was NOT RUN" and "the cleanup was dropped" while the rollback
    /// line two below it said no block was supplied — a report contradicting itself about the one
    /// thing it exists to be read for. The `TargetGone` arm had had the conditional all along.
    #[test]
    fn a_replacement_with_no_cleanup_block_does_not_claim_one_was_withheld() {
        let mut d = stopped()
            .on(".opendump", Ok("Loading Dump File"))
            .replaces_the_target_on(".opendump");

        let report = run(
            &mut d,
            &op(vec![cmd(r".if (1) { .opendump C:\other.dmp }")], vec![]),
            BUDGET,
        );

        assert_eq!(report.outcome, BatchOutcome::TargetReplaced { at: 1 });
        assert_eq!(report.rollback(), Rollback::NotSupplied);
        let text = render(&report);
        assert!(text.contains("TARGET REPLACED at step 1"), "{text}");
        assert!(
            !text.contains("NOT RUN"),
            "there was no block to not run: {text}"
        );
        assert!(
            text.contains("no `always` block was supplied"),
            "and the rollback line is the one that says so: {text}"
        );
    }

    /// The **last** cleanup step losing the target is not a rollback that completed, though every
    /// `always` step reads `Ok`.
    ///
    /// Raised by Codex on [#392](https://github.com/glslang/windbg-mcp/pull/392), against the
    /// version that asked the step list alone: with nothing left to skip, `rollback_complete`
    /// stayed true, and `server::batch_settled` turns exactly that — beside a committed steps
    /// block — into "nothing is owed", on a batch whose last restore may have landed in whatever
    /// the engine is holding now. Mutation-verified against the `during_cleanup` half of the
    /// predicate, which is the only thing standing between this report and a clean one.
    #[test]
    fn a_cleanup_step_that_loses_the_target_last_is_not_a_rollback_that_completed() {
        let mut d = stopped()
            .on("eq hevd!Guard 0", Ok(""))
            .on("eq hevd!Guard 0x1", Ok(""))
            .replaces_the_target_on("eq hevd!Guard 0x1");

        let report = run(
            &mut d,
            &op(vec![cmd("eq hevd!Guard 0")], vec![cmd("eq hevd!Guard 0x1")]),
            BUDGET,
        );

        assert_eq!(
            report.outcome,
            BatchOutcome::Committed,
            "the steps themselves ran and their assertions held: {report:?}"
        );
        assert!(
            report.always.iter().all(StepOutcome::ok),
            "and every cleanup step reports Ok, which is the trap: {:?}",
            report.always
        );
        assert!(
            !report.rollback_complete(),
            "but the batch cannot certify where the last restore landed, and this predicate is \
             what `server::batch_settled` turns into \"nothing is owed\": {report:?}"
        );
        assert_eq!(report.rollback(), Rollback::Incomplete);

        let text = render(&report);
        assert!(
            text.contains(
                "all 1 `always` step(s) ran, but the debug target stopped being \
                           identifiable"
            ),
            "and the line says so rather than counting zero failures: {text}"
        );
        assert!(
            !text.contains("0 of 1"),
            "a count of nought would send a reader looking for a step that does not exist: {text}"
        );
    }

    /// A panic **inside the identity probe** must not take the rollback with it.
    ///
    /// Raised by Codex on [#392](https://github.com/glslang/windbg-mcp/pull/392): the probe was
    /// the one call into the host on this path outside `guarded`, and several dbgscope methods use
    /// `.expect` — so an unwind would pass through the whole executor to the worker's op-level
    /// guard, taking the `always` block *and* the seal with it. That is the rollback loss
    /// `guarded` exists to prevent, arriving through the check added to prevent a worse one.
    ///
    /// The cleanup is withheld rather than run, which is the same reading the unreadable case
    /// gets and for the same reason: a probe that crashed has said nothing about what the engine
    /// is holding. What the test pins is that the batch **reported** rather than vanished.
    #[test]
    fn a_panic_in_the_identity_probe_does_not_take_the_batch_with_it() {
        let mut d = stopped()
            .on("eq hevd!Guard 0", Ok(""))
            .on("eq hevd!Guard 0x1", Ok(""))
            .panics_in_the_identity_probe();

        let report = run(
            &mut d,
            &op(vec![cmd("eq hevd!Guard 0")], vec![cmd("eq hevd!Guard 0x1")]),
            BUDGET,
        );

        assert_eq!(
            report.outcome,
            BatchOutcome::TargetUncertain { at: 1 },
            "a probe that panicked knows nothing, which is exactly `Unknown`: {report:?}"
        );
        assert_eq!(report.rollback(), Rollback::NotAttempted);
        assert_eq!(
            d.sealed,
            Some(Sealed::TargetLost),
            "and the job is still sealed, which an unwind would have skipped"
        );
        assert!(
            report.always[0]
                .result
                .detail()
                .is_some_and(|why| why.contains(PANIC)),
            "the panic's own message reaches the report: {:?}",
            report.always[0]
        );
    }

    /// An `eval` expectation is **not** sent to a target the step just replaced.
    ///
    /// The sixth and last of a run of review rounds on one question — *how soon does the batch
    /// find out* — and the one that fixes where the probe belongs rather than moving it: after
    /// the action, before this step's own assertions. `Check::Eval` is engine calls, so a probe
    /// after them evaluates `? (…)` against the replacement and reports the answer as this step's
    /// verdict, about a target the caller never named; and it leaves the interrupt window open
    /// across those calls, where the seal is what closes it.
    ///
    /// What is left after this is inside one engine call, which nothing in this process can
    /// observe. That is the bound rather than the next round's finding.
    #[test]
    fn an_assertion_is_not_evaluated_against_the_target_its_step_replaced() {
        let mut d = stopped()
            .on(".opendump", Ok("Loading Dump File"))
            .on("? (", Ok(EVAL_ONE))
            .replaces_the_target_on(".opendump");

        let mut swap = cmd(r".if (1) { .opendump C:\other.dmp }");
        swap.expect = vec![Check::Eval {
            expr: "poi(hevd!Guard)".to_string(),
            equals: "1".to_string(),
        }];

        let report = run(&mut d, &op(vec![swap], vec![]), BUDGET);

        assert!(
            !d.ran("? ("),
            "the assertion must not be answered by the replacement: {:?}",
            d.calls
        );
        assert!(
            matches!(&report.steps[0].result, StepResult::Failed(why)
                if why.contains("changed while this step was running")),
            "and the step says why it could not be checked rather than reporting a verdict it \
             did not reach: {:?}",
            report.steps[0].result
        );
        assert_eq!(report.outcome, BatchOutcome::TargetReplaced { at: 1 });
        assert_eq!(
            d.sealed,
            Some(Sealed::TargetLost),
            "and the job is sealed from the moment the action returned, not after the checks"
        );
    }

    /// A break that lands **after the last step's action** is still reported, though it stopped
    /// nothing.
    ///
    /// Raised by Codex on [#392](https://github.com/glslang/windbg-mcp/pull/392) against a window
    /// this change widened: the identity probe is engine calls, `Ran::interrupted` is sampled
    /// before them, and a one-step batch has no next iteration to consult `Debuggee::interrupted`
    /// at. The break was then drained by the rollback's seal and the report read `committed` —
    /// while the worker, releasing the job, appended a sentence saying the operation was
    /// interrupted before completion. Two channels of one reply contradicting each other is the
    /// defect; the target is fine either way.
    ///
    /// The cleanup still runs, which is what separates this from every other way a batch stops:
    /// nothing is wrong with the session, and the batch had already finished its work.
    #[test]
    fn a_break_that_lands_after_the_last_step_is_still_reported() {
        let mut d = stopped()
            .on("eq hevd!Guard 0", Ok(""))
            .on("eq hevd!Guard 0x1", Ok(""))
            // One call answered — the step's action — and the break lands after it, which for a
            // one-step batch is after everything.
            .interrupted_between_calls(1);

        let report = run(
            &mut d,
            &op(vec![cmd("eq hevd!Guard 0")], vec![cmd("eq hevd!Guard 0x1")]),
            BUDGET,
        );

        assert_eq!(
            report.outcome,
            BatchOutcome::Interrupted { at: 1 },
            "the verdict has to agree with the reply the worker appends: {report:?}"
        );
        assert!(
            report.steps[0].ok() && !report.steps[0].cut_short,
            "and the step itself was not cut short — it had finished: {:?}",
            report.steps[0]
        );
        assert!(
            d.ran("eq hevd!Guard 0x1"),
            "the cleanup still runs: {:?}",
            d.calls
        );
        assert_eq!(report.rollback(), Rollback::Complete);

        let text = render(&report);
        assert!(
            text.contains("had already finished when the break landed"),
            "and the rendering offers that as one of the three things the step list may show: \
             {text}"
        );
    }

    /// A cleanup step that **could not run** must not be reported as the thing that took the
    /// target: the resume that ended it did, and it came first.
    ///
    /// `changes` is recorded whether or not a step succeeded — deliberately, since a command that
    /// errors may already have written — so it cannot be the tie-break on its own. Scanning for a
    /// release before scanning for an ending read this `.detach`, which the engine refused, as the
    /// cause of an ending that had already happened two steps earlier.
    #[test]
    fn a_failed_cleanup_does_not_take_credit_for_an_ending_that_came_first() {
        let mut d = stopped()
            .on("g", Ok("the process exited"))
            .on(".detach", Err("No active debuggee"))
            .ends_the_target_on("g");

        let report = run(
            &mut d,
            &op(
                vec![step(StepAction::Resume {
                    command: "g".to_string(),
                    timeout_ms: None,
                })],
                vec![cmd(".detach")],
            ),
            BUDGET,
        );
        assert_eq!(
            report.after,
            SessionAfter::Ended {
                by: "`g`".to_string()
            },
            "the resume ended the target; the refused `.detach` did nothing: {report:?}"
        );
    }

    /// A step that ends the target does not then have its assertions checked against an engine
    /// that has none.
    ///
    /// An `eval` check is engine calls, and a refused `? (...)` reads back as `Unmet` — a *false
    /// failed assertion* on a step whose action did exactly what it was asked. Reported as a
    /// failure with its reason rather than skipped silently, which is what the deadline case
    /// beside it does and for the same stated reason: nothing was learned about the target.
    #[test]
    fn assertions_are_not_sent_to_an_engine_whose_target_has_gone() {
        let mut d = stopped()
            .on("g", Ok("the process exited"))
            .ends_the_target_on("g");

        let mut resume = step(StepAction::Resume {
            command: "g".to_string(),
            timeout_ms: None,
        });
        resume.expect = vec![Check::Eval {
            expr: "@$ip".to_string(),
            equals: "0x1000".to_string(),
        }];

        let report = run(&mut d, &op(vec![resume], vec![]), BUDGET);
        assert!(
            !d.ran("? (@$ip)"),
            "the assertion was sent to an engine with no target: {:?}",
            d.calls
        );
        assert!(
            matches!(report.steps[0].result, StepResult::Failed(ref why) if why.contains("ended the target")),
            "the step must say why its assertions could not be checked, not report them unmet: \
             {:?}",
            report.steps[0].result
        );
        assert_eq!(
            report.outcome,
            BatchOutcome::TargetGone { at: 1 },
            "the ending outranks the unchecked assertion: {report:?}"
        );
        // And the headline must not then claim nothing failed, over the top of a step list that
        // shows this one FAILED. Both facts are true of the same step, and only one of them fits
        // in the outcome.
        let text = render(&report);
        assert!(
            !text.contains("Nothing failed"),
            "the headline contradicts its own step list: {text}"
        );
        assert!(
            text.contains("could not be checked once the target was gone"),
            "{text}"
        );
    }

    /// A command that **fails** and ends the target anyway is still an ending.
    ///
    /// `raw_command`'s own contract is that a command failing part-way may already have run an
    /// earlier segment that resumed the target — `g; bogus` is the shape — and the pump that
    /// follows is where the process exits. The step returns an error string with the ending only
    /// in appended prose, so nothing it hands back can carry it, and the engine has to be asked.
    ///
    /// The wrong answer is not merely vaguer, which is why this is pinned: unread, `probe_state`
    /// reaches its "a step resumed and did not report a stop" arm and reports the session
    /// **RUNNING** — on a session that has no target at all.
    #[test]
    fn a_command_that_fails_after_ending_the_target_is_still_an_ending() {
        let mut d = stopped()
            .on("g; bogus", Err("the debugger refused `bogus`"))
            .ends_the_target_on("g; bogus");

        let report = run(&mut d, &op(vec![cmd("g; bogus")], vec![]), BUDGET);
        assert!(
            report.steps[0].target_gone,
            "the ending has to reach the step even though the command failed: {:?}",
            report.steps[0]
        );
        assert_eq!(
            report.outcome,
            BatchOutcome::TargetGone { at: 1 },
            "a terminal ending outranks the step's own failure: {report:?}"
        );
        assert_eq!(
            report.after,
            SessionAfter::Ended {
                by: "`g; bogus`".to_string()
            },
            "the session is over, not running: {report:?}"
        );
        // And the headline must own both halves rather than claiming nothing failed.
        let text = render(&report);
        assert!(text.contains("did not itself succeed"), "{text}");
    }

    /// Exactly one step carries the ending, and it is the one that **caused** it — not every
    /// cleanup step that then ran against nothing.
    ///
    /// The `always` block is still attempted after an ending, deliberately, so each of its steps
    /// is refused by an engine with no target. Asking the engine afterwards cannot tell "it went
    /// during this step" from "it was gone before this step", so without the answer being carried
    /// forward every refused cleanup step reported itself as the ending — and a consumer looking
    /// for the step that did it found several.
    #[test]
    fn only_the_step_that_caused_the_ending_carries_it() {
        let mut d = stopped()
            .on("g", Ok("the process exited"))
            .on("bc *", Err("No active debuggee"))
            .on(".detach", Err("No active debuggee"))
            .ends_the_target_on("g");

        let report = run(
            &mut d,
            &op(
                vec![step(StepAction::Resume {
                    command: "g".to_string(),
                    timeout_ms: None,
                })],
                vec![cmd("bc *"), cmd(".detach")],
            ),
            BUDGET,
        );
        assert!(report.steps[0].target_gone, "the resume caused it");
        let claimed: Vec<&str> = report
            .steps
            .iter()
            .chain(&report.always)
            .filter(|s| s.target_gone)
            .map(|s| s.rendered.as_str())
            .collect();
        assert_eq!(
            claimed,
            ["g"],
            "only the causing step may claim the ending; the refused cleanup steps did not do it"
        );
        // And the one that did is still what the session state names.
        assert_eq!(
            report.after,
            SessionAfter::Ended {
                by: "`g`".to_string()
            },
            "{report:?}"
        );
    }

    /// The other half of the same sentence: a step that ended the target and *did* do everything
    /// asked of it still says so.
    #[test]
    fn a_clean_ending_still_says_nothing_failed() {
        let mut d = stopped()
            .on("g", Ok("the process exited"))
            .ends_the_target_on("g");

        let report = run(
            &mut d,
            &op(
                vec![step(StepAction::Resume {
                    command: "g".to_string(),
                    timeout_ms: None,
                })],
                vec![],
            ),
            BUDGET,
        );
        let text = render(&report);
        assert!(text.contains("Nothing failed"), "{text}");
    }

    /// An assertion that does not hold stops the batch *and* runs the rollback — the case a
    /// client-side loop gets right only when it is still there to notice.
    #[test]
    fn an_unmet_assertion_stops_the_batch_and_still_rolls_back() {
        let mut d = stopped()
            .on("eb fffff800", Ok(""))
            .on(
                "run to ",
                Ok("VERDICT: TIMEOUT — did not reach fffff803`00001000\n"),
            )
            .on("never", Ok(""))
            .on("eb restore", Ok(""));
        let batch = op(
            vec![
                cmd("eb fffff800`00001000 90"),
                BatchStep {
                    expect: vec![Check::Contains {
                        text: "VERDICT: HIT".to_string(),
                    }],
                    ..step(StepAction::RunTo {
                        address: "fffff803`00001000".to_string(),
                        timeout_ms: None,
                    })
                },
                cmd("never runs"),
            ],
            vec![cmd("eb restore 41")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert_eq!(report.outcome, BatchOutcome::Failed { at: 2 });
        assert!(matches!(report.steps[1].result, StepResult::Unmet(_)));
        assert!(matches!(report.steps[2].result, StepResult::Skipped(_)));
        assert!(!d.ran("never"), "a step after the failure must not run");
        assert!(d.ran("eb restore"), "the rollback must run");
        assert!(report.rollback_complete());

        let text = render(&report);
        assert!(text.contains("BATCH: FAILED at step 2 of 3"), "{text}");
        assert!(text.contains("VERDICT: HIT"), "{text}");
        assert!(text.contains("rollback: COMPLETE"), "{text}");
    }

    /// A command that fails *after* a mutation: the mutation is reported even though the batch
    /// did not commit, because it happened.
    #[test]
    fn a_command_failure_after_a_mutation_reports_both() {
        let mut d = stopped()
            .on("bp nt!NtCreateFile", Ok("breakpoint 0 set"))
            .on(
                "eb fffff800",
                Err("Memory access error at 'fffff800`00001000'"),
            )
            .on("bc *", Ok(""));
        let batch = op(
            vec![cmd("bp nt!NtCreateFile"), cmd("eb fffff800`00001000 90")],
            vec![cmd("bc *")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert_eq!(report.outcome, BatchOutcome::Failed { at: 2 });
        let text = render(&report);
        // The breakpoint landed and must be listed as a mutation, and the failed write must be
        // listed too — a write that errored may still have written.
        assert!(text.contains("[breakpoints]"), "{text}");
        assert!(text.contains("[memory]"), "{text}");
        assert!(
            text.contains("it may still have changed something"),
            "{text}"
        );
        assert!(text.contains("Memory access error"), "{text}");
    }

    /// The deadline expires mid-batch: the remaining steps are skipped, and the rollback still
    /// runs inside the reserve that was held back for it.
    #[test]
    fn an_expired_deadline_skips_the_rest_and_still_rolls_back() {
        let mut d = stopped()
            .slow(
                "g",
                Ok("Break instruction exception"),
                Duration::from_secs(45),
            )
            .on("second", Ok(""))
            .on("bc *", Ok(""));
        let batch = op(
            vec![
                step(StepAction::Resume {
                    command: "g".to_string(),
                    timeout_ms: None,
                }),
                cmd("second step"),
            ],
            vec![cmd("bc *")],
        );

        // 60s budget, 30s reserve → the steps get 30s and the first one costs 45s.
        let report = run(&mut d, &batch, BUDGET);

        assert_eq!(report.outcome, BatchOutcome::TimedOut { at: 2 });
        assert!(!d.ran("second"), "a step past the deadline must not run");
        assert!(d.ran("bc *"), "the reserve exists so this still runs");
        assert!(report.rollback_complete());
        let text = render(&report);
        assert!(text.contains("BATCH: TIMED OUT at step 2 of 2"), "{text}");
    }

    /// A teardown arriving mid-transaction: the batch stops where it is and unwinds, rather than
    /// running on to be killed with the patch still applied.
    ///
    /// This is the disconnect path. Nothing is wrong with the target or the budget — the session
    /// is simply going away — so the outcome is neither a failure nor a timeout, and the steps that
    /// did not run say which of the three it was, because the next move differs for each.
    #[test]
    fn an_abandoned_batch_stops_where_it_is_and_still_rolls_back() {
        let mut d = stopped()
            .on("eb fffff800", Ok(""))
            .on("second", Ok(""))
            .on("third", Ok(""))
            .on("eb restore", Ok(""))
            // The signal lands after the first step's command; `? @$ip` at the end is the only
            // other call, and by then the rollback has run.
            .abandoned_after(1);
        let batch = op(
            vec![
                cmd("eb fffff800`00001000 90"),
                cmd("second step"),
                cmd("third step"),
            ],
            vec![cmd("eb restore 41")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert_eq!(report.outcome, BatchOutcome::Abandoned { at: 2 });
        assert!(!d.ran("second"), "a step after the signal must not run");
        assert!(!d.ran("third"), "nor any step after that one");
        assert!(
            d.ran("eb restore"),
            "the rollback is the whole reason for stopping early"
        );
        assert!(report.rollback_complete());
        // Every skipped step says the session went away — not that something failed, and not that
        // the clock ran out, which would send a caller looking for a bug or a bigger budget.
        for step in &report.steps[1..] {
            let StepResult::Skipped(why) = &step.result else {
                panic!(
                    "step {} should have been skipped: {:?}",
                    step.position, step
                );
            };
            assert!(why.contains("torn down"), "{why}");
        }
        let text = render(&report);
        assert!(text.contains("BATCH: ABANDONED at step 2 of 3"), "{text}");
        assert!(text.contains("rollback: COMPLETE"), "{text}");
    }

    /// An `interrupt` arriving mid-transaction stops the batch and unwinds it, exactly as a teardown
    /// does — and this is the case that does **not** announce itself through a failing step.
    ///
    /// An interrupted step *succeeds*. Preserving whatever output the debugger reached is the whole
    /// point of an on-request interrupt, so `execute_command_bounded` returns `Ok` rather than the
    /// error the break provoked, and a step whose assertions still hold is indistinguishable from
    /// one that ran to completion. Without the executor being told separately, the batch would carry
    /// on applying later mutations for a caller who has asked it to stop — which is why the script
    /// here answers `Ok` to every step rather than failing the interrupted one.
    #[test]
    fn an_interrupted_batch_stops_where_it_is_and_still_rolls_back() {
        let mut d = stopped()
            .on("eb fffff800", Ok(""))
            .on("second", Ok(""))
            .on("third", Ok(""))
            .on("eb restore", Ok(""))
            // Lands after the first step's command — which still answers `Ok`, as a real
            // interrupted command does.
            .interrupted_after(1);
        let batch = op(
            vec![
                cmd("eb fffff800`00001000 90"),
                cmd("second step"),
                cmd("third step"),
            ],
            vec![cmd("eb restore 41")],
        );

        let report = run(&mut d, &batch, BUDGET);

        // Step 1, not 2: the break reached that step, and the step is what reports it. Before the
        // fact travelled with the value it could only be inferred *between* steps, so it was
        // attributed to the step that never started.
        assert_eq!(report.outcome, BatchOutcome::Interrupted { at: 1 });
        assert!(
            !d.ran("second"),
            "a mutation after the interrupt must not run — this is the whole finding"
        );
        assert!(!d.ran("third"), "nor any step after that one");
        assert!(
            d.ran("eb restore"),
            "and the rollback still runs, as on every other path"
        );
        assert!(report.rollback_complete());
        // The skipped steps must not say the session was torn down: it was not, and a caller told
        // so would open a new session to resubmit against when the one they have is fine.
        for step in &report.steps[1..] {
            let StepResult::Skipped(why) = &step.result else {
                panic!(
                    "step {} should have been skipped: {:?}",
                    step.position, step
                );
            };
            assert!(why.contains("interrupted"), "{why}");
            assert!(!why.contains("torn down"), "{why}");
        }
        let text = render(&report);
        assert!(text.contains("BATCH: INTERRUPTED at step 1 of 3"), "{text}");
        assert!(text.contains("rollback: COMPLETE"), "{text}");
    }

    /// Every kind of step reports a break that reached it — not only the command-shaped ones.
    ///
    /// `run_to`, `read_memory` and the pool steps do not go through `execute_command_bounded`, so
    /// for a long time the engine had no interruption to report for any of them and the worker's
    /// own record was the only authority. They were wrapped as "finished" at the dispatch, which
    /// made a `run_to` cut short look like a target that had merely stopped somewhere else — and a
    /// pool walk is *genuinely* interruptible, since dbgscope's walker polls the same flag.
    ///
    /// A bounded read now answers for itself as well (dbgscope#95), which does not retire the
    /// worker's record: a break can land between two of its chunks, or between the read returning
    /// and the step being assembled. The step reads both, so this case still has to hold for
    /// `read_memory` with the engine saying nothing.
    #[test]
    fn a_break_is_reported_by_every_shape_of_step() {
        for (action, matching) in [
            (
                StepAction::RunTo {
                    address: "nt!NtCreateFile".to_string(),
                    timeout_ms: None,
                },
                "run to",
            ),
            (
                StepAction::ReadMemory {
                    address: "0x1000".to_string(),
                    size: 16,
                },
                "read 16",
            ),
            (
                StepAction::PoolCensus {
                    refresh: None,
                    limit: None,
                },
                "pool",
            ),
        ] {
            let mut d = stopped()
                .on(matching, Ok("whatever it had reached"))
                .on("second", Ok(""))
                .on("eb restore", Ok(""))
                .interrupted_after(1);
            let batch = op(
                vec![step(action), cmd("second step")],
                vec![cmd("eb restore 41")],
            );

            let report = run(&mut d, &batch, BUDGET);

            assert_eq!(
                report.outcome,
                BatchOutcome::Interrupted { at: 1 },
                "a `{matching}` step cut short reported {:?}",
                report.outcome
            );
            assert!(!d.ran("second"), "`{matching}`: a later mutation still ran");
            assert!(
                d.ran("eb restore"),
                "`{matching}`: the rollback did not run"
            );
        }
    }

    /// A break landing while an **assertion** is being evaluated belongs to the step too.
    ///
    /// The nastiest shape of it, which is why the assertion here *holds*: an `eval` check is two
    /// more engine calls, and a break landing in one leaves a value that may still parse and still
    /// match. Nothing fails, so nothing else in the step says anything is wrong — and on a last
    /// step, with no next iteration to notice, the batch reported `COMMITTED`.
    #[test]
    fn a_break_during_an_assertion_is_the_steps_too() {
        let mut d = stopped()
            .on("only", Ok(""))
            .on("? (1)", Ok("Evaluate expression: 1 = 00000000`00000001"))
            .on("eb restore", Ok(""))
            // Call 1 is the step's own command; the break lands on call 2, which is the first of
            // the assertion's two evaluations.
            .interrupted_after(2);
        let batch = op(
            vec![BatchStep {
                expect: vec![Check::Eval {
                    expr: "1".to_string(),
                    equals: "1".to_string(),
                }],
                ..cmd("only step")
            }],
            vec![cmd("eb restore 41")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert!(
            report.steps[0].ok(),
            "the assertion held — this is the case where nothing looks wrong: {:?}",
            report.steps[0].result
        );
        assert_eq!(
            report.outcome,
            BatchOutcome::Interrupted { at: 1 },
            "a break during the step's assertions is a break during the step"
        );
        assert!(d.ran("eb restore"));
        assert!(report.rollback_complete());
    }

    /// A break landing in the gap *between* steps still stops the batch.
    ///
    /// The narrow case [`Debuggee::interrupted`] still exists for, now that a break landing during
    /// a step travels back on the step. It is reachable on a real engine: the break is raised after
    /// a command has returned and accounted for its own interrupt state, but before the next step
    /// starts — so no step carries it, and only the host's own record has it.
    #[test]
    fn a_break_between_steps_stops_the_batch_too() {
        let mut d = stopped()
            .on("first", Ok(""))
            .on("second", Ok(""))
            .on("eb restore", Ok(""))
            .interrupted_between_calls(1);
        let batch = op(
            vec![cmd("first step"), cmd("second step")],
            vec![cmd("eb restore 41")],
        );

        let report = run(&mut d, &batch, BUDGET);

        // The step that never started, since no step was running when the break landed.
        assert_eq!(report.outcome, BatchOutcome::Interrupted { at: 2 });
        assert!(
            report.steps[0].ok(),
            "the first step ran and was not cut short"
        );
        assert!(!d.ran("second"));
        assert!(d.ran("eb restore"));
        assert!(report.rollback_complete());
    }

    /// A step whose assertion fails *because* the break truncated its output reports `INTERRUPTED`,
    /// not `FAILED`.
    ///
    /// The most likely shape of an interrupted step, and the one that sends a caller furthest
    /// wrong: an interrupt cuts the output short, so a `contains` stops holding — and the report
    /// then tells them to go and debug a step that was fine. Attributable rather than guessed,
    /// because the between-steps check runs before every step: a break outstanding when *this* one
    /// fails can only have been raised during it.
    #[test]
    fn a_step_that_failed_because_it_was_cut_short_is_not_a_failure() {
        let mut d = stopped()
            .on("first", Ok("truncated"))
            .on("eb restore", Ok(""))
            .interrupted_after(1);
        let batch = op(
            vec![
                BatchStep {
                    expect: vec![Check::Contains {
                        text: "the whole output".to_string(),
                    }],
                    ..cmd("first step")
                },
                cmd("second step"),
            ],
            vec![cmd("eb restore 41")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert_eq!(
            report.outcome,
            BatchOutcome::Interrupted { at: 1 },
            "the assertion did not hold because the break truncated the output, so the batch was \
             interrupted rather than wrong"
        );
        assert!(!d.ran("second"), "and it still stops there");
        assert!(d.ran("eb restore"));
        // The step's own entry keeps the assertion detail — reclassifying the *batch* outcome does
        // not hide which assertion did not hold.
        assert!(matches!(report.steps[0].result, StepResult::Unmet(_)));
        let text = render(&report);
        assert!(text.contains("BATCH: INTERRUPTED at step 1 of 2"), "{text}");
    }

    /// A break landing during the **last** step must not leave the batch reporting `COMMITTED`.
    ///
    /// The between-steps check cannot see this one: there is no next step to stop before, so every
    /// step has run and every assertion has held. The report would then say the transaction
    /// committed while the note beneath it said the operation was cut short — and a report that
    /// contradicts itself is worse than either reading alone. It says `INTERRUPTED` instead, in the
    /// form that admits every step ran.
    #[test]
    fn an_interrupt_during_the_last_step_is_not_a_commit() {
        let mut d = stopped()
            .on("only", Ok(""))
            .on("eb restore", Ok(""))
            // After the one and only step's command — so the loop never looks again.
            .interrupted_after(1);
        let batch = op(vec![cmd("only step")], vec![cmd("eb restore 41")]);

        let report = run(&mut d, &batch, BUDGET);

        assert_eq!(
            report.outcome,
            BatchOutcome::Interrupted { at: 1 },
            "the break reached step 1, and step 1 is what says so — no between-steps check could              have seen this one, because there is no step after it"
        );
        assert!(d.ran("eb restore"), "the rollback runs on this path too");
        assert!(report.rollback_complete());
        let text = render(&report);
        assert!(text.contains("BATCH: INTERRUPTED at step 1 of 1"), "{text}");
        // The step is not skipped — it ran and was cut short — and the report says to read the
        // step list for which of the two it was.
        assert!(!matches!(report.steps[0].result, StepResult::Skipped(_)));
    }

    /// The rollback is announced before it runs, so a host can close the job to further breaks.
    ///
    /// Without it the *first* interrupt of a batch can land on a restore — cleanup is reached on
    /// every path, including paths no interrupt was involved in — and an interrupted restore
    /// returns `Ok` with partial output, so it is recorded as a step that worked and the report
    /// says `rollback: COMPLETE` with the target still changed.
    #[test]
    fn the_rollback_is_announced_before_it_runs() {
        let mut d = stopped().on("only", Ok("")).on("eb restore", Ok(""));
        let batch = op(vec![cmd("only step")], vec![cmd("eb restore 41")]);

        run(&mut d, &batch, BUDGET);

        assert_eq!(
            d.sealed,
            Some(Sealed::Rollback),
            "the executor must tell its host that cleanup is starting, or the host cannot know \
             when to stop letting breaks through — and which of the two reasons it is, since the \
             refusal a caller reads differs"
        );
    }

    /// A teardown outranks an interrupt when both are in play: the session is going away, and that
    /// is the news the caller needs — resubmit on a *fresh* session, not on this one.
    #[test]
    fn a_teardown_outranks_an_interrupt_for_the_same_batch() {
        let mut d = stopped()
            .on("first", Ok(""))
            .on("second", Ok(""))
            .on("eb restore", Ok(""))
            .abandoned_after(1)
            .interrupted_after(1);
        let batch = op(
            vec![cmd("first step"), cmd("second step")],
            vec![cmd("eb restore 41")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert_eq!(report.outcome, BatchOutcome::Abandoned { at: 1 });
        assert!(report.rollback_complete());
    }

    /// **The bound the worker advertises to a teardown has to be one this executor keeps.**
    ///
    /// A teardown is told when the batch will be done and terminates the worker if it is not, so an
    /// under-stated bound kills a worker in the middle of the restore the teardown was waiting for.
    /// The budget alone is under-stated: it bounds what may be *started*, and everything started
    /// just inside it is still armed with the watchdog floor — the last cleanup step's action, an
    /// assertion within it, and the state probe, which runs whatever else happened.
    ///
    /// So this drives the worst case rather than asserting the arithmetic: a cleanup step that
    /// starts a hair inside the budget and overruns, with an assertion behind it, and the probe
    /// after that. What it must not exceed is `budget + OVERRUN_ALLOWANCE`.
    #[test]
    fn a_batch_finishes_inside_the_bound_its_worker_advertises() {
        let step = Duration::from_millis(u64::from(MIN_STEP_BUDGET_MS));
        // 60s budget, 30s reserve: the steps block ends at 30s, so the first step lands the clock a
        // hair inside the *cleanup* deadline, and everything after it is a floor-armed overrun.
        let mut d = stopped()
            .slow("burn", Ok(""), Duration::from_millis(59_900))
            .slow("restore", Ok(""), step)
            .slow("? (1", Ok(EVAL_ONE), step)
            .slow(
                "? @$ip",
                Ok("Evaluate expression: 1 = fffff803`1a2b3c4d"),
                step,
            );
        let batch = op(
            vec![cmd("burn the budget")],
            vec![BatchStep {
                expect: vec![Check::Eval {
                    expr: "1".to_string(),
                    equals: "1".to_string(),
                }],
                ..cmd("restore it")
            }],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert!(
            report.elapsed <= BUDGET + OVERRUN_ALLOWANCE,
            "the batch ran {:?}, past the {:?} bound its worker advertises to a teardown — which \
             would have the worker terminated mid-restore",
            report.elapsed,
            BUDGET + OVERRUN_ALLOWANCE
        );
        assert!(
            report.elapsed > BUDGET,
            "this test is only worth anything if it actually reaches past the budget"
        );
    }

    /// **An abandoned batch's rollback keeps the whole budget**, exactly like every other path. It
    /// is not shortened to fit the teardown's grace — the grace is sized from that budget instead
    /// (`worker::BatchSignal::abandon`), so shortening it here would only skip cleanup somebody was
    /// already waiting for.
    ///
    /// Both halves of this were once wrong in the same way. Holding the rollback to the reserve
    /// dropped the third step below, *and* it depended on the outcome — so a signal arriving during
    /// the batch's **last** step, where no further loop iteration exists to notice it, left the
    /// outcome `Committed` and the cleanup on a different bound from an identical signal one step
    /// earlier. The second run here is that case, and it must be indistinguishable from the first.
    #[test]
    fn an_abandoned_rollback_keeps_the_budget_every_other_path_gets() {
        // Cleanup steps costing 20s each against a 60s budget: three of them fit, where the
        // reserve (30s) would have seated two.
        let scripted = || {
            stopped()
                .on("first", Ok(""))
                .slow("restore", Ok(""), Duration::from_secs(20))
                .slow("clear", Ok(""), Duration::from_secs(20))
                .slow("bc *", Ok(""), Duration::from_secs(20))
        };
        let cleanup = || vec![cmd("restore it"), cmd("clear it"), cmd("bc *")];

        // Signalled mid-batch: the outcome is `Abandoned`, and the rollback still runs whole.
        let mut midway = scripted().abandoned_after(1);
        let stopped_early = run(
            &mut midway,
            &op(vec![cmd("first step"), cmd("never runs")], cleanup()),
            BUDGET,
        );
        assert_eq!(stopped_early.outcome, BatchOutcome::Abandoned { at: 2 });
        assert!(
            stopped_early.rollback_complete(),
            "cleanup was cut short to fit a grace that is sized from the budget anyway: {:?}",
            stopped_early.always
        );

        // Signalled during the *last* step, so `run`'s loop never sees it: the batch commits, and
        // the rollback must be bounded identically. A bound that read the outcome would differ
        // here, silently, in the case hardest to notice.
        let mut at_the_end = scripted().abandoned_after(1);
        let committed = run(
            &mut at_the_end,
            &op(vec![cmd("first step")], cleanup()),
            BUDGET,
        );
        assert_eq!(
            committed.outcome,
            BatchOutcome::Committed,
            "every step ran and every assertion held, whatever became of the session"
        );
        assert_eq!(
            committed
                .always
                .iter()
                .map(|s| s.result.tag())
                .collect::<Vec<_>>(),
            stopped_early
                .always
                .iter()
                .map(|s| s.result.tag())
                .collect::<Vec<_>>(),
            "the rollback's bound must not depend on which step the signal landed in"
        );
    }

    /// A rollback step that itself fails is reported beside the original failure, never instead
    /// of it — and the later cleanup steps still run.
    #[test]
    fn a_failed_rollback_step_neither_hides_the_failure_nor_stops_the_cleanup() {
        let mut d = stopped()
            .on("eb fffff800", Ok(""))
            .on(
                "bp nowhere!Nope",
                Err("Couldn't resolve error at 'nowhere!Nope'"),
            )
            .on("eb restore", Err("Memory access error"))
            .on("bc *", Ok(""));
        let batch = op(
            vec![cmd("eb fffff800`00001000 90"), cmd("bp nowhere!Nope")],
            vec![cmd("eb restore 41"), cmd("bc *")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert_eq!(report.outcome, BatchOutcome::Failed { at: 2 });
        assert!(!report.rollback_complete());
        assert!(
            d.ran("bc *"),
            "cleanup continues past a failed cleanup step"
        );

        let text = render(&report);
        assert!(text.contains("BATCH: FAILED at step 2 of 2"), "{text}");
        assert!(text.contains("rollback: INCOMPLETE — 1 of 2"), "{text}");
        assert!(text.contains("Couldn't resolve error"), "{text}");
    }

    /// A panic out of the debugger is the third path that would skip the rollback, and the least
    /// visible: nothing in this module raises it, and the worker's own `catch_unwind` is around
    /// the whole op, so an unwind from a step would leave `run` without ever reaching `always`.
    /// dbgscope methods do panic — that worker guard exists because several use `.expect`.
    #[test]
    fn a_panicking_step_fails_that_step_and_still_rolls_back() {
        let mut d = stopped()
            .on("eb fffff800", Ok(""))
            .panics("!analyze")
            .on("never", Ok(""))
            .on("eb restore", Ok(""));
        let batch = op(
            vec![
                cmd("eb fffff800`00001000 90"),
                cmd("!analyze -v"),
                cmd("never runs"),
            ],
            vec![cmd("eb restore 41")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert_eq!(report.outcome, BatchOutcome::Failed { at: 2 });
        assert!(d.ran("eb restore"), "the rollback must run: {:?}", d.calls);
        assert!(report.rollback_complete());
        assert!(!d.ran("never"), "the batch must stop at the panic");

        // The panic's own message has to survive into the report: "your transaction stopped" is
        // not an answer to "why".
        let text = render(&report);
        assert!(text.contains("panicked"), "{text}");
        assert!(text.contains(PANIC), "{text}");
    }

    /// A panicking *cleanup* step must not take the rest of the cleanup with it.
    #[test]
    fn a_panicking_rollback_step_does_not_stop_the_rest_of_the_cleanup() {
        let mut d = stopped()
            .on(
                "bp nowhere",
                Err("Couldn't resolve error at 'nowhere!Nope'"),
            )
            .panics("eb restore")
            .on("bc *", Ok(""));
        let report = run(
            &mut d,
            &op(
                vec![cmd("bp nowhere!Nope")],
                vec![cmd("eb restore 41"), cmd("bc *")],
            ),
            BUDGET,
        );

        assert_eq!(report.outcome, BatchOutcome::Failed { at: 1 });
        assert!(!report.rollback_complete());
        assert!(
            d.ran("bc *"),
            "cleanup continues past a panic: {:?}",
            d.calls
        );
        let text = render(&report);
        // Both survive: the original failure and the panic in the cleanup.
        assert!(text.contains("Couldn't resolve error"), "{text}");
        assert!(text.contains("panicked"), "{text}");
    }

    // ---- captures ----------------------------------------------------------

    #[test]
    fn a_capture_is_interpolated_into_a_later_step() {
        let mut d = stopped()
            .on(
                "? @rcx",
                Ok("Evaluate expression: 4096 = 00000000`00001000"),
            )
            .on("dt nt!_EPROCESS 0x1000", Ok("+0x000 Pcb"));
        let batch = op(
            vec![
                BatchStep {
                    capture: Some("obj".to_string()),
                    ..step(StepAction::Eval {
                        expr: "@rcx".to_string(),
                    })
                },
                cmd("dt nt!_EPROCESS {{obj}}"),
            ],
            vec![],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert!(report.committed(), "{}", render(&report));
        assert!(
            d.ran("dt nt!_EPROCESS 0x1000"),
            "the capture should have been substituted: {:?}",
            d.calls
        );
    }

    /// `read_memory` takes a number, not an expression — so the documented way to dump memory at
    /// `@rsp` is an `eval` step in front of it. A capture binds as `0x`-hex, which is exactly what
    /// that step accepts, so the two compose without the caller converting anything.
    #[test]
    fn a_capture_feeds_a_read_memory_step_that_takes_only_numbers() {
        let mut d = stopped()
            .on("? @rsp", Ok("Evaluate expression: 1 = ffff8001`0000f000"))
            .on(
                "read 64 at 0xffff80010000f000",
                Ok("ffff80010000f000  90 90"),
            );
        let batch = op(
            vec![
                BatchStep {
                    capture: Some("sp".to_string()),
                    ..step(StepAction::Eval {
                        expr: "@rsp".to_string(),
                    })
                },
                step(StepAction::ReadMemory {
                    address: "{{sp}}".to_string(),
                    size: 64,
                }),
            ],
            vec![],
        );

        let report = run(&mut d, &batch, BUDGET);
        assert!(report.committed(), "{}", render(&report));
        assert!(
            d.ran("read 64 at 0xffff80010000f000"),
            "the capture should have arrived as a number: {:?}",
            d.calls
        );
    }

    /// The rollback case the validator deliberately does not reject: a cleanup step that restores
    /// a value the failing run never captured. It is skipped, and says which capture was missing.
    #[test]
    fn a_rollback_that_needs_an_unbound_capture_is_skipped_with_the_reason() {
        let mut d = stopped()
            .on(
                "bp nowhere!Nope",
                Err("Couldn't resolve error at 'nowhere!Nope'"),
            )
            .on("? poi(", Ok("Evaluate expression: 1 = 00000000`00000001"))
            .on("bc *", Ok(""));
        let batch = op(
            vec![
                cmd("bp nowhere!Nope"),
                BatchStep {
                    capture: Some("orig".to_string()),
                    ..step(StepAction::Eval {
                        expr: "poi(fffff800`00001000)".to_string(),
                    })
                },
            ],
            vec![cmd("eq fffff800`00001000 {{orig}}"), cmd("bc *")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert!(matches!(report.always[0].result, StepResult::Skipped(_)));
        assert!(!report.rollback_complete());
        let text = render(&report);
        assert!(text.contains("`{{orig}}` is not bound"), "{text}");
        assert!(d.ran("bc *"), "the rest of the cleanup still runs");
    }

    #[test]
    fn an_eval_step_that_prints_no_value_fails_rather_than_binding_nothing() {
        let mut d = stopped().on("? bogus!Nope", Ok("Couldn't resolve error at 'bogus!Nope'"));
        let batch = op(
            vec![BatchStep {
                capture: Some("x".to_string()),
                ..step(StepAction::Eval {
                    expr: "bogus!Nope".to_string(),
                })
            }],
            vec![],
        );

        let report = run(&mut d, &batch, BUDGET);
        assert_eq!(report.outcome, BatchOutcome::Failed { at: 1 });
        // The engine answered and the *step* failed, so what it printed is the action's answer and
        // not a refusal — the typed half must not hand it on as the engine's reason.
        assert!(
            crate::structured::BatchStepInfo::from(&report.steps[0])
                .engine_output
                .is_none(),
            "an answer the step could not use is not the engine refusing it"
        );
    }

    /// A step the engine refuses shows what the engine printed, beside the code it refused with.
    ///
    /// `0x80040205` is the same answer for a mistyped command, an argument naming nothing and
    /// `||1s` on a system not yet loaded, so the detail line alone cannot say which happened —
    /// the engine's own line can, and it used to be dropped with the rest of the capture
    /// (`FOLLOWUPS.md` item 126). It lands in the step's output, where every other step's text
    /// is, and the detail keeps this server's account. The earlier segment's output survives too.
    #[test]
    fn a_refused_command_step_shows_what_the_engine_printed() {
        let refused = "Debug command failed: An unexpected exception was raised (0x80040205)";
        let mut d = stopped().fails_printing(
            ".echo before; zzzz",
            refused,
            ".echo before; zzzz\nbefore\nCouldn't resolve error at 'zzz'\n",
        );
        let batch = op(vec![cmd(".echo before; zzzz")], vec![]);

        let report = run(&mut d, &batch, BUDGET);
        assert_eq!(report.outcome, BatchOutcome::Failed { at: 1 });
        assert_eq!(
            report.steps[0].result,
            StepResult::Failed(refused.to_string()),
            "the detail is this server's account, without the engine's text folded in"
        );
        let text = render(&report);
        assert!(text.contains(&format!("! {refused}")), "{text}");
        assert!(text.contains("| before"), "{text}");
        assert!(
            text.contains("| Couldn't resolve error at 'zzz'"),
            "the engine's reason is not in the report: {text}"
        );

        // And the typed half carries it as the engine's, beside the server's detail.
        let typed = crate::structured::BatchStepInfo::from(&report.steps[0]);
        assert_eq!(typed.detail.as_deref(), Some(refused));
        let printed = typed
            .engine_output
            .expect("the typed step lost the engine's reason");
        assert!(
            printed.contains("Couldn't resolve error at 'zzz'"),
            "{printed}"
        );
    }

    /// An assertion whose expression the engine refuses says why, in the reason the step fails
    /// with — the same line [`a_refused_command_step_shows_what_the_engine_printed`] keeps, quoted
    /// where an assertion's verdict is written rather than shown as output.
    #[test]
    fn an_assertion_the_engine_refuses_quotes_the_engine() {
        let mut d = stopped().on("r rcx", Ok("rcx=0")).fails_printing(
            "? (nowhere!Nope)",
            "Debug command failed: An unexpected exception was raised (0x80040205)",
            "? (nowhere!Nope)\nCouldn't resolve error at 'nowhere!Nope'\n",
        );
        let batch = op(
            vec![BatchStep {
                expect: vec![Check::Eval {
                    expr: "nowhere!Nope".to_string(),
                    equals: "0x42".to_string(),
                }],
                ..cmd("r rcx")
            }],
            vec![],
        );

        let report = run(&mut d, &batch, BUDGET);
        assert_eq!(report.outcome, BatchOutcome::Failed { at: 1 });
        assert!(
            matches!(&report.steps[0].result, StepResult::Unmet(why)
                if why.contains("(0x80040205); the debugger answered:")
                    && why.contains("Couldn't resolve error at 'nowhere!Nope'")),
            "{:?}",
            report.steps[0].result
        );
    }

    // ---- assertions --------------------------------------------------------

    #[test]
    fn an_eval_check_compares_two_expressions_and_reports_both_sides() {
        let mut d = stopped()
            .on("!drvobj", Ok("Driver object (ffffb00`0000) is for:"))
            .on(
                "? (@rcx)",
                Ok("Evaluate expression: 65 = 00000000`00000041"),
            )
            .on(
                "? (0x42)",
                Ok("Evaluate expression: 66 = 00000000`00000042"),
            );
        let batch = op(
            vec![BatchStep {
                expect: vec![Check::Eval {
                    expr: "@rcx".to_string(),
                    equals: "0x42".to_string(),
                }],
                ..cmd("!drvobj \\Driver\\HEVD 7")
            }],
            vec![],
        );

        let report = run(&mut d, &batch, BUDGET);
        assert_eq!(report.outcome, BatchOutcome::Failed { at: 1 });
        let text = render(&report);
        assert!(text.contains("00000000`00000041"), "{text}");
        assert!(text.contains("00000000`00000042"), "{text}");
    }

    #[test]
    fn a_not_contains_check_fails_when_the_text_is_present() {
        let mut d = stopped().on("!analyze", Ok("PAGE_FAULT_IN_NONPAGED_AREA"));
        let batch = op(
            vec![BatchStep {
                expect: vec![Check::NotContains {
                    text: "PAGE_FAULT".to_string(),
                }],
                ..cmd("!analyze -v")
            }],
            vec![],
        );
        assert_eq!(
            run(&mut d, &batch, BUDGET).outcome,
            BatchOutcome::Failed { at: 1 }
        );
    }

    // ---- session state -----------------------------------------------------

    #[test]
    fn a_batch_that_detaches_reports_the_target_as_gone_without_probing() {
        let mut d = Script::new().on(".detach", Ok("Detached"));
        let batch = op(vec![cmd(".detach")], vec![]);

        let report = run(&mut d, &batch, BUDGET);

        assert!(matches!(report.after, SessionAfter::Detached { .. }));
        assert!(
            !d.ran("@$ip"),
            "a released target must not be probed: {:?}",
            d.calls
        );
        assert!(render(&report).contains("DETACHED/REPLACED"));
    }

    #[test]
    fn a_resume_that_never_stopped_leaves_the_session_reported_as_running() {
        let mut d = Script::new()
            .on("g", Err("the target did not stop within the timeout"))
            .on("? @$ip", Err("No runnable debuggees error"));
        let batch = op(
            vec![step(StepAction::Resume {
                command: "g".to_string(),
                timeout_ms: Some(5_000),
            })],
            vec![],
        );

        let report = run(&mut d, &batch, BUDGET);
        assert!(
            matches!(report.after, SessionAfter::Running { .. }),
            "{:?}",
            report.after
        );
        assert!(render(&report).contains("session after: RUNNING"));
    }

    /// A probe that fails with nothing in the batch to explain it must not be read as "detached".
    #[test]
    fn an_unexplained_probe_failure_is_uncertain_not_detached() {
        let mut d = Script::new()
            .on("lm", Ok("start end module"))
            .on("? @$ip", Err("No current thread"));
        let report = run(&mut d, &op(vec![cmd("lm")], vec![]), BUDGET);
        assert!(
            matches!(report.after, SessionAfter::Uncertain { .. }),
            "{:?}",
            report.after
        );
    }

    /// An engine that has been **told to run** is reported as running, however happily `? @$ip`
    /// answers.
    ///
    /// The lie this replaces was measured through the shipped server (issue #226): a
    /// `{"op": "command", "command": "g"}` step set the run state without pumping it, and the
    /// report came back `committed`, `rollback_complete: true` and `after: stopped` on a session
    /// whose every later `go` failed with `0x80040205`. `? @$ip` cannot see that state — it is
    /// one of the commands that keeps working — so nothing built on it could have caught this.
    #[test]
    fn an_engine_left_running_is_reported_running_however_well_the_pointer_reads() {
        let mut d = Script::new()
            .left_running()
            .on("g", Ok("g"))
            .on("? @$ip", Ok("Evaluate expression: 1 = fffff803`1a2b3c4d"));
        let report = run(&mut d, &op(vec![cmd("g")], vec![]), BUDGET);
        assert!(
            matches!(report.after, SessionAfter::Running { .. }),
            "a batch that left the engine running reported {:?}",
            report.after
        );
        assert!(render(&report).contains("session after: RUNNING"));
    }

    /// An engine that cannot say still falls back to the instruction pointer, rather than being
    /// reported as running on a failure to ask.
    ///
    /// The two are opposite mistakes and only one of them is loud: "running" on a stopped session
    /// tells a caller their target is moving when it is not.
    #[test]
    fn an_engine_that_cannot_say_whether_it_is_running_still_reads_the_pointer() {
        let mut d = Script::new()
            .cannot_say_whether_it_is_running()
            .on("lm", Ok("start end module"))
            .on("? @$ip", Ok("Evaluate expression: 1 = fffff803`1a2b3c4d"));
        let report = run(&mut d, &op(vec![cmd("lm")], vec![]), BUDGET);
        assert!(
            matches!(report.after, SessionAfter::Stopped { .. }),
            "{:?}",
            report.after
        );
    }

    // ---- mutation classification -------------------------------------------

    #[test]
    fn mutations_are_classified_by_the_command_that_makes_them() {
        assert_eq!(mutation("eb fffff800`1000 90").as_deref(), Some("memory"));
        assert_eq!(mutation("r rax=1").as_deref(), Some("registers"));
        assert_eq!(
            mutation("bp nt!NtCreateFile").as_deref(),
            Some("breakpoints")
        );
        assert_eq!(mutation("g").as_deref(), Some("execution"));
        assert_eq!(mutation(".detach").as_deref(), Some("the debug target"));
        // A register *read* is not a write.
        assert_eq!(mutation("r rax"), None);
        assert_eq!(mutation("dt nt!_EPROCESS"), None);
        // Every segment counts, and each kind is named once.
        assert_eq!(
            mutation("bp nt!Foo; eb fffff800`1000 90; bc 0").as_deref(),
            Some("breakpoints + memory")
        );
    }

    #[test]
    fn a_resume_always_counts_as_changing_execution() {
        assert_eq!(
            action_mutation(&StepAction::Resume {
                command: "g @$ra".to_string(),
                timeout_ms: None,
            })
            .as_deref(),
            Some("execution")
        );
        assert_eq!(
            action_mutation(&StepAction::Eval {
                expr: "@rcx".to_string()
            }),
            None
        );
    }

    // ---- pool steps ---------------------------------------------------------

    /// `@chunkt1`, the workflow verb these variants were added for: capture the pointer the target
    /// is holding, then ask the allocator what it is — inside the transaction, between a patch and
    /// its restore, which is where the CTF client had to do it and where a batch previously could
    /// not follow.
    #[test]
    fn a_captured_pointer_becomes_a_pool_question() {
        let mut d = stopped()
            .on("? @$t1", Ok("Evaluate expression: 1 = ffffc00f`6ec02f90"))
            .on(
                "pool Chunk",
                Ok("ffffc00f`6ec02f90 is 0x0 byte(s) into a 0x70-byte chunk tagged `Tgsm`"),
            );
        let batch = op(
            vec![
                BatchStep {
                    capture: Some("reclaimed".to_string()),
                    ..step(StepAction::Eval {
                        expr: "@$t1".to_string(),
                    })
                },
                step(StepAction::PoolChunk {
                    address: "{{reclaimed}}".to_string(),
                    refresh: Some(true),
                }),
            ],
            vec![],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert!(report.committed(), "{}", render(&report));
        // The capture reached the *query*, not a command line: this step never becomes text the
        // debugger parses, which is the whole reason it exists.
        assert!(
            d.ran("address: \"0xffffc00f6ec02f90\""),
            "the captured pointer must arrive as the query's address: {:?}",
            d.calls
        );
        assert!(
            d.ran("refresh: true"),
            "the step asked for a fresh walk: {:?}",
            d.calls
        );
        let text = render(&report);
        assert!(
            text.contains("pool chunk containing 0xffffc00f6ec02f90 (fresh walk)"),
            "{text}"
        );
        assert!(text.contains("tagged `Tgsm`"), "{text}");
        // A walk reads the allocator's descriptors and writes nothing, so a batch of pool queries
        // must not be reported as having changed the target.
        assert!(text.contains("mutations: none recognised"), "{text}");
    }

    /// A pool step is armed with what the *batch* has left, not with the walker's own default.
    ///
    /// The one hazard these variants introduce: a refreshed walk is every committed page over the
    /// KD wire and dbgscope bounds it at 120s, which is longer than an ordinary batch's whole
    /// budget. A step that took that default could spend the reserve the rollback lives on, and
    /// overrun the bound the worker advertises to a teardown — which is a worker terminated
    /// mid-transaction, the failure the `always` block exists to prevent, arriving through the one
    /// step that is not a command.
    #[test]
    fn a_pool_step_is_armed_with_what_the_batch_has_left() {
        let mut d = stopped()
            .slow("first", Ok(""), Duration::from_secs(25))
            .on("pool Census", Ok("3 distinct tag(s) allocated"));
        let batch = op(
            vec![
                cmd("first step"),
                step(StepAction::PoolCensus {
                    refresh: Some(true),
                    limit: None,
                }),
            ],
            vec![],
        );

        // 60s budget, 30s reserved → the steps have 30s, and the first one spends 25 of them.
        let report = run(&mut d, &batch, BUDGET);

        assert!(report.committed(), "{}", render(&report));
        assert!(
            d.ran("within 5000ms"),
            "the walk must be bounded by what the batch has left, not by the walker's default: \
             {:?}",
            d.calls
        );
        // And the defaults are the pool *tools'* defaults, because both come from the same
        // constructor: a census prints 40 rows unless asked otherwise.
        assert!(d.ran("limit: 40"), "{:?}", d.calls);
    }

    /// A read step is armed with what the *batch* has left, exactly as a pool step is.
    ///
    /// The same hazard, reached through the one step that had no bound at all until
    /// [dbgscope#95](https://github.com/glslang/dbgscope/issues/95): `read_memory` allows a
    /// megabyte in one call, which over a KD wire is seconds of transfer, and a read that outran
    /// the steps deadline spent the reserve the rollback lives on — overrunning
    /// [`OVERRUN_ALLOWANCE`] and with it the bound the worker advertises to a teardown.
    ///
    /// Asserted on the budget the step was *armed with* rather than on a clock, because a fast
    /// local read finishes inside any bound: a test that watched the elapsed time would pass with
    /// the budget dropped on the floor.
    #[test]
    fn a_read_step_is_armed_with_what_the_batch_has_left() {
        let mut d = stopped()
            .slow("first", Ok(""), Duration::from_secs(25))
            .on("read 1048576", Ok("fffff800`00000000  90 90"));
        let batch = op(
            vec![
                cmd("first step"),
                step(StepAction::ReadMemory {
                    address: "0xfffff80000000000".to_string(),
                    size: 1024 * 1024,
                }),
            ],
            vec![],
        );

        // 60s budget, 30s reserved → the steps have 30s, and the first one spends 25 of them.
        let report = run(&mut d, &batch, BUDGET);

        assert!(report.committed(), "{}", render(&report));
        assert!(
            d.ran("within 5000ms"),
            "the read must be bounded by what the batch has left; unbounded, a megabyte over a KD \
             link is the one step that can outrun the bound a teardown is waiting on: {:?}",
            d.calls
        );
    }

    /// A run step has what the *batch* has left for all it does, and not for the run alone: it looks
    /// up the other symbols of the name it was given first.
    #[test]
    fn a_run_step_is_given_what_the_batch_has_left_beside_its_own_wait() {
        let mut d = stopped()
            .slow("first", Ok(""), Duration::from_secs(25))
            .on("run to ", Ok("VERDICT: HIT"));
        let run_to = |timeout_ms| {
            step(StepAction::RunTo {
                address: "nt!NtCreateFile".to_string(),
                timeout_ms,
            })
        };
        let batch = op(
            vec![cmd("first step"), run_to(Some(2_000)), run_to(None)],
            vec![],
        );

        // 60s budget, 30s reserved → the steps have 30s, and the first one spends 25 of them.
        let report = run(&mut d, &batch, BUDGET);

        assert!(report.committed(), "{}", render(&report));
        assert!(d.ran("for 2000ms within 5000ms"), "{:?}", d.calls);
        assert!(d.ran("for 5000ms within 5000ms"), "{:?}", d.calls);
    }

    /// A `{{name}}` is resolved in a pool tag as well as in an address — no field of a step is a
    /// place where an unresolvable reference quietly becomes literal text. Here that would be four
    /// bytes the allocator index has never seen, answered as "no such tag": a wrong answer, where
    /// every other unbound reference is an error.
    #[test]
    fn an_unbound_reference_in_a_pool_step_is_refused_in_either_field() {
        for action in [
            StepAction::PoolFindTag {
                tag: "{{nope}}".to_string(),
                paged: None,
                refresh: None,
                stop_after_matches: None,
                limit: None,
            },
            StepAction::PoolChunk {
                address: "{{nope}}".to_string(),
                refresh: None,
            },
        ] {
            let why = validate(&[step(action)], &[]).unwrap_err();
            assert!(why.contains("`{{nope}}` is not bound"), "{why}");
        }
    }

    // ---- validation --------------------------------------------------------

    /// The catch-all must take *only* what the schema does not name. If serde routed a variant's
    /// own fields into it too, every well-formed step would be refused — so this pins the shape
    /// the typo check depends on.
    #[test]
    fn a_well_formed_step_leaves_nothing_in_the_catch_all() {
        for json in [
            serde_json::json!({"op": "command", "command": "lm"}),
            serde_json::json!({
                "op": "run_to", "address": "nt!Foo", "timeout_ms": 5000,
                "name": "go", "expect": [{"check": "contains", "text": "HIT"}]
            }),
            serde_json::json!({"op": "eval", "expr": "@rcx", "capture": "x"}),
            serde_json::json!({"op": "read_memory", "address": "0x1000", "size": 64}),
            serde_json::json!({"op": "resume", "command": "g"}),
            serde_json::json!({"op": "pool_chunk", "address": "0xffffc00f6ec02f90"}),
            serde_json::json!({"op": "pool_chunk", "address": "{{obj}}", "refresh": true}),
            serde_json::json!({
                "op": "pool_find_tag", "tag": "Tgsm", "paged": false, "refresh": true,
                "stop_after_matches": 1, "limit": 32
            }),
            serde_json::json!({"op": "pool_census", "refresh": true, "limit": 200}),
        ] {
            let step: BatchStep = serde_json::from_value(json.clone()).expect("valid step");
            assert!(
                step.unknown_fields().is_empty(),
                "{json} left {:?} unaccounted for",
                step.unknown_fields()
            );
        }
    }

    #[test]
    fn a_pool_match_threshold_must_be_nonzero() {
        let json = serde_json::json!({
            "op": "pool_find_tag", "tag": "Tgsm", "stop_after_matches": 0
        });
        assert!(serde_json::from_value::<BatchStep>(json).is_err());
    }

    #[test]
    fn a_pool_step_report_names_its_match_threshold() {
        let action = StepAction::PoolFindTag {
            tag: "Tgsm".into(),
            paged: Some(false),
            refresh: Some(true),
            stop_after_matches: NonZeroU32::new(2),
            limit: Some(1),
        };
        let rendered = action.rendered();
        assert!(rendered.contains("stop after 2 match(es)"), "{rendered}");
        assert!(rendered.contains("fresh walk"), "{rendered}");
    }

    /// A batch is a value that crosses a process boundary, so it has to survive its own encoding.
    ///
    /// Pinned because it did not, once: the typo-catching map is flattened, so serializing it wrote
    /// `op` and the action's fields a second time, and the worker rejected the duplicate key and
    /// discarded the request — which costs a caller their session rather than their call, because
    /// only a reply removes the supervisor's waiter. Unit tests over `run` never touch the wire, so
    /// nothing but the smoke tier saw it.
    #[test]
    fn a_batch_survives_being_encoded_for_the_worker() {
        let (steps, always) = messagemanager_sequence();
        let sent = BatchOp {
            steps,
            always,
            budget_ms: 60_000,
            patience_ms: 60_000,
        };
        let line = serde_json::to_string(&sent).expect("a batch must encode");
        let back: BatchOp = serde_json::from_str(&line).expect("and decode");

        assert_eq!(back.steps.len(), sent.steps.len());
        assert_eq!(back.always.len(), sent.always.len());
        for (before, after) in sent.steps.iter().zip(&back.steps) {
            assert_eq!(before.action.rendered(), after.action.rendered());
            assert_eq!(before.expect.len(), after.expect.len());
            assert_eq!(before.capture, after.capture);
        }
        // And what came back is still a batch this server would accept.
        validate(&back.steps, &back.always).expect("a round-tripped batch stays valid");
    }

    /// A step's output is clipped when the outcome is built, not when it is rendered, so a batch
    /// cannot accumulate every step's full text and take the worker — and its session — down with
    /// an allocation the read-size guard was supposed to bound.
    #[test]
    fn a_steps_output_is_bounded_when_it_is_recorded_not_when_it_is_printed() {
        let huge = "A".repeat(FAILED_OUTPUT_CHARS * 4);
        let mut d = stopped().on("db ", Ok(&huge));
        let report = run(
            &mut d,
            &op(vec![cmd("db fffff800`00001000 L20000")], vec![]),
            BUDGET,
        );

        let kept = report.steps[0].output.chars().count();
        assert!(
            kept <= STEP_OUTPUT_CHARS + 64,
            "a successful step kept {kept} characters of a {}-character output",
            huge.len()
        );
        // And the note says how much went missing, counted against the real output rather than
        // against an already-truncated copy of it.
        assert!(
            report.steps[0].output.contains(&format!(
                "{} more characters",
                huge.len() - STEP_OUTPUT_CHARS
            )),
            "the dropped count must be measured against the whole output: {}",
            &report.steps[0].output[report.steps[0].output.len().saturating_sub(80)..]
        );
    }

    /// The typo that fails *open*: a misspelt `expect` is a step that asserts nothing and commits.
    #[test]
    fn a_misspelt_step_field_is_refused_rather_than_ignored() {
        let step: BatchStep = serde_json::from_value(serde_json::json!({
            "op": "command",
            "command": "eb fffff800`00001000 90",
            "expects": [{"check": "contains", "text": "never seen"}]
        }))
        .expect("serde accepts it — which is the problem");
        assert_eq!(step.expect.len(), 0, "the assertions were silently dropped");

        let why = validate(&[step], &[]).unwrap_err();
        assert!(why.contains("expects"), "{why}");
        assert!(why.contains("check the spelling"), "{why}");
    }

    #[test]
    fn a_forward_capture_reference_is_refused_before_anything_runs() {
        let batch = vec![
            cmd("eb fffff800`00001000 {{later}}"),
            BatchStep {
                capture: Some("later".to_string()),
                ..step(StepAction::Eval {
                    expr: "@rcx".to_string(),
                })
            },
        ];
        let why = validate(&batch, &[]).unwrap_err();
        assert!(why.contains("`{{later}}` is not bound"), "{why}");
        assert!(why.contains("steps` step 1"), "{why}");
    }

    #[test]
    fn a_capture_on_a_non_eval_step_is_refused_with_the_alternative() {
        let batch = vec![BatchStep {
            capture: Some("out".to_string()),
            ..cmd("lm")
        }];
        let why = validate(&batch, &[]).unwrap_err();
        assert!(why.contains("only an `eval` step"), "{why}");
        assert!(why.contains("\"op\": \"eval\""), "{why}");
    }

    #[test]
    fn a_duplicate_capture_is_refused() {
        let twice = |name: &str| BatchStep {
            capture: Some(name.to_string()),
            ..step(StepAction::Eval {
                expr: "@rcx".to_string(),
            })
        };
        let why = validate(&[twice("x"), twice("x")], &[]).unwrap_err();
        assert!(why.contains("already bound"), "{why}");
    }

    /// The rollback's forward reference is the one that must be *allowed*: a cleanup step
    /// restoring what a later main step captured is the ordinary shape.
    #[test]
    fn a_rollback_may_name_a_capture_from_any_step() {
        let steps = vec![
            cmd("eb fffff800`00001000 90"),
            BatchStep {
                capture: Some("orig".to_string()),
                ..step(StepAction::Eval {
                    expr: "poi(fffff800`00001000)".to_string(),
                })
            },
        ];
        validate(&steps, &[cmd("eq fffff800`00001000 {{orig}}")]).expect("allowed");
    }

    /// …but the rule is still "an earlier step", in execution order: a cleanup step may not name a
    /// capture a *later* cleanup step binds, which could only ever be unbound when it ran.
    #[test]
    fn a_rollback_may_not_name_a_capture_from_a_later_rollback_step() {
        let always = vec![
            cmd("eq fffff800`00001000 {{late}}"),
            BatchStep {
                capture: Some("late".to_string()),
                ..step(StepAction::Eval {
                    expr: "@rcx".to_string(),
                })
            },
        ];
        let why = validate(&[cmd("lm")], &always).unwrap_err();
        assert!(why.contains("`always` step 1"), "{why}");
        assert!(why.contains("`{{late}}` is not bound"), "{why}");
    }

    #[test]
    fn a_separator_in_a_typed_operand_is_refused() {
        let why = validate(
            &[step(StepAction::Eval {
                expr: "@rcx; .detach".to_string(),
            })],
            &[],
        )
        .unwrap_err();
        assert!(why.contains("contains a `;`"), "{why}");
        // A raw command may chain — that is what it is for.
        validate(&[cmd("bp nt!Foo; g")], &[]).expect("a raw command may chain");
    }

    #[test]
    fn an_empty_batch_and_an_oversized_one_are_both_refused() {
        assert!(validate(&[], &[]).unwrap_err().contains("empty"));
        let many: Vec<BatchStep> = (0..=MAX_STEPS).map(|_| cmd("lm")).collect();
        assert!(validate(&many, &[]).unwrap_err().contains("at most"));
    }

    #[test]
    fn a_target_changing_command_in_either_block_retires_the_handle() {
        assert!(retires_handle(&[cmd(".opendump other.dmp")], &[]));
        assert!(retires_handle(&[cmd("lm")], &[cmd(".detach")]));
        assert!(!retires_handle(
            &[cmd("lm"), cmd("bp nt!Foo")],
            &[cmd("bc *")]
        ));
    }

    // ---- the sequence this tool was filed for -------------------------------

    /// The MessageManager CTF sequence, as `debug_batch` expresses it — issue #82's last
    /// acceptance criterion, discharged against the workflow itself rather than against a guess
    /// at it.
    ///
    /// Transcribed from the longest single invocation of the throwaway PowerShell client the CTF
    /// session grew (`target/mcp_batch.ps1`, 32 steps in one call), plus the rollback that client
    /// hard-coded by its final revision. Every construct the script had a verb for is here: a
    /// run-to verdict (`@run`), a register assertion against a saved pseudo-register
    /// (`@asserttarget`), a structure assertion over three memory words (`@assertfake`), code
    /// patches and their restores, and `bc *`.
    ///
    /// The script's two pool verbs are here as well, and they are why the pool steps exist:
    /// `@chunkt1` read the pseudo-register `@$t1` with `execute`, regex-scraped the value out of
    /// the debugger's answer, and passed it to `pool_chunk` — a round trip through the client
    /// that a `capture` plus a `pool_chunk` step now says in two lines. It sat *inside* the
    /// transaction, between a code patch and its restore, so a batch that could not express it
    /// would have had to drop it or split the transaction in half.
    fn messagemanager_sequence() -> (Vec<BatchStep>, Vec<BatchStep>) {
        // The verdict check the script open-coded as `if ($verdict -notmatch 'VERDICT: HIT')`.
        let run_to = |address: &str, ms: u32| BatchStep {
            expect: vec![Check::Contains {
                text: "VERDICT: HIT".to_string(),
            }],
            ..step(StepAction::RunTo {
                address: address.to_string(),
                timeout_ms: Some(ms),
            })
        };
        // `@asserttarget`: the script could not compare two values, so it emitted
        // `.if ($register != @$t6) { .echo MM_TARGET_MISMATCH }` and regex-matched the echo. An
        // `eval` check is the same assertion without the round trip through prose.
        let assert_target = |register: &str| BatchStep {
            name: Some(format!("the break belongs to our MESSAGE ({register})")),
            expect: vec![Check::Eval {
                expr: register.to_string(),
                equals: "@$t6".to_string(),
            }],
            ..step(StepAction::Eval {
                expr: register.to_string(),
            })
        };
        let steps = vec![
            run_to("fffff806159516e4", 270_000),
            cmd("r @$t7=fffff80615950000; r @$t6=@rbx; r; dd @$t6 L4"),
            assert_target("@rbx"),
            cmd("bc *"),
            cmd("ed @$t6 3; eb @$t7+16e4 eb fe 90 90"),
            run_to("fffff80615951502", 30_000),
            assert_target("@rsi"),
            cmd("bc *"),
            cmd("ed @$t7+16e4 08538d48"),
            run_to("fffff80615951706", 30_000),
            assert_target("@rbx"),
            cmd("bc *"),
            run_to("fffff8061595151b", 30_000),
            assert_target("@rsi"),
            cmd("r @$t1=@rsi; db @$t1 L68"),
            cmd("bc *"),
            cmd("eb @$t7+1f00 f3 90 eb fc e9 27 f3 ff ff; eb @$t7+1230 e9 cb 0c 00 00"),
            run_to("fffff80615951210", 90_000),
            // `@chunkt1`, in the two steps it always was: the value the target is holding, and
            // the allocator's account of it. `refresh`, because the target has run since the
            // last walk — which is the case the flag exists for.
            BatchStep {
                capture: Some("reclaimed".to_string()),
                ..step(StepAction::Eval {
                    expr: "@$t1".to_string(),
                })
            },
            step(StepAction::PoolChunk {
                address: "{{reclaimed}}".to_string(),
                refresh: Some(true),
            }),
            // `@census`, with the limit the script settled on.
            step(StepAction::PoolCensus {
                refresh: Some(true),
                limit: Some(200),
            }),
            cmd("bc *"),
            cmd("eb @$t7+1230 48 89 5c 24 08"),
            run_to("fffff80615951560", 30_000),
            // `@assertfake`: three fields of the reclaiming allocation. The script's first cut
            // chained them into one `.if`, which did not evaluate as written, so its eighth
            // revision replaced it with three `r @$tN=` assignments and three regexes over the
            // printed output. Three `eval` checks say it once.
            BatchStep {
                name: Some("the reclaim landed on our fake MESSAGE".to_string()),
                expect: vec![
                    Check::Eval {
                        expr: "poi(@$t1+18)".to_string(),
                        equals: "0".to_string(),
                    },
                    Check::Eval {
                        expr: "poi(@$t1+20)".to_string(),
                        equals: "0x400".to_string(),
                    },
                    Check::Eval {
                        expr: "by(@$t1+60)".to_string(),
                        equals: "1".to_string(),
                    },
                ],
                ..cmd("db @$t1 L68")
            },
            cmd("bc *"),
            run_to("fffff8067fafa240", 30_000),
            cmd("r; ln @rip; kv"),
        ];
        // Verbatim from the client's final revision — the restore it ran on the failure paths it
        // could reach, and could not run on the ones it could not.
        let always = vec![
            cmd(
                "ed @$t7+16e4 08538d48; eb @$t7+1656 54 66 75 62; eb @$t7+165e 00 01 00 00; \
                 eb @$t7+1f03 00; eb @$t7+1230 48 89 5c 24 08",
            ),
            cmd("bc *"),
        ];
        (steps, always)
    }

    #[test]
    fn the_messagemanager_sequence_is_a_valid_batch() {
        let (steps, always) = messagemanager_sequence();
        assert_eq!(steps.len(), 28);
        validate(&steps, &always).expect("the sequence the tool was filed for must validate");
        // It patches code and clears breakpoints, so it must not be mistaken for inspection.
        assert!(
            steps
                .iter()
                .filter_map(|s| action_mutation(&s.action))
                .any(|m| m.contains("memory")),
            "the code patches must be recognised as mutations"
        );
        // And the pool queries in the middle of it change nothing, however long they take.
        for step in &steps {
            if matches!(
                step.action,
                StepAction::PoolChunk { .. } | StepAction::PoolCensus { .. }
            ) {
                assert_eq!(action_mutation(&step.action), None, "{:?}", step.action);
            }
        }
    }

    /// The failure the client hand-rolled a rollback for: the race breakpoint fires for a
    /// *different* MESSAGE than the one that was saved. Here it is one `eval` check, and the
    /// restore is not conditional on anyone still being connected to send it.
    #[test]
    fn a_wrong_target_stops_the_messagemanager_sequence_and_restores_the_patches() {
        let (steps, always) = messagemanager_sequence();
        let mut d = stopped()
            .on(
                "run to ",
                Ok("VERDICT: HIT — execution reached fffff806`159516e4"),
            )
            // The saved object and the one this break belongs to are different — the mismatch.
            .on("? (@rbx)", Ok("Evaluate expression: 1 = ffffb08e`e358c080"))
            .on("? (@$t6)", Ok("Evaluate expression: 1 = ffffb08e`e358d100"))
            // Everything else — the `r`/`dd`/`eb`/`ed`/`bc` traffic — answers blank.
            .on("", Ok(""));
        let batch = op(steps, always);

        let report = run(&mut d, &batch, BUDGET);

        // Step 3 is the first `@asserttarget`.
        assert_eq!(report.outcome, BatchOutcome::Failed { at: 3 });
        assert!(report.rollback_complete(), "{}", render(&report));
        assert!(
            d.ran("ed @$t7+16e4 08538d48") && d.ran("bc *"),
            "the code patches must be restored: {:?}",
            d.calls
        );
        // Nothing past the failure ran — including the patches that would have been applied.
        assert!(
            !d.ran("eb @$t7+1f00"),
            "the batch must stop at the mismatch: {:?}",
            d.calls
        );
        let text = render(&report);
        assert!(text.contains("BATCH: FAILED at step 3 of 28"), "{text}");
        assert!(text.contains("ffffb08e`e358c080"), "{text}");
        assert!(text.contains("ffffb08e`e358d100"), "{text}");
    }

    // ---- budget arithmetic --------------------------------------------------

    #[test]
    fn the_rollback_reserve_never_takes_more_than_half_the_budget() {
        // A 10s batch reserves 5s, not the full 30s — otherwise the steps would get none.
        let mut d = stopped().on("lm", Ok("start end module"));
        let report = run(
            &mut d,
            &op(vec![cmd("lm")], vec![]),
            Duration::from_secs(10),
        );
        assert!(report.committed(), "{}", render(&report));
    }

    /// Assertions are engine work too, and a step may carry several — each an `eval` check worth
    /// two queries. Arming them all from the clock as it stood before the *first* one would let a
    /// step's checks run for a multiple of the time the step was given, and eat the reserve the
    /// rollback depends on. The loop re-reads the clock between checks and stops at the deadline.
    #[test]
    fn assertions_cannot_run_past_the_step_deadline_and_eat_the_reserve() {
        // 60s budget → 30s reserve → the steps get 30s. Each `?` query costs 20s.
        let mut d = stopped()
            .on("lm", Ok("start end module"))
            .slow("? (first", Ok(EVAL_ONE), Duration::from_secs(20))
            .slow("? (1)", Ok(EVAL_ONE), Duration::from_secs(20))
            .on("? (second", Ok(EVAL_ONE))
            .on("bc *", Ok(""));
        let batch = op(
            vec![BatchStep {
                expect: vec![
                    Check::Eval {
                        expr: "first".to_string(),
                        equals: "1".to_string(),
                    },
                    Check::Eval {
                        expr: "second".to_string(),
                        equals: "1".to_string(),
                    },
                ],
                ..cmd("lm")
            }],
            vec![cmd("bc *")],
        );

        let report = run(&mut d, &batch, BUDGET);

        // The first check's two queries put the clock at 40s, past the 30s step deadline, so the
        // second check never starts.
        assert!(
            !d.ran("? (second"),
            "assertions must stop at the step deadline: {:?}",
            d.calls
        );
        assert_eq!(report.outcome, BatchOutcome::TimedOut { at: 1 });
        // And the reserve did its job: the cleanup still ran.
        assert!(d.ran("bc *"), "the rollback must survive: {:?}", d.calls);
        assert!(report.rollback_complete());
    }

    /// The path where the rollback guarantee genuinely fails: a step overran so far that even the
    /// reserve is gone. Nothing can be done about it — but the report must say so rather than
    /// leave a caller believing the cleanup ran.
    /// Within one `eval` check the two queries are sequential, so the second must be told what the
    /// first left. Falling back on the minimum watchdog would start debugger work the step no
    /// longer had time for — and spend the rollback's reserve on an assertion.
    #[test]
    fn the_second_half_of_an_eval_check_does_not_start_past_the_deadline() {
        // 60s budget → 30s steps deadline. The left query alone costs 35s.
        let mut d = stopped()
            .on("lm", Ok("start end module"))
            .slow("? (left", Ok(EVAL_ONE), Duration::from_secs(35))
            .on("? (right", Ok(EVAL_ONE))
            .on("bc *", Ok(""));
        let batch = op(
            vec![BatchStep {
                expect: vec![Check::Eval {
                    expr: "left".to_string(),
                    equals: "right".to_string(),
                }],
                ..cmd("lm")
            }],
            vec![cmd("bc *")],
        );

        let report = run(&mut d, &batch, BUDGET);

        assert!(
            !d.ran("? (right"),
            "the right-hand query must not start past the deadline: {:?}",
            d.calls
        );
        // A timeout, not an unmet assertion: nothing was learned about the target.
        assert_eq!(report.outcome, BatchOutcome::TimedOut { at: 1 });
        assert!(
            render(&report).contains("ran out of time"),
            "{}",
            render(&report)
        );
        assert!(d.ran("bc *"), "the reserve survived: {:?}", d.calls);
    }

    #[test]
    fn a_cleanup_step_past_the_whole_budget_is_skipped_and_reported_as_incomplete() {
        // One step costs 100s against a 60s budget, so the `always` block cannot start at all.
        // The state probe still runs: past the deadline is exactly when a caller most needs to be
        // told what the session is left holding.
        let mut d = stopped().slow("lm", Ok(""), Duration::from_secs(100));
        let report = run(
            &mut d,
            &op(vec![cmd("lm")], vec![cmd("bc *"), cmd("eb restore 41")]),
            BUDGET,
        );

        assert!(
            !d.ran("bc *") && !d.ran("eb restore"),
            "there was no time left to run cleanup: {:?}",
            d.calls
        );
        assert!(!report.rollback_complete());
        let text = render(&report);
        assert!(text.contains("rollback: INCOMPLETE — 2 of 2"), "{text}");
        assert!(
            text.contains("ran out of time before this cleanup step started"),
            "{text}"
        );
    }

    #[test]
    fn a_batch_deadline_too_short_to_run_anything_is_refused() {
        // Zero is the one a caller writes by accident, and it yields a batch that skips every step
        // *and* every cleanup step — silently, without the reserve ever mattering.
        let why = budget_ms(Some(0)).unwrap_err();
        assert!(why.contains("at least"), "{why}");
        assert!(why.contains("reserved for the `always` block"), "{why}");
        assert!(budget_ms(Some(MIN_BATCH_MS - 1)).is_err());
        assert_eq!(budget_ms(Some(MIN_BATCH_MS)), Ok(MIN_BATCH_MS));
        assert_eq!(budget_ms(None), Ok(DEFAULT_BATCH_MS));
    }

    #[test]
    fn a_step_is_never_armed_with_a_zero_watchdog() {
        // Zero disables dbgscope's watchdog, so the floor matters more than the arithmetic.
        assert_eq!(
            step_budget_ms(Duration::from_secs(90), Duration::from_secs(60)),
            0
        );
        let mut d = stopped().slow("lm", Ok(""), Duration::from_secs(90));
        let report = run(&mut d, &op(vec![cmd("lm"), cmd("lm")], vec![]), BUDGET);
        assert_eq!(report.outcome, BatchOutcome::TimedOut { at: 2 });
    }
}
