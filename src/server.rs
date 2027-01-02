//! The MCP server: a curated set of debugger tools plus a raw command passthrough.
//!
//! Every tool routes its work to a session's worker process via [`Sessions`] — the tool decides
//! *what* to run ([`EngineOp`]) and *which* session runs it, and [`crate::engine`] does the rest.
//! Most tools are thin wrappers over `execute_command` (the universal DbgEng escape hatch,
//! returning full text); session-management tools drive the typed `dbgscope` openers.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Duration;

use rmcp::ErrorData;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::batch;
use crate::engine::{
    Call, EngineError, MAX_SESSIONS, OpenError, OpenReport, SessionKind, SessionSnapshot,
    SessionState, Sessions,
};
use crate::kdconn;
use crate::proto::{
    EngineOp, HeapBackendFilter, HeapOp, HeapStateFilter, MemoryPattern, Output, PoolOp,
    ReachabilityOp, SymbolPathSetting, SymbolQuery,
};
use crate::schema::constraints_of;
use crate::structured::{self, ErrorCategory, Outcome, TargetCreated};
use crate::ttd;
use crate::walk;

/// How long to wait for an execution-control command (go/step/reverse) to reach its
/// next stop (ms).
pub(crate) const EXEC_WAIT_MS: u32 = 60_000;

/// The longest an asynchronous run may go before the debugger breaks the target in itself.
///
/// An hour, which is far past any orchestration a caller would drive from here and far short of
/// "for ever". The cap exists because the bound is the *only* thing accounting for that wait: a
/// run with no bound is an engine thread in `WaitForEvent` with nobody watching it, which is
/// exactly the state `continue_async` is built to avoid rather than to introduce.
const MAX_ASYNC_RUN_MS: u32 = 3_600_000;

/// How long `wait_for_stop` waits when the caller does not say.
///
/// Comfortably inside the default call timeout, so the ordinary call answers rather than expiring,
/// and long enough that a caller polling a run is not doing it every second.
const DEFAULT_STOP_WAIT_MS: u32 = 30_000;

/// How much of the call's budget `wait_for_stop` leaves itself to answer in.
///
/// The wait is capped at the call timeout *minus this*, because a wait that ran the whole budget
/// would have the call expire instead of returning "still running" — and from the caller's side a
/// call that expired and a target that never stopped look the same, which is the confusion this
/// tool exists to remove.
///
/// A host that sets `WINDBG_MCP_CALL_TIMEOUT_SECS` below this leaves nothing to wait in, and the
/// saturating subtraction turns the tool into a **poll**: it answers "still running" at once. That
/// is the right degenerate case rather than one to guard against — there is genuinely no budget,
/// and answering is what this exists to do.
const STOP_WAIT_MARGIN: Duration = Duration::from_secs(5);

/// How long an open may sit un-landed before `session_status` stops calling it normal.
///
/// A KDNET link that is coming up resyncs in ~25s; a guest that is not booted in debug mode
/// never dials at all, and the two look identical from here except for how long they have taken.
/// Past this the report says so, because the advice diverges completely — "wait" versus "this
/// may not return; preserve its controller for explicit recovery".
const OPEN_TAKING_TOO_LONG: Duration = Duration::from_secs(120);

#[derive(Clone)]
pub struct WindbgServer {
    sessions: Sessions,
    /// The session transcript, if this run was asked for one. Taken from the registry rather than
    /// passed in separately, so the tool surface and the supervisor can never end up recording
    /// into two different files.
    rec: crate::record::Recorder,
    /// Whose calls this instance answers, carried rather than read from the task it runs on.
    ///
    /// **The identity does not survive the transport on its own**, which is what this field is
    /// here to fix. `listen::gate` scopes the caller around `mcp.handle(req)`, but rmcp serves a
    /// legacy MCP session from a task it `tokio::spawn`s at `initialize`
    /// (`streamable_http_server::tower::spawn_session_worker`), and a task-local does not cross a
    /// spawn — so every tool call ran as the default `local`, and two credentials shared one
    /// namespace however carefully the registry kept them apart. An instance is built per MCP
    /// session (and per request on the stateless revision) *inside* the scope, which is the one
    /// moment the caller is knowable, so the identity is captured there and re-entered around
    /// every call.
    client: crate::client::Client,
    /// Which of the tools this instance advertises — every one of them unless something narrowed
    /// it.
    ///
    /// Carried rather than read from a global, for the reason `Credentials::from_entries` is: a
    /// process-wide cell set once from `argv` is state the whole test binary shares. It is also
    /// what makes the surface **per client** rather than per run: the listener builds an instance
    /// where the caller is knowable and can pass that client's own spec, and two credentials on
    /// one port therefore get two `tools/list` answers.
    surface: crate::toolset::Toolset,
    /// Whether that was this run's choice or this client's, which is the only half of a refusal a
    /// caller can act on — see [`crate::toolset::Chosen`].
    chosen: crate::toolset::Chosen,
    /// Whether the built-in skills are served at all. Which of them a client gets is its
    /// `surface`'s to decide; this is only the plugin's off switch ([`crate::skills`]).
    skills: bool,
}

fn text_result(s: String) -> Result<CallToolResult, ErrorData> {
    Ok(CallToolResult::success(vec![ContentBlock::text(s)]))
}

/// A tool-execution error: something the model should see in the result and can act on,
/// as opposed to a JSON-RPC protocol error it cannot.
fn tool_error(s: String) -> Result<CallToolResult, ErrorData> {
    Ok(CallToolResult::error(vec![ContentBlock::text(s)]))
}

/// A tool-execution error carrying a typed reason beside the text.
///
/// The text is what it always was. The structured half exists so a caller can branch on
/// [`ErrorCategory`] instead of on wording, and it conforms to the same `outputSchema` the
/// success branch does — see [`crate::structured`] for why both branches are one shape.
fn typed_error(
    category: ErrorCategory,
    message: String,
    session_id: Option<String>,
) -> Result<CallToolResult, ErrorData> {
    let structured: Outcome<()> = Outcome::failed_in(category, message.clone(), session_id);
    Ok(with_structured(
        CallToolResult::error(vec![ContentBlock::text(message)]),
        payload(structured),
    ))
}

/// [`typed_error`] for a session's failure, keeping what the debugger printed apart from this
/// server's account in the typed half while the text shows both, the engine's first.
fn engine_failure(
    e: &EngineError,
    session_id: Option<String>,
) -> Result<CallToolResult, ErrorData> {
    let structured: Outcome<()> = Outcome::failed_printing(
        ErrorCategory::of(e),
        e.message(),
        e.engine_output(),
        session_id,
    );
    Ok(with_structured(
        CallToolResult::error(vec![ContentBlock::text(e.to_string())]),
        payload(structured),
    ))
}

/// Serializes a structured payload, saying so if it cannot.
///
/// A tool that declares an `outputSchema` and answers with text alone is a contract broken, and
/// silently: the client sees a schema-bearing tool return nothing to validate and has nothing to
/// go on. It cannot happen — these are plain data types — which is exactly why the one place it
/// could must not swallow it. [`Output::typed`] logs the same failure on the worker's side.
fn payload<T: serde::Serialize>(value: T) -> Option<serde_json::Value> {
    match serde_json::to_value(value) {
        Ok(value) => Some(value),
        Err(error) => {
            tracing::error!("structured payload did not serialize: {error}");
            None
        }
    }
}

/// Attaches structured content to a result, if there is any.
fn with_structured(mut result: CallToolResult, data: Option<serde_json::Value>) -> CallToolResult {
    result.structured_content = data;
    result
}

/// A success carrying both halves: the text a person reads, and the payload a program does.
///
/// For the tools the supervisor answers by itself — `session_status`, the openers, `end_session`
/// — where there is no worker to have built the typed half.
fn structured_result<T: serde::Serialize>(
    text: String,
    payload: T,
) -> Result<CallToolResult, ErrorData> {
    outcome_result(text, Outcome::Ok(payload))
}

/// [`structured_result`] for a payload that is already an outcome of its own — the openers,
/// whose success and failure branches carry different fields and so have their own enum.
fn outcome_result<T: serde::Serialize>(
    text: String,
    outcome: T,
) -> Result<CallToolResult, ErrorData> {
    Ok(with_structured(
        CallToolResult::success(vec![ContentBlock::text(text)]),
        payload(outcome),
    ))
}

/// The typed view of what `session_status` was asked and what it found.
///
/// `asked`/`unknown_handle` exist because an empty list is three different answers — nothing is
/// open, the handle you named is gone, the handle you named was never issued — and prose was the
/// only thing telling them apart.
fn sessions_report(
    sessions: &[&SessionSnapshot],
    asked: Option<&str>,
    unknown_handle: bool,
) -> structured::SessionsReport {
    structured::SessionsReport {
        sessions: sessions
            .iter()
            .map(|s| structured::SessionInfo {
                session_id: s.id.clone(),
                kind: s.kind.into(),
                target: s.what.clone(),
                profile: s.profile.clone(),
                engine_pid: s.pid,
                // The two derived facts a caller cannot compute: whether this wait can end on its
                // own, and whether it has already gone on longer than a healthy one ever does.
                // Both come from the same constants the text is written against.
                state: structured::SessionStateInfo::of(
                    &s.state,
                    s.kind.waits_indefinitely(),
                    s.in_state_for >= OPEN_TAKING_TOO_LONG,
                ),
                in_state_for_ms: ms(s.in_state_for),
                age_ms: ms(s.age),
                current: s.current,
                live: s.state.is_live(),
                execution: s.execution.clone(),
            })
            .collect(),
        max_sessions: MAX_SESSIONS as u32,
        asked: asked.map(str::to_string),
        unknown_handle,
    }
}

/// A duration in whole milliseconds, saturating rather than wrapping.
fn ms(d: Duration) -> u64 {
    d.as_millis().min(u128::from(u64::MAX)) as u64
}

/// How many records `server_log` returns when the caller does not say.
const DEFAULT_LOG_RECORDS: u32 = 50;

/// The most it will return in one call.
///
/// A page rather than the buffer. The buffer is a thousand records by design — enough to hold the
/// run-up to a failure — and the reader on the other end of a tool result has a context window.
const MAX_LOG_RECORDS: u32 = 500;

/// [`crate::logbridge::Tail`] as the typed half of a `server_log` result.
fn log_report(tail: &crate::logbridge::Tail) -> structured::LogReport {
    structured::LogReport {
        records: tail
            .entries
            .iter()
            .map(|e| structured::LogRecord {
                seq: e.seq,
                at: crate::record::rfc3339(std::time::UNIX_EPOCH + Duration::from_millis(e.at_ms)),
                level: e.level,
                session_id: e.session.clone(),
                target: e.target.clone(),
                message: e.message.clone(),
            })
            .collect(),
        matched: tail.matched.min(u32::MAX as usize) as u32,
        next_since: tail.next_since,
        held: tail.held.min(u32::MAX as usize) as u32,
        capacity: tail.capacity.min(u32::MAX as usize) as u32,
        oldest_seq: tail.oldest_seq,
    }
}

/// A `tracing` target as a line prefix: this crate's own shortened to the module, everything
/// else left whole.
///
/// Only the leading `windbg_mcp::` comes off, and the asymmetry is the point. Taking the *last*
/// segment of every target reads well until a dependency logs — `rmcp::handler::server` and this
/// crate's `server` then both render as `server`, which is worse than long, because the reader
/// cannot tell whose record they are looking at. The full target is kept in the typed half either
/// way.
fn short_target(target: &str) -> &str {
    target.strip_prefix("windbg_mcp::").unwrap_or(target)
}

/// One record as a line: when, how bad, who said it, and what it said.
fn describe_record(e: &crate::logbridge::Entry) -> String {
    let at = crate::record::rfc3339(std::time::UNIX_EPOCH + Duration::from_millis(e.at_ms));
    let source = match &e.session {
        Some(id) => format!("{}/{id}", short_target(&e.target)),
        None => short_target(&e.target).to_string(),
    };
    format!("{at} {} {source}: {}", e.level.label(), e.message)
}

/// A page of the log, with the facts about the *buffer* a reader cannot get from the records —
/// which is what separates "nothing happened" from "it scrolled past".
///
/// Free function so the wording tests without a debugger, like [`describe_session`].
fn describe_log(tail: &crate::logbridge::Tail, query: &crate::logbridge::Query) -> String {
    let level = query.level.label().trim().to_lowercase();
    let scope = match &query.session {
        Some(id) => format!(" about session {id}"),
        None => String::new(),
    };
    let mut out = String::new();
    if tail.entries.is_empty() {
        out.push_str(&format!("No log records{scope} at {level} or above.\n"));
        if query.session.is_some() {
            out.push_str(
                "Only what a session's own engine worker logged carries its session id — records \
                 the supervisor made *about* that session (spawning its worker, timing a call \
                 out, the worker dying) do not. Ask again without `session_id` to see those; that \
                 is also the only way to see an open that failed before there was a session.\n",
            );
        }
        if tail.held > 0 {
            out.push_str(&format!(
                "The buffer holds {} record(s) that this filter excluded.\n",
                tail.held
            ));
        }
    } else {
        out.push_str(&format!(
            "{} of {} record(s){scope} at {level} or above, oldest first:\n\n",
            tail.entries.len(),
            tail.matched
        ));
        for e in &tail.entries {
            out.push_str(&describe_record(e));
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "\nBuffer: {} of {} record(s) held. Pass `since: {}` next time for only what is new.\n\
         This is the same stream as the server's stderr, so it holds nothing below the level the \
         server was started with — widen it with `RUST_LOG` (and restart) rather than with \
         `level` here.",
        tail.held, tail.capacity, tail.next_since
    ));
    // The one thing a caller paging through *must* be told, because their next page would
    // otherwise silently skip a stretch and read as a quiet one.
    if let (Some(since), Some(oldest)) = (query.since, tail.oldest_seq)
        && oldest > since
    {
        out.push_str(&format!(
            "\n[!] Records before seq {oldest} were evicted since your last call, so this page \
             starts later than the `since` you asked for. The buffer holds the most recent \
             {} records; ask sooner, or raise it with WINDBG_MCP_LOG_BUFFER.",
            tail.capacity
        ));
    }
    out
}

/// The session an open ended up with, for the outcomes that have one.
///
/// A `match` rather than a chain of `if let`s, so a new [`OpenError`] variant is a compile error
/// here rather than an outcome that quietly stops being recorded against its session.
fn opened_session(outcome: &Result<OpenReport, OpenError>) -> Option<&str> {
    match outcome {
        Ok(report) => Some(&report.id),
        Err(OpenError::PostCommit { id, .. })
        | Err(OpenError::Timeout { id, .. })
        | Err(OpenError::RecoveryRequired { id, .. }) => Some(id),
        // Nothing was created, so there is no session to name.
        Err(OpenError::Unavailable(_) | OpenError::NoRoom(_) | OpenError::Clean(_)) => None,
    }
}

/// A failed open, with the two things a caller has to act on as fields.
///
/// `session_id` because an open that failed *after* creating its target hands back the only
/// handle that reaches it — text that had to be scraped for a `session_id:` line before — and
/// `target` because "was anything created?" is what decides whether opening again is a recovery
/// or a second process.
fn open_failure(
    category: ErrorCategory,
    message: String,
    session_id: Option<String>,
    target: TargetCreated,
) -> Result<CallToolResult, ErrorData> {
    let structured = structured::OpenOutcome::Error(structured::OpenFailure {
        error: structured::FailureDetail {
            category,
            message: message.clone(),
            engine_output: None,
            session_id,
        },
        target,
    });
    Ok(with_structured(
        CallToolResult::error(vec![ContentBlock::text(message)]),
        payload(structured),
    ))
}

/// An attach refusal with the exact process matches that made its name ambiguous.
fn attach_failure(
    category: ErrorCategory,
    message: String,
    target: TargetCreated,
    candidates: Vec<structured::ProcessCandidate>,
) -> Result<CallToolResult, ErrorData> {
    let structured = structured::AttachOutcome::Error(structured::AttachFailure {
        error: structured::FailureDetail {
            category,
            message: message.clone(),
            engine_output: None,
            session_id: None,
        },
        target,
        candidates,
    });
    Ok(with_structured(
        CallToolResult::error(vec![ContentBlock::text(message)]),
        payload(structured),
    ))
}

/// What a profile says and what it could not keep, as lines under a report.
///
/// **Both halves, or it is half a warning**, which `.claude/rules/tool-surface.md` states and this
/// broke twice. First `ProfileFacts::ignored` reached `structuredContent` only, so a text-only
/// client saw an entirely ordinary attach and never learned a field had been dropped — and the
/// whole reason a malformed field costs only itself is that the loss gets *said*. Then the claims
/// themselves were rendered from the session's **label**, which is built at the open and never
/// changes, so a `role` withdrawn by [`role_disagreement`] went on being advertised there after
/// being removed from the typed facts (Codex, PR #367).
///
/// So both come from the typed facts, which is the copy a withdrawal corrects. The label is back
/// to naming the profile and its redacted connection, and nothing has to keep two renderings of
/// one claim in step.
fn profile_lines(profile: Option<&structured::ProfileFacts>) -> Option<String> {
    let profile = profile?;
    let mut said = Vec::new();
    let mut claims = Vec::new();
    if let Some(role) = profile.role {
        claims.push(role.label().to_string());
    }
    if let Some(guest) = &profile.guest {
        claims.push(format!("guest \"{guest}\""));
    }
    if let Some(note) = &profile.note {
        claims.push(format!("\"{note}\""));
    }
    if !claims.is_empty() {
        said.push(format!("  profile says: {}", claims.join(", ")));
    }
    said.extend(
        profile
            .ignored
            .iter()
            .map(|why| format!("  profile: {why}")),
    );
    (!said.is_empty()).then(|| said.join("\n"))
}

/// What to say when a profile's declared `role` is not what the attach found.
///
/// **Only when both are known**, which is narrower than it looks: a freshly attached kernel can
/// have nothing but `nt` in the engine's inventory yet, and an inventory this cannot read leaves
/// `kernel_target` absent. Absent is *not* disagreement — reporting one would turn "this server
/// could not tell" into "your configuration is wrong", which is the failure this whole check
/// exists to avoid, aimed at the operator instead of the target.
///
/// Said rather than refused. By the time there is anything to compare, the session is open and the
/// target is whatever it is; what is wrong is the configuration describing it, and closing the
/// session would cost the attach without fixing the file.
fn role_disagreement(
    profile: Option<&structured::ProfileFacts>,
    summary: &structured::TargetSummary,
) -> Option<String> {
    let profile = profile?;
    let (declared, found) = (profile.role?, summary.kernel_target?);
    if declared == found {
        return None;
    }
    Some(format!(
        "The profile \"{}\" says this endpoint reaches {}, and the attach found {}. The profile \
         describes a different target from the one it dials, so ask the user to fix its `role` — \
         and treat its `guest` and any note as equally unchecked, because this server cannot \
         verify those at all.",
        profile.name,
        declared.described(),
        found.described(),
    ))
}

/// Renders a session-scoped engine outcome using the MCP error model.
///
/// Everything that can go wrong here is feedback the model can act on — a failed debugger
/// operation (bad symbol, unreadable address, a target that never stopped), a refused handle, a
/// session whose worker is gone — so all of it comes back as a tool-execution error with the text
/// intact, never as a JSON-RPC error the model never really sees. The one failure that is the
/// *server's* rather than a session's is "no engine worker could be started", and only an opener
/// can hit it; [`WindbgServer::opened`] renders that one.
///
/// Both branches carry whatever typed answer exists: the worker's, on success ([`Output::data`]),
/// and the failure's category otherwise. A tool with no typed shape yet simply has none, and is
/// unchanged.
fn engine_result(r: Result<Output, EngineError>) -> Result<CallToolResult, ErrorData> {
    engine_result_for(None, r)
}

/// [`engine_result`] for a call that named a session, so a failure can say which one it was.
fn engine_result_for(
    session_id: Option<&str>,
    r: Result<Output, EngineError>,
) -> Result<CallToolResult, ErrorData> {
    match r {
        Ok(out) => Ok(with_structured(
            CallToolResult::success(vec![ContentBlock::text(out.text)]),
            out.data,
        )),
        Err(e) => engine_failure(&e, session_id.map(str::to_string)),
    }
}

/// Renders `create_dump`, whose failure still carries file and target-state evidence.
fn dump_result_for(
    session_id: Option<&str>,
    r: Result<Output, EngineError>,
) -> Result<CallToolResult, ErrorData> {
    let out = match r {
        Ok(out) => out,
        Err(error) => return engine_failure(&error, session_id.map(str::to_string)),
    };
    let Some(data) = out.data else {
        return typed_error(
            ErrorCategory::Debugger,
            format!(
                "the dump worker returned no structured capture result\n\n{}",
                out.text
            ),
            session_id.map(str::to_string),
        );
    };
    let mut outcome: structured::DumpOutcome = match serde_json::from_value(data) {
        Ok(outcome) => outcome,
        Err(error) => {
            return typed_error(
                ErrorCategory::Debugger,
                format!(
                    "the dump worker returned an invalid structured capture result: {error}\n\n{}",
                    out.text
                ),
                session_id.map(str::to_string),
            );
        }
    };
    let failed = match &mut outcome {
        structured::DumpOutcome::Ok(_) => false,
        structured::DumpOutcome::Error(failure) => {
            failure.error.session_id = session_id.map(str::to_string);
            true
        }
    };
    let result = if failed {
        CallToolResult::error(vec![ContentBlock::text(out.text)])
    } else {
        CallToolResult::success(vec![ContentBlock::text(out.text)])
    };
    Ok(with_structured(result, payload(outcome)))
}

/// Renders a `debug_batch` outcome, where "did the tool fail?" and "did the engine call fail?" are
/// not the same question.
///
/// Every other tool answers one question, so [`engine_result`] can key `isError` on the engine's
/// `Ok`/`Err`. A batch answers two: the call succeeds whenever the transaction *ran*, and whether
/// that transaction committed — and whether its rollback finished — is the verdict inside the
/// report. The worker sends the report on both paths for exactly that reason (see
/// `worker::run_batch`), so the verdict is read back from the typed half here instead of being
/// encoded in the engine result and lost.
///
/// **Fails closed.** A report whose verdict cannot be read is rendered as an error. It cannot
/// happen — the payload is a plain data type, and [`Output::typed`] logs it if it ever does — but
/// the two ways of being wrong are not symmetric: a caller wrongly told "error" re-reads a report
/// that is right there in the text, while one wrongly told "success" walks away from a target that
/// may still be patched.
fn batch_result(
    session_id: Option<&str>,
    r: Result<Output, EngineError>,
) -> Result<CallToolResult, ErrorData> {
    let out = match r {
        Ok(out) => out,
        // The batch never ran: refused before it started, a stale handle, a worker that died. The
        // ordinary failure rendering, with its own category.
        Err(e) => return engine_failure(&e, session_id.map(str::to_string)),
    };
    let settled = out.data.as_ref().is_some_and(batch_settled);
    let content = vec![ContentBlock::text(out.text)];
    Ok(with_structured(
        if settled {
            CallToolResult::success(content)
        } else {
            CallToolResult::error(content)
        },
        out.data,
    ))
}

/// Whether a batch report says the transaction committed **and** its rollback finished — the two
/// facts that together mean nothing is owed. `false` for a payload that will not read back as a
/// report; see [`batch_result`] on failing closed.
fn batch_settled(data: &serde_json::Value) -> bool {
    match serde::Deserialize::deserialize(data) {
        Ok(Outcome::<structured::BatchReportInfo>::Ok(report)) => {
            report.committed && report.rollback_complete
        }
        Ok(Outcome::Error(_)) => false,
        Err(error) => {
            tracing::error!("a batch report did not read back as one: {error}");
            false
        }
    }
}

/// Wraps a pool question as an engine op.
///
/// `patience_ms` is filled in by the supervisor's pump when the job reaches the front of its
/// session's queue, so the zero here is never what the worker reads — see [`EngineOp::Pool`]. It
/// lives in one place rather than at each of the four call sites for the reason the `PoolOp`
/// constructors do: a tool that spelled it out and got it wrong would silently take a walk budget
/// of nothing.
fn pool_op(query: PoolOp) -> EngineOp {
    EngineOp::Pool {
        query,
        patience_ms: 0,
    }
}

fn heap_op(query: HeapOp) -> EngineOp {
    EngineOp::Heap {
        query,
        patience_ms: 0,
    }
}

/// A reachability bound: the caller's, defaulted, and capped — a **ceiling only**.
///
/// Its own function so the rule is testable, which a clamp written inline at the call site was
/// not: the first version of it clamped the *floor* to 1 as well, and the walk's own tests could
/// not see that because they call the walk directly.
///
/// The floor matters because zero is meaningful. The walk enters the seed at depth 0 and refuses
/// `depth > max_depth`, so `max_depth: 0` asks for "this function and no callee" — and raising it
/// to 1 answers a different question, reporting REACHABLE for a target in a direct callee with
/// nothing in the answer to say the request was widened.
fn walk_bound(asked: Option<usize>, default: usize, ceiling: usize) -> usize {
    asked.unwrap_or(default).min(ceiling)
}

/// Ceilings on the reachability walk's bounds.
///
/// Deliberately far above the defaults of 256 and 32: a caller with a big dispatch graph has a
/// real reason to raise them, and the thing being prevented is not ambition but a pair large
/// enough to pin the session's engine for as long as the walk takes. The *time* bound is the
/// deadline the pump fills in; this is only the bound on work.
const MAX_WALK_FUNCTIONS: usize = 4096;
const MAX_WALK_DEPTH: usize = 256;

/// The most breakpoint ids one `clear_breakpoints` may name.
///
/// **A bound on work this session's engine would do one wire round trip at a time.** Each id is a
/// `RemoveBreakpoint2`, which on a live kernel is a packet to the target, and a call that outruns
/// its caller's deadline is *not* cancelled — only the wait for it is (`Engine::call_as`) — so an
/// unbounded list pins the session for as long as the list is long, with the caller already gone.
///
/// **Refused rather than clamped, unlike [`MAX_WALK_DEPTH`] and friends.** Those bound a *search*,
/// where taking fewer results is a smaller answer to the same question. This is a mutation: a
/// caller who named 500 breakpoints and silently had 256 removed is a caller told the target is
/// clean while it is armed, which is this tool's one job to get right.
///
/// 256 costs no capability, which is what makes the refusal cheap: it is eight times the 32 a
/// kernel target can hold at all, and `all: true` derives its ids from the session's own inventory
/// rather than from the caller, so clearing a larger user-mode inventory is still one call.
const MAX_CLEAR_IDS: usize = 256;

/// The most one typed write may change in a call.
///
/// `WriteVirtual` is one uninterruptible engine call. A page keeps that call bounded on a slow KD
/// link and still covers the patch/configuration writes this tool is for; larger transfers can be
/// split into independently verified calls.
const MAX_WRITE_BYTES: usize = 4096;

/// Parses a decimal or `0x`-prefixed hex integer.
pub(crate) fn parse_u64(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let parsed = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16)
    } else {
        t.parse::<u64>()
    };
    parsed.map_err(|_| format!("invalid number: {s}"))
}

fn decode_write_hex(name: &str, text: &str) -> Result<Vec<u8>, String> {
    let compact: String = text
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != '-')
        .collect();
    if compact.is_empty() {
        return Err(format!(
            "`{name}` must contain at least one hexadecimal byte"
        ));
    }
    if !compact.len().is_multiple_of(2) {
        return Err(format!("`{name}` must contain whole hexadecimal bytes"));
    }
    if compact.len() / 2 > MAX_WRITE_BYTES {
        return Err(format!(
            "`{name}` contains {} bytes; at most {MAX_WRITE_BYTES} may be written in one call",
            compact.len() / 2
        ));
    }
    if !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("`{name}` contains a non-hexadecimal byte"));
    }
    compact
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair)
                .map_err(|_| format!("`{name}` contains a non-hexadecimal byte"))?;
            u8::from_str_radix(pair, 16)
                .map_err(|_| format!("`{name}` contains a non-hexadecimal byte"))
        })
        .collect()
}

fn memory_pattern(arg: MemorySearchPatternArg) -> Result<MemoryPattern, String> {
    let (kind, bytes) = match arg {
        MemorySearchPatternArg::Bytes { hex } => ("bytes".to_string(), decode_pattern_hex(&hex)?),
        MemorySearchPatternArg::Integer { value, width } => {
            if !matches!(width, 1 | 2 | 4 | 8) {
                return Err("integer `width` must be 1, 2, 4 or 8 bytes".into());
            }
            let value = parse_u64(&value)?;
            let bits = u32::from(width) * 8;
            if bits < 64 && value >= (1u64 << bits) {
                return Err(format!("integer value does not fit in {width} bytes"));
            }
            (
                format!("integer_u{bits}"),
                value.to_le_bytes()[..usize::from(width)].to_vec(),
            )
        }
        MemorySearchPatternArg::Pointer { value } => {
            return Ok(MemoryPattern::Pointer {
                value: parse_u64(&value)?,
            });
        }
        MemorySearchPatternArg::Ascii { text } => {
            if !text.is_ascii() {
                return Err(
                    "an `ascii` pattern contains non-ASCII text; use `utf8` instead".into(),
                );
            }
            ("ascii".to_string(), text.into_bytes())
        }
        MemorySearchPatternArg::Utf8 { text } => ("utf8".to_string(), text.into_bytes()),
        MemorySearchPatternArg::Utf16 { text } => (
            "utf16".to_string(),
            text.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        ),
    };
    if bytes.is_empty() {
        return Err("the encoded search pattern is empty".into());
    }
    if bytes.len() > MAX_MEMORY_PATTERN_BYTES {
        return Err(format!(
            "the encoded search pattern is {} bytes; the maximum is {MAX_MEMORY_PATTERN_BYTES}",
            bytes.len()
        ));
    }
    Ok(MemoryPattern::Bytes { kind, bytes })
}

fn decode_pattern_hex(encoded: &str) -> Result<Vec<u8>, String> {
    if encoded.is_empty() || !encoded.len().is_multiple_of(2) {
        return Err(
            "a byte pattern must contain a non-empty even number of hexadecimal digits".into(),
        );
    }
    if !encoded.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("a byte pattern must contain only ASCII hexadecimal digits".into());
    }
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair)
                .map_err(|_| "a byte pattern must contain only ASCII hexadecimal digits")?;
            u8::from_str_radix(text, 16)
                .map_err(|_| format!("invalid hexadecimal byte `{text}` in pattern"))
        })
        .collect()
}

/// An error-reporting value as a caller actually writes one.
///
/// [`parse_u64`] first, so `0x80070005` and `2147942405` are unchanged, and a **signed** decimal
/// after it. `HRESULT` is declared `LONG`, so everything that stores one in a native integer
/// prints it negative — `.NET`'s `Exception.HResult`, PowerShell's `$_.Exception.HResult`, a
/// `ctypes` `WinError` — and `-2147024891` is the form `0x80070005` is quoted in far more often
/// than the arithmetic value is. This tool's own argument says "decimal or 0x-hex" and then
/// refused the commonest decimal there is (Codex, round nine of
/// [#286](https://github.com/glslang/windbg-mcp/pull/286)).
///
/// **Sign-extended to 64 bits rather than reinterpreted to 32**, so it lands in the narrowing the
/// caller already does: `-2147024891` becomes `0xffffffff80070005`, which is exactly the shape a
/// WIL fail-fast carries and is truncated by the arm that exists for it. One rule, not two.
///
/// Only `i32` is accepted, so a number outside a 32-bit value's range is still refused rather than
/// wrapped into a different one.
pub(crate) fn parse_status_value(s: &str) -> Result<u64, String> {
    parse_u64(s).or_else(|why| match s.trim().parse::<i32>() {
        Ok(signed) => Ok(signed as i64 as u64),
        Err(_) => Err(why),
    })
}

pub(crate) fn hexdump(base: u64, bytes: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let addr = base + (i * 16) as u64;
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out.push_str(&format!("{addr:016x}  {:<47}  {ascii}\n", hex.join(" ")));
    }
    out
}

/// Decodes a 32-bit Windows IOCTL control code into its `CTL_CODE` fields and
/// renders a human-readable report. Pure (no debugger) so it is unit-testable and
/// works without a live session.
///
/// Layout: `DeviceType` = bits 16–31, `RequiredAccess` = bits 14–15,
/// `FunctionCode` = bits 2–13, `Method` = bits 0–1.
fn decode_ioctl_text(c: u32) -> String {
    let device_type = (c >> 16) & 0xFFFF;
    let access = (c >> 14) & 0x3;
    let function = (c >> 2) & 0xFFF;
    let method = c & 0x3;

    let method_name = match method {
        0 => "METHOD_BUFFERED",
        1 => "METHOD_IN_DIRECT",
        2 => "METHOD_OUT_DIRECT",
        _ => "METHOD_NEITHER",
    };
    let access_name = match access {
        0 => "FILE_ANY_ACCESS",
        1 => "FILE_READ_DATA",
        2 => "FILE_WRITE_DATA",
        _ => "FILE_READ_DATA | FILE_WRITE_DATA",
    };

    let mut out = String::new();
    out.push_str(&format!("IOCTL 0x{c:08x}\n"));
    out.push_str(&format!(
        "  CTL_CODE(0x{device_type:04x}, 0x{function:03x}, {method_name}, {access_name})\n"
    ));
    out.push_str(&format!("  DeviceType     0x{device_type:04x}\n"));
    out.push_str(&format!("  FunctionCode   0x{function:03x}\n"));
    out.push_str(&format!("  Method         {method} ({method_name})\n"));
    out.push_str(&format!("  RequiredAccess {access} ({access_name})\n"));

    // Surface the two fields that matter most for reachability / bug-class triage.
    if method == 3 {
        out.push_str(
            "  [!] METHOD_NEITHER: the driver receives raw user-mode pointers \
             (Type3InputBuffer / UserBuffer) — classic input-validation bug surface.\n",
        );
    }
    if access == 0 {
        out.push_str(
            "  [!] FILE_ANY_ACCESS: no access gate — the I/O manager delivers this IOCTL \
             on any handle, even one opened with minimal access.\n",
        );
    }
    out
}

// ---- what a module filter means -------------------------------------------
//
// One definition, in one place, and — since #120 — applied exactly **once**, by the worker, over
// the records it renders the listing from. While `modules` pasted `lm m`'s output there were two
// implementations of one pattern (this one and DbgEng's), which is why this section used to open
// with an allowlist refusing everything the two could disagree about. The grammar below is now
// this server's own, so it is documented rather than defended: `execute { "command": "lm m …" }`
// is where WinDbg's fuller wildcard grammar lives.

/// The wildcards a `modules` filter honours, which is exactly what [`matches_module_pattern`]
/// implements. Every other character is literal.
const MODULE_WILDCARDS: [char; 2] = ['*', '?'];

/// The pattern a `filter` argument really means.
///
/// A bare name matches **anywhere in** a module name, because that is what a caller asking for
/// `MessageManager` wants, and what every other `filter` in this server does (`pool_diagnostics`'
/// is a case-insensitive substring too). A filter that already carries a wildcard is somebody
/// writing a pattern deliberately and is left exactly as written — which is also how an
/// *anchored* match is asked for, since `nt` alone would otherwise be widened: `nt*` is names
/// beginning with `nt`, `nt` is names containing it.
pub(crate) fn module_pattern(filter: &str) -> String {
    let filter = filter.trim();
    if filter.contains(MODULE_WILDCARDS) {
        filter.to_string()
    } else {
        format!("*{filter}*")
    }
}

/// Whether a module name matches a `modules` filter: `*` for any run of characters, `?` for
/// exactly one, everything else literal, case-insensitively.
///
/// **This is the whole definition.** There is no DbgEng call that lists modules matching a pattern
/// — only `lm m`, which prints them — so a tool that answers with values has to match here; and
/// since the listing text is rendered from those same values ([#120]), here is the only place a
/// filter is applied. A pattern this does not implement is therefore not a disagreement between
/// two matchers but simply a literal, which is what it now documents.
///
/// **Case folds per character, by Unicode's lowercase mapping.** ASCII is the interesting part —
/// module names are ASCII — but `é`/`É` folding too costs one comparison and removes the caveat
/// that used to have to be explained (and enforced) to keep this in step with whatever fold
/// Windows applied on the other side. Per character, so a name whose case changes its *length*
/// (`ß`/`SS`) is not folded; `?` matches any single character, which is the way to reach one.
///
/// [#120]: https://github.com/glslang/windbg-mcp/issues/120
pub(crate) fn matches_module_pattern(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    // The standard greedy walk: remember the last `*` as the point to give ground at, so a pattern
    // that runs out of name backtracks to it instead of failing outright.
    let (mut p, mut n) = (0, 0);
    let (mut star, mut resume) = (None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || folds_to_same(pattern[p], name[n])) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            resume = n;
            p += 1;
        } else if let Some(star) = star {
            resume += 1;
            n = resume;
            p = star + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// Whether two characters are the same letter in different cases.
///
/// The equality test first: it is the answer for every character that is not a letter, and for the
/// overwhelmingly common case of a name and a pattern that already agree.
///
/// **Both directions, because one is not enough.** Lowercasing alone is the obvious test and it
/// misses the pairs that only converge upward: `Σ` lowercases to `σ`, while final sigma `ς`
/// lowercases to itself, so a filter of `Σ` would not have found a name containing `ς` — a promise
/// of case-insensitive matching that quietly is not. Uppercasing catches those (both map to `Σ`),
/// and lowercasing catches the ones that only converge downward (`ẞ`/`ß`).
///
/// This is Unicode's *simple* case mapping applied per character, not full case folding — Rust's
/// standard library has no folding API and this is not worth a dependency for names that are, in
/// practice, file names. Where the two differ it errs toward **matching**: dotless `ı` uppercases
/// to `I`, so a filter of `i` finds it, which full folding would not. For a listing filter that is
/// the right direction to be wrong in — the caller sees a row and the row names itself, rather than
/// missing one and concluding the module is not loaded. `?` matches any single character, which is
/// the way to sidestep the question entirely.
fn folds_to_same(a: char, b: char) -> bool {
    a == b || a.to_lowercase().eq(b.to_lowercase()) || a.to_uppercase().eq(b.to_uppercase())
}

/// Exact string equality under the same Unicode simple-case comparison used by name filters.
///
/// Kept here as one shared predicate because name-based attach resolves in the supervisor and
/// revalidates in a worker. Two subtly different folds across that process boundary turn a safety
/// check into either a false refusal or an attachment to a row the supervisor did not select.
pub(crate) fn strings_equal_ignoring_case(a: &str, b: &str) -> bool {
    let mut a = a.chars();
    let mut b = b.chars();
    loop {
        match (a.next(), b.next()) {
            (Some(a), Some(b)) if folds_to_same(a, b) => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// Parses the value from WinDbg `?` (evaluate-expression) output, e.g.
/// "Evaluate expression: 18446735277667370832 = fffff803`3e254750" — the address
/// is the hex token after the `=`. Used to resolve a symbolic/backtick `from` (like
/// `mydriver!Dispatch+0x123`) to the numeric VA the intra-function walk starts at.
pub(crate) fn parse_eval(text: &str) -> Option<u64> {
    let rhs = text.split('=').nth(1)?;
    crate::driver::parse_windbg_addr(rhs.split_whitespace().next()?)
}

// ---- Tool parameter types ------------------------------------------------
//
// Every tool that touches the debug target carries an optional `session_id` (see the
// "Session handles" section below). The field is repeated per struct rather than
// flattened from a shared type so each tool's input schema stays a plain, self-contained
// object — flattening renders as a schema composition that clients handle unevenly.
//
// **Every one of them denies unknown fields, and the two halves of that go together.** Serde
// ignores an unknown field by default, which for a tool argument fails *open* in the way
// [`crate::batch`] already records for a step: three `disassemble` calls on this bench passed
// `target`,
// which is not a parameter — `address` is — and each was answered `"status": "ok"` with a
// disassembly of wherever the instruction pointer happened to be. `deny_unknown_fields` refuses
// the call instead, and `schemars` emits the matching `additionalProperties: false` from the same
// attribute, which is the half that makes refusing it honest: JSON Schema's default is that an
// extra key *conforms*, so without it the server would be rejecting what its own published
// contract calls valid.
//
// Two consequences for a struct added here. The attribute and `#[serde(flatten)]` are mutually
// exclusive, so a struct that flattens collects its leftovers by hand the way
// [`crate::batch::BatchStep`] does. And a nested object a caller fills in is the same question one
// level down — [`crate::walk::FieldArg`] and [`structured::WatchRequest`] carry the attribute for
// that reason, and the coordinate types already did.
// `mcp_smoke::every_tool_refuses_an_unknown_argument` enumerates the served surface, so a tool
// that arrives without the attribute fails that test rather than waiting to be noticed.

/// Parameters for the one tool that takes none at all.
///
/// A tool declared with no `Parameters` is served a schema that constrains nothing and rmcp drops
/// whatever arguments a call to it carried — so `attach_kernel_local { "connection": "net:…" }`
/// attaches to the *local* kernel and reports success, which is the one case where a dropped
/// argument means the caller reached for the wrong tool rather than misspelling a field. An empty
/// struct that denies unknown fields costs this tool 70 B of model context — the keyword, plus the
/// dialect declaration it now carries, less the empty `properties` rmcp was serving (2026-10-02) —
/// and leaves the rule above with no exception for a test to carry.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoArgs {}

/// Parameters for tools that take no arguments beyond the session handle.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionArgs {
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndSessionArgs {
    #[serde(default)]
    pub session_id: Option<String>,
    /// Explicit recovery handoff ONLY: acknowledge killing an unresolved remote kernel's
    /// controller without resume/detach. Requires session_id and the exact engine_pid from
    /// session_status. Verify target state out of band and prepare recovery first.
    #[serde(default)]
    pub kernel_handoff_pid: Option<u32>,
}

/// Parameters for `continue_async`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContinueAsyncArgs {
    /// How long the debugger may let the target run before breaking it in itself (milliseconds).
    /// Defaults to the standard execution wait, and is capped — a run nothing is bounding is a
    /// target this server could not account for.
    #[serde(default)]
    pub max_run_ms: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `wait_for_stop`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WaitForStopArgs {
    /// The run to wait on: the `execution` handle the resume that started it reported.
    pub execution: String,
    /// How long to wait (milliseconds). Defaults to 30s and is capped below this server's own
    /// call timeout, so the wait always answers rather than letting the call expire. Running out
    /// cancels nothing: the target is still running and waiting again carries on.
    #[serde(default)]
    pub timeout_ms: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `break_in`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BreakInArgs {
    /// The run to break in: the `execution` handle the resume that started it reported.
    pub execution: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `server_log`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LogArgs {
    /// Only records about this session — what its engine worker logged. The supervisor's own
    /// records about that session (spawning its worker, timing a call out) carry no session id
    /// and are excluded, so omit this when tracing a session that failed to *open*.
    #[serde(default)]
    pub session_id: Option<String>,
    /// The least severe level to include; more severe records are always included. Defaults to
    /// `info`, which is what the server logs unless `RUST_LOG` says otherwise — asking for
    /// `debug` or `trace` on a server started without them returns nothing, because records
    /// below the filter are never made in the first place.
    #[serde(default)]
    pub level: Option<crate::logbridge::Level>,
    /// How many records to return, most recent last. Defaults to 50, capped at 500.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Return only records filed after this point — pass back the `next_since` from the previous
    /// call to see what has happened since, without re-reading what you already have.
    #[serde(default)]
    pub since: Option<u64>,
}

/// Parameters for `modules`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModulesArgs {
    /// List only the modules whose name matches this pattern, instead of the whole table —
    /// `"MessageManager"` for one driver's load base. Matched against the name symbols are
    /// qualified by (`nt`, not `ntkrnlmp.exe`), case-insensitively; an unloaded module has no such
    /// name, so those are matched by their image (`nvhda64v.sys`). A plain name matches anywhere
    /// in a module name, so `"nt"` also finds `ntfs` and `WinNT`. `*` (any run of characters) and
    /// `?` (exactly one) are wildcards and a pattern using them is matched as written, so `"nt*"`
    /// is the names that *start* with `nt`, and `"*"` is every module. Those two are the whole
    /// grammar: **every other character is literal**, including the rest of WinDbg's wildcard
    /// syntax (`[fd]`, `#`, `+`, `\`), so `"nt[fd]*"` matches a module actually called that and
    /// otherwise nothing.
    #[serde(default)]
    pub filter: Option<String>,
    /// Maximum rows in the whole listing, the loaded and unloaded halves sharing it (default 64,
    /// 1 to 2000). `loaded`, `matched` and `unloaded_matched` report the totals whatever this is,
    /// so a short listing is never mistaken for the whole table.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Resynchronise the debugger's inventory with the target before listing it (default false).
    /// The inventory holds the module loads the debugger *saw*, so a fresh kernel attach often
    /// lists `nt` and little else and a driver loaded before it reads as absent — pass this
    /// before concluding a module is not loaded. It finds modules **without fetching symbols**,
    /// and on a live target discards ones already loaded, so refresh first and load symbols after.
    /// The result's `refresh` reports it, including a resynchronisation that failed.
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `processes`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessesArgs {
    /// Maximum process rows to return (default 64, 1 to 2000). `total` reports the complete
    /// engine inventory, and `selected` is retained even when its row lies beyond this limit.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `threads`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ThreadsArgs {
    /// Select a user-mode process before listing its threads. Use exactly one namespace:
    /// `{ "engine_id": 1 }` for DbgEng's session-local id or `{ "system_id": 4242 }` for an
    /// operating-system PID. Omit this for the current process or on a kernel target.
    #[serde(default)]
    pub process: Option<structured::ContextIdSelector>,
    /// Maximum thread rows to return (default 128, 1 to 2000). `total` reports the complete
    /// inventory, and `selected` is retained even when its row lies beyond this limit.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `hang_triage`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HangTriageArgs {
    /// User-mode process to survey, in an explicit id namespace. Omit for the selected process;
    /// omit on a kernel target, whose rows are debugger processors.
    #[serde(default)]
    pub process: Option<structured::ContextIdSelector>,
    /// Maximum process-inventory rows returned (default 32, maximum 256). The selected process is
    /// retained separately even when its row lies beyond the cap.
    #[serde(default)]
    pub process_limit: Option<u32>,
    /// Maximum threads/processors to inspect (default 64, maximum 256). Every per-thread section
    /// reports partial coverage when this omits rows.
    #[serde(default)]
    pub thread_limit: Option<u32>,
    /// Stack frames per selected thread (default 16, maximum 128).
    #[serde(default)]
    pub frames: Option<u32>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `managed_triage`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedTriageArgs {
    /// Maximum managed-thread rows to retain (default 64, maximum 500). The section's `total`
    /// and `truncated` fields distinguish a bounded result from the complete inventory.
    #[serde(default)]
    pub thread_limit: Option<u32>,
    /// Maximum frames to retain in each managed, mixed and exception stack (default 64, maximum
    /// 500). Each stack reports its complete parsed total and truncation separately.
    #[serde(default)]
    pub frame_limit: Option<u32>,
    /// Maximum managed-module rows to retain (default 128, maximum 500).
    #[serde(default)]
    pub module_limit: Option<u32>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `managed_heap`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedHeapArgs {
    /// Optional SOS type substring. When present, object addresses are returned beside the type
    /// statistics so one can be passed directly to the companion object-inspection workflow.
    #[serde(default)]
    pub type_filter: Option<String>,
    /// Maximum type rows and object rows to retain (default 40, maximum 500).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `managed_object`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedObjectArgs {
    /// Managed object address from a filtered managed-heap result, as decimal or `0x`-prefixed
    /// hexadecimal.
    pub address: String,
    /// Ask SOS for GC roots as well as fields (default true). This can be expensive on a large
    /// heap, so set false when only object layout is needed.
    #[serde(default)]
    pub roots: Option<bool>,
    /// Maximum object-field rows and GC-root evidence lines to retain (default 64, maximum 500).
    /// Both sections report totals and truncation independently.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `virtual_memory`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VirtualMemoryArgs {
    /// Select a user-mode process in DbgEng's engine-id or the OS PID namespace. Omit for the
    /// selected process.
    #[serde(default)]
    pub process: Option<structured::ContextIdSelector>,
    /// Query only the region containing this address. Mutually exclusive with `start` and `end`.
    #[serde(default)]
    pub address: Option<String>,
    /// First address for a region listing (default 0). Use `continuation` from a previous result.
    #[serde(default)]
    pub start: Option<String>,
    /// Exclusive end of a region listing. Omit to continue to the target address-space boundary.
    #[serde(default)]
    pub end: Option<String>,
    /// Maximum region rows (default 128, maximum 2000). A truncated result returns a continuation.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MemorySearchPatternArg {
    /// Exact hexadecimal bytes, with no separators (for example `41424300`).
    Bytes { hex: String },
    /// A little-endian unsigned integer of width 1, 2, 4 or 8 bytes.
    Integer { value: String, width: u8 },
    /// A little-endian value using the selected target process's pointer width.
    Pointer { value: String },
    /// Seven-bit ASCII text. Non-ASCII input is refused rather than silently encoded as UTF-8.
    Ascii { text: String },
    /// UTF-8 text, without an implicit terminator.
    Utf8 { text: String },
    /// Little-endian UTF-16 text, without an implicit terminator.
    Utf16 { text: String },
}

/// Parameters for `search_memory`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchMemoryArgs {
    /// Select a user-mode process. Omit for the selected process.
    #[serde(default)]
    pub process: Option<structured::ContextIdSelector>,
    /// First address of the bounded search.
    pub start: String,
    /// Number of bytes to attempt (1 to 64 MiB). Holes remain visible and do not end the search.
    pub size: u64,
    pub pattern: MemorySearchPatternArg,
    /// Maximum match rows returned (default 64, maximum 1000). The scan still counts omitted
    /// matches and returns a continuation after the final included match.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `handles`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandlesArgs {
    /// Select a user-mode process. Omit for the selected process.
    #[serde(default)]
    pub process: Option<structured::ContextIdSelector>,
    /// Inspect this one handle value instead of enumerating. This can work on a recorded target
    /// when its dump carries handle data; object addresses are live-host evidence and stay absent.
    #[serde(default)]
    pub handle: Option<String>,
    /// For enumeration, return handles strictly above this value (the previous continuation).
    #[serde(default)]
    pub after: Option<String>,
    /// Maximum rows returned (default 128, maximum 2000).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Parameters for `registers`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistersArgs {
    /// Include every register the engine knows, not just the integer ones: x87 and vector
    /// registers, and subregister views such as `eax` within `rax`. Off by default because on
    /// x64 that is several hundred entries — the `r` text is unaffected either way.
    #[serde(default)]
    pub all: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteRegisterArgs {
    /// Full architecture register name: for example `rax`, `rip`, `x0`, `x30`, `sp`, or `pc`.
    /// Subregisters and aliases such as `eax`, `w0`, `fp`, and `lr` are refused.
    pub name: String,
    /// Unsigned decimal or 0x-prefixed hexadecimal value.
    pub value: String,
    /// Optional compare-and-swap guard. The write is refused without mutation unless the register
    /// currently equals this value.
    #[serde(default)]
    pub expected: Option<String>,
    /// Temporary process/thread selection, restored after readback. A frame is refused because
    /// writing a historical frame's unwind context has no defined target-side effect.
    #[serde(default)]
    pub context: Option<structured::ContextSelector>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathArgs {
    /// Filesystem path to the dump (.dmp) or TTD trace (.run) file.
    pub path: String,
}

/// `attach_kernel`'s target, named one of two ways. Exactly one is required, and that is checked
/// at runtime rather than in the schema — see [`crate::kdconn::select`] for why.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectionArgs {
    /// Raw kernel debugging connection string, e.g. "net:port=50000,key=<w.x.y.z>". Pass exactly
    /// one of `connection` or `profile`. This puts the target's KDNET key in this request — and
    /// so into whatever transcript the client keeps — so prefer `profile` when the host has one
    /// configured. Never invent a key: ask the user for the string, or for a profile name.
    #[serde(default)]
    pub connection: Option<String>,
    /// Name of a kernel connection configured on this host, e.g. "ctf-vm", which this server
    /// resolves locally so the key never appears in this request. Pass exactly one of
    /// `connection` or `profile`. A wrong or absent name is answered with the names that do
    /// exist, so guessing costs one call rather than a leaked key.
    #[serde(default)]
    pub profile: Option<String>,
    /// Experimental KDNET lab mode: request one break on DbgEng's English connection
    /// announcement, without INITIAL_BREAK or the extra attach resume. Only for a known-running
    /// hypervisor target; text-dependent, not a readiness guarantee. Default false.
    #[serde(default)]
    pub experimental_break_on_connect: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachProcessArgs {
    /// Process ID to attach to. Pass exactly one of `pid` or `name`.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Exact executable basename, matched case-insensitively (for example `notepad.exe`). Pass
    /// exactly one of `pid` or `name`. An ambiguous name is refused with candidate PIDs.
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LaunchArgs {
    /// Full command line of the program to launch under the debugger.
    pub command_line: String,
    /// Initial directory for the new process. Omit to inherit the server's directory.
    #[serde(default)]
    pub working_directory: Option<String>,
    /// Complete replacement environment for the new process. Omit to inherit the server's
    /// environment; supplying a map replaces it rather than overlaying it, and `{}` creates an
    /// empty environment. Names and values are passed directly, without shell interpolation.
    #[serde(default)]
    pub environment: Option<BTreeMap<String, String>>,
    /// Whether child processes join this debugging session. Defaults to `ignore`.
    #[serde(default)]
    pub children: LaunchChildren,
}

#[derive(Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LaunchChildren {
    #[default]
    Ignore,
    Debug,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDumpArgs {
    /// Windows host path to write. Relative paths are resolved in the engine worker and the
    /// absolute final path is returned.
    pub path: String,
    /// User or kernel dump content. The selected family must match the current target.
    pub content: structured::DumpContent,
    /// Permit replacement of an existing path. Defaults to false and is enforced by DbgEng.
    #[serde(default)]
    pub overwrite: Option<bool>,
    /// Which stopped session to capture. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecuteArgs {
    /// Raw debugger command to run (e.g. "!analyze -v", "u rip", "dt nt!_EPROCESS").
    pub command: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

fn guarded_location(
    location: Option<String>,
    coordinate: &Option<structured::ImageCoordinate>,
    session: Option<&str>,
) -> Result<String, String> {
    match (location, coordinate) {
        (Some(value), None) if !value.trim().is_empty() => Ok(value),
        (None, Some(_)) if session.is_some_and(|s| !s.trim().is_empty()) => Ok(String::new()),
        (None, Some(_)) => Err("coordinate requires an explicit session_id".into()),
        _ => Err("provide exactly one location: address/expression or coordinate".into()),
    }
}

/// `open_sk_capture`'s arguments.
///
/// The three ways of naming a capture are three fields here and **one value** by the time anything
/// acts on them ([`crate::savedstate::CaptureSpec::one_of`]): the tool resolves them, refuses
/// anything but exactly one, and the worker is handed the choice already made.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkCaptureArgs {
    /// The Hyper-V virtual machine whose checkpoint to read. Needs Hyper-V on this host.
    #[serde(default)]
    pub vm: Option<String>,
    /// Which checkpoint of that VM. Omit for its most recent one. Only with `vm`.
    #[serde(default)]
    pub snapshot: Option<String>,
    /// A `.vmrs` file, named directly. A checkpoint copied off the Hyper-V host reads the same
    /// way here as on it.
    #[serde(default)]
    pub vmrs: Option<String>,
    /// The older capture pair's memory file. Give `vsv` with it.
    #[serde(default)]
    pub bin: Option<String>,
    /// The older capture pair's device-state file. Give `bin` with it.
    #[serde(default)]
    pub vsv: Option<String>,
    /// The `securekernel.exe` the captured guest was running, on this host's disk — usually
    /// `C:\Windows\System32\securekernel.exe` when the builds match.
    pub image: String,
    /// A Windows SDK root to take `vmsavedstatedumpprovider.dll` from. Omit to search the
    /// installed kits.
    #[serde(default)]
    pub kit: Option<String>,
    /// A particular SDK version, e.g. "10.0.26100.0". Omit for the newest one that has the
    /// provider.
    #[serde(default)]
    pub kit_version: Option<String>,
    /// Which virtual processor's saved registers the VTL1 page-table root comes from. Default 0.
    #[serde(default)]
    pub vp: Option<u32>,
    /// Which VTL to read. Default 1, which is where the Secure Kernel is.
    #[serde(default)]
    pub vtl: Option<u8>,
    /// Also reach the loader list *structurally* — the entry whose base is the identified
    /// image's, followed by its `Blink` — and report whether it agrees with the debugger data
    /// block. A second route to one answer, costing a scan of the mapped pages.
    #[serde(default)]
    pub cross_check: bool,
    /// Open the image in the debugger and load its PDB, so addresses here have names. Needs a
    /// reachable symbol store; the decode is the same either way.
    #[serde(default)]
    pub symbols: bool,
    /// A symbol path for that engine, replacing the default rather than adding to it. Only when
    /// PDB loading is enabled for this capture.
    #[serde(default)]
    pub symbol_path: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkReadArgs {
    /// Guest virtual address in the captured VTL1 (decimal, or "0x"-hex).
    pub address: String,
    /// How many bytes, 1 to 65536. Whole or nothing: a range reaching a page the capture does not
    /// carry is refused rather than answered short.
    #[schemars(range(min = 1, max = 65536))]
    pub size: u32,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkSymbolArgs {
    /// A symbol in the Secure Kernel image, unqualified — the module name is the engine's and is
    /// applied here.
    #[serde(default)]
    pub name: Option<String>,
    /// A guest virtual address to name instead (decimal, or "0x"-hex).
    #[serde(default)]
    pub address: Option<String>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveOpenArgs {
    /// Exact build profile JSON, or a bounded directory from which the current image is selected.
    pub profile: String,
    /// Register-control provider command. `{vp}` and `{partition_id}` are replaced with values
    /// selected and discovered by the worker. `{cr3}` requires the optional CR3 assertion below;
    /// otherwise the provider must discover CR3 and report it in its hello.
    pub control_transport: String,
    /// Command line for the live VTL1 physical-memory source child. `{vp}`, `{partition_id}` and
    /// `{cr3}` are replaced only after the provider identity has been validated. `{vmwp_pid}` and
    /// `{partition_handle}` come only from this worker's guarded vmwp discovery.
    pub live_transport: String,
    /// Optional assertion for the current host `vmwp.exe` process id. The server resolves the PID
    /// from `vm_id`; a supplied value must match.
    #[serde(default)]
    pub vmwp_pid: Option<u32>,
    /// Optional assertion for the per-boot VID partition pointer discovered inside `vmwp`.
    #[serde(default)]
    pub dispatcher_vnd: Option<String>,
    /// Canonical GUID of the exact disposable VM.
    pub vm_id: String,
    /// Optional assertion for the Hyper-V partition id discovered by the worker.
    #[serde(default)]
    pub partition_id: Option<String>,
    /// Optional assertion for the VTL1 page-table root reported by the register provider.
    #[serde(default)]
    pub expected_cr3: Option<String>,
    /// Allow a natural-flow stop to enter through a different, nonzero page-aligned CR3. This is
    /// required for a VTL1 user-to-Secure-Kernel exception or syscall transition. The paused
    /// baseline must still match `expected_cr3` exactly. The live-memory source must match it
    /// unless transition mode is enabled; that mode starts validation at `expected_cr3`, and a
    /// redirected stop still requires that root exactly.
    #[serde(default)]
    pub allow_transition_cr3: bool,
    /// Virtual processor to control. Defaults to VP 0. The native event must report this VP.
    #[serde(default)]
    pub vp: Option<u32>,
    /// Additional virtual processors to arm with the same guarded breakpoint set. Values must be
    /// distinct from `vp`; the worker starts one independently validated provider per VP and caps
    /// the whole selected set at 16 VPs.
    #[serde(default)]
    pub additional_vps: Vec<u32>,
    /// Hardware debug-register slots (`0..=3`) another controller owns on the selected VPs, such
    /// as a VTL0 kernel debugger's processor breakpoint. DR0-DR3 and DR6 are one set per VP
    /// shared across VTLs, so this session never writes, arms or borrows a reserved slot and reads
    /// DR6 only through its own. At most three may be reserved.
    #[serde(default)]
    pub reserved_hardware_slots: Vec<u8>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkKdOpenArgs {
    /// Exact build profile containing the guarded vmwp and vid discovery sites.
    pub profile: String,
    /// Register provider command. The worker expands `{vp}` and `{partition_id}` after discovery.
    pub control_transport: String,
    /// Live VTL1 memory provider command. The worker expands `{vp}`, `{partition_id}` and `{cr3}`
    /// from the validated provider identity, and `{vmwp_pid}` plus `{partition_handle}` from its
    /// guarded vmwp discovery.
    pub live_transport: String,
    /// Canonical GUID of the exact disposable VM.
    pub vm_id: String,
    /// Optional assertion for the current vmwp PID resolved from `vm_id`.
    #[serde(default)]
    pub vmwp_pid: Option<u32>,
    /// Optional assertion for the worker-discovered dispatcher VND.
    #[serde(default)]
    pub dispatcher_vnd: Option<String>,
    /// Optional assertion for the worker-discovered partition ID.
    #[serde(default)]
    pub partition_id: Option<String>,
    /// Optional assertion for the provider-reported VTL1 CR3.
    #[serde(default)]
    pub expected_cr3: Option<String>,
    /// Virtual processor to expose. Defaults to VP 0.
    #[serde(default)]
    pub vp: Option<u32>,
    /// Initial stop mode. Defaults to natural guest execution; redirect must be selected explicitly.
    #[serde(default)]
    pub arm_mode: crate::sklive::ArmMode,
    /// WinDbg connection bound. Defaults to 30 seconds.
    #[serde(default)]
    pub connect_timeout_ms: Option<u64>,
    /// Maximum KD silence while serving. Defaults to 300 seconds.
    #[serde(default)]
    pub idle_timeout_ms: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveBreakpointArgs {
    /// Architectural debug-register slot, in `0..=3`.
    pub slot: u8,
    /// Exact VTL1 virtual address to stop before, decimal or `0x` hexadecimal.
    pub address: String,
    /// Exact 1..=15 instruction bytes expected there, as hexadecimal with optional spaces or `-`.
    pub bytes: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveArmArgs {
    /// Exact VTL1 virtual address to stop before, decimal or `0x` hexadecimal.
    pub address: String,
    /// Exact 1..=15 instruction bytes expected there, as hexadecimal with optional spaces or `-`.
    pub bytes: String,
    /// Debug-register slot for the primary breakpoint. Defaults to DR0.
    #[serde(default)]
    pub slot: Option<u8>,
    /// Further guarded execution breakpoints. Natural mode can arm up to four distinct slots and
    /// addresses; redirect mode accepts only the primary breakpoint.
    #[serde(default)]
    pub additional_breakpoints: Vec<SkLiveBreakpointArgs>,
    /// How the breakpoint is reached. Defaults to `natural`, which leaves RIP untouched and
    /// preserves real guest progress. `redirect` moves RIP deliberately and later restores it.
    #[serde(default)]
    pub mode: crate::sklive::ArmMode,
    /// Which live Secure Kernel session to arm. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveContinueToBreakpointsArgs {
    /// The opaque epoch from the current stopped record. It is consumed exactly once.
    pub epoch: String,
    /// Exact VTL1 virtual address to stop before, decimal or `0x` hexadecimal.
    pub address: String,
    /// Exact 1..=15 instruction bytes expected there, as hexadecimal with optional spaces or `-`.
    pub bytes: String,
    /// Debug-register slot for the primary replacement breakpoint. Defaults to DR0.
    #[serde(default)]
    pub slot: Option<u8>,
    /// Further guarded replacement breakpoints, up to four distinct slots and addresses total.
    #[serde(default)]
    pub additional_breakpoints: Vec<SkLiveBreakpointArgs>,
    /// Which live Secure Kernel session owns the stopped epoch. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveSoftwareBreakpointArgs {
    /// Exact VTL1 virtual address whose first byte will be replaced by `INT3`.
    pub address: String,
    /// Exact 1..=15-byte instruction currently at `address`.
    pub bytes: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveContinueToSoftwareBreakpointsArgs {
    /// The opaque epoch from the current stopped record. It is consumed exactly once.
    pub epoch: String,
    /// Primary guarded instruction to patch for one execution interval.
    pub address: String,
    /// Exact 1..=15-byte instruction currently at `address`.
    pub bytes: String,
    /// Further guarded instructions, up to 64 distinct addresses total.
    #[serde(default)]
    pub additional_breakpoints: Vec<SkLiveSoftwareBreakpointArgs>,
    /// Which live Secure Kernel session owns the stopped epoch. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveEpochArgs {
    /// The opaque epoch from the current stopped record. It is consumed exactly once.
    pub epoch: String,
    /// Which live Secure Kernel session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveStepArgs {
    /// The opaque epoch from the current stopped record. It is consumed exactly once.
    pub epoch: String,
    /// Exact current RIP for a repeated step. Supply this together with `bytes` after the first
    /// single-step stop; it may also be supplied for the first step.
    #[serde(default)]
    pub address: Option<String>,
    /// Exact 1..=15 instruction bytes at `address`, as hexadecimal with optional spaces or `-`.
    #[serde(default)]
    pub bytes: Option<String>,
    /// Allowed RIP values after the instruction executes. Omit for address plus byte length;
    /// branches may name at most four distinct destinations. A CR3 write is stepped over with a
    /// temporary breakpoint and accepts only its linear successor.
    #[serde(default)]
    pub expected_rips: Vec<String>,
    /// Which live Secure Kernel session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveReadArgs {
    /// Guest virtual address in live VTL1, decimal or `0x` hexadecimal.
    pub address: String,
    /// How many bytes to read while the stop is held, 1 to 65536.
    #[schemars(range(min = 1, max = 65536))]
    pub size: u32,
    /// Which live Secure Kernel session to read. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkLiveWriteArgs {
    /// The opaque epoch from the current stopped record. The write does not consume it.
    pub epoch: String,
    /// Guest virtual address in the stopped VTL1 address space, decimal or `0x` hexadecimal.
    pub address: String,
    /// Exact bytes required at `address`, as hexadecimal with optional spaces or `-`.
    pub expected: String,
    /// Same-length replacement bytes. They are read back immediately and restored before any
    /// guest execution is released.
    pub bytes: String,
    /// Which live Secure Kernel session owns the stop. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

fn parse_guarded_write_bytes(name: &str, text: &str) -> Result<Vec<u8>, String> {
    let compact: String = text
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != '-')
        .collect();
    if compact.is_empty() || compact.len() > 128 || !compact.len().is_multiple_of(2) {
        return Err(format!(
            "{name} must contain 1..=64 whole hexadecimal bytes"
        ));
    }
    if !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{name} contains a non-hexadecimal byte"));
    }
    (0..compact.len())
        .step_by(2)
        .map(|at| {
            u8::from_str_radix(&compact[at..at + 2], 16)
                .map_err(|_| format!("{name} contains a non-hexadecimal byte"))
        })
        .collect()
}

fn parse_live_breakpoints(
    address: &str,
    bytes: &str,
    slot: Option<u8>,
    additional: &[SkLiveBreakpointArgs],
    mode: crate::sklive::ArmMode,
) -> Result<Vec<crate::sklive::BreakpointGuard>, String> {
    let mut breakpoints = vec![crate::sklive::BreakpointGuard {
        slot: slot.unwrap_or(0),
        instruction: crate::sklive::InstructionGuard {
            address: crate::skcontrol::HexU64(parse_u64(address)?),
            bytes: crate::skdispatch::parse_hex_bytes(bytes).map_err(|error| error.to_string())?,
        },
    }];
    for breakpoint in additional {
        breakpoints.push(crate::sklive::BreakpointGuard {
            slot: breakpoint.slot,
            instruction: crate::sklive::InstructionGuard {
                address: crate::skcontrol::HexU64(parse_u64(&breakpoint.address)?),
                bytes: crate::skdispatch::parse_hex_bytes(&breakpoint.bytes)
                    .map_err(|error| error.to_string())?,
            },
        });
    }
    crate::sklive::validate_breakpoints(&breakpoints, mode).map_err(|error| error.to_string())?;
    Ok(breakpoints)
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadMemoryArgs {
    /// Virtual address (decimal or 0x-hex).
    #[serde(default)]
    pub address: Option<String>,
    /// Identity-guarded image location. Requires an explicit session and no other location.
    #[serde(default)]
    pub coordinate: Option<structured::ImageCoordinate>,
    /// Number of bytes to read.
    pub size: u32,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteMemoryArgs {
    /// Virtual address (decimal or 0x-hex).
    #[serde(default)]
    pub address: Option<String>,
    /// Identity-guarded image location. Requires an explicit session and no other location.
    #[serde(default)]
    pub coordinate: Option<structured::ImageCoordinate>,
    /// Bytes to write, as pairs of hexadecimal digits. Whitespace and `-` separators are allowed.
    pub data: String,
    /// Optional expected old bytes in the same format. A mismatch refuses the write without
    /// mutation. This must be exactly the same length as `data`.
    #[serde(default)]
    pub expected: Option<String>,
    /// Temporary process/thread selection, restored after bounded readback.
    #[serde(default)]
    pub context: Option<structured::ContextSelector>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WalkMemoryArgs {
    /// Walk these addresses exactly, in this order. The bulk read: pass the pointers you already
    /// have and get a value for each, with the unreadable ones marked instead of ending the walk.
    /// Each is decimal, "0x"-hex, or the debugger's backtick form ("ffffc00f`6ec02f90"); a bare
    /// run of 8+ hex digits is read as hex. Mutually exclusive with `start`.
    #[serde(default)]
    pub addresses: Option<Vec<String>>,
    /// Where an array or a chain starts. An address, or any expression `?` evaluates — a symbol
    /// ("MessageManager!g_Table"), an offset from one, or "poi(<head>)" when the list head is a
    /// link rather than a node. Needs `stride` or `next_offset` beside it.
    #[serde(default)]
    pub start: Option<String>,
    /// Array mode: bytes from one element to the next. Negative walks downwards.
    #[serde(default)]
    pub stride: Option<i64>,
    /// Chain mode: byte offset within a node of the pointer to the next node (0 for a
    /// `_LIST_ENTRY.Flink` at the top of the structure).
    #[serde(default)]
    pub next_offset: Option<i64>,
    /// Most nodes to walk (default 64, max 1024). Not for `addresses`, which is its own count.
    #[serde(default)]
    pub count: Option<u32>,
    /// Values to read out of each node. Omit for one pointer at offset 0 — or, for a chain,
    /// nothing beyond the links it already reports.
    #[serde(default)]
    pub fields: Option<Vec<walk::FieldArg>>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DisassembleArgs {
    /// Address or symbol to disassemble at; uses the current instruction pointer if omitted.
    #[serde(default)]
    pub address: Option<String>,
    /// How many instructions to disassemble (default 16, maximum 128).
    #[serde(default)]
    pub count: Option<u32>,
    /// Resolve PDB source lines for returned instructions. Off by default because it may fetch
    /// symbols and performs one bounded lookup per instruction.
    #[serde(default)]
    pub source: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// The most instructions `disassemble` will render, and its default.
///
/// `u` shows eight and then wants repeating, which is a rhythm built for someone pressing enter;
/// a caller reading values wants a block. The cap is the same argument as `backtrace`'s — the
/// instructions are values now, and an uncapped typed answer is an uncapped bill — but the
/// numbers are lower, because an instruction record is wider than a frame and a disassembly that
/// needs 128 of them is really a request for `uf` through `execute`.
const MAX_DISASSEMBLE_COUNT: u32 = 128;
const DEFAULT_DISASSEMBLE_COUNT: u32 = 16;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DxArgs {
    /// Data-model (LINQ) expression, e.g. "@$cursession.TTD.Calls(\"ntdll!*\")".
    pub expression: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

// **Refuses unknown fields, and it is the second struct here to do so.** The criterion is
// `DebugBatchArgs`' own: serde drops an unknown field silently, and every other tool's typo costs a
// wrong *answer* while these two cost the **target**. A misspelt `command` here is a breakpoint
// that stops instead of logging and continuing -- on a live kernel that halts the machine and
// leaves it halted, which is exactly what a caller asking for `gc` was avoiding. Measured the hard
// way: a `command` this struct did not have was accepted and dropped through a whole
// investigation, and the stopped target it produced was read as a defect in `gc` itself.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BreakpointArgs {
    /// Breakpoint location: symbol, address, or expression (e.g. "nt!NtCreateFile").
    #[serde(default)]
    pub expression: Option<String>,
    /// Command to run on each hit; end it with `gc` to log and continue rather than stop.
    #[serde(default)]
    pub command: Option<String>,
    /// Identity-guarded image location. Requires an explicit session and no other location.
    #[serde(default)]
    pub coordinate: Option<structured::ImageCoordinate>,
    /// Remove the breakpoint the first time it is hit, so it stops the target once.
    ///
    /// This is `bp /1` as a parameter. It used to be reachable by putting `/1` in `expression`,
    /// which worked only because the location was interpolated into a command line; it is not a
    /// location, so it goes here instead.
    #[serde(default)]
    pub one_shot: Option<bool>,
    /// Stop only on the nth arrival: 1 (the default) stops every time, 5 stops on the fifth.
    ///
    /// `bp`'s trailing `Passes` argument. Its remaining options have no typed equivalent — `/p`,
    /// `/c` and `/C` have no setter on the engine's breakpoint interface, and `/t` takes an
    /// ETHREAD where the engine's filter takes a thread id — so a raw `bp` is still the way to
    /// reach those.
    #[serde(default)]
    pub pass_count: Option<u32>,
    /// Watch a region instead of an address in code — `ba`, as parameters. Omit for a code
    /// breakpoint. `{"access": "write", "size": 4}` watches four bytes from the location above.
    #[serde(default)]
    pub watch: Option<structured::WatchRequest>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

// **Refuses unknown fields, by [`BreakpointArgs`]' criterion and not by habit.** A dropped field
// here is a removal that did not happen on a target the caller then resumes or detaches, which is
// the same currency that struct's comment is denominated in: a wrong answer against a live `int 3`.
//
// The two selectors are `Option`s rather than one enum because a tagged union renders as a schema
// composition clients handle unevenly (the note above [`SessionArgs`]), and the combination the
// enum would make unspellable is refused in the tool instead — including *neither*, which an enum
// could not have caught either.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClearBreakpointsArgs {
    /// Breakpoint ids to remove, as the debugger numbers them (what `bc` takes).
    #[serde(default)]
    pub ids: Option<Vec<u32>>,
    /// Remove every breakpoint the session holds. Pass this or `ids`, not both and not neither.
    #[serde(default)]
    pub all: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetBreakpointEnabledArgs {
    /// Breakpoint id to update.
    pub id: u32,
    /// `true` arms it; `false` keeps its parameters but prevents it from firing.
    pub enabled: bool,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventFilterExecutionArg {
    Break,
    SecondChanceBreak,
    Output,
    Ignore,
    Remove,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventFilterContinuationArg {
    Handled,
    NotHandled,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetEventFilterArgs {
    /// Global index of a non-exception specific-event filter. Pass this or `exception_code`.
    #[serde(default)]
    pub event_index: Option<u32>,
    /// Exception code (unsigned decimal or 0x-hex). Stable when arbitrary-filter indexes move.
    #[serde(default)]
    pub exception_code: Option<String>,
    pub execution: EventFilterExecutionArg,
    pub continuation: EventFilterContinuationArg,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PositionArgs {
    /// TTD position to travel to, e.g. "12:0" or "0" for the start of the trace.
    pub position: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordArgs {
    /// Directory to write the .run/.idx trace files into.
    pub out_dir: String,
    /// Program (with optional arguments) to launch and record.
    pub target: String,
    /// Extra environment variables for the recorded target, each as "KEY=VALUE".
    /// Useful when the target refuses to run without a specific environment (e.g. a Qt
    /// app that needs `QT_QPA_PLATFORM_PLUGIN_PATH`, or an anti-analysis env guard).
    #[serde(default)]
    pub env: Vec<String>,
    /// Working directory for the recorded target (defaults to TTD.exe's cwd). Set this
    /// when the target loads resources relative to its own directory.
    #[serde(default)]
    pub working_dir: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TtdCallsArgs {
    /// Function symbol or wildcard pattern to find calls to, e.g.
    /// "kernelbase!CreateFileW" or "ntdll!Nt*"; several, separated by commas, list their calls
    /// together. If any one matches no symbol, the whole query fails.
    pub function: String,
    /// Most calls to return, in trace order (default 50, maximum 1000). The answer still counts
    /// every call the query found.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Decode calls to a known API by its signature (default true); false lists the raw words
    /// only.
    #[serde(default)]
    pub decode: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TtdMemoryArgs {
    /// Start virtual address of the range to watch (decimal or 0x-hex).
    pub address: String,
    /// Number of bytes in the range.
    pub size: u32,
    /// Optional access filter, as TTD takes it: `r`(ead), `w`(rite), `rw`, `e`(xecute), `rwe` or
    /// `ec` (execute/change). Omit for `rwe`, every access.
    #[serde(default)]
    pub mode: Option<String>,
    /// Most accesses to return, in trace order (default 50, maximum 1000). The answer still counts
    /// every access the query found.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TtdEventsArgs {
    /// Most events to return, in trace order (default 50, maximum 1000). The answer still counts
    /// every event.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TtdConsoleArgs {
    /// Also return writes to handles that are not a standard stream — files, pipes and devices
    /// the program opened itself. Off by default.
    #[serde(default)]
    pub all_handles: Option<bool>,
    /// Most write calls to read (default 200, maximum 2000).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TtdOriginArgs {
    /// Trace bytes of memory starting here (decimal or 0x-hex). Give this or `register`.
    #[serde(default)]
    pub address: Option<String>,
    /// How many bytes at `address` to trace (default 1, maximum 64).
    #[serde(default)]
    pub size: Option<u32>,
    /// Trace a register instead, by name: a general-purpose one (`rax`, `eax`, `al`, `x8`, `w8`)
    /// or a vector one (`xmm0`, `q0`, `d0`).
    #[serde(default)]
    pub register: Option<String>,
    /// The position to trace back from, as TTD prints one (`36:202B`). Omit for the current one.
    #[serde(default)]
    pub position: Option<String>,
    /// Most hops to follow before stopping (default 32, maximum 256).
    #[serde(default)]
    pub max_steps: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TtdWrittenCodeArgs {
    /// Search only the range starting here (decimal or 0x-hex), with `size`. Omit both to search
    /// the whole address space.
    #[serde(default)]
    pub address: Option<String>,
    /// Number of bytes in the range.
    #[serde(default)]
    pub size: Option<u32>,
    /// Most blocks of each kind to return, in the order they first ran (default 50, maximum
    /// 1000). The answer still counts every block.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Rows a TTD listing returns when the caller names no `limit`, and the most it will return.
const DEFAULT_TTD_ROWS: u32 = 50;
const MAX_TTD_ROWS: u32 = 1000;
/// Write calls `ttd_console` reads by default, and at most.
const DEFAULT_CONSOLE_WRITES: u32 = 200;
const MAX_CONSOLE_WRITES: u32 = 2000;
/// Hops `ttd_origin` follows by default, and at most.
const DEFAULT_ORIGIN_STEPS: u32 = 32;
const MAX_ORIGIN_STEPS: u32 = 256;
/// The widest memory range `ttd_origin` traces in one call.
const MAX_ORIGIN_BYTES: u32 = 64;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecodeIoctlArgs {
    /// 32-bit IOCTL control code (decimal or 0x-hex), e.g. "0x70000".
    pub code: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SymbolPathArgs {
    /// Symbol search path to apply: a directory holding a module's PDB, a
    /// `srv*downstream*server` spec, or a `;`-separated list. Point it at the folder
    /// whose PDB matches the module's PDB GUID so `module!Symbol` names resolve. Must be
    /// reachable from THIS (debugger) host — symbols are not pulled from the target over
    /// the KD wire.
    pub path: String,
    /// Append to the existing path (default true) rather than replacing it. Appending
    /// keeps the OS/`nt` symbol server already configured.
    #[serde(default)]
    pub append: Option<bool>,
    /// Optional `.reload` argument applied after setting the path, e.g. "/f HEVD.sys" to
    /// force-load one module's symbols. Omit to reload all deferred modules.
    #[serde(default)]
    pub reload: Option<String>,
    /// Whether this client's subsequently opened sessions should start with this path setting.
    /// Omit to change only this session (the existing behavior), true to remember this `path` and
    /// `append` pair, or false to clear a setting remembered earlier. The current session must
    /// accept the change before either update takes effect. `reload` is always session-only.
    #[serde(default)]
    pub for_new_sessions: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolFindTagArgs {
    /// Pool tag to find, either way a listing names one: 1..4 ASCII bytes, e.g. "Tgsm", or the
    /// `raw_tag` form — "0x" and the four bytes as hex, e.g. "0x5467736d". Both are in memory
    /// order, so a driver whose source passes the C literal 'msgT' appears as "Tgsm".
    /// Prefer `raw_tag` when copying from a table: a tag containing "." is a *rendering* of
    /// bytes that cannot be printed, and querying it finds literal "." bytes instead.
    pub tag: String,
    /// Restrict to one allocator: true = paged only, false = nonpaged only. Omit for both.
    #[serde(default)]
    pub paged: Option<bool>,
    /// Force a fresh walk instead of reusing this session's cached snapshot (default false).
    /// Walking every pool page is expensive, so a snapshot is cached and reused; pass this
    /// after letting the target run, when the cached view describes a target that has moved.
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Stop a newly started pool walk as soon as this many matching allocated chunks have been
    /// decoded. Must be nonzero. A cached snapshot is still reused, and `matches` and
    /// `total_bytes` are then everything that walk reached; `limit` below controls only how many
    /// rows are printed.
    #[serde(default)]
    pub stop_after_matches: Option<NonZeroU32>,
    /// Maximum rows to print (default 64).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolChunkArgs {
    /// Address to locate, in any form the debugger prints or accepts: a backtick address
    /// ("ffffc00f`6ec02f90"), a bare hex run, "0x"-hex, or decimal. A bare run of 8+ hex
    /// digits is read as hex, following WinDbg's convention.
    pub address: String,
    /// Force a fresh walk instead of reusing this session's cached snapshot (default false).
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolCensusArgs {
    /// Force a fresh walk instead of reusing this session's cached snapshot (default false).
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Maximum tags to print (default 40).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolDiagnosticsArgs {
    /// Case-insensitive substring to narrow the diagnostics to, e.g. a heap address
    /// ("ffff8c8f0d300000") or a phrase ("cannot fully discover heap"). Omit for all.
    #[serde(default)]
    pub filter: Option<String>,
    /// Maximum lines to print (default 60).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Force a fresh walk instead of reusing this session's cached snapshot (default false).
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeapListArgs {
    /// Force a fresh snapshot instead of reusing the one cached for this stopped target.
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeapBackendArg {
    Lfh,
    Vs,
    Segment,
    Large,
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeapStateArg {
    Allocated,
    ReusableFree,
    CachedFree,
    Unreadable,
    Uncommitted,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeapAllocationsArgs {
    /// Optional Segment Heap root address.
    #[serde(default)]
    pub heap: Option<String>,
    #[serde(default)]
    pub backend: Option<HeapBackendArg>,
    /// Defaults to `allocated`.
    #[serde(default)]
    pub state: Option<HeapStateArg>,
    #[serde(default)]
    pub min_capacity: Option<u64>,
    #[serde(default)]
    pub max_capacity: Option<u64>,
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Maximum rows to return (default 64, maximum 2000).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeapChunkArgs {
    /// Address anywhere in the allocator header or user capacity.
    pub address: String,
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeapCensusArgs {
    /// Optional Segment Heap root address.
    #[serde(default)]
    pub heap: Option<String>,
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Maximum groups to return (default 40, maximum 2000).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeapDiagnosticsArgs {
    /// Optional Segment Heap root address.
    #[serde(default)]
    pub heap: Option<String>,
    /// Case-insensitive substring applied to diagnostic categories and kept examples.
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub refresh: Option<bool>,
    /// Maximum rows to return (default 60, maximum 2000).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CrashTriageArgs {
    /// How many stack frames to walk (default 16, maximum 128). The default reaches past the
    /// kernel's own bug-check path to the driver frame on every crash seen so far; raise it for a
    /// deep stack where it does not.
    #[serde(default)]
    pub frames: Option<u32>,
    /// Run `!analyze -v` and report its conclusions beside the engine's values (default true).
    /// It is what supplies the pool tag, the failure bucket and the per-parameter explanations,
    /// and it is also the slow part — set false for a fast answer of code, parameters and frames.
    /// It is also what re-selects the faulting context on the bug checks that carry one, so with
    /// false the stack is whichever context the session currently has selected. On a freshly
    /// opened dump those are the same thing; on a session where the context has been moved
    /// (`.thread`, `~Ns`, `.cxr`) they are not.
    #[serde(default)]
    pub analyze: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExceptionTriageArgs {
    /// How many stack frames to walk (default 16, maximum 128). The default reaches past the CRT's
    /// and the exception dispatcher's own frames to the throw site on every fault seen so far.
    #[serde(default)]
    pub frames: Option<u32>,
    /// Search the crashing thread's stack for a C++ throw the fault buried (default true).
    ///
    /// It is what finds the answer on the ordinary unhandled-exception crash, where the record the
    /// debugger sees is the CRT's fail-fast and the throw's own record is a local of an earlier
    /// frame. Set false to skip the only search this tool does.
    ///
    /// The search runs on that fault shape alone — `abort`'s fail-fast, carrying none of WIL's
    /// fields — and not on any fault whose own record holds no throw. A C++ record outlives the
    /// frames that held it, so scanning after an access violation can turn up one an earlier
    /// `try`/`catch` dealt with years of instructions ago and report it as the cause.
    #[serde(default)]
    pub scan_stack: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecodeErrorReportingArgs {
    /// A 32-bit status value: an HRESULT, an NTSTATUS, or a Win32 error — e.g. "0x80670015".
    /// 0x-hex, or decimal signed or unsigned ("-2147024891" is 0x80070005, as an HRESULT held in a
    /// `LONG` prints). A 64-bit sign-extended value is accepted and truncated, since that is how
    /// one arrives in an exception parameter.
    pub code: String,
}

/// The most frames `crash_triage` will walk, and its default.
///
/// The cap is not about cost — a stack walk is cheap — but about the answer staying readable: a
/// triage is a summary, and a caller who wants the whole stack of a 200-frame recursion wants
/// `backtrace`. The default is deep enough to clear the kernel's bug-check preamble (`KeBugCheckEx`
/// over `KiBugCheckDispatch` over a fault handler over the allocator) and reach the driver.
const MAX_TRIAGE_FRAMES: u32 = 128;
const DEFAULT_TRIAGE_FRAMES: u32 = 16;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BacktraceArgs {
    /// How many frames to walk (default 32, maximum 256).
    #[serde(default)]
    pub frames: Option<u32>,
    /// Temporarily select a process and/or thread for this stack only. Each id names its namespace
    /// explicitly: `{ "engine_id": 0 }` or `{ "system_id": 1234 }`. Thread engine ids are local
    /// to the selected (or current) process. The prior process, thread and frame scope are restored
    /// before the call returns, and the result reports whether that restoration was confirmed.
    #[serde(default)]
    pub context: Option<structured::ContextSelector>,
    /// Resolve PDB source lines for returned frames. Off by default because it may fetch symbols
    /// and performs one bounded lookup per frame.
    #[serde(default)]
    pub source: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StackLineageArgs {
    /// How many frames to correlate (default 32, maximum 256).
    #[serde(default)]
    pub frames: Option<u32>,
    /// Operating-system thread id to inspect. Omit to inspect the already-selected current thread.
    #[serde(default)]
    pub thread_system_id: Option<u32>,
    /// Register context to inspect. `current` uses the selected or named thread;
    /// `stored_exception` uses a crash dump's stored exception context.
    #[serde(default)]
    pub context: Option<crate::lineage::ContextSource>,
    /// Which stopped live or dump x64 user session to inspect. Omit for the current session.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CurrentLocationArgs {
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvaluateArgs {
    /// MASM expression to evaluate as an unsigned 64-bit value.
    pub expression: String,
    /// Temporary process/thread/frame selection, restored after evaluation.
    #[serde(default)]
    pub context: Option<structured::ContextSelector>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SymbolQueryArgs {
    /// Resolve one symbol name, in the module it gives or the one the debugger finds it in.
    Exact { name: String },
    /// Resolve the nearest symbol to a MASM address expression.
    Nearest { address: String },
    /// Enumerate DbgEng wildcard matches, capped by `limit`.
    Pattern {
        pattern: String,
        #[serde(default)]
        limit: Option<u32>,
    },
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SymbolsArgs {
    pub query: SymbolQueryArgs,
    /// Temporary process/thread/frame selection for a nearest-address expression.
    #[serde(default)]
    pub context: Option<structured::ContextSelector>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InspectTypeArgs {
    /// Loaded module name that owns the PDB type.
    pub module: String,
    /// PDB type name.
    pub name: String,
    /// Optional MASM address expression for an instance of this type.
    #[serde(default)]
    pub address: Option<String>,
    /// Maximum instance bytes to return (default 4096, 1 to 65536). The full type size is still
    /// reported when this truncates the read.
    #[serde(default)]
    pub max_bytes: Option<u32>,
    /// Temporary process/thread/frame selection, restored after inspection.
    #[serde(default)]
    pub context: Option<structured::ContextSelector>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalsArgs {
    /// Explicit process/thread/frame selection. `frame` is required; zero is the innermost frame.
    pub context: structured::ContextSelector,
    /// Maximum argument/local rows (default 128, 1 to 512).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourcePathArgs {
    /// Source search path or path element.
    pub path: String,
    /// Append this element instead of replacing the current source path.
    #[serde(default)]
    pub append: Option<bool>,
    /// Which session to act on. Omit for the current one.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// The most frames `backtrace` will walk, and its default.
///
/// Twice `crash_triage`'s, because this is the tool that answers "the whole stack" — a triage is a
/// summary, and its own cap comment points here for the 200-frame recursion. A cap at all is new:
/// `k` printed whatever the stack was. It is here because the frames are now *values*, and an
/// uncapped typed answer is an uncapped bill for whoever is reading it — the same reason every
/// other high-volume tool has one. `frames_truncated` is what keeps the cap honest, so a caller
/// who needs more knows to ask rather than reading a truncated stack as a short one.
const MAX_BACKTRACE_FRAMES: u32 = 256;
const DEFAULT_BACKTRACE_FRAMES: u32 = 32;

const MAX_PROCESSES: u32 = 2_000;
const DEFAULT_PROCESSES: u32 = 64;
const MAX_THREADS: u32 = 2_000;
const DEFAULT_THREADS: u32 = 128;
const DEFAULT_HANG_PROCESSES: u32 = 32;
const MAX_HANG_PROCESSES: u32 = 256;
const DEFAULT_HANG_THREADS: u32 = 64;
const MAX_HANG_THREADS: u32 = 256;
const DEFAULT_HANG_FRAMES: u32 = 16;
const MAX_HANG_FRAMES: u32 = 128;
const DEFAULT_MANAGED_ROWS: u32 = 40;
const DEFAULT_MANAGED_THREADS: u32 = 64;
const DEFAULT_MANAGED_FRAMES: u32 = 64;
const DEFAULT_MANAGED_MODULES: u32 = 128;
const MAX_MANAGED_ROWS: u32 = 500;
const DEFAULT_MEMORY_REGIONS: u32 = 128;
const MAX_MEMORY_REGIONS: u32 = 2_000;
const DEFAULT_MEMORY_MATCHES: u32 = 64;
const MAX_MEMORY_MATCHES: u32 = 1_000;
const MAX_MEMORY_SEARCH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MEMORY_PATTERN_BYTES: usize = 1_024;
const DEFAULT_HANDLES: u32 = 128;
const MAX_HANDLES: u32 = 2_000;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DriverObjectArgs {
    /// Driver object name, e.g. "mydriver" or "\\Driver\\mydriver".
    pub name: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IoctlMapArgs {
    /// The IOCTL dispatch routine: a symbol (`mountmgr!MountMgrDeviceControl`) or an address.
    /// It is the `MajorFunction` table's index 0x0e, which a driver object's dispatch table names.
    pub dispatch: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Arguments for `xrefs_to`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct XrefsArgs {
    /// Address to find references to, in any WinDbg form — a bare value is hex
    /// (e.g. "fffff803`3e254750"), and "0x"-hex or a symbol also work. Provide this
    /// OR `target_module`+`rva`, not both.
    #[serde(default)]
    pub address: Option<String>,
    /// Module for a module+RVA target, e.g. "mydriver"; its live base is added to
    /// `rva`. Required (with `rva`) when `address` is omitted.
    #[serde(default)]
    pub target_module: Option<String>,
    /// Offset added to `target_module`'s live base, in WinDbg form (bare is hex).
    #[serde(default)]
    pub rva: Option<String>,
    /// Image to search. Omit for the one holding the target, which is where a
    /// routine's callers almost always are; name another for cross-module refs.
    #[serde(default)]
    pub module: Option<String>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolTraceArgs {
    /// The driver to trace, by the name the module inventory lists it under, e.g. "HEVD".
    pub module: String,
    /// How many allocations to record before the target is stopped (default 64, at most 1024).
    #[serde(default)]
    pub max_allocations: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoolTraceReadArgs {
    /// Disarm the trace after reading it: remove its breakpoints and stop recording (default
    /// false).
    #[serde(default)]
    pub stop: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkCallTraceArgs {
    /// Workload label copied into the trace. Use the same label in the guest harness to make the
    /// later cross-layer join explicit instead of inferred from timing (1-128 bytes).
    #[serde(default)]
    pub label: Option<String>,
    /// How many entries to retain before the target is stopped (default 64, at most 1024).
    #[serde(default)]
    pub max_calls: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkCallTraceReadArgs {
    /// Disarm the trace after reading it: remove its breakpoint and stop recording (default
    /// false).
    #[serde(default)]
    pub stop: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HvTransitionTraceArgs {
    /// Workload label shared with the ordinary-kernel call trace and guest harness (1-128 bytes).
    #[serde(default)]
    pub label: Option<String>,
    /// How many VTL call/return selections to retain before the target stops (default 64, at most
    /// 1024).
    #[serde(default)]
    pub max_transitions: Option<u32>,
    /// A session opened with a distinct hypervisor KD profile. An ordinary Windows-kernel session
    /// is refused.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HvTransitionTraceReadArgs {
    /// Disarm the trace after reading it: remove both processor breakpoints and the callback.
    #[serde(default)]
    pub stop: Option<bool>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DriverHazardsArgs {
    /// The driver to scan, by the name the module inventory lists it under, e.g. "mydriver". The
    /// image must be readable in this session: on a dump that means the engine can obtain the
    /// binary.
    pub module: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceSecurityArgs {
    /// The object path, as `!object` takes it: "\\Device\\MountPointManager". A symbolic
    /// link is followed once, so "\\GLOBAL??\\MountPointManager" reaches the same device.
    /// An address is not accepted: the descriptor is reached by walking the namespace to
    /// the object, and a bare address says nothing about where in the namespace it sits.
    pub device: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DriverSurfaceArgs {
    /// The driver object: a path ("\\Driver\\mountmgr"), or the bare name
    /// ("mountmgr"), which is looked up under "\\Driver" and then "\\FileSystem".
    /// A name that resolves in neither is refused rather than evaluated as an
    /// expression.
    pub driver: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceObjectArgs {
    /// Device object: a name (e.g. "\\Device\\MyDevice") or an address (0x-hex).
    pub device: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IrpStackArgs {
    /// IRP address (decimal or 0x-hex). Omit it for the PIRP the dispatch routine was
    /// entered with, read per the target's calling convention — valid only at that
    /// *entry*, before any step clobbers it.
    #[serde(default)]
    pub irp: Option<String>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IoctlTraceArgs {
    /// Virtual address of the IRP_MJ_DEVICE_CONTROL dispatch routine, rebased to the
    /// live load base.
    pub dispatch: String,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReachabilityArgs {
    /// Start of the search: the IRP_MJ_DEVICE_CONTROL dispatch routine — a symbol,
    /// address, or expression `uf` accepts (e.g. "mydriver!DispatchDeviceControl" or
    /// "fffff8033e254750"). Pass a specific handler VA instead to scope the walk past
    /// a jump-table switch.
    pub from: String,
    /// Target code block as an absolute virtual address, in any WinDbg form — a bare
    /// value is hex (e.g. "fffff803`3e254750" or "00401234"), and "0x"-hex or a symbol
    /// also work. Provide this OR `module`+`rva`, not both.
    #[serde(default)]
    pub address: Option<String>,
    /// Module name for a module+RVA target, e.g. "mydriver". Its live base comes from
    /// the module inventory and is added to `rva`; the name has to match one module
    /// exactly rather than as a pattern. Required (with `rva`) when `address` is omitted.
    #[serde(default)]
    pub module: Option<String>,
    /// Relative virtual address added to `module`'s live base, in WinDbg form (a bare
    /// value is hex; "0x"-hex also works).
    #[serde(default)]
    pub rva: Option<String>,
    /// Max distinct functions to disassemble before giving up (default 256). Bounds runtime.
    #[serde(default)]
    pub max_functions: Option<usize>,
    /// Max call-graph depth to explore from `from` (default 32).
    #[serde(default)]
    pub max_depth: Option<usize>,
    /// Emit a "Path recipe" on a REACHABLE verdict: the on-path branch directions and a
    /// best-effort decode of the compares that gate them (default true). Set false for
    /// the bare verdict + call path.
    #[serde(default)]
    pub recipe: Option<bool>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Address to run the target to, for `run_to_address`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunToAddressArgs {
    /// Address, symbol, or expression to run until (any WinDbg form — a bare value is
    /// hex, "0x"-hex and symbols also work).
    #[serde(default)]
    pub address: Option<String>,
    /// Identity-guarded image location. Requires an explicit session and no other location.
    #[serde(default)]
    pub coordinate: Option<structured::ImageCoordinate>,
    /// How long to wait for the target to reach `address` before reporting a timeout
    /// (milliseconds). Defaults to the standard execution wait.
    #[serde(default)]
    pub timeout_ms: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

/// A whole debugger transaction, for `debug_batch`.
///
/// The one argument struct in this server that refuses unknown fields, and it is not fussiness:
/// serde drops them silently, so `"aways"` for `always` would be accepted as a batch with **no
/// rollback block** — mutations applied, nothing restored, and a `COMMITTED` verdict saying so.
/// Every other tool's typo costs a wrong answer; this one's costs the target.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DebugBatchArgs {
    /// The steps to run, in order. Each is one flat object with an `op` field —
    /// `{"op": "command", "command": "bp nt!NtCreateFile"}` runs a raw command — and every `op`
    /// this takes, with the fields and the defaults belonging to each, is a step variant of this
    /// schema: a raw command, a `resume` that waits for the next stop, a `run_to` verdict, an
    /// `eval` of an expression, a memory dump, and three kernel-pool walks. The pool steps are
    /// there because they are allocator walks rather than debugger commands, so no `command` step
    /// can stand in for them; each takes `refresh` (re-walk the pool rather than reuse this
    /// session's snapshot) and the two that list rows take a `limit`. Add `"expect"` to assert on
    /// a step's result and `"capture"` (on an `eval` step) to bind its value for later steps as
    /// `{{name}}`. The batch stops at the first step that fails or whose assertions do not hold.
    pub steps: Vec<batch::BatchStep>,
    /// Cleanup/rollback steps, same shape as `steps`. They run **on every path this batch can
    /// still aim them at** — success, a debugger error, an assertion that did not hold, the
    /// deadline expiring — inside the engine process, before this call returns. This is where an
    /// unpatch, a `bc *`, or another `resume` belongs: a client cannot be relied on to send it
    /// after a call that timed out. Their failures are reported separately and never replace the
    /// batch's own outcome. The exception is a step after which nothing can certify that the
    /// debugger still holds the target the steps ran against: the block is then dropped on
    /// purpose (`rollback: NOT ATTEMPTED`), a restore that cannot be aimed being worse than one
    /// that is missing.
    #[serde(default)]
    pub always: Vec<batch::BatchStep>,
    /// Deadline for the whole batch in milliseconds (default 120000). Part of it is reserved for
    /// `always`, so a rollback still runs when the steps use the clock up. Clamped down to what
    /// is left of this call's budget — it can only make the batch shorter, never longer.
    #[serde(default)]
    pub timeout_ms: Option<u32>,
    /// Which session to act on. Omit for the current one; pass an opener's handle to route to that
    /// session and be refused if its target was replaced or closed.
    #[serde(default)]
    pub session_id: Option<String>,
}

// ---- Session handles -----------------------------------------------------
//
// An MCP connection is explicitly *not* a session: clients may interleave unrelated requests
// over the same stdio process, so "the target the last open_* call attached to" is not a safe
// thing for a tool to assume. The session-creating tools therefore mint a handle, and every tool
// that touches a target accepts it.
//
// What the handle *does* changed with process-per-session. It used to be a tripwire: one engine,
// one target, and the handle existed so a call could notice that the target had been replaced
// underneath it. Now it **routes** — it names the worker process that holds that target — and the
// class of accident it guarded against mostly cannot happen any more, because opening a second
// target no longer disturbs the first. See [`crate::engine`].
//
// It is still optional, and omitting it still means "whatever session is current" (the newest one
// that will still accept work). What supplying it buys is unchanged: a call that names a session
// can never land on a target the caller did not open.
//
// Two seams remain, and both are inside one worker rather than across the server: `execute` and
// `dx` can replace a session's target from underneath its own handle. That retirement is ordered
// against the session's queue — see `engine::Gate` — for the same time-of-check/time-of-use
// reason the old design put the check on the engine thread.

/// Whether an operand may legitimately contain a double quote.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Quotes {
    /// `dx`, whose data-model expressions use quoted string literals as a matter of course
    /// (`@$cursession.TTD.Calls("ntdll!Nt*")`), and `ttd_calls`, whose function may be a C++
    /// literal operator, `operator "" _km`, and is put inside no quotes by anything.
    Allowed,
    /// Everywhere else. A quote either escapes a string literal this server wrapped around
    /// the operand, or — for a `bp` location — opens a *breakpoint command string*, which
    /// WinDbg runs every time the breakpoint fires. `ioctl_trace` builds exactly that form
    /// deliberately, so `set_breakpoint { expression: "nt!Foo \".opendump other.dmp\"" }`
    /// would arm a target swap that happens later: outside any tool call, and outside
    /// anything that could retire the session handle. A quote has no legitimate meaning in
    /// an address, a symbol, a device name or a TTD position, so refusing it costs nothing.
    Rejected,
}

/// Rejects a caller-supplied operand that could end the command it is embedded in.
///
/// The typed tools build commands by interpolation — `u {address}`, `bp {expression}`,
/// `!drvobj {name} 7` — and DbgEng reads `;` as a command separator. So an operand of
/// `rip; .opendump C:\other.dmp` turns `disassemble` into the first half of a target swap: it
/// runs a session-control command — one that adds a target for the next `g` to make current —
/// from a tool that advertises `readOnlyHint: true`, and it does it without going through the
/// [`changes_debug_target`] check.
///
/// These parameters are documented as *operands*, never command lists, so refusing the
/// separator costs nothing real: `execute` exists for anything that genuinely needs to
/// chain, and it is annotated and handle-checked accordingly.
///
/// A line break is refused as well, though it would start nothing: DbgEng reads one as white space
/// ([`changes_debug_target`] has the measurement).
///
/// Quotes are refused except where [`Quotes::Allowed`] says, which has why a quote is never a
/// legitimate part of an address, device name or breakpoint location.
pub(crate) fn reject_command_breakers(
    field: &str,
    value: &str,
    quotes: Quotes,
) -> Result<(), String> {
    let bad = value
        .chars()
        .find(|c| matches!(c, ';' | '\n' | '\r') || (quotes == Quotes::Rejected && *c == '"'));
    let Some(bad) = bad else {
        return Ok(());
    };
    // A line break is not refused for starting a command, since it starts none. In `execute` it
    // starts none either, so a caller who put two commands on two lines is told what does.
    let refusal = match bad {
        '\r' | '\n' => "a line break. This parameter takes a single operand, on one line. Use \
                        `execute`, with a `;` between the commands, if you meant to run a command \
                        list"
            .to_string(),
        _ => format!(
            "a `{bad}`, which would end the command this tool builds around it and let the rest \
             run as a separate command. This parameter takes a single operand. Use `execute` if \
             you meant to run a command list"
        ),
    };
    Err(format!(
        "`{field}` contains {refusal} — it is annotated as destructive and retires the session \
         handle when a command replaces the target."
    ))
}

/// Rejects a module qualifier on a parameter whose module this server supplies itself.
///
/// The companion to [`reject_command_breakers`] and the same kind of rule: that one refuses an
/// operand that could end the command built around it, this one refuses an operand that names a
/// module where the tool has already chosen one. `sk_symbol`'s `name` is documented unqualified —
/// the qualifier is the engine's spelling of the captured image, which only the worker holds — and
/// the engine is lenient enough to resolve `securekernel!securekernel!SkdInitDebuggerDataBlock`
/// anyway. Measured: the right address, `status: ok`, `address`/`rva`/`engine_address` identical to
/// the unqualified call, and `symbol` — the one field a caller quotes back — carrying the doubled
/// spelling. A display form that is wrong while every identifier beside it is right is the worst
/// shape this can fail in, because nothing downstream reports it.
///
/// **Refused rather than stripped, and that is a decision about the surface rather than about this
/// tool** (item 107). Stripping a redundant qualifier and refusing a foreign one are different
/// answers to one question, and `skci!Foo` is plainly the second: a module this session does not
/// hold, asked for in a form the engine may well answer from somewhere else. Telling the two apart
/// needs the qualifier, which lives in the worker's capture, so a lenient reading would move the
/// check away from the caller's terms and buy a second convention — and a surface decided per tool
/// is a surface with fifty-two conventions. So the rule is the same wherever a tool owns the
/// qualifier: pass the name, not the module.
pub(crate) fn reject_module_qualifier(field: &str, value: &str) -> Result<(), String> {
    if !value.contains('!') {
        return Ok(());
    }
    Err(format!(
        "`{field}` carries a module qualifier, and this tool applies its own — the engine's \
         spelling of the captured image. Pass the symbol name alone. A name from another module \
         is not in this image, and a redundant qualifier resolves to the right address under a \
         doubled name."
    ))
}

/// The failure message for a transition that fell *after* its commit: the target is open,
/// so the error has to carry the handle rather than swallow it.
///
/// Free function so it tests without an engine, as `OpenSideEffect::failure_caveat` did
/// before the openers were split (glslang/dbgscope#71). What it encodes is the distinction
/// that split bought — this text must be unreachable for a failure that created nothing,
/// because telling a caller "your session exists" when it does not strands them exactly as
/// badly as the advice it replaced.
fn post_commit_failure(err: &str, session_id: &str, can_execute: bool) -> String {
    format!(
        "{err}\n\nsession_id: {session_id}\nThis failure came *after* the target was opened, \
         so the handle above names a session that exists — what failed is the wait for it to \
         become ready. Do not open again to recover: for launch or attach, doing so would \
         start a second process or attach a second time. Inspect it{} or `end_session` first.",
        // The advice is sound on every surface; the example is not. `execute` is `inspect`, so a
        // `crash` client told to run one is told to call a tool it will be refused — the same
        // defect [`SUMMARY_NOTES`] exists for, in the arm that carries a caller through a failure.
        // `end_session` needs no such guard: it is in [`crate::toolset::ALWAYS`].
        if can_execute {
            " (`execute { \"command\": \"vertarget\" }`)"
        } else {
            ""
        }
    )
}

/// Renders a duration the way a person reads one: "8.4s", "3m12s", "1h05m".
///
/// Shared with [`crate::progress`], which is telling a client about the same waits `session_status`
/// describes here — a heartbeat that spelled its elapsed time differently would read as a second,
/// unrelated clock.
pub(crate) fn fmt_duration(d: Duration) -> String {
    let secs = d.as_secs();
    match secs {
        0..=59 => format!("{:.1}s", d.as_secs_f64()),
        60..=3599 => format!("{}m{:02}s", secs / 60, secs % 60),
        _ => format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60),
    }
}

/// One session, as `session_status` reports it.
///
/// The interesting line is the one for an open that has not landed. `Attaching` means the target
/// has been *claimed* — the dump handed over, the connection taken — and the debugger is waiting
/// for it to break in. For a live kernel that wait is `WaitForEvent(INFINITE)` and nothing can
/// interrupt it, so the state itself cannot say whether the link is about to come up or the guest
/// was never booted in debug mode. **How long it has been waiting can**, which is why the
/// duration is not decoration here: past [`OPEN_TAKING_TOO_LONG`] the report stops calling it
/// normal and names the recovery, because the two cases need opposite responses.
///
/// Free function so the wording tests without a debugger.
fn describe_session(s: &SessionSnapshot) -> String {
    let current = if s.current { " (current)" } else { "" };
    let mut out = format!(
        "{}{current} — {}: {}  [engine pid {}, opened {} ago]\n",
        s.id,
        s.kind.label(),
        s.what,
        s.pid,
        fmt_duration(s.age)
    );
    if let Some(said) = profile_lines(s.profile.as_ref()) {
        out.push_str(&said);
        out.push('\n');
    }
    let waited = fmt_duration(s.in_state_for);
    match &s.state {
        SessionState::KernelUnresolved(why) => out.push_str(&format!(
            "  UNRESOLVED KERNEL CONTROLLER for {waited}: {why}\n"
        )),
        SessionState::LiveControlUnresolved(why) => out.push_str(&format!(
            "  UNRESOLVED LIVE VTL1 CONTROL for {waited}: {why}\n"
        )),
        SessionState::SecureKernelKd(phase) => out.push_str(&format!(
            "  Secure Kernel KD has been {} for {waited}.\n",
            match phase {
                crate::proto::SecureKernelKdPhase::Discovering => "discovering its target",
                crate::proto::SecureKernelKdPhase::Arming => "arming the initial stop",
                crate::proto::SecureKernelKdPhase::WaitingForPeer => "waiting for WinDbg",
                crate::proto::SecureKernelKdPhase::Stopped => "holding a WinDbg-visible stop",
                crate::proto::SecureKernelKdPhase::Running => "running under WinDbg control",
                crate::proto::SecureKernelKdPhase::Reconnecting => {
                    "holding the stop for WinDbg reconnection"
                }
                crate::proto::SecureKernelKdPhase::Releasing => "releasing its controller",
                crate::proto::SecureKernelKdPhase::Released => "released from its controller",
                crate::proto::SecureKernelKdPhase::RecoveryRequired => {
                    "waiting for fail-closed recovery"
                }
            }
        )),
        SessionState::Opening => {
            out.push_str(&format!(
                "  opening for {waited}. Nothing has been created or claimed yet, so a failure \
                 from here would leave a clean slate.\n"
            ));
        }
        SessionState::Attaching => {
            out.push_str(&format!(
                "  the target has been created or claimed, and the debugger has been waiting \
                 {waited} for it to break in. Do not re-run the open — that would attach to, or \
                 start, a second target.\n"
            ));
            if s.kind.waits_indefinitely() {
                if s.in_state_for >= OPEN_TAKING_TOO_LONG {
                    out.push_str(&format!(
                        "  [!] That is far longer than a healthy kernel attach takes (a KDNET \
                         link that is coming up resyncs in ~25s), and this wait has no timeout \
                         and cannot be interrupted — it will not return on its own. The usual \
                         causes are a guest that is powered off, not booted with debugging \
                         enabled, or pointed at a different host/port/key. Fix the target and it \
                         may still connect. `end_session \
                         {{ \"session_id\": \"{}\" }}` preserves an unresolved controller; \
                         termination requires an explicit recovery handoff, not another break. \
                         Nothing else on this server is affected in the meantime.\n",
                        s.id
                    ));
                } else {
                    out.push_str(
                        "  A kernel attach waits for the target to dial in, so this is normal \
                         while the link comes up (~25s for a KDNET resync). Ask again shortly.\n",
                    );
                }
            }
        }
        SessionState::Open => out.push_str(&format!("  open for {waited}; ready for work.\n")),
        SessionState::Failed(why) => out.push_str(&format!(
            "  failed {waited} ago and never opened:\n    {why}\n  Nothing was created, so \
             opening again is the way forward.\n"
        )),
        // **The second renderer of this state, and it said the same untrue thing.** `.detach`,
        // `q` and `qd` are on the retiring list and leave no target at all, so "the engine
        // process still holds a target" was never reliable — and it is `engine::stale_handle`'s
        // sentence, which was corrected without this one moving with it. Two renderers of one
        // state, one of them fixed, is how a claim comes to be true in the changelog and false on
        // the wire. Caught by CodeRabbit on [#389](https://github.com/glslang/windbg-mcp/pull/389).
        SessionState::Retired(why) => out.push_str(&format!(
            "  the handle was retired {waited} ago: {why}. It no longer names the target it was \
             issued for — calls that pass `session_id` are refused, calls that omit it still \
             reach this engine process and whatever it holds now, and `end_session` still takes \
             this handle.\n"
        )),
        SessionState::Closed(why) => out.push_str(&format!("  closed {waited} ago: {why}\n")),
    }
    if let Some(execution) = &s.execution {
        out.push_str(&describe_execution(execution));
    }
    out
}

/// A session's asynchronous run, as `session_status` reports it.
///
/// Two states worth telling apart in words, because they mean opposite things for every other tool
/// on the session: while the target is moving nothing can read it, and once it has stopped
/// everything can — with the stop still there to be collected, since a run is replaced rather than
/// cleared.
fn describe_execution(e: &structured::ExecutionInfo) -> String {
    let ran_for = fmt_duration(Duration::from_millis(e.running_for_ms));
    if !e.stopped {
        let bound = match e.breaks_in_ms {
            Some(left) => format!(
                " The debugger breaks it in itself in {}.",
                fmt_duration(Duration::from_millis(left))
            ),
            // The bound has passed and no stop has been filed yet: the break has been raised and
            // the run is on its way to reporting one. Saying "in 0.0s" would read as a stuck clock.
            None => " Its bound has passed, so the debugger has broken it in and the stop is on \
                     its way."
                .to_string(),
        };
        return format!(
            "  running `{}` as `{}` for {ran_for}. Tools that read the target are refused until \
             it stops.{bound}\n",
            e.command, e.execution
        );
    }
    format!(
        "  `{}` ran `{}` for {ran_for} and has stopped; the session takes ordinary work again, \
         and the stop is still there to be read.\n",
        e.execution, e.command
    )
}

/// What `continue_async` says in words.
fn describe_started(started: &structured::ExecutionStarted) -> String {
    if !started.running {
        // Two ways to be here and they need different sentences: a run that did what it was asked
        // and finished before this answer was written, and a command that never set the target
        // going at all. Telling a caller the target "never started moving" about a `g` that hit a
        // breakpoint would send them looking for a fault that is not there.
        let what = if started.moved {
            "the target has already stopped — a run can reach its breakpoint before this call \
             returns"
        } else {
            "the target never started moving — the command completed by itself"
        };
        return format!(
            "`{}` ran `{}` on session `{}` and {what}. The run is over and its stop is already \
             recorded against the handle; read it rather than waiting for one.",
            started.execution, started.command, started.session_id
        );
    }
    let bound = started.breaks_in_ms.map_or_else(
        || " Its bound has already passed.".to_string(),
        |left| {
            format!(
                " If nothing stops it, the debugger breaks it in after {}.",
                fmt_duration(Duration::from_millis(left))
            )
        },
    );
    format!(
        "The target on session `{}` is running `{}`. The run is `{}` — do whatever the target is \
         waiting for, then collect the stop.{bound}\nUntil it stops, tools that read this \
         session's target are refused: nothing read from a moving target would mean anything.",
        started.session_id, started.command, started.execution
    )
}

/// What `wait_for_stop` says in words.
///
/// The still-running case is the one worth wording carefully: it is not a failure, nothing was
/// cancelled, and a caller that reads it as "the debugger did not answer" would end a session that
/// is working perfectly.
fn describe_stop_wait(waited: &structured::StopWait) -> String {
    let ran_for = fmt_duration(Duration::from_millis(waited.running_for_ms));
    let Some(stop) = &waited.stop else {
        let bound = waited.breaks_in_ms.map_or_else(
            || {
                " Its bound has passed, so the debugger has broken it in and a stop is on its way."
                    .to_string()
            },
            |left| {
                format!(
                    " The debugger breaks it in itself after another {}.",
                    fmt_duration(Duration::from_millis(left))
                )
            },
        );
        return format!(
            "`{}` is still running after {ran_for}; this wait ran out, not the run. Nothing was \
             cancelled and nothing was consumed — wait again to carry on.{bound}",
            waited.execution
        );
    };
    let mut out = format!("`{}` stopped after {ran_for}.\n", waited.execution);
    out.push_str(&describe_stop(stop));
    out.push_str(&stop.output);
    out
}

/// Where a run ended, as a sentence, from the fields that say it.
///
/// Read off `StopReport` rather than kept as a second `reason` field beside its flags: the flags
/// are the answer, and a stored summary of them is a second source for one fact that drifts the
/// first time one of them changes meaning.
fn describe_stop(stop: &structured::StopReport) -> String {
    let where_ = match (&stop.stopped_at, stop.thread, stop.processor) {
        (None, _, _) => String::new(),
        (Some(at), thread, processor) => {
            let mut said = format!(" at {at}");
            if let Some(thread) = thread {
                said.push_str(&format!(" on thread {thread}"));
            }
            if let Some(processor) = processor {
                said.push_str(&format!(", processor {processor}"));
            }
            said
        }
    };
    if stop.target_gone {
        return "  The target is gone: it ran to completion, or the run released it. That is an \
                ending rather than a failure, and the output below is what the run captured on \
                the way there.\n"
            .to_string();
    }
    // Ahead of the two below, each of which says the position is where the target happened to be
    // — which on a replay it is not (`FOLLOWUPS.md` item 125).
    if let Some(replay) = &stop.replay {
        let how = match stop.timed_out {
            true => "It reached its bound without stopping",
            false => "It was broken in on request",
        };
        let at = |position: &Option<String>| {
            position
                .as_deref()
                .map(|position| format!(" ({position})"))
                .unwrap_or_default()
        };
        return match replay.rewound {
            true => format!(
                "  {how}. It is a Time Travel replay, which TTD moves somewhere of its own \
                 choosing when it is broken in — usually past every breakpoint ahead — so it was \
                 travelled back to where the run started{}, and is stopped{where_}. No progress \
                 was made and no breakpoint was passed: run it again, allowing it longer.\n",
                at(&replay.position)
            ),
            false => format!(
                "  {how}. It is a Time Travel replay, and travelling it back to where the run \
                 started{} failed, so it is where TTD put it{}{where_} — not where the run had \
                 got to. A breakpoint between the two may have been passed without being hit.\n",
                at(&replay.started_at),
                at(&replay.position)
            ),
        };
    }
    if stop.interrupted {
        return format!(
            "  It was broken in on request, so it is stopped{where_} — where it happened to be, \
             not at a stop it reached.\n"
        );
    }
    if stop.timed_out {
        return format!(
            "  It reached its bound without stopping, so the debugger broke it in{where_} — where \
             it happened to be, not at a stop it reached. Resume it, or allow the next run \
             longer.\n"
        );
    }
    format!("  It stopped on its own{where_}.\n")
}

/// Can this data-model expression run debugger commands?
///
/// `dx` evaluates arbitrary data-model expressions, and the data model exposes
/// `Debugger.Utility.Control.ExecuteCommand`, which runs any command string — `.opendump`
/// included. So `dx` is a second command hatch beside `execute`, and has to be treated as
/// one. Where [`changes_debug_target`] can read the command and decide, this cannot: the
/// command is a runtime string inside an expression. So the trigger is *reaching command
/// execution at all*, and the handle is retired without knowing what ran.
///
/// Best-effort for a stronger reason than [`changes_debug_target`]: the data model is
/// extensible, so no fixed list can enumerate every route to execution. What an expression
/// this misses does *not* get away with is leaving a handle behind it: the worker compares what
/// its engine holds against what it held at the open after every op (`worker`'s
/// `watch_the_target`), and `dx` is an op like any other.
fn dx_executes_commands(expression: &str) -> bool {
    expression.to_ascii_lowercase().contains("executecommand")
}

/// A TTD position as TTD prints one and as `!tt` takes it — `36:202B`, both halves hex with or
/// without `0x` — parsed into the two numbers the wire carries.
fn parse_ttd_position(text: &str) -> Result<crate::proto::TtdAt, String> {
    let half = |part: &str| {
        let part = part.trim();
        let digits = part
            .strip_prefix("0x")
            .or_else(|| part.strip_prefix("0X"))
            .unwrap_or(part);
        u64::from_str_radix(digits, 16).ok()
    };
    match text.split_once(':') {
        Some((sequence, steps)) => match (half(sequence), half(steps)) {
            (Some(sequence), Some(steps)) => Ok(crate::proto::TtdAt { sequence, steps }),
            _ => Err(format!(
                "`{text}` is not a TTD position: expected `Sequence:Steps` in hex, as `36:202B`"
            )),
        },
        None => Err(format!(
            "`{text}` is not a TTD position: expected `Sequence:Steps` in hex, as `36:202B`"
        )),
    }
}

/// The patterns a `ttd_calls` `function` names: split at every comma, each trimmed, empty ones
/// dropped, so no pattern TTD is given has a comma in it.
///
/// The list has to be split here because TTD does not split it, and says nothing when it is not.
/// Measured on ARM64: given `kernelbase!CreateFileW,kernelbase!WriteFile` as one pattern,
/// `TTD.Calls` returned the two `CreateFileW` calls alone, and the listing's `patterns` then named
/// both functions; given the two as separate patterns it returned all eight calls in trace order,
/// whichever came first.
///
/// **Every comma, including one inside a template's `<>`**, which costs naming such an instance
/// exactly and is the price of never sending TTD a comma between two names. TTD does read a
/// template's own comma: in a program calling `probe::pair<i32,u8>` once and `probe::pair<u64,i16>`
/// twice, each name given whole found exactly its calls. But a split that kept a comma inside `<>`
/// would keep one after any `<` left open, and a wildcard leaves one open: as one pattern,
/// `probe!probe::pair<*,probe!probe::single` returned `single`'s one call and none of `pair`'s
/// three, which as two patterns it returned. Split, a template's name fails loudly instead —
/// `probe::pair<i32` and `u8>` found no symbol — and a wildcard names the instance:
/// `probe!probe::pair<u64*` returned the two `pair<u64,i16>` calls and nothing else.
fn ttd_call_patterns(function: &str) -> Vec<String> {
    function
        .split(',')
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .map(str::to_string)
        .collect()
}

/// The access kinds a `ttd_memory` mode asks for, in TTD's letters. A blank mode is every access
/// rather than a filter that matches none: `rwe`, and not all four letters, because TTD combines
/// `c` (change) with `e` alone. Measured on ARM64, `rwec`, `rc`, `wc` and `c` were each refused with
/// *"Only 'E' (Execute) can be combined with 'C' (Change)"*, and `ec` is a narrowing rather than a
/// fourth kind: at a function the trace called 94 times, `e` and `rwe` found its 94 executes and
/// `ec` one of them.
fn ttd_access_letters(mode: Option<&str>) -> Result<String, String> {
    let mode = mode.map(str::trim).unwrap_or_default();
    if mode.is_empty() {
        return Ok("rwe".into());
    }
    let mut letters = String::new();
    for letter in "rwec".chars() {
        if mode.chars().any(|c| c.to_ascii_lowercase() == letter) {
            letters.push(letter);
        }
    }
    match mode
        .chars()
        .find(|c| !c.is_whitespace() && !"rwec".contains(c.to_ascii_lowercase()))
    {
        Some(other) => Err(format!(
            "`mode` letter `{other}` is not one of r(ead), w(rite), e(xecute), c(hange)"
        )),
        None => Ok(letters),
    }
}

/// A command with its **quoted** spans blanked out, so a listed name inside a string is not read
/// as one.
///
/// [`changes_debug_target`] splits on `;` without regard for quotes, which is right where a match
/// merely *retires* a handle: over-triggering there costs a handle the caller can reopen.
/// `set_breakpoint` **refuses** on a match, and there the same false positive costs the call —
/// `.printf "begin; .detach; end"; gc` is a perfectly good logging breakpoint whose `.detach` is
/// only ever printed. So the refusing caller blanks the strings first and the retiring one does
/// not, which is the two sites differing in the direction each can afford to be wrong in.
///
/// **An unbalanced quote blanks nothing**, so a command this cannot read is still judged on its
/// whole text. That keeps the failure on the refusing side: this may say no to something harmless,
/// and must never say yes to a `.detach` it could not see.
///
/// It is a lexer over `"` and `\`, not a parser — it makes no claim about `.if`, `.foreach` or an
/// alias, which reach execution without naming what they run. Those are the worker's to catch,
/// after the fact, by reading the target rather than the command (`worker`'s `watch_the_target`).
pub(crate) fn outside_quotes(command: &str) -> String {
    /// What a character contributes once quoting is known. Here a quote never outlasts its line.
    fn kept(c: char, in_quote: bool) -> char {
        match in_quote {
            true => ' ',
            false => c,
        }
    }
    let mut out = String::with_capacity(command.len());
    let mut in_quote = false;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // A backslash escape belongs to whichever side of the quote it is on, and takes the
            // next character with it — so `\"` inside a string does not end it.
            //
            // **Except a line break, which is left to the arm below**, so that it closes the quote
            // with a backslash before it as it does without one.
            '\\' => {
                out.push(kept(c, in_quote));
                if !matches!(chars.peek(), Some('\r' | '\n'))
                    && let Some(escaped) = chars.next()
                {
                    out.push(kept(escaped, in_quote));
                }
            }
            '"' => {
                in_quote = !in_quote;
                out.push(' ');
            }
            // **A line break closes an open quote here, which is stricter than DbgEng.** DbgEng
            // reads one as white space, in a string as anywhere else ([`changes_debug_target`] has
            // the measurement), so `.echo "banner\n.detach"` only prints the `.detach`. It is
            // refused all the same: of the two mistakes this function can make, that is the
            // harmless one.
            '\r' | '\n' => {
                in_quote = false;
                out.push(c);
            }
            _ => out.push(kept(c, in_quote)),
        }
    }
    match in_quote {
        // **Unbalanced: ignore quoting entirely rather than trust a reading of it** — blank
        // nothing, but drop the quote *characters* so the names either side of them are still
        // words. Handing back the raw text instead looks conservative and is not: a `"` sitting
        // against a name leaves `.kill"` as the token, which matches nothing, so the very command
        // this cannot parse would be the one it waves through. Measured on
        // `.echo "banner\r\n.kill"`, which the raw fallback accepted.
        true => command.replace('"', " "),
        false => out,
    }
}

/// Does this raw `execute` command release the debug target, or start replacing it?
///
/// The typed tools announce their own transitions, but `execute` is an escape hatch: a
/// caller can `.detach`, or `.opendump` a different file — which adds a target for the next `g`
/// to make current rather than replacing anything itself (`docs/sessions.md`, measured in
/// `FOLLOWUPS.md` item 105) — and every handle issued for the old target is then meaningless.
/// Matching the first token of each segment catches the session-control commands by name, which
/// for `.opendump` is early on purpose: the handle is retired at the command that arms the swap
/// rather than at the `g` that makes it.
///
/// Segments are split on `;` **and on line breaks, though of the two only the `;` ends a command**.
/// DbgEng reads a line break as white space: `r\n.opendump other.dmp` is one `r`, which fails and
/// opens nothing. Measured 2027-01-01 on x64, with a space and then a line break between two
/// commands: they did the same after each of 208 first commands with engine 10.0.29661.1004, and
/// after 186 of those with 10.0.26100.1. They also did the same in strings, in blocks and in a
/// breakpoint's command. The split stays because over-matching is the cheaper mistake, as the next
/// paragraph says, and because some of what it catches is real: `|0\n.detach` does detach. So does
/// `|0 .detach`, which gets past this, as the wrappers below do.
///
/// This is deliberately **best-effort, biased toward retiring the handle**. Over-matching
/// costs a caller one re-open; under-matching would let a stale handle pass, which is the
/// failure this mechanism exists to prevent. It cannot be exhaustive — DbgEng has more ways
/// to reach the target than a name list can enumerate.
///
/// **It is the early defence rather than the only one, and it is early for a reason that the
/// backstop cannot supply.** `execute` retires *before* the command runs, because a `.detach`
/// that reports an error may still have detached — so something has to decide from the text, and
/// a name list is what can. What it cannot see is a wrapper (`.if`, `.foreach`, `.block`, `j`,
/// `z`) or an alias, which resolves at execution time, so no reading of the text before it runs
/// is complete. Those are caught **afterwards** instead, by the worker comparing what its engine
/// holds against what it held at the open (`worker`'s `watch_the_target`, `FOLLOWUPS.md` item
/// 81). So this staying incomplete is no longer the same thing as a handle outliving its target:
/// the two together are what make a handle mean something everywhere, and neither replaces the
/// other.
pub(crate) fn changes_debug_target(command: &str) -> bool {
    /// Session-control commands: open, attach to, release, or terminate a target.
    const RETIRES_SESSION: &[&str] = &[
        ".opendump",
        ".attach",
        ".detach",
        ".kill",
        ".restart",
        ".create",
        ".abandon",
        ".remote",
        "q",
        "qd",
        "qq",
    ];
    command.split([';', '\n', '\r']).any(|segment| {
        segment
            .split_whitespace()
            .next()
            .is_some_and(|first| RETIRES_SESSION.contains(&first.to_ascii_lowercase().as_str()))
    })
}

/// Which typed answer a successful open produces.
///
/// A parameter rather than two functions, because everything else about an open is shared: the
/// milestones, the phases, the withdrawal of a profile claim, and every failure branch with its
/// own recovery advice. Only the success payload differs — see [`structured::SkOpenOutcome`].
#[derive(Clone, PartialEq, Eq)]
enum OpenShape {
    /// A target DbgEng holds: what [`structured::OpenOutcome`] describes.
    Debuggee,
    /// The standalone managed facade, including the generated local connection its peer needs.
    SecureKernelKd { connection: String },
    /// A Hyper-V capture read for its Secure Kernel.
    Capture,
}

impl WindbgServer {
    /// Routes a call to the session the caller named — or to the current one — and runs it.
    ///
    /// Resolution happens here, on the async side, because under process-per-session it is a
    /// *routing* decision and routing cannot race: an open for another target creates its own
    /// worker and cannot be ordered against this call at all. What still has to be re-checked
    /// at the front of the session's own queue is whether the handle survived work queued ahead
    /// of it, and that is `engine::Gate`'s job.
    async fn run_call(&self, session_id: Option<&str>, call: Call) -> Result<Output, EngineError> {
        let session = if call.is_live_break() {
            self.sessions.resolve_for_live_break(session_id)?
        } else {
            self.sessions.resolve(session_id)?
        };
        self.sessions
            .call(&session, call.named(session_id.is_some()))
            .await
    }

    /// The common case: one op, no handle retirement.
    async fn run(&self, session_id: Option<&str>, op: EngineOp) -> Result<Output, EngineError> {
        self.run_call(session_id, Call::new(op)).await
    }

    /// Opens a target in a session of its own and renders the outcome.
    ///
    /// Every failure mode here needs different advice, and getting it wrong is expensive — "open
    /// again" after a launch that already spawned means two processes. [`OpenError`] carries
    /// which one happened; the worker's milestones are what let the supervisor tell them apart
    /// (see [`crate::proto::WorkerMessage`]).
    async fn opened(
        &self,
        kind: SessionKind,
        what: String,
        op: EngineOp,
    ) -> Result<CallToolResult, ErrorData> {
        self.opened_as(kind, what, None, op, OpenShape::Debuggee, None)
            .await
    }

    /// [`Self::opened`] for the one opener whose target is not a debuggee.
    ///
    /// Everything about the open is the same — the milestones, the phases, every failure branch and
    /// its advice — and only the **success** payload differs, because a capture's answer is a decode
    /// rather than an engine's view of a target. See [`structured::SkOpenOutcome`] for why that is a
    /// second type rather than a field on the first.
    async fn opened_capture(
        &self,
        what: String,
        op: EngineOp,
    ) -> Result<CallToolResult, ErrorData> {
        self.opened_as(
            SessionKind::SecureKernel,
            what,
            None,
            op,
            OpenShape::Capture,
            None,
        )
        .await
    }

    /// [`Self::opened`] for an opener that was given a *connection profile*, which is only
    /// `attach_kernel`.
    ///
    /// The profile's claims come back beside the target's own facts, and its `role` is checked
    /// against them here — in the supervisor, because this is the only side that has both. The
    /// worker derives `kernel_target` and has never heard of a profile; the profile is resolved
    /// before a worker exists. Checking it is what keeps `role` from being one more label that
    /// can quietly disagree with the target it names.
    async fn opened_as(
        &self,
        kind: SessionKind,
        what: String,
        profile: Option<structured::ProfileFacts>,
        op: EngineOp,
        shape: OpenShape,
        after_open: Option<EngineOp>,
    ) -> Result<CallToolResult, ErrorData> {
        // Kept for the typed answer, which describes what was asked for rather than re-deriving
        // it from the report the debugger printed.
        let target = what.clone();
        let outcome = self.sessions.open(kind, what, profile.clone(), op).await;
        self.present_opened(kind, target, profile, shape, after_open, outcome)
    }

    fn present_opened(
        &self,
        kind: SessionKind,
        target: String,
        profile: Option<structured::ProfileFacts>,
        shape: OpenShape,
        after_open: Option<EngineOp>,
        outcome: Result<OpenReport, OpenError>,
    ) -> Result<CallToolResult, ErrorData> {
        // An opener does not route to a session, it *mints* one — and the transcript wants the
        // same field filled in either way, so the call that created a target can be joined to the
        // events about it.
        //
        // From **every** outcome that carries an id, not only the successful one. The two that
        // fail with a handle are the ones a reader most needs joined up: `PostCommit` left a
        // target open, and `Timeout` left an open that may still land — both are recovery cases
        // where the next question is "what happened to that session?", and the answer is in the
        // events this field is what links to.
        if let Some(id) = opened_session(&outcome) {
            crate::record::routed_to(id);
        }
        match outcome {
            Ok(OpenReport {
                id,
                mut report,
                summary,
                sk,
            }) => {
                if let Some(op) = after_open
                    && let Some(session) = self.sessions.held(&id)
                {
                    let sessions = self.sessions.clone();
                    tokio::spawn(async move {
                        let result = if matches!(&op, EngineOp::SkKdServe) {
                            sessions.serve_secure_kernel_kd(&session).await
                        } else {
                            sessions.call(&session, Call::new(op).named(true)).await
                        };
                        if let Err(error) = result {
                            tracing::error!(
                                "session {}: background target service failed: {error}",
                                session.id
                            );
                            if session.kind == SessionKind::SecureKernelKd {
                                session.preserve_live_control(&format!(
                                    "the managed KD service failed before it released its live \
                                     controller: {error}"
                                ));
                            }
                        }
                    });
                }
                let mut profile = profile;
                // **Withdrawn from the session, and reported from there** — one home rather than
                // three. It was appended to the report here as well, and put in
                // `summary.limitation`, both of which predate `ignored` carrying it: the direct
                // append then became a second copy of the same paragraph in one result, since
                // `profile_lines` renders the withdrawal's reason below (Codex, PR #367).
                //
                // `limitation` is not the right home for it either, which is clearer now there is
                // one: that field is what this session *cannot do* — a 32-bit target with no SOS,
                // a hypervisor where NT inspection does not apply — and a mislabelled profile
                // limits nothing. The session can do whatever its real target allows; what is
                // wrong is the configuration, which is what `ignored` is for. Mixing them was
                // worst in exactly the case this check exists for, where the worker's own
                // hypervisor limitation is already in that field.
                if let Some(disagreement) = role_disagreement(profile.as_ref(), &summary) {
                    if let Some(session) = self.sessions.held(&id) {
                        session.withdraw_profile_claim(disagreement.clone());
                    }
                    // Corrected **here as well, rather than read back** from the session. A
                    // successful open runs `reconcile_capacity` before it returns, so a
                    // concurrent one can reclaim this now-idle session and a later trim can drop
                    // it — and a second lookup that then answered `None` would take `guest`,
                    // `note` and `ignored` out of this result along with the role it meant to
                    // withdraw (CodeRabbit, PR #367). One correction, applied to both copies.
                    profile = profile.map(|facts| kdconn::contradicted(&facts, disagreement));
                }
                // Rendered **after** the withdrawal above, for the reason [`profile_lines`]
                // gives: the text and the typed facts have to say the same thing, so the text is
                // built from the facts once they are settled.
                if let Some(said) = profile_lines(profile.as_ref()) {
                    report = format!("{report}\n{said}");
                }
                // Annotated once, above both halves, because a structured-aware client forwards
                // `structuredContent` and drops the text: a pointer added to only one of them is
                // a pointer half the clients never see, and a pointer *removed* from only one is
                // the leak still open on the other.
                let report = self.annotated_report(report, &summary);
                let text = format!(
                    "{report}\n\nsession_id: {id}\nPass this as `session_id` on later calls to \
                     route them to this session and to fail loudly rather than act on a different \
                     target."
                );
                // **One shape per kind of target, and the failure branches above are shared.** A
                // capture opener that answered with `OpenOutcome` would have to put its decode in
                // `TargetSummary`, which is the arrangement `structured::SkOpenOutcome` records
                // the cost of: 73 KB of schema inlined into seven openers for one tool's answer.
                let connection = match &shape {
                    OpenShape::SecureKernelKd { connection } => Some(connection.clone()),
                    OpenShape::Debuggee | OpenShape::Capture => None,
                };
                match (shape, sk) {
                    (OpenShape::Capture, Some(capture)) => outcome_result(
                        text,
                        structured::SkOpenOutcome::Ok(structured::SkOpenedSession {
                            session_id: id,
                            kind: kind.into(),
                            target,
                            report,
                            limitation: summary.limitation,
                            capture,
                        }),
                    ),
                    // A capture opener whose worker sent no decode, which nothing produces: the
                    // op that answers this shape builds the report before it answers at all. It is
                    // an answer rather than an `expect` because the alternative is losing a session
                    // that is open and usable over a field, and the handle is in the text either
                    // way.
                    (OpenShape::Capture, None) => open_failure(
                        ErrorCategory::Debugger,
                        format!(
                            "the capture opened and its worker sent no decode with the \
                             report\n\n{text}"
                        ),
                        Some(id),
                        TargetCreated::Yes,
                    ),
                    (OpenShape::Debuggee | OpenShape::SecureKernelKd { .. }, _) => outcome_result(
                        text,
                        structured::OpenOutcome::Ok(structured::OpenedSession {
                            session_id: id,
                            kind: kind.into(),
                            target,
                            connection,
                            report,
                            summary,
                            profile: profile.map(Box::new),
                        }),
                    ),
                }
            }
            // No worker, so no session — and no argument the model can change fixes that.
            Err(OpenError::Unavailable(m)) => Err(ErrorData::internal_error(m, None)),
            Err(OpenError::NoRoom(m)) => {
                open_failure(ErrorCategory::Capacity, m, None, TargetCreated::No)
            }
            Err(OpenError::Clean(m)) => {
                open_failure(ErrorCategory::Debugger, m, None, TargetCreated::No)
            }
            Err(OpenError::RecoveryRequired { id, message }) => open_failure(
                ErrorCategory::RecoveryRequired,
                format!("{message}\n\nsession_id: {id}"),
                Some(id),
                TargetCreated::Unknown,
            ),
            Err(OpenError::PostCommit {
                id,
                message,
                report_only,
            }) => open_failure(
                ErrorCategory::Debugger,
                if report_only {
                    format!(
                        "{message}\n\nsession_id: {id}\nThe target opened; only this follow-up \
                         report failed, so the handle above is valid and usable."
                    )
                } else {
                    post_commit_failure(&message, &id, self.surface.includes("execute"))
                },
                Some(id),
                // Both halves of this branch created a target; that is what "post commit" means,
                // and it is the fact that makes re-opening the wrong move.
                TargetCreated::Yes,
            ),
            // A timeout abandons the *wait*, not the job: this open may still be running and may
            // still land. The handle exists from the moment the session is registered, so it can
            // be named now — which is what makes recovery via `session_status` sound.
            // The `session_id:` line is the same one a successful open emits, deliberately: this
            // is the result a caller most needs to get a handle *out* of, and prose alone would
            // make it the one opener outcome they cannot parse the id from.
            Err(OpenError::Timeout { id, message }) => open_failure(
                ErrorCategory::Timeout,
                format!(
                    "{message}\n\nsession_id: {id}\nThe wait was abandoned, but this open was \
                     not: it is still running in the session above, and may still land. Ask \
                     `session_status {{ \"session_id\": \"{id}\" }}` — it reports whether the \
                     open is still going, how long it has been going, and whether that is longer \
                     than a healthy one takes. Do not re-run the open while it is still going, \
                     which would attach to, or start, a second target; `end_session \
                     {{ \"session_id\": \"{id}\" }}` ends it outright, terminating the worker \
                     process if it will not unwind."
                ),
                Some(id),
                TargetCreated::Pending,
            ),
        }
    }
}

// ---- Tools ---------------------------------------------------------------
//
// On `open_world_hint`: everything that touches a debug target is open-world, and only
// `decode_ioctl` (pure arithmetic on a control code), `session_status` and `server_log` (reads of
// this server's own state) are not. Two independent reasons put the rest over the line. A symbol server on the symbol
// path (the documented, recommended setup) means almost any command can make DbgEng
// download a PDB, and not only the obvious symbol-pattern queries: `r` symbolizes the
// current instruction, `k` symbolizes every frame, `bp module!Symbol` resolves a name.
// And a session opened over KDNET puts the *target itself* on the far side of a network
// link, so even `read_memory` fetching raw bytes, or `end_session` releasing the target,
// is remote traffic. That leaves `decode_ioctl`, `session_status` and `server_log`, the three
// that never reach the engine at all. Claiming otherwise would tell a client the tool cannot touch
// the network and let it skip whatever consent that decision gates.

#[rmcp::tool_router]
impl WindbgServer {
    pub fn new(sessions: Sessions) -> Self {
        Self::for_client(sessions, crate::client::Client::local())
    }

    /// The tool surface as one **named** client sees it.
    ///
    /// Only the listener has anything else to pass: stdio has exactly one client and no way to
    /// authenticate a second, so [`Self::new`] is `local` by construction. Called from inside the
    /// caller's identity scope — see the [`client`](Self::client) field for why nothing downstream
    /// can read it instead.
    pub fn for_client(sessions: Sessions, client: crate::client::Client) -> Self {
        Self {
            rec: sessions.recorder(),
            sessions,
            client,
            surface: crate::toolset::Toolset::default(),
            chosen: crate::toolset::Chosen::ForTheRun,
            skills: true,
        }
    }

    /// The same server, serving none of the built-in skills — see [`crate::skills::NO_SKILLS_FLAG`]
    /// for who asks for that and why.
    pub fn without_skills(mut self) -> Self {
        self.skills = false;
        self
    }

    /// Whether this client is served any skill, which is what declares the `resources` capability
    /// and the skills extension — so a client served none sees exactly the server it saw before
    /// there were any, rather than an extension with an empty catalog.
    fn serves_skills(&self) -> bool {
        self.skills && crate::skills::any(&self.surface)
    }

    /// The same server, advertising only the tools it was narrowed to — and knowing **whose
    /// choice that was**, because that is what the refusal for a tool off the surface has to say.
    ///
    /// Separate from the constructors rather than a parameter on both, so every existing caller —
    /// the unit tests included — keeps the whole surface by construction and only a run that was
    /// told to narrow it does.
    pub fn with_tools(
        mut self,
        surface: crate::toolset::Toolset,
        chosen: crate::toolset::Chosen,
    ) -> Self {
        self.surface = surface;
        self.chosen = chosen;
        self
    }

    /// The instructions this client is served: the base, plus a fragment per group it has.
    ///
    /// The pair to [`Self::router`] - that decides which tools this client may call, and this
    /// decides which it is told about. They were out of step from #196 until `FOLLOWUPS.md` item
    /// 40: a `crash`-surface client could call eleven tools and was told about twenty-one, so
    /// every model on that surface asked for something it would then be refused.
    fn instructions(&self) -> String {
        let mut text = String::from(BASE_INSTRUCTIONS);
        for (names, fragment) in GROUP_INSTRUCTIONS {
            if names.iter().all(|tool| self.surface.includes(tool)) {
                text.push(' ');
                text.push_str(fragment);
            }
        }
        text
    }

    /// The router this instance answers from: rmcp's, minus whatever the surface excludes, plus
    /// the cross-references this surface may read.
    ///
    /// Built per call, which is what `Self::tool_router()` already was — the schemas underneath it
    /// are cached by type, so this is a map of fifty-seven `Arc` clones and a `retain`.
    ///
    /// It is also the path `call_tool` takes, which pays for [`Self::annotate`] on every call and
    /// reads none of it. That is deliberate: `list_tools` and `get_tool` are the macro's and take
    /// whatever this returns, so a second assembly for them alone would be a second place for the
    /// surface to be applied — and the cost is fifteen `format!`s against a debugger round trip.
    fn router(&self) -> rmcp::handler::server::tool::ToolRouter<Self> {
        let mut router = Self::tool_router();
        self.surface.narrow(&mut router);
        self.annotate(&mut router);
        router
    }

    /// Append to each served tool's description the notes this surface has earned.
    ///
    /// Runs **after** [`crate::toolset::Toolset::narrow`], so a note whose own tool was dropped
    /// finds nothing to attach to and is skipped rather than resurrecting it. Reaches `map`
    /// directly for the same reason `narrow` does — there is no by-name accessor that hands back
    /// a route to mutate.
    fn annotate(&self, router: &mut rmcp::handler::server::tool::ToolRouter<Self>) {
        for ToolNote { tool, names, note } in TOOL_NOTES {
            if !names.iter().all(|named| self.surface.includes(named)) {
                continue;
            }
            let Some(route) = router.map.get_mut(*tool) else {
                continue;
            };
            route.attr.description = Some(match route.attr.description.take() {
                Some(text) => format!("{text}\n{note}").into(),
                None => (*note).into(),
            });
        }
    }

    /// An opener's report with the pointers this client can act on appended.
    ///
    /// The counterpart of [`Self::annotate`] for results rather than descriptions, and it runs on
    /// every open rather than once per router, which is why it is a walk of two notes and not a
    /// rebuild of anything.
    fn annotated_report(&self, mut report: String, summary: &structured::TargetSummary) -> String {
        for SummaryNote {
            applies,
            names,
            note,
        } in SUMMARY_NOTES
        {
            if !applies(summary) || !names.iter().all(|named| self.surface.includes(named)) {
                continue;
            }
            if !report.is_empty() {
                report.push_str("\n  ");
            }
            report.push_str(note);
        }
        report
    }

    /// [`structured::USER_MODE_NO_BUG_CHECK`] with the pointer this client can act on.
    ///
    /// The third site of the same rule, and the one that shows why the worker cannot hold it: the
    /// tools worth naming here are `inspect`'s, while the tool being refused is `crash`'s, so the
    /// caller most likely to reach this message is exactly the one that cannot take its advice.
    fn triage_refusal(&self, message: String) -> String {
        if message != structured::USER_MODE_NO_BUG_CHECK {
            return message;
        }
        // **Gated on the tool it names, which is now a different tool from the one it used to
        // name.** This used to send a user-mode caller to `backtrace` plus
        // `execute {"command": "!analyze -v"}` and was gated on both — two `inspect` tools, so a
        // `--tools crash` caller got the bare fact and no pointer at all. The pointer is now the
        // tool that answers the question, which is in `crash` beside this one, so the narrowest
        // surface that can be refused here is also one that can act on the refusal.
        if !self.surface.includes("exception_triage") {
            return message;
        }
        format!("{message} `exception_triage` is the user-mode counterpart.")
    }

    /// [`Self::triage_refusal`]'s mirror, for the other direction.
    ///
    /// Same mechanism and same reason: the worker owns one session and has never heard of this
    /// client's surface, so the pointer is appended here — against an equality with the constant
    /// rather than a sniff at prose, and only where the surface serves what it names.
    fn exception_refusal(&self, message: String) -> String {
        if message != structured::KERNEL_MODE_NO_EXCEPTION {
            return message;
        }
        if !self.surface.includes("crash_triage") {
            return message;
        }
        format!("{message} `crash_triage` is what reads it.")
    }

    /// Open a crash dump (.dmp) or a Time Travel Debugging trace (.run) and wait for it to load.
    /// Opens a new session in its own engine process — sessions already open are left alone —
    /// and returns a `session_id` that routes later calls to it. End it with `end_session`.
    /// The result is a summary of the target — build, kernel/primary image base, module count and
    /// the bug check a crash dump stopped on — not its module table.
    #[rmcp::tool(
        annotations(
            title = "Open crash dump or TTD trace",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::OpenOutcome>()
    )]
    async fn open_dump(
        &self,
        Parameters(args): Parameters<PathArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.opened(
            SessionKind::Dump,
            args.path.clone(),
            EngineOp::OpenDump { path: args.path },
        )
        .await
    }

    /// Open a TTD trace (.run); alias of open_dump. Enables time-travel navigation and TTD queries.
    /// Opens a new session in its own engine process — sessions already open are left alone —
    /// and returns a `session_id` that routes later calls to it. End it with `end_session`.
    #[rmcp::tool(
        annotations(
            title = "Open TTD trace",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::OpenOutcome>()
    )]
    async fn open_trace(
        &self,
        Parameters(args): Parameters<PathArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.opened(
            SessionKind::Trace,
            args.path.clone(),
            EngineOp::OpenTrace { path: args.path },
        )
        .await
    }

    /// Attach to the local kernel (live local kernel debugging).
    /// Opens a new session in its own engine process — sessions already open are left alone —
    /// and returns a `session_id` that routes later calls to it. End it with `end_session`.
    #[rmcp::tool(
        annotations(
            title = "Attach to local kernel",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::OpenOutcome>()
    )]
    async fn attach_kernel_local(
        &self,
        Parameters(_): Parameters<NoArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.opened(
            SessionKind::KernelLocal,
            "local kernel".to_string(),
            EngineOp::AttachKernelLocal,
        )
        .await
    }

    /// Attach to a Windows kernel or hypervisor over a connection string (e.g. KDNET).
    /// For hypervisor debugging, use its own port/key profile, not the NT kernel endpoint.
    /// Stopping a hypervisor pauses its guests; the debugger must run outside that hypervisor.
    /// Takes exactly one of `profile` (a connection configured on this host, which the server
    /// resolves locally — the target's debug key never enters this request) or `connection` (the
    /// raw string, key and all). Prefer `profile`; call it with neither to be told which profiles
    /// this host has.
    /// Opens a new session in its own engine process — sessions already open are left alone —
    /// and returns a `session_id` that routes later calls to it.
    /// A live kernel attach waits for the target to dial in, and that wait has no timeout and
    /// cannot be interrupted: if the target is powered off, its selected debug endpoint is disabled, or
    /// pointed at the wrong host/port/key, this call reports a timeout and the attach keeps
    /// waiting forever. That costs only this session — other sessions and the server are
    /// unaffected — and `session_status` reports the worker PID and unresolved state. Timeout
    /// preserves controller ownership; ordinary `end_session` does not kill it. Do NOT break in
    /// or re-attach. Inspect the target out of band before an explicit recovery handoff.
    #[rmcp::tool(
        annotations(
            title = "Attach to kernel target",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::OpenOutcome>()
    )]
    async fn attach_kernel(
        &self,
        Parameters(args): Parameters<ConnectionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Resolved here, in the supervisor, and *before* a worker exists: a selector the caller
        // has to fix should cost them a message, not a spawned process and a session to end. The
        // label that comes back is already redacted, so the session can describe itself in
        // `session_status` without holding the key anywhere but in the op below.
        let selected = match kdconn::select(args.connection, args.profile) {
            Ok(selected) => selected,
            // Typed like every other refusal from a tool that declares an output schema: the
            // result has to conform whichever way it went, and "fix the argument" is a category.
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        if args.experimental_break_on_connect
            && !selected
                .connection
                .expose()
                .as_bytes()
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"net:"))
        {
            return open_failure(
                ErrorCategory::InvalidArgument,
                "experimental_break_on_connect requires a KDNET connection".into(),
                None,
                TargetCreated::No,
            );
        }
        self.opened_as(
            SessionKind::Kernel,
            selected.label,
            selected.facts,
            EngineOp::AttachKernel {
                connection: selected.connection,
                experimental_break_on_connect: args.experimental_break_on_connect,
                managed_secure_kernel_peer: false,
            },
            OpenShape::Debuggee,
            None,
        )
        .await
    }

    /// Set or extend the symbol search path, then reload symbols, so `module!Symbol`
    /// names resolve. Use it when a driver's PDB isn't on the default path: ask the user
    /// for the folder holding the matching PDB (by GUID) and apply it here. Set
    /// `for_new_sessions: true` when this client should also start later sessions with the same
    /// path; omit it for a per-session override. The path must
    /// be reachable from THIS (debugger) host — symbols are not fetched from the target
    /// over the KD wire. Goes through the DbgEng API, so it avoids the `.sympath` command
    /// quirk of swallowing the rest of the command line.
    #[rmcp::tool(annotations(
        title = "Set symbol search path",
        read_only_hint = false,
        destructive_hint = false,
        idempotent_hint = false,
        open_world_hint = true
    ))]
    async fn set_symbol_path(
        &self,
        Parameters(args): Parameters<SymbolPathArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let setting = SymbolPathSetting {
            path: args.path,
            append: args.append.unwrap_or(true),
        };
        let startup = args.for_new_sessions;
        let mut out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SymbolPath {
                    setting: setting.clone(),
                    reload: args.reload.unwrap_or_default(),
                },
            )
            .await;
        if let Ok(output) = &mut out {
            let note = match startup {
                Some(true) => {
                    self.sessions.set_startup_symbol_path(Some(setting));
                    Some(
                        "New sessions opened by this client will start with this symbol-path \
                         setting. Existing sessions were not changed.",
                    )
                }
                Some(false) => {
                    self.sessions.set_startup_symbol_path(None);
                    Some(
                        "The remembered symbol-path setting for this client's new sessions was \
                         cleared. Existing sessions were not changed.",
                    )
                }
                None => None,
            };
            if let Some(note) = note {
                if !output.text.trim().is_empty() {
                    output.text.push_str("\n\n");
                }
                output.text.push_str(note);
            }
        }
        engine_result(out)
    }

    /// Find **allocated** kernel pool chunks carrying a tag, with their size, allocator and
    /// backend. Needs a broken-in x64 or ARM64 kernel target. `stop_after_matches` can make a
    /// new walk return deliberately early; a cached snapshot is reused instead, with the counts
    /// its walk reached.
    /// This walks the pool's own descriptors rather than shelling out to `!poolused`, so the
    /// result is structured.
    /// Only chunks that read as allocated are indexed by tag, because the allocator does not
    /// reliably preserve a freed chunk's tag. A freed LFH block the allocator still has queued
    /// reads as allocated, so a match is not proof that a chunk is live.
    #[rmcp::tool(
        annotations(
            title = "Find pool chunks by tag",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::PoolTagMatches>>()
    )]
    async fn pool_find_tag(
        &self,
        Parameters(args): Parameters<PoolFindTagArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                pool_op(PoolOp::find_tag(
                    args.tag,
                    args.paged,
                    args.refresh,
                    args.stop_after_matches,
                    args.limit,
                )),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Identify the pool chunk containing an address, **with its immediate neighbours**.
    /// Needs a broken-in x64 or ARM64 kernel target.
    /// This is the use-after-free question: it reports whether the chunk is still Allocated
    /// or has been freed, and what now borders it — which is what decides whether a pointer
    /// the target still holds is dangling, and what a reclaim would land next to.
    /// `Allocated` is not proof that it is live: a freed LFH block the allocator still has
    /// queued reads the same.
    /// "Not in the snapshot" and "free" are reported differently: a free hole inside a walked
    /// region comes back as a chunk in an explicitly free state (`ReusableFree` or
    /// `CachedFree`), while an address outside every region is reported as uncovered — which
    /// means it is not pool *or* the walk never reached it, so check the coverage the result
    /// prints before reading it as "never was pool". A third state, `Unreadable`, is neither:
    /// the walk could not read the span (a Verifier guard page reads exactly this way), so it
    /// says nothing about whether the chunk is live.
    #[rmcp::tool(
        annotations(
            title = "Locate a pool chunk by address",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::PoolChunkAt>>()
    )]
    async fn pool_chunk(
        &self,
        Parameters(args): Parameters<PoolChunkArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                pool_op(PoolOp::chunk(args.address, args.refresh)),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// The pool walk's own diagnostics, verbatim, optionally narrowed by substring.
    /// Needs a broken-in x64 or ARM64 kernel target.
    /// A real walk emits tens of thousands of diagnostics across a hundred-plus categories, so
    /// the summaries the other tools print are necessarily truncated — and the one line
    /// explaining a specific heap is reliably not in the truncated head. Filter by a heap
    /// address or a phrase to get at it.
    /// `walk.gaps` on any pool answer sizes the three things a walk *records* running into —
    /// pages a region query stalled on, chunk headers a decoder refused, and committed bytes it
    /// declined to decode because it could not say where a chunk began in them — in bytes and
    /// chunks, which the diagnostics cannot, since a category's count counts occurrences of a
    /// message shape. It is not a total of everything a walk missed: one cut short by its
    /// deadline or a traversal cap carries no gaps at all. `walk.coverage` is still what says a
    /// walk fell short, and this tool is still what says why.
    #[rmcp::tool(
        annotations(
            title = "Filter pool walk diagnostics",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::PoolDiagnosticsReport>>()
    )]
    async fn pool_diagnostics(
        &self,
        Parameters(args): Parameters<PoolDiagnosticsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                pool_op(PoolOp::diagnostics(args.filter, args.refresh, args.limit)),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Trace one driver's pool allocations as the target runs: a breakpoint on every call to a
    /// pool allocator in the driver's code (`ExAllocatePool2`, `ExAllocatePoolWithTag` and their
    /// family) and one after it, recording each allocation's size, tag, flags or pool type, the
    /// address it returned and the thread that made it, and letting the target run on.
    /// Needs a live kernel target. Arming records nothing by itself: resume the target and make the
    /// driver allocate. The target stops when `max_allocations` are recorded, and arming again
    /// replaces the trace.
    /// Each allocation is two breakpoint stops, so only this driver's calls are trapped, never the
    /// allocator's every caller — on a serial link a stop is about 25 ms.
    /// A call site in pageable code that is not resident cannot be found or armed: the result
    /// says how much of the driver's code could not be read, and running the driver and arming
    /// again finds what it brought in.
    #[rmcp::tool(
        annotations(
            title = "Trace a driver's pool allocations",
            read_only_hint = false,
            // It patches breakpoints into the target's code, a write to the debuggee by any other
            // name -- the reason `clear_breakpoints` says the same.
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::PoolTraceArmed>>()
    )]
    async fn pool_trace(
        &self,
        Parameters(args): Parameters<PoolTraceArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::PoolTraceArm {
                    module: args.module,
                    limit: args
                        .max_allocations
                        .map_or(crate::pooltrace::DEFAULT_ALLOCATIONS, |limit| {
                            limit as usize
                        }),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// What the session's pool trace has recorded: each allocation in the order it completed —
    /// its allocator, call site, size, tag, flags or pool type, the address it returned and the
    /// thread — and counts of what was not recorded: allocations after the trace filled, calls
    /// made and not yet returned, and breakpoints of the trace that something else removed.
    /// Pass `stop` to disarm the trace as well, removing its breakpoints.
    #[rmcp::tool(
        annotations(
            title = "Read a pool trace",
            // Not with `stop`, which removes the trace's breakpoints from the target's code.
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::PoolTrace>>()
    )]
    async fn pool_trace_read(
        &self,
        Parameters(args): Parameters<PoolTraceReadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::PoolTraceRead {
                    stop: args.stop.unwrap_or(false),
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Trace VTL0 entries to the Secure Kernel on an ordinary live x64 Windows-kernel session.
    /// Resolves exactly `nt!VslpEnterIumSecureMode`, proves the entry belongs to the current `nt`
    /// image, matches the measured 10.0.26100.9457 argument-consuming prefix, and records that
    /// image's timestamp, size and PDB identity. Each hit captures the
    /// process, kernel thread, processor, caller, CL transition kind, DX secure-service number,
    /// R8D call context, R9 argument-block pointer and a bounded raw copy of that block. Failed
    /// reads remain named in each event rather than becoming zeroes. Arming does not resume the
    /// target; the hit that reaches `max_calls` stops it. Only one callback trace (this or a pool
    /// trace) may be armed in a session.
    #[rmcp::tool(
        annotations(
            title = "Trace VTL0 Secure Kernel calls",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::SkCallTraceArmed>>()
    )]
    async fn sk_call_trace(
        &self,
        Parameters(args): Parameters<SkCallTraceArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkCallTraceArm {
                    label: args.label,
                    limit: args
                        .max_calls
                        .map_or(crate::skcall::DEFAULT_CALLS, |limit| limit as usize),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Read the bounded VTL0 Secure Kernel call record held by this ordinary kernel session.
    /// Returns exact image/RVA provenance, the optional workload label, host-wide monotonic time
    /// and time from arm, decoded entry registers, raw argument blocks, caller symbols and every
    /// named read failure.
    /// Pass `stop` to remove the owned breakpoint and callback after taking the snapshot.
    #[rmcp::tool(
        annotations(
            title = "Read VTL0 Secure Kernel calls",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::SkCallTrace>>()
    )]
    async fn sk_call_trace_read(
        &self,
        Parameters(args): Parameters<SkCallTraceReadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkCallTraceRead {
                    stop: args.stop.unwrap_or(false),
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Trace the hypervisor's authoritative VTL-call and VTL-return selections in a distinct
    /// live x64 hypervisor KD session. This exact-build path accepts only the measured K3 Intel
    /// `hvix64.exe` identity and validates both handler prefixes plus their relocated hypercall
    /// descriptors before arming two DbgEng-owned software breakpoints. Each event records
    /// the VP and processor, source and handler-selected target VTL, control value, and both
    /// per-VTL saved-state/VMCS coordinates. It reports the architectural guest-RIP and guest-CR3
    /// VMCS field encodings but never substitutes VTL0 registers or decodes opaque VMCS memory.
    /// Arming does not resume the target; the event that reaches `max_transitions` stops it.
    #[rmcp::tool(
        annotations(
            title = "Trace hypervisor VTL transitions",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::HvTransitionTraceArmed>>()
    )]
    async fn hv_transition_trace(
        &self,
        Parameters(args): Parameters<HvTransitionTraceArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::HvTransitionTraceArm {
                    label: args.label,
                    limit: args
                        .max_transitions
                        .map_or(crate::hvtransition::DEFAULT_TRANSITIONS, |limit| {
                            limit as usize
                        }),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Read the bounded VTL transitions retained by this hypervisor session. Values selected by
    /// the two handlers are distinguished from exact-build-derived structure coordinates, and
    /// every failed register or memory read stays named. Pass `stop` to disarm both owned software
    /// breakpoints after taking the snapshot.
    #[rmcp::tool(
        annotations(
            title = "Read hypervisor VTL transitions",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::HvTransitionTrace>>()
    )]
    async fn hv_transition_trace_read(
        &self,
        Parameters(args): Parameters<HvTransitionTraceReadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::HvTransitionTraceRead {
                    stop: args.stop.unwrap_or(false),
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Per-tag census of the kernel pool: allocation counts and bytes, heaviest first.
    /// Needs a broken-in x64 or ARM64 kernel target.
    /// The structured answer to what `!poolused` renders as text. Useful for spotting
    /// which tag a driver's allocations are landing under before querying it by name.
    #[rmcp::tool(
        annotations(
            title = "Census pool usage by tag",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::PoolCensus>>()
    )]
    async fn pool_census(
        &self,
        Parameters(args): Parameters<PoolCensusArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                pool_op(PoolOp::census(args.refresh, args.limit)),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// List every heap root in the current process. Segment Heaps are marked supported;
    /// classic NT heaps are listed but deliberately excluded from v1 coverage and should be
    /// inspected with `!heap`. Requires a stopped x64 or ARM64 live target or sufficiently
    /// complete dump and matching `ntdll` PDB type information.
    #[rmcp::tool(
        annotations(
            title = "List user-mode heaps",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::HeapListResult>>()
    )]
    async fn heap_list(
        &self,
        Parameters(args): Parameters<HeapListArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                heap_op(HeapOp::list(args.refresh)),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// List user Segment Heap chunks, filtered by heap, backend, state, and capacity. Defaults
    /// to allocated chunks. Requires a stopped x64 or ARM64 live target or sufficiently complete
    /// dump and matching `ntdll` PDB type information.
    #[rmcp::tool(
        annotations(
            title = "List Segment Heap allocations",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::HeapAllocationsResult>>()
    )]
    async fn heap_allocations(
        &self,
        Parameters(args): Parameters<HeapAllocationsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if args
            .min_capacity
            .zip(args.max_capacity)
            .is_some_and(|(minimum, maximum)| minimum > maximum)
        {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "min_capacity cannot exceed max_capacity".into(),
                args.session_id,
            );
        }
        let backend = args.backend.map(|backend| match backend {
            HeapBackendArg::Lfh => HeapBackendFilter::Lfh,
            HeapBackendArg::Vs => HeapBackendFilter::Vs,
            HeapBackendArg::Segment => HeapBackendFilter::Segment,
            HeapBackendArg::Large => HeapBackendFilter::Large,
        });
        let state = args.state.map(|state| match state {
            HeapStateArg::Allocated => HeapStateFilter::Allocated,
            HeapStateArg::ReusableFree => HeapStateFilter::ReusableFree,
            HeapStateArg::CachedFree => HeapStateFilter::CachedFree,
            HeapStateArg::Unreadable => HeapStateFilter::Unreadable,
            HeapStateArg::Uncommitted => HeapStateFilter::Uncommitted,
        });
        let out = self
            .run(
                args.session_id.as_deref(),
                heap_op(HeapOp::allocations(
                    args.heap,
                    backend,
                    state,
                    args.min_capacity,
                    args.max_capacity,
                    args.refresh,
                    args.limit,
                )),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Locate the user allocation containing an address and return its contiguous neighbours
    /// from the same heap, backend, and subsegment. An uncovered address is not reported as free;
    /// inspect the returned coverage before treating absence as evidence. Requires a stopped x64
    /// or ARM64 live target or sufficiently complete dump and matching `ntdll` PDB type
    /// information.
    #[rmcp::tool(
        annotations(
            title = "Locate a Segment Heap chunk",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::HeapChunkResult>>()
    )]
    async fn heap_chunk(
        &self,
        Parameters(args): Parameters<HeapChunkArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                heap_op(HeapOp::chunk(args.address, args.refresh)),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Group Segment Heap chunks by heap, backend, state, and size class, heaviest first. Requires
    /// a stopped x64 or ARM64 live target or sufficiently complete dump and matching `ntdll` PDB
    /// type information.
    #[rmcp::tool(
        annotations(
            title = "Census Segment Heap usage",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::HeapCensusResult>>()
    )]
    async fn heap_census(
        &self,
        Parameters(args): Parameters<HeapCensusArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                heap_op(HeapOp::census(args.heap, args.refresh, args.limit)),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Inspect Segment Heap walk diagnostic categories and kept examples, optionally scoped to
    /// one heap root and narrowed by a case-insensitive substring. Requires a stopped x64 or
    /// ARM64 live target or sufficiently complete dump and matching `ntdll` PDB type information.
    #[rmcp::tool(
        annotations(
            title = "Filter Segment Heap diagnostics",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::HeapDiagnosticsResult>>()
    )]
    async fn heap_diagnostics(
        &self,
        Parameters(args): Parameters<HeapDiagnosticsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                heap_op(HeapOp::diagnostics(
                    args.heap,
                    args.filter,
                    args.refresh,
                    args.limit,
                )),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Summarise a bug check: the code and its four parameters, the crashing process, the stack
    /// with every frame as `module+RVA`, and the faulting driver frame picked out of it — the
    /// handful of fields `!analyze -v` buries in ~150 lines.
    /// Works on a kernel crash dump and on a live kernel that has bug checked.
    /// The frames are attributed to modules from the engine's own load bases, so a driver with no
    /// PDB is still named `MessageManager+0x1654` — an offset that is comparable across reboots
    /// and does not depend on `!analyze`'s attribution, which for such a driver is often wrong.
    /// `!analyze`'s own conclusions (pool tag, failure bucket, blamed module) travel beside them
    /// under `analysis`, so the two can be compared; pass `analyze: false` to skip it.
    /// Reads the target and never writes to it, and leaves the session where it found it: the
    /// `!analyze -v` it runs by default would otherwise reset the selected scope, so the scope is
    /// saved and restored around the call.
    /// The stack it reports is the target's default context — the crash, on a crash dump —
    /// whenever the `!analyze` ran to completion, since running it is what resets the scope
    /// there. Otherwise it is whatever the session has selected: with `analyze: false`, when the
    /// analysis could not run (no time left in the call, no `ext.dll` on the engine), and when it
    /// was cut short, since the reset happens partway through the analysis and a truncated one
    /// may not have reached it.
    /// `analysis.ran` and `analysis.truncated` are what tell those apart.
    #[rmcp::tool(
        annotations(
            title = "Triage a bug check",
            // **Read-only, and earned rather than assumed.** Nothing here writes to the debuggee,
            // but until glslang/dbgscope#98 this said `false` anyway, because `!analyze -v` moves
            // the session's selected scope and two identical `backtrace` calls either side of a
            // triage could therefore differ — a change to what every other tool reads.
            //
            // The measurement that settled it also corrected the reason. `!analyze` does not
            // *select* a faulting context and leave it, as this comment used to claim: it ends
            // with the scope at the target's **default**, discarding whatever the caller had
            // chosen. (Four targets: `0x13A`, `0xD1`, `0x9F`, and a user-mode AV.) The implicit
            // thread it really does move — visibly, on the `0x9F` — and ends at the default one,
            // discarding one that the caller had chosen with `.thread` too.
            //
            // So the debugger's context is what needed a guard, and `crash_triage` now takes one for
            // the whole call (`worker::crash_triage`): the analysis runs, the reads run at the
            // default context, and the caller's is restored on the way out, including on the
            // interrupt path. `ioctl_trace` keeps `false` for its own reasons — it is not this.
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::CrashTriage>>()
    )]
    async fn crash_triage(
        &self,
        Parameters(args): Parameters<CrashTriageArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::CrashTriage {
                    frames: args
                        .frames
                        .unwrap_or(DEFAULT_TRIAGE_FRAMES)
                        .clamp(1, MAX_TRIAGE_FRAMES),
                    analyze: args.analyze.unwrap_or(true),
                    // Filled in by the supervisor's pump, like every other op that carries one.
                    patience_ms: 0,
                },
            )
            .await;
        let out = match out {
            Err(EngineError::Debugger(message)) => {
                Err(EngineError::Debugger(self.triage_refusal(message)))
            }
            other => other,
        };
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Read a user-mode fault as fields: the exception record with its code decoded, what kind of
    /// fault it is, the thrown C++ object where there was one, and the crashing stack.
    /// The counterpart to a bug check for a process rather than a machine.
    /// Answers the question a stack alone cannot: `0xc0000409` is usually a deliberate process
    /// exit rather than the stack buffer overrun its name and the system's message text claim,
    /// and what says which is the subcode — 7 is the CRT's abort, which an uncaught C++ exception
    /// reaches through `terminate` but so does a direct `abort()`, a failed assert and the
    /// invalid-parameter handler, while 0 and 2 are `/GS` cookie failures and really are stack
    /// corruption.
    /// For that subcode it recovers the thrown object and the HRESULT it carries: the record the
    /// debugger sees is the fail-fast, so the throw's own record is found by searching the stack
    /// this call walked, and the thrown type is decoded from the compiler's own descriptors where
    /// the module's image is reachable. A found record carries `provenance`: `reported` when the
    /// debugger stopped on the throw, and `scanned` when it was found on the stack — where it is a
    /// candidate rather than a cause, because such a record outlives the frames that held it and
    /// may be from an exception this program handled earlier.
    /// Where the target recorded a crash context — a dump written for a fault — the stack is
    /// walked from it, so it is the crash whatever thread is selected, and `stored_crash_context`
    /// says so. A live target records none: there the stack and the scan are the selected
    /// thread's. In a TTD trace this describes the exception at the replay's position, on that
    /// exception's own thread, and is refused where there is none; `attempted` is then what an
    /// access violation's instruction tried to do, which the trace's parameters can have wrong.
    /// The selection is left where it was, which keeps this a read.
    /// A thrown HRESULT is located by a sentinel no header states, and the result says so.
    #[rmcp::tool(
        annotations(
            title = "Triage a user-mode fault",
            // Reads two events, a stack and some memory, and writes nothing. Unlike
            // `crash_triage` this needs no scope guard to earn the annotation: it walks the
            // crash from the stored context rather than selecting it, so the session's thread
            // and frame are where the caller left them. In a recording it does select the
            // exception's thread, and may go one step on for the parameters. There a guard and
            // dbgscope's excursion put the thread, the frame and the position back.
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::ExceptionTriage>>()
    )]
    async fn exception_triage(
        &self,
        Parameters(args): Parameters<ExceptionTriageArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::ExceptionTriage {
                    frames: args
                        .frames
                        .unwrap_or(DEFAULT_TRIAGE_FRAMES)
                        .clamp(1, MAX_TRIAGE_FRAMES),
                    scan_stack: args.scan_stack.unwrap_or(true),
                    patience_ms: 0,
                },
            )
            .await;
        let out = match out {
            Err(EngineError::Debugger(message)) => {
                Err(EngineError::Debugger(self.exception_refusal(message)))
            }
            other => other,
        };
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Decode a 32-bit error-reporting value — an HRESULT, an NTSTATUS or a Win32 error — into
    /// its severity, facility and code, its well-known name, and the message the system's own
    /// tables give it. What a debugger's `!error` answers, as fields.
    /// Reports every reading rather than choosing one, because a bare value does not say which
    /// space it came from: `0xc0000005` is an NTSTATUS while `0x80070005` is an HRESULT wrapping
    /// a Win32 error, and severity is two bits as an NTSTATUS against one as an HRESULT.
    /// The message text comes from this host's message tables, so it describes the value rather
    /// than the machine a dump came from; the structural fields are arithmetic and cannot differ.
    /// Pure — needs no debug session, so it takes no `session_id`.
    #[rmcp::tool(
        annotations(
            title = "Decode an error-reporting value",
            read_only_hint = true,
            open_world_hint = false
        ),
        output_schema = constraints_of::<Outcome<structured::StatusInfo>>()
    )]
    async fn decode_error_reporting(
        &self,
        Parameters(args): Parameters<DecodeErrorReportingArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Semantic input validation, not a malformed request: the schema is satisfied either way,
        // so this belongs in the result where the model can read it and correct what it passed.
        //
        // `typed_error`, not `tool_error`, for the same reason `disassemble` uses it: this tool
        // declares an `outputSchema`, and a schema-aware client that is handed a text-only failure
        // for a tool that promised structured content has been given something it may reject. The
        // refusal is the one result a caller most needs to be able to read.
        let value = match parse_status_value(&args.code) {
            Ok(value) => value,
            Err(why) => return typed_error(ErrorCategory::InvalidArgument, why, None),
        };
        // **A sign-extended 64-bit value is truncated rather than refused**, unlike `decode_ioctl`'s
        // width check, because that is the shape one of these actually arrives in: a WIL fail-fast
        // carries its HRESULT as `0xffffffff8000ffff`. Anything wider that is *not* sign extension
        // is a different number and is refused.
        let value = match u32::try_from(value) {
            Ok(value) => value,
            // An all-ones upper half is only a sign extension if the low half's sign bit is set.
            // `0xffffffff00000005` is not `5` widened — it is a different number, and truncating it
            // to `5` answers a question nobody asked.
            Err(_) if value >> 32 == 0xffff_ffff && value & 0x8000_0000 != 0 => value as u32,
            Err(_) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    format!(
                        "an error-reporting value is 32 bits (got {value:#x}). A sign-extended \
                         64-bit value such as 0xffffffff8000ffff is accepted; this is not one."
                    ),
                    None,
                );
            }
        };
        let decoded = crate::fault::status_info(&crate::fault::decode_status(value));
        // **Where the message was reached through the NT wrapper, the line says so.** The text for
        // `0xd0000005` is `STATUS_ACCESS_VIOLATION`'s, and it is that value's message only by way
        // of `HRESULT_FROM_NT` — presenting it as though the number itself were in a table is the
        // same overclaim the fault notes were carrying two rounds ago.
        let wrapped = if decoded.nt_mapped {
            format!(" (as the NTSTATUS {:#010x} it wraps)", value & !0x1000_0000)
        } else {
            String::new()
        };
        let text = decoded
            .best_effort
            .clone()
            .map(|best| format!("{} — {best}{wrapped}", decoded.value))
            .unwrap_or_else(|| {
                format!(
                    "{} — no message in this host's tables{}",
                    decoded.value,
                    if decoded.customer_defined {
                        "; the customer bit is set, so this value is not Microsoft's and is in \
                         nobody's table"
                    } else {
                        ""
                    }
                )
            });
        structured_result(text, decoded)
    }

    /// Attach to an existing user-mode process by PID or exact executable basename and break in.
    /// Pass exactly one of `pid` or `name`. Name matching is case-insensitive; when more than one
    /// process has that basename, no attach is attempted and the candidate PIDs are returned.
    /// Opens a new session in its own engine process — sessions already open are left alone —
    /// and returns a `session_id` that routes later calls to it. End it with `end_session`, which
    /// detaches and leaves the process running.
    #[rmcp::tool(
        annotations(
            title = "Attach to process",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::AttachOutcome>()
    )]
    async fn attach_process(
        &self,
        Parameters(args): Parameters<AttachProcessArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let (pid, expected_name, expected_creation_time, target) = match (args.pid, args.name) {
            (Some(pid), None) => (pid, None, None, format!("pid {pid}")),
            (None, Some(name)) => {
                let name = name.trim().to_string();
                if name.is_empty()
                    || name.contains('\0')
                    || name.contains('\\')
                    || name.contains('/')
                {
                    return open_failure(
                        ErrorCategory::InvalidArgument,
                        "`name` must be an executable basename such as `notepad.exe`, with no path"
                            .to_string(),
                        None,
                        TargetCreated::No,
                    );
                }
                let processes = match crate::target::running_processes() {
                    Ok(processes) => processes,
                    Err(error) => {
                        return open_failure(
                            ErrorCategory::Debugger,
                            format!("could not enumerate host processes before attaching: {error}"),
                            None,
                            TargetCreated::No,
                        );
                    }
                };
                let mut matches: Vec<crate::target::HostProcess> = processes
                    .into_iter()
                    .filter(|process| strings_equal_ignoring_case(&process.executable, &name))
                    .collect();
                matches.sort_by_key(|candidate| candidate.pid);
                match matches.as_slice() {
                    [] => {
                        return open_failure(
                            ErrorCategory::InvalidArgument,
                            format!("no running process has the executable basename `{name}`"),
                            None,
                            TargetCreated::No,
                        );
                    }
                    [candidate] => {
                        let Some(creation_time) = candidate.creation_time else {
                            return open_failure(
                                ErrorCategory::Debugger,
                                format!(
                                    "process {} (`{}`) could not be bound to a live process \
                                     instance; no attach was attempted",
                                    candidate.pid, candidate.executable
                                ),
                                None,
                                TargetCreated::No,
                            );
                        };
                        (
                            candidate.pid,
                            Some(candidate.executable.clone()),
                            Some(creation_time),
                            format!("{} (pid {})", candidate.executable, candidate.pid),
                        )
                    }
                    _ => {
                        let candidates: Vec<structured::ProcessCandidate> = matches
                            .iter()
                            .map(|candidate| structured::ProcessCandidate {
                                pid: candidate.pid,
                                executable: candidate.executable.clone(),
                            })
                            .collect();
                        let listed = candidates
                            .iter()
                            .map(|candidate| {
                                format!("{} (pid {})", candidate.executable, candidate.pid)
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        return attach_failure(
                            ErrorCategory::InvalidArgument,
                            format!(
                                "`{name}` is ambiguous; pass one of these PIDs explicitly: {listed}"
                            ),
                            TargetCreated::No,
                            candidates,
                        );
                    }
                }
            }
            (Some(_), Some(_)) | (None, None) => {
                return open_failure(
                    ErrorCategory::InvalidArgument,
                    "pass exactly one of `pid` or `name`".to_string(),
                    None,
                    TargetCreated::No,
                );
            }
        };
        self.opened(
            SessionKind::Process,
            target,
            EngineOp::AttachProcess {
                pid,
                expected_name,
                expected_creation_time,
            },
        )
        .await
    }

    /// Launch a new user-mode process under the debugger, stopping at the initial breakpoint.
    /// Opens a new session in its own engine process — sessions already open are left alone —
    /// and returns a `session_id` that routes later calls to it. End it with `end_session`, which
    /// terminates the process this created.
    #[rmcp::tool(
        annotations(
            title = "Launch process under debugger",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::OpenOutcome>()
    )]
    async fn launch(
        &self,
        Parameters(args): Parameters<LaunchArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.opened(
            SessionKind::Launch,
            args.command_line.clone(),
            EngineOp::Launch {
                command_line: args.command_line,
                working_directory: args.working_directory,
                environment: args
                    .environment
                    .map(|environment| environment.into_iter().collect()),
                debug_children: matches!(args.children, LaunchChildren::Debug),
            },
        )
        .await
    }

    /// Write a user or kernel dump from the current stopped target. Existing files are refused
    /// unless `overwrite` is true. Completed worker attempts report the final path, available file
    /// metadata, and target status before and after the attempt. Failed writes may leave partial
    /// files, so errors report what exists. Validation/routing failures and timeouts may omit
    /// evidence the worker never returned; after timeout it may still be writing.
    #[rmcp::tool(
        annotations(
            title = "Create dump",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::DumpOutcome>()
    )]
    async fn create_dump(
        &self,
        Parameters(args): Parameters<CreateDumpArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if args.path.trim().is_empty() || args.path.contains('\0') {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`path` must be non-empty and contain no NUL".to_string(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::CreateDump {
                    path: args.path,
                    content: args.content,
                    overwrite: args.overwrite.unwrap_or(false),
                },
            )
            .await;
        dump_result_for(args.session_id.as_deref(), out)
    }

    /// Open a Hyper-V saved state (a **standard checkpoint**) and decode the Secure Kernel in the
    /// guest's VTL1 — memory a running Windows cannot read about itself.
    /// Name the capture exactly one way: `vm` (with an optional `snapshot`), `vmrs`, or `bin` with
    /// `vsv` (the older pair). `image` is required: a mapping in VTL1 is identified by comparing it
    /// with that file, so there is nothing to identify against without one.
    /// Needs the Windows SDK's `vmsavedstatedumpprovider.dll` on this host.
    /// The answer is the whole decode — the page-table root read out of the capture, the walk, the
    /// image's base, `KdDebuggerDataBlock`, `SkLoadedModuleList`, and every count the decode made
    /// including failed reads. A capture is a fixed snapshot, so nothing it says changes while the
    /// session is held, and one opened on a guest with VBS switched off reports that it carries no
    /// VTL1 — which is the answer to asking, not a failure.
    /// Optional PDB loading also opens that image in the debugger, which is what lets addresses
    /// here have names; it needs a reachable symbol store, and the decode is the same either way.
    /// Opens a new session in its own engine process — sessions already open are left alone — and
    /// returns a `session_id` that routes later calls to it. End it with `end_session`.
    /// A capture holds no debuggee: nothing executes, and the debugger tools are refused on this
    /// session rather than answering about the image file the engine has open.
    #[rmcp::tool(
        annotations(
            title = "Open a Secure Kernel capture",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::SkOpenOutcome>()
    )]
    async fn open_sk_capture(
        &self,
        Parameters(args): Parameters<SkCaptureArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // **The three ways of naming a capture are resolved here, into one value.** The same rule
        // the command-line role applies (`savedstate::CaptureSpec::one_of`) and the same reason:
        // two selectors with one silently winning is a session about a capture the caller did not
        // name.
        let capture = match crate::savedstate::CaptureSpec::one_of(
            args.vm.clone(),
            args.snapshot.clone(),
            args.vmrs.clone().map(PathBuf::from),
            args.bin.clone().map(PathBuf::from),
            args.vsv.clone().map(PathBuf::from),
        ) {
            Ok(capture) => capture,
            // Spelled the way this caller's arguments are — `vm`, not `--vm`. The rule is shared
            // with the command-line role and the dialect is not.
            Err(why) => {
                return open_failure(
                    ErrorCategory::InvalidArgument,
                    why.explain(""),
                    None,
                    TargetCreated::No,
                );
            }
        };
        // Same shape as the role's `--snapshot` check, for the same reason: a snapshot belonging
        // to no VM is a caller who means something this cannot do, and ignoring it silently would
        // read whichever checkpoint Hyper-V happened to answer with.
        if args.snapshot.is_some() && args.vm.is_none() {
            return open_failure(
                ErrorCategory::InvalidArgument,
                "`snapshot` names a checkpoint of a `vm`, and no `vm` was given".to_string(),
                None,
                TargetCreated::No,
            );
        }
        // **`open_failure`, not `typed_error`, for all three of these.** This tool declares
        // `SkOpenOutcome`, whose error branch is the `OpenFailure` every opener answers with — and
        // that carries `target`, which `Outcome<()>`'s does not. A schema-validating client would
        // reject the refusal rather than read it (CodeRabbit,
        // [#401](https://github.com/glslang/windbg-mcp/pull/401)); `attach_kernel`'s own argument
        // refusals have always been this shape. `No` is the honest value: nothing is opened before
        // these.
        if args.symbol_path.is_some() && !args.symbols {
            return open_failure(
                ErrorCategory::InvalidArgument,
                "`symbol_path` configures the engine `symbols` opens, and `symbols` was not given"
                    .to_string(),
                None,
                TargetCreated::No,
            );
        }
        let authorized_kit = match self.sessions.authorize_secure_kernel_capture(
            args.kit.as_deref().map(std::path::Path::new),
            args.kit_version.as_deref(),
        ) {
            Ok(kit) => kit,
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        let what = capture.describe();
        self.opened_capture(
            what,
            EngineOp::OpenSecureKernel(Box::new(crate::sksession::Request {
                capture,
                image: PathBuf::from(args.image),
                kit: Some(authorized_kit),
                kit_version: args.kit_version,
                vp: args.vp.unwrap_or(0),
                vtl: args.vtl.unwrap_or(1),
                cross_check: args.cross_check,
                symbols: args.symbols,
                symbol_path: args.symbol_path,
            })),
        )
        .await
    }

    /// List the modules the Secure Kernel had loaded in the captured guest's VTL1, walked from
    /// `SkLoadedModuleList`. Six on a stock Windows guest, `securekernel.exe` first.
    /// Each entry carries the base the guest loaded it at and its `SizeOfImage`; one whose name
    /// could not be read says so rather than coming back unnamed. A walk that did not close back
    /// on its own head is reported incomplete with the reason, because a truncated list of modules
    /// looks exactly like a short one.
    #[rmcp::tool(
        annotations(
            title = "List Secure Kernel modules",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        ),
        output_schema = constraints_of::<Outcome<structured::SecureKernelModules>>()
    )]
    async fn sk_modules(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(args.session_id.as_deref(), EngineOp::SkModules)
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Read bytes out of the captured guest's VTL1, by **guest virtual address**, translated
    /// through the page-table walk this session made at the open. The physical address it landed on
    /// comes back with the bytes, so a reading here can be compared with one taken another way,
    /// and — where the session has symbols — what the image calls that address.
    /// Whole or nothing: a range reaching a page the capture does not carry is refused naming that
    /// page rather than answered short, which would look like the end of a structure.
    /// This is the only read that answers about the guest; the debugger tools are refused on a
    /// capture session, whose engine target is the image on disk.
    #[rmcp::tool(
        annotations(
            title = "Read Secure Kernel memory",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::SecureKernelRead>>()
    )]
    async fn sk_read_memory(
        &self,
        Parameters(args): Parameters<SkReadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let address = match parse_u64(&args.address) {
            Ok(address) => address,
            Err(why) => {
                return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
            }
        };
        // **The size bound is the caller's mistake, not the target's.** The worker enforces it too —
        // it is where the read happens — but a refusal from there travels as a `debugger` failure,
        // which tells a caller to look at the capture for a number they chose. Checked here, it is
        // `invalid_argument` and it costs no session routing at all.
        if let Err(why) = crate::sksession::readable(address, args.size) {
            return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkRead {
                    address,
                    size: args.size,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Name an address in the captured Secure Kernel, or find where a name is — both in the
    /// guest's own coordinates. Pass exactly one of `name` (unqualified, e.g.
    /// `SkLoadedModuleList`) or `address`.
    /// The symbols come from the image's PDB loaded with **no debuggee**, at the image's own
    /// preferred base, rebased onto the base the decode found; the answer carries the guest
    /// address, the RVA and the engine's own address, so a figure from here joins a disassembler
    /// loaded at either base.
    /// A lookup by address answers with the nearest preceding name and how far past it the address
    /// is — a displacement of zero is the only answer that says the address *is* the symbol.
    /// Needs a capture session opened with PDB loading enabled. There are no **types**: the
    /// public `securekernel.pdb` carries no type records, so there is no structure formatting over
    /// VTL1, and the open's report says what the engine answered when asked.
    #[rmcp::tool(
        annotations(
            title = "Resolve a Secure Kernel symbol",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::SecureKernelSymbol>>()
    )]
    async fn sk_symbol(
        &self,
        Parameters(args): Parameters<SkSymbolArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let address = match args.address.as_deref().map(parse_u64).transpose() {
            Ok(address) => address,
            Err(why) => {
                return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
            }
        };
        // Refused here as well as in the worker, because this is the half that can say it in the
        // caller's own terms — and because "exactly one" is an argument rule rather than a
        // property of the capture.
        if args.name.is_some() == address.is_some() {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "give exactly one of `name` or `address`".to_string(),
                args.session_id,
            );
        }
        // The other half of item 107: an argument that is well-named and ill-formed, which
        // `deny_unknown_fields` cannot see. Refused on this side for the reason the check above is
        // — it is a fact about the request — and refusing it *here* is also what keeps the lenient
        // engine from answering a question nobody asked.
        if let Some(name) = args.name.as_deref()
            && let Err(why) = reject_module_qualifier("name", name)
        {
            return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkSymbol {
                    name: args.name,
                    address,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }
    /// Open a live Secure Kernel controller for one selected VP. Opening applies startup policy,
    /// validates the request and exact-build profile, and reserves the VM without pausing it or
    /// starting a provider. The first arm discovers the boot identity, starts and cross-checks both
    /// providers, verifies the VM, `vmwp`, CR3, build and instruction, and only then mutates state.
    #[rmcp::tool(
        annotations(
            title = "Open live Secure Kernel control",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::OpenOutcome>()
    )]
    async fn open_sk_live_control(
        &self,
        Parameters(args): Parameters<SkLiveOpenArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let authorized = match self.sessions.authorize_secure_kernel_live(
            &args.vm_id,
            std::path::Path::new(&args.profile),
            &args.control_transport,
            &args.live_transport,
        ) {
            Ok(authorized) => authorized,
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        let parse =
            |name: &str, value: &str| parse_u64(value).map_err(|why| format!("{name}: {why}"));
        let dispatcher_vnd = match args
            .dispatcher_vnd
            .as_deref()
            .map(|value| parse("dispatcher_vnd", value))
            .transpose()
        {
            Ok(value) => value,
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        let partition_id = match args
            .partition_id
            .as_deref()
            .map(|value| parse("partition_id", value))
            .transpose()
        {
            Ok(value) => value,
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        let expected_cr3 = match args
            .expected_cr3
            .as_deref()
            .map(|value| parse("expected_cr3", value))
            .transpose()
        {
            Ok(value) => value,
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        let target = crate::skdispatch::TargetRequest {
            vm_id: args.vm_id,
            partition_id: partition_id.map(crate::skcontrol::HexU64),
            vp: args.vp.unwrap_or(0),
            expected_cr3: expected_cr3.map(crate::skcontrol::HexU64),
        };
        if let Err(error) = target.validate() {
            return open_failure(
                ErrorCategory::InvalidArgument,
                error.to_string(),
                None,
                TargetCreated::No,
            );
        }
        if let Err(error) = crate::skdispatch::reserved_slot_mask(&args.reserved_hardware_slots) {
            return open_failure(
                ErrorCategory::InvalidArgument,
                error.to_string(),
                None,
                TargetCreated::No,
            );
        }
        if args.additional_vps.len() + 1 > crate::sklive::MAX_LIVE_CONTROL_VPS
            || args
                .additional_vps
                .iter()
                .enumerate()
                .any(|(index, vp)| *vp == target.vp || args.additional_vps[..index].contains(vp))
        {
            return open_failure(
                ErrorCategory::InvalidArgument,
                format!(
                    "live control accepts at most {} distinct VP selections",
                    crate::sklive::MAX_LIVE_CONTROL_VPS
                ),
                None,
                TargetCreated::No,
            );
        }
        if dispatcher_vnd == Some(0)
            || args.profile.trim().is_empty()
            || args.control_transport.trim().is_empty()
            || args.live_transport.trim().is_empty()
        {
            return open_failure(
                ErrorCategory::InvalidArgument,
                "dispatcher_vnd assertion must be nonzero, and profile and both transport command \
                 lines must be nonempty"
                    .to_string(),
                None,
                TargetCreated::No,
            );
        }
        let vm_id = target.vm_id.clone();
        let asserted_pid = args.vmwp_pid;
        let vmwp_pid = match tokio::task::spawn_blocking(move || {
            crate::skdispatch::resolve_vmwp_pid(&vm_id, asserted_pid)
        })
        .await
        {
            Ok(Ok(pid)) => pid,
            Ok(Err(error)) => {
                return open_failure(
                    ErrorCategory::InvalidArgument,
                    error.to_string(),
                    None,
                    TargetCreated::No,
                );
            }
            Err(error) => {
                return open_failure(
                    ErrorCategory::Debugger,
                    format!("vmwp lookup task failed: {error}"),
                    None,
                    TargetCreated::No,
                );
            }
        };
        let what = format!("VM {} VTL1 VP {}", target.vm_id, target.vp);
        let additional_vps = args
            .additional_vps
            .into_iter()
            .map(|vp| crate::skdispatch::AdditionalVp {
                control_transport: authorized.control_transport.clone(),
                target: crate::skdispatch::TargetRequest {
                    vm_id: target.vm_id.clone(),
                    partition_id: target.partition_id,
                    vp,
                    expected_cr3: target.expected_cr3,
                },
            })
            .collect();
        self.opened(
            SessionKind::SecureKernelLive,
            what,
            EngineOp::OpenSecureKernelLive(Box::new(crate::skdispatch::OpenRequest {
                profile: authorized.profile,
                control_transport: authorized.control_transport,
                live_transport: authorized.live_transport,
                vmwp_pid,
                dispatcher_vnd,
                target,
                max_pause_ms: authorized.max_pause_ms,
                allow_transition_cr3: args.allow_transition_cr3,
                allow_memory_writes: authorized.allow_memory_writes,
                additional_vps,
                reserved_hardware_slots: args.reserved_hardware_slots,
            })),
        )
        .await
    }

    /// Open a server-managed Secure Kernel KD facade and return the generated local named-pipe
    /// connection. The worker discovers vmwp, partition and VND, holds the guarded initial VTL1
    /// stop, then gives WinDbg the sole execution lease. MCP retains lifecycle and recovery.
    #[rmcp::tool(
        annotations(
            title = "Open Secure Kernel KD",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::OpenOutcome>()
    )]
    async fn open_sk_kd(
        &self,
        Parameters(args): Parameters<SkKdOpenArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.open_secure_kernel_kd(args, false).await
    }

    /// Open a Secure Kernel debugger as one ordinary MCP debug session. The supervisor owns a
    /// hidden facade worker and attaches a second DbgEng worker to its private KD pipe; the
    /// returned handle accepts the generic debugger tools, including symbols, stacks,
    /// disassembly, breakpoints, stepping, continue and break-in. `end_session` first detaches
    /// DbgEng and then restores and releases the hidden controller.
    #[rmcp::tool(
        annotations(
            title = "Open Secure Kernel debugger",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<structured::OpenOutcome>()
    )]
    async fn open_sk_debugger(
        &self,
        Parameters(args): Parameters<SkKdOpenArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.open_secure_kernel_kd(args, true).await
    }

    async fn open_secure_kernel_kd(
        &self,
        args: SkKdOpenArgs,
        attach_dbgeng_peer: bool,
    ) -> Result<CallToolResult, ErrorData> {
        let connect_timeout_ms = args.connect_timeout_ms.unwrap_or(30_000);
        let idle_timeout_ms = args.idle_timeout_ms.unwrap_or(300_000);
        for (name, value) in [
            ("connect_timeout_ms", connect_timeout_ms),
            ("idle_timeout_ms", idle_timeout_ms),
        ] {
            if let Err(error) = crate::kdtarget::validate_managed_timeout_ms(name, value) {
                return open_failure(
                    ErrorCategory::InvalidArgument,
                    error.to_string(),
                    None,
                    TargetCreated::No,
                );
            }
        }
        let authorized = match self.sessions.authorize_secure_kernel_live(
            &args.vm_id,
            std::path::Path::new(&args.profile),
            &args.control_transport,
            &args.live_transport,
        ) {
            Ok(authorized) => authorized,
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        let max_pause_ms = authorized.max_pause_ms;
        let parse_optional = |name: &str, value: Option<&str>| {
            value
                .map(|value| parse_u64(value).map_err(|why| format!("{name}: {why}")))
                .transpose()
        };
        let dispatcher_vnd = match parse_optional("dispatcher_vnd", args.dispatcher_vnd.as_deref())
        {
            Ok(value) => value,
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        let partition_id = match parse_optional("partition_id", args.partition_id.as_deref()) {
            Ok(value) => value,
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        let expected_cr3 = match parse_optional("expected_cr3", args.expected_cr3.as_deref()) {
            Ok(value) => value,
            Err(why) => {
                return open_failure(ErrorCategory::InvalidArgument, why, None, TargetCreated::No);
            }
        };
        let target = crate::skdispatch::TargetRequest {
            vm_id: args.vm_id,
            partition_id: partition_id.map(crate::skcontrol::HexU64),
            vp: args.vp.unwrap_or(0),
            expected_cr3: expected_cr3.map(crate::skcontrol::HexU64),
        };
        if let Err(error) = target.validate() {
            return open_failure(
                ErrorCategory::InvalidArgument,
                error.to_string(),
                None,
                TargetCreated::No,
            );
        }
        if dispatcher_vnd == Some(0)
            || args.profile.trim().is_empty()
            || args.control_transport.trim().is_empty()
            || args.live_transport.trim().is_empty()
        {
            return open_failure(
                ErrorCategory::InvalidArgument,
                "assertions must be nonzero, and profile/provider commands must be nonempty"
                    .to_string(),
                None,
                TargetCreated::No,
            );
        }
        let vm_id = target.vm_id.clone();
        let asserted_pid = args.vmwp_pid;
        let vmwp_pid = match tokio::task::spawn_blocking(move || {
            crate::skdispatch::resolve_vmwp_pid(&vm_id, asserted_pid)
        })
        .await
        {
            Ok(Ok(pid)) => pid,
            Ok(Err(error)) => {
                return open_failure(
                    ErrorCategory::InvalidArgument,
                    error.to_string(),
                    None,
                    TargetCreated::No,
                );
            }
            Err(error) => {
                return open_failure(
                    ErrorCategory::Debugger,
                    format!("vmwp lookup task failed: {error}"),
                    None,
                    TargetCreated::No,
                );
            }
        };
        let token = match crate::client::generate_token() {
            Ok(token) => token,
            Err(error) => return Err(ErrorData::internal_error(error.to_string(), None)),
        };
        let pipe_token = token.chars().take(32).collect::<String>();
        let pipe = format!("windbg-mcp-sk-{pipe_token}");
        let connection = format!(r"com:pipe,port=\\.\pipe\{pipe},resets=0");
        let controller_what = format!("VM {} VTL1 VP {} KD pipe {}", target.vm_id, target.vp, pipe);
        let request = crate::kdtarget::ManagedRequest {
            open: crate::skdispatch::OpenRequest {
                profile: authorized.profile,
                control_transport: authorized.control_transport,
                live_transport: authorized.live_transport,
                vmwp_pid,
                dispatcher_vnd,
                target,
                max_pause_ms,
                // Managed KD must follow an ordinary VTL1 caller through Secure Kernel entry.
                // Redirect acceptance is still strict; only later natural arms may establish a
                // different, proved root.
                allow_transition_cr3: true,
                allow_memory_writes: authorized.allow_memory_writes,
                additional_vps: Vec::new(),
                reserved_hardware_slots: Vec::new(),
            },
            pipe: pipe.clone(),
            kernel_base: None,
            build: None,
            initial: None,
            arm_mode: args.arm_mode,
            connect_timeout_ms,
            idle_timeout_ms,
            max_pause_ms,
            // An ordinary DbgEng peer already models code breakpoints and tries to displace a
            // reported STATUS_BREAKPOINT inside the first query made at the stop. The facade
            // cannot make that private run visible to the worker's public wait surface. Use the
            // controller's owned hardware slots for the composite debugger; retain the guarded
            // INT3 path for the standalone facade where its caller owns that protocol behavior.
            software_breakpoints: authorized.allow_memory_writes && !attach_dbgeng_peer,
        };
        if !attach_dbgeng_peer {
            return self
                .opened_as(
                    SessionKind::SecureKernelKd,
                    controller_what,
                    None,
                    EngineOp::OpenSecureKernelKd(Box::new(request)),
                    OpenShape::SecureKernelKd { connection },
                    Some(EngineOp::SkKdServe),
                )
                .await;
        }
        let public_what = format!(
            "VM {} VTL1 VP {} through the managed KD facade",
            request.open.target.vm_id, request.open.target.vp
        );
        let outcome = self
            .sessions
            .open_secure_kernel_debugger(
                public_what.clone(),
                controller_what,
                pipe.clone(),
                request,
            )
            .await;
        self.present_opened(
            SessionKind::Kernel,
            public_what,
            None,
            OpenShape::Debuggee,
            None,
            outcome,
        )
    }

    /// Save the VTL1 register baseline and arm up to four exact execution breakpoints. Redirect
    /// mode accepts one breakpoint and moves RIP deliberately; natural mode leaves RIP untouched.
    /// Every address and byte guard is re-read from live guest memory before register changes.
    #[rmcp::tool(
        annotations(
            title = "Arm live Secure Kernel stop",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::sklive::LiveTransition>>()
    )]
    async fn sk_live_arm(
        &self,
        Parameters(args): Parameters<SkLiveArmArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let breakpoints = match parse_live_breakpoints(
            &args.address,
            &args.bytes,
            args.slot,
            &args.additional_breakpoints,
            args.mode,
        ) {
            Ok(breakpoints) => breakpoints,
            Err(why) => {
                return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkLiveArm {
                    breakpoints,
                    mode: args.mode,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Move the VM and wait until `vmwp` holds the exact owned vector-1 event. Returns two matching
    /// register snapshots, the guarded instruction bytes, and the new stopped epoch.
    #[rmcp::tool(
        annotations(
            title = "Wait for live Secure Kernel stop",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::sklive::StopRecord>>()
    )]
    async fn sk_live_wait(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(args.session_id.as_deref(), EngineOp::SkLiveWait)
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Stop a naturally armed VTL1 VP at a guarded transient breakpoint planted at its paused RIP.
    #[rmcp::tool(
        annotations(
            title = "Break live Secure Kernel on demand",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::sklive::StopRecord>>()
    )]
    async fn sk_live_break(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(args.session_id.as_deref(), EngineOp::SkLiveBreak)
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Return the complete register and event evidence retained for the current live VTL1 stop.
    #[rmcp::tool(
        annotations(
            title = "Read live Secure Kernel registers",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::sklive::StopRecord>>()
    )]
    async fn sk_live_registers(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(args.session_id.as_deref(), EngineOp::SkLiveRegisters)
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Read guest virtual memory through the live VTL1 page-table walk while an owned stop is held.
    /// The answer carries the stop epoch and starting GPA; an unmapped range is refused whole.
    #[rmcp::tool(
        annotations(
            title = "Read live Secure Kernel memory",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::skdispatch::LiveMemoryRead>>()
    )]
    async fn sk_live_read_memory(
        &self,
        Parameters(args): Parameters<SkLiveReadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let address = match parse_u64(&args.address) {
            Ok(value) => value,
            Err(why) => {
                return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
            }
        };
        if let Err(why) = crate::sksession::readable(address, args.size) {
            return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkLiveRead {
                    address,
                    size: args.size,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Compare and replace 1..=64 bytes while a live Secure Kernel stop is held. Startup policy
    /// and the memory transport must both authorize the operation. The worker converts the held
    /// event into a VM-wide pause, verifies the expected bytes, writes through one physical page,
    /// reads the replacement back, and retains the original bytes for rollback. Continue, step,
    /// teardown and fault recovery all restore and verify every retained write before resuming.
    #[rmcp::tool(
        annotations(
            title = "Guarded write to live Secure Kernel memory",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::sklive::LiveMemoryWrite>>()
    )]
    async fn sk_live_write_memory(
        &self,
        Parameters(args): Parameters<SkLiveWriteArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let epoch = match crate::skcontrol::StopEpoch::new(args.epoch) {
            Ok(epoch) => epoch,
            Err(error) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    error.to_string(),
                    args.session_id,
                );
            }
        };
        let address = match parse_u64(&args.address) {
            Ok(value) => value,
            Err(why) => {
                return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
            }
        };
        let expected = match parse_guarded_write_bytes("expected", &args.expected) {
            Ok(bytes) => bytes,
            Err(why) => {
                return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
            }
        };
        let replacement = match parse_guarded_write_bytes("bytes", &args.bytes) {
            Ok(bytes) => bytes,
            Err(why) => {
                return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
            }
        };
        let write = crate::sklive::GuardedMemoryWrite {
            address: crate::skcontrol::HexU64(address),
            expected,
            replacement,
        };
        if let Err(error) = write.validate() {
            return typed_error(
                ErrorCategory::InvalidArgument,
                error.to_string(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkLiveWrite { epoch, write },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Consume the current stopped epoch and arm one step. Ordinary instructions use trap flag. A
    /// decoded CR3 write instead borrows the owned debug-register slot for a bounded breakpoint at
    /// its linear successor; its stop reports a distinct step-over reason and the new CR3. The
    /// source bytes are still verified through the old root. For each later step, provide the exact
    /// current instruction. A branch can provide up to four allowed destinations. Collect the stop
    /// with the live wait operation.
    #[rmcp::tool(
        annotations(
            title = "Step live Secure Kernel",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::sklive::LiveTransition>>()
    )]
    async fn sk_live_step(
        &self,
        Parameters(args): Parameters<SkLiveStepArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let epoch = match crate::skcontrol::StopEpoch::new(args.epoch) {
            Ok(epoch) => epoch,
            Err(error) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    error.to_string(),
                    args.session_id,
                );
            }
        };
        let instruction = match (args.address.as_deref(), args.bytes.as_deref()) {
            (None, None) => None,
            (Some(address), Some(bytes)) => {
                let address = match parse_u64(address) {
                    Ok(value) => value,
                    Err(why) => {
                        return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
                    }
                };
                let bytes = match crate::skdispatch::parse_hex_bytes(bytes) {
                    Ok(value) => value,
                    Err(error) => {
                        return typed_error(
                            ErrorCategory::InvalidArgument,
                            error.to_string(),
                            args.session_id,
                        );
                    }
                };
                Some(crate::sklive::InstructionGuard {
                    address: crate::skcontrol::HexU64(address),
                    bytes,
                })
            }
            _ => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "address and bytes must be supplied together".to_string(),
                    args.session_id,
                );
            }
        };
        let mut expected_rips = Vec::with_capacity(args.expected_rips.len());
        for value in &args.expected_rips {
            let address = match parse_u64(value) {
                Ok(value) => value,
                Err(why) => {
                    return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
                }
            };
            expected_rips.push(crate::skcontrol::HexU64(address));
        }
        let guard = crate::sklive::StepGuard {
            instruction,
            expected_rips,
        };
        if let Err(error) = guard.validate() {
            return typed_error(
                ErrorCategory::InvalidArgument,
                error.to_string(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkLiveStep { epoch, guard },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Consume the current stopped epoch, verify and install a replacement set of natural-flow
    /// hardware breakpoints while the dispatcher event is still held, then resume. M1 currently
    /// requires a session with exactly one selected VP. This is the guarded run/break transition;
    /// immediately use the live wait operation afterward to collect the next stop.
    #[rmcp::tool(
        annotations(
            title = "Continue to live Secure Kernel breakpoints",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::sklive::LiveTransition>>()
    )]
    async fn sk_live_continue_to_breakpoints(
        &self,
        Parameters(args): Parameters<SkLiveContinueToBreakpointsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let epoch = match crate::skcontrol::StopEpoch::new(args.epoch) {
            Ok(epoch) => epoch,
            Err(error) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    error.to_string(),
                    args.session_id,
                );
            }
        };
        let breakpoints = match parse_live_breakpoints(
            &args.address,
            &args.bytes,
            args.slot,
            &args.additional_breakpoints,
            crate::sklive::ArmMode::Natural,
        ) {
            Ok(breakpoints) => breakpoints,
            Err(why) => {
                return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkLiveContinueToBreakpoints { epoch, breakpoints },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Plant up to 64 guarded one-shot `INT3` bytes under a VM-wide pause. The next wait resumes and
    /// accepts vector-3 RIP only at a patch or its successor, restores every patch, and normalizes
    /// RIP to its address. Unproved restoration fails closed.
    #[rmcp::tool(
        annotations(
            title = "Continue to live Secure Kernel software breakpoints",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::sklive::LiveTransition>>()
    )]
    async fn sk_live_continue_to_software_breakpoints(
        &self,
        Parameters(args): Parameters<SkLiveContinueToSoftwareBreakpointsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let epoch = match crate::skcontrol::StopEpoch::new(args.epoch) {
            Ok(epoch) => epoch,
            Err(error) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    error.to_string(),
                    args.session_id,
                );
            }
        };
        let mut specs = Vec::with_capacity(1 + args.additional_breakpoints.len());
        specs.push(SkLiveSoftwareBreakpointArgs {
            address: args.address,
            bytes: args.bytes,
        });
        specs.extend(args.additional_breakpoints);
        if specs.len() > crate::sklive::MAX_SOFTWARE_BREAKPOINTS {
            return typed_error(
                ErrorCategory::InvalidArgument,
                format!(
                    "at most {} software breakpoints may be armed",
                    crate::sklive::MAX_SOFTWARE_BREAKPOINTS
                ),
                args.session_id,
            );
        }
        let mut instructions = Vec::with_capacity(specs.len());
        for spec in specs {
            let address = match parse_u64(&spec.address) {
                Ok(value) => value,
                Err(why) => {
                    return typed_error(ErrorCategory::InvalidArgument, why, args.session_id);
                }
            };
            let bytes = match crate::skdispatch::parse_hex_bytes(&spec.bytes) {
                Ok(value) => value,
                Err(error) => {
                    return typed_error(
                        ErrorCategory::InvalidArgument,
                        error.to_string(),
                        args.session_id,
                    );
                }
            };
            let instruction = crate::sklive::InstructionGuard {
                address: crate::skcontrol::HexU64(address),
                bytes,
            };
            if let Err(error) = instruction.validate() {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    error.to_string(),
                    args.session_id,
                );
            }
            instructions.push(instruction);
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkLiveContinueToSoftwareBreakpoints {
                    epoch,
                    instructions,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Consume the current stopped epoch, restore the full baseline, clear the execution
    /// breakpoint and resume. The session remains open and can be armed again.
    #[rmcp::tool(
        annotations(
            title = "Continue live Secure Kernel",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::sklive::LiveTransition>>()
    )]
    async fn sk_live_continue(
        &self,
        Parameters(args): Parameters<SkLiveEpochArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let epoch = match crate::skcontrol::StopEpoch::new(args.epoch) {
            Ok(epoch) => epoch,
            Err(error) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    error.to_string(),
                    args.session_id,
                );
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkLiveContinue { epoch },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Trace one manifest-pinned Secure Kernel service on an existing secure_kernel_live session. Verifies the exact image, complete instruction guards and all three hardware slots before starting the worker-owned bounded job. The label is copied into every record; limits bound records, each buffer and total captured bytes.
    #[rmcp::tool(
        annotations(
            title = "Trace a Secure Kernel service",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::skservicetrace::ServiceTraceArmed>>()
    )]
    async fn sk_service_trace(
        &self,
        Parameters(args): Parameters<crate::skservicetrace::TraceArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let (label, limits) = match args.checked() {
            Ok(checked) => checked,
            Err(error) => {
                return typed_error(ErrorCategory::InvalidArgument, error, args.session_id);
            }
        };
        let session = match self.sessions.resolve(args.session_id.as_deref()) {
            Ok(session) => session,
            Err(error) => return engine_result(Err(error)),
        };
        let result = self
            .sessions
            .start_service_trace(
                &session,
                args.session_id.is_some(),
                args.epoch,
                label,
                limits,
            )
            .await
            .map(|armed| Output::typed(crate::skservicetrace::render_armed(&armed), armed));
        engine_result_for(args.session_id.as_deref(), result)
    }

    /// Read an immutable completed prefix from a Secure Kernel service trace. Without stop this touches no engine or provider. With stop it binds to the exact trace job, wakes only its scoped wait, restores the complete debug-register baseline on the engine thread, and returns after restoration.
    #[rmcp::tool(
        annotations(
            title = "Read a Secure Kernel service trace",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::skservicetrace::ServiceTrace>>()
    )]
    async fn sk_service_trace_read(
        &self,
        Parameters(args): Parameters<crate::skservicetrace::TraceReadArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(error) = args.validate() {
            return typed_error(ErrorCategory::InvalidArgument, error, args.session_id);
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SkServiceTraceRead {
                    trace_id: args.trace_id,
                    stop: args.stop.unwrap_or(false),
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// List the debug sessions this server holds — what each one is, how long it has been in
    /// its current state, and which one a call that names no session is routed to. Pass a
    /// `session_id` to ask about one in particular.
    ///
    /// This is how you find out what happened to an open that reported a timeout. A per-call
    /// timeout abandons the *waiter*, not the job, so an open can still be running with no reply
    /// on its way — a live `attach_kernel` waits for its target indefinitely by design, and that
    /// wait cannot be interrupted. The state here separates the two cases that look identical
    /// from the outside: an open that is progressing normally, and one that has been waiting far
    /// longer than a healthy one ever takes and is not going to finish. They need opposite
    /// responses — wait, versus explicit recovery handoff — and re-running an attach or a
    /// launch on a guess connects or spawns a second time.
    ///
    /// Answers even while a session is parked: it reads this server's own bookkeeping and never
    /// queues on any session's engine.
    #[rmcp::tool(
        annotations(
            title = "List debug sessions",
            read_only_hint = true,
            open_world_hint = false
        ),
        output_schema = constraints_of::<Outcome<structured::SessionsReport>>()
    )]
    async fn session_status(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Deliberately never routed to a worker. The case this exists for is a session parked in
        // an attach, so asking that worker anything would make the tool unavailable exactly when
        // it is needed.
        let sessions = self.sessions.snapshot();

        let Some(asked) = args.session_id.as_deref() else {
            let live: Vec<&SessionSnapshot> =
                sessions.iter().filter(|s| s.state.is_live()).collect();
            let report = sessions_report(&live, None, false);
            if live.is_empty() {
                return structured_result(
                    "No debug session is open. Start one with open_dump / open_trace / \
                     attach_process / attach_kernel / attach_kernel_local / launch."
                        .to_string(),
                    report,
                );
            }
            let mut out = String::new();
            for s in &live {
                out.push_str(&describe_session(s));
                out.push('\n');
            }
            out.push_str(&format!(
                "\nEach session is its own engine process, so they do not interfere: work on one \
                 while another is busy or parked. Up to {MAX_SESSIONS} at a time. Pass \
                 `session_id` on a call to route it to a specific session; omit it and the \
                 session marked (current) is used.",
            ));
            return structured_result(out, report);
        };

        let Some(session) = sessions.iter().find(|s| s.id == asked) else {
            // Not an error: asking after a handle that has aged out is a fair question with a
            // definite answer. `unknown_handle` is how a caller tells that answer from "the
            // session exists, here it is", which an empty list on its own cannot.
            return structured_result(
                format!(
                    "`{asked}` is not a handle this server is holding. Either it was never issued \
                     here, or it closed a while ago and has aged out of the session history. A \
                     session that still exists is never forgotten, so opening again is safe."
                ),
                sessions_report(&[], Some(asked), true),
            );
        };
        structured_result(
            describe_session(session),
            sessions_report(&[session], Some(asked), false),
        )
    }

    /// Read this server's own log — the supervisor's records and every engine worker's, tagged
    /// with the session each one belongs to. This is the *server's* diagnostics, not the target's.
    ///
    /// Ask when something happened that a tool result cannot explain: a call that timed out, a
    /// session that failed to open, a worker that died, a target released by a path nobody asked
    /// for. The records name which of the two processes spoke and when.
    ///
    /// Answers even while a session is parked or wedged: it reads a buffer this server keeps and
    /// never queues on any session's engine. Only the most recent records are held (1000 by
    /// default) — `next_since` pages forward, and a `since` older than `oldest_seq` means records
    /// were evicted in between.
    ///
    /// The level filter cannot reach below what the server was started to log, which is `info`
    /// unless `RUST_LOG` says otherwise: records below that are never made, so asking for them
    /// returns nothing rather than more.
    #[rmcp::tool(
        annotations(
            title = "Read the server's log",
            read_only_hint = true,
            open_world_hint = false
        ),
        output_schema = constraints_of::<Outcome<structured::LogReport>>()
    )]
    async fn server_log(
        &self,
        Parameters(args): Parameters<LogArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Never routed to a worker, for the same reason `session_status` is not: the case this
        // exists for is a session nothing can be asked of, and a tool that queued behind it would
        // be unavailable exactly when it is wanted.
        // What this caller may read: the records its own sessions produced, plus the
        // supervisor's, which carry no session id and are about the process rather than any
        // target. A handle belonging to another client narrows to a set it is not in, so it comes
        // back empty — the same answer an id this server never issued gets, and for the same
        // reason as `resolve`: the reply must not confirm a session the caller may not touch.
        let query = crate::logbridge::Query {
            session: args.session_id.clone(),
            level: args.level.unwrap_or(crate::logbridge::Level::Info),
            since: args.since,
            limit: args
                .limit
                .unwrap_or(DEFAULT_LOG_RECORDS)
                .min(MAX_LOG_RECORDS) as usize,
            visible: Some(self.sessions.visible_session_ids()),
        };
        let tail = crate::logbridge::tail(&query);
        structured_result(describe_log(&tail, &query), log_report(&tail))
    }

    /// Stop the operation a session is currently running, **keeping the session and its target**.
    /// The graceful way out of a call that is taking too long — a broad `s` search, a run that
    /// has not hit anything, a pool walk over a slow KD link.
    ///
    /// This is a Ctrl+Break, exactly as at a WinDbg prompt. The interrupted operation ends at the
    /// debugger's next poll and returns whatever it had reached *to the call that started it*, not
    /// to this one — so partial output is preserved, marked as cut short, and the session takes the
    /// next call immediately. This call answers as soon as the break is raised. One exception: TTD
    /// moves an interrupted replay somewhere of its own choosing, so a run on a Time Travel trace
    /// is put back where it started instead, and its stop says so.
    ///
    /// Issue it while the other call is still outstanding; it does not queue behind it. With
    /// nothing running it reports exactly that and does nothing.
    ///
    /// **Not safe to retry blind.** Each call stops whatever is running *at the moment it arrives*,
    /// and this one returns as soon as the break is raised, while the operation it stopped runs on
    /// to its next poll. So a second call sent after the first has answered can land on the next
    /// operation instead of the one you meant. Read the reply — it says whether it reached anything
    /// — rather than repeating the call.
    ///
    /// Two things it cannot reach, both properties of the debugger rather than of this server: an
    /// operation that never polls for the break, and a live-kernel `attach_kernel` whose target has
    /// not connected yet (see `session_status`). Pending or unresolved remote kernel controllers
    /// refuse interrupts; inspect them out of band and use explicit recovery handoff if needed.
    /// Managed Secure Kernel KD sessions also refuse this tool because WinDbg owns their stop/run
    /// lifecycle. Running-state break-in is unsupported there; use `end_session` to release the
    /// controller.
    // `idempotent_hint = false`, which is not the intuitive reading: raising the same Ctrl+Break
    // twice on the same operation plainly has no second effect. But the hint is about *repeating
    // the call*, and what a repeat addresses is whichever job is running when it arrives — which
    // after the first call has answered may well be the next one. So a client retrying this on a
    // timeout can stop an operation nobody asked it to. See the note above, and the smoke test that
    // has to loop until it reaches something, which is the same property from the other side.
    #[rmcp::tool(annotations(
        title = "Interrupt the running operation",
        read_only_hint = false,
        destructive_hint = false,
        idempotent_hint = false,
        open_world_hint = true
    ))]
    async fn interrupt(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session_id = args.session_id.as_deref();
        let session = match self.sessions.resolve(session_id) {
            Ok(session) => session,
            Err(e) => return engine_result(Err(e)),
        };
        engine_result(
            self.sessions
                .interrupt(&session, session_id.is_some(), None)
                .await,
        )
    }

    /// End a debug session: release its target and shut down its engine process. Pass
    /// `session_id` to be sure you are ending your own session and not another one.
    ///
    /// What releasing does depends on the opener: a process this server attached to is detached
    /// and left running, one it launched is terminated, a live kernel is resumed and detached, a
    /// dump or trace is closed. A client disconnect and a lease expiry run the same release.
    ///
    /// Unresolved remote kernels are preserved, never automatically killed: recovery_required
    /// is true, released and worker_terminated are false. After out-of-band inspection, explicit
    /// session_id plus kernel_handoff_pid (exact engine_pid) authorizes worker termination, NOT
    /// target resume/detach. Verify endpoint release before a recovery controller attaches.
    /// Stuck non-kernel workers are terminated after a short grace; no other session is affected.
    #[rmcp::tool(
        annotations(
            title = "End debug session",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::SessionEnded>>()
    )]
    async fn end_session(
        &self,
        Parameters(args): Parameters<EndSessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session_id = args.session_id.as_deref();
        if args.kernel_handoff_pid.is_some() && session_id.is_none() {
            return engine_result(Err(EngineError::InvalidArgument(
                "Kernel recovery handoff requires an explicit session_id.".into(),
            )));
        }
        // `resolve_for_teardown`, not `resolve`: a **retired** handle still names this session,
        // and releasing a session is not touching the target retirement is about. Refusing it was
        // `FOLLOWUPS.md` item 55 — with anything newer open, a caller whose handle a raw
        // `execute` had retired could not release their own worker at all.
        let session = match self.sessions.resolve_for_teardown(session_id) {
            Ok(session) => session,
            Err(e) => return engine_result_for(session_id, Err(e)),
        };
        if let Some(pid) = args.kernel_handoff_pid {
            return engine_result_for(
                session_id,
                self.sessions.kernel_handoff(&session, pid).await,
            );
        }
        engine_result_for(
            session_id,
            self.sessions.end(&session, session_id.is_some()).await,
        )
    }

    /// Run a raw debugger command and return its full output. The universal escape hatch.
    /// A command that replaces or releases the target (`.opendump`, `.attach`, `.detach`, …)
    /// retires the current `session_id`; see [`changes_debug_target`].
    #[rmcp::tool(annotations(
        title = "Run raw debugger command",
        read_only_hint = false,
        destructive_hint = true,
        idempotent_hint = false,
        open_world_hint = true
    ))]
    async fn execute(
        &self,
        Parameters(args): Parameters<ExecuteArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Bounded: a runaway raw command (e.g. an unbounded `s` search) self-aborts instead of
        // pinning its session's engine and wedging every later call to it.
        let mut call = Call::new(EngineOp::BoundedCommand {
            command: args.command.clone(),
            patience_ms: 0,
        });
        if changes_debug_target(&args.command) {
            // Retired *before* the command runs, not after: a `.detach` that reports an error
            // may still have detached, and a handle that outlives its target is the failure
            // mode this whole mechanism exists to prevent.
            call = call.retiring("a raw `execute` command replaced or released the target");
        }
        engine_result(self.run_call(args.session_id.as_deref(), call).await)
    }

    /// Run an ordered sequence of debugger steps as one transaction, with assertions and a
    /// rollback block the engine process owns. Use this whenever a sequence *mutates* the
    /// target — a patched byte, an armed breakpoint, a resumed thread — and something has to be
    /// put back afterwards: the `always` block runs inside the worker on every path but one,
    /// including an assertion that does not hold and the deadline expiring, so cleanup cannot be
    /// lost to a call that times out. The result names every step that ran, the exact one that failed, what
    /// each changed, whether the rollback completed, and whether the target is left stopped,
    /// running, detached, or uncertain (the last when the debugger could not be asked — which is
    /// reported as not knowing, never guessed at). Tearing the session down while a batch runs —
    /// `end_session`, or a client disconnect — stops it at its next step and runs the rollback
    /// first, reported as `BATCH: ABANDONED`; the teardown waits for the step in flight as well as
    /// the rollback, but it cannot cut that step short, so a batch of long steps unwinds only once
    /// the current one ends. Two things stop the rollback, both reported: a step that overruns
    /// far enough to consume the reserved cleanup budget leaves it unrun
    /// (`rollback: INCOMPLETE`), and a step in `steps` after which nothing can certify that the
    /// debugger still holds the target the batch started against — *replaced* through a wrapper
    /// no reading of the command text can catch, an engine that stops saying, or a session left
    /// pointed at a different process — ends the batch (`BATCH: TARGET REPLACED` or
    /// `TARGET UNCERTAIN`) and drops the cleanup deliberately (`rollback: NOT ATTEMPTED`), a
    /// restore that cannot be aimed at the target the steps ran against being worse than one
    /// that is missing.
    /// The structured half carries all of that as values — `outcome`, the position it stopped at,
    /// `committed`, `rollback_complete`, `rollback`, what each step changed, and what the session
    /// holds now.
    /// Note the pairing: a batch that *ran* and did not commit answers with `status: "ok"` (the
    /// report is the answer) on a result flagged `isError`, because the transaction is what
    /// failed, not the call. `status: "error"` means the batch never ran at all.
    #[rmcp::tool(
        annotations(
            title = "Run a transactional debugger batch",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::BatchReportInfo>>()
    )]
    async fn debug_batch(
        &self,
        Parameters(args): Parameters<DebugBatchArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Everything decidable without a debugger is decided here, before a single step runs.
        // The alternative is a batch that applies three mutations and then trips over a typo in
        // the fourth — survivable, because that is what `always` is for, but not something a
        // caller should have to survive.
        //
        // Typed, like every other refusal from a tool that declares an output schema: these are
        // precisely the documented "the batch never ran" cases, so they are the `status: "error"`
        // branch. Answering them with text alone would break the contract the schema states, and
        // break it on the two failures a caller is most likely to hit.
        let refused =
            |why: String| typed_error(ErrorCategory::InvalidArgument, why, args.session_id.clone());
        if let Err(why) = batch::validate(&args.steps, &args.always) {
            return refused(why);
        }
        let budget_ms = match batch::budget_ms(args.timeout_ms) {
            Ok(budget_ms) => budget_ms,
            Err(why) => return refused(why),
        };
        // Read before the steps move into the op, and before any of them runs: a `.detach` that
        // reports an error may still have detached, so the handle has to be retired ahead of the
        // batch rather than in light of what it reported.
        let retires = batch::retires_handle(&args.steps, &args.always);
        let mut call = Call::new(EngineOp::Batch(batch::BatchOp {
            budget_ms,
            // Filled in by the supervisor's pump when this job reaches the front of its session's
            // queue; see `EngineOp::Batch`.
            patience_ms: 0,
            steps: args.steps,
            always: args.always,
        }));
        if retires {
            call = call.retiring("a `debug_batch` step replaced or released the target");
        }
        let session_id = args.session_id.as_deref();
        batch_result(session_id, self.run_call(session_id, call).await)
    }

    /// Show the current register set, as `r` prints it and as typed values beside it.
    /// By default the structured half carries the **integer** registers (what `r` prints,
    /// plus any control registers the target has); pass `all: true` for the whole bank,
    /// including x87/vector registers and subregister views such as `eax` within `rax`.
    #[rmcp::tool(
        annotations(
            title = "Show registers",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::RegisterSet>>()
    )]
    async fn registers(
        &self,
        Parameters(args): Parameters<RegistersArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Registers {
                    all: args.all.unwrap_or(false),
                },
            )
            .await;
        // DbgEng prints nothing for `r` when there is no live thread context (e.g. a
        // module-load break, or a bare goto_position to the very start of a trace). The
        // structured half says the same thing by carrying no registers, so this replaces only
        // the text — and only when the text is the empty one.
        let out = out.map(|mut out| {
            if out.text.trim().is_empty() {
                out.text = "(no thread register context at this position — e.g. a module-load \
                            break or the start of a trace. Travel to a settled position after a \
                            go/breakpoint, or read a specific register with execute \
                            { \"command\": \"r rip\" }.)"
                    .to_string();
            }
            out
        });
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Write one full integer register in the selected stopped context, then read it back before
    /// restoring that context. Architecture aliases and subregisters are refused: use `rax`, not
    /// `eax`; `x0`, not `w0`; `x29`/`x30`, not `fp`/`lr`. Pass `expected` for compare-and-swap
    /// protection when the value came from an earlier read.
    #[rmcp::tool(
        annotations(
            title = "Write register",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::RegisterWrite>>()
    )]
    async fn write_register(
        &self,
        Parameters(args): Parameters<WriteRegisterArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if args.name.trim().is_empty() || args.name.contains('\0') {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`name` must be non-empty and contain no NUL".to_string(),
                args.session_id,
            );
        }
        if args
            .context
            .as_ref()
            .is_some_and(|context| context.frame.is_some())
        {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`context.frame` is not valid for a register write: a stack frame is an unwind \
                 view, not writable target state. Select only a process and/or thread."
                    .to_string(),
                args.session_id,
            );
        }
        let value = match parse_u64(&args.value) {
            Ok(value) => value,
            Err(error) => {
                return typed_error(ErrorCategory::InvalidArgument, error, args.session_id);
            }
        };
        let expected = match args.expected.as_deref().map(parse_u64).transpose() {
            Ok(expected) => expected,
            Err(error) => {
                return typed_error(ErrorCategory::InvalidArgument, error, args.session_id);
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::WriteRegister {
                    name: args.name.trim().to_ascii_lowercase(),
                    value,
                    expected,
                    context: args.context,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Read the selected instruction pointer, execution context, and containing PE coordinate.
    #[rmcp::tool(annotations(title = "Current location", read_only_hint = true,
        open_world_hint = true),
        output_schema = constraints_of::<Outcome<structured::CurrentLocation>>())]
    async fn current_location(
        &self,
        Parameters(args): Parameters<CurrentLocationArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        engine_result_for(
            args.session_id.as_deref(),
            self.run(
                args.session_id.as_deref(),
                EngineOp::CurrentLocation { patience_ms: 0 },
            )
            .await,
        )
    }

    /// Evaluate a numeric MASM expression in a scoped debugger context. The result is always
    /// 64-bit and carries hexadecimal, unsigned-decimal, and signed-decimal renderings; a symbol
    /// that cannot resolve is an explicit unavailable state rather than command prose. When the name
    /// given has other symbols, `other_symbols` says where.
    #[rmcp::tool(
        annotations(title = "Evaluate MASM expression", read_only_hint = true,
            open_world_hint = true),
        output_schema = constraints_of::<Outcome<structured::Evaluation>>()
    )]
    async fn evaluate(
        &self,
        Parameters(args): Parameters<EvaluateArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if args.expression.trim().is_empty() || args.expression.contains('\0') {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`expression` must be non-empty and contain no NUL".to_string(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Evaluate {
                    expression: args.expression,
                    context: args.context,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Find every symbol of an exact name (the debugger's pick first), the nearest symbol to an
    /// address, or a bounded wildcard match. Every resolved row carries its loaded-module identity
    /// and RVA when it lies in an image; lookup failure, interruption, and a genuine empty match are
    /// separate states.
    #[rmcp::tool(
        annotations(title = "Query symbols", read_only_hint = true, open_world_hint = true),
        output_schema = constraints_of::<Outcome<structured::SymbolQueryResult>>()
    )]
    async fn symbols(
        &self,
        Parameters(args): Parameters<SymbolsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let query = match args.query {
            SymbolQueryArgs::Exact { name } if !name.trim().is_empty() && !name.contains('\0') => {
                SymbolQuery::Exact { name }
            }
            SymbolQueryArgs::Nearest { address }
                if !address.trim().is_empty() && !address.contains('\0') =>
            {
                SymbolQuery::Nearest {
                    expression: address,
                }
            }
            SymbolQueryArgs::Pattern { pattern, limit }
                if !pattern.trim().is_empty() && !pattern.contains('\0') =>
            {
                SymbolQuery::Pattern {
                    pattern,
                    limit: limit.unwrap_or(64).clamp(1, 512),
                }
            }
            _ => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "the symbol name, address, or pattern must be non-empty and contain no NUL"
                        .to_string(),
                    args.session_id,
                );
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Symbols {
                    query,
                    context: args.context,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Inspect a PDB type layout and optionally read one typed instance. A missing/private-PDB
    /// failure is distinct from a resolved type with zero fields, and an unreadable instance is
    /// distinct from a zero-length value.
    #[rmcp::tool(
        annotations(title = "Inspect type", read_only_hint = true, open_world_hint = true),
        output_schema = constraints_of::<Outcome<structured::TypeInspection>>()
    )]
    async fn inspect_type(
        &self,
        Parameters(args): Parameters<InspectTypeArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if [&args.module, &args.name]
            .into_iter()
            .any(|value| value.trim().is_empty() || value.contains('\0'))
            || args
                .address
                .as_ref()
                .is_some_and(|value| value.trim().is_empty() || value.contains('\0'))
        {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`module`, `name`, and any `address` must be non-empty and contain no NUL"
                    .to_string(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::InspectType {
                    module: args.module,
                    name: args.name,
                    address: args.address,
                    max_bytes: args.max_bytes.unwrap_or(4096).clamp(1, 65_536),
                    context: args.context,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Read arguments and locals from one explicitly selected stack frame, restoring the original
    /// process, thread, and frame afterwards. Optimized-away, unavailable, and unreadable values
    /// remain different states when DbgEng exposes the distinction.
    #[rmcp::tool(
        annotations(title = "Read arguments and locals", read_only_hint = true,
            open_world_hint = true),
        output_schema = constraints_of::<Outcome<structured::Locals>>()
    )]
    async fn locals(
        &self,
        Parameters(args): Parameters<LocalsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if args.context.frame.is_none() {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`context.frame` is required".to_string(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Locals {
                    context: args.context,
                    limit: args.limit.unwrap_or(128).clamp(1, 512),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Replace or append to the current session's source search path, then read it back. This
    /// configures where source text may be found; a PDB source-file name alone does not provide
    /// that text.
    #[rmcp::tool(
        annotations(title = "Set source path", read_only_hint = false, destructive_hint = false,
            idempotent_hint = false, open_world_hint = true),
        output_schema = constraints_of::<Outcome<structured::SourcePath>>()
    )]
    async fn set_source_path(
        &self,
        Parameters(args): Parameters<SourcePathArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if args.path.trim().is_empty() || args.path.contains('\0') {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`path` must be non-empty and contain no NUL".to_string(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SetSourcePath {
                    path: args.path,
                    append: args.append.unwrap_or(false),
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Read process/kernel virtual memory and return a hex dump.
    #[rmcp::tool(annotations(
        title = "Read memory",
        read_only_hint = true,
        open_world_hint = true
    ), output_schema = constraints_of::<Outcome<structured::MemoryRead>>())]
    async fn read_memory(
        &self,
        Parameters(args): Parameters<ReadMemoryArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let location =
            match guarded_location(args.address, &args.coordinate, args.session_id.as_deref()) {
                Ok(location) => location,
                Err(message) => {
                    return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
                }
            };

        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::ReadMemory {
                    address: location,
                    coordinate: args.coordinate.map(Box::new),
                    size: args.size,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Write up to one page of process/kernel virtual memory and read it back. `previous`,
    /// `requested`, `observed`, and the engine's reported byte count are returned separately, so
    /// a partial write cannot look complete. Pass `expected` to make the pre-read a compare-and-
    /// swap guard; stale bytes refuse the call before `WriteVirtual` is reached.
    #[rmcp::tool(
        annotations(
            title = "Write memory",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::MemoryWrite>>()
    )]
    async fn write_memory(
        &self,
        Parameters(args): Parameters<WriteMemoryArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let location =
            match guarded_location(args.address, &args.coordinate, args.session_id.as_deref()) {
                Ok(location) => location,
                Err(message) => {
                    return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
                }
            };
        if args
            .context
            .as_ref()
            .is_some_and(|context| context.frame.is_some())
        {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`context.frame` is not valid for a memory write; select only a process and/or \
                 thread."
                    .to_string(),
                args.session_id,
            );
        }
        let data = match decode_write_hex("data", &args.data) {
            Ok(data) => data,
            Err(error) => {
                return typed_error(ErrorCategory::InvalidArgument, error, args.session_id);
            }
        };
        let expected = match args
            .expected
            .as_deref()
            .map(|text| decode_write_hex("expected", text))
            .transpose()
        {
            Ok(expected) => expected,
            Err(error) => {
                return typed_error(ErrorCategory::InvalidArgument, error, args.session_id);
            }
        };
        if let Some(expected) = &expected
            && expected.len() != data.len()
        {
            return typed_error(
                ErrorCategory::InvalidArgument,
                format!(
                    "`expected` contains {} bytes but `data` contains {}; compare-and-swap \
                     requires equal ranges",
                    expected.len(),
                    data.len()
                ),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::WriteMemory {
                    address: location,
                    coordinate: args.coordinate.map(Box::new),
                    data,
                    expected,
                    context: args.context,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Walk a structure and read named fields out of every node — **without one unreadable
    /// address ending the walk**.
    /// This is the tool for a list, a handle table or a pointer array where some entries are
    /// freed: a MASM `.for` loop through a raw command aborts on the first unmapped dereference
    /// with `0x80040205`, and no node after that one is read.
    /// Here an unreadable value is `null` in its own field, an unreadable node is counted, and
    /// the walk carries on.
    /// Three ways to name the nodes, one of them required: `addresses` (an explicit list — the
    /// bulk read), `start` + `stride` (an array), or `start` + `next_offset` (a pointer chain).
    /// `fields` says what to read from each node; offsets may be negative, so a pool header at
    /// -16 is one argument.
    /// A chain is the exception to "a hole does not stop it": a node whose next pointer will not
    /// read has no address after it, so the walk stops and says which node. It also stops on a
    /// null link, on a loop (reporting where the list closed — at the head that is a healthy
    /// circular `_LIST_ENTRY`, anywhere else it is corruption), and at `count`, where it hands
    /// back the address to resume from.
    /// Two calls answer the usual question: walk the table for the object pointers, then walk
    /// those pointers as `addresses` for their fields.
    #[rmcp::tool(
        annotations(
            title = "Walk a structure in memory",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::MemoryWalk>>()
    )]
    async fn walk_memory(
        &self,
        Parameters(args): Parameters<WalkMemoryArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // `start` is interpolated into a `?`, so it is an operand like every other one this
        // server builds a command around.
        if let Some(start) = &args.start
            && let Err(e) = reject_command_breakers("start", start, Quotes::Rejected)
        {
            return typed_error(ErrorCategory::InvalidArgument, e, args.session_id);
        }
        let op = match walk::WalkOp::new(
            args.addresses,
            args.start,
            args.stride,
            args.next_offset,
            args.count,
            args.fields,
        ) {
            Ok(op) => op,
            // Refused here, before a session is chosen. Every one of these is a fact about the
            // request rather than about a target, so a caller learns about it now instead of
            // after queueing behind whatever that session is busy with.
            Err(why) => return typed_error(ErrorCategory::InvalidArgument, why, args.session_id),
        };
        let out = self
            .run(args.session_id.as_deref(), EngineOp::Walk(op))
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Show the call stack of the current or explicitly selected thread as typed frames. Each
    /// carries `module` + `rva` —
    /// the offset into the image, from its load base — beside the `module!Symbol` the debugger
    /// resolves: the symbol is missing on a driver with no PDB, the offset never is, and it stays
    /// comparable across reboots and joins a disassembler's function list.
    /// `frames_truncated` says when the stack went on past the cap.
    #[rmcp::tool(
        annotations(
            title = "Show call stack",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::StackTrace>>()
    )]
    async fn backtrace(
        &self,
        Parameters(args): Parameters<BacktraceArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Backtrace {
                    frames: args
                        .frames
                        .unwrap_or(DEFAULT_BACKTRACE_FRAMES)
                        .clamp(1, MAX_BACKTRACE_FRAMES),
                    context: args.context,
                    source: args.source.unwrap_or(false),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Correlate one stopped thread's ordinary stack walk with typed unwind regions, bounded x64
    /// call-site decoding, its active CET shadow stack and its typed Win32 start function. Pass an
    /// OS thread id to inspect a non-current thread under a process/thread/scope restoration guard.
    /// For a crash dump, choose `current` explicitly or inspect its typed `stored_exception`
    /// context; dump-only host policy and thread-start facts remain unavailable. This is a
    /// stopped-snapshot consistency check, not proof of historical provenance. V1 supports
    /// stopped local processes and user dumps on x64, and leaves selection, scope and execution
    /// state unchanged. TTD replay remains gated pending a typed bounded event route.
    #[rmcp::tool(
        annotations(
            title = "Analyse stack lineage",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<crate::lineage::StackLineage>>()
    )]
    async fn stack_lineage(
        &self,
        Parameters(args): Parameters<StackLineageArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::StackLineage {
                    frames: args
                        .frames
                        .unwrap_or(DEFAULT_BACKTRACE_FRAMES)
                        .clamp(1, MAX_BACKTRACE_FRAMES),
                    thread_system_id: args.thread_system_id,
                    context: args.context.unwrap_or_default(),
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// List modules, as typed values and as a listing rendered from those same values: each
    /// module's name, image name, start/end addresses and **symbol state** — `deferred` (not
    /// fetched yet) is not the same as `none` (this module has no symbols), which `lm` renders as
    /// an easily-missed parenthesis. A listing is at most `limit` rows (default 64) and reports
    /// how many matched, so pass `filter` to ask about one driver rather than paging through a
    /// table of two hundred. The modules that have **unloaded** come back in their own
    /// `unloaded` list, narrowed by the same filter — that is what can name an address in a driver
    /// that is no longer there. A module absent from the listing may be absent from the
    /// *debugger's* inventory rather than from the target — `refresh: true` resynchronises them.
    #[rmcp::tool(
        annotations(
            title = "List modules",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::ModuleList>>()
    )]
    async fn modules(
        &self,
        Parameters(args): Parameters<ModulesArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // One refusal, where there used to be three. The other two were about a filter reaching
        // `lm m <pattern>` as command text — a `;` that would end the command, and the grammar
        // DbgEng would honour there but the values would not — and this tool builds no command
        // any more ([#120]). A `;` in a filter is now a character no module name contains, which
        // matches nothing and says so.
        //
        // [#120]: https://github.com/glslang/windbg-mcp/issues/120
        if let Some(filter) = &args.filter
            && filter.trim().is_empty()
        {
            // Refused rather than ignored: a blank filter is a caller who meant to narrow and
            // sent nothing to narrow by, and answering with the whole table would look like the
            // filter had been applied and matched everything.
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`filter` is empty. Pass a module name (or a pattern using `*`/`?`) to narrow the \
                 listing, or omit `filter` for the whole table."
                    .to_string(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::modules(args.filter, args.limit, args.refresh.unwrap_or(false)),
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// List a user-mode debugger session's processes. Each row keeps DbgEng's session-local engine
    /// ID separate from the OS PID; they are different namespaces. `total` and `truncated` qualify
    /// the bounded result. `selected` is retained beyond `limit`; `selection_error` says why it is
    /// unavailable. Kernel process discovery uses a different object walk and is not supported.
    #[rmcp::tool(
        annotations(
            title = "List processes",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::ProcessList>>()
    )]
    async fn processes(
        &self,
        Parameters(args): Parameters<ProcessesArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Processes {
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_PROCESSES)
                        .clamp(1, MAX_PROCESSES),
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// List threads as typed records in DbgEng's engine-id and OS-id namespaces. On a user target,
    /// pass `process` to inspect another process without leaving it selected; on a kernel target
    /// the rows are processors and `process` is refused. Available TEB/data offsets and processor
    /// mappings are carried per row. `total`, `truncated`, `selected` and `restoration` qualify the
    /// bounded result.
    #[rmcp::tool(
        annotations(
            title = "List threads",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::ThreadList>>()
    )]
    async fn threads(
        &self,
        Parameters(args): Parameters<ThreadsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Threads {
                    process: args.process,
                    limit: args.limit.unwrap_or(DEFAULT_THREADS).clamp(1, MAX_THREADS),
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Survey a hung target in one bounded call: process and thread inventory, a capped stack for
    /// every selected thread, target-recorded cumulative CPU time, and wait ownership where
    /// Windows Wait Chain Traversal can safely query this exact live local process.
    ///
    /// Each section has its own `ok` / `partial` / `unavailable` / `error` / `not_started`
    /// status. A dump can therefore return useful stacks while explicitly declining host wait
    /// chains, and one unreadable thread does not discard the others. CPU time is cumulative
    /// 100-nanosecond accounting, never a utilization percentage. `deadlock_detected` is true only
    /// when WCT reports a cycle and its returned waiter/object/owner nodes close concretely; a
    /// blocked thread, unsupported wait, or incomplete chain is not promoted to a deadlock.
    #[rmcp::tool(
        annotations(
            title = "Triage a hang or deadlock",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::HangTriage>>()
    )]
    async fn hang_triage(
        &self,
        Parameters(args): Parameters<HangTriageArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::HangTriage {
                    process: args.process,
                    process_limit: args
                        .process_limit
                        .unwrap_or(DEFAULT_HANG_PROCESSES)
                        .clamp(1, MAX_HANG_PROCESSES),
                    thread_limit: args
                        .thread_limit
                        .unwrap_or(DEFAULT_HANG_THREADS)
                        .clamp(1, MAX_HANG_THREADS),
                    frames: args
                        .frames
                        .unwrap_or(DEFAULT_HANG_FRAMES)
                        .clamp(1, MAX_HANG_FRAMES),
                    // Filled in by the supervisor's pump from the caller's remaining clock.
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Detect the loaded CLR and this worker's bitness, load a target-compatible SOS provider,
    /// then return independently statused runtime and managed-module inventory, managed threads,
    /// managed and mixed current-thread stacks, and current exception. This group is opt-in
    /// because SOS output is a measured provider contract rather than a typed DbgEng API. Every
    /// section names the runtime, provider version and exact command it was parsed from. Missing
    /// CLR pages or an unavailable matching SOS build are reported as `unavailable`; they are
    /// never rendered as empty data. Thread, frame and module limits bound the returned listings;
    /// totals and truncation preserve their coverage.
    #[rmcp::tool(
        annotations(
            title = "Triage managed code",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::ManagedTriage>>()
    )]
    async fn managed_triage(
        &self,
        Parameters(args): Parameters<ManagedTriageArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::ManagedTriage {
                    thread_limit: args
                        .thread_limit
                        .unwrap_or(DEFAULT_MANAGED_THREADS)
                        .clamp(1, MAX_MANAGED_ROWS),
                    frame_limit: args
                        .frame_limit
                        .unwrap_or(DEFAULT_MANAGED_FRAMES)
                        .clamp(1, MAX_MANAGED_ROWS),
                    module_limit: args
                        .module_limit
                        .unwrap_or(DEFAULT_MANAGED_MODULES)
                        .clamp(1, MAX_MANAGED_ROWS),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Return a bounded managed heap census. Without `type_filter`, rows are grouped by managed
    /// type and ordered by total bytes. With a filter, matching object addresses are included so
    /// one can be inspected and rooted with the companion object workflow. SOS still scans the
    /// target heap; the row limit bounds the returned result, while the call deadline bounds that
    /// scan. A minidump without CLR heap pages returns `unavailable` with the missing prerequisite
    /// rather than an empty census.
    #[rmcp::tool(
        annotations(
            title = "Census the managed heap",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::ManagedHeapCensus>>()
    )]
    async fn managed_heap(
        &self,
        Parameters(mut args): Parameters<ManagedHeapArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Some(filter) = args.type_filter.as_mut() {
            *filter = filter.trim().to_string();
            if filter.is_empty() {
                return engine_result_for(
                    args.session_id.as_deref(),
                    Err(EngineError::InvalidArgument(
                        "`type_filter` must not be empty when present".into(),
                    )),
                );
            }
            if filter.len() > 256 {
                return engine_result_for(
                    args.session_id.as_deref(),
                    Err(EngineError::InvalidArgument(
                        "`type_filter` is limited to 256 bytes".into(),
                    )),
                );
            }
            if let Err(why) = reject_command_breakers("type_filter", filter, Quotes::Rejected) {
                return engine_result_for(
                    args.session_id.as_deref(),
                    Err(EngineError::InvalidArgument(why)),
                );
            }
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::ManagedHeap {
                    type_filter: args.type_filter,
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_MANAGED_ROWS)
                        .clamp(1, MAX_MANAGED_ROWS),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Inspect one managed object and, by default, find its GC roots. The address is normally an
    /// object row returned by a filtered managed-heap census. Object fields and root discovery are
    /// separate sections: a sparse dump may contain the object but not the handle table or stacks
    /// needed to root it. Each section carries its own SOS command and provider provenance.
    #[rmcp::tool(
        annotations(
            title = "Inspect and root a managed object",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::ManagedObjectInspection>>()
    )]
    async fn managed_object(
        &self,
        Parameters(args): Parameters<ManagedObjectArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let address = match parse_u64(&args.address) {
            Ok(address) if address != 0 => address,
            Ok(_) => {
                return engine_result_for(
                    args.session_id.as_deref(),
                    Err(EngineError::InvalidArgument(
                        "`address` must be non-zero".into(),
                    )),
                );
            }
            Err(why) => {
                return engine_result_for(
                    args.session_id.as_deref(),
                    Err(EngineError::InvalidArgument(format!("address: {why}"))),
                );
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::ManagedObject {
                    address,
                    roots: args.roots.unwrap_or(true),
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_MANAGED_THREADS)
                        .clamp(1, MAX_MANAGED_ROWS),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Query one user-mode virtual-memory region or list regions from a bounded point. Each row
    /// comes from DbgEng's typed `QueryVirtual` result and keeps allocation base/protection,
    /// current state/protection, backing kind, and an available loaded-module identity. Free and
    /// reserved address space remain rows rather than disappearing. A listing capped by `limit`
    /// returns the exact continuation address; an engine failure after valid rows makes the result
    /// incomplete instead of pretending the address space ended. On a trace, the map is rebuilt
    /// as of the replay's current position from the recorded ntdll memory calls and module loads;
    /// each region names the recorded calls, if any, that allocated it and last changed its
    /// protection. Only the followed stubs this process called while recorded are seen: memory from before
    /// the recording, a direct system call or another process is not.
    #[rmcp::tool(
        annotations(
            title = "Inspect virtual memory regions",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::VirtualMemoryMap>>()
    )]
    async fn virtual_memory(
        &self,
        Parameters(args): Parameters<VirtualMemoryArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if args.address.is_some() && (args.start.is_some() || args.end.is_some()) {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`address` is mutually exclusive with listing `start` and `end`".into(),
                args.session_id,
            );
        }
        let address = match args.address.as_deref().map(parse_u64).transpose() {
            Ok(value) => value,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        let start = match args.start.as_deref().map(parse_u64).transpose() {
            Ok(value) => value.unwrap_or(0),
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        let end = match args.end.as_deref().map(parse_u64).transpose() {
            Ok(value) => value,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        if address.is_none() && end.is_some_and(|end| end <= start) {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "listing `end` must be greater than `start`".into(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::VirtualMemory {
                    process: args.process,
                    address,
                    start: address.unwrap_or(start),
                    end,
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_MEMORY_REGIONS)
                        .clamp(1, MAX_MEMORY_REGIONS),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Search an explicit user-mode virtual range for exact bytes, an integer/pointer, ASCII,
    /// UTF-8 or UTF-16. The worker reads one page at a time, continues after free, reserved and
    /// unreadable holes, and never matches across one. The result reports bytes read/skipped,
    /// retained hole rows, omitted matches, deadline/interruption state, and a continuation that
    /// does not lose overlapping matches.
    #[rmcp::tool(
        annotations(
            title = "Search virtual memory",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::MemorySearch>>()
    )]
    async fn search_memory(
        &self,
        Parameters(args): Parameters<SearchMemoryArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let start = match parse_u64(&args.start) {
            Ok(value) => value,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        if args.size == 0 || args.size > MAX_MEMORY_SEARCH_BYTES {
            return typed_error(
                ErrorCategory::InvalidArgument,
                format!("`size` must be from 1 through {MAX_MEMORY_SEARCH_BYTES} bytes (64 MiB)"),
                args.session_id,
            );
        }
        if start.checked_add(args.size).is_none() {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "the requested search range overflows the address space".into(),
                args.session_id,
            );
        }
        let pattern = match memory_pattern(args.pattern) {
            Ok(pattern) => pattern,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SearchMemory {
                    process: args.process,
                    start,
                    size: args.size,
                    pattern,
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_MEMORY_MATCHES)
                        .clamp(1, MAX_MEMORY_MATCHES),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Enumerate handles in one stopped live-local user process, or inspect one explicit handle.
    /// Enumeration joins a host `SystemExtendedHandleInformation` snapshot (handle value, object
    /// address and type index) to DbgEng's typed target-side access, reference-count, type-name and
    /// object-name facts. An unnamed object, an unreadable name and an invalid handle
    /// are distinct. Dumps and remote targets decline enumeration; a caller-supplied handle can
    /// still be inspected when the target recorded its handle stream. On a trace, both answer as of
    /// the replay's current position, rebuilt from the recorded ntdll calls that open, duplicate
    /// and close handles; each row names the call that opened it, and a value asked about after its
    /// close names that too. Only the followed stubs this process called while recorded are seen: a
    /// handle from before the recording, a direct system call or another process is not.
    #[rmcp::tool(
        annotations(
            title = "Inspect handles",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::HandleList>>()
    )]
    async fn handles(
        &self,
        Parameters(args): Parameters<HandlesArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if args.handle.is_some() && args.after.is_some() {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`after` applies to enumeration and cannot accompany `handle`".into(),
                args.session_id,
            );
        }
        let handle = match args.handle.as_deref().map(parse_u64).transpose() {
            Ok(value) => value,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        let after = match args.after.as_deref().map(parse_u64).transpose() {
            Ok(value) => value,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Handles {
                    process: args.process,
                    handle,
                    after,
                    limit: if handle.is_some() {
                        1
                    } else {
                        args.limit.unwrap_or(DEFAULT_HANDLES).clamp(1, MAX_HANDLES)
                    },
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Disassemble at an address/symbol (or the current IP), as typed instructions and as a
    /// listing rendered from them. Each instruction carries its own **`module` + `rva`** — the
    /// offset into that image, which is what joins it to a function in a disassembler — plus its
    /// **encoding**, which is what says whether that disassembler holds the same build. Read the
    /// pair per instruction rather than inheriting the first: a range can run off the end of an
    /// image, and an instruction in no module has neither half. Default 16 instructions, maximum
    /// 128; `stopped_early` says the code ended before the count, which is an answer rather than a
    /// truncation. When the name given has other symbols, `other_symbols` says where.
    #[rmcp::tool(
        annotations(
            title = "Disassemble",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::Disassembly>>()
    )]
    async fn disassemble(
        &self,
        Parameters(args): Parameters<DisassembleArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Still refused, though this no longer builds a command: `address` reaches the debugger's
        // expression evaluator, which is a second grammar with its own way of running a command
        // (`? @$scriptContents`), and the argument a caller writes should not be able to reach it.
        //
        // `typed_error`, not `tool_error`: this tool declares an `outputSchema` now, so every
        // result it returns has to carry `structuredContent` — a refusal included, or a caller
        // branching on `category` gets prose instead.
        if let Some(a) = &args.address
            && let Err(e) = reject_command_breakers("address", a, Quotes::Rejected)
        {
            return typed_error(ErrorCategory::InvalidArgument, e, args.session_id);
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Disassemble {
                    address: args.address,
                    count: args
                        .count
                        .unwrap_or(DEFAULT_DISASSEMBLE_COUNT)
                        .clamp(1, MAX_DISASSEMBLE_COUNT),
                    source: args.source.unwrap_or(false),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Evaluate a data-model (LINQ) expression with `dx` — ideal for TTD queries.
    /// The data model can also run debugger commands, so this is a command hatch and is
    /// annotated and handle-checked as one; see [`dx_executes_commands`].
    #[rmcp::tool(annotations(
        title = "Evaluate data-model expression",
        read_only_hint = false,
        // The data model reaches `Debugger.Utility.Control.ExecuteCommand`, so a `dx` can do
        // anything `execute` can — including replacing the target.
        destructive_hint = true,
        idempotent_hint = false,
        open_world_hint = true
    ))]
    async fn dx(&self, Parameters(args): Parameters<DxArgs>) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = reject_command_breakers("expression", &args.expression, Quotes::Allowed) {
            return tool_error(e);
        }
        // Bounded: a data-model query that runs away (e.g. a heavy LINQ or index build on a
        // huge trace) self-aborts rather than pinning its session's engine.
        let mut call = Call::new(EngineOp::BoundedCommand {
            command: format!("dx {}", args.expression),
            patience_ms: 0,
        });
        if dx_executes_commands(&args.expression) {
            // We cannot see *which* command the data model is about to run, so the conservative
            // reading is the only sound one: assume it replaced the target. Retired before the
            // expression evaluates, for the reason `execute` does.
            call = call.retiring("a `dx` expression reached debugger command execution");
        }
        engine_result(self.run_call(args.session_id.as_deref(), call).await)
    }

    /// TTD: find every call to a function across the whole trace
    /// (`dx @$cursession.TTD.Calls(...)`), in trace order, as values: each call's start and end
    /// position, thread, caller, argument words and return value. A call to one of about 190
    /// file, registry, process, memory, module, pipe, network and crypto APIs (Win32 and `Nt*`) is
    /// also decoded by its signature: strings read, flags and status codes named, outputs read at
    /// the return. An entry of `parameters` is null where TTD cannot be relied on for it, as for a
    /// structure passed by value and the arguments after it, and a call with no `end` is one whose
    /// return it did not find. Counts every call found, so a `limit` below the total says how many
    /// were left out.
    #[rmcp::tool(
        annotations(
            title = "TTD: find calls to a function",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::TtdCallList>>()
    )]
    async fn ttd_calls(
        &self,
        Parameters(args): Parameters<TtdCallsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // The query is typed, and its text still reaches a command: TTD runs `x /v <pattern>` for
        // one it cannot evaluate. Unscreened, `kernelbase!WriteFil[e]; r $t0 = 0x5678` set `$t0`,
        // from a tool annotated read-only. dbgscope refuses such a pattern too (`FOLLOWUPS.md` item
        // 155).
        if let Err(e) = reject_command_breakers("function", &args.function, Quotes::Allowed) {
            return typed_error(ErrorCategory::InvalidArgument, e, args.session_id);
        }
        let patterns = ttd_call_patterns(&args.function);
        if patterns.is_empty() {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`function` must name a function or a pattern, as `kernelbase!CreateFileW`".into(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::TtdCalls {
                    patterns,
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_TTD_ROWS)
                        .clamp(1, MAX_TTD_ROWS),
                    decode: args.decode.unwrap_or(true),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// TTD: find every access to a memory range across the trace
    /// (`dx @$cursession.TTD.Memory(start, end, mode)`), in trace order, as values — when, by
    /// which instruction and thread, and the bytes read or written. Counts every access found.
    #[rmcp::tool(
        annotations(
            title = "TTD: find accesses to a memory range",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::TtdMemoryList>>()
    )]
    async fn ttd_memory(
        &self,
        Parameters(args): Parameters<TtdMemoryArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let access = match ttd_access_letters(args.mode.as_deref()) {
            Ok(letters) => letters,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        let start = match parse_u64(&args.address) {
            Ok(v) => v,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        if args.size == 0 {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`size` must be at least one byte".into(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::TtdMemory {
                    start,
                    end: start.saturating_add(u64::from(args.size)),
                    access,
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_TTD_ROWS)
                        .clamp(1, MAX_TTD_ROWS),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// TTD: list trace events — module loads/unloads, thread create/exit, and
    /// exceptions (`dx @$curprocess.TTD.Events`) — in trace order, as values, with a count.
    /// An exception has its code, address and flags here, and not its parameters. TTD lists a
    /// `__fastfail` as `0xc0000025` at address 0.
    #[rmcp::tool(
        annotations(
            title = "TTD: list trace events",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::TtdEventList>>()
    )]
    async fn ttd_events(
        &self,
        Parameters(args): Parameters<TtdEventsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::TtdEvents {
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_TTD_ROWS)
                        .clamp(1, MAX_TTD_ROWS),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// TTD: what the recorded program printed — every `WriteFile` and `WriteConsole` call, read
    /// at the moment it was made, attributed to stdout or stderr by the handles the process held
    /// then, in trace order. Writes to other handles (files, pipes) are counted and left out
    /// unless asked for. A program that writes by direct system call is not seen. The replay is
    /// put back where it was.
    #[rmcp::tool(
        annotations(
            title = "TTD: what the program printed",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::ConsoleTranscript>>()
    )]
    async fn ttd_console(
        &self,
        Parameters(args): Parameters<TtdConsoleArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::TtdConsole {
                    all_handles: args.all_handles.unwrap_or(false),
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_CONSOLE_WRITES)
                        .clamp(1, MAX_CONSOLE_WRITES),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// TTD: where a value came from. Traces bytes of memory, or a register, back from a position
    /// writer by writer — the store that wrote them, the load or copy that filled its register,
    /// the computation that produced that — until each branch ends at a constant, a system call,
    /// or bytes no recorded write left (image data, or from before the recording, the kernel or
    /// another process). Each hop names its position, instruction and function. The replay is put
    /// back where it was.
    #[rmcp::tool(
        annotations(
            title = "TTD: trace where a value came from",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::OriginTrace>>()
    )]
    async fn ttd_origin(
        &self,
        Parameters(args): Parameters<TtdOriginArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let location = match (args.address.as_deref(), args.register.as_deref()) {
            (Some(address), None) => {
                let address = match parse_u64(address) {
                    Ok(v) => v,
                    Err(message) => {
                        return typed_error(
                            ErrorCategory::InvalidArgument,
                            message,
                            args.session_id,
                        );
                    }
                };
                let size = args.size.unwrap_or(1);
                if !(1..=MAX_ORIGIN_BYTES).contains(&size) {
                    return typed_error(
                        ErrorCategory::InvalidArgument,
                        format!("`size` must be between 1 and {MAX_ORIGIN_BYTES} bytes"),
                        args.session_id,
                    );
                }
                crate::proto::OriginQuery::Memory { address, size }
            }
            (None, Some(register)) if args.size.is_none() => crate::proto::OriginQuery::Register {
                name: register.trim().to_string(),
            },
            (None, Some(_)) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "`size` applies to `address`; a register is traced whole".into(),
                    args.session_id,
                );
            }
            _ => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "give exactly one of `address` and `register`".into(),
                    args.session_id,
                );
            }
        };
        let at = match args.position.as_deref().map(parse_ttd_position).transpose() {
            Ok(at) => at,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::TtdOrigin {
                    at,
                    location,
                    max_steps: args
                        .max_steps
                        .unwrap_or(DEFAULT_ORIGIN_STEPS)
                        .clamp(1, MAX_ORIGIN_STEPS),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// TTD: code the recorded program wrote and then ran — unpacked, injected, patched, JIT or
    /// self-modifying code, in an image or not. Each block is instructions that ran for the first
    /// time, or again after their bytes changed, whose bytes recorded writes produced: its range,
    /// which version of those bytes, where and when it first ran, and the instructions that wrote
    /// it and when. Code that ran with no recorded write to it — outside every image, or in one
    /// after its bytes changed — is listed apart: written before the recording began, by another
    /// process or the kernel, or mapped from a file. Searches the whole address space unless given
    /// a range.
    #[rmcp::tool(
        annotations(
            title = "TTD: code the program wrote and then ran",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::WrittenCode>>()
    )]
    async fn ttd_written_code(
        &self,
        Parameters(args): Parameters<TtdWrittenCodeArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let (start, end) = match (args.address.as_deref(), args.size) {
            (None, None) => (0, u64::MAX),
            (Some(address), Some(size)) if size > 0 => match parse_u64(address) {
                Ok(start) => (start, start.saturating_add(u64::from(size))),
                Err(message) => {
                    return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
                }
            },
            (Some(_), Some(_)) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "`size` must be at least one byte".into(),
                    args.session_id,
                );
            }
            _ => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "give `address` and `size` together, or neither to search everywhere".into(),
                    args.session_id,
                );
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::TtdWrittenCode {
                    start,
                    end,
                    limit: args
                        .limit
                        .unwrap_or(DEFAULT_TTD_ROWS)
                        .clamp(1, MAX_TTD_ROWS),
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Set a breakpoint at a symbol, address, or expression (`bp`), and report every
    /// breakpoint the session then holds. A successful `bp` prints nothing at all, so the
    /// structured result is where "it was set, and here is its id" actually lives — along with
    /// whether it resolved to an address or is deferred until its module loads. When the location's
    /// name has other symbols, `other_symbols` says where: this breakpoint is on none of them.
    /// Pass `watch` to make it a **data** breakpoint (`ba`) instead: the target stops on a read,
    /// write or execute of a region, which is what answers "this value changes and nothing says
    /// where". Needs a live target — a dump has no debug registers to arm.
    #[rmcp::tool(
        annotations(
            title = "Set breakpoint",
            read_only_hint = false,
            // **True since this tool grew a `command`**, and `false` for the years before it. An
            // annotation describes what a tool *may* do, not what one call does, and a breakpoint
            // carrying arbitrary debugger text may write memory on every hit — deferred to a
            // moment the caller is not watching, which is the harder half. `execute` takes the
            // same text and has always said `true`; the two cannot differ now that the capability
            // does not. It over-declares the plain breakpoint that carries no command, and that is
            // the right way round: the cost is a prompt, where under-declaring lets a client that
            // auto-approves the harmless-looking tools arm a latent write.
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::BreakpointSet>>()
    )]
    async fn set_breakpoint(
        &self,
        Parameters(args): Parameters<BreakpointArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let location = match guarded_location(
            args.expression,
            &args.coordinate,
            args.session_id.as_deref(),
        ) {
            Ok(location) => location,
            Err(message) => {
                return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
            }
        };

        // **Defence in depth since dbgscope#126, where it used to be the only defence.** The
        // expression reaches the engine as a parameter now rather than being interpolated into
        // `bp <expression>`, so a `;` in it separates nothing and a `"` opens nothing — there is no
        // command line for it to break out of. It is kept because an operand carrying either is
        // still far more likely to be a mistake than an intent, and refusing it early says so
        // better than a debugger error would.
        if let Err(e) = reject_command_breakers("expression", &location, Quotes::Rejected) {
            return typed_error(ErrorCategory::InvalidArgument, e, args.session_id);
        }
        // **A breakpoint command that changes the target is refused, where `execute`'s is
        // allowed and retires the handle.** The difference is *when* it runs. `execute` knows the
        // command is about to run, so it retires the handle first — a `.detach` that reports an
        // error may still have detached. A breakpoint's command runs at **hit** time, which may be
        // never, may be minutes later, and is not something this server observes: there is no
        // moment at which it could retire the handle, so a `.opendump` here would add a target
        // for the next resume to make current while every outstanding handle still read as live.
        //
        // This closes the path this parameter opens. It does **not** close the same hole through
        // raw text — `execute` with `bp nt!Foo ".detach"` reaches it, and has all along, because
        // finding it there means parsing `bp`'s own quoted argument rather than reading a field.
        //
        // **Kept now that the worker watches the target**, which is the shape two reviewers
        // arrived at independently on [#341](https://github.com/glslang/windbg-mcp/pull/341):
        // keep the text scan as an early defence and reconcile the target's identity afterwards.
        // The backstop is what makes the hole above survivable rather than what makes this
        // redundant — it retires the handle at the *next* stop, which is right for something
        // nobody could have predicted and worse than refusing for something a reader can see.
        if let Some(command) = &args.command
            && changes_debug_target(&outside_quotes(command))
        {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "a breakpoint command that opens, attaches to, releases or terminates a target is \
                 refused: it runs when the breakpoint is hit, which this server does not observe, \
                 so the target would be replaced or released with every handle to it still \
                 reading as live. Run such a command through `execute`, which retires the handle \
                 as it runs it."
                    .to_string(),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SetBreakpoint {
                    expression: location,
                    coordinate: args.coordinate.map(Box::new),
                    // **Not screened, unlike the location above.** The engine takes it through
                    // `SetCommand`, where nothing is parsed, and a command is the one argument
                    // whose whole purpose is to be debugger text -- `gc` and `.printf` included.
                    // Screening it for `;` or `"` would reject the documented logging form.
                    command: args.command,
                    one_shot: args.one_shot.unwrap_or(false),
                    pass_count: args.pass_count,
                    watch: args.watch,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Every breakpoint this session holds (`bl`), as records: id, where it fires, whether it is
    /// enabled or still deferred, the command it runs on each hit, and what a data breakpoint
    /// watches. The inventory to check before resuming or detaching a live target — a breakpoint
    /// left armed is an `int 3` patched into it. A read that fails is an error rather than an
    /// empty list, so "none" always means none.
    #[rmcp::tool(
        annotations(
            title = "List breakpoints",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            // **True, by the structural rule the whole surface is annotated on**
            // (`only_the_tools_that_cannot_reach_the_network_are_closed_world`): anything that
            // reaches the engine may reach the network, and over KDNET the target is the network.
            // Reading the engine's breakpoint objects looks local, and "looks local" is not the
            // criterion — the four tools that say `false` are the ones with no engine behind them
            // at all.
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::BreakpointList>>()
    )]
    async fn breakpoints(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(args.session_id.as_deref(), EngineOp::Breakpoints)
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Enable or disable one existing breakpoint (`be` / `bd`) without discarding its location,
    /// command, pass count, thread restriction, or watch parameters. The result reads the engine's
    /// breakpoint inventory back; a missing readback is reported separately from the mutation.
    #[rmcp::tool(
        annotations(
            title = "Enable or disable breakpoint",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::BreakpointStateChange>>()
    )]
    async fn set_breakpoint_enabled(
        &self,
        Parameters(args): Parameters<SetBreakpointEnabledArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SetBreakpointEnabled {
                    id: args.id,
                    enabled: args.enabled,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// List DbgEng's non-exception events and its built-in and caller-added exception filters,
    /// including first/second-chance break policy, continuation handling, and filter commands.
    #[rmcp::tool(
        annotations(
            title = "List event filters",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::EventFilterList>>()
    )]
    async fn event_filters(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(args.session_id.as_deref(), EngineOp::EventFilters)
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Change one debugger event filter and read it back. If the engine accepts the mutation but
    /// readback fails, the successful result retains `readback_error` and does not invite a blind
    /// retry. Non-exception events are selected by their stable table index; exceptions are
    /// selected by code because removing a caller-added exception renumbers the arbitrary-filter
    /// range. `remove` is valid only for an arbitrary exception filter.
    #[rmcp::tool(
        annotations(
            title = "Set event filter",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::EventFilterChange>>()
    )]
    async fn set_event_filter(
        &self,
        Parameters(args): Parameters<SetEventFilterArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let selector = match (args.event_index, args.exception_code.as_deref()) {
            (Some(index), None) => crate::proto::EventFilterSelector::SpecificEvent { index },
            (None, Some(code)) => {
                let code = match parse_u64(code).and_then(|code| {
                    u32::try_from(code)
                        .map_err(|_| "`exception_code` does not fit in 32 bits".to_string())
                }) {
                    Ok(code) => code,
                    Err(error) => {
                        return typed_error(ErrorCategory::InvalidArgument, error, args.session_id);
                    }
                };
                crate::proto::EventFilterSelector::Exception { code }
            }
            (Some(_), Some(_)) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "pass `event_index` or `exception_code`, not both".to_string(),
                    args.session_id,
                );
            }
            (None, None) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "pass `event_index` for a non-exception event or `exception_code` for an \
                     exception"
                        .to_string(),
                    args.session_id,
                );
            }
        };
        if matches!(
            (&selector, args.execution),
            (
                crate::proto::EventFilterSelector::SpecificEvent { .. },
                EventFilterExecutionArg::Remove
            )
        ) {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`remove` is valid only for a caller-added exception filter".to_string(),
                args.session_id,
            );
        }
        let execution = match args.execution {
            EventFilterExecutionArg::Break => crate::proto::EventFilterExecution::Break,
            EventFilterExecutionArg::SecondChanceBreak => {
                crate::proto::EventFilterExecution::SecondChanceBreak
            }
            EventFilterExecutionArg::Output => crate::proto::EventFilterExecution::Output,
            EventFilterExecutionArg::Ignore => crate::proto::EventFilterExecution::Ignore,
            EventFilterExecutionArg::Remove => crate::proto::EventFilterExecution::Remove,
        };
        let continuation = match args.continuation {
            EventFilterContinuationArg::Handled => crate::proto::EventFilterContinuation::Handled,
            EventFilterContinuationArg::NotHandled => {
                crate::proto::EventFilterContinuation::NotHandled
            }
        };
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::SetEventFilter {
                    selector,
                    execution,
                    continuation,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Remove breakpoints by id, or all of them (`bc`), and report what the session is left
    /// holding. Pass `ids` or `all: true` — a call naming neither is refused rather than treated
    /// as "everything". Each removal is reported separately, and a failed one does **not** mean
    /// the breakpoint is still armed: an id naming nothing fails the same way. Read `still_set`
    /// on that row, or `remaining`, before deciding a target is unsafe to resume.
    #[rmcp::tool(
        annotations(
            title = "Clear breakpoints",
            read_only_hint = false,
            // It unpatches the target's code, which is a write to the debuggee by any other name.
            destructive_hint = true,
            // **Not idempotent, and the reason is the engine's and not this tool's**: ids of
            // removed breakpoints are reused, so a repeat of a by-id call can remove a different
            // breakpoint than the one it named the first time.
            idempotent_hint = false,
            // Not a formality here: on a live kernel a removal is a `DbgKdRestoreBreakPoint`
            // packet to the target, which is as far outside this process as a call gets.
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::BreakpointsCleared>>()
    )]
    async fn clear_breakpoints(
        &self,
        Parameters(args): Parameters<ClearBreakpointsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // **Refused here rather than resolved**, and both halves matter. `all` and `ids` together
        // is a caller who means two different things, and guessing which would be guessing at a
        // removal. Neither is the case this refusal exists for: an omitted selector reading as
        // "all" would make a typo in the one field clear every breakpoint on a live kernel.
        let ids = match (args.ids, args.all.unwrap_or(false)) {
            (Some(_), true) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "pass `ids` or `all: true`, not both: they name different removals and \
                     nothing here can tell which was meant."
                        .to_string(),
                    args.session_id,
                );
            }
            (None, false) => {
                return typed_error(
                    ErrorCategory::InvalidArgument,
                    "name what to remove: `ids` for particular breakpoints, or `all: true` for \
                     every breakpoint currently set. An omitted selector is not taken as `all` — \
                     clearing a live target's breakpoints is not what a missing field should mean."
                        .to_string(),
                    args.session_id,
                );
            }
            // An explicitly empty `ids` is left alone: it removes nothing and reports nothing
            // removed, which is what it asked for and is not worth a refusal of its own.
            (ids, _) => ids,
        };
        // Bounded before the engine is reached, for [`MAX_CLEAR_IDS`]' reason: the work is one
        // wire round trip per id and a call that outruns its caller is not cancelled. Counted on
        // what the caller sent rather than on what survives deduplication, because the bound is on
        // the request — a list this long is a mistake whatever is in it.
        if let Some(ids) = &ids
            && ids.len() > MAX_CLEAR_IDS
        {
            return typed_error(
                ErrorCategory::InvalidArgument,
                format!(
                    "`ids` names {} breakpoints, and at most {MAX_CLEAR_IDS} may be removed in \
                     one call: each is a separate request to the engine, which on a live kernel \
                     is a packet to the target. Use `all: true` to clear the session's whole \
                     inventory in one call — it reads the ids from the session rather than from \
                     this list — or send the ids in batches.",
                    ids.len(),
                ),
                args.session_id,
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::ClearBreakpoints { ids },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Continue execution (`g`). Runs to the next breakpoint, or the end of a TTD trace.
    #[rmcp::tool(
        annotations(
            title = "Continue execution",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::StopReport>>()
    )]
    async fn go(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::CommandAndWait {
                    command: "g".to_string(),
                    timeout_ms: EXEC_WAIT_MS,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Resume the target (`g`) and return **immediately** with a handle for the run, instead of
    /// waiting for the next stop.
    ///
    /// This is what lets a breakpoint be armed *and then* tripped: resume, go and do the thing
    /// that makes the target reach it — start a process on the guest, send an IOCTL, click the
    /// button — and collect the stop afterwards. Waiting for the stop first cannot express that,
    /// and guest-side sleeps are not a substitute, because a kernel halted in the debugger has a
    /// halted clock.
    ///
    /// One run per session at a time; starting a second while one is going is refused. **While
    /// the target is moving, every tool that reads it is refused too** — nothing read from a
    /// moving target would mean anything — so the session is unavailable for ordinary work until
    /// the run stops. Breaking in and ending the session both still work.
    ///
    /// The run is bounded: `max_run_ms` is how long the debugger lets the target go before
    /// breaking it in itself, so a resume that reaches nothing ends rather than running for ever.
    #[rmcp::tool(
        annotations(
            title = "Continue without waiting",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::ExecutionStarted>>()
    )]
    async fn continue_async(
        &self,
        Parameters(args): Parameters<ContinueAsyncArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session = match self.sessions.resolve(args.session_id.as_deref()) {
            Ok(session) => session,
            Err(e) => return engine_failure(&e, args.session_id),
        };
        let bound = Duration::from_millis(u64::from(
            args.max_run_ms
                .unwrap_or(EXEC_WAIT_MS)
                .clamp(1, MAX_ASYNC_RUN_MS),
        ));
        let started = self
            .sessions
            .start_execution(&session, args.session_id.is_some(), "g".to_string(), bound)
            .await;
        match started {
            Ok(started) => structured_result(describe_started(&started), started),
            Err(e) => engine_failure(&e, args.session_id),
        }
    }

    /// Wait for an asynchronous run to stop, and report where it stopped — the reason, the
    /// instruction pointer, the thread, and (on a kernel target) the processor.
    ///
    /// Running out of time is not a failure and cancels nothing: the answer then carries no stop,
    /// the target is still running, the handle is still good, and waiting again carries on from
    /// where this left off. So a short wait is a poll and a long one is a wait, and neither
    /// disturbs the target.
    ///
    /// The stop is read rather than taken: asking twice gives the same answer, and a run that
    /// stopped while nobody was waiting still has its stop here to be collected.
    #[rmcp::tool(
        annotations(
            title = "Wait for a run to stop",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::StopWait>>()
    )]
    async fn wait_for_stop(
        &self,
        Parameters(args): Parameters<WaitForStopArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // `resolve_for_execution_read`, not `resolve`: this collects a stop this server already
        // filed, which touches nothing — and a run whose breakpoint command replaced the target
        // retires the session at that very stop, so the plain resolver would withhold the one
        // result the caller most needs in exactly the case it is most surprising.
        let session = match self
            .sessions
            .resolve_for_execution_read(args.session_id.as_deref())
        {
            Ok(session) => session,
            Err(e) => return engine_failure(&e, args.session_id),
        };
        // Capped below the server's own call timeout, with a margin: a wait allowed to run the
        // whole budget would have the *call* expire instead of answering, which is the one outcome
        // this tool exists to avoid — a caller cannot tell that from a target that never stopped.
        let wait =
            Duration::from_millis(u64::from(args.timeout_ms.unwrap_or(DEFAULT_STOP_WAIT_MS))).min(
                self.sessions
                    .call_timeout()
                    .saturating_sub(STOP_WAIT_MARGIN),
            );
        match self
            .sessions
            .wait_for_stop(&session, &args.execution, wait)
            .await
        {
            Ok(waited) => structured_result(describe_stop_wait(&waited), waited),
            Err(e) => engine_failure(&e, args.session_id),
        }
    }

    /// Break an asynchronous run in (Ctrl+Break), so a target that is not going to reach a
    /// breakpoint stops now rather than at its bound.
    ///
    /// It returns as soon as the request is lodged with the engine, not when the target stops:
    /// the stop is the run *ending*, and is reported where every other ending of it is. A run that
    /// had already stopped is not an error — that is the ordinary race, and the thing you wanted
    /// has happened.
    ///
    /// Two targets cannot be reached this way, both properties of `SetInterrupt` rather than of
    /// this: a command that never polls, and a live-kernel attach whose target has never
    /// connected. Pending or unresolved kernels refuse breaks; inspect them out of band.
    #[rmcp::tool(annotations(
        title = "Break a run in",
        read_only_hint = false,
        destructive_hint = false,
        // Idempotent, which is where this parts company with `interrupt` — and the difference is
        // the whole reason this tool exists. `interrupt` addresses whichever job is running when
        // it arrives, so a retry can stop an operation nobody asked it to; this one names a run,
        // the break is bound to *that* job, and the worker bars rather than rebinds. So a repeat
        // of the same call reaches the same run and adds nothing to it: a break already lodged
        // answers `AlreadyPending` and sends nothing, a bar is an entry already in the set, and a
        // handle whose run has since been replaced is stale rather than a second Ctrl+Break.
        idempotent_hint = true,
        open_world_hint = true
    ),
        output_schema = constraints_of::<Outcome<structured::BreakInRequested>>()
    )]
    async fn break_in(
        &self,
        Parameters(args): Parameters<BreakInArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let session = match self.sessions.resolve(args.session_id.as_deref()) {
            Ok(session) => session,
            Err(e) => return engine_failure(&e, args.session_id),
        };
        match self
            .sessions
            .break_in(&session, &args.execution, args.session_id.is_some())
            .await
        {
            Ok(requested) => structured_result(requested.detail.clone(), requested),
            Err(e) => engine_failure(&e, args.session_id),
        }
    }

    /// Run the target until it reaches `address` (a one-shot `g <addr>` that doesn't
    /// disturb existing breakpoints) and report a structured verdict: HIT (reached it),
    /// STOPPED ELSEWHERE (another breakpoint/exception fired first), TIMEOUT (not
    /// reached in time), or TARGET GONE (it ended first — this session is over). When the name given
    /// has other symbols, `other_symbols` says where: the run was to none of them. Confirms *live*
    /// that the current input/state drives execution to a block. Needs a target that runs: not a
    /// dump or a local kernel.
    #[rmcp::tool(
        annotations(
            title = "Run to address",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::RunToReport>>()
    )]
    async fn run_to_address(
        &self,
        Parameters(args): Parameters<RunToAddressArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let location =
            match guarded_location(args.address, &args.coordinate, args.session_id.as_deref()) {
                Ok(location) => location,
                Err(message) => {
                    return typed_error(ErrorCategory::InvalidArgument, message, args.session_id);
                }
            };

        if let Err(e) = reject_command_breakers("address", &location, Quotes::Rejected) {
            return typed_error(ErrorCategory::InvalidArgument, e, args.session_id);
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::RunToAddress {
                    address: location,
                    coordinate: args.coordinate.map(Box::new),
                    timeout_ms: args.timeout_ms.unwrap_or(EXEC_WAIT_MS),
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Step over one source/instruction step (`p`).
    #[rmcp::tool(
        annotations(
            title = "Step over",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::StopReport>>()
    )]
    async fn step_over(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::CommandAndWait {
                    command: "p".to_string(),
                    timeout_ms: EXEC_WAIT_MS,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Step into one instruction (`t`).
    #[rmcp::tool(
        annotations(
            title = "Step into",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::StopReport>>()
    )]
    async fn step_into(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::CommandAndWait {
                    command: "t".to_string(),
                    timeout_ms: EXEC_WAIT_MS,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Step backward one instruction in a TTD trace (`t-`), the reverse of `t`.
    // The reverse-navigation tools only work on a TTD trace, which is a recorded replay:
    // moving through it cannot destroy state, unlike stepping a live target.
    #[rmcp::tool(
        annotations(
            title = "Step back (TTD)",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::StopReport>>()
    )]
    async fn step_back(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::CommandAndWait {
                    command: "t-".to_string(),
                    timeout_ms: EXEC_WAIT_MS,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Step over one call backward in a TTD trace (`p-`), the reverse of `p`.
    #[rmcp::tool(
        annotations(
            title = "Step over back (TTD)",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::StopReport>>()
    )]
    async fn step_over_back(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::CommandAndWait {
                    command: "p-".to_string(),
                    timeout_ms: EXEC_WAIT_MS,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Reverse-continue: run the TTD trace backward until a breakpoint or its start (`g-`).
    #[rmcp::tool(
        annotations(
            title = "Reverse continue (TTD)",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::StopReport>>()
    )]
    async fn reverse_go(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::CommandAndWait {
                    command: "g-".to_string(),
                    timeout_ms: EXEC_WAIT_MS,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Travel to a specific position in a TTD trace (`!tt <position>`).
    #[rmcp::tool(annotations(
        title = "Go to TTD position",
        read_only_hint = false,
        destructive_hint = false,
        idempotent_hint = true,
        open_world_hint = true
    ))]
    async fn goto_position(
        &self,
        Parameters(args): Parameters<PositionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = reject_command_breakers("position", &args.position, Quotes::Rejected) {
            return tool_error(e);
        }
        let cmd = format!("!tt {}", args.position);
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::BoundedCommand {
                    command: cmd,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result(out)
    }

    /// Build (or repair) the persistent index of the currently open TTD trace
    /// (`!ttdext.index -force`), writing an `.idx` next to the `.run` so later queries and
    /// re-opens are fast. `-force` is a fast no-op on an already-loaded index but deletes and
    /// rebuilds an unloadable/corrupt one — which plain `!ttdext.index` cannot repair, so this
    /// is the mode that actually fixes the "index not loaded" state `open_trace` warns about.
    /// (The bundled engine exposes these via `TtdExt.dll`; `!tt.index` fails with
    /// `LoadLibrary(tt)` because there is no `tt` extension.)
    /// On a large trace the build can outrun the per-call timeout: the call reports a timeout
    /// while the build keeps running, and later calls queue behind it until it finishes. That
    /// is deliberate — aborting a `-force` rebuild can leave no usable index at all. Wait and
    /// retry rather than re-issuing it.
    #[rmcp::tool(annotations(
        title = "Build TTD trace index",
        read_only_hint = false,
        // `-force` deletes and rebuilds an unloadable `.idx` — that is replacing an
        // on-disk artifact, whatever the intent behind it.
        destructive_hint = true,
        idempotent_hint = true,
        open_world_hint = true
    ))]
    async fn index_trace(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Deliberately *not* on the bounded path — the only command in this server that isn't,
        // since the coverage rule collapsed to "bound everything except this one"
        // (DECISIONS.md, 2026-08-02, revised 2026-08-31). Indexing a large trace can legitimately
        // outrun the per-call timeout, but `-force` deletes an unloadable `.idx` before rebuilding
        // it, so a watchdog abort mid-rebuild can leave no usable index at all. Here the long run
        // is productive work rather than a runaway, and the engine frees itself when it finishes.
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::UnboundedCommand {
                    command: "!ttdext.index -force".to_string(),
                },
            )
            .await;
        engine_result(out)
    }

    /// Record a new TTD trace by launching a target under TTD.exe (requires elevation).
    /// Reports an error if the recorder fails to start (e.g. not running elevated).
    /// Optional `env` (KEY=VALUE entries) and `working_dir` are applied to the recorded
    /// target — use them when it needs a specific environment or cwd to run (e.g. a Qt
    /// app's `QT_QPA_PLATFORM_PLUGIN_PATH`, or an anti-analysis "run me from here" guard).
    /// Independent of the debug session, so it takes no `session_id`.
    #[rmcp::tool(annotations(
        title = "Record new TTD trace",
        read_only_hint = false,
        destructive_hint = true,
        idempotent_hint = false,
        open_world_hint = true
    ))]
    async fn record_trace(
        &self,
        Parameters(args): Parameters<RecordArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Locating TTD touches the filesystem and record_launch briefly blocks watching
        // the recorder, so run the whole thing on a blocking thread (not the engine
        // thread — recording is independent of the debug session).
        let res = tokio::task::spawn_blocking(move || {
            let ttd = ttd::find_ttd().ok_or_else(|| {
                "TTD.exe not found (install the Windows debugging tools / WinDbg)".to_string()
            })?;
            ttd::record_launch(
                &ttd,
                &args.out_dir,
                &args.target,
                &args.env,
                args.working_dir.as_deref(),
            )
        })
        .await
        .map_err(|e| ErrorData::internal_error(format!("record task panicked: {e}"), None))?;

        // A recorder that won't start (missing TTD.exe, not elevated, bad target) is
        // actionable feedback, so it belongs in the result rather than a protocol error.
        match res {
            Ok(msg) => text_result(msg),
            Err(e) => tool_error(e),
        }
    }

    /// Decode a 32-bit IOCTL control code into its CTL_CODE fields (DeviceType,
    /// FunctionCode, Method, RequiredAccess) and flag METHOD_NEITHER / FILE_ANY_ACCESS.
    /// Pure — needs no debug session, so it takes no `session_id`.
    #[rmcp::tool(annotations(
        title = "Decode IOCTL control code",
        read_only_hint = true,
        open_world_hint = false
    ))]
    async fn decode_ioctl(
        &self,
        Parameters(args): Parameters<DecodeIoctlArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // Both rejections below are semantic input validation, not a malformed request:
        // the schema is satisfied either way, so they belong in the result where the
        // model can read them and correct the code it passed.
        let code = match parse_u64(&args.code) {
            Ok(v) => v,
            Err(e) => return tool_error(e),
        };
        // An IOCTL is a 32-bit value; reject anything wider rather than silently
        // truncating it to a different code.
        let Ok(code) = u32::try_from(code) else {
            return tool_error(format!("IOCTL must be a 32-bit value (got 0x{code:x})"));
        };
        text_result(decode_ioctl_text(code))
    }

    /// Dump a driver object's dispatch table and devices (`!drvobj <name> 7`).
    /// The MajorFunction table's index 0x0e is the IRP_MJ_DEVICE_CONTROL handler — the
    /// IOCTL dispatch routine. Root of the device-tree walk. **Read the module name on the
    /// entries rather than assuming they are this driver's**: a KMDF driver's are ordinarily
    /// all `Wdf01000!FxDevice::Dispatch` or `FxDevice::DispatchWithLock`, the framework owning
    /// the table and the driver's code running as callbacks it holds, and no such entry holds
    /// an IOCTL switch.
    #[rmcp::tool(annotations(
        title = "Inspect driver object",
        read_only_hint = true,
        open_world_hint = true
    ))]
    async fn driver_object(
        &self,
        Parameters(args): Parameters<DriverObjectArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = reject_command_breakers("name", &args.name, Quotes::Rejected) {
            return tool_error(e);
        }
        let cmd = format!("!drvobj {} 7", args.name);
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::BoundedCommand {
                    command: cmd,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result(out)
    }

    /// Inspect a device object (`!devobj <device>`): device type, characteristics
    /// (e.g. FILE_DEVICE_SECURE_OPEN), and the SecurityDescriptor pointer — the inputs to the
    /// *openable* gate. (`!sd <SecurityDescriptor>` decodes the DACL where that extension is
    /// available; it is not in the bundled engine.)
    #[rmcp::tool(annotations(
        title = "Inspect device object",
        read_only_hint = true,
        open_world_hint = true
    ))]
    async fn device_object(
        &self,
        Parameters(args): Parameters<DeviceObjectArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = reject_command_breakers("device", &args.device, Quotes::Rejected) {
            return tool_error(e);
        }
        let cmd = format!("!devobj {}", args.device);
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::BoundedCommand {
                    command: cmd,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result(out)
    }

    /// Dump the current IO_STACK_LOCATION of an IRP (`!irp <irp> 1`): major/minor,
    /// IoControlCode, input/output buffer lengths, and buffer pointers. Omit `irp` for the
    /// one the dispatch routine was entered with, read per the target's own calling
    /// convention — valid only at that entry, before a step clobbers it.
    #[rmcp::tool(annotations(
        title = "Dump IRP stack location",
        read_only_hint = true,
        open_world_hint = true
    ))]
    async fn irp_stack(
        &self,
        Parameters(args): Parameters<IrpStackArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Some(irp) = &args.irp
            && let Err(e) = reject_command_breakers("irp", irp, Quotes::Rejected)
        {
            return tool_error(e);
        }
        // **Not defaulted here.** Where a dispatch routine's second argument lives is the
        // *target's* calling convention, and this process has no engine to ask — which is how it
        // came to hardcode x64's `@rdx` and hand an ARM64 caller a register that is not there.
        // The worker fills it, and `patience_ms` is filled by the pump exactly as every other
        // bounded op's is.
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::IrpStack {
                    irp: args.irp,
                    patience_ms: 0,
                },
            )
            .await;
        engine_result(out)
    }

    /// Install a conditional logging breakpoint at the IOCTL dispatch routine that prints
    /// each IoControlCode + input/output lengths and continues (`gc`), so the IOCTL sweep
    /// needs no hand-assembled offsets. Reads the IRP and its IO_STACK_LOCATION per the
    /// target's architecture: x64 and ARM64, whose layout is shared; a 32-bit kernel's
    /// differs and is refused. Confirm the offsets with `dt nt!_IRP` /
    /// `dt nt!_IO_STACK_LOCATION` on the target. Requires a real KDNET/VM target — a local
    /// kernel cannot set code bp's.
    // The output schema is not decoration here: routing this through `EngineOp::SetBreakpoint`
    // makes it answer with `structuredContent`, and a structured-aware client **replaces** the
    // text block with it (`docs/token-budget.md`). A tool that sends one without declaring a
    // schema hands those clients an undeclared shape and takes their text away; declaring it is
    // what makes the two halves the same answer. `FOLLOWUPS.md` item 57.
    #[rmcp::tool(
        annotations(
            title = "Trace dispatched IOCTLs",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::BreakpointSet>>()
    )]
    async fn ioctl_trace(
        &self,
        Parameters(args): Parameters<IoctlTraceArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // `typed_error`, not `tool_error`, because this tool declares an `outputSchema` now: a
        // refusal is still an answer, and a schema-validating client is entitled to
        // `structuredContent` on every one. The engine-side refusals already carried it — they
        // come back through `engine_result` — so this early return was the one path that did not,
        // which is exactly the shape a test driving the tool with no session cannot reach.
        if let Err(e) = reject_command_breakers("dispatch", &args.dispatch, Quotes::Rejected) {
            return typed_error(ErrorCategory::InvalidArgument, e, args.session_id);
        }
        // **The command is built in the worker**, which is the whole of this fix. It hardcoded
        // x64's `@rdx` for the IRP and the 64-bit `_IRP`/`_IO_STACK_LOCATION` offsets around it,
        // and this process cannot know either — it has no engine to ask what the target is. On
        // ARM64 that armed a breakpoint naming a register the processor has not got and reported
        // success, which is worse than refusing.
        //
        // **Written plainly since dbgscope#126**, and that still holds wherever it is built. This
        // was a `bp <dispatch> "…"` assembled as one string, so the command had to survive being a
        // quoted argument inside a `;`-separated command line: every `"` was `\\\"` and the
        // newline `\\\\n`, hand-escaped in a format string, and `dispatch` had to be screened for
        // the same two characters because an operand carrying one would have closed the quote and
        // appended a command of the caller's choosing. As a parameter it needs none of that — the
        // engine takes it through `SetCommand`, where nothing is parsed.
        //
        // A trace wants every hit, so the op fixes `one_shot` false and no pass count: a one-shot
        // would log one IOCTL and disarm, and a pass count would skip the first n. It is a **code**
        // breakpoint, arming the dispatch routine's entry — an address execution reaches rather
        // than a region anything accesses.
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::IoctlTrace {
                    dispatch: args.dispatch,
                    patience_ms: 0,
                },
            )
            .await;
        // `engine_result_for`, not `engine_result`: this tool routes by `session_id` like any
        // other, so a failure that does not name the session it was aimed at is one a caller
        // holding several cannot place. It answered with plain text before, where there was no
        // field for it to go missing from; the typed result has one, and `set_breakpoint` — the
        // same op, the same shape — has always filled it in.
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Which sites in one image reach a given address — the reverse of a forward
    /// call-graph walk, and about an **internal** address rather than an import.
    /// The question you have when a symbol is absent, a PDB is public and typeless,
    /// or the interesting thing is a callback body rather than a named routine.
    /// Needs only control flow, so it answers where operand decoding does not.
    ///
    /// Each site carries module+RVA, the transfer kind, the mnemonic and its
    /// section; a reference from a discardable section such as `INIT` is dead once
    /// the driver has loaded. Calls, unconditional jumps and conditional branches
    /// are counted apart — an address only branched to is a label inside another
    /// routine, one that is called is a routine of its own. Destinations come from
    /// the **decoded** instruction, so a stray call-opcode byte is not a hit.
    ///
    /// **An empty list is evidence about the scan, not the target.** An indirect
    /// transfer (`call rax`) carries no destination to compare; an address merely
    /// *stored* in a dispatch table or callback slot is never branched to; only this
    /// image is read; and code that did not decode is reported and says nothing.
    #[rmcp::tool(
        annotations(
            title = "Find the sites that call or branch to one address",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::Xrefs>>()
    )]
    async fn xrefs_to(
        &self,
        Parameters(args): Parameters<XrefsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // **Screened where the text reaches a grammar, and nowhere else.** `address` and `rva` go
        // to the debugger's expression evaluator, so a separator in either would run a second
        // command. The two module names reach only the typed module inventory — they are compared,
        // never interpolated — so screening them would protect nothing and refuse something: a
        // loaded module whose name legally contains a separator would be listed by `modules` and
        // then rejected here as an injection attempt. That is the distinction `driver_hazards`
        // records above its own missing screen, and it became true of `target_module` when its
        // base stopped being read through `lm m` (review on
        // [#446](https://github.com/glslang/windbg-mcp/pull/446)).
        for (field, value) in [
            ("address", args.address.as_ref()),
            ("rva", args.rva.as_ref()),
        ] {
            if let Some(value) = value
                && let Err(e) = reject_command_breakers(field, value, Quotes::Rejected)
            {
                // `typed_error`, not `tool_error`: this tool declares an `outputSchema`, so every
                // result it returns has to carry `structuredContent` — a refusal included, or a
                // caller branching on `category` gets prose instead.
                return typed_error(ErrorCategory::InvalidArgument, e, args.session_id.clone());
            }
        }
        // **The two target forms are settled here rather than in the worker**, so a malformed
        // pair is an argument error naming the pair instead of whatever the engine made of it —
        // and, as with the reachability walk, it settles an ordering the worker could not: the
        // worker refuses an instruction set whose flow it cannot decode, and that check runs
        // first, so a malformed pair would otherwise come back as `debugger` and send a caller to
        // change their target rather than their call. The worker matches these forms again,
        // deliberately: it is the one place the VA is computed.
        let target_forms = match (&args.address, &args.target_module, &args.rva) {
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
                Some("provide `address` OR `target_module`+`rva`, not both")
            }
            (Some(_), None, None) | (None, Some(_), Some(_)) => None,
            _ => Some("provide `address`, or both `target_module` and `rva`"),
        };
        if let Some(why) = target_forms {
            return typed_error(
                ErrorCategory::InvalidArgument,
                why.to_string(),
                args.session_id.clone(),
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Xrefs {
                    module: args.module,
                    address: args.address,
                    target_module: args.target_module,
                    rva: args.rva,
                    // Filled in by the supervisor's pump when this job reaches the front of its
                    // session's queue, exactly as the hazard scan's is.
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// What a driver's image says it can do: the sensitive APIs it imports with the
    /// call sites that reach them, and the privileged instructions in its code
    /// (`rdmsr`, `out`, `mov cr3`, and every other one the decoder calls
    /// privileged). Imports are named from the driver's own import
    /// table, so a stripped third-party binary answers as well as one with symbols.
    /// Evidence rather than a verdict: an import is not a call, an absent import
    /// excludes nothing since a driver can resolve an export at run time, and a call
    /// site is not a reachable one. The result carries the version of the curated
    /// list it was scanned with.
    #[rmcp::tool(
        annotations(
            title = "Scan a driver for sensitive APIs and privileged instructions",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::DriverHazards>>()
    )]
    async fn driver_hazards(
        &self,
        Parameters(args): Parameters<DriverHazardsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // **No command-breaker screen, and its removal is the point rather than an omission.**
        // `module` reached `lm m <module>` in the first draft, so it was screened for the
        // separators that would run a second command. It is matched against the module inventory
        // now and never interpolated into anything, so the screen protects nothing and refuses
        // something: a loaded module whose name legally contains a separator would be listed by
        // `modules` and then rejected here as an injection attempt. A screen is for text that
        // reaches a grammar, and this text no longer does.
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::DriverHazards {
                    module: args.module,
                    // Filled in by the supervisor's pump when this job reaches the front of its
                    // session's queue, exactly as the walk's is.
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Everything this server can say about one driver in one call: its dispatch
    /// table, every device it created with the gate on each, the control codes
    /// its IOCTL handler accepts, and what its image can do. The four are read
    /// from different things and **each reports its own status**, so a dispatch
    /// routine that will not disassemble costs the control codes and not the
    /// import or security evidence. Joined at the driver object's own fields
    /// rather than by matching a module name to a device path by hand.
    /// **Needs a live kernel target**: a driver object is in pool and is reached
    /// through the object namespace, and a kernel minidump captures neither.
    #[rmcp::tool(
        annotations(
            title = "Survey a driver: dispatch table, devices, control codes and image",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::DriverSurface>>()
    )]
    async fn driver_surface(
        &self,
        Parameters(args): Parameters<DriverSurfaceArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // **No command screen, for the reason `device_security` has none.** `driver` reaches
        // `object_at`, which walks the namespace over typed memory reads; it is never pasted into
        // a command, so there is no grammar for a separator or a quote to break out of. The one
        // command this composite reaches is `uf`, and its argument is an address this derived from
        // the driver object rather than anything the caller wrote.
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::DriverSurface {
                    driver: args.driver,
                    // Filled in by the supervisor's pump when this job reaches the front of its
                    // session's queue, exactly as the walk's is.
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// What decides who may open a device: its security descriptor as principals and
    /// access masks, the two device words that qualify it, and the symbolic links in
    /// `\GLOBAL??` that reach it from user mode. `FILE_DEVICE_SECURE_OPEN` is called
    /// out because without it the descriptor is checked on an open **by name** only,
    /// so a driver parsing its own paths is reachable through a relative open by a
    /// caller the descriptor would refuse. An access mask is what the object manager
    /// grants, never what the driver enforces. **Needs a live kernel target**: a
    /// kernel minidump captures no object namespace, so nothing here can be read from
    /// one.
    #[rmcp::tool(
        annotations(
            title = "Read a device's openable gate",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::DeviceSecurity>>()
    )]
    async fn device_security(
        &self,
        Parameters(args): Parameters<DeviceSecurityArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // **No command screen, and that is a decision rather than an omission.** `device` reaches
        // `object_at`, which walks the namespace over typed memory reads -- it is never pasted
        // into a command, so there is no grammar for a separator or a quote to break out of. The
        // same reason `driver_hazards` dropped its screen; `ioctl_map` still has one because its
        // argument reaches `uf`.
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::DeviceSecurity {
                    device: args.device,
                    // Filled in by the supervisor's pump when this job reaches the front of its
                    // session's queue, exactly as the walk's is.
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Which control codes a driver's IOCTL dispatch routine accepts, recovered from
    /// its own code and decoded: device type, function, method and required access,
    /// with the site that recognises each code and the routine it reaches. Follows
    /// compare chains, the `sub`-and-compare form, and a switch's jump table when the
    /// bounds check and the table's base were both recovered. An indirect **jump**
    /// it cannot resolve is listed rather than dropped, so a map that is a lower
    /// bound says so; a call through a pointer is not a dispatch decision and is not
    /// listed. Sizes are proven-exact or absent.
    #[rmcp::tool(
        annotations(
            title = "Map a dispatch routine's IOCTL codes",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::IoctlMap>>()
    )]
    async fn ioctl_map(
        &self,
        Parameters(args): Parameters<IoctlMapArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // `dispatch` reaches `uf <dispatch>` in the worker, which is a command, so it is screened
        // exactly as the walk's `from` is. `driver_hazards` dropped its screen because its
        // argument stopped reaching a grammar; this one still does.
        if let Err(e) = reject_command_breakers("dispatch", &args.dispatch, Quotes::Rejected) {
            // `typed_error` rather than `tool_error`: this tool declares an `outputSchema`, so
            // every result it returns carries `structuredContent`, a refusal included.
            return typed_error(ErrorCategory::InvalidArgument, e, args.session_id.clone());
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::IoctlMap {
                    dispatch: args.dispatch,
                    // Filled in by the supervisor's pump when this job reaches the front of its
                    // session's queue, exactly as the walk's is.
                    patience_ms: 0,
                },
            )
            .await;
        engine_result_for(args.session_id.as_deref(), out)
    }

    /// Static, best-effort control-flow reachability: is the code block at `address`
    /// (or `module`+`rva`) reachable from the IOCTL dispatch routine `from`? Runs a
    /// bounded breadth-first walk over the call graph via repeated `uf` disassembly,
    /// following direct calls and cross-function tail jumps. "REACHABLE" is sound (a
    /// concrete static path exists, and the call path is reported); "NOT REACHABLE"
    /// means only that the block was not found within the bounds — indirect calls
    /// through function pointers and unresolved compiler jump tables are NOT followed.
    #[rmcp::tool(
        annotations(
            title = "Test reachability from IOCTL dispatch",
            read_only_hint = true,
            open_world_hint = true
        ),
        output_schema = constraints_of::<Outcome<structured::Reachability>>()
    )]
    async fn reachable_from_dispatch(
        &self,
        Parameters(args): Parameters<ReachabilityArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        for (field, value) in [
            ("from", Some(&args.from)),
            ("address", args.address.as_ref()),
            ("module", args.module.as_ref()),
            ("rva", args.rva.as_ref()),
        ] {
            if let Some(value) = value
                && let Err(e) = reject_command_breakers(field, value, Quotes::Rejected)
            {
                // `typed_error`, not `tool_error`: this tool declares an `outputSchema` now, so
                // every result it returns has to carry `structuredContent` — a refusal included,
                // or a caller branching on `category` gets prose instead.
                return typed_error(ErrorCategory::InvalidArgument, e, args.session_id.clone());
            }
        }
        // Refused rather than raised. Zero is meaningful for `max_depth` — "this function and no
        // callee" — and meaningless for `max_functions`: the walk counts the seed itself, so a
        // budget of none inspects nothing at all, leaves `from_entry` unset, and comes back as
        // "could not disassemble `from`", sending someone to check a symbol that was fine. The
        // two fields differ here for that reason and not by oversight.
        // **The target's shape is settled here, before a session is chosen.** It is a fact about
        // the request rather than about a target — the same rule `walk_memory`'s two-traversal
        // refusal follows — so a caller finds out now instead of after queueing behind whatever
        // that session is busy with. It also settles an ordering the worker could not: the walk
        // refuses a target whose instruction set this build does not decode, and that check ran
        // first, so a malformed pair on an ARM64 session came back as `debugger` and sent a caller
        // to change their target rather than their call. The worker still matches these forms,
        // as the one place the verdict is computed should.
        let target_forms = match (&args.address, &args.module, &args.rva) {
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
                Some("provide `address` OR `module`+`rva`, not both")
            }
            (Some(_), None, None) | (None, Some(_), Some(_)) => None,
            _ => Some("provide `address`, or both `module` and `rva`"),
        };
        if let Some(why) = target_forms {
            return typed_error(
                ErrorCategory::InvalidArgument,
                why.to_string(),
                args.session_id.clone(),
            );
        }
        if args.max_functions == Some(0) {
            return typed_error(
                ErrorCategory::InvalidArgument,
                "`max_functions` must be at least 1: the walk counts the seed function itself, \
                 so a budget of zero explores nothing and can say nothing about the target. To \
                 ask for the seed and no callee, pass `max_depth: 0`."
                    .to_string(),
                args.session_id.clone(),
            );
        }
        let out = self
            .run(
                args.session_id.as_deref(),
                EngineOp::Reachability(ReachabilityOp {
                    from: args.from,
                    address: args.address,
                    module: args.module,
                    rva: args.rva,
                    // Clamped, not merely defaulted. Both came from the caller uncapped, and a
                    // large enough pair pinned the session's engine for as long as the walk took
                    // (`FOLLOWUPS.md` item 13). The ceilings are far above the defaults — this
                    // bounds the absurd rather than the ambitious, and the deadline the pump
                    // fills in below is what bounds the ordinary case.
                    max_functions: walk_bound(args.max_functions, 256, MAX_WALK_FUNCTIONS),
                    max_depth: walk_bound(args.max_depth, 32, MAX_WALK_DEPTH),
                    recipe: args.recipe.unwrap_or(true),
                    // Filled in by the supervisor's pump when this job reaches the front of its
                    // session's queue, exactly as the allocator ops' is.
                    patience_ms: 0,
                }),
            )
            .await;
        // `engine_result_for`, not `engine_result`: this tool routes by `session_id`, and a
        // failure that does not name the session it was aimed at is one a caller holding several
        // cannot place. Plain text had no field for it to go missing from; the typed result does.
        engine_result_for(args.session_id.as_deref(), out)
    }
}

// `name` is not cosmetic: without it the macro falls back to `Implementation::from_build_env()`,
// whose `env!` macros expand inside *rmcp*, so the server introduces itself to every client as
// "rmcp" version 3.0.0 — the SDK's identity, not this server's. Naming it here also fixes the
// version, because the macro's one-argument path pairs the name with an `env!("CARGO_PKG_VERSION")`
// that expands in this crate. Pass `name` only: the attribute takes a string literal, so
// `version = env!(...)` would not even parse, and spelling the version out by hand would just be a
// second place to forget to bump.
/// The half of the instructions every client reads, whatever its surface.
///
/// Split from the rest because `--tools` narrows the surface **per client** and this string used
/// not to move with it: one constant naming twenty-one tools went to every client, so a client
/// served eleven was told about `modules`, `execute`, `decode_ioctl` and `debug_batch` and would
/// ask for them (`FOLLOWUPS.md` item 40, measured in `docs/local-model-eval.md`).
///
/// A fragment per **group** rather than a filter over one text, because the prose names several
/// tools per sentence and cutting by name leaves mangled English in the first thing a model reads.
const BASE_INSTRUCTIONS: &str = "Drive WinDbg/DbgEng for live user-mode, kernel, crash-dump and Time Travel Debugging (TTD) work. \
Each open target is a separate session in its own engine process, so up to 4 coexist \
independently: pass the `session_id` an opener returns on every later call to route it to that \
target, and `end_session` when done. An opener answers with a summary of the target rather than \
its module table. If an open reports a timeout, ask `session_status` rather than running the \
open again - a second open attaches or launches a second time. To stop a call that is \
overrunning, `interrupt` its session while it is still outstanding: the interrupt returns at \
once, and the partial result comes back on the original call. A live kernel attach cannot be \
interrupted safely. Timeout preserves its worker; inspect out of band before explicit recovery handoff.";

/// One fragment per group, in the order they are assembled, **paired with the tools it names**.
///
/// Named tools rather than a group name because a spec may select part of a group
/// (`--tools registers` is valid), and a fragment is only safe to send when *every* tool it names
/// is served: the inspect sentence says `modules`, `dx` and `execute` in one breath, so a client
/// served `registers` alone must not read it. That was this change's own first version - it asked
/// whether a group was served at all, which reintroduced the leak it exists to remove, for the
/// partial-surface case.
///
/// The consequence is silence rather than a half-sentence: a client served `modules` but not `dx`
/// reads nothing about either. Splitting that sentence would be the way to fix it, and is a
/// change to the prose rather than to this rule.
///
/// The allocator family is deliberately absent: it was never in this string, and this change is
/// about not advertising what a client cannot call rather than advertising more.
///
/// `the_instructions_fit_what_the_client_reads` measures the whole assembly against the 2,048 a
/// client reads, so a fragment added here is paid for by every client that group is served to.
const GROUP_INSTRUCTIONS: &[(&[&str], &str)] = &[
    (
        &["crash_triage"],
        "`crash_triage` reads a bug check as fields, with the crashing stack and the module each frame \
     belongs to.",
    ),
    (
        &["modules", "dx", "execute"],
        "`modules` lists the module table and carries each image's identity - the coordinate that \
     survives a reboot and joins a disassembler; frames and instructions carry `module`+`rva` beside \
     their address. `dx` runs any data-model expression, and `execute` any raw command without a \
     dedicated tool.",
    ),
    (
        &[
            "go",
            "step_over",
            "step_into",
            "set_breakpoint",
            "run_to_address",
        ],
        "`go`, `step_over` and `step_into` drive a stopped target, `set_breakpoint` arms one, and \
     `run_to_address` needs a KDNET/VM kernel target, not a local one.",
    ),
    (
        &[
            "reverse_go",
            "step_back",
            "step_over_back",
            "goto_position",
            "ttd_calls",
            "ttd_memory",
            "ttd_events",
            "ttd_console",
            "ttd_origin",
            "record_trace",
        ],
        "TTD: `reverse_go`, `step_back` and `step_over_back` go back, `goto_position` jumps, \
     `ttd_calls`/`ttd_memory`/`ttd_events`/`ttd_console`/`ttd_origin` query a trace and \
     `record_trace` makes one.",
    ),
    (
        &[
            "decode_ioctl",
            "driver_object",
            "device_object",
            "irp_stack",
            "ioctl_trace",
            "reachable_from_dispatch",
        ],
        "Driver IOCTL: `decode_ioctl`, `driver_object`, `device_object`, `irp_stack`, `ioctl_trace`, and \
     `reachable_from_dispatch` - is a block reachable from the dispatch routine.",
    ),
    (
        &["debug_batch"],
        "When a sequence *mutates* the target - a patched byte, an armed breakpoint, a resumed thread - \
     run it as one `debug_batch`: its `always` block runs on every path it can be aimed at, \
     including a failed assertion, an expired deadline and a client disconnect, so cleanup cannot \
     be lost.",
    ),
];

/// A sentence in one tool's description that names **another** tool, held here rather than in the
/// doc comment so it ships only to a client served every tool it names.
///
/// The other half of the prose a client reads, and the half that is bigger. `FOLLOWUPS.md` item
/// 40 narrowed the `instructions`; item 41 measured what was left - on `--tools crash` five
/// descriptions of tools the client *is* served named four it is not, and the eval bench put
/// **13 of 61** calls on that surface into asking for `modules` or `debug_batch` because of them.
/// That is three times what the instructions were costing.
///
/// **Why a table and not a filter.** A description has no assembly point the way the instructions
/// do - it is one literal per tool, shipped by the macro - so the appending is what this adds. The
/// alternative shapes are both worse: deleting the sentences costs the whole-surface client a
/// pointer that is doing real work ("the opener does not give you the module table, `modules`
/// does" is how the second call gets made), and saying it without the name keeps the pointer while
/// losing the one string a model can copy into a call.
///
/// **Where a note is the wrong tool, the sentence was reworded instead**, because a note appends
/// at the end and a cross-reference in the middle of an argument does not survive the move. Three
/// were: `interrupt`'s "a `go` that has not hit anything" and `walk_memory`'s "a MASM `.for` loop
/// through `execute`" are illustrations rather than pointers - nobody calls either tool because
/// they read the name there - and `step_back`/`step_over_back` now name the WinDbg command they
/// reverse (`t`, `p`) rather than the forward tool, which the line beside them already gives.
struct ToolNote {
    /// The tool whose description this extends. A note for a tool the surface dropped has nothing
    /// to attach to and is skipped.
    tool: &'static str,
    /// Every tool the sentence names; it ships only when the surface has all of them.
    ///
    /// The same rule as [`GROUP_INSTRUCTIONS`], and adopted for the same reason review gave there:
    /// a spec may select part of a group (`--tools registers` is valid), so asking whether the
    /// *group* was served would reintroduce this very defect for a partial surface. The
    /// consequence is silence rather than a half-sentence - a client with `dx` and not `execute`
    /// reads `ttd_calls`'s LINQ note not at all.
    names: &'static [&'static str],
    /// The sentence, appended to the description on a line of its own - which is how the doc
    /// comment it came out of reached the wire, since rmcp joins `///` lines with `\n` and drops
    /// the blank ones. So a paragraph lifted into a note costs the description no bytes: each
    /// newline it used to carry becomes a space inside one literal.
    note: &'static str,
}

/// A cross-reference an **opener's summary** makes, appended only where the surface serves the
/// tool it names.
///
/// [`ToolNote`]'s rule, one channel over. The description channel was closed by item 41 and the
/// `instructions` one by item 40; this is the third thing a client reads, and the only one that
/// arrives on every call. It was open until the eval's own question — how does a model on an
/// eleven-tool surface produce the exact name `modules`, with its real `filter` argument — was
/// traced back to the sentence an opener's summary ended with.
///
/// Why the sentence cannot simply live where it used to: `summary_text` runs in the **worker**,
/// which owns one session and has never heard of a client, let alone its surface. So the summary
/// crosses the pipe as facts, and the pointers are added here, where `self.surface` is.
struct SummaryNote {
    /// Whether this summary holds the thing the sentence points at. A pointer to the bug check on
    /// a target that did not bug-check is noise, whoever is served.
    applies: fn(&structured::TargetSummary) -> bool,
    /// Every tool the sentence names; it ships only when the surface has all of them — the same
    /// all-of rule as [`ToolNote`], because a spec may select part of a group.
    names: &'static [&'static str],
    /// The sentence, appended to the report on a line of its own.
    note: &'static str,
}

/// Every cross-reference an opener's summary makes, in the order they are appended.
const SUMMARY_NOTES: &[SummaryNote] = &[
    SummaryNote {
        applies: |summary| summary.bug_check.is_some(),
        names: &["crash_triage"],
        note: "`crash_triage` reads the bug check as fields, with the crashing stack and the \
               module each frame belongs to.",
    },
    SummaryNote {
        applies: |summary| summary.modules_loaded.is_some(),
        names: &["modules"],
        note: "`modules` lists a page of that table and `modules { \"filter\": \"<name>\" }` \
               answers for one.",
    },
];

/// Every cross-reference this server's descriptions make, in the order they are appended.
///
/// `no_description_names_a_tool_the_client_cannot_call` is what keeps this complete: it walks the
/// tightest surface each tool can be served on (`--tools <that tool>`, which is `session` plus it)
/// and fails on any name left behind in a doc comment. That single-tool walk is the whole
/// invariant rather than a sample of it - a fragment only ever ships when its own names are
/// served, so if the base description is clean on the tightest surface it is clean on every wider
/// one.
///
/// **This is also where an *argument's* cross-reference goes** (item 52), which is why the table
/// holds notes for tools whose own description never pointed anywhere:
/// `no_input_schema_names_a_tool_the_client_cannot_call` walks the other half of the prose a
/// client reads, and a schema has no `annotate` of its own to narrow it per surface. So a note
/// here reads as a sentence about the tool and may be the only home a sentence about one of its
/// arguments has.
const TOOL_NOTES: &[ToolNote] = &[
    ToolNote {
        tool: "hv_transition_trace",
        names: &["continue_async", "hv_transition_trace_read"],
        note: "Arm it in the separate hypervisor session, then `continue_async`; \
               `hv_transition_trace_read` reads the selected VTLs and disarms with `stop`.",
    },
    ToolNote {
        tool: "sk_call_trace",
        names: &["continue_async", "sk_call_trace_read"],
        note: "Arm it, then `continue_async` and run the labelled guest workload; \
               `sk_call_trace_read` reads what was recorded and disarms it with `stop`.",
    },
    ToolNote {
        tool: "pool_trace",
        names: &["continue_async", "pool_trace_read"],
        note: "Arm it, then `continue_async` and make the driver allocate; `pool_trace_read` \
               reads what was recorded, and disarms the trace with `stop`.",
    },
    ToolNote {
        tool: "pool_trace",
        names: &["driver_hazards"],
        note: "The call sites are the ones `driver_hazards` finds for the pool allocators.",
    },
    ToolNote {
        tool: "pool_trace_read",
        names: &["pool_chunk"],
        note: "Each address is what `pool_chunk` places, with what borders it.",
    },
    ToolNote {
        tool: "xrefs_to",
        names: &["reachable_from_dispatch"],
        note: "This asks who reaches an address; `reachable_from_dispatch` asks the forward \
               question — whether one block is reachable from a dispatch routine — and is the one \
               to use when the root is known and the target is the question.",
    },
    ToolNote {
        tool: "xrefs_to",
        names: &["driver_hazards"],
        note: "For the call sites of an *imported* routine, `driver_hazards` already has them: it \
               matches a call by its import-table slot, which needs no address and finds the \
               indirect calls through the IAT that this does not.",
    },
    ToolNote {
        tool: "driver_surface",
        names: &["device_security"],
        note: "The devices here carry their descriptor but not the symbolic links that reach \
               them: that search lists a whole directory per device, so it is `device_security` \
               on one device's path rather than a chain's worth of them.",
    },
    ToolNote {
        tool: "driver_surface",
        names: &["ioctl_map", "driver_hazards"],
        note: "The IOCTL and hazard sections are `ioctl_map`'s and `driver_hazards`' own answers, \
               whole — call those directly to ask about one dispatch routine or one image.",
    },
    ToolNote {
        tool: "set_breakpoint",
        names: &["breakpoints", "clear_breakpoints"],
        note: "The result carries the whole inventory, so a `breakpoints` call straight after this \
               one asks nothing new; `clear_breakpoints` is how one comes off again, by the id \
               here.",
    },
    ToolNote {
        tool: "set_breakpoint_enabled",
        names: &["set_breakpoint", "breakpoints"],
        note: "Use the id returned by `set_breakpoint` or listed by `breakpoints`.",
    },
    ToolNote {
        tool: "breakpoints",
        names: &["clear_breakpoints"],
        note: "`clear_breakpoints` removes what this lists — by `ids`, or `all: true` for the lot.",
    },
    ToolNote {
        tool: "continue_async",
        names: &["wait_for_stop", "break_in"],
        note: "`wait_for_stop` collects the stop — running out of its wait is a poll, not a \
               failure — and `break_in` stops a run that is not going to reach anything.",
    },
    ToolNote {
        tool: "continue_async",
        names: &["go"],
        note: "Use `go` instead when nothing has to happen while the target runs: it waits for \
               the stop and answers with it in one call.",
    },
    ToolNote {
        tool: "wait_for_stop",
        names: &["continue_async"],
        note: "The handle comes from `continue_async`.",
    },
    ToolNote {
        tool: "break_in",
        names: &["continue_async", "wait_for_stop"],
        note: "The handle comes from `continue_async`, and the stop it produces arrives on \
               `wait_for_stop`.",
    },
    ToolNote {
        tool: "break_in",
        names: &["interrupt"],
        note: "For a call that is overrunning rather than a run that is, `interrupt` is the one \
               that stops it.",
    },
    ToolNote {
        tool: "interrupt",
        names: &["continue_async", "break_in"],
        note: "It also breaks in a run `continue_async` started — the same Ctrl+Break — but \
               `break_in` is the one to use there: it is bound to the run's own handle, so it \
               cannot land on whatever the session started next.",
    },
    ToolNote {
        tool: "ioctl_map",
        names: &["driver_object", "decode_ioctl"],
        note: "`driver_object` names the dispatch routine to pass here -- the MajorFunction                table's index 0x0e -- and `decode_ioctl` takes one code apart on its own.",
    },
    ToolNote {
        tool: "ioctl_trace",
        names: &["driver_object"],
        note: "`driver_object` names the dispatch routine to pass here — the MajorFunction \
               table's index 0x0e.",
    },
    ToolNote {
        tool: "reachable_from_dispatch",
        names: &["driver_object"],
        note: "`driver_object` names the dispatch routine `from` wants — the MajorFunction \
               table's index 0x0e.",
    },
    ToolNote {
        tool: "driver_hazards",
        names: &["modules"],
        note: "`modules` is where `module` comes from: the name it lists the image under.",
    },
    ToolNote {
        tool: "driver_object",
        names: &["ioctl_map"],
        note: "`ioctl_map` recovers the control codes that dispatch routine accepts.",
    },
    ToolNote {
        tool: "open_dump",
        names: &["modules"],
        note: "`modules` lists that table.",
    },
    ToolNote {
        tool: "pool_find_tag",
        names: &["pool_chunk", "pool_census"],
        note: "It comes from the same walk as `pool_chunk` and `pool_census`, so the three cannot \
               disagree.",
    },
    ToolNote {
        tool: "pool_find_tag",
        names: &["pool_chunk"],
        note: "To ask whether one specific address has been freed, use `pool_chunk`.",
    },
    ToolNote {
        tool: "pool_diagnostics",
        names: &["pool_find_tag", "pool_chunk"],
        note: "Use this when a chunk you can see with `!pool` does not appear in `pool_find_tag` \
               or `pool_chunk`.",
    },
    ToolNote {
        tool: "pool_census",
        names: &["pool_find_tag", "pool_chunk"],
        note: "It comes from the same walk as `pool_find_tag` and `pool_chunk`, so the three \
               cannot disagree.",
    },
    ToolNote {
        tool: "crash_triage",
        names: &["backtrace"],
        note: "The stack it falls back to is the one `backtrace` would show.",
    },
    ToolNote {
        tool: "exception_triage",
        names: &["ttd_events", "goto_position"],
        note: "`ttd_events` lists a trace's exceptions, and `goto_position` goes to one.",
    },
    ToolNote {
        tool: "ttd_events",
        names: &["exception_triage", "goto_position"],
        note: "To have an exception described, `goto_position` there, then `exception_triage`.",
    },
    ToolNote {
        tool: "interrupt",
        names: &["debug_batch", "end_session"],
        note: "A `debug_batch` interrupted this way stops at its next step and runs its `always` \
               block, and its own result reports `BATCH: INTERRUPTED` with the rollback state — so \
               no step after the interrupt is applied, and the session keeps its target (unlike \
               `end_session`, which also stops a batch but takes the session with it). Its \
               **rollback cannot be interrupted**: a restore cut short would report success while \
               leaving the target changed, so a call aimed at a batch that is unwinding, or \
               repeated while one is still stopping, says so and sends nothing. If a rollback will \
               not end, `end_session` is the way out, at the cost of the target.",
    },
    ToolNote {
        tool: "end_session",
        names: &["debug_batch"],
        note: "A `debug_batch` running on the session is told to stop at its next step and run its \
               rollback before the target is released, and the batch's own call reports that; the \
               grace covers the step in flight and the rollback after it.",
    },
    ToolNote {
        tool: "backtrace",
        names: &["crash_triage"],
        note: "Same records as `crash_triage`'s `frames`.",
    },
    ToolNote {
        tool: "backtrace",
        names: &["execute"],
        note: "`execute { \"command\": \"k\" }` gives the engine's own listing instead, with \
               `Child-SP` / `RetAddr` and the inline-frame rows a stack walk does not return.",
    },
    ToolNote {
        tool: "modules",
        names: &["execute"],
        note: "For the engine's own listing verbatim, `execute { \"command\": \"lm\" }` — and \
               `lm m <pattern>` for its own matcher, which takes the rest of WinDbg's wildcard \
               syntax that `filter` treats as literal.",
    },
    ToolNote {
        tool: "modules",
        names: &["set_symbol_path"],
        note: "`refresh` finds modules and loads no symbols; `set_symbol_path` is the one that \
               loads them.",
    },
    ToolNote {
        tool: "disassemble",
        names: &["execute"],
        note: "For the engine's own listing with its `module!Symbol+0x1c:` labels, \
               `execute { \"command\": \"u\" }` — or `uf` to follow a whole function.",
    },
    ToolNote {
        tool: "dx",
        names: &["execute"],
        note: "It is the second such hatch, alongside `execute`.",
    },
    ToolNote {
        tool: "ttd_written_code",
        names: &["goto_position", "virtual_memory"],
        note: "At a block's `first_run`, `goto_position` then `virtual_memory` names the calls \
               that allocated its region and made it executable.",
    },
    ToolNote {
        tool: "ttd_calls",
        names: &["dx", "execute"],
        note: "Append LINQ in a follow-up `dx`/`execute` to filter \
               (e.g. `.Where(c => c.ReturnValue != 0)`).",
    },
    ToolNote {
        tool: "run_to_address",
        names: &["reachable_from_dispatch"],
        note: "The block can be one `reachable_from_dispatch` reported.",
    },
];

// **Sized to what the client actually reads.** Measured at 2,048 characters, and the text this
// replaced was 3,147 - so 1,099 characters were paid for on every connection and never arrived.
// Kept ASCII so the count cannot differ between characters and bytes, and
// `the_instructions_fit_what_the_client_reads` fails if the whole assembly grows back.
#[rmcp::tool_handler(
    // `list_tools` and `get_tool` come from the macro; what they list is this instance's router
    // rather than the crate-wide one, which is what makes `--tools` visible on the wire. The
    // default here is `Self::tool_router()`, and leaving it would have narrowed the calls a tool
    // may make (`dispatch`) while still advertising all fifty-seven.
    //
    // `name` and `instructions` used to be here too. They moved into the hand-written `get_info`
    // below, which the macro yields to - the instructions are now assembled for the client's own
    // surface, and a constant on this attribute cannot be.
    router = self.router(),
)]
impl rmcp::ServerHandler for WindbgServer {
    /// What this server says it is, and what it tells *this* client it can do.
    ///
    /// Written out rather than left to `#[rmcp::tool_handler]` for the same reason `call_tool` is:
    /// the macro supplies it only when the impl does not. Its version takes `name` and
    /// `instructions` as literals on the attribute, and a literal cannot vary per client - which
    /// is the whole of `FOLLOWUPS.md` item 40. Everything else here is what the macro would have
    /// built, including the `name`, which left to the default reads `rmcp` at the SDK's version
    /// because `Implementation::from_build_env()` resolves its `env!`s inside rmcp.
    fn get_info(&self) -> rmcp::model::ServerConfig {
        // Two chains rather than one with a condition in it: the builder's typestate wants
        // `resources` enabled before `tools`, so neither half can be added to the other later.
        let capabilities = if self.serves_skills() {
            rmcp::model::ServerCapabilities::builder()
                .enable_resources()
                .enable_tools()
                .enable_skills()
                .build()
        } else {
            rmcp::model::ServerCapabilities::builder()
                .enable_tools()
                .build()
        };
        rmcp::model::ServerConfig::new(capabilities)
            .with_server_info(rmcp::model::Implementation::new(
                "windbg-mcp",
                crate::BUILD_VERSION,
            ))
            .with_instructions(self.instructions())
    }

    /// `skills/list` (SEP-2640): the built-in skills this client's surface is served.
    ///
    /// Reached only when [`Self::get_info`] declared the extension — rmcp answers `-32601` itself
    /// otherwise — so there is no off-switch check here. This and the three methods after it are
    /// the whole of the extension; [`crate::skills`] has what they serve and why.
    async fn list_skills(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListSkillsResult, ErrorData> {
        Ok(crate::skills::list(&self.surface))
    }

    /// `skills/get`: one skill's entry by the URI of its `SKILL.md`.
    async fn get_skill(
        &self,
        request: rmcp::model::GetSkillRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::GetSkillResult, ErrorData> {
        crate::skills::get(&self.surface, &request.uri, || {
            crate::toolset::Toolset::widening(self.client.name(), self.chosen)
        })
    }

    /// `resources/list`: the `SKILL.md` of each served skill, which is every resource this server
    /// has. Not gated by rmcp the way the skills methods are, so the off switch is checked here.
    async fn list_resources(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListResourcesResult, ErrorData> {
        if !self.serves_skills() {
            return Err(ErrorData::method_not_found::<
                rmcp::model::ListResourcesRequestMethod,
            >());
        }
        Ok(crate::skills::resources(&self.surface))
    }

    /// `resources/read`: a file of a served skill — the only read path the extension has.
    async fn read_resource(
        &self,
        request: rmcp::model::ReadResourceRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ReadResourceResponse, ErrorData> {
        if !self.serves_skills() {
            return Err(ErrorData::method_not_found::<
                rmcp::model::ReadResourceRequestMethod,
            >());
        }
        crate::skills::read(&self.surface, &request.uri)
            .map(Into::into)
            .ok_or_else(|| {
                ErrorData::resource_not_found(
                    format!("no resource is served at {}", request.uri),
                    None,
                )
            })
    }

    /// Every tool call, recorded on its way through.
    ///
    /// Written out rather than left to `#[rmcp::tool_handler]` — which supplies it only when the
    /// impl does not — because this is the one place *every* tool passes, whatever it is and
    /// whatever it answers. The alternative was a line in each of forty-odd tool bodies, which is
    /// forty-odd places to forget one, and the ones that would be forgotten are the ones added
    /// next. The rest of the handler is still the macro's.
    ///
    /// It records the call and its result, and nothing else: the events that say what the *target*
    /// did are derived from the typed half of the result by [`crate::record`], and the ones about
    /// sessions come from the supervisor, which is where sessions live.
    ///
    /// It is also where a call's **progress** is hung, for the same reason and with the same shape:
    /// one place every tool passes, rather than a line in each of forty-odd bodies. See
    /// [`crate::progress`].
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, ErrorData> {
        // Every tool passes here, and every tool asks the registry who is calling — so this is the
        // one place the identity has to be put back. It cannot be read from the task: this one was
        // spawned by rmcp at `initialize` and knows nothing about the request that arrived on it.
        crate::client::as_client(self.client.clone(), self.dispatch(request, context)).await
    }
}

impl WindbgServer {
    /// [`rmcp::ServerHandler::call_tool`]'s body, minus the identity scope around it.
    ///
    /// Split out for the early return: the recording path and the free one are one function, and
    /// wrapping a `return` in a scope means a closure or a duplicated tail. This way there is one
    /// call to [`crate::client::as_client`] and one place to forget it.
    async fn dispatch(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, ErrorData> {
        let tcc = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        // A tool this build has and this *surface* does not. Said here rather than in the router
        // because only this server knows the difference between that and a typo — and the message
        // is [`Toolset::refusal`]'s because only the surface knows which of two configurations the
        // caller's operator has to go and widen.
        if !self.surface.includes(tcc.name()) && crate::toolset::Toolset::exists(tcc.name()) {
            return Err(ErrorData::invalid_params(
                self.surface
                    .refusal(tcc.name(), self.client.name(), self.chosen),
                None,
            ));
        }
        // Read before the router takes the context, and wrapped around the whole call rather than
        // around the engine work inside it: an opener spends up to `WORKER_READY_TIMEOUT` bringing
        // a worker up before there is any engine call to report on.
        let watch = crate::progress::Watch::of(&tcc.request_context);
        // Nothing at all when there is no transcript, which is the default: not the argument
        // clone, not the routing scope, and — the one that would actually cost something — not
        // `text_of`, which joins and copies every content block a tool produced. A module listing
        // or a pool census is megabytes, and paying for it on every call of a server that is not
        // recording is the kind of overhead nobody would ever see and everybody would pay.
        if !self.rec.enabled() {
            return watch.run(self.router().call(tcc)).await;
        }
        let args = tcc.arguments.clone().map(serde_json::Value::Object);
        let mut call = self.rec.tool_request(tcc.name(), args.as_ref());
        let (outcome, routed) =
            crate::record::tracking_route(watch.run(self.router().call(tcc))).await;
        // Where it actually went, which for a call that named no session is the only record of
        // which target it read or changed.
        call.routed_to(routed);
        match &outcome {
            Ok(rmcp::model::CallToolResponse::Complete(result)) => self.rec.tool_result(
                call,
                result.is_error.unwrap_or(false),
                &text_of(result),
                result.structured_content.as_ref(),
            ),
            // An MRTR round trip: the server is asking the *client* for something, and this call
            // has not produced a result. Deliberately recorded as nothing rather than as an empty
            // success — a `tool_result` says the call finished, and it has not. The request record
            // stands on its own, which is exactly what happened. (This server elicits nothing
            // today, so the arm is here to be correct rather than because it is reached.)
            Ok(_) => {}
            // A protocol error is a result: the rarest outcome here, since almost everything is
            // answered as a tool result on purpose, and so the one most worth naming rather than
            // leaving as a request with nothing after it.
            Err(e) => self.rec.tool_result(call, true, &e.message, None),
        }
        outcome
    }
}

/// The text a result carries, as one string — what a transcript records and what a renderer
/// prints. Non-text blocks (an image, a resource link) are named rather than dropped: a record
/// that silently omitted one would misreport what the caller was told.
fn text_of(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .map(|block| match block.as_text() {
            Some(text) => text.text.clone(),
            None => "<non-text content block>".to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolset::names_tool;

    #[test]
    fn kernel_announcement_attach_requires_explicit_opt_in() {
        let default: ConnectionArgs =
            serde_json::from_value(serde_json::json!({"profile":"lab"})).unwrap();
        assert!(!default.experimental_break_on_connect);
        let experimental: ConnectionArgs = serde_json::from_value(
            serde_json::json!({"profile":"lab", "experimental_break_on_connect":true}),
        )
        .unwrap();
        assert!(experimental.experimental_break_on_connect);
    }

    /// A reachability bound is capped and never raised.
    ///
    /// The cap is the point of the function — an uncapped pair could pin the session's engine for
    /// as long as the walk took (`FOLLOWUPS.md` item 13). The *floor* is the point of this test:
    /// zero is a meaningful depth, meaning "this function and no callee", and the first version of
    /// this clamped it up to 1. That widened the caller's question without saying so, and the
    /// walk's own tests could not catch it because they call the walk directly and never see this.
    #[test]
    fn a_reachability_bound_is_capped_and_never_raised() {
        // Zero survives, which is the whole reason this is a `min` and not a `clamp`.
        assert_eq!(walk_bound(Some(0), 32, MAX_WALK_DEPTH), 0);
        assert_eq!(walk_bound(Some(0), 256, MAX_WALK_FUNCTIONS), 0);

        // A caller's value passes through until it meets the ceiling.
        assert_eq!(walk_bound(Some(7), 32, MAX_WALK_DEPTH), 7);
        assert_eq!(
            walk_bound(Some(usize::MAX), 32, MAX_WALK_DEPTH),
            MAX_WALK_DEPTH
        );
        assert_eq!(
            walk_bound(Some(usize::MAX), 256, MAX_WALK_FUNCTIONS),
            MAX_WALK_FUNCTIONS
        );

        // And the defaults are what a caller who named nothing gets, unaltered.
        assert_eq!(walk_bound(None, 32, MAX_WALK_DEPTH), 32);
        assert_eq!(walk_bound(None, 256, MAX_WALK_FUNCTIONS), 256);
    }

    #[test]
    fn a_pool_match_threshold_must_be_nonzero() {
        let zero = serde_json::json!({"tag": "Tgsm", "stop_after_matches": 0});
        assert!(serde_json::from_value::<PoolFindTagArgs>(zero).is_err());

        let one = serde_json::json!({"tag": "Tgsm", "stop_after_matches": 1});
        let parsed: PoolFindTagArgs = serde_json::from_value(one).expect("one is nonzero");
        assert_eq!(parsed.stop_after_matches.map(NonZeroU32::get), Some(1));
    }

    /// The coverage rule, as a test: **one** tool runs a command with no watchdog, and it is
    /// `index_trace`.
    ///
    /// The rule used to be a judgement call with a list either side of it — bound the open-ended
    /// hatches and the O(trace) scans, leave the point queries alone — because arming dbgscope's
    /// watchdog rounded a command's runtime up to a multiple of 200ms and a 30ms `k` became a
    /// 200ms `k` (`DECISIONS.md`, 2026-08-02). The watchdog parks on a condvar now, so the tax is
    /// gone and the list collapsed to a single exception: `!ttdext.index -force` deletes an
    /// unloadable `.idx` before rebuilding it, so breaking that in part-way can leave a trace with
    /// no usable index at all.
    ///
    /// Checked by reading the source, the way `record`'s stdout rule is: the property is about
    /// what is *written*, and the way a collapsed split comes back is a tool added by copy-paste
    /// picking [`EngineOp::UnboundedCommand`] without anyone deciding to — which no runtime test
    /// can catch, because the tool works perfectly until the day its command runs away.
    #[test]
    fn only_index_trace_runs_a_command_unbounded() {
        // Only the half that ships; this test is *named* after the thing it searches for.
        let code = include_str!("server.rs")
            .split_once("\n#[cfg(test)]")
            .expect("this module has a test half")
            .0;

        let mut owners = Vec::new();
        let mut enclosing = "<no tool>";
        for line in code.lines() {
            if let Some(name) = line.trim().strip_prefix("async fn ") {
                enclosing = name.split('(').next().unwrap_or(name);
            }
            if line.contains("EngineOp::UnboundedCommand") {
                owners.push(enclosing);
            }
        }
        assert_eq!(
            owners,
            ["index_trace"],
            "the unbounded path is `index_trace`'s alone (DECISIONS.md, 2026-08-02, revised \
             2026-08-31). A tool that must run a raw command takes `EngineOp::BoundedCommand`, \
             which since dbgscope's watchdog stopped polling a sleep costs nothing until the \
             bound is actually reached."
        );
    }

    // ---- the instructions a client is served ---------------------------

    /// The instructions for one surface, without a `Sessions` to build a whole server from.
    fn instructions_for(spec: &str) -> String {
        let surface = crate::toolset::Toolset::parse(spec)
            .unwrap_or_else(|e| panic!("`{spec}` should be a valid spec: {e}"));
        let mut text = String::from(BASE_INSTRUCTIONS);
        for (names, fragment) in GROUP_INSTRUCTIONS {
            if names.iter().all(|tool| surface.includes(tool)) {
                text.push(' ');
                text.push_str(fragment);
            }
        }
        text
    }

    /// The third rule above, both ways round: a quoted name is a name, and the words around it are
    /// not. Pinned here because the three walks that read [`names_tool`] can only report what it
    /// detects, so a hole in it is invisible in all three.
    #[test]
    fn a_tool_named_in_double_quotes_is_named() {
        assert!(names_tool(r#"Call "execute" instead."#, "execute"));
        assert!(names_tool(
            r#"The handle "wait_for_stop" returns."#,
            "wait_for_stop"
        ));
        // An English word that happens to be a tool's name, unquoted and outside a code span, is
        // still not a reference — the reason plain containment cannot be the rule.
        assert!(!names_tool(
            "frames are attributed to modules on the way out",
            "modules"
        ));
        assert!(!names_tool("a stuck session does not let go", "go"));
    }

    /// **The property this whole split exists for**: whatever a client is served, its instructions
    /// never name a tool it cannot call.
    ///
    /// The first version of the split asked whether a *group* was served at all, which passes for
    /// every spec here except the last two — a spec may name a single tool, and the inspect
    /// sentence names `modules`, `dx` and `execute` together.
    #[test]
    fn instructions_never_name_a_tool_the_client_cannot_call() {
        for spec in [
            "all",
            "crash",
            "session,inspect,crash",
            "session",
            "registers",
            "crash,modules",
            "ttd",
            "ioctl,batch",
        ] {
            let surface = crate::toolset::Toolset::parse(spec).expect("a valid spec");
            let text = instructions_for(spec);
            for tool in crate::toolset::Toolset::every_tool() {
                if surface.includes(tool) {
                    continue;
                }
                assert!(
                    !names_tool(&text, tool),
                    "`--tools {spec}` is not served `{tool}` and its instructions name it:\n{text}"
                );
            }
        }
    }

    /// The tools beside each fragment are what it actually says, so the two cannot drift: a name
    /// added to the prose and not to the list is a leak the check above would never see.
    #[test]
    fn every_fragment_declares_the_tools_it_names() {
        for (names, fragment) in GROUP_INSTRUCTIONS {
            for tool in crate::toolset::Toolset::every_tool() {
                let declared = names.contains(&tool);
                let said = names_tool(fragment, tool);
                assert_eq!(
                    declared,
                    said,
                    "`{tool}` is {} in the fragment and {} beside it:\n{fragment}",
                    if said { "named" } else { "absent" },
                    if declared { "declared" } else { "not declared" },
                );
            }
        }
    }

    /// A fragment naming a tool this server does not have would be advertising nothing.
    #[test]
    fn every_fragment_names_real_tools() {
        for (names, _) in GROUP_INSTRUCTIONS {
            for tool in *names {
                assert!(
                    crate::toolset::Toolset::exists(tool),
                    "`{tool}` is named in the instructions and is not a tool this server has"
                );
            }
        }
    }

    // ---- the pointers a client is served in a result -------------------

    /// The opener's report for one surface, as [`WindbgServer::opened`] would build it.
    fn report_for(spec: &str, summary: &structured::TargetSummary) -> String {
        let surface = crate::toolset::Toolset::parse(spec)
            .unwrap_or_else(|e| panic!("`{spec}` should be a valid spec: {e}"));
        WindbgServer::new(Sessions::new(Duration::from_secs(1)))
            .with_tools(surface, crate::toolset::Chosen::ForTheRun)
            .annotated_report("Windows 10 Kernel Version 26100 MP".to_string(), summary)
    }

    /// A summary carrying both things the notes point at.
    fn summary_with_everything() -> structured::TargetSummary {
        structured::TargetSummary {
            modules_loaded: Some(233),
            bug_check: Some(crate::triage::bug_check_info(&dbgscope::dbgeng::BugCheck {
                code: 0x9f,
                parameters: [3, 0xffffe284ffe59060, 0, 0],
            })),
            ..Default::default()
        }
    }

    /// The defect this table exists for: an opener's *result* naming a tool the caller will be
    /// refused. It is the third channel, after item 40's `instructions` and item 41's
    /// descriptions, and it was the one the eval's own models were reading `modules` out of —
    /// the sentence arrived with `filter` spelled out, on an eleven-tool surface.
    ///
    /// Asserted on `crash` rather than on a single tool, because that is the surface the bench
    /// serves and the one the leak was measured on. `crash_triage` is *in* it, so the two notes
    /// answer differently on the same report — which is the property a per-note rule has and a
    /// per-result one does not.
    #[test]
    fn no_opener_report_names_a_tool_the_client_cannot_call() {
        let summary = summary_with_everything();

        let narrow = report_for("crash", &summary);
        assert!(
            !narrow.contains("`modules`"),
            "`modules` is `inspect`; a `crash` client is refused it: {narrow}"
        );
        assert!(
            !narrow.contains("filter"),
            "the argument travelled with the name, which is what made it usable: {narrow}"
        );
        assert!(
            narrow.contains("`crash_triage`"),
            "and the pointer it *can* act on still ships: {narrow}"
        );

        let session_only = report_for("session", &summary);
        assert!(
            !session_only.contains("crash_triage") && !session_only.contains("modules"),
            "neither is served here: {session_only}"
        );
        assert!(
            session_only.contains("Windows 10 Kernel Version 26100 MP"),
            "the report itself is not what the notes gate: {session_only}"
        );

        let full = report_for("all", &summary);
        assert!(
            full.contains("`modules`") && full.contains("`crash_triage`"),
            "a full surface loses nothing: {full}"
        );
    }

    /// The same rule on the two refusals that point across the kernel/user boundary.
    ///
    /// **The user-mode one used to point where its caller could not go.** It named `backtrace` and
    /// `execute`, both `inspect`, while `crash_triage` is `crash` — so the surface most likely to
    /// hit the refusal was the one guaranteed to get no pointer with it. It now names
    /// `exception_triage`, which is in `crash` beside the tool being refused, so the narrowest
    /// surface that can reach the message can also act on it. Asserted rather than remarked on:
    /// `narrow` is the case that used to come back bare.
    #[test]
    fn a_user_mode_refusal_points_only_where_the_client_can_go() {
        let refusal = |spec: &str| {
            let surface = crate::toolset::Toolset::parse(spec)
                .unwrap_or_else(|e| panic!("`{spec}` should be a valid spec: {e}"));
            WindbgServer::new(Sessions::new(Duration::from_secs(1)))
                .with_tools(surface, crate::toolset::Chosen::ForTheRun)
                .triage_refusal(structured::USER_MODE_NO_BUG_CHECK.to_string())
        };

        let narrow = refusal("crash");
        assert!(
            narrow.contains("no bug check"),
            "the fact is the answer and is served on every surface: {narrow}"
        );
        assert!(
            narrow.contains("`exception_triage`"),
            "the tool that answers this is in the same group as the one being refused, so the              pointer ships here too: {narrow}"
        );

        let full = refusal("all");
        assert!(
            full.contains("`exception_triage`"),
            "a full surface keeps the pointer: {full}"
        );

        // The single-tool surface is the one that must not carry it: `crash_triage` alone can be
        // refused and cannot call what the pointer names.
        let alone = refusal("crash_triage");
        assert!(
            alone.contains("no bug check") && !alone.contains("`exception_triage`"),
            "a client served only `crash_triage` was told to call a tool it does not have: {alone}"
        );

        // Anything else passes through untouched — this is an equality against one constant, not
        // a rewrite of every debugger error.
        let untouched = WindbgServer::new(Sessions::new(Duration::from_secs(1)))
            .triage_refusal("no such symbol".to_string());
        assert_eq!(untouched, "no such symbol");
    }

    /// And the mirror, for a kernel session asked for a user-mode fault.
    #[test]
    fn a_kernel_refusal_points_only_where_the_client_can_go() {
        let refusal = |spec: &str| {
            let surface = crate::toolset::Toolset::parse(spec)
                .unwrap_or_else(|e| panic!("`{spec}` should be a valid spec: {e}"));
            WindbgServer::new(Sessions::new(Duration::from_secs(1)))
                .with_tools(surface, crate::toolset::Chosen::ForTheRun)
                .exception_refusal(structured::KERNEL_MODE_NO_EXCEPTION.to_string())
        };

        assert!(
            refusal("crash").contains("`crash_triage`"),
            "the pointer ships where the tool it names is served"
        );
        let alone = refusal("exception_triage");
        assert!(
            alone.contains("bug check") && !alone.contains("`crash_triage`"),
            "a client served only `exception_triage` was told to call a tool it does not have:              {alone}"
        );
        let untouched = WindbgServer::new(Sessions::new(Duration::from_secs(1)))
            .exception_refusal("no such symbol".to_string());
        assert_eq!(untouched, "no such symbol");
    }

    /// A pointer to something this target does not have is noise on every surface.
    #[test]
    fn a_note_needs_the_thing_it_points_at() {
        let bare = report_for("all", &structured::TargetSummary::default());
        assert!(
            !bare.contains("crash_triage") && !bare.contains("modules"),
            "no bug check and no module count, so neither sentence has a subject: {bare}"
        );
    }

    // ---- the descriptions a client is served ---------------------------

    /// Every description this surface serves, exactly as `tools/list` carries it.
    ///
    /// Through the real `router()` rather than a re-assembly beside it — the notes are appended
    /// there, and a test that appended them itself would pass whatever `router()` did.
    fn descriptions_for(spec: &str) -> Vec<(String, String)> {
        let surface = crate::toolset::Toolset::parse(spec)
            .unwrap_or_else(|e| panic!("`{spec}` should be a valid spec: {e}"));
        WindbgServer::new(Sessions::new(Duration::from_secs(1)))
            .with_tools(surface, crate::toolset::Chosen::ForTheRun)
            .router()
            .list_all()
            .into_iter()
            .map(|tool| {
                (
                    tool.name.to_string(),
                    tool.description.unwrap_or_default().to_string(),
                )
            })
            .collect()
    }

    /// **The same property as the instructions, on the prose that is bigger.** Whatever a client
    /// is served, no description it reads names a tool it cannot call.
    ///
    /// Walked over the *tightest* surface each tool can be served on — `--tools <that tool>`,
    /// which is `session` plus it — and that is the whole invariant rather than a sample of it. A
    /// note ships only when every tool it names is served, so all a wider surface can add is a
    /// sentence already cleared by its own list; what a narrow one exposes is whatever was left
    /// behind in the doc comment, and the single-tool spec is where the doc comment stands barest.
    #[test]
    fn no_description_names_a_tool_the_client_cannot_call() {
        for spec in crate::toolset::Toolset::every_tool() {
            let surface = crate::toolset::Toolset::parse(spec).expect("a tool name is a spec");
            for (name, description) in descriptions_for(spec) {
                for tool in crate::toolset::Toolset::every_tool() {
                    if surface.includes(tool) {
                        continue;
                    }
                    assert!(
                        !names_tool(&description, tool),
                        "`--tools {spec}` is not served `{tool}` and `{name}`'s description \
                         names it:\n{description}"
                    );
                }
            }
        }
    }

    /// Every string a client **reads** in one surface's input schemas.
    ///
    /// Through the real `router()` for [`descriptions_for`]'s reason, and read back out of
    /// `input_schema` rather than off the argument structs — **because the two are not the same
    /// set, and the difference is not guessable from the source.** `schemars` 1.2.2 holds back no
    /// summary line, so a doc comment that is attached arrives whole, rationale paragraphs and
    /// all; but a `#[serde(flatten)]`'d type's own comment is not attached at all. Measured on
    /// `debug_batch` (2026-10-05): the strings its schema carries include every one of
    /// [`crate::batch::StepAction`]'s *variant* docs and [`crate::batch::Check`]'s own, and not
    /// one word of `StepAction`'s, which is flattened into `BatchStep`. A test reading the file
    /// would have audited four paragraphs no client is served and missed nothing that is.
    fn input_schemas_for(spec: &str) -> Vec<(String, Vec<String>)> {
        /// The `description` prose, told apart from the **names** of fields and types the way
        /// `mcp_smoke::output_schemas_carry_constraints_not_prose` tells them apart: inside
        /// `properties` or `$defs` the keys are names, so a field called `description` there is a
        /// name in that position rather than documentation.
        fn walk(node: &serde_json::Value, names_not_keywords: bool, prose: &mut Vec<String>) {
            const NAME_MAPS: &[&str] = &["properties", "patternProperties", "$defs", "definitions"];
            let serde_json::Value::Object(members) = node else {
                if let serde_json::Value::Array(items) = node {
                    for item in items {
                        walk(item, false, prose);
                    }
                }
                return;
            };
            for (key, value) in members {
                let keyword = !names_not_keywords;
                if let (true, "description", serde_json::Value::String(text)) =
                    (keyword, key.as_str(), value)
                {
                    prose.push(text.clone());
                }
                walk(value, keyword && NAME_MAPS.contains(&key.as_str()), prose);
            }
        }

        let surface = crate::toolset::Toolset::parse(spec)
            .unwrap_or_else(|e| panic!("`{spec}` should be a valid spec: {e}"));
        WindbgServer::new(Sessions::new(Duration::from_secs(1)))
            .with_tools(surface, crate::toolset::Chosen::ForTheRun)
            .router()
            .list_all()
            .into_iter()
            .map(|tool| {
                let mut prose = Vec::new();
                walk(
                    &serde_json::Value::Object(tool.input_schema.as_ref().clone()),
                    false,
                    &mut prose,
                );
                (tool.name.to_string(), prose)
            })
            .collect()
    }

    /// **The same property again, on the channel the two tests above do not reach** — an
    /// argument's doc comment, which lands in the tool's `inputSchema` and not in its description
    /// (`FOLLOWUPS.md` item 52).
    ///
    /// It is model-visible on exactly the same terms as the description: `docs/token-budget.md`
    /// counts it inside `modelVisible` and `tool_budget.json` gives it a column. So a
    /// `--tools run_to_address` client read "Typically a block from `reachable_from_dispatch`" —
    /// a pointer to a tool it is refused, on the one channel
    /// [`no_description_names_a_tool_the_client_cannot_call`] never looked at.
    ///
    /// **Eleven sentence/tool pairs were leaking across seven tools, not the one the item
    /// recorded** (measured 2026-10-05, and the item said "at least one"), which is why this
    /// reports every leak it finds rather than stopping at the first: a one-at-a-time assertion
    /// costs a build per sentence, and what the walk is for is the whole set.
    ///
    /// **There is no third notes table, and that is the decision this closes.** `annotate`
    /// rewrites a description per surface and nothing rewrites a schema — so rather than build a
    /// second mechanism for the same job, an argument's prose names no tool but its own and the
    /// always-served openers, and a cross-reference goes in `TOOL_NOTES`, where the all-of rule
    /// already ships it only to the clients that can follow it.
    ///
    /// **And no exemption, which took two review rounds to arrive at.** `debug_batch`'s step
    /// vocabulary is spelled with four of the tool table's own words — `read_memory`,
    /// `pool_chunk`, `pool_find_tag`, `pool_census` — and `set_breakpoint` declares the *value*
    /// `execute`, which is a [`structured::WatchAccess`]; so the walk first exempted a name the
    /// served schema **declares**, then exempted only the occurrences written as JSON values.
    /// Review on [#456](https://github.com/glslang/windbg-mcp/pull/456) escaped both, correctly
    /// and twice, and the second escape was a one-line variation on the first. What the mechanism
    /// bought, measured before it went: **one description** — `debug_batch`'s `steps` — and four
    /// names in it. So the prose gave them up and the schema kept them, in the `op` `const` of
    /// each variant, which is the channel a client validates against rather than reads past. The
    /// invariant is now the same sentence as its two siblings, and there is nothing left to decide
    /// what counts as a value.
    ///
    /// Which way each of the eleven went
    /// was not a free choice either. Four were pointers at *what to call next* and became notes,
    /// one of them by extending the note already on that tool. Two were in `TOOL_NOTES` already,
    /// the leaking sentence being a second copy of what the note says — `run_to_address`'s
    /// "typically a block from `reachable_from_dispatch`" and `crash_triage`'s "the same one
    /// `backtrace` would print". And five were `debug_batch` prose pointing out of the batch when
    /// its own step is the thing: four calling a step "the `X` tool", and one offering `go` for
    /// what a `resume` step does.
    #[test]
    fn no_input_schema_names_a_tool_the_client_cannot_call() {
        let mut leaks: Vec<String> = Vec::new();
        for spec in crate::toolset::Toolset::every_tool() {
            let surface = crate::toolset::Toolset::parse(spec).expect("a tool name is a spec");
            for (name, prose) in input_schemas_for(spec) {
                for tool in crate::toolset::Toolset::every_tool() {
                    if surface.includes(tool) {
                        continue;
                    }
                    for text in prose.iter().filter(|text| names_tool(text, tool)) {
                        leaks.push(format!(
                            "`--tools {spec}` is not served `{tool}`, and `{name}`'s input \
                             schema names it:\n    {text}"
                        ));
                    }
                }
            }
        }
        assert!(
            leaks.is_empty(),
            "{} input-schema cross-reference(s) ship to a client that cannot follow them. Move \
             each into `TOOL_NOTES`, which appends per surface, or reword it:\n\n{}",
            leaks.len(),
            leaks.join("\n\n"),
        );
    }

    /// And the other direction, which is the half worth having: the client that *can* act on a
    /// pointer still reads it. On the whole surface every note is back in the description it came
    /// out of — deleting the cross-references outright would pass the test above and fail this
    /// one.
    #[test]
    fn the_whole_surface_reads_every_note() {
        let served: std::collections::HashMap<String, String> =
            descriptions_for(crate::toolset::ALL).into_iter().collect();
        for ToolNote { tool, note, .. } in TOOL_NOTES {
            let description = served
                .get(*tool)
                .unwrap_or_else(|| panic!("`{tool}` has a note and is not served at all"));
            assert!(
                description.contains(*note),
                "`{tool}`'s note did not reach the surface that has every tool it names:\n{note}"
            );
        }
    }

    /// The tools beside each note are exactly what it says, so the two cannot drift. This is what
    /// makes the walk above an invariant rather than a spot check: a name added to a note and left
    /// out of its list would ship to a client that has neither, and only the surface that happens
    /// to be walked would notice.
    #[test]
    fn every_note_declares_the_tools_it_names() {
        for ToolNote { tool, names, note } in TOOL_NOTES {
            for named in crate::toolset::Toolset::every_tool() {
                let declared = names.contains(&named);
                let said = names_tool(note, named);
                assert_eq!(
                    declared,
                    said,
                    "`{named}` is {} in `{tool}`'s note and {} beside it:\n{note}",
                    if said { "named" } else { "absent" },
                    if declared { "declared" } else { "not declared" },
                );
            }
        }
    }

    /// A note attached to, or naming, a tool this server does not have would never be seen — and
    /// a misspelled owner is the quiet half, since `annotate` skips a note it cannot place.
    #[test]
    fn every_note_names_real_tools() {
        for ToolNote { tool, names, .. } in TOOL_NOTES {
            assert!(
                crate::toolset::Toolset::exists(tool),
                "`{tool}` carries a note and is not a tool this server has"
            );
            for named in *names {
                assert!(
                    crate::toolset::Toolset::exists(named),
                    "`{named}` is named in `{tool}`'s note and is not a tool this server has"
                );
            }
        }
    }

    // ---- MCP protocol surface ------------------------------------------

    /// `tools/list` must not reorder between calls: clients cache the list, and a
    /// shuffled order also costs LLM prompt-cache hits. The SDK's router sorts by name
    /// today — this pins that so an SDK bump can't silently regress it.
    #[test]
    fn tool_list_is_deterministically_ordered() {
        let names: Vec<String> = WindbgServer::tool_router()
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();

        let mut expected = names.clone();
        expected.sort();
        assert_eq!(
            names, expected,
            "tools/list must be in a stable, sorted order"
        );

        // Guard against the list silently becoming empty if the macro wiring changes.
        assert!(names.contains(&"open_dump".to_string()));
    }

    /// Behaviour hints let a client tell "read a register" apart from "run arbitrary
    /// debugger commands" before prompting the user.
    #[test]
    fn every_tool_declares_annotations() {
        for tool in WindbgServer::tool_router().list_all() {
            let ann = tool
                .annotations
                .unwrap_or_else(|| panic!("tool `{}` declares no annotations", tool.name));
            assert!(
                ann.title.is_some(),
                "tool `{}` has no annotation title",
                tool.name
            );
        }
    }

    /// The tools that mutate a live target must not claim to be read-only, and the
    /// pure/inspection tools must not be flagged destructive.
    #[test]
    fn annotations_match_tool_behaviour() {
        let tools = WindbgServer::tool_router().list_all();
        let ann = |name: &str| {
            tools
                .iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("no tool `{name}`"))
                .annotations
                .clone()
                .unwrap()
        };

        for name in [
            "execute",
            "launch",
            "record_trace",
            "end_session",
            "go",
            "debug_batch",
            "write_register",
            "write_memory",
            "set_breakpoint_enabled",
            "set_event_filter",
            "open_sk_kd",
            "open_sk_debugger",
        ] {
            assert_eq!(
                ann(name).read_only_hint,
                Some(false),
                "`{name}` changes the target and must not be marked read-only"
            );
            assert_eq!(ann(name).destructive_hint, Some(true), "`{name}`");
        }

        for name in [
            "read_memory",
            "event_filters",
            "walk_memory",
            "current_location",
            "evaluate",
            "symbols",
            "inspect_type",
            "locals",
            "backtrace",
            "stack_lineage",
            "disassemble",
            "modules",
            "decode_ioctl",
        ] {
            assert_eq!(
                ann(name).read_only_hint,
                Some(true),
                "`{name}` only inspects and should be marked read-only"
            );
        }

        assert_eq!(ann("set_source_path").read_only_hint, Some(false));
        assert_eq!(ann("set_source_path").destructive_hint, Some(false));
    }

    /// Only a tool that structurally cannot reach the network may say so. Everything that
    /// touches a target can trigger a PDB download, and over KDNET the target itself is
    /// remote — leaving the ones that never reach the engine at all.
    ///
    /// `sk_modules` is the fourth, and its two siblings are deliberately **not**: a Secure Kernel
    /// session's module list was walked at the open and is rendered from the value it produced,
    /// where `sk_read_memory` and `sk_symbol` both ask the engine for a name — and an engine asked
    /// for a name is an engine that may go and fetch a PDB.
    #[test]
    fn only_the_tools_that_cannot_reach_the_network_are_closed_world() {
        let closed: Vec<String> = WindbgServer::tool_router()
            .list_all()
            .into_iter()
            .filter(|t| {
                t.annotations
                    .as_ref()
                    .is_some_and(|a| a.open_world_hint == Some(false))
            })
            .map(|t| t.name.to_string())
            .collect();

        assert_eq!(
            closed,
            [
                "decode_error_reporting",
                "decode_ioctl",
                "server_log",
                "session_status",
                "sk_modules"
            ]
        );
    }

    /// Session-scoped tools take a handle; the two that are genuinely session-independent
    /// must not, or callers would think they were scoped when they are not.
    #[test]
    fn session_scoped_tools_accept_a_session_id() {
        let tools = WindbgServer::tool_router().list_all();
        let takes_session = |name: &str| {
            let tool = tools.iter().find(|t| t.name == name).unwrap();
            tool.input_schema
                .get("properties")
                .and_then(|p| p.get("session_id"))
                .is_some()
        };

        for name in [
            "read_memory",
            "write_memory",
            "write_register",
            "set_breakpoint_enabled",
            "event_filters",
            "set_event_filter",
            "execute",
            "go",
            "end_session",
            "modules",
            "debug_batch",
            "current_location",
            "evaluate",
            "symbols",
            "inspect_type",
            "locals",
            "set_source_path",
            // These two take one to ask *about*, not to be checked against.
            "session_status",
            "server_log",
        ] {
            assert!(takes_session(name), "`{name}` should accept session_id");
        }
        for name in ["decode_ioctl", "record_trace", "open_dump"] {
            assert!(
                !takes_session(name),
                "`{name}` should not accept session_id"
            );
        }

        // `session_status` must never *require* one: its whole purpose is answering for a
        // caller who did not receive a handle, and requiring the thing you are asking for
        // would defeat that.
        let required = tools
            .iter()
            .find(|t| t.name == "session_status")
            .unwrap()
            .input_schema
            .get("required")
            .cloned();
        let requires_nothing = required
            .as_ref()
            .is_none_or(|r| r.as_array().is_none_or(|r| r.is_empty()));
        assert!(
            requires_nothing,
            "`session_status` must not require any argument, got {required:?}"
        );
    }

    /// The skills extension on the wire, for the three servers that answer it differently: the
    /// default surface (served `windbg-debugging`), a narrowed one (served nothing), and the
    /// plugin's `--no-skills`. Over a real duplex with hand-written `2026-07-28` JSON-RPC, because
    /// two of the claims are about rmcp's dispatch rather than this crate's functions — that a
    /// server which did not declare the extension answers `skills/list` with `-32601`, and that
    /// what `list_skills` returns passes the SDK's own validation of an entry on its way out.
    #[tokio::test]
    async fn skills_are_served_per_surface_on_the_wire() {
        use std::time::Duration;

        use rmcp::ServiceExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        const STEP: Duration = Duration::from_secs(30);

        /// Sends each request in turn and returns each answer, `result` or `error`.
        async fn exchange(
            server: WindbgServer,
            requests: &[(&str, serde_json::Value)],
        ) -> Vec<serde_json::Value> {
            let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
            let (client_rx, mut client_tx) = tokio::io::split(client_io);
            let mut client_rx = tokio::io::BufReader::new(client_rx);
            let serving = tokio::spawn(server.serve(server_io));
            let mut answers = Vec::new();
            for (id, (method, params)) in requests.iter().enumerate() {
                let mut params = params.clone();
                params["_meta"] = serde_json::json!({
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                });
                let request = serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "method": method, "params": params,
                });
                client_tx
                    .write_all(format!("{request}\n").as_bytes())
                    .await
                    .expect("write a request");
                let mut line = String::new();
                tokio::time::timeout(STEP, client_rx.read_line(&mut line))
                    .await
                    .unwrap_or_else(|_| panic!("{method} should be answered"))
                    .expect("read an answer");
                let answer: serde_json::Value =
                    serde_json::from_str(&line).unwrap_or_else(|e| panic!("{method}: {e}: {line}"));
                assert_eq!(answer["id"], id, "{method} answered out of order: {line}");
                answers.push(answer);
            }
            drop(client_tx);
            serving.abort();
            answers
        }

        let skill = "skill://windbg-debugging/SKILL.md";
        let calls = [
            ("server/discover", serde_json::json!({})),
            ("skills/list", serde_json::json!({})),
            ("skills/get", serde_json::json!({ "uri": skill })),
            ("resources/list", serde_json::json!({})),
            ("resources/read", serde_json::json!({ "uri": skill })),
            (
                "resources/read",
                serde_json::json!({ "uri": "skill://windbg-debugging/ttd.md" }),
            ),
            (
                "skills/get",
                serde_json::json!({ "uri": "skill://windbg-secure-kernel/SKILL.md" }),
            ),
        ];

        // The default surface: declared, listed, gettable, readable — and the Secure Kernel
        // playbook, whose tools this surface does not have, refused by name.
        let answers = exchange(WindbgServer::new(Sessions::new(STEP)), &calls).await;
        let capabilities = &answers[0]["result"]["capabilities"];
        assert_eq!(
            capabilities["extensions"]["io.modelcontextprotocol/skills"],
            serde_json::json!({}),
            "declared without directoryRead: {capabilities}"
        );
        assert!(
            !capabilities["resources"].is_null(),
            "skills ride on resources: {capabilities}"
        );
        let listed = &answers[1]["result"];
        assert_eq!(
            listed["skills"].as_array().map(Vec::len),
            Some(1),
            "{listed}"
        );
        assert_eq!(listed["skills"][0]["uri"], skill);
        assert_eq!(
            listed["skills"][0]["frontmatter"]["name"],
            "windbg-debugging"
        );
        assert_eq!(
            listed["cacheScope"], "private",
            "a listing is per client: {listed}"
        );
        let manifest = listed["skills"][0]["resources"]
            .as_array()
            .expect("a full manifest");
        assert!(
            manifest.iter().all(|file| file["digest"]
                .as_str()
                .is_some_and(|d| d.starts_with("sha256:"))),
            "every file carries a digest: {listed}"
        );
        assert_eq!(
            answers[2]["result"]["skill"], listed["skills"][0],
            "get agrees with list"
        );
        assert_eq!(answers[3]["result"]["resources"][0]["uri"], skill);
        let read = &answers[4]["result"]["contents"][0];
        assert_eq!(read["mimeType"], "text/markdown");
        assert!(
            read["text"]
                .as_str()
                .is_some_and(|t| t.starts_with("---\nname: windbg-debugging")),
            "{read}"
        );
        assert!(
            answers[5]["result"]["contents"][0]["text"].is_string(),
            "{}",
            answers[5]
        );
        assert_eq!(answers[6]["error"]["code"], -32602, "{}", answers[6]);

        // A surface served no skill is the server it was before skills existed: no extension, no
        // resources, and the methods unimplemented rather than empty.
        let narrowed = WindbgServer::new(Sessions::new(STEP)).with_tools(
            crate::toolset::Toolset::parse("crash").expect("a valid spec"),
            crate::toolset::Chosen::ForTheRun,
        );
        for (server, what) in [
            (narrowed, "`--tools crash`"),
            (
                WindbgServer::new(Sessions::new(STEP)).without_skills(),
                "`--no-skills`",
            ),
        ] {
            // Through `resources/read` of a file the default surface reads, so the read's own
            // off-switch is exercised and not only the listings'.
            let answers = exchange(server, &calls[..5]).await;
            let capabilities = &answers[0]["result"]["capabilities"];
            assert!(
                capabilities["extensions"].is_null(),
                "{what}: {capabilities}"
            );
            assert!(
                capabilities["resources"].is_null(),
                "{what}: {capabilities}"
            );
            assert!(!capabilities["tools"].is_null(), "{what}: {capabilities}");
            for answer in &answers[1..] {
                assert_eq!(answer["error"]["code"], -32601, "{what}: {answer}");
            }
        }
    }

    /// A `2026-07-28` client may skip the handshake entirely: it opens the connection with
    /// `server/discover` and then simply sends its requests, each carrying its own `_meta`.
    /// Nothing in this crate implements that path — it falls out of the SDK's defaults — which
    /// is exactly why it is worth pinning: an SDK bump could take it away silently, and the
    /// failure mode is a whole class of client that cannot connect at all rather than a tool
    /// that misbehaves.
    ///
    /// Driven over a real duplex with hand-written JSON-RPC, because the claim is about the
    /// bytes on the wire: calling `discover()` directly would prove only that the default
    /// method exists, not that `serve` accepts it as the *opening* message.
    ///
    /// **`serve` runs on a task of its own, and nothing here says which message it resolves
    /// on.** rmcp 3.5.1 (upstream #1248) made a discover a bootstrap probe: `serve` answers it
    /// before any lifecycle exists and resolves only on the first ordinary metadata-bearing
    /// request, where 3.5.0 resolved on the discover itself. The first version of this test
    /// awaited `serve` before reading the discover answer, so that bump failed it after thirty
    /// seconds with nothing wrong on the wire — it had pinned the SDK's choice rather than the
    /// client's need. What the client needs is that both of its messages are answered and that
    /// it ends up served, so that is what is asserted, and the join on `serve` comes last.
    #[tokio::test]
    async fn discover_opens_a_session_without_initialize() {
        use std::time::Duration;

        use rmcp::ServiceExt;
        use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt};

        // Generous enough that a loaded CI runner never trips it, bounded so a regression
        // fails this test instead of hanging the suite.
        const STEP: Duration = Duration::from_secs(30);

        /// The next line the server wrote, which has to answer request `id` and not be a
        /// JSON-RPC error. Returned with the raw line, for the assertion messages.
        async fn answer<R: AsyncBufRead + Unpin>(
            rx: &mut R,
            what: &str,
            id: u64,
        ) -> (String, serde_json::Value) {
            let mut line = String::new();
            tokio::time::timeout(STEP, rx.read_line(&mut line))
                .await
                .unwrap_or_else(|_| panic!("the {what} response should arrive"))
                .unwrap_or_else(|e| panic!("read the {what} response: {e}"));
            // A `tools/list` answer is hundreds of kilobytes, so a mismatch shows its head.
            let head: String = line.chars().take(300).collect();
            let response: serde_json::Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("malformed {what} response {head:?}: {e}"));
            assert_eq!(
                response["id"], id,
                "the line read must be the answer to {what}: {head}"
            );
            assert_eq!(
                response["error"],
                serde_json::Value::Null,
                "{what} must not be answered with a JSON-RPC error: {line}"
            );
            (line, response)
        }

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        // One buffered reader for the whole exchange and a writer beside it: a `BufReader`
        // over the unsplit stream would have to be dropped before the second request could be
        // written, taking whatever it had read ahead with it.
        let (client_rx, mut client_tx) = tokio::io::split(client_io);
        let mut client_rx = tokio::io::BufReader::new(client_rx);

        // Per-request metadata is what replaces the handshake, so every request of this
        // client's has to carry the two keys 2026-07-28 makes mandatory; without them the SDK
        // is entitled to reject the request and demand `initialize`.
        let request = |id: u64, method: &str| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    }
                }
            })
        };

        // Buffered before the server starts, so the opening message is already waiting when
        // `serve` reads.
        let discover = request(1, "server/discover");
        client_tx
            .write_all(format!("{discover}\n").as_bytes())
            .await
            .expect("write the discover request");

        // No session is ever opened, so no engine worker is spawned — discover is answered
        // from `get_info` alone, which is what lets this run on a machine with no debugger.
        let serving = tokio::spawn(WindbgServer::new(Sessions::new(STEP)).serve(server_io));

        let (line, response) = answer(&mut client_rx, "discover", 1).await;
        let result = &response["result"];

        // SEP-2322: 2026-07-28 requires the discriminator, and a client that parses results
        // by it cannot read a response that omits it.
        assert_eq!(result["resultType"], "complete");

        // The point of the whole exercise: the revision that permits this opener is one the
        // server actually offers, alongside the handshake era it still serves.
        let versions = result["supportedVersions"]
            .as_array()
            .unwrap_or_else(|| panic!("discover must advertise supportedVersions: {line}"));
        for expected in ["2026-07-28", "2025-11-25"] {
            assert!(
                versions.iter().any(|v| v == expected),
                "discover must advertise `{expected}`, got {versions:?}"
            );
        }

        // A discover-first client learns the server only from this one response, so the tool
        // capability and the usage instructions have to reach it here — not only via
        // `initialize`, which such a client never sends.
        assert!(
            !result["capabilities"]["tools"].is_null(),
            "discover must advertise the tools capability: {line}"
        );
        let instructions = result["instructions"]
            .as_str()
            .unwrap_or_else(|| panic!("discover must carry the server instructions: {line}"));
        assert!(
            instructions.contains("WinDbg"),
            "instructions should be this server's, got {instructions:?}"
        );

        // The server has to introduce itself as itself. Left to the macro's default this reads
        // `rmcp` at the SDK's version, because `Implementation::from_build_env()` resolves its
        // `env!`s inside rmcp — so this asserts the `name` on `#[tool_handler]` is still there.
        let server_info = &result["_meta"]["io.modelcontextprotocol/serverInfo"];
        assert_eq!(
            server_info["name"], "windbg-mcp",
            "the server must not report the SDK's identity as its own: {line}"
        );
        // **Starts with** the crate version rather than equalling it: `build.rs` appends the git
        // revision as semver build metadata, so an equality here would fail on every build that
        // has a `.git` beside it and pass only on the tarball case nobody runs.
        let reported = server_info["version"].as_str().unwrap_or_default();
        assert!(
            reported.starts_with(env!("CARGO_PKG_VERSION")),
            "the reported version must track this crate, not the SDK: {line}"
        );
        assert_eq!(
            reported,
            crate::BUILD_VERSION,
            "the reported version must be the one this build stamped: {line}"
        );

        // Then the request that makes this a session rather than a probe. A discover-first
        // client has no `initialize` to send, so its first ordinary request arrives with the
        // same `_meta` and nothing else, and has to be served rather than refused for want of
        // a handshake — the tools are what it came for, and discover only *advertised* them.
        let list = request(2, "tools/list");
        client_tx
            .write_all(format!("{list}\n").as_bytes())
            .await
            .expect("write the tools/list request");
        let (line, response) = answer(&mut client_rx, "tools/list", 2).await;
        let head: String = line.chars().take(300).collect();
        let tools = response["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("tools/list must carry a tools array: {head}"));
        // `session_status` is in every surface this server serves, so it is the one name that
        // says these are this server's tools and not an SDK placeholder.
        assert!(
            tools.iter().any(|t| t["name"] == "session_status"),
            "a discover-first client must be served this server's tools, got {} of them: {head}",
            tools.len()
        );

        // And by now `serve` has resolved: the client is a session, whichever of its two
        // messages the SDK opened it on. Joined last and bounded, so a `serve` that waits for
        // an `initialize` this client will never send fails here rather than hanging the suite.
        let service = tokio::time::timeout(STEP, serving)
            .await
            .expect("serve must not block waiting for an `initialize` that never comes")
            .expect("the serve task must not panic")
            .expect("`server/discover` and a request must open a session on their own");
        service.cancel().await.expect("shut the service down");
    }

    // ---- What an asynchronous run says ---------------------------------
    //
    // The mechanism is `engine.rs`'s. What is checked here is the wording, because a model acts on
    // it and three of these sentences describe a *stop that is not a stop the target reached* —
    // read as one, the next move is wrong in a way nothing else in the answer corrects.

    fn stop(f: impl FnOnce(&mut structured::StopReport)) -> structured::StopReport {
        let mut report = structured::StopReport {
            command: "g".to_string(),
            stopped_at: Some("fffff800`0011c0de".to_string()),
            thread: Some(4242),
            processor: None,
            interrupted: false,
            timed_out: false,
            replay: None,
            target_gone: false,
            output: String::new(),
        };
        f(&mut report);
        report
    }

    /// The three endings that are not "it stopped where you were waiting for it to" each say so,
    /// and each says what to do next.
    #[test]
    fn a_stop_that_is_not_a_stop_the_target_reached_says_which_it_is() {
        let ordinary = describe_stop(&stop(|_| {}));
        assert!(
            ordinary.contains("stopped on its own"),
            "the ordinary ending must not be hedged: {ordinary}"
        );
        assert!(
            ordinary.contains("thread 4242"),
            "a position without its thread does not identify a stop: {ordinary}"
        );

        let asked = describe_stop(&stop(|r| r.interrupted = true));
        assert!(asked.contains("broken in on request"), "{asked}");
        assert!(
            asked.contains("not at a stop it reached"),
            "a break-in reports a real position that is not a stop, and a caller reading it as one \
             concludes the target goes there: {asked}"
        );

        let bound = describe_stop(&stop(|r| r.timed_out = true));
        assert!(bound.contains("reached its bound"), "{bound}");
        assert!(
            bound.contains("not at a stop it reached"),
            "the same hazard from the other cause: {bound}"
        );
        assert!(
            bound.contains("allow the next run longer"),
            "the answer to a bound is a longer one, and it is the only ending here with that \
             remedy: {bound}"
        );

        let gone = describe_stop(&stop(|r| {
            r.target_gone = true;
            r.stopped_at = None;
            r.thread = None;
        }));
        assert!(
            gone.contains("ending rather than a failure"),
            "running a program to completion is what a resume is for: {gone}"
        );
    }

    /// A replay cut short says where it was put — back where the run started, or, failing that,
    /// where TTD left it with a breakpoint possibly passed — instead of the "where it happened to
    /// be" that both other cut-short endings say, which on a replay is untrue (`FOLLOWUPS.md` item
    /// 125).
    #[test]
    fn a_replay_cut_short_says_where_it_was_put_rather_than_where_it_happened_to_be() {
        let rewound = describe_stop(&stop(|r| {
            r.timed_out = true;
            r.replay = Some(structured::ReplayLanding {
                rewound: true,
                position: Some("E:0".to_string()),
                started_at: None,
            });
        }));
        assert!(rewound.contains("reached its bound"), "{rewound}");
        assert!(
            rewound.contains("travelled back to where the run started (E:0)"),
            "{rewound}"
        );
        assert!(
            !rewound.contains("where it happened to be"),
            "a replay put back is where the run started, not where the break landed: {rewound}"
        );

        let stranded = describe_stop(&stop(|r| {
            r.interrupted = true;
            r.replay = Some(structured::ReplayLanding {
                rewound: false,
                position: Some("8E6:0".to_string()),
                started_at: Some("E:0".to_string()),
            });
        }));
        assert!(stranded.contains("broken in on request"), "{stranded}");
        assert!(
            stranded.contains("started (E:0) failed") && stranded.contains("TTD put it (8E6:0)"),
            "both positions, so a caller can travel back between them: {stranded}"
        );
        assert!(
            stranded.contains("passed without being hit"),
            "the hazard the travel back exists to prevent, said when it did not happen: {stranded}"
        );
    }

    /// On a kernel target the processor is part of the answer; on every other one there is none to
    /// report and the sentence must not invent one.
    #[test]
    fn a_kernel_stop_names_its_processor_and_a_user_mode_one_does_not() {
        let kernel = describe_stop(&stop(|r| r.processor = Some(3)));
        assert!(kernel.contains("processor 3"), "{kernel}");
        assert!(!describe_stop(&stop(|_| {})).contains("processor"));
    }

    /// A wait that ran out reads as a wait that ran out — not as a debugger that did not answer.
    ///
    /// The wording is the whole of it. A caller that reads this as a failure ends a session whose
    /// target is running perfectly well, which is the opposite of what the tool is for.
    #[test]
    fn a_wait_that_ran_out_does_not_read_as_a_failure() {
        let said = describe_stop_wait(&structured::StopWait {
            session_id: "sess-1".to_string(),
            execution: "exec-7".to_string(),
            running_for_ms: 12_000,
            stop: None,
            breaks_in_ms: Some(48_000),
        });
        assert!(said.contains("still running"), "{said}");
        assert!(
            said.contains("this wait ran out, not the run"),
            "the distinction is the tool: {said}"
        );
        assert!(
            said.contains("Nothing was cancelled"),
            "a caller has to know the run survived being waited on: {said}"
        );
        assert!(said.contains("wait again"), "and what to do next: {said}");
    }

    /// Starting a run says the session is now closed to reads, because being refused is otherwise
    /// the only way to find out.
    #[test]
    fn starting_a_run_says_the_session_is_closed_to_reads() {
        let said = describe_started(&structured::ExecutionStarted {
            session_id: "sess-1".to_string(),
            execution: "exec-7".to_string(),
            command: "g".to_string(),
            running: true,
            moved: true,
            breaks_in_ms: Some(60_000),
        });
        assert!(said.contains("exec-7"), "{said}");
        assert!(said.contains("are refused"), "{said}");
        assert!(said.contains("breaks it in after"), "{said}");

        // The uncommon answer: the command finished without the target ever moving, so there is
        // nothing to wait for and saying "the target is running" would be false.
        let never = describe_started(&structured::ExecutionStarted {
            session_id: "sess-1".to_string(),
            execution: "exec-8".to_string(),
            command: "g".to_string(),
            running: false,
            moved: false,
            breaks_in_ms: None,
        });
        assert!(
            never.contains("never started moving"),
            "a run that never moved the target must not be reported as one that did: {never}"
        );

        // And the other uncommon answer, which is the one a `g` onto a nearby breakpoint gives
        // routinely: the target moved and has already stopped. It must not be told it is running
        // — there is nothing to go and do — nor that it never moved, which would send a caller
        // looking for a fault that is not there.
        let done = describe_started(&structured::ExecutionStarted {
            session_id: "sess-1".to_string(),
            execution: "exec-9".to_string(),
            command: "g".to_string(),
            running: false,
            moved: true,
            breaks_in_ms: None,
        });
        assert!(
            done.contains("already stopped") && !done.contains("never started"),
            "a run that moved and stopped is neither still running nor one that never went: \
             {done}"
        );
    }

    /// Item 95's answer to its own objection — *"a role the server does not verify is a label
    /// that can disagree with the target it names"*. It is verified, against the fact the worker
    /// already derives from the engine's primary module, and a disagreement is said out loud.
    #[test]
    fn a_profiles_role_is_checked_against_what_the_attach_found() {
        let claiming = |role| structured::ProfileFacts {
            name: "lab-hv".to_string(),
            role: Some(role),
            guest: Some("lab".to_string()),
            note: None,
            ignored: Vec::new(),
        };
        let found = |kernel_target| structured::TargetSummary {
            kernel_target,
            ..Default::default()
        };

        let wrong = role_disagreement(
            Some(&claiming(structured::KernelTarget::Hypervisor)),
            &found(Some(structured::KernelTarget::Windows)),
        )
        .expect("a profile that names the wrong kind of kernel is worth saying out loud");
        assert!(wrong.contains("lab-hv"), "{wrong}");
        // Named as what each *is*, not as the word a profile spells it with: a hypervisor is not
        // a kernel, and a message calling it one is wrong about what it is correcting.
        assert!(wrong.contains("a hypervisor (`hv`)"), "{wrong}");
        assert!(wrong.contains("the Windows kernel (`nt`)"), "{wrong}");
        // Aimed at the configuration rather than at the target: by the time there is anything to
        // compare, the session is open and the target is whatever it is.
        assert!(wrong.contains("`role`"), "{wrong}");

        assert!(
            role_disagreement(
                Some(&claiming(structured::KernelTarget::Windows)),
                &found(Some(structured::KernelTarget::Windows)),
            )
            .is_none(),
            "a profile that is right about its target has nothing to report"
        );

        // **Unknown is not disagreement.** A freshly attached kernel can have nothing but `nt` in
        // the engine's inventory yet, and an inventory this could not read leaves the field
        // absent — so reporting one here would turn "this server could not tell" into "your
        // configuration is wrong", which is this item's own failure mode aimed at the operator.
        assert!(
            role_disagreement(
                Some(&claiming(structured::KernelTarget::Hypervisor)),
                &found(None)
            )
            .is_none()
        );
        // A raw `connection` claims nothing, so it can be wrong about nothing.
        assert!(role_disagreement(None, &found(Some(structured::KernelTarget::Windows))).is_none());
    }

    /// What a profile claims, and what it could not keep, are said in the **text** too — and both
    /// are rendered from the typed facts rather than from the session's label (Codex, PR #367).
    ///
    /// `.claude/rules/tool-surface.md`: a fact added to one half of a result is one half the
    /// clients never see. It went wrong twice here. `ignored` reached `structuredContent` only, so
    /// a text-only client was shown an entirely ordinary attach while the role check had silently
    /// not run. And the claims were rendered from the **label**, which is built at the open and
    /// never changes, so a withdrawn `role` kept being advertised there after leaving the facts.
    #[test]
    fn what_a_profile_claims_and_could_not_keep_are_both_said_in_the_text() {
        let carrying = |role, ignored: Vec<String>| structured::ProfileFacts {
            name: "lab-nt".to_string(),
            role,
            guest: Some("lab".to_string()),
            note: None,
            ignored,
        };

        let said = profile_lines(Some(&carrying(
            Some(structured::KernelTarget::Hypervisor),
            vec!["its `note` was ignored: it must be text".to_string()],
        )))
        .expect("a claim and a dropped field are both worth a line");
        assert!(
            said.contains("profile says: hypervisor, guest \"lab\""),
            "{said}"
        );
        assert!(said.contains("its `note` was ignored"), "{said}");

        // **A withdrawn role is absent from the text as well**, which is the whole point of
        // rendering from the facts: nothing here can advertise what the attach contradicted.
        let withdrawn = profile_lines(Some(&carrying(
            None,
            vec!["the attach found the Windows kernel".to_string()],
        )))
        .expect("the withdrawal is still worth saying");
        assert!(!withdrawn.contains("hypervisor"), "{withdrawn}");
        assert!(withdrawn.contains("guest \"lab\""), "{withdrawn}");
        assert!(withdrawn.contains("Windows kernel"), "{withdrawn}");

        // Nothing to say is nothing said, which is every opener but `attach_kernel`.
        assert!(profile_lines(None).is_none());

        // **Once, not twice.** The disagreement used to be appended to the report here *and*
        // carried in `ignored`, which `profile_lines` renders — so a mismatched attach returned
        // the same multi-sentence paragraph twice (Codex, PR #367). One home, one rendering.
        let reason = "The profile \"lab-nt\" says this endpoint reaches a hypervisor (`hv`)";
        let once = profile_lines(Some(&carrying(None, vec![reason.to_string()])))
            .expect("the withdrawal is worth saying");
        assert_eq!(once.matches(reason).count(), 1, "{once}");

        // And `session_status`'s text carries it, which is the other half a client may be reading.
        let mut snap = snapshot(
            SessionKind::Kernel,
            SessionState::Open,
            Duration::from_secs(1),
        );
        snap.profile = Some(carrying(None, vec!["its `guest` was ignored".to_string()]));
        let out = describe_session(&snap);
        assert!(out.contains("its `guest` was ignored"), "{out}");
    }

    // ---- What `session_status` says ------------------------------------
    //
    // The routing rules themselves live in `engine.rs`, with the registry that enforces them.
    // What is checked here is the reporting: an agent acts on this text, and for a session that
    // has not landed the right action flips entirely on how long it has been waiting.

    fn snapshot(kind: SessionKind, state: SessionState, waited: Duration) -> SessionSnapshot {
        SessionSnapshot {
            id: "sess-1".to_string(),
            kind,
            what: "net:port=50000,key=1.2.3.4".to_string(),
            profile: None,
            pid: 4242,
            state,
            in_state_for: waited,
            age: waited,
            current: true,
            execution: None,
        }
    }

    /// A kernel attach that is still settling is *normal*, and saying otherwise would send an
    /// agent off to reclaim a session that is about to come up.
    #[test]
    fn a_young_kernel_attach_is_reported_as_normal() {
        let out = describe_session(&snapshot(
            SessionKind::Kernel,
            SessionState::Attaching,
            Duration::from_secs(10),
        ));
        assert!(out.contains("waiting 10.0s"), "{out}");
        assert!(out.contains("normal"), "{out}");
        assert!(
            !out.contains("end_session"),
            "a healthy attach must not be advised to reclaim itself:\n{out}"
        );
        // The one thing that must be said whatever the age: the target exists.
        assert!(out.contains("Do not re-run the open"), "{out}");
    }

    /// The report issue #61 asked for. Past the point a healthy link takes, "pending" stops
    /// being an honest answer: this wait cannot be interrupted and will not return, and the
    /// caller needs to be told that *and* told the recovery — which now exists.
    #[test]
    fn a_long_parked_kernel_attach_is_reported_as_never_returning() {
        let out = describe_session(&snapshot(
            SessionKind::Kernel,
            SessionState::Attaching,
            Duration::from_secs(400),
        ));
        assert!(out.contains("6m40s"), "the wait must be quantified:\n{out}");
        assert!(
            out.contains("will not return on its own"),
            "the caller must not be left waiting on it:\n{out}"
        );
        assert!(
            out.contains("end_session") && out.contains("explicit recovery handoff"),
            "the recovery must be named, and it is a process kill:\n{out}"
        );
        assert!(
            out.contains("debug"),
            "the usual cause (a guest not booted in debug mode) should be named:\n{out}"
        );
    }

    /// The age advice is specific to a wait that cannot be interrupted. A dump load has a
    /// finite timeout, so telling its caller the same thing would be wrong.
    #[test]
    fn a_slow_dump_load_is_not_told_it_will_never_return() {
        let out = describe_session(&snapshot(
            SessionKind::Dump,
            SessionState::Attaching,
            Duration::from_secs(400),
        ));
        assert!(!out.contains("will not return on its own"), "{out}");
        assert!(!out.contains("KDNET"), "{out}");
    }

    /// A retired handle is the one state where "refused" and "unusable" part company, so the
    /// report has to say both halves or the caller writes the session off.
    ///
    /// **And it must not say what the engine still holds**, which is the half this renderer got
    /// wrong for as long as it existed: `.detach`, `q` and `qd` are on the retiring list and
    /// leave no target at all. The negative assertion is the point — the positive ones passed
    /// happily while the sentence beside them was false, which is why a second renderer of this
    /// state stayed wrong after the first was corrected.
    #[test]
    fn a_retired_session_is_reported_as_reachable_without_the_handle() {
        let out = describe_session(&snapshot(
            SessionKind::Dump,
            SessionState::Retired("`.opendump` replaced the target".to_string()),
            Duration::from_secs(3),
        ));
        assert!(out.contains("retired"), "{out}");
        assert!(out.contains("`.opendump` replaced the target"), "{out}");
        assert!(out.contains("calls that omit it still reach"), "{out}");
        assert!(out.contains("end_session"), "{out}");
        assert!(
            !out.contains("still holds a target"),
            "a retired session need not hold one -- `.detach`, `q` and `qd` leave none: {out}"
        );
    }

    /// A failed open must say the slate is clean — that is what makes "open again" safe advice
    /// rather than the thing that starts a second process.
    #[test]
    fn a_failed_open_says_nothing_was_created() {
        let out = describe_session(&snapshot(
            SessionKind::Launch,
            SessionState::Failed("0x80070002".to_string()),
            Duration::from_secs(1),
        ));
        assert!(out.contains("0x80070002"), "{out}");
        assert!(out.contains("Nothing was created"), "{out}");
    }

    // ---- the server's own log ------------------------------------------

    fn log_entry(
        level: crate::logbridge::Level,
        session: Option<&str>,
        target: &str,
    ) -> crate::logbridge::Entry {
        crate::logbridge::Entry {
            seq: 7,
            at_ms: 1_770_000_000_000,
            level,
            target: target.to_string(),
            session: session.map(str::to_string),
            message: "a thing happened".to_string(),
        }
    }

    /// Only this crate's own targets are shortened. Taking the last segment of every target — the
    /// first cut here — rendered `rmcp::handler::server` and this crate's `server` identically,
    /// which loses the one thing the prefix is there to say.
    #[test]
    fn a_foreign_target_is_not_shortened_into_one_of_ours() {
        assert_eq!(short_target("windbg_mcp::worker"), "worker");
        assert_eq!(short_target("windbg_mcp::server"), "server");
        assert_eq!(
            short_target("rmcp::handler::server"),
            "rmcp::handler::server"
        );
        assert_ne!(
            short_target("rmcp::handler::server"),
            short_target("windbg_mcp::server"),
            "two different sources must not render as the same prefix"
        );
    }

    /// A record says which session it belongs to in the line itself, not only in the typed half —
    /// the text is what a person reads, and a worker's record is meaningless without it.
    #[test]
    fn a_workers_record_carries_its_session_in_the_line() {
        let line = describe_record(&log_entry(
            crate::logbridge::Level::Warn,
            Some("sess-abc-1"),
            "windbg_mcp::worker",
        ));
        assert!(line.contains("worker/sess-abc-1"), "{line}");
        assert!(line.contains("WARN"), "{line}");
        assert!(line.contains("a thing happened"), "{line}");
        // The supervisor's own records have no session, and must not invent one.
        let supervisor = describe_record(&log_entry(
            crate::logbridge::Level::Info,
            None,
            "windbg_mcp::engine",
        ));
        assert!(
            supervisor.contains("engine: a thing happened"),
            "{supervisor}"
        );
        assert!(!supervisor.contains('/'), "{supervisor}");
    }

    /// An empty page is the answer most likely to be misread, so it has to explain itself: why
    /// there is nothing, and what to ask instead.
    #[test]
    fn an_empty_page_says_why_it_is_empty() {
        let tail = crate::logbridge::Tail {
            entries: Vec::new(),
            matched: 0,
            next_since: 12,
            held: 12,
            capacity: 1000,
            oldest_seq: Some(0),
        };
        let query = crate::logbridge::Query {
            session: Some("sess-abc-1".to_string()),
            level: crate::logbridge::Level::Info,
            since: None,
            limit: 50,
            visible: None,
        };
        let out = describe_log(&tail, &query);
        assert!(
            out.contains("No log records about session sess-abc-1"),
            "{out}"
        );
        assert!(
            out.contains("without `session_id`"),
            "an empty session page has to name the filter that would show the supervisor's own \
             records about that session: {out}"
        );
        assert!(
            out.contains("12 record(s) that this filter excluded"),
            "{out}"
        );
    }

    /// A caller paging with `since` has to be told when the buffer moved past them, or their next
    /// page silently skips a stretch and reads as a quiet one.
    #[test]
    fn a_page_that_missed_records_says_so() {
        let tail = crate::logbridge::Tail {
            entries: vec![log_entry(
                crate::logbridge::Level::Info,
                None,
                "windbg_mcp::engine",
            )],
            matched: 1,
            next_since: 400,
            held: 100,
            capacity: 100,
            oldest_seq: Some(300),
        };
        let caught_up = crate::logbridge::Query {
            session: None,
            level: crate::logbridge::Level::Info,
            since: Some(350),
            limit: 50,
            visible: None,
        };
        assert!(
            !describe_log(&tail, &caught_up).contains("were evicted"),
            "a cursor the buffer still covers is not a gap"
        );
        let left_behind = crate::logbridge::Query {
            since: Some(2),
            ..caught_up
        };
        let out = describe_log(&tail, &left_behind);
        assert!(out.contains("before seq 300 were evicted"), "{out}");
        assert!(out.contains("WINDBG_MCP_LOG_BUFFER"), "{out}");
    }

    #[test]
    fn durations_are_rendered_at_human_scale() {
        assert_eq!(fmt_duration(Duration::from_millis(8400)), "8.4s");
        assert_eq!(fmt_duration(Duration::from_secs(192)), "3m12s");
        assert_eq!(fmt_duration(Duration::from_secs(3900)), "1h05m");
    }

    /// The typed tools interpolate their operands into commands, and DbgEng chains on `;`.
    /// Without this, `disassemble { address: "rip; .opendump other.dmp" }` runs a target
    /// swap from a tool advertising `readOnlyHint: true`, and does it without retiring
    /// anyone's session handle.
    #[test]
    fn operands_may_not_end_the_command_they_are_embedded_in() {
        for value in [
            "rip; .opendump C:\\other.dmp",
            "rip;.detach",
            "rip\n.detach",
            "rip\r\n.kill",
        ] {
            assert!(
                reject_command_breakers("address", value, Quotes::Rejected).is_err(),
                "`{value}` must be refused"
            );
        }
    }

    /// A `;` would start a second command and a line break would not, so only the `;` is refused
    /// for that. The other refusal names the `;`, because `execute` needs one just the same.
    #[test]
    fn a_line_break_is_not_refused_for_starting_a_second_command() {
        let refusal = |value: &str| {
            reject_command_breakers("address", value, Quotes::Rejected)
                .expect_err("must be refused")
        };
        let why = refusal("rip;.detach");
        assert!(
            why.contains("contains a `;`, which would end the command"),
            "{why}"
        );
        for value in ["rip\n.detach", "rip\r\n.detach", "rip\r.detach"] {
            let why = refusal(value);
            assert!(why.contains("contains a line break. "), "{why}");
            assert!(!why.contains("separate command"), "{why}");
            assert!(why.contains("with a `;` between the commands"), "{why}");
        }
    }

    /// A quote is refused except in `dx` and `ttd_calls`, for two separate reasons.
    #[test]
    fn operands_may_not_carry_quotes_except_in_dx_and_ttd_calls() {
        // Escaping the string literal this server wrapped around the operand.
        assert!(
            reject_command_breakers("address", "nt!*\") ; .detach //", Quotes::Rejected).is_err()
        );

        // Opening a `bp` command string, which WinDbg runs on every hit — a target swap
        // armed for later, outside any tool call and outside handle retirement.
        assert!(
            reject_command_breakers(
                "expression",
                "nt!NtCreateFile \".opendump C:\\\\other.dmp\"",
                Quotes::Rejected
            )
            .is_err()
        );

        // `dx` is the exception: quoted literals are ordinary data-model syntax.
        assert!(
            reject_command_breakers(
                "expression",
                "@$cursession.TTD.Calls(\"ntdll!Nt*\")",
                Quotes::Allowed
            )
            .is_ok()
        );
        // And a literal operator has them in its name.
        assert!(
            reject_command_breakers("function", "probe!operator \"\" _km", Quotes::Allowed).is_ok()
        );
        // Even there, a separator still ends the command.
        assert!(
            reject_command_breakers("expression", "@$curprocess; .detach", Quotes::Allowed)
                .is_err()
        );
    }

    /// The rejection must not swallow the operand forms these tools exist to accept.
    #[test]
    fn ordinary_operands_are_accepted() {
        for value in [
            "rip",
            "nt!NtCreateFile",
            "fffff803`3e254750",
            "0x1000",
            "@$curprocess.TTD.Lifetime",
            "HEVD!DispatchDeviceControl+0x42",
            "\\Driver\\HEVD",
            "12:0",
        ] {
            assert!(
                reject_command_breakers("operand", value, Quotes::Rejected).is_ok(),
                "`{value}` must be accepted"
            );
        }
        assert!(
            reject_command_breakers("function", "kernelbase!CreateFileW", Quotes::Allowed).is_ok()
        );
        assert!(reject_command_breakers("function", "ntdll!Nt*", Quotes::Allowed).is_ok());
    }

    /// The other half of item 107: an argument that is well-named and *ill-formed*.
    ///
    /// `sk_symbol`'s `name` is the one parameter whose module **this server** supplies — the
    /// engine's spelling of the captured image, which only the worker holds — and the engine
    /// resolves `securekernel!securekernel!SkdInitDebuggerDataBlock` rather than refusing it. So
    /// the call answered `status: ok` with the right address and a doubled `symbol`, which is the
    /// one field a caller quotes back.
    ///
    /// **One rule covers both qualifiers rather than one of them being quietly stripped.** Telling
    /// a redundant qualifier from a foreign one needs the qualifier itself, which is the worker's;
    /// and `skci!Foo` is plainly the foreign case — a module this capture does not hold. Nothing
    /// here reaches the *other* parameters: a qualified symbol is exactly what `disassemble` and
    /// `set_breakpoint` are for, which is why [`reject_command_breakers`] accepts
    /// `nt!NtCreateFile` two tests above.
    #[test]
    fn a_name_whose_module_this_server_supplies_may_not_carry_one() {
        for value in [
            "securekernel!SkdInitDebuggerDataBlock",
            "skci!SkciValidateImageHeader",
            "!SkLoadedModuleList",
        ] {
            assert!(
                reject_module_qualifier("name", value).is_err(),
                "`{value}` must be refused"
            );
        }
        for value in [
            "SkdInitDebuggerDataBlock",
            "SkLoadedModuleList",
            "SkmmAllocatePagesForMdl",
        ] {
            assert!(
                reject_module_qualifier("name", value).is_ok(),
                "`{value}` must be accepted"
            );
        }
    }

    // ---- what a module filter means ----------------------------------------

    /// A `filter` typed as a name finds that name **anywhere**, which is what makes
    /// `{"filter": "MessageManager"}` answer "where is that driver loaded" rather than nothing.
    #[test]
    fn a_filter_without_wildcards_is_a_substring() {
        assert_eq!(module_pattern("MessageManager"), "*MessageManager*");
        assert_eq!(module_pattern("  nt  "), "*nt*");
        // …and one with wildcards is a pattern the caller wrote deliberately, left alone — which
        // is the only way to ask for an anchored match.
        assert_eq!(module_pattern("nt*"), "nt*");
        assert_eq!(module_pattern("*"), "*");
        assert_eq!(module_pattern("k?32"), "k?32");
    }

    /// The one match a `modules` listing performs — over the records both of its halves are built
    /// from.
    #[test]
    fn a_module_pattern_matches_names_by_wildcard_and_case() {
        // Case-insensitive, and `*` spans any run — including an empty one.
        assert!(matches_module_pattern("*nt*", "nt"));
        assert!(matches_module_pattern("*nt*", "ntfs"));
        assert!(matches_module_pattern("*NT*", "WinNT"));
        assert!(matches_module_pattern("*", "anything"));
        assert!(matches_module_pattern("nt", "NT"));

        // Anchored where the caller anchored it.
        assert!(matches_module_pattern("nt*", "ntoskrnl"));
        assert!(!matches_module_pattern("nt*", "WinNT"));
        assert!(!matches_module_pattern("nt", "ntfs"));

        // `?` is exactly one character, and a pattern that runs out of name does not match.
        assert!(matches_module_pattern("k?32", "k132"));
        assert!(!matches_module_pattern("k?32", "k32"));
        assert!(!matches_module_pattern("*manager", "MessageManagerX"));

        // The backtracking case: the first `*` has to give ground for the tail to land.
        assert!(matches_module_pattern("*a*b", "xaybzb"));
        assert!(!matches_module_pattern("*a*b", "xayb z"));
    }

    /// The grammar WinDbg has and this does not is **literal**, not refused.
    ///
    /// Each of these was measured against the sample dump back when the text came from `lm m`:
    /// `lm m nt[fd]*` and `lm m nt#f*` print `Ntfs`, `lm m ha+l` prints `hal`, and `lm m n\t*`
    /// prints `nt`, `Ntfs` and `ntosext` — the backslash escaping the `t`. Every one of them was
    /// refused, because honouring it in the text and not in the values would make one answer
    /// describe two sets of modules. With one matcher there is nothing to disagree with: the
    /// characters are matched as themselves, and a filter carrying them finds whatever is actually
    /// named that — on a real target, nothing.
    #[test]
    fn wildcards_this_server_does_not_implement_are_matched_literally() {
        for filter in ["nt[fd]*", "nt#f*", "ha+l", r"n\t*", "nt v", "nvhdaé"] {
            assert!(
                !matches_module_pattern(&module_pattern(filter), "Ntfs"),
                "`{filter}` is not a wildcard pattern here, so it must not match `Ntfs`"
            );
        }
        // Literal means literal in both directions: a module actually called `nt[fd]` matches the
        // filter that spells it, which is the property that makes "everything else is a character"
        // a rule rather than a hole.
        assert!(matches_module_pattern(&module_pattern("nt[fd]"), "nt[fd]"));
        assert!(matches_module_pattern(
            &module_pattern("nt v"),
            "my nt v drv"
        ));

        // The names real targets carry — punctuation and all — go through untouched.
        for (filter, name) in [
            ("nvhda64v.sys", "nvhda64v.sys"),
            ("RzDev_0228", "RzDev_0228"),
            (
                "api-ms-win-core-file-l1-1-0.dll",
                "api-ms-win-core-file-l1-1-0.dll",
            ),
            ("  nt  ", "nt"),
        ] {
            assert!(
                matches_module_pattern(&module_pattern(filter), name),
                "`{filter}` has to find `{name}`"
            );
        }
    }

    /// Case folds beyond ASCII, because with one matcher there is no second fold to stay in step
    /// with.
    ///
    /// This is what the ASCII-only refusal used to buy: DbgEng folded `é` by Windows' rules while
    /// this side compared it case-sensitively, so a filter could match in the listing text and
    /// miss in the values. Now the fold here is the only fold there is.
    #[test]
    fn a_filter_folds_case_outside_ascii_too() {
        assert!(matches_module_pattern(&module_pattern("nvhdaé"), "NVHDAÉ"));
        assert!(matches_module_pattern(&module_pattern("Ä"), "wä32"));
        assert!(matches_module_pattern(&module_pattern("日本語"), "日本語"));
        assert!(!matches_module_pattern(&module_pattern("nvhdaé"), "nvhdae"));

        // **The pairs that only converge upward.** Lowercasing alone is the obvious fold and it
        // misses these: `Σ` lowercases to `σ` while final sigma `ς` lowercases to itself, so a
        // filter of `Σ` would not have found a name spelled with `ς` — case-insensitive right up
        // until the first name that needed it. Both mappings are compared, in both directions.
        assert!(matches_module_pattern(&module_pattern("Σ"), "drvς"));
        assert!(matches_module_pattern(&module_pattern("ς"), "DRVΣ"));
        assert!(matches_module_pattern(&module_pattern("Σ"), "drvσ"));
        // …and the ones that only converge downward, which is why lowercasing stays.
        assert!(matches_module_pattern(&module_pattern("ẞ"), "straße"));

        // `?` still matches any single character, non-ASCII included — the escape hatch for a
        // name whose case does not fold per character at all.
        assert!(matches_module_pattern("nvhda?4v", "nvhdaé4v"));
    }

    #[test]
    fn executable_name_equality_folds_unicode_on_both_attach_sides() {
        assert!(strings_equal_ignoring_case("Äpp.exe", "äpp.EXE"));
        assert!(strings_equal_ignoring_case("Σervice.exe", "ςERVICE.EXE"));
        assert!(!strings_equal_ignoring_case("äpp.exe", "app.exe"));
        assert!(!strings_equal_ignoring_case("tool.exe", "tool.exe.bak"));
    }

    /// `dx` reaches command execution through the data model, so it retires the handle too
    /// — conservatively, since the command it runs is a runtime string this server never
    /// sees. The ordinary TTD queries `dx` exists for must not trip it, or the handle would
    /// be useless for the workflow it was built for.
    #[test]
    fn dx_retires_the_handle_only_when_it_reaches_command_execution() {
        for expression in [
            "Debugger.Utility.Control.ExecuteCommand(\".opendump C:\\\\b.dmp\")",
            "@$curprocess.TTD.Events.Select(e => Debugger.Utility.Control.ExecuteCommand(\"g\"))",
            // Case is not an escape route.
            "Debugger.Utility.Control.executecommand(\".detach\")",
        ] {
            assert!(
                dx_executes_commands(expression),
                "`{expression}` must retire the handle"
            );
        }

        for expression in [
            "@$curprocess.TTD.Lifetime",
            "@$cursession.TTD.Calls(\"ntdll!Nt*\")",
            "@$cursession.TTD.Calls(\"kernelbase!CreateFileW\").Where(c => c.ReturnValue != 0)",
            "@$curprocess.TTD.Memory(0x1000, 0x2000, \"rw\")",
        ] {
            assert!(
                !dx_executes_commands(expression),
                "`{expression}` is an ordinary query and must keep the handle"
            );
        }
    }

    #[test]
    fn a_function_list_is_split_at_its_commas_and_a_name_is_not() {
        assert_eq!(
            ttd_call_patterns(" kernelbase!CreateFileW , kernelbase!WriteFile,ntdll!Nt* "),
            [
                "kernelbase!CreateFileW",
                "kernelbase!WriteFile",
                "ntdll!Nt*"
            ]
        );
        assert_eq!(ttd_call_patterns("ntdll!NtClose"), ["ntdll!NtClose"]);
        // A wildcard leaves a `<` open, and the comma after it still separates two names: as one
        // pattern TTD returned `single`'s call and none of `pair`'s.
        assert_eq!(
            ttd_call_patterns("probe!probe::pair<*,probe!probe::single"),
            ["probe!probe::pair<*", "probe!probe::single"]
        );
        // So a template's own comma splits too, and its halves match no symbol, which fails the
        // query rather than answering it wrongly.
        assert_eq!(
            ttd_call_patterns("probe!probe::pair<u64,i16>"),
            ["probe!probe::pair<u64", "i16>"]
        );
        // Nothing to ask for is refused rather than sent as an empty pattern.
        assert!(ttd_call_patterns(" , ,").is_empty());
        assert!(ttd_call_patterns("").is_empty());
    }

    #[test]
    fn a_ttd_position_is_read_as_ttd_prints_it() {
        let at = parse_ttd_position("36:202B").unwrap();
        assert_eq!((at.sequence, at.steps), (0x36, 0x202b));
        let at = parse_ttd_position(" 0x36 : 0x0 ").unwrap();
        assert_eq!((at.sequence, at.steps), (0x36, 0));
        assert!(parse_ttd_position("36").is_err());
        assert!(parse_ttd_position("36:zz").is_err());
    }

    #[test]
    fn a_ttd_memory_mode_is_ttds_letters_and_blank_is_every_access() {
        assert_eq!(ttd_access_letters(None).unwrap(), "rwe");
        assert_eq!(ttd_access_letters(Some("   ")).unwrap(), "rwe");
        assert_eq!(ttd_access_letters(Some(" W r")).unwrap(), "rw");
        // A quote or a parenthesis was the old text path's hazard; here it is just not a letter.
        assert!(ttd_access_letters(Some("w\")\"")).is_err());
        assert!(ttd_access_letters(Some("x")).is_err());
    }

    /// `execute` is the one path that can swap the target without going through a typed
    /// tool, so the session-control commands have to retire the handle — otherwise a
    /// `.detach` followed by `read_memory(session_id=A)` reads a target A never opened.
    #[test]
    fn session_control_commands_retire_the_handle() {
        for cmd in [
            ".detach",
            ".opendump c:\\crash.dmp",
            ".attach 0n4242",
            ".kill",
            ".restart",
            ".abandon",
            "qd",
            // Case and chaining must not be an escape route.
            ".DETACH",
            "db @rip; .detach",
            // The scanner splits on a line break too, and DbgEng does not: the first two of
            // these are an `r` that fails, and nothing else runs. The third one does detach.
            "r\n.opendump C:\\other.dmp",
            "r\r\n.detach",
            "|0\n.detach",
        ] {
            assert!(
                changes_debug_target(cmd),
                "`{cmd}` should retire the handle"
            );
        }
    }

    /// Over-matching only costs a re-open, but it should still not fire on ordinary
    /// inspection commands, or the handle would be useless in practice.
    #[test]
    fn ordinary_commands_keep_the_handle() {
        for cmd in [
            "db @rip",
            "dt nt!_EPROCESS",
            "!ext.analyze -v",
            "u rip",
            "lm m HEVD",
            // Starts with a token that merely contains a listed command as a substring.
            ".sympath+ c:\\symbols\\qd",
            ".reload /f",
        ] {
            assert!(!changes_debug_target(cmd), "`{cmd}` should keep the handle");
        }
    }

    /// A failure that lands after the target is open must hand the handle back and say not
    /// to re-open. "Just open again" is how a caller ends up with two processes — before the
    /// openers were split (glslang/dbgscope#71) this server could not tell that case from a
    /// clean slate and had to hedge on every attach and launch; now it knows which it is.
    #[test]
    fn a_post_commit_failure_returns_the_handle_and_warns_against_reopening() {
        let msg = post_commit_failure("the target never broke in", "sess-1", true);
        assert!(
            msg.contains("the target never broke in"),
            "must keep the underlying error"
        );
        assert!(
            msg.contains("session_id: sess-1"),
            "must hand back the handle — re-opening is the only other way to get one"
        );
        assert!(
            msg.contains("second process") && msg.contains("attach a second time"),
            "must name the cost of re-running blindly, for launch and attach alike"
        );
        assert!(msg.contains("vertarget"), "must say how to inspect it");

        // The advice survives the surface that cannot take the example, which is the half worth
        // asserting: a caller with no `execute` still has to be told not to open again.
        let narrow = post_commit_failure("the target never broke in", "sess-1", false);
        assert!(
            !narrow.contains("execute") && !narrow.contains("vertarget"),
            "a `crash` client is refused `execute`, so it must not be sent there: {narrow}"
        );
        assert!(
            narrow.contains("end_session") && narrow.contains("second process"),
            "the advice is the point and it is served on every surface: {narrow}"
        );
    }

    // ---- Error reporting -----------------------------------------------

    /// Every session-scoped failure belongs in the result (`isError: true`) so the model can
    /// read it and correct itself: a bad symbol (fix the arguments), a timeout (wait, retry, or
    /// end the session), a refused handle (name a different session, or open one), a session
    /// whose worker is gone (open again). A JSON-RPC error would hide the text that says which.
    #[test]
    fn session_scoped_failures_are_tool_errors_not_protocol_errors() {
        for e in [
            EngineError::Debugger("no such symbol".into()),
            EngineError::DebuggerWithOutput {
                message: "Debug command failed: (0x80040205)".into(),
                engine_output: "zzzz\nCouldn't resolve error at 'zzz'\n".into(),
            },
            EngineError::Timeout("timed out".into()),
            EngineError::Stale("that session is closed".into()),
            EngineError::Lost("the worker exited".into()),
        ] {
            let rendered = e.to_string();
            let r = engine_result(Err(e)).expect("must not surface as a protocol error");
            assert_eq!(r.is_error, Some(true), "{rendered}");
            assert!(
                r.content
                    .iter()
                    .any(|b| b.as_text().is_some_and(|t| t.text == rendered)),
                "the explanation must survive: {rendered}"
            );
        }
    }

    /// A command the debugger refused answers with what the engine printed, in both halves and
    /// kept apart in the typed one (`FOLLOWUPS.md` item 126).
    ///
    /// The text is for a reader, so it has both, in the order they happened: the engine's echo
    /// and its reason, then this server's line with the code. The typed half is for a program,
    /// so `message` is this server's account alone and `engine_output` the engine's — a client
    /// can tell which said what without splitting a string.
    #[test]
    fn a_refused_command_carries_what_the_engine_printed() {
        let refused = "Debug command failed: An unexpected exception was raised (0x80040205)";
        let printed = "||1s\n           ^ Illegal debuggee error in '||1s'\n";
        let r = engine_result_for(
            Some("sess-3"),
            Err(EngineError::DebuggerWithOutput {
                message: refused.into(),
                engine_output: printed.into(),
            }),
        )
        .expect("must not surface as a protocol error");
        assert_eq!(r.is_error, Some(true));
        let text = r
            .content
            .iter()
            .find_map(|b| b.as_text().map(|t| t.text.clone()))
            .expect("a text block");
        assert_eq!(text, format!("{}\n{refused}", printed.trim_end()));
        let data = r.structured_content.expect("a typed half");
        assert_eq!(data["status"], "error");
        assert_eq!(data["error"]["category"], "debugger");
        assert_eq!(data["error"]["message"], refused);
        assert_eq!(data["error"]["engine_output"], printed);
        assert_eq!(data["error"]["session_id"], "sess-3");

        // And a failure with nothing printed has no such field, rather than an empty one.
        let r = engine_result(Err(EngineError::Debugger("no such symbol".into())))
            .expect("must not surface as a protocol error");
        let data = r.structured_content.expect("a typed half");
        assert!(data["error"].get("engine_output").is_none(), "{data}");
    }

    /// A malformed batch must be refused *before* it reaches a session, and as a tool error the
    /// model can read. The check that proves it: this server has no session at all, so a batch
    /// that got past validation would come back complaining about that instead.
    #[tokio::test]
    async fn a_malformed_batch_is_refused_before_it_reaches_a_session() {
        let server = WindbgServer::new(Sessions::new(Duration::from_secs(1)));
        let result = server
            .debug_batch(Parameters(DebugBatchArgs {
                steps: vec![
                    serde_json::from_value(serde_json::json!({
                        "op": "command",
                        "command": "eb fffff800`00001000 {{never_bound}}"
                    }))
                    .unwrap(),
                ],
                always: Vec::new(),
                timeout_ms: None,
                session_id: None,
            }))
            .await
            .expect("a bad batch is a tool error, not a protocol error");
        assert_eq!(result.is_error, Some(true));
        let text = result
            .content
            .iter()
            .filter_map(|b| b.as_text().map(|t| t.text.clone()))
            .collect::<String>();
        assert!(text.contains("`{{never_bound}}` is not bound"), "{text}");
        assert!(
            !text.contains("session"),
            "validation must not have reached a session: {text}"
        );
        // Typed, because this tool declares an output schema and a refusal is a result like any
        // other. It is also the documented "the batch never ran" case, which is the *only* thing
        // `status: "error"` means here — a batch that ran answers `ok` and reports its verdict in
        // the payload — so a caller that cannot see this branch cannot tell "resubmit after fixing
        // the argument" from "go and look at what the target is holding".
        let data = result
            .structured_content
            .as_ref()
            .expect("a schema-bearing tool must answer with structured content");
        assert_eq!(data["status"], "error", "{data}");
        assert_eq!(data["error"]["category"], "invalid_argument", "{data}");
        assert_eq!(
            data["error"]["message"].as_str().unwrap_or_default(),
            text,
            "the typed message and the text are one failure, not two accounts of it"
        );
    }

    #[tokio::test]
    async fn invalid_secure_kernel_kd_connection_timeouts_are_request_errors_before_open() {
        let server = WindbgServer::new(Sessions::new(Duration::from_secs(1)));
        let too_large = crate::kdtarget::MAX_MANAGED_TIMEOUT_MS + 1;
        for (name, connect_timeout_ms, idle_timeout_ms) in [
            ("connect_timeout_ms", Some(0), None),
            ("connect_timeout_ms", Some(too_large), None),
            ("idle_timeout_ms", None, Some(0)),
            ("idle_timeout_ms", None, Some(too_large)),
        ] {
            let result = server
                .open_sk_kd(Parameters(SkKdOpenArgs {
                    profile: "not consulted".into(),
                    control_transport: "not consulted".into(),
                    live_transport: "not consulted".into(),
                    vm_id: "not consulted".into(),
                    vmwp_pid: None,
                    dispatcher_vnd: None,
                    partition_id: None,
                    expected_cr3: None,
                    vp: None,
                    arm_mode: crate::sklive::ArmMode::Redirect,
                    connect_timeout_ms,
                    idle_timeout_ms,
                }))
                .await
                .expect("an invalid timeout is a tool error, not a protocol error");
            let data = result
                .structured_content
                .expect("a schema-bearing tool must answer with structured content");
            assert_eq!(data["status"], "error", "{data}");
            assert_eq!(data["error"]["category"], "invalid_argument", "{data}");
            assert_eq!(data["target"], "no", "{data}");
            assert!(
                data["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(name)),
                "{data}"
            );
        }
    }

    /// The typo that would be worst to ignore: `always` misspelt is a batch with **no rollback
    /// block**, which then applies its mutations and reports `COMMITTED` with nothing restored.
    /// Serde drops unknown fields by default, so this only fails because the struct says otherwise.
    #[test]
    fn a_misspelt_rollback_block_is_refused_rather_than_silently_dropped() {
        let args = serde_json::json!({
            "steps": [{ "op": "command", "command": "eb fffff800`00001000 90" }],
            "aways": [{ "op": "command", "command": "eb fffff800`00001000 41" }]
        });
        let refused = serde_json::from_value::<DebugBatchArgs>(args.clone())
            .err()
            .expect("an unknown field must be refused");
        assert!(
            refused.to_string().contains("aways"),
            "the refusal should name the field: {refused}"
        );

        // Spelt correctly it deserializes, and the rollback is there.
        let mut fixed = args.as_object().unwrap().clone();
        let always = fixed.remove("aways").unwrap();
        fixed.insert("always".to_string(), always);
        let parsed: DebugBatchArgs =
            serde_json::from_value(serde_json::Value::Object(fixed)).expect("valid");
        assert_eq!(parsed.always.len(), 1);
    }

    /// A breakpoint command is carried, and a misspelt one is **refused** rather than dropped.
    ///
    /// Both halves matter and the second is why this struct denies unknown fields. Serde drops an
    /// unknown field silently, so before this the tool accepted a `command` it did not have and
    /// answered `ok` with a plain breakpoint — which stops the target instead of logging and
    /// continuing, and on a live kernel halts the machine. That cost a whole investigation, whose
    /// conclusion ("`gc` does not resume under this server") was wrong precisely because the
    /// breakpoints under test had no command on them at all.
    #[test]
    fn a_breakpoint_command_is_carried_and_a_misspelt_one_is_refused() {
        let args = serde_json::json!({
            "expression": "nt!IofCallDriver",
            "command": r#".printf "hit\n"; gc"#,
        });
        let parsed: BreakpointArgs = serde_json::from_value(args.clone()).expect("valid");
        assert_eq!(parsed.command.as_deref(), Some(r#".printf "hit\n"; gc"#));

        // The quotes and the `;` survive: a command is debugger text by definition, and screening
        // it the way the *location* is screened would reject the documented logging form.
        assert!(parsed.command.unwrap().contains(';'));

        // Misspelt, it is refused by name rather than accepted and dropped.
        let mut typo = args.as_object().unwrap().clone();
        let command = typo.remove("command").unwrap();
        typo.insert("comand".to_string(), command);
        let refused = serde_json::from_value::<BreakpointArgs>(serde_json::Value::Object(typo))
            .err()
            .expect("an unknown field must be refused");
        assert!(
            refused.to_string().contains("comand"),
            "the refusal should name the field: {refused}"
        );
    }

    /// A breakpoint command that changes the target is refused, and the logging form is not.
    ///
    /// `execute` runs such a command and retires the handle first, because it knows the command is
    /// about to run. A breakpoint's runs at **hit** time — maybe never, maybe minutes later, and
    /// not at any moment this server observes — so there is nowhere to put the retirement and
    /// refusing is the better answer. `changes_debug_target` is the same list `execute` uses, so
    /// the two agree about what counts.
    ///
    /// Since item 81 it is no longer the *only* answer: a hit that does replace the target is
    /// caught by the worker at the run's next stop. This refusal is kept because the two are not
    /// the same offer — a command a reader can see is better refused than armed and undone.
    #[test]
    fn a_breakpoint_command_that_changes_the_target_is_refused() {
        for command in [
            ".detach",
            ".opendump C:\\other.dmp",
            ".printf \"hit\"; .kill",
            "qd",
        ] {
            assert!(
                changes_debug_target(command),
                "`{command}` must be caught by the same list `execute` uses"
            );
        }
        // The logging form this parameter exists for is untouched, `gc` and `.printf` being
        // neither session control nor anything the list names.
        for command in [".printf \"IOCTL %08x\\n\", @x1; gc", ".echo hit; gc", "gc"] {
            assert!(
                !changes_debug_target(command),
                "`{command}` must be allowed"
            );
        }

        // **A listed name inside a string is not one**, which matters here and not at the
        // retiring site: there a false positive costs a handle, here it costs the call.
        for command in [
            r#".printf "begin; .detach; end"; gc"#,
            r#".printf "say \"q\"; more"; gc"#,
            r#".echo qd; gc"#,
        ] {
            assert!(
                !changes_debug_target(&outside_quotes(command)),
                "`{command}` only prints it: {}",
                outside_quotes(command)
            );
        }
        // Outside the quotes it still counts, including after one.
        for command in [
            r#".printf "begin"; .detach"#,
            r#".printf "a"; q"#,
            ".detach",
        ] {
            assert!(
                changes_debug_target(&outside_quotes(command)),
                "`{command}` really runs it: {}",
                outside_quotes(command)
            );
        }
        // **A line break closes a quote here, and not in DbgEng**, which only prints the `.detach`
        // and the `.kill` in these. `outside_quotes` says why they are refused all the same.
        assert!(changes_debug_target(&outside_quotes(
            ".echo \"banner\n.detach\nend\""
        )));
        assert!(changes_debug_target(&outside_quotes(
            ".echo \"banner\r\n.kill\""
        )));

        // A backslash before the line break changes nothing. Balanced quotes either side mean the
        // fallback never fires, so this is the one shape where swallowing it would have been
        // silent.
        assert!(changes_debug_target(&outside_quotes(
            ".echo \"banner\\\n.detach\""
        )));

        // An unbalanced quote is judged on the whole text rather than a reading nobody can trust,
        // so this errs towards refusing rather than towards missing a `.detach`.
        assert!(changes_debug_target(&outside_quotes(
            r#".printf "oops; .detach"#
        )));

        // **A wrapper gets through *this*, and that is now a statement about where the work is
        // done rather than about a gap.** `changes_debug_target` reads the first token of each
        // `;`-separated segment, so `.if`, `.foreach` and an alias all reach execution without
        // naming what they run, and no static reading can be complete while an alias resolves at
        // execution time. Item 81 closed it from the other end instead: the worker compares what
        // its engine holds against what it held at the open, after every op and therefore after
        // every breakpoint hit, and retires the session's handles when the two differ
        // (`worker`'s `watch_the_target`, covered by
        // `only_a_user_mode_target_is_fingerprinted_by_its_process_id` and
        // `a_replaced_target_is_reported_and_a_departed_one_is_not`).
        //
        // So these stay `!`, and a change that made them true would be a *second* mechanism
        // rather than the fix — read the observer first and decide whether predicting the text
        // is worth having as well.
        assert!(!changes_debug_target(".if (1) { .opendump C:\\other.dmp }"));
        assert!(!changes_debug_target(
            ".foreach (x { .echo 1 }) { .detach }"
        ));
    }

    /// Omitting the command is still the ordinary case, and still a plain breakpoint.
    #[test]
    fn a_breakpoint_with_no_command_carries_none() {
        let parsed: BreakpointArgs =
            serde_json::from_value(serde_json::json!({ "expression": "nt!NtCreateFile" }))
                .expect("valid");
        assert_eq!(parsed.command, None);
    }

    #[test]
    fn successful_output_is_not_flagged_as_an_error() {
        let r = engine_result(Ok(Output::text("rax=0000000000000000"))).unwrap();
        assert_eq!(r.is_error, Some(false));
    }

    /// A failure carries its category as a value beside the same text it always had.
    ///
    /// The point of the pair: the text is what the model reads and may be reworded at any time,
    /// while `category` is what a program branches on. A client that had to tell a stale handle
    /// from a debugger error by matching prose was one rewording away from breaking.
    #[test]
    fn a_failure_carries_its_category_beside_the_text() {
        let r = engine_result_for(
            Some("sess-7"),
            Err(EngineError::Stale("`sess-7` was retired".into())),
        )
        .unwrap();
        assert_eq!(r.is_error, Some(true));
        let structured = r.structured_content.expect("a failure is structured too");
        assert_eq!(structured["status"], "error");
        assert_eq!(structured["error"]["category"], "stale_session");
        assert_eq!(structured["error"]["session_id"], "sess-7");
        assert_eq!(structured["error"]["message"], "`sess-7` was retired");
        // And the text content is unchanged — the whole point of adding a channel rather than
        // replacing one.
        assert_eq!(
            r.content.first().and_then(|c| c.as_text()).map(|t| &t.text),
            Some(&"`sess-7` was retired".to_string())
        );
    }

    /// A failed open says whether a target exists, because that is what decides the next move.
    ///
    /// The most consequential field in this PR: `no` means opening again is the recovery, `yes`
    /// means it would attach a second time or start a second process, and `pending` means the
    /// open is still running. A future edit that returned the wrong one here would invert the
    /// advice while every other assertion stayed green — the text carries the same distinction,
    /// but only in prose, which is what this replaces.
    #[test]
    fn a_post_commit_open_failure_reports_that_a_target_exists() {
        let r = open_failure(
            ErrorCategory::Debugger,
            "the target never broke in".to_string(),
            Some("sess-3".to_string()),
            TargetCreated::Yes,
        )
        .unwrap();
        assert_eq!(r.is_error, Some(true));
        let structured = r
            .structured_content
            .expect("a failed open is structured too");
        assert_eq!(structured["status"], "error");
        assert_eq!(structured["target"], "yes");
        assert_eq!(structured["error"]["session_id"], "sess-3");

        // And the clean case says the opposite, which is the pair that matters: these two
        // failures read alike and want opposite responses.
        let clean = open_failure(
            ErrorCategory::Debugger,
            "the dump could not be opened".to_string(),
            None,
            TargetCreated::No,
        )
        .unwrap();
        let clean = clean.structured_content.expect("structured");
        assert_eq!(clean["target"], "no");
        assert!(clean["error"].get("session_id").is_none());
    }

    /// The typed half of a success is the worker's, forwarded rather than re-derived.
    #[test]
    fn a_success_forwards_the_workers_typed_answer() {
        let r = engine_result(Ok(Output::typed(
            "VERDICT: HIT",
            structured::RunToReport {
                verdict: structured::RunToVerdict::Hit,
                target: structured::addr(0xfffff803_1ab10000),
                stopped_at: Some(structured::addr(0xfffff803_1ab10000)),
                timeout_ms: 60_000,
                other_symbols: None,
                replay: None,
                output: String::new(),
            },
        )))
        .unwrap();
        let structured = r.structured_content.expect("carried through");
        assert_eq!(structured["status"], "ok");
        assert_eq!(structured["verdict"], "hit");
        assert_eq!(structured["target"], "0xfffff8031ab10000");
    }

    /// **`-2147024891` is how `0x80070005` is written down**, because `HRESULT` is a `LONG` and
    /// every runtime that holds one in a native integer prints it that way. The argument said
    /// "decimal or 0x-hex" and took only the unsigned half, so the commonest decimal form of the
    /// commonest value this tool is asked about was an invalid-argument error.
    #[test]
    fn a_signed_decimal_status_is_the_value_its_bits_are() {
        // The reviewer's case, and the two neighbours that say this is bit reinterpretation and
        // not arithmetic: an all-ones word, and a small negative.
        assert_eq!(parse_status_value("-2147024891"), Ok(0xffff_ffff_8007_0005));
        assert_eq!(parse_status_value("-1"), Ok(0xffff_ffff_ffff_ffff));
        assert_eq!(parse_status_value("-5"), Ok(0xffff_ffff_ffff_fffb));

        // Sign-extended so it lands in the truncation the caller already does, which is what makes
        // this one rule rather than two. Same answer as the hexadecimal form of the same value.
        for (signed, hex) in [("-2147024891", "0x80070005"), ("-2147467259", "0x80004005")] {
            assert_eq!(
                u32::try_from(parse_status_value(signed).unwrap() & 0xffff_ffff),
                u32::try_from(parse_status_value(hex).unwrap()),
                "{signed} and {hex} are the same 32 bits"
            );
        }

        // Unchanged for everything that already worked.
        assert_eq!(parse_status_value("0x80070005"), Ok(0x8007_0005));
        assert_eq!(parse_status_value("2147942405"), Ok(2_147_942_405));
        assert_eq!(
            parse_status_value("0xffffffff8000ffff"),
            Ok(0xffff_ffff_8000_ffff)
        );

        // And a decimal outside a 32-bit value's range is still refused rather than wrapped into a
        // different number — the same refusal the unsigned side makes.
        assert!(parse_status_value("-4294967296").is_err());
        assert!(parse_status_value("-9999999999999999999999").is_err());
        assert!(parse_status_value("not a number").is_err());
    }

    #[test]
    fn parse_u64_decimal() {
        assert_eq!(parse_u64("4096"), Ok(4096));
        assert_eq!(parse_u64("0"), Ok(0));
    }

    #[test]
    fn parse_u64_hex_either_case_prefix() {
        assert_eq!(parse_u64("0x1000"), Ok(0x1000));
        assert_eq!(parse_u64("0X1000"), Ok(0x1000));
        assert_eq!(parse_u64("0xdeadbeef"), Ok(0xdead_beef));
    }

    #[test]
    fn parse_u64_trims_surrounding_whitespace() {
        assert_eq!(parse_u64("  4096  "), Ok(4096));
        assert_eq!(parse_u64("\t0x10\n"), Ok(0x10));
    }

    #[test]
    fn parse_u64_boundaries() {
        assert_eq!(parse_u64("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_u64("0xffffffffffffffff"), Ok(u64::MAX));
    }

    #[test]
    fn parse_u64_rejects_invalid() {
        for bad in ["xyz", "", "0xZZ", "0x", "-1", "12.3"] {
            let err = parse_u64(bad).unwrap_err();
            assert!(
                err.starts_with("invalid number:"),
                "unexpected error for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn write_bytes_accept_separators_and_mixed_case() {
        assert_eq!(
            decode_write_hex("data", "48 8B-01 ff"),
            Ok(vec![0x48, 0x8b, 0x01, 0xff])
        );
    }

    #[test]
    fn write_bytes_refuse_empty_partial_non_hex_and_oversized_ranges() {
        for bad in ["", "-  \t", "0", "0g", "é0"] {
            assert!(decode_write_hex("data", bad).is_err(), "accepted {bad:?}");
        }
        let too_large = "00".repeat(MAX_WRITE_BYTES + 1);
        let error = decode_write_hex("data", &too_large).unwrap_err();
        assert!(error.contains("at most 4096"), "{error}");
    }

    #[test]
    fn memory_patterns_keep_encoding_and_bounds_explicit() {
        assert!(matches!(
            memory_pattern(MemorySearchPatternArg::Bytes {
                hex: "00aBff".into()
            }),
            Ok(MemoryPattern::Bytes { kind, bytes })
                if kind == "bytes" && bytes == [0x00, 0xab, 0xff]
        ));
        assert!(matches!(
            memory_pattern(MemorySearchPatternArg::Integer {
                value: "0x1234".into(),
                width: 4,
            }),
            Ok(MemoryPattern::Bytes { kind, bytes })
                if kind == "integer_u32" && bytes == [0x34, 0x12, 0, 0]
        ));
        assert!(matches!(
            memory_pattern(MemorySearchPatternArg::Utf16 { text: "A€".into() }),
            Ok(MemoryPattern::Bytes { kind, bytes })
                if kind == "utf16" && bytes == [0x41, 0, 0xac, 0x20]
        ));
        assert!(matches!(
            memory_pattern(MemorySearchPatternArg::Pointer {
                value: "0x1234".into()
            }),
            Ok(MemoryPattern::Pointer { value: 0x1234 })
        ));

        assert!(memory_pattern(MemorySearchPatternArg::Bytes { hex: "0".into() }).is_err());
        assert!(memory_pattern(MemorySearchPatternArg::Bytes { hex: "a€".into() }).is_err());
        assert!(
            memory_pattern(MemorySearchPatternArg::Ascii {
                text: "café".into()
            })
            .is_err()
        );
        assert!(
            memory_pattern(MemorySearchPatternArg::Integer {
                value: "256".into(),
                width: 1,
            })
            .is_err()
        );
        assert!(
            memory_pattern(MemorySearchPatternArg::Utf8 {
                text: "x".repeat(MAX_MEMORY_PATTERN_BYTES + 1)
            })
            .is_err()
        );
    }

    #[test]
    fn guarded_write_bytes_reject_non_ascii_before_byte_pair_slicing() {
        assert_eq!(
            parse_guarded_write_bytes("expected", "48-8b 01"),
            Ok(vec![0x48, 0x8b, 0x01])
        );
        for bad in ["aéb", "€0", "0€", "éé"] {
            let error = parse_guarded_write_bytes("expected", bad).unwrap_err();
            assert!(error.contains("non-hexadecimal"), "{bad:?}: {error}");
        }
    }

    #[test]
    fn hexdump_empty_is_empty() {
        assert_eq!(hexdump(0, &[]), "");
    }

    #[test]
    fn hexdump_short_row_pads_hex_column() {
        // Three bytes: the hex column is left-aligned to 47 chars, then the ASCII
        // column follows. Printable bytes pass through verbatim. Build the expected
        // padding with the same width constant rather than hand-counting spaces.
        let out = hexdump(0, b"abc");
        let expected = format!("0000000000000000  {:<47}  abc\n", "61 62 63");
        assert_eq!(out, expected);
    }

    #[test]
    fn hexdump_full_row_then_partial_advances_address() {
        let bytes: Vec<u8> = (0u8..18).collect();
        let out = hexdump(0x1000, &bytes);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("0000000000001000  "));
        // Second chunk starts 16 bytes (0x10) on.
        assert!(lines[1].starts_with("0000000000001010  "));
    }

    #[test]
    fn hexdump_renders_nonprintable_as_dot() {
        // 0x00 and 0x7f are non-printable; 'A' (0x41) is printable.
        let out = hexdump(0, &[0x00, 0x41, 0x7f]);
        assert!(out.ends_with(".A.\n"), "got: {out:?}");
    }

    #[test]
    fn decode_ioctl_disk_get_drive_geometry() {
        // IOCTL_DISK_GET_DRIVE_GEOMETRY = CTL_CODE(IOCTL_DISK_BASE=0x7, 0, BUFFERED, ANY).
        let out = decode_ioctl_text(0x70000);
        assert!(out.contains("DeviceType     0x0007"), "got: {out}");
        assert!(out.contains("FunctionCode   0x000"), "got: {out}");
        assert!(
            out.contains("Method         0 (METHOD_BUFFERED)"),
            "got: {out}"
        );
        assert!(
            out.contains("RequiredAccess 0 (FILE_ANY_ACCESS)"),
            "got: {out}"
        );
        // FILE_ANY_ACCESS is flagged; METHOD_NEITHER is not.
        assert!(out.contains("[!] FILE_ANY_ACCESS"), "got: {out}");
        assert!(!out.contains("[!] METHOD_NEITHER"), "got: {out}");
    }

    #[test]
    fn decode_ioctl_neither_write_flags_both_warnings() {
        // CTL_CODE(DeviceType=0x8000, Function=0x800, METHOD_NEITHER, FILE_WRITE_DATA).
        // Device type 0x8000 sets bit 31 — exercises a full 32-bit (unsigned) code.
        let code = (0x8000u32 << 16) | (2u32 << 14) | (0x800u32 << 2) | 3;
        let out = decode_ioctl_text(code);
        assert!(out.contains("DeviceType     0x8000"), "got: {out}");
        assert!(out.contains("FunctionCode   0x800"), "got: {out}");
        assert!(
            out.contains("Method         3 (METHOD_NEITHER)"),
            "got: {out}"
        );
        assert!(
            out.contains("RequiredAccess 2 (FILE_WRITE_DATA)"),
            "got: {out}"
        );
        assert!(out.contains("[!] METHOD_NEITHER"), "got: {out}");
        // FILE_WRITE_DATA is an access gate, so the ANY_ACCESS warning must be absent.
        assert!(!out.contains("[!] FILE_ANY_ACCESS"), "got: {out}");
    }

    // ---- reachability: parsing --------------------------------------------

    #[test]
    fn parse_windbg_addr_forms() {
        assert_eq!(
            crate::driver::parse_windbg_addr("fffff803`3e254750"),
            Some(0xfffff803_3e254750)
        );
        assert_eq!(
            crate::driver::parse_windbg_addr("(fffff803`3e2547f0)"),
            Some(0xfffff803_3e2547f0)
        );
        // Plain 32-bit (x86) hex, no backtick.
        assert_eq!(
            crate::driver::parse_windbg_addr("00401000"),
            Some(0x0040_1000)
        );
        // Mnemonics, registers, labels, and short immediates are not addresses.
        assert_eq!(crate::driver::parse_windbg_addr("call"), None);
        assert_eq!(crate::driver::parse_windbg_addr("rax"), None);
        assert_eq!(crate::driver::parse_windbg_addr("mydriver!Foo:"), None);
        assert_eq!(crate::driver::parse_windbg_addr("28h"), None);
    }

    #[test]
    fn parse_eval_reads_expression_value() {
        // `? mydriver!Dispatch+0x123` → the address is the hex after the `=`.
        assert_eq!(
            parse_eval("Evaluate expression: 18446735277667370832 = fffff803`3e254750"),
            Some(0xfffff803_3e254750)
        );
        assert_eq!(
            parse_eval("Evaluate expression: 4096 = 00000000`00001000"),
            Some(0x1000)
        );
        // A failed evaluation ("Couldn't resolve error ...") has no `=`/address.
        assert_eq!(parse_eval("Couldn't resolve error at 'bogus'"), None);
    }

    // ---- reachability: graph walk -----------------------------------------
}

#[cfg(test)]
mod bridge_argument_tests {
    use super::*;

    #[test]
    fn coordinate_requires_one_location_and_an_explicit_session() {
        let coordinate = Some(
            serde_json::from_value::<structured::ImageCoordinate>(serde_json::json!({
                "module": "driver", "image_name": "driver.sys",
                "identity": {"timestamp": 123, "size": 4096}, "rva": "0x123"
            }))
            .unwrap(),
        );
        assert!(guarded_location(None, &coordinate, Some("session")).is_ok());
        assert!(guarded_location(None, &coordinate, None).is_err());
        assert!(guarded_location(Some("0x1".into()), &coordinate, Some("session")).is_err());
        assert!(guarded_location(None, &None, Some("session")).is_err());
        assert_eq!(
            guarded_location(Some("nt!Symbol".into()), &None, None).unwrap(),
            "nt!Symbol"
        );
    }
}
