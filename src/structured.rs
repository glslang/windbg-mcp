//! The typed half of a tool result: what a program reads, beside the text a person reads.
//!
//! Every tool in this server has always answered with prose — a rendered pool table, a
//! `VERDICT: HIT` line, a `session_id:` line at the bottom of an opener's report. That is the
//! right answer for a model and for a human, and it is a bad API: the MessageManager batch
//! client and its regression test had to match on `allocation(s)`, on module-name substrings and
//! on the exact spelling of a session line, so a rewording here broke automation there without
//! any debugger behaviour changing at all ([#84](https://github.com/glslang/windbg-mcp/issues/84)).
//!
//! So the tools listed in that issue now emit **both**: the same text as before, plus MCP
//! `structuredContent` built from the types below, and an `outputSchema` in `tools/list`
//! describing it. The text is unchanged, deliberately — this adds a channel rather than
//! replacing one.
//!
//! **The doc comments below do not reach that schema**, and are not meant to: `schemars` inlines
//! every type into the `$defs` of every tool that can reach it, so one paragraph here was shipping
//! thirty-three times to a field no model is given and no validator reads. [`crate::schema`] takes
//! them out and says why. Write them for whoever edits this file;
//! `docs/structured-results.md` is where a caller reads the same facts.
//!
//! # Where the values come from
//!
//! Almost nothing here is parsed out of debugger output. The native types are built from values:
//! dbgscope's `RunToOutcome`, `Register`, `Module`, `BreakpointInfo`, `PoolSpan` and
//! `WalkCoverage` on the worker side, and this server's own `SessionSnapshot`/`Release` on the
//! supervisor side. The deliberate exception is the opt-in managed-code contract: DbgEng exposes
//! no equivalent typed SOS interface, so those types are parsed from a small, version-labelled
//! `sos_text_v1` command set and carry the runtime, provider version and source command in every
//! section. Unknown provider output is a visible status, never an empty typed answer.
//!
//! The native rule is the one the counts in [#77](https://github.com/glslang/windbg-mcp/issues/77)
//! were fixed by, pointed at results instead of at counts: a figure re-derived from a rendering
//! measures the rendering. Where a native value did not exist upstream it was added there first —
//! this is why dbgscope grew `register_values`, `modules`, `breakpoints` and `WalkCoverage`.
//!
//! # One address representation
//!
//! Every address, and every register-sized value, is a **`0x`-prefixed, lowercase, 16-digit
//! zero-padded hex string** — `"0xfffff8031ab10000"`. One representation, everywhere, and a
//! string rather than a JSON number because a `u64` above 2^53 does not survive a JSON parser
//! that reads numbers as doubles, which is most of them. Zero-padded because clients sort and
//! group these, and `0x9f` sorting after `0xfffff803…` is a bug waiting in every consumer. The
//! debugger's own backtick form (`fffff803`1ab10000`) stays in the text and appears nowhere here.
//!
//! # Errors
//!
//! A failing tool still returns an MCP tool-execution error carrying the same text. It also
//! carries structured content — the `error` branch of [`Outcome`] — so a caller can branch on
//! [`ErrorCategory`] rather than on wording. Both branches are described by the one output
//! schema, which is why the discriminator exists: a client validating results against the schema
//! finds an error result conforms too.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::engine::{EngineError, SessionKind, SessionState};

/// One host-wide Windows performance-counter sample.
///
/// The raw tick is meaningful across processes only when every participant reports the same
/// frequency. M7 validates that contract before it uses a point timestamp; older trace records
/// omit their optional `host_qpc` field and therefore remain readable but cannot form a complete
/// M7 capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HostQpcSample {
    pub tick: u64,
    pub frequency: u64,
}

/// **Here rather than in `src/worker.rs`, which is where it was written and used.** Every
/// renderer this crate has extracted to be engine-free -- `device`, `ioctl`, `hazards` and
/// `surface` -- left that module and lost reach of this on the way out, and all four print strings
/// the *target* chose: a driver's `DriverName`, an object path, and the import and library names
/// read out of a hostile image's own import table. None of them escaped one until review found it
/// on the newest of the four. [`addr`] is the other formatting helper those modules share and was
/// already here, so this needs no module of its own.
///
/// (`sd` is **not** among them, though two commit messages on this branch said so: it parses a
/// security descriptor into values and renders nothing at all -- `device` renders what it parses.)
///
/// A string from **outside this server**, made safe to put in the listing: anything that could
/// break out of the row or the span it is printed in is rendered as an escape rather than acted on.
///
/// Two such strings, and the reason is the same for both. The listing is line-oriented and its rows
/// begin with an address, so a string carrying a line break prints as *two* lines â€” and the second
/// can be shaped exactly like a row, putting a module in the text that the values beside it do not
/// have. That is the one property this rendering exists to hold, and it must not depend on what a
/// caller typed or on what the target calls itself:
///
/// * **the caller's `filter`**, quoted into the note. Until #120 it was command text and
///   `reject_command_breakers` refused line breaks along with `;`; the command went, and the
///   refusal with it, which is what left this open.
/// * **the module and image names**, which come from the target. Windows file names exclude the
///   characters below `0x20`, and nothing else: a driver may legally be named with a `U+2028`, and
///   a target being *analysed* is the last place to assume it is not â€” this server is pointed at
///   malware on purpose.
///
/// Escaped rather than refused, because "nothing matches this" is a perfectly good answer to a
/// pattern no module is named, and because a module named something hostile still has to be
/// listable. It also covers `\r` and an ANSI escape for the same money, where refusing line breaks
/// would let those through to a terminal.
///
/// [`renderable`] is not Markdown escaping and does not try to be â€” the backtick is in the set
/// because it is the delimiter this listing quotes with, so a string carrying one can hand what
/// follows it to a Markdown-rendering client as markup.
pub(crate) fn renderable(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains(escapes_the_listing) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            // `escape_debug` leaves a *printable* character alone, and a backtick is printable: it
            // is escaped here for what it does to the container, not for what it is.
            '`' => out.push_str("\\u{60}"),
            c if escapes_the_listing(c) => out.extend(c.escape_debug()),
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Whether a character could put what follows it outside the row or the span it was printed in.
///
/// **Line breaks, in any renderer** â€” not only in [`str::lines`]. [`char::is_control`] is the
/// obvious test and is not enough: it is the `Cc` category, which holds `\n`, `\r`, `\u{b}`,
/// `\u{c}` and NEL, but *not* `U+2028 LINE SEPARATOR` or `U+2029 PARAGRAPH SEPARATOR` â€” which are
/// `Zl`/`Zp`, break a line in a Unicode-aware renderer, and are invisible to `lines()` and so to a
/// test written against it. Those two are the rest of Unicode's line-break set.
///
/// The controls that are *not* line breaks stay in for a second reason: an ESC in a listing is an
/// ANSI sequence a terminal acts on.
///
/// **And the backtick**, which is the listing's own quoting delimiter: a pattern containing one
/// closes the code span it was quoted into, and everything after it is markup to a client that
/// renders Markdown â€” `<br>` included, which is a line break this would otherwise never see.
fn escapes_the_listing(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '`')
}

/// Renders a value in this module's one address representation.
///
/// See the module docs: `0x`-prefixed, lowercase, zero-padded to 16 digits.
pub fn addr(value: u64) -> String {
    format!("{value:#018x}")
}

/// Shared PE matching metadata. This is not a cryptographic identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImageIdentity {
    pub timestamp: u32,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdb: Option<CoordinatePdb>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CoordinatePdb {
    pub guid: String,
    pub age: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unmatched: bool,
}

impl From<PdbInfo> for CoordinatePdb {
    fn from(pdb: PdbInfo) -> Self {
        Self {
            guid: pdb.guid,
            age: pdb.age,
            unmatched: pdb.unmatched,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImageCoordinate {
    pub module: String,
    pub image_name: String,
    pub identity: ImageIdentity,
    pub rva: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocationState {
    Mapped,
    Unmapped,
    AttributionFailed,
    ContextUnavailable,
}

/// What a source-line lookup established for one instruction address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Resolved,
    Unavailable,
    Stopped,
}

/// Source attribution recorded in a PDB.
///
/// A file name is not evidence that the source text exists on this machine; `set_source_path`
/// configures where DbgEng looks for that separate artifact.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SourceAttribution {
    pub state: SourceState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub displacement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CurrentLocation {
    pub location_state: LocationState,
    pub address: Option<String>,
    pub thread: Option<u32>,
    pub processor: Option<u32>,
    pub coordinate: Option<ImageCoordinate>,
    pub source: SourceAttribution,
    /// The full debugger selection this location was read from.
    pub context: ContextIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LookupState {
    Resolved,
    Unavailable,
    Stopped,
}

/// A numeric MASM expression evaluated in an identified debugger context.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Evaluation {
    pub expression: String,
    pub state: LookupState,
    pub width_bits: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsigned: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed: Option<String>,
    /// The other symbols of the name given, none of which the value is from. All of them where there
    /// is no value.
    ///
    /// Absent when that name has no other symbol, and when the expression is not a name, or a name
    /// and an offset. Not looked for when the evaluation was [`Self::stopped`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_symbols: Option<OtherSymbols>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    pub context: ContextIdentity,
    pub restoration: ContextRestoration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SymbolQueryKind {
    Exact,
    Nearest,
    Pattern,
}

/// One resolved symbol and its image-stable coordinate.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SymbolRecord {
    pub name: String,
    pub address: String,
    /// On an exact query, whether its name has more than one address. A row for each is beside it.
    pub ambiguous: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub displacement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coordinate: Option<ImageCoordinate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution_error: Option<String>,
}

/// Exact, nearest, or wildcard symbol lookup through DbgEng's typed symbol interfaces.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SymbolQueryResult {
    pub query: SymbolQueryKind,
    pub requested: String,
    pub state: LookupState,
    pub symbols: Vec<SymbolRecord>,
    /// Whether the matcher had another row beyond the request's limit.
    pub truncated: bool,
    /// Whether the engine reached the end of this query rather than a limit or interruption.
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    pub context: ContextIdentity,
    pub restoration: ContextRestoration,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TypeFieldInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspection_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TypeLayoutInfo {
    pub type_id: u32,
    pub name: String,
    pub size: u32,
    pub fields: Vec<TypeFieldInfo>,
}

/// Raw bytes read through a resolved type and address.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TypeInstance {
    pub state: LookupState,
    pub address: String,
    pub type_size: u32,
    pub read_size: u32,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
}

/// PDB layout and an optional typed instance read.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TypeInspection {
    pub requested_type: String,
    pub module: ModuleInfo,
    pub state: LookupState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<TypeLayoutInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<TypeInstance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    pub context: ContextIdentity,
    pub restoration: ContextRestoration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VariableState {
    Available,
    OptimizedAway,
    Unavailable,
    Unreadable,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ScopeVariable {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub register: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub state: VariableState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub is_argument: bool,
    pub is_local: bool,
}

/// Arguments and locals read from one explicitly selected frame.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Locals {
    pub state: LookupState,
    pub variables: Vec<ScopeVariable>,
    pub total: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    pub context: ContextIdentity,
    pub restoration: ContextRestoration,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SourcePath {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MemoryRead {
    pub address: String,
    pub requested_size: u32,
    pub read_size: u32,
    /// Why the read stopped short of `requested_size`, when it did.
    ///
    /// **Present because `read_size` cannot answer it.** A read that ran out of time and one a
    /// caller interrupted both come back with fewer bytes and nothing else to tell them apart, and
    /// the next move differs: a deadline says ask for the rest, or for this range with a longer
    /// call timeout; a request says the caller already knows. Absent means the whole range was
    /// read — a range the *target* could not answer for is the `error` branch, not a short read
    /// here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    pub data: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WriteVerification {
    Confirmed,
    Mismatch,
    Unavailable,
}

/// One virtual-memory mutation, including the evidence read on both sides of it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MemoryWrite {
    pub address: String,
    pub previous: String,
    pub requested: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
    /// The count DbgEng reported writing. It may be shorter than `requested` even when the engine
    /// call itself succeeded.
    pub reported_written: u32,
    pub verification: WriteVerification,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readback_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readback_stopped: Option<WalkHalt>,
    pub context: ContextIdentity,
    pub restoration: ContextRestoration,
}

/// One full integer-register mutation and its immediate readback.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegisterWrite {
    pub name: String,
    pub previous: String,
    pub requested: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readback_error: Option<String>,
    pub verified: bool,
    pub context: ContextIdentity,
    pub restoration: ContextRestoration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventFilterKind {
    SpecificEvent,
    SpecificException,
    ArbitraryException,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EventFilterExecution {
    Break,
    SecondChanceBreak,
    Output,
    Ignore,
    Remove,
    Other { code: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EventFilterContinuation {
    Handled,
    NotHandled,
    Other { code: u32 },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EventFilterInfo {
    pub index: u32,
    #[serde(flatten)]
    pub kind: EventFilterKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception_code: Option<String>,
    pub execution: EventFilterExecution,
    pub continuation: EventFilterContinuation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument: Option<String>,
}

impl From<&dbgscope::dbgeng::EventFilter> for EventFilterInfo {
    fn from(filter: &dbgscope::dbgeng::EventFilter) -> Self {
        use dbgscope::dbgeng::{
            EventFilterContinuation as Continuation, EventFilterExecution as Execution,
            EventFilterKind as Kind,
        };
        Self {
            index: filter.index,
            kind: match filter.kind {
                Kind::SpecificEvent => EventFilterKind::SpecificEvent,
                Kind::SpecificException => EventFilterKind::SpecificException,
                Kind::ArbitraryException => EventFilterKind::ArbitraryException,
            },
            name: filter.name.clone(),
            exception_code: filter.exception_code.map(|code| format!("{code:#010x}")),
            execution: match filter.execution {
                Execution::Break => EventFilterExecution::Break,
                Execution::SecondChanceBreak => EventFilterExecution::SecondChanceBreak,
                Execution::Output => EventFilterExecution::Output,
                Execution::Ignore => EventFilterExecution::Ignore,
                Execution::Remove => EventFilterExecution::Remove,
                Execution::Unknown(code) => EventFilterExecution::Other { code },
            },
            continuation: match filter.continuation {
                Continuation::Handled => EventFilterContinuation::Handled,
                Continuation::NotHandled => EventFilterContinuation::NotHandled,
                Continuation::Unknown(code) => EventFilterContinuation::Other { code },
            },
            command: filter.command.clone(),
            second_command: filter.second_command.clone(),
            argument: filter.argument.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EventFilterList {
    pub filters: Vec<EventFilterInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EventFilterChange {
    /// The filter after mutation, absent when removal was confirmed or readback was unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<EventFilterInfo>,
    /// `true` for a confirmed removal, `false` for a set/change (or a removal that remained), and
    /// `null` when a removal request was accepted but its readback failed.
    pub removed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readback_error: Option<String>,
}

/// A tool's typed answer: the payload, or why there is none.
///
/// Internally tagged on `status`, so both branches are objects of the same schema and a client
/// switches on one field. The alternative — omitting structured content on failure — leaves the
/// one case a caller most needs to branch on (did this work?) answerable only by reading prose.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome<T> {
    /// The tool did what was asked; the payload is the answer.
    Ok(T),
    /// It did not, and `error` says what kind of failure it was.
    Error(Failure),
}

impl<T> Outcome<T> {
    /// The error branch, naming the session the failure is about (where there is one).
    pub fn failed_in(
        category: ErrorCategory,
        message: impl Into<String>,
        session_id: Option<String>,
    ) -> Self {
        Self::failed_printing(category, message, None, session_id)
    }

    /// [`Self::failed_in`] for a failure that carries what the debugger printed.
    pub fn failed_printing(
        category: ErrorCategory,
        message: impl Into<String>,
        engine_output: Option<&str>,
        session_id: Option<String>,
    ) -> Self {
        Self::Error(Failure {
            error: FailureDetail {
                category,
                message: message.into(),
                engine_output: engine_output.map(str::to_string),
                session_id,
            },
        })
    }
}

/// The `error` branch of [`Outcome`].
///
/// One level of nesting so the payload's own fields can never collide with the failure's: a
/// success and a failure are the same JSON object here, and a payload with a `message` field
/// would otherwise silently shadow this one.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Failure {
    pub error: FailureDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FailureDetail {
    /// What kind of failure this is. Stable across rewordings of `message`.
    pub category: ErrorCategory,
    /// This server's account of the failure. The text content of the same result is this, with
    /// `engine_output` above it when there is one.
    pub message: String,
    /// What the debugger printed during the command that failed: its echo, whatever earlier
    /// segments of the command printed, and the line saying why — then, where the command left
    /// the target running, what the pump to a stop printed after it. Kept apart from `message`
    /// because the code in that says little on its own — `0x80040205` answers a mistyped command,
    /// an argument naming nothing and `||1s` on a system not yet loaded alike. Present only on a
    /// `debugger` failure of a command the caller's own text reached, or an `interrupted` one whose
    /// command failed as the break landed, and only when the engine printed something.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_output: Option<String>,
    /// The session the failure is about, where the failure has one — including the openers
    /// that fail *after* creating a target, where this handle is the only way to reach it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// `crash_triage`'s refusal on a user-mode session, without the pointer to what to read instead.
///
/// Shared so the server can recognise this exact message and append that pointer only where the
/// surface serves the tools it names ([`crate::server::WindbgServer`]'s `crash_triage`) — an
/// equality against one constant rather than a sniff at prose. The worker cannot append it
/// itself: it owns one session and has never heard of the client's surface, which is the same
/// reason an opener's summary crosses the pipe as facts. See `SUMMARY_NOTES`.
pub const USER_MODE_NO_BUG_CHECK: &str = "this is a user-mode session, which has no bug check: \
     `crash_triage` reads the kernel bug check data a crash dump or a bug-checked live kernel \
     carries.";

/// `exception_triage`'s refusal on a kernel session, without the pointer to what to read instead.
///
/// [`USER_MODE_NO_BUG_CHECK`]'s mirror, and the same mechanism for the same reason: the worker
/// owns one session and has never heard of the client's surface, so the pointer is appended by the
/// server where `self.surface` is, against an equality with this constant rather than a sniff at
/// prose.
pub const KERNEL_MODE_NO_EXCEPTION: &str = "this is a kernel session, whose fault is a bug check \
     rather than a user-mode exception: a kernel crash dump carries no stored event at all, and \
     the engine reads its bug check through a different call entirely.";

/// Why a tool call failed, as a value a caller can branch on.
///
/// Deliberately coarse. These are the distinctions that change what a caller *does* next, and
/// nothing finer: a category nobody can act on differently is a category that will drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    RecoveryRequired,
    /// The call was refused here, before it reached a debugger: a malformed number, an operand
    /// carrying a command separator, two arguments that cannot both be given. Fix the argument.
    InvalidArgument,
    /// The debugger ran it and it failed — an unresolvable symbol, an unreadable address, a
    /// target in the wrong state. Actionable, but by changing what is asked, not how.
    Debugger,
    /// The wait for this call's result expired. The job was abandoned by the *waiter*, not by
    /// the worker: it may still be running, and anything whose retry has side effects must
    /// treat it as possibly-done. `session_status` says what became of it.
    Timeout,
    /// The work was stopped on request — an `interrupt`, or a Ctrl+Break reaching the engine.
    /// Not a failure of the target: somebody asked for this.
    Interrupted,
    /// The work was never started, because too little of the call's budget was left to do it and
    /// report back. Nothing was read and nothing changed — which is what separates this from
    /// [`Self::Timeout`], where the job may well still be running. Retry on an idle session, or
    /// raise the server's call timeout.
    NotRun,
    /// The handle named no session this server will run the call against: it was ended, its
    /// target was replaced under it, **its target went away** — the process ran to completion, or
    /// a command released it — it never existed, or nothing is open at all. Release it and open
    /// again; no change to what was asked will help.
    StaleSession,
    /// The engine process holding this session is gone. The session is unrecoverable; opening
    /// again gets a fresh one.
    WorkerLost,
    /// No session slot was free, so nothing was opened. End a session and retry.
    Capacity,
    /// The session has a run in flight: `continue_async` set the target going and it has not
    /// stopped. Nothing about the call was wrong, and nothing read from a moving target would
    /// mean anything — wait for the stop, break the target in, or end the session.
    TargetRunning,
}

impl ErrorCategory {
    /// The category an engine-level failure falls into.
    ///
    /// A `match` rather than a string test, so a new [`EngineError`] variant is a compile error
    /// here instead of an `internal` that quietly swallows it.
    pub fn of(error: &EngineError) -> Self {
        match error {
            EngineError::Debugger(_) | EngineError::DebuggerWithOutput { .. } => Self::Debugger,
            EngineError::Timeout(_) => Self::Timeout,
            EngineError::Stale(_) => Self::StaleSession,
            EngineError::Lost(_) => Self::WorkerLost,
            EngineError::Interrupted { .. } => Self::Interrupted,
            EngineError::NotRun(_) => Self::NotRun,
            EngineError::InvalidArgument(_) => Self::InvalidArgument,
            EngineError::TargetRunning(_) => Self::TargetRunning,
            EngineError::RecoveryRequired(_) => Self::RecoveryRequired,
        }
    }
}

// ---- sessions -------------------------------------------------------------

/// The content written by `create_dump`.
///
/// User minidump additions are explicit because each one materially changes what a later
/// debugger can answer. The other variants are the complete user dump and DbgEng's three kernel
/// dump qualifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DumpContent {
    UserMini {
        #[serde(default)]
        full_memory: bool,
        #[serde(default)]
        handle_data: bool,
        #[serde(default)]
        unloaded_modules: bool,
        #[serde(default)]
        indirect_memory: bool,
        #[serde(default)]
        data_segments: bool,
        #[serde(default)]
        process_thread_data: bool,
        #[serde(default)]
        private_read_write_memory: bool,
        #[serde(default)]
        full_memory_info: bool,
        #[serde(default)]
        thread_info: bool,
        #[serde(default)]
        code_segments: bool,
    },
    UserFull,
    KernelSmall,
    KernelSummary,
    KernelFull,
}

/// The file found at the requested path after a dump-write attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DumpFileState {
    /// `None` when metadata itself could not be read, so absence is not inferred.
    pub exists: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_error: Option<String>,
}

/// DbgEng's execution status around a dump-write attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DumpExecutionState {
    pub code: u32,
    pub state: String,
}

/// Whether dump capture changed the target's execution status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DumpTargetState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<DumpExecutionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<DumpExecutionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unchanged: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_error: Option<String>,
}

/// A completed dump capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DumpCapture {
    pub path: String,
    pub content: DumpContent,
    pub overwrite: bool,
    pub file: DumpFileState,
    pub target: DumpTargetState,
}

/// A failed dump write which still reports what exists at the path and what state the target is
/// in. DbgEng may create a partial file before returning an error, so absence is never inferred.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DumpCaptureFailure {
    pub error: FailureDetail,
    /// Absolute final path once the worker resolved it. Absent when routing failed before the
    /// worker could inspect the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Selected content once the request reached the worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<DumpContent>,
    /// Effective overwrite policy once the request reached the worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overwrite: Option<bool>,
    /// Post-attempt file evidence. Absent when no completed worker result was available, including
    /// a timeout whose write may still be running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<DumpFileState>,
    /// Execution status around the attempt. Absent when no completed worker result was available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<DumpTargetState>,
}

/// `create_dump`'s result. A completed attempt's failure branch carries evidence that the generic
/// tool failure cannot: whether a file now exists and whether the target's execution status
/// changed. Those fields remain absent when routing failed or a timeout left the worker running.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DumpOutcome {
    Ok(DumpCapture),
    Error(DumpCaptureFailure),
}

/// What an opener produced.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OpenOutcome {
    Ok(OpenedSession),
    Error(OpenFailure),
}

/// `attach_process` uses the ordinary opened-session shape and adds candidate PIDs only to an
/// ambiguous name refusal. Keeping that one field out of [`OpenFailure`] avoids inlining it into
/// every unrelated opener's output schema.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AttachOutcome {
    Ok(OpenedSession),
    Error(AttachFailure),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OpenedSession {
    /// The handle to pass as `session_id` on later calls. Previously recoverable only by
    /// finding the `session_id:` line in the report text.
    pub session_id: String,
    pub kind: SessionKindName,
    /// What was opened — a path, a pid, a redacted connection label. Never carries a debug key.
    pub target: String,
    /// A generated debugger connection the caller is meant to hand to another local process.
    /// Present only for the standalone Secure Kernel KD facade. It is absent from ordinary
    /// kernel attaches (whose connection may carry a key) and from the composite Secure Kernel
    /// debugger (whose private pipe must remain supervisor-owned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    /// The opener's own diagnostic (`vertarget`, `r`, the TTD lifetime query), verbatim, with
    /// [`Self::summary`] rendered under it.
    pub report: String,
    /// The same few facts as values.
    pub summary: TargetSummary,
    /// What the profile named in the request claims about this target, when one was named. Absent
    /// for every other opener, and for an `attach_kernel` given a raw `connection`.
    ///
    /// Beside [`Self::summary`] on purpose: the claim and the finding are only useful together,
    /// and a client holding both can see whether they agree without parsing a label.
    ///
    /// Boxed — which JSON never sees — for the same reason [`TargetSummary::primary_module`] is:
    /// this struct travels as one variant of [`OpenOutcome`], whose other variant is a fraction
    /// of its size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Box<ProfileFacts>>,
}

/// What `open_sk_capture` produced.
///
/// **Its own outcome rather than a field on [`OpenOutcome`], and the reason is a measurement.**
/// [`TargetSummary`] is reached by the output schema of all seven openers, and `schemars` inlines
/// every type a schema can reach into that schema's own `$defs` — so a [`SecureKernelReport`] held
/// there is inlined seven times over. Measured while it was: the `tools/list` payload went from
/// 268 KB to **341 KB**, 73 KB of schema no model reads, for one tool's answer. Here it appears
/// once.
///
/// The **failure** branch is deliberately the same [`OpenFailure`] every other opener answers with:
/// the two enums serialize their error branch identically, so the supervisor's one failure path
/// produces content that validates against both schemas and a client switching on `status` reads
/// one shape.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SkOpenOutcome {
    Ok(SkOpenedSession),
    Error(OpenFailure),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkOpenedSession {
    /// The handle to pass as `session_id` on later calls.
    pub session_id: String,
    pub kind: SessionKindName,
    /// The capture this session reads, as the caller named it.
    pub target: String,
    /// The decode as a report, with [`Self::capture`] rendered from the same values.
    pub report: String,
    /// What this session **cannot** do that a caller would otherwise assume it can: a capture with
    /// no VTL1 in it, a walk that identified no Secure Kernel, symbols that were asked for and did
    /// not load. Absent when there is nothing to say.
    ///
    /// Carried as a field for [`TargetSummary::limitation`]'s reason: a structured-aware client
    /// forwards `structuredContent` and drops the text, so a limitation stated only in the report
    /// is one half the clients never see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
    /// Boxed — which JSON never sees — because this struct is one variant of an enum whose other
    /// is a fraction of its size, the same reason [`TargetSummary::primary_module`] is.
    pub capture: Box<SecureKernelReport>,
}

/// What a caller reads off an open every single time: which build, where the kernel is, and —
/// for a crash dump — which bug check.
///
/// This is the *replacement* for the module table openers used to print. That table is 227 lines
/// on the kernel dump this repo ships, it arrived unprompted, and an agent opening five dumps in a
/// session paid for it five times to answer three questions this struct answers in four fields
/// ([#105](https://github.com/glslang/windbg-mcp/issues/105)). The inventory itself belongs to
/// `modules`, which is where it now stays until somebody asks.
///
/// **Every field is optional, and each is absent for its own reason** rather than because the open
/// failed: an open that produced a target hands back everything it could read about it. A
/// user-mode target has no bug check data at all, a freshly attached kernel may have nothing but
/// `nt` in the engine's inventory yet (#85), and a read that fails costs its own field and nothing
/// else.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct TargetSummary {
    /// Whether the engine calls this a kernel target. Absent only if the query itself failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_mode: Option<bool>,
    /// Kernel identity inferred from the engine's primary module (`nt` or `hv`). Absent for
    /// user mode, unknown target types, or an unrecognised/missing kernel module inventory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_target: Option<KernelTarget>,
    /// How many modules the engine holds **at this moment**, which is what makes it worth
    /// carrying: a fresh kernel attach can report one. The table is `modules`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modules_loaded: Option<usize>,
    /// The image this target is *about*: `nt` on Windows or `hv` on a hypervisor target; on a user-mode
    /// one the first image the engine lists, which is the process's own executable. A base to
    /// compute `module+RVA` against without asking for the whole table first.
    ///
    /// One row of exactly what `modules` returns, rather than a name/base pair of its own, so a
    /// consumer reads one module shape everywhere. Boxed — which JSON never sees — because this
    /// summary travels inside two enums whose other variants are a fraction of its size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_module: Option<Box<ModuleInfo>>,
    /// The bug check this target stopped on, when it stopped on one — read from the engine's
    /// `ReadBugCheckData`, not from `!analyze`. Absent for a user-mode target, a live kernel that
    /// has not crashed, and a kernel dump that is not a crash dump. `crash_triage` is the same
    /// code with the stack and the faulting driver beside it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bug_check: Option<BugCheckInfo>,
    /// Something this session **cannot** do that a caller would otherwise assume it can, and what
    /// to do about it. Absent when there is nothing to say, which is the ordinary case.
    ///
    /// Carried as a field rather than left in the summary's prose because a structured-aware
    /// client forwards `structuredContent` and drops the text block, so a limitation stated only
    /// in the sentence is one half the clients never see (`FOLLOWUPS.md` item 43). It names no
    /// tool, for the reason that item gives: this is built in the worker, which owns one session
    /// and has never heard of the caller's surface.
    ///
    /// Examples: an engine of the wrong architecture for a 32-bit target's SOS extension, or a
    /// hypervisor target where NT-specific inspection does not apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KernelTarget {
    Windows,
    Hypervisor,
}

impl KernelTarget {
    /// How this reads in a label, and the spelling a connection profile's `role` is written in
    /// (`crate::kdconn`). One definition, so a profile cannot declare a word a report never uses.
    pub fn label(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Hypervisor => "hypervisor",
        }
    }

    /// How this target is named in a **sentence**, with the module the fact was read from.
    ///
    /// Separate from [`Self::label`], which is the configuration's spelling. A hypervisor is not a
    /// kernel, so a message that composes `label` into "a hypervisor kernel" is wrong about the
    /// very thing it is correcting.
    pub fn described(self) -> &'static str {
        match self {
            Self::Windows => "the Windows kernel (`nt`)",
            Self::Hypervisor => "a hypervisor (`hv`)",
        }
    }
}

/// What a kernel connection profile claims about the target it reaches, beyond how to dial it.
///
/// **Configuration, not findings**, and the distinction is the point. `role` is checkable — an
/// attach derives the same fact from the engine's primary module, and this server says so in the
/// session's `limitation` when the two disagree — while `guest` and `note` are the operator's word
/// and nothing else: no debugger question asks two endpoints whether they are the same machine.
///
/// Carried as values rather than only inside the session's `target` label because `guest` exists
/// to be *acted* on — pairing two sessions as two endpoints of one machine is something a client
/// does, not something it reads.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProfileFacts {
    /// The profile's name as configured, which is what `attach_kernel`'s `profile` takes.
    pub name: String,
    /// Which kind of kernel this profile says its endpoint reaches. Compare it against
    /// [`TargetSummary::kernel_target`]: that one is what the attach found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<KernelTarget>,
    /// A name shared by every profile reaching one machine, so two endpoints of one guest can be
    /// told from two unrelated targets. Unverified — this server has no way to check it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<String>,
    /// Whatever else the operator wrote about this endpoint. Unverified, and scrubbed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// What this profile tried to say and this server would not report, one sentence each: a field
    /// whose value is not one of its kind, a member it does not know, or a field two spellings of
    /// this name disagreed about.
    ///
    /// Here because the rule that a malformed field costs **that field** and not the profile only
    /// works if the loss is *said*: a profile that resolves puts nothing on the configuration
    /// report, which is rendered on the refusal paths, so without this an operator's typo'd `role`
    /// is silently absent and the attach looks entirely ordinary (Codex, PR #367). Empty in the
    /// ordinary case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored: Vec<String>,
}

/// A failed open, and the one thing a caller must know about it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OpenFailure {
    pub error: FailureDetail,
    /// Whether a target was created or claimed. This is the field that decides whether opening
    /// again is a recovery or a second attach: getting it wrong means two processes, or two
    /// dials at one KD link.
    pub target: TargetCreated,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AttachFailure {
    pub error: FailureDetail,
    pub target: TargetCreated,
    /// Exact executable-name matches when the supervisor could not choose one PID safely.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<ProcessCandidate>,
}

/// One exact executable-name match returned when `attach_process` cannot choose a PID safely.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProcessCandidate {
    pub pid: u32,
    pub executable: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetCreated {
    /// Nothing was created or claimed. The slate is clean and opening again is correct.
    No,
    /// The target exists — the dump is loaded, the process is spawned, the connection is taken
    /// — and something after that failed. Do not open again; use the handle, or `end_session`.
    Yes,
    /// The wait was abandoned but the open was not: it is still running and may still land.
    /// `session_status` on the handle says which it became.
    Pending,
    /// Controller ownership is unresolved; late completion cannot make the handle usable.
    /// Inspect the target out of band and follow the explicit recovery handoff instructions.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionKindName {
    Dump,
    Trace,
    Kernel,
    KernelLocal,
    Process,
    Launch,
    /// A Hyper-V capture read for its Secure Kernel (VTL1), which is a file and has no
    /// debuggee: nothing executes, and the debugger tools are refused on it.
    SecureKernel,
    /// A live, one-VP Secure Kernel controller. Its worker owns the provider and any temporary
    /// `vmwp` debugger attachment; only epoch-bound VTL1 operations are accepted.
    SecureKernelLive,
    /// A server-managed Secure Kernel KD facade whose execution lease belongs to WinDbg.
    SecureKernelKd,
}

impl From<SessionKind> for SessionKindName {
    fn from(kind: SessionKind) -> Self {
        match kind {
            SessionKind::Dump => Self::Dump,
            SessionKind::Trace => Self::Trace,
            SessionKind::Kernel => Self::Kernel,
            SessionKind::KernelLocal => Self::KernelLocal,
            SessionKind::Process => Self::Process,
            SessionKind::Launch => Self::Launch,
            SessionKind::SecureKernel => Self::SecureKernel,
            SessionKind::SecureKernelLive => Self::SecureKernelLive,
            SessionKind::SecureKernelKd => Self::SecureKernelKd,
        }
    }
}

/// What `session_status` reports.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionsReport {
    /// The live sessions, or the single session asked about. Empty when nothing is open.
    pub sessions: Vec<SessionInfo>,
    /// How many sessions this server will hold at once.
    pub max_sessions: u32,
    /// The handle this call asked about, when it named one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asked: Option<String>,
    /// True when `asked` names no session this server is holding — never issued here, or closed
    /// long enough ago to have aged out of the history. `sessions` is then empty, which on its
    /// own is indistinguishable from "it closed".
    pub unknown_handle: bool,
}

/// What `server_log` reports: a page of the server's own log, and enough about the ring behind it
/// to tell "nothing happened" from "it scrolled past".
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LogReport {
    /// Oldest first, which is reading order.
    pub records: Vec<LogRecord>,
    /// How many matched the filter before `limit` clipped it. Greater than `records.len()` means
    /// the oldest matches were left behind, not that they do not exist.
    pub matched: u32,
    /// Pass as `since` next time to get only what is new. It advances even when this page is
    /// empty, so polling a quiet server does not re-read the same tail.
    pub next_since: u64,
    /// How many records the buffer holds, and how many it can. Set the capacity with
    /// `WINDBG_MCP_LOG_BUFFER`.
    pub held: u32,
    pub capacity: u32,
    /// The oldest `seq` still buffered. A `since` older than this is the only way to find out
    /// that records were evicted between two calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oldest_seq: Option<u64>,
}

/// One log record.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LogRecord {
    /// Filing order within this server run, gapless unless records were evicted.
    pub seq: u64,
    /// When it was logged, in the process that logged it — RFC 3339, UTC, to the millisecond.
    /// A worker's record is stamped in the worker, so `at` and `seq` can disagree by the width of
    /// a pipe write: `at` says when, `seq` says in what order it was filed.
    pub at: String,
    pub level: crate::logbridge::Level,
    /// The session a worker's record is about. Absent for the supervisor's own records — the
    /// session registry, the listener, the tool surface — which are *about* sessions without
    /// belonging to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// The `tracing` target, which says which part of the server spoke.
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionInfo {
    pub session_id: String,
    pub kind: SessionKindName,
    /// What this session holds, as it can safely be described: a kernel connection appears with
    /// its key redacted, exactly as in the text.
    pub target: String,
    /// The claims of the profile this session was opened with, if it was opened with one.
    ///
    /// Held from the open rather than re-read, because the configuration can change under a
    /// running session and what this one was opened with is the fact worth reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileFacts>,
    /// The pid of the engine process that owns it — one process per session.
    pub engine_pid: u32,
    pub state: SessionStateInfo,
    /// How long it has been in that state.
    pub in_state_for_ms: u64,
    /// How long since it was opened.
    pub age_ms: u64,
    /// Whether a call that names no session is routed here.
    pub current: bool,
    /// Whether it still occupies a session slot (unresolved kernel reservations do too).
    pub live: bool,
    /// The run this session has outstanding, if any — started by `continue_async` and held until
    /// something starts another.
    ///
    /// Here rather than in a tool of its own, because "what is this session doing" is the question
    /// this report already answers and a second tool would be a second answer to it. While
    /// `stopped` is false the session refuses every tool that reads the target, which is otherwise
    /// only discoverable by being refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionInfo>,
}

/// A session's state, with the one derived fact a caller cannot compute for itself.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SessionStateInfo {
    /// Controller retained; target state is unknown and ordinary operations are refused.
    KernelUnresolved { why: String },
    /// Live VTL1 cleanup was not confirmed. Ordinary operations are refused and the worker is
    /// retained when available so teardown can be retried without discarding adapter state.
    LiveControlUnresolved { why: String },
    /// Current server-managed Secure Kernel KD lifecycle phase.
    SecureKernelKd {
        phase: crate::proto::SecureKernelKdPhase,
    },
    /// The open has started; nothing has been created or claimed yet.
    Opening,
    /// The target has been created or claimed and the debugger is waiting for it to break in.
    Attaching {
        /// Whether this wait has no timeout and cannot be interrupted — true for a live kernel
        /// attach, which parks until its target dials in or the session is reclaimed.
        waits_indefinitely: bool,
        /// Whether it has been waiting longer than a healthy open ever takes. The state alone
        /// cannot distinguish a KD link coming up from a guest that was never booted in debug
        /// mode; how long it has been waiting can, and the two need opposite responses.
        overdue: bool,
    },
    /// Open and ready for work.
    Open,
    /// The open failed and never created anything.
    Failed { why: String },
    /// The handle was retired: it no longer names the target it was issued for.
    ///
    /// **Says nothing about what the engine process holds now**, which is the third place this
    /// state is worded and the third that claimed it still held one. `.detach`, `q` and `qd` are
    /// on the retiring list and leave no target at all; the observed replacements do leave one.
    /// The three renderers are here, `engine::stale_handle` and `server::describe_session` — a
    /// fourth should say what is true of both, or say nothing.
    Retired { why: String },
    /// Ended.
    Closed { why: String },
}

impl SessionStateInfo {
    /// Builds the state, given the two facts only the server knows.
    pub fn of(state: &SessionState, waits_indefinitely: bool, overdue: bool) -> Self {
        match state {
            SessionState::KernelUnresolved(why) => Self::KernelUnresolved { why: why.clone() },
            SessionState::LiveControlUnresolved(why) => {
                Self::LiveControlUnresolved { why: why.clone() }
            }
            SessionState::SecureKernelKd(phase) => Self::SecureKernelKd { phase: *phase },
            SessionState::Opening => Self::Opening,
            SessionState::Attaching => Self::Attaching {
                waits_indefinitely,
                overdue,
            },
            SessionState::Open => Self::Open,
            SessionState::Failed(why) => Self::Failed { why: why.clone() },
            SessionState::Retired(why) => Self::Retired { why: why.clone() },
            SessionState::Closed(why) => Self::Closed { why: why.clone() },
        }
    }
}

/// What `end_session` did.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionEnded {
    /// Requires out-of-band verification/recovery; this response is not a confirmed detach.
    #[serde(default)]
    pub recovery_required: bool,
    pub session_id: String,
    /// Whether the worker let go of the target itself. False when it had to be killed holding
    /// it — the live-kernel attach that cannot be interrupted is the case this exists for.
    pub released: bool,
    /// Whether the engine process was terminated rather than exiting on its own.
    pub worker_terminated: bool,
    /// How long the worker was given to let go before it was terminated, when it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waited_ms: Option<u64>,
    /// Whether the target process outlived the session, where the session had one.
    ///
    /// `true` for a process this server **attached** to: it was detached and left running.
    /// `false` for one this server **launched** — a launch does not outlive its session — and for
    /// either where the session had to be terminated still holding its target, since terminating
    /// a debugger is not a detach and the kernel takes the debuggee.
    ///
    /// **A live kernel answers this too**, and used to be absent from it. `true` where it was
    /// resumed and actively detached; `false` where the resume did not take, which leaves it
    /// halted at a break with one processor stopped and the rest spinning — the text says so and
    /// names `qd` as the way out. The old reading was that a kernel is not a process and so has
    /// nothing to report, which is true of the word and wrong about the question: running or
    /// halted is exactly what this field asks, and for a kernel it is the only fact about a
    /// teardown worth acting on.
    ///
    /// Absent where the session had nothing that outlives it: a dump or a trace.
    ///
    /// **It answers what the caller has to act on, not what caused it.** A launched process that
    /// had already run to completion reads `false` like one the teardown took, because both mean
    /// "nothing of yours is still running" — which is the question, and the only one this field is
    /// asked at a moment that can answer it. Which of the two happened was reported when it
    /// happened, by the resume that saw the target go (`StopReport::target_gone`).
    ///
    /// Here as well as in the text because a client that forwards `structuredContent` drops the
    /// text, and this is the one fact about a teardown that is not recoverable afterwards.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_left_running: Option<bool>,
}

// ---- execution ------------------------------------------------------------

/// What `run_to_address` established.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RunToReport {
    pub verdict: RunToVerdict,
    /// The address asked for, after resolution.
    pub target: String,
    /// Where the target actually stopped.
    ///
    /// Equal to [`Self::target`] on a `hit`, the other address on a `stopped_elsewhere`, and
    /// **absent** on a `timeout` or a `target_gone` — where there is no position to report and
    /// echoing the address asked for would say execution got there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<String>,
    /// The wait this verdict was reached under.
    pub timeout_ms: u32,
    /// The other symbols of the name the run was given, none of which it was to.
    ///
    /// Absent when that name has no other symbol, and when it was given none: an address, or an
    /// expression that is more than a name and an offset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_symbols: Option<OtherSymbols>,
    /// Where a TTD replay was put when this run was cut short on one, as [`StopReport::replay`]
    /// has it: on a `timeout`, and on a `stopped_elsewhere` that a break somebody asked for ended,
    /// whose [`Self::stopped_at`] is then where the run was put back to. Absent on every other
    /// target, on a `hit` and on a `target_gone`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayLanding>,
    /// The debugger text captured across the run.
    pub output: String,
}

/// Where a **TTD replay** was put when a run on it was cut short — at its bound, or by a break
/// somebody asked for (`FOLLOWUPS.md` item 125).
///
/// TTD does not leave an interrupted replay where it had got to. It says *"the current position is
/// approximately how far we had gone"* and then moves it somewhere of its own choosing — measured,
/// usually the trace's end for a forward run, past every breakpoint ahead, and now and then a
/// breakpoint itself, with no hit reported for any of them. A caller reading that as progress
/// concludes the breakpoint is never hit. So the run is put back where it started, which makes a
/// cut-short replay one that made no progress: the truth, since TTD threw the progress away.
///
/// A value here as well as a sentence in the text, because a client forwarding
/// `structuredContent` drops the text, and this is the field that says the stop's position is not
/// one the run reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReplayLanding {
    /// Whether the replay was travelled back to where the run started, and confirmed there — the
    /// position and the current thread both read back. `false` is the travel failing, which
    /// leaves it wherever TTD put it.
    pub rewound: bool,
    /// Where the replay is now, as `Sequence:Steps` in hex — the form TTD prints a position in and
    /// travels to. Absent when it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
    /// Where the run started, given only when the replay was **not** put back there: any
    /// breakpoint between this and [`Self::position`] may have been passed without being hit.
    /// Absent when it was put back (it is [`Self::position`] then), or could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
}

impl From<dbgscope::dbgeng::ReplayLanding> for ReplayLanding {
    fn from(landing: dbgscope::dbgeng::ReplayLanding) -> Self {
        use dbgscope::dbgeng::ReplayLanding as Engine;
        match landing {
            Engine::Rewound { to } => Self {
                rewound: true,
                position: Some(to.to_string()),
                started_at: None,
            },
            Engine::NotRewound { from, left_at } => Self {
                rewound: false,
                position: left_at.map(|at| at.to_string()),
                started_at: from.map(|at| at.to_string()),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunToVerdict {
    /// Execution reached the address.
    Hit,
    /// Another breakpoint or an exception stopped it first. `stopped_at` says where.
    StoppedElsewhere,
    /// It did not stop within the wait — the current input/state does not drive execution here.
    Timeout,
    /// The target went away before it reached anything: it ran to completion, or the session was
    /// released. Terminal — this session has nothing left to run — and it says nothing about
    /// whether the address was reachable.
    TargetGone,
}

/// Where a target ended up after a command that moves it (`g`, `p`, `t`, and the TTD reverses).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StopReport {
    /// The debugger command that was run.
    pub command: String,
    /// The instruction pointer after it, when the engine could be asked. Absent for a target
    /// that is running, gone, or has no thread context — which is not the same as zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<String>,
    /// The operating-system thread id [`Self::stopped_at`] belongs to. Absent where the engine
    /// would not answer — a target that has gone, or a stop with no thread context.
    ///
    /// Reported because a position on its own does not identify a stop: a `go` on a multi-threaded
    /// target stops wherever a breakpoint was hit, and "which thread" is half of what a caller
    /// then has to know to read the stack it walks next.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<u32>,
    /// Which of a kernel target's processors the stop is on. Never the same as processor 0.
    ///
    /// Absent covers two things, as [`Self::stopped_at`]'s and [`Self::thread`]'s do: no processor
    /// number **applies** — every user-mode target and every dump of one, which is not a failure —
    /// or the engine would not **answer**. They are one field here on purpose. The debugger tells
    /// them apart and a caller cannot act on the difference: there is no position to read either
    /// way, and what a failed read has to say is in [`Self::output`]. The library underneath does
    /// keep them apart, for callers that are not a tool result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor: Option<u32>,
    /// Whether the target was broken into **on request** rather than stopping on its own. The
    /// position is real either way, but it is where an `interrupt` landed rather than where the
    /// target was going, which is a different answer to "where did this stop?".
    ///
    /// **Except on a TTD replay**, where it is where the run *started*: TTD moves an interrupted
    /// replay to a position of its own choosing, usually past every breakpoint ahead, so the run is
    /// put back — see [`Self::replay`] (`FOLLOWUPS.md` item 125).
    pub interrupted: bool,
    /// Whether this call's own wait ran out with the target still going, so the debugger broke it
    /// in at the bound.
    ///
    /// The same "the position is real but it is not a stop the target reached" as
    /// [`Self::interrupted`], with the same exception on a replay, from the other cause — and kept
    /// apart from it because the next move differs: nobody asked for this one, and running on or
    /// allowing longer is what answers it.
    /// Defaulted so a record written before this field existed still reads.
    #[serde(default)]
    pub timed_out: bool,
    /// Where a TTD replay was put when this run was cut short on one: back where the run started,
    /// or — if that failed — wherever TTD left it. Absent on every other target and on a run that
    /// was not cut short. See [`ReplayLanding`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayLanding>,
    /// Whether the target **went away** rather than stopping: the process ran to completion, or
    /// the command released it. Terminal, and not a failure — running a program to its end is
    /// what a `go` is for.
    ///
    /// Its own field rather than an absent [`Self::stopped_at`], which a target with no thread
    /// context also produces, and rather than an error, which would discard [`Self::output`] —
    /// the only copy of what the run printed on its way there. When this is true the session has
    /// nothing left to run and every later call is refused; `end_session` releases it.
    ///
    /// Defaulted so a record written before this field existed still reads.
    #[serde(default)]
    pub target_gone: bool,
    /// The debugger's own output for the command.
    pub output: String,
}

// ---- asynchronous execution -----------------------------------------------

/// What `continue_async` produced: a handle for a target that is now running.
///
/// The handle exists because the run outlives the call that started it. Every other tool here
/// answers about a target that is stopped and will still be stopped when the answer arrives; this
/// one hands back a name for something in flight, and the name is what later calls address.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionStarted {
    pub session_id: String,
    /// The handle. Good until this run stops **and** something starts another one — a stop does
    /// not invalidate it, because the stop is exactly what it is then holding.
    pub execution: String,
    /// The debugger command that set the target going.
    pub command: String,
    /// Whether the target is moving **now**, as this answer is written.
    ///
    /// Almost always true, and both of the uncommon answers matter. A command can complete
    /// without ever leaving the engine running — `g` on a trace already at its end — and a run
    /// can start and finish before this call gets a turn, which a `g` onto a breakpoint one
    /// instruction away does routinely. Either way the run is over, its stop is already filed
    /// against the handle waiting to be read, and there is nothing to wait for and nothing to
    /// break in. [`Self::moved`] is what tells the two apart.
    pub running: bool,
    /// Whether the target ever started moving.
    ///
    /// A second field rather than a second meaning for [`Self::running`], because the two come
    /// apart exactly where it matters: `running: false, moved: true` is a run that did what it
    /// was asked and has already stopped, while `running: false, moved: false` is a command that
    /// never set the target going at all. Reported as one bool, a caller told "not running" would
    /// have to guess which, and the guess changes what they do next — collect a stop that says
    /// where the target got to, or work out why the command did nothing.
    pub moved: bool,
    /// How long the debugger will let the target run before breaking it in itself. Absent for a
    /// run that is no longer going.
    ///
    /// Not a suggestion and not this call's timeout: it is the bound the pump is armed with in
    /// the engine process, and it is what makes this a wait somebody can account for rather than
    /// one nobody is watching. A run that reaches it stops where it happens to be, which the stop
    /// reports as `timed_out`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breaks_in_ms: Option<u64>,
}

/// What `wait_for_stop` produced.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StopWait {
    pub session_id: String,
    pub execution: String,
    /// How long the target has run in all — since the run started, not since this wait did.
    /// Several waits can watch one run, and the run is what the number is about. It stops moving
    /// once the run does, so two reads of one stop agree.
    pub running_for_ms: u64,
    /// Where the run stopped, or **absent while it is still going**.
    ///
    /// One field rather than a flag beside it, because there is one fact: a wait that came back
    /// with no stop is a wait that ran out, not a run that did. The handle is still good and
    /// waiting again carries on from here — nothing was consumed and nothing was cancelled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop: Option<StopReport>,
    /// How much longer the debugger will let it run before breaking in itself. Absent once it has
    /// stopped, where there is nothing left to bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breaks_in_ms: Option<u64>,
}

/// What `break_in` produced.
///
/// Deliberately not a stop. `SetInterrupt` lodges a request and returns; the target stops at the
/// engine's next poll, and *that* is the run ending — so it is reported where every other ending
/// of this run is reported, on the wait, rather than invented here from a request that had only
/// just been made.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakInRequested {
    pub session_id: String,
    pub execution: String,
    /// Whether this run is not going to keep the target moving.
    ///
    /// Phrased for what it is actually good for rather than as "a break was sent", which is a
    /// narrower thing and is not always what happened. `true` covers a Ctrl+Break raised now, one
    /// already lodged and stopping the target, a run still queued and barred from ever starting,
    /// and a run that finished between the caller reading its handle and this arriving — which
    /// the debugger cannot tell from the queued case, and which needs no action either way.
    /// `detail` is the debugger's own account of which it was.
    ///
    /// `false` says the run had already stopped when this call looked, so nothing was sent. It is
    /// not a failure. A break that could not be *delivered* is an error rather than a `false`
    /// here.
    pub requested: bool,
    /// The debugger's own account of what it did.
    pub detail: String,
}

/// One session's outstanding run, as `session_status` reports it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionInfo {
    pub execution: String,
    pub command: String,
    /// How long the target ran — counting while it is moving, and frozen at the stop once it has
    /// stopped. Not how long ago the run started: a stop is kept until another run replaces it,
    /// so a handle read an hour later would otherwise report an hour-long run.
    pub running_for_ms: u64,
    /// Whether the run has ended and its stop is waiting to be collected.
    ///
    /// The distinction the rest of the session's behaviour turns on: while this is `false` the
    /// target is moving and every tool that reads it is refused, and once it is `true` the
    /// session takes ordinary work again with the stop still there to be read.
    pub stopped: bool,
    /// How much longer the debugger will let it run before breaking in itself. Absent once it has
    /// stopped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breaks_in_ms: Option<u64>,
}

// ---- processes, registers, modules, breakpoints ---------------------------

/// A process identity in both namespaces DbgEng exposes.
///
/// `engine_id` is the small session-local id accepted by `SetCurrentProcessId`; `system_id` is
/// the operating-system PID. They are deliberately separate fields because accepting one where
/// the other is expected selects a plausible wrong process rather than necessarily failing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProcessIdentity {
    pub engine_id: u32,
    pub system_id: u32,
    /// Whether this was the selected process at the point the containing operation inspected it.
    pub selected: bool,
    /// The process environment block, where DbgEng exposes one for this target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peb: Option<String>,
    /// Why process-specific fields could not be inspected. The two ids remain valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspection_error: Option<String>,
}

/// A thread identity in DbgEng's process-local and operating-system namespaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ThreadIdentity {
    pub engine_id: u32,
    pub system_id: u32,
    /// Whether this was the selected thread before the containing operation began inspecting rows.
    pub selected: bool,
    /// The native TEB on a user-mode target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub teb: Option<String>,
    /// DbgEng's thread data offset: the TEB in user mode, an ETHREAD on a kernel target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_offset: Option<String>,
    /// The processor this row maps to on a kernel target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor: Option<u32>,
    /// Why thread-specific fields could not be inspected. The two ids remain valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspection_error: Option<String>,
}

/// Select one DbgEng or operating-system id namespace explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ContextIdSelector {
    Engine(EngineIdSelector),
    System(SystemIdSelector),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EngineIdSelector {
    pub engine_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemIdSelector {
    pub system_id: u32,
}

/// A scoped process/thread selection. Thread engine ids are local to the selected process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContextSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ContextIdSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<ContextIdSelector>,
    /// Zero-based frame in the selected thread's stack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<u32>,
}

/// The process, thread, processor and frame selection an operation actually used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContextIdentity {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread: Option<ThreadIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<u32>,
    /// The thread that `.thread` chose in place of [`Self::thread`]: its ETHREAD on a kernel target,
    /// where the registers and the frames are then this one's, and its TEB in user mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implicit_thread: Option<String>,
    /// The process that `.process` chose in place of the current one: its EPROCESS on a kernel
    /// target, and its PEB in user mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implicit_process: Option<String>,
    /// Individual identity fields that DbgEng would not answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContextRestorationStatus {
    NotNeeded,
    Confirmed,
    Failed,
}

/// Whether a scoped inspection put DbgEng's ambient selection back where it began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContextRestoration {
    pub status: ContextRestorationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The selection observed after a failed restore, when it could still be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current: Option<ContextIdentity>,
}

/// The user-mode processes one debugger session holds.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProcessList {
    /// Rows returned, in the engine's own order and capped by the request's `limit`.
    pub processes: Vec<ProcessIdentity>,
    /// How many processes the engine reported before the result was capped.
    pub total: usize,
    /// Whether rows were omitted by the request's limit.
    pub truncated: bool,
    /// The process DbgEng has selected, when that separate query answered and matched the
    /// inventory. It may identify a row omitted by `limit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<ProcessIdentity>,
    /// Why the current selection could not be established. Absent when `selected` is present.
    /// A failed selection read is not rendered as "no process is selected".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_error: Option<String>,
    /// Restoring the selection after reading each process's PEB.
    pub restoration: ContextRestoration,
}

/// The bounded thread inventory for one selected process (or a kernel target's processors).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ThreadList {
    /// The user-mode process whose threads were read. Absent on a kernel target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessIdentity>,
    pub threads: Vec<ThreadIdentity>,
    pub total: usize,
    pub truncated: bool,
    /// The thread selected before row inspection, retained even if its row is beyond `limit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<ThreadIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_error: Option<String>,
    pub restoration: ContextRestoration,
}

// ---- hang and deadlock triage --------------------------------------------

/// How completely one independent part of [`HangTriage`] answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HangSectionStatus {
    Ok,
    Partial,
    Unavailable,
    Error,
    /// A prerequisite section failed, so this one was deliberately not attempted.
    NotStarted,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HangProcessSection {
    pub status: HangSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub processes: Vec<ProcessIdentity>,
    pub total: usize,
    pub truncated: bool,
    /// The user-mode process whose threads the other sections describe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<ProcessIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HangThreadSection {
    pub status: HangSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub threads: Vec<ThreadIdentity>,
    pub total: usize,
    pub truncated: bool,
}

/// One bounded stack in a hang survey. An error costs this thread, not the other stacks.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HangThreadStack {
    pub engine_id: u32,
    pub system_id: u32,
    pub frames: Vec<FrameInfo>,
    pub frames_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HangStackSection {
    pub status: HangSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub stacks: Vec<HangThreadStack>,
}

/// Target-recorded CPU accounting for one thread.
///
/// These are cumulative durations, not a utilization sample. Comparing rows favors older threads
/// as well as busier ones; a caller needs two surveys and an interval before calling one "hot".
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HangThreadCpu {
    pub engine_id: u32,
    pub system_id: u32,
    pub create_time_100ns: u64,
    pub exit_time_100ns: u64,
    pub kernel_time_100ns: u64,
    pub user_time_100ns: u64,
    pub total_time_100ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HangCpuSection {
    pub status: HangSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Always `cumulative_thread_time_100ns` in v1. Named on the wire so it cannot be mistaken for
    /// a sampled percentage or rate.
    pub signal: String,
    pub threads: Vec<HangThreadCpu>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<HangThreadIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HangThreadIssue {
    pub engine_id: u32,
    pub system_id: u32,
    pub error: String,
}

/// One node returned by Windows Wait Chain Traversal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WaitChainNode {
    Thread {
        process_id: u32,
        thread_id: u32,
        status: String,
        status_code: i32,
        wait_time_ms: u32,
        context_switches: u32,
    },
    Object {
        object_type: String,
        object_type_code: i32,
        status: String,
        status_code: i32,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        alertable: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ThreadWaitChain {
    pub thread_id: u32,
    /// The queried thread node's WCT status (`running`, `blocked`, ...), when one was returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// The first wait object's type, when the thread is waiting on a supported object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_reason: Option<String>,
    pub nodes: Vec<WaitChainNode>,
    /// WCT's own cycle signal. [`HangWaitSection::deadlock_detected`] is stricter: the returned
    /// nodes must also close into concrete owner edges.
    pub cycle_reported: bool,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One concrete wait-for edge: `waiter_thread_id` is blocked on `object`, owned by
/// `owner_thread_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaitEdge {
    pub waiter_process_id: u32,
    pub waiter_thread_id: u32,
    pub owner_process_id: u32,
    pub owner_thread_id: u32,
    pub object_type: String,
    pub object_type_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WaitCycle {
    /// The closed order, so the first thread is repeated at the end.
    pub thread_ids: Vec<u32>,
    pub edges: Vec<WaitEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HangWaitSection {
    pub status: HangSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// `windows_wct_local_process` when queried. Empty when this target cannot safely be joined
    /// to the host OS (a dump, trace, remote process, or kernel target).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub chains: Vec<ThreadWaitChain>,
    pub edges: Vec<WaitEdge>,
    pub cycles: Vec<WaitCycle>,
    /// True only for a WCT-reported chain whose returned thread/object nodes close into a concrete
    /// wait-for cycle. A blocked chain or an incomplete owner is never promoted to a deadlock.
    pub deadlock_detected: bool,
}

/// A bounded, sectioned hang survey. No overall status is derived: stacks, CPU accounting and
/// wait ownership come from independent sources and each preserves its own coverage.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HangTriage {
    pub processes: HangProcessSection,
    pub threads: HangThreadSection,
    pub stacks: HangStackSection,
    pub cpu: HangCpuSection,
    pub waits: HangWaitSection,
    pub restoration: ContextRestoration,
}

// ---- managed-code triage -------------------------------------------------

/// How completely one managed-provider section answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ManagedSectionStatus {
    Ok,
    Partial,
    Unavailable,
    Error,
    /// A prerequisite section did not answer, so this command was deliberately not run.
    NotStarted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ManagedRuntimeFlavor {
    CoreClr,
    NetFramework,
}

/// One CLR implementation loaded in the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManagedRuntimeIdentity {
    pub flavor: ManagedRuntimeFlavor,
    pub version: String,
    pub module: String,
    pub module_path: String,
    /// The architecture of the worker process that loaded SOS.
    pub worker_arch: String,
}

/// The provider behind one parsed managed section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManagedProviderIdentity {
    /// `sos_text_v1` for the first measured contract.
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Runtime and provider provenance for one independently useful section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManagedProvenance {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<ManagedRuntimeIdentity>,
    pub provider: ManagedProviderIdentity,
    /// The exact extension command whose output was parsed.
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedRuntimeSection {
    pub status: ManagedSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub provenance: ManagedProvenance,
    /// Every recognized CLR native module in this target. The selected runtime is in provenance.
    pub runtimes: Vec<ManagedRuntimeIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedThread {
    /// SOS's debugger-thread column. It can contain a non-numeric sentinel, so it stays text.
    pub debugger_id: String,
    pub managed_id: u32,
    /// Hexadecimal OS thread id, normalized as an address-sized value.
    pub os_id: String,
    pub thread_object: String,
    pub state: String,
    pub gc_mode: String,
    pub apartment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedThreadSection {
    pub status: ManagedSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub provenance: ManagedProvenance,
    pub threads: Vec<ManagedThread>,
    pub total: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedFrame {
    pub stack_pointer: String,
    pub instruction_pointer: String,
    pub call_site: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedStackSection {
    pub status: ManagedSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub provenance: ManagedProvenance,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_thread_id: Option<String>,
    pub frames: Vec<ManagedFrame>,
    pub total: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedException {
    pub address: String,
    pub type_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inner_exception: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hresult: Option<String>,
    pub frames: Vec<ManagedFrame>,
    pub total_frames: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedExceptionSection {
    pub status: ManagedSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub provenance: ManagedProvenance,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception: Option<ManagedException>,
}

/// One managed module, deduplicated across the application domains that list it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedModule {
    pub address: String,
    pub path: String,
    pub assembly: String,
    pub assembly_path: String,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedModuleSection {
    pub status: ManagedSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub provenance: ManagedProvenance,
    pub modules: Vec<ManagedModule>,
    pub total: usize,
    pub truncated: bool,
}

/// Runtime, managed-thread, current-stack and current-exception triage in one worker transaction.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedTriage {
    pub runtime: ManagedRuntimeSection,
    pub threads: ManagedThreadSection,
    pub managed_stack: ManagedStackSection,
    pub mixed_stack: ManagedStackSection,
    pub exception: ManagedExceptionSection,
    pub modules: ManagedModuleSection,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedHeapType {
    pub method_table: String,
    pub count: u64,
    pub total_size: u64,
    pub type_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedHeapObject {
    pub address: String,
    pub method_table: String,
    pub size: u64,
}

/// A bounded SOS heap census, optionally including object rows for one type filter.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedHeapCensus {
    /// Coverage of the SOS heap section. Named apart from `Outcome.status`, which is the tool's
    /// success/error discriminator at this same JSON object level.
    pub analysis_status: ManagedSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub provenance: ManagedProvenance,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_filter: Option<String>,
    pub types: Vec<ManagedHeapType>,
    pub total_types: usize,
    pub objects: Vec<ManagedHeapObject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_objects: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedObjectField {
    pub method_table: String,
    pub token: String,
    pub offset: String,
    pub type_name: String,
    pub value_type: bool,
    pub attribute: String,
    pub value: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedObjectSection {
    pub status: ManagedSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub provenance: ManagedProvenance,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method_table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_path: Option<String>,
    pub fields: Vec<ManagedObjectField>,
    pub total_fields: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedRootsSection {
    pub status: ManagedSectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub provenance: ManagedProvenance,
    /// SOS's reported unique-root count, when the command reached its summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_roots: Option<u64>,
    /// Non-empty root-path lines, retained because SOS root kinds differ across runtime versions.
    pub evidence: Vec<String>,
    pub total_evidence: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedObjectInspection {
    pub object: ManagedObjectSection,
    pub roots: ManagedRootsSection,
}

// ---- virtual memory and handles -----------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VirtualMemoryState {
    Free,
    Reserved,
    Committed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VirtualMemoryKind {
    None,
    Private,
    Mapped,
    Image,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VirtualProtection {
    pub raw: u32,
    pub flags: Vec<String>,
}

/// A region. The three optional fields are always present on a live process or a dump; on a
/// trace (`FOLLOWUPS.md` item 144) each is absent where the recorded calls do not say it: the base
/// of a reservation made before the recording or by the kernel, and an image section's protection,
/// which is the section's and not the one a call passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VirtualMemoryRegion {
    pub base: String,
    pub end: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocation_base: Option<String>,
    pub state: VirtualMemoryState,
    pub state_raw: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocation_protection: Option<VirtualProtection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection: Option<VirtualProtection>,
    pub kind: VirtualMemoryKind,
    pub kind_raw: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// On a trace: the recorded call that allocated or mapped the region.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<RecordedCall>,
    /// On a trace: the recorded call that last changed its protection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protected: Option<RecordedCall>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VirtualMemoryMap {
    pub process: ProcessIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_address: Option<String>,
    pub range_start: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_end: Option<String>,
    pub regions: Vec<VirtualMemoryRegion>,
    /// The range was walked to its end — and on a trace, every call to the position was read
    /// ([`RecordedState::complete`]).
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub restoration: ContextRestoration,
    /// On a trace: how the map was rebuilt from the recorded calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded: Option<RecordedState>,
}

/// A call in a TTD recording that a fact about a trace was rebuilt from (`FOLLOWUPS.md` item
/// 144).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecordedCall {
    /// `ntdll!NtCreateFile`, as TTD names the stub.
    pub function: String,
    /// The call, before it ran: seeking here shows its arguments.
    pub start: String,
    /// Its return.
    pub end: String,
    pub thread_id: u32,
}

/// How a trace's handles or memory map were rebuilt: from the recorded calls to `ntdll`'s stubs,
/// applied in the order they returned, up to the replay's position. A handle or region that
/// existed before the recording began, or that a direct system call, a stub not followed or
/// another process created, is not in it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RecordedState {
    /// The position the answer is as of: where the replay was.
    pub position: String,
    /// Calls that had returned by the position, and were applied.
    pub applied: u64,
    /// Calls that had returned by the position and could not be read, so their effect is missing.
    /// None of them is in [`Self::applied`].
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unread: u64,
    /// For handles, closes of a handle no applied call opened; for memory, frees and unmaps of
    /// memory none allocated or mapped: made before the recording began, or by a direct system
    /// call, a stub not followed or another process.
    pub unmatched: u64,
    /// Calls that return after the position, or have no return in the recording.
    pub later: u64,
    /// Every call up to the position was listed and read.
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub halted: Option<WalkHalt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
    /// Where reading the calls left the replay; absent when there was nothing left to read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayLanding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MemoryHoleKind {
    Free,
    Reserved,
    Unreadable,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MemorySearchHole {
    pub start: String,
    pub end: String,
    pub size: u64,
    pub kind: MemoryHoleKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MemorySearchMatch {
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MemorySearchPattern {
    pub kind: String,
    pub bytes: String,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MemorySearch {
    pub process: ProcessIdentity,
    pub pattern: MemorySearchPattern,
    pub range_start: String,
    pub range_end: String,
    pub matches: Vec<MemorySearchMatch>,
    pub matches_found: usize,
    pub matches_omitted: usize,
    pub holes: Vec<MemorySearchHole>,
    pub holes_omitted: usize,
    pub bytes_read: u64,
    pub bytes_uncommitted: u64,
    pub bytes_unreadable: u64,
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    pub restoration: ContextRestoration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HandleNameState {
    Present,
    Absent,
    Unreadable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HandleName {
    pub state: HandleNameState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HandleInfo {
    pub handle: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_type_index: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub granted_access: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pointer_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<HandleName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_name: Option<HandleName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspection_error: Option<String>,
    /// On a trace: the recorded call that opened the handle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opened: Option<RecordedCall>,
    /// On a trace, asked about one handle that is no longer open: the call that closed it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed: Option<RecordedCall>,
    /// On a trace: the directory handle `object_name` is relative to, where the recording did not
    /// show that handle being opened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relative_to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HandleList {
    pub process: ProcessIdentity,
    pub source: String,
    pub handles: Vec<HandleInfo>,
    pub total: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub restoration: ContextRestoration,
    /// On a trace: how the table was rebuilt from the recorded calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded: Option<RecordedState>,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// One call a TTD call query found (`ttd_calls`).
///
/// Built from dbgscope's `TtdCall`, which reads the data model's call record as values rather
/// than rendering it — the tool used to answer with `dx -r2` text and no count.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdCallRecord {
    /// The function as TTD names it, `module!name`.
    pub function: String,
    pub function_address: String,
    /// Where the call returns to: the caller's next instruction.
    pub return_address: String,
    /// What [`Self::return_address`] resolves to, when it resolves — the caller, named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    /// What the call returned: the raw return register, or where the function's symbols carry
    /// types, a number as its type holds it. Absent when they say it returns nothing, when
    /// [`Self::return_unread`] is set, and when there is no [`Self::end`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_value: Option<String>,
    /// The call returned a value that is not given: a structure, anything else over 8 bytes, or
    /// a `float` or `double` from x86 code.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub return_unread: bool,
    /// The argument words by the calling convention: as many as the symbols declare when they
    /// carry types, otherwise TTD's default of four. With types, a number is as its type holds
    /// it — a `double` by its bits, a negative `int` in 32 — and `None` is a structure, anything
    /// else over 8 bytes, or an argument that TTD may have read from the wrong place.
    pub parameters: Vec<Option<String>>,
    /// Every argument by the function's declared signature, when the function is one
    /// `ttd_calls` has a signature for and the call was decoded: one per declared parameter,
    /// however many [`Self::parameters`] holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Vec<TtdArgument>>,
    /// [`Self::return_value`] by the declared return type — a status or error code named, a
    /// failed handle as `INVALID_HANDLE_VALUE` — when the call was decoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returned: Option<String>,
    /// The operating system's thread id.
    pub thread_id: u32,
    /// TTD's own thread id, never reused within a recording.
    pub unique_thread_id: u32,
    /// The call, as `Sequence:Steps` in hex — the form TTD prints a position in and travels to.
    pub start: String,
    /// The return. Absent when none was found: the call was still running when the recording
    /// ended, an exception left it, or its function was called again from the same place before
    /// it returned, as in a recursion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
}

/// One argument of a call, by the function's declared signature (`ttd_calls`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdArgument {
    /// The parameter's name, as the API declares it.
    pub name: String,
    /// The word passed, read by the calling convention at the function's entry. Absent when it
    /// could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The word by the parameter's type, read at the call: a string or structure followed, a
    /// flag word or handle named. Absent for an output, which means nothing until the return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meaning: Option<String>,
    /// For an output or in-out pointer: what it pointed at when the call returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_return: Option<String>,
    /// The output held the same bytes at the return as at the call. TTD records only the
    /// program's own reads and writes, so a value the kernel wrote is in the recording only from
    /// the program's first read of it: [`Self::at_return`] may then be what the memory held
    /// before the call rather than what the call put there — unless [`Self::read_at`] says the
    /// program read it so.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unchanged: bool,
    /// Where [`Self::at_return`] was read, when not at the return: the position of the program's
    /// next read of the output on the call's thread, before another thread wrote it and before
    /// the thread's next system call through `ntdll`, which could have written it too. Only an
    /// output of one value of up to 8 bytes is read again so, when the return showed it as it was
    /// at the call: whether the replay shows a kernel write at the return depends on the
    /// recording, and recorded beside other recordings `NtCreateFile`'s handle read as it was
    /// before the call there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<String>,
}

/// How far a call listing's arguments were decoded (`ttd_calls`). Present only when a listed
/// call's function has a declared signature and decoding was not turned off.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdDecode {
    /// How many listed calls are to a function with a declared signature.
    pub known: u64,
    /// How many of those were decoded in full, every argument's word read. A call decoded in
    /// part carries its arguments with `value` absent where the word could not be read; one the
    /// replay could not be placed at the entry of, on its own thread, carries none.
    pub decoded: u64,
    /// What stopped the decoding, when something did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted: Option<WalkHalt>,
    /// The failure that stopped the decoding, or kept it from starting, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
    /// Where the replay was put back to: decoding moves it to each call and its return. Absent
    /// when decoding did not start, which leaves the replay where it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReplayLanding>,
}

/// The calls a TTD call query found, and how many there were (`ttd_calls`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdCallList {
    /// The function patterns asked about.
    pub patterns: Vec<String>,
    /// The first calls in position order, at most the `limit` asked for.
    pub calls: Vec<TtdCallRecord>,
    /// How many calls the query produced. A floor rather than the answer when
    /// [`Self::complete`] is false.
    pub total: u64,
    /// Whether the query ran to its end. `calls.len() < total` with `complete` true means the
    /// limit left the rest out; `complete` false means the query itself was stopped, and then
    /// [`Self::calls`] has only those whose end had been checked, if the program is an x64 or x86
    /// one. An ARM64 one's are not checked.
    pub complete: bool,
    /// What stopped it, when something did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted: Option<WalkHalt>,
    /// How far the calls' arguments were decoded, when any could be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decode: Option<TtdDecode>,
}

/// What a recorded memory access did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TtdAccessKind {
    Read,
    Write,
    Execute,
    CodeFetch,
    /// A kind this build does not name; [`TtdMemoryAccessRecord::kind_name`] carries TTD's word.
    Other,
}

/// One access a TTD memory query found (`ttd_memory`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdMemoryAccessRecord {
    pub kind: TtdAccessKind,
    /// TTD's word for the kind, given only when [`Self::kind`] is `other`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_name: Option<String>,
    pub address: String,
    pub size: u64,
    /// The bytes read or written, as a little-endian integer of `size` bytes (the first eight,
    /// for a wider access).
    pub value: String,
    /// The instruction that made the access.
    pub instruction: String,
    /// What [`Self::instruction`] resolves to, when it resolves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub thread_id: u32,
    pub unique_thread_id: u32,
    /// Where the access happened, as `Sequence:Steps` in hex.
    pub position: String,
}

/// The accesses a TTD memory query found, and how many there were (`ttd_memory`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdMemoryList {
    pub start: String,
    /// One past the last byte of the range.
    pub end: String,
    /// The kinds asked for, in TTD's letters: `r`ead, `w`rite, `e`xecute, and `c`hange, which TTD
    /// takes only beside `e`.
    pub access: String,
    pub accesses: Vec<TtdMemoryAccessRecord>,
    pub total: u64,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted: Option<WalkHalt>,
}

/// What a TTD timeline event recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TtdEventType {
    ModuleLoaded,
    ModuleUnloaded,
    ThreadCreated,
    ThreadTerminated,
    Exception,
    /// A type this build does not name; [`TtdEventRecord::type_name`] carries TTD's word.
    Other,
}

/// A module as a TTD event names it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdEventModule {
    /// The image's full path as recorded.
    pub path: String,
    pub base: String,
    pub size: u64,
    pub checksum: u64,
    pub timestamp: u64,
}

/// A thread as a TTD event names it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdEventThread {
    pub unique_id: u32,
    pub id: u32,
}

/// An exception as a TTD event has it: without its parameters, and a `__fastfail` as `0xc0000025`
/// at address 0.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdEventException {
    pub code: String,
    /// The instruction it came from. For one the program raised, the function it raised it with.
    pub address: String,
    pub flags: String,
    /// The address of the record this one is nested inside, where there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nested_record: Option<String>,
}

/// One event of a recording's timeline (`ttd_events`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdEventRecord {
    /// Where it happened. A module still loaded when the recording ended is reported unloaded at
    /// `FFFFFFFFFFFFFFFE:0`, TTD's own position for "after the end", and that is passed through.
    pub position: String,
    #[serde(rename = "type")]
    pub event_type: TtdEventType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<TtdEventModule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<TtdEventThread>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception: Option<TtdEventException>,
}

/// A recording's timeline, and how many events it holds (`ttd_events`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TtdEventList {
    pub events: Vec<TtdEventRecord>,
    pub total: u64,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted: Option<WalkHalt>,
}

/// Which standard stream a write went to, as the process's own parameters named its handles at
/// the moment of the write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleStream {
    Stdout,
    Stderr,
    /// Standard output and standard error were the same handle — a `2>&1` redirection — so the
    /// write cannot be attributed to one of them.
    StdoutAndStderr,
    Stdin,
    /// None of the three: a file, a pipe or a device the program opened itself.
    Other,
}

/// One write a recorded program made (`ttd_console`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleWrite {
    /// The call, as `Sequence:Steps` in hex.
    pub position: String,
    pub thread_id: u32,
    pub stream: ConsoleStream,
    pub handle: String,
    /// The API the program called, `module!name`.
    pub function: String,
    /// How many bytes the program asked to write.
    pub length: u64,
    /// What it asked to write: UTF-16 for a wide console call, bytes read as UTF-8 otherwise,
    /// with anything that is not valid replaced.
    pub text: String,
    /// Whether [`Self::text`] stops short of [`Self::length`], at the per-write cap.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Whether the call reported success. Absent when it did not return: it was still running
    /// when the recording ended, or an exception left it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub succeeded: Option<bool>,
    /// Why the buffer could not be read, when it could not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
}

/// What a recorded program wrote to its standard streams (`ttd_console`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleTranscript {
    /// The calls the writes were read from. A program that writes some other way — a direct
    /// system call, or a runtime that bypasses these — is not seen.
    pub source: Vec<String>,
    pub writes: Vec<ConsoleWrite>,
    /// How many write calls the query found, of every handle.
    pub calls: u64,
    /// How many of those were left out because they went to no standard stream — only when
    /// other handles were not asked for.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub other_handles: u64,
    /// Whether every call found was read. False when the call query or the reads were stopped,
    /// or when the calls exceeded the limit.
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted: Option<WalkHalt>,
    /// Where the replay was put back to: reading each write moves it.
    pub replay: ReplayLanding,
}

/// What a location in a trace was traced back through (`ttd_origin`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OriginLocation {
    Memory { address: String, size: u64 },
    Register { name: String },
}

/// How one location got its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OriginHow {
    /// A store wrote the bytes from a register; the register is traced next.
    Stored,
    /// A load filled the register from memory; the memory is traced next.
    Loaded,
    /// A register was copied from another register, or memory from other memory.
    Copied,
    /// An operation computed the value from its inputs, which are traced, four at most.
    Computed,
    /// An instruction wrote a value encoded in itself.
    Constant,
    /// A call wrote its return address.
    ReturnAddress,
    /// A system call wrote it: the kernel is not recorded, so this is where the trail ends.
    SystemCall,
    /// Nothing recorded wrote this location before the position asked about: the bytes were in
    /// the image, were there before recording began, or came from the kernel or another process.
    NoEarlierWrite,
    /// Something that is not recorded wrote the bytes after the last recorded write to them: the
    /// kernel, another process, or one of the few instructions TTD lists no write for. The note
    /// gives a position where the replay shows the bytes, and an earlier one where it does not.
    UnrecordedWrite,
    /// The writer was found and its effect could not be followed; the note says why.
    Unresolved,
}

/// One hop of a value's history, newest first.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OriginStep {
    /// The step whose input this location is; absent for the location asked about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<usize>,
    /// What was traced.
    pub location: OriginLocation,
    /// The position it was traced back from.
    pub before: String,
    pub how: OriginHow,
    /// Where the writing instruction ran, before it ran — travel there to see it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_address: Option<String>,
    /// The writing instruction, as the debugger renders it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction: Option<String>,
    /// What [`Self::instruction_address`] resolves to — or, for `no_earlier_write`, what the
    /// traced address does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// The value written, when it is known and fits in eight bytes. Where the writer covered only
    /// part of the location, the value of that part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Where a value in a trace came from: its writers, traced back hop by hop (`ttd_origin`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OriginTrace {
    /// The position the location was asked about at.
    pub at: String,
    /// Every hop, in the order they were found; [`OriginStep::parent`] links an input to the
    /// step that consumed it.
    pub steps: Vec<OriginStep>,
    /// Whether every branch reached an end. False when the step limit or the clock stopped the
    /// trace with inputs still to follow.
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted: Option<WalkHalt>,
    /// How many inputs were still to follow when the trace stopped.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unexplored: u64,
    /// Where the replay was put back to: tracing moves it.
    pub replay: ReplayLanding,
}

/// Where a block of code first ran (`ttd_written_code`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CodeRun {
    /// The first instruction of the block to run, which is where it was entered.
    pub address: String,
    /// When, as `Sequence:Steps` in hex.
    pub position: String,
    pub thread_id: u32,
}

/// An instruction that wrote bytes of a block (`ttd_written_code`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CodeWriter {
    pub instruction: String,
    /// What [`Self::instruction`] resolves to, when it resolves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub thread_id: u32,
    /// How many of the bytes that ran it was the last to write.
    pub bytes: u64,
    /// Its first and last such write.
    pub first: String,
    pub last: String,
}

/// Instructions of one version of some bytes that ran, less than a page apart
/// (`ttd_written_code`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CodeBlock {
    /// The first instruction's address.
    pub start: String,
    /// One past the last instruction's last byte.
    pub end: String,
    /// How many distinct instructions of it ran.
    pub instructions: u64,
    /// 1 for bytes that had not run before; `n` when `n - 1` earlier versions of them ran.
    pub version: u32,
    /// The image the block is in, when it is in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    pub first_run: CodeRun,
    /// For written code: the first and last of the writes that produced the bytes that ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_to: Option<String>,
    /// For written code: the instructions that wrote it, most bytes first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writers: Vec<CodeWriter>,
    /// How many writers there were, when [`Self::writers`] does not list them all.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub writers_total: u64,
}

/// Code a recorded program wrote and then ran, and code that ran with no recorded write outside
/// every image or changed in one (`ttd_written_code`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WrittenCode {
    /// The range searched.
    pub start: String,
    pub end: String,
    /// Code whose bytes a recorded write produced before it ran, in the order it first ran.
    pub written: Vec<CodeBlock>,
    pub written_total: u64,
    /// Code that ran with no recorded write to it, outside every image or in one after its bytes
    /// changed: written before the recording began, by another process or the kernel, or mapped
    /// from a file.
    pub unwritten: Vec<CodeBlock>,
    pub unwritten_total: u64,
    /// The instructions TTD reports running for the first time or with changed bytes, and the
    /// writes read to the pages they ran on.
    pub executed: u64,
    pub writes: u64,
    /// Whether every query ran to its end and every row it found was read.
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted: Option<WalkHalt>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegisterSet {
    pub registers: Vec<RegisterInfo>,
    /// The instruction pointer, called out because it is the register most callers came for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instruction_pointer: Option<String>,
    /// Whether x87/vector registers and subregister views were included — see the tool's
    /// `include` argument. False means this is the integer set only.
    pub all_registers: bool,
}

/// One register: its name, and its value tagged by what kind of value it is.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegisterInfo {
    /// The engine's own name for it (`rax`, `xmm0`, `efl`).
    pub name: String,
    #[serde(flatten)]
    pub value: RegisterValue,
    /// Whether this register is a view of another (`eax` within `rax`) rather than storage of
    /// its own. Only ever true when the whole set was asked for — and **absent from the JSON when
    /// false**, which is every row of a default answer.
    ///
    /// Skipped rather than written out because it was 25% of this answer while saying nothing: the
    /// same reason [`ModuleInfo::unloaded`] and [`PdbInfo::unmatched`] are skipped. A row without
    /// it is a register that is storage of its own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub subregister: bool,
}

/// One register's value, tagged by what kind of value it is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RegisterValue {
    /// An integer register, in this module's one address representation.
    Int { value: String },
    /// A floating-point register that a JSON number holds exactly.
    Float { value: f64 },
    /// A floating-point register holding a value JSON has **no literal for**: a NaN or an
    /// infinity, which a register legitimately holds and which `serde_json` renders as `null` —
    /// neither the value nor anything this schema allows, and not something that reads back.
    /// Its own kind rather than a `null` inside `float`, so the field a consumer reads is a
    /// number whenever it is present at all.
    NonFinite {
        value: NonFinite,
        /// The exact bits, as lowercase hex, little-endian. A register the engine reported as
        /// 32-bit was widened to 64 first — exact for every value except the payload of a NaN.
        bytes: String,
    },
    /// An x87 or vector register, as lowercase hex bytes in the engine's own order. Not
    /// narrowed to a number, because there is no number that holds it.
    Bytes { bytes: String },
    /// The engine holds no value for this register in this target — a minidump carrying no
    /// floating-point state answers this way. Distinct from zero.
    Unavailable,
}

/// Which value JSON could not express.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NonFinite {
    Nan,
    Infinity,
    NegativeInfinity,
}

impl From<&dbgscope::dbgeng::RegisterValue> for RegisterValue {
    fn from(value: &dbgscope::dbgeng::RegisterValue) -> Self {
        use dbgscope::dbgeng::RegisterValue as Engine;
        match value {
            Engine::Int(v) => Self::Int { value: addr(*v) },
            Engine::Float(v) if v.is_finite() => Self::Float { value: *v },
            Engine::Float(v) => Self::NonFinite {
                value: if v.is_nan() {
                    NonFinite::Nan
                } else if v.is_sign_positive() {
                    NonFinite::Infinity
                } else {
                    NonFinite::NegativeInfinity
                },
                bytes: v.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect(),
            },
            Engine::Bytes(bytes) => Self::Bytes {
                bytes: bytes.iter().map(|b| format!("{b:02x}")).collect(),
            },
            Engine::Unavailable => Self::Unavailable,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ModuleList {
    /// The **loaded** modules this listing carries: those [`Self::filter`] matched, or every one —
    /// in either case as many as the call's `limit` left room for, with [`Self::matched`] saying
    /// how many there were.
    pub modules: Vec<ModuleInfo>,
    /// The modules that have **unloaded** — the engine's second list, narrowed by the same
    /// filter and rendered under its own heading in the text.
    ///
    /// Their own list rather than rows mixed into [`Self::modules`], because they answer a
    /// different question: `start`/`end` say where an image *was*, and the kernel keeps only a
    /// bounded, truncated record of it (`WpdUpFltr.sy`), so counting them among the loaded
    /// modules would overstate what is in the target now.
    ///
    /// Carried at all because the text beside these values lists them, and a listing whose two
    /// halves disagree is worse than either half alone: a filter of `nvhda` on this repo's own
    /// sample matches no loaded module and twenty-six unloaded ones, and the answer used to be
    /// "nothing matched" printed directly above twenty-six matching rows. They are also the only
    /// thing that can name a stack frame or pointer into a driver that is no longer there.
    ///
    /// **A module in this list has no [`ModuleInfo::name`]** — there is nothing left to qualify a
    /// symbol with — so it is matched, and rendered, by its image name.
    ///
    /// Sharing [`Self::modules`]' `limit` rather than having one of its own — two halves that each
    /// took the budget in full would double it — but with a share of it reserved: spending the
    /// budget in print order would let a two-hundred-row loaded table erase this list, and "no
    /// loaded module matches, but twenty-six unloaded images do" is the answer it exists to give.
    pub unloaded: Vec<ModuleInfo>,
    /// How many modules are loaded **in total** — which is the whole point of carrying it: a
    /// partial listing could otherwise be read as the inventory. Equal to [`Self::matched`] unless
    /// a filter narrowed the listing.
    pub loaded: usize,
    /// How many loaded modules the listing is a listing **of**: what [`Self::filter`] matched,
    /// before the call's `limit` cut it. Equal to [`Self::loaded`] when nothing was filtered.
    ///
    /// Carried always rather than only when it differs from `modules.len()`, because the question
    /// it answers — "is this the whole set?" — is one a caller has to be able to ask of every
    /// answer, and a length that is sometimes the total and sometimes a page of it cannot be read
    /// without knowing which. The two rules this server already keeps for a truncated answer are
    /// both here: the count comes from the same walk as the rows, and it is a value rather than
    /// something the text alone says.
    pub matched: usize,
    /// [`Self::matched`] for the unloaded half: how many of the images that have unloaded matched,
    /// before the same `limit` cut that table.
    pub unloaded_matched: usize,
    /// The pattern this listing was narrowed by, as it was actually applied rather than as it was
    /// typed: a `filter` with no wildcards is widened to `*filter*` (see the tool's argument), and
    /// this is what says so. Absent when nothing was filtered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// What the call's `refresh` did to the engine's inventory before this listing was taken.
    ///
    /// **Absent means it was not asked for**, which is every default call — not "it was asked for
    /// and did nothing". The two have to be distinguishable because the question this listing
    /// answers most often is *is this driver loaded*, and a `matched: 0` means one thing when the
    /// inventory was resynchronised a moment ago and something much weaker when it was whatever
    /// the engine happened to be holding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<ModuleRefresh>,
}

/// What a `modules { "refresh": true }` did before the listing beside it was taken.
///
/// **Inventory, not symbols.** The engine is asked to resynchronise its module list with the
/// target (`IDebugSymbols::Reload` with no arguments, which is the `.reload` a person types).
/// That discovers images the engine has not heard of — the case this exists for is a live kernel
/// attach, where a driver loaded *before* the debugger connected is in the target and not in the
/// engine's list until something asks. It is deliberately not `.reload /f`: forcing a symbol load
/// would put a symbol-server round trip per module behind a call whose caller asked about module
/// *names*, and finding a loaded image should not cost a PDB download.
///
/// The price of that is on [`ModuleInfo::symbols`], and it is the one surprise here: **on a live
/// target** a resynchronisation discards what the engine had loaded and reloads it as needed, so
/// most rows that named a PDB before a refresh read `deferred` after one. Nothing was lost — the
/// PDB is re-read from the local cache the next time a symbol is asked for — but a caller that has
/// just run a force-reload and then refreshes has undone the state it paid for, so the order to do
/// them in is refresh first. A **dump** pays none of it: its module list comes from its own header
/// rather than from the target, so there is nothing to re-read and the symbol state survives
/// (measured either way — see `worker::resynchronise`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ModuleRefresh {
    /// Whether the engine resynchronised. When this is `false` the listing beside it may be
    /// missing modules the target has loaded — which is exactly the state that reads as "the
    /// driver is not loaded" when the driver is loaded. [`Self::stopped`] and [`Self::error`] say
    /// which of the two ways it got there.
    pub synchronized: bool,
    /// How many modules the engine listed **before** the resynchronisation, against
    /// [`ModuleList::loaded`] after it.
    ///
    /// Carried because it is the only evidence a caller has that the refresh was worth asking
    /// for, and because the number this tool exists for is the difference: a fresh kernel attach
    /// reporting `before: 1` against `loaded: 158` — measured on the CTF guest, 2026-08-30 — is
    /// the whole of [#85](https://github.com/glslang/windbg-mcp/issues/85) in two fields. On a
    /// target whose inventory was already current the two are equal, which is an answer rather
    /// than a wasted call.
    pub before: usize,
    /// Why the resynchronisation failed, in the engine's own words. Absent when it succeeded, and
    /// when it was [`Self::stopped`] rather than failing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Why the resynchronisation stopped before it finished, when it did: the call's clock ran
    /// out, or the caller interrupted it.
    ///
    /// **A refresh cut short leaves the inventory smaller, not merely stale.** The engine discards
    /// its module list and rebuilds it, so one stopped part-way holds part of the list — measured
    /// on a live ARM64 kernel over serial, 20, 43 and 91 of 181 modules for stops at 0.5s, 1s and
    /// 2s, against 181 held going in (dbgscope's `reload_symbols_bounded`). So `before` can exceed
    /// [`ModuleList::loaded`] here, and the listing stays that short until a refresh finishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
}

impl ModuleInfo {
    /// The name this row is **listed and matched by**: its module name, or — for one that has
    /// unloaded — its image's.
    ///
    /// One definition for both, because a filter that matched on something other than what the
    /// listing prints is exactly the disagreement
    /// [#120](https://github.com/glslang/windbg-mcp/issues/120) removed. An unloaded module has no
    /// module name at all (glslang/dbgscope#101): there is nothing left to qualify a symbol with,
    /// so the image name is the only name it has.
    pub fn listed_name(&self) -> &str {
        if self.name.is_empty() {
            &self.image_name
        } else {
            &self.name
        }
    }
}

/// One loaded module.
///
/// Carries its own description because a flattened enum's would otherwise be hoisted onto the
/// struct: `symbols` is flattened in, and schemars merges its documentation with this object's.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ModuleInfo {
    /// The name symbols are qualified by — the `nt` in `nt!KeBugCheckEx`.
    pub name: String,
    /// The image's own name (`ntkrnlmp.exe`).
    pub image_name: String,
    /// Where the engine loaded the image from, where it has a path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded_image_name: Option<String>,
    pub start: String,
    /// One past the last byte, matching the `start end` pair `lm` prints.
    pub end: String,
    pub size: u64,
    #[serde(flatten)]
    pub symbols: SymbolState,
    pub user_mode: bool,
    /// The PE `TimeDateStamp`. With [`Self::size`] it is what a symbol server is keyed by, and
    /// what says whether an image somewhere else is *this* image — see
    /// [`docs/coordinates.md`](https://github.com/glslang/windbg-mcp/blob/main/docs/coordinates.md).
    pub timestamp: u32,
    pub checksum: u32,
    /// Which **PDB** the engine has for this module, when it has one.
    ///
    /// The image is identified by [`Self::timestamp`] + [`Self::size`]; its symbols are identified
    /// by a different pair, and this is it. Absent for a module whose `symbols` is anything but
    /// `pdb` — this reports what the engine *has*, and a deferred module has nothing until
    /// something makes it look. That is not "this module has no PDB".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdb: Option<PdbInfo>,
    /// True for a module that has **unloaded** — the rows in [`ModuleList::unloaded`], where
    /// `start`/`end` are where the image *was*. Carried on the row as well as by which list it is
    /// in, from the engine's own flag, so a record that has been lifted out of that list still
    /// says so. Absent from the JSON when false, which is every ordinary module.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unloaded: bool,
}

/// The identity of a module's PDB, in the form a symbol server is keyed by.
///
/// Here so that a client on another machine can fetch the **exact** symbols this engine resolved
/// without first fetching the image. The identity is recoverable from the image's own debug
/// directory, so this saves a download rather than enabling something otherwise impossible — and
/// it lets a caller check the PDB it already holds is the right one, which the image cannot do.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PdbInfo {
    /// The signature as a symbol server path spells it: 32 uppercase hex digits, no braces and no
    /// dashes. Not the form a GUID is usually printed in.
    pub guid: String,
    /// The age. Note it is appended to the GUID **in hex**, which [`Self::key`] has already done.
    pub age: u32,
    /// The path segment those two make — `<guid><age>`, the middle element of
    /// `<pdb>/<key>/<pdb>`. Carried already-built because assembling it is one line and getting it
    /// wrong (the age in decimal) produces a URL that 404s, which is a hard failure to read
    /// backwards.
    pub key: String,
    /// Whether the engine matched a PDB it then found does **not** belong to this image. Symbols
    /// read from it are another build's names, so this is a reason to distrust every symbol on
    /// this module rather than a detail. Absent from the JSON when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unmatched: bool,
}

impl From<dbgscope::dbgeng::PdbIdentity> for PdbInfo {
    fn from(pdb: dbgscope::dbgeng::PdbIdentity) -> Self {
        Self {
            key: format!("{}{:X}", pdb.guid, pdb.age),
            guid: pdb.guid,
            age: pdb.age,
            unmatched: pdb.unmatched,
        }
    }
}

/// How much symbol information the engine has for a module.
///
/// Internally tagged on `symbols` and flattened into [`ModuleInfo`], so the field is **always a
/// string** — including for a symbol type this build does not name, which adds a sibling
/// `symbol_type_code` rather than turning `symbols` into an object. A field whose JSON type
/// depends on its value is one a consumer parses correctly right up until the first target that
/// reports something new.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "symbols", rename_all = "snake_case")]
pub enum SymbolState {
    None,
    /// Not loaded *yet* — the engine fetches them when something needs them. Emphatically not
    /// "this module has no symbols", which is the reading that makes `lm` output misleading.
    Deferred,
    Coff,
    CodeView,
    Pdb,
    /// Names from the export table only: enough for `module!Export`, nothing more.
    Export,
    Sym,
    Dia,
    /// A symbol type this build does not name. `symbol_type_code` is the engine's own value.
    Other {
        symbol_type_code: u32,
    },
}

impl From<dbgscope::dbgeng::SymbolKind> for SymbolState {
    fn from(kind: dbgscope::dbgeng::SymbolKind) -> Self {
        use dbgscope::dbgeng::SymbolKind as Engine;
        match kind {
            Engine::None => Self::None,
            Engine::Deferred => Self::Deferred,
            Engine::Coff => Self::Coff,
            Engine::CodeView => Self::CodeView,
            Engine::Pdb => Self::Pdb,
            Engine::Export => Self::Export,
            Engine::Sym => Self::Sym,
            Engine::Dia => Self::Dia,
            Engine::Other(code) => Self::Other {
                symbol_type_code: code,
            },
        }
    }
}

/// The word a listing prints for a symbol state, which is **the word the values carry** — the
/// serde tag, spelled once.
///
/// A rendering built from these values has to name them; writing that mapping out a second time is
/// how a text saying `codeview` ends up beside a value saying `code_view`. The test below walks
/// every variant through `serde_json` and asserts the two agree.
impl std::fmt::Display for SymbolState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Deferred => f.write_str("deferred"),
            Self::Coff => f.write_str("coff"),
            Self::CodeView => f.write_str("code_view"),
            Self::Pdb => f.write_str("pdb"),
            Self::Export => f.write_str("export"),
            Self::Sym => f.write_str("sym"),
            Self::Dia => f.write_str("dia"),
            // The one variant carrying a value: the engine's own code, so an unnamed symbol type
            // is still identifiable from the text rather than reading as "something".
            Self::Other { symbol_type_code } => write!(f, "other ({symbol_type_code:#x})"),
        }
    }
}

impl From<&dbgscope::dbgeng::Module> for ModuleInfo {
    fn from(module: &dbgscope::dbgeng::Module) -> Self {
        Self {
            name: module.name.clone(),
            image_name: module.image_name.clone(),
            loaded_image_name: Some(module.loaded_image_name.clone())
                .filter(|name| !name.is_empty()),
            start: addr(module.base),
            end: addr(module.end()),
            size: u64::from(module.size),
            symbols: module.symbols.into(),
            user_mode: module.user_mode,
            timestamp: module.timestamp,
            checksum: module.checksum,
            // Filled in by the caller for the modules that have symbols: it is a second question
            // asked of the engine, and a conversion from a value it already holds cannot ask one.
            pdb: None,
            unloaded: module.unloaded,
        }
    }
}

/// What a `set_breakpoint` did, and what the session holds afterwards.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointSet {
    /// The breakpoint this call set, as the **engine** reports it.
    ///
    /// The whole of what this call did, and known rather than inferred: the engine hands back the
    /// object it created, so its id, its address and whether it is deferred are read off it
    /// directly. Nothing here is a guess, and there is no case in which it is unavailable —
    /// a call that did not set a breakpoint is an error, not a result with this missing.
    ///
    /// **This replaced a before-and-after diff of `bl`**, which is worth knowing because the diff's
    /// empty case had four meanings and this has none: the command failed, or the expression
    /// already had a breakpoint, or the command was cut short, or the "before" listing failed and
    /// the answer was simply unknown. A caller had to be told how to tell those apart. Now the id
    /// is the answer.
    pub breakpoint: BreakpointInfo,
    /// Ids of breakpoints removed to make room, at the same resolved address.
    ///
    /// Normally empty. Non-empty means this location already had breakpoints and they have been
    /// replaced — which is what `bp` does, and what this tool has always done, but it was
    /// previously a `breakpoint N redefined` line in the debugger's text rather than a value.
    ///
    /// **Empty does not mean nothing was there**: a location that has not resolved has no address
    /// to compare, so a deferred breakpoint replaces nothing and duplicates instead. Read
    /// [`BreakpointInfo::deferred`] on [`Self::breakpoint`] before concluding the address was
    /// clear.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaced: Vec<u32>,
    /// The other symbols of the name the location gives, which this breakpoint is not on.
    ///
    /// Absent when that name has no other symbol, and when the location gives none: an address,
    /// or an expression that is more than a name and an offset. Not looked for when
    /// [`Self::cut_short`], which leaves the name's own symbol in doubt already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_symbols: Option<OtherSymbols>,
    /// Every breakpoint the session now holds, this call's included.
    ///
    /// An inspection taken after the fact, and **best-effort**: if it cannot be read this is empty,
    /// which says nothing about the breakpoint above — that one is reported by the engine as it is
    /// created. An inspection that fails after a mutation must not be reported as the mutation
    /// failing, and here it cannot be, because the two facts no longer share a field.
    #[serde(default)]
    pub breakpoints: Vec<BreakpointInfo>,
    /// Whether resolving the location was **cut short**: the engine was broken in before it
    /// finished, because the symbol outran this call's budget or because somebody called
    /// `interrupt`.
    ///
    /// One field for both, where a stop keeps them apart as `interrupted` and `timed_out`. There
    /// the next move differs — nobody asked for a deadline break, so running on answers it — and
    /// here it does not: either way the location may not have finished resolving.
    ///
    /// **The breakpoint exists either way**, which is why this is a field on a success rather than
    /// an error: an error is the shape a caller retries, and a retry here sets a second breakpoint.
    /// What it qualifies is only the *location* — read
    /// [`BreakpointInfo::deferred`] and [`BreakpointInfo::address`] on [`Self::breakpoint`] to see
    /// where it actually ended up. A break also abandons the symbol load it interrupted, so a
    /// module left on export symbols needs reloading rather than another attempt at this.
    ///
    /// Defaulted so a record written before this field existed still reads.
    #[serde(default)]
    pub cut_short: bool,
}

/// Symbols of a name, besides the one that the debugger took for it.
///
/// A module can have two symbols of one name, and the debugger takes one without saying so: for
/// `kernelbase!RegOpenKeyExW` on Windows 11 build 26300 it was a stub, and not the function
/// programs call (`crate::symname`). Beside an [`Evaluation`] with no value, or a
/// [deferred](BreakpointInfo::deferred) breakpoint, these are symbols of a module that *is* loaded,
/// and the debugger resolved the name to none of them: it found the name ambiguous, or could not
/// read it, as it cannot `operator int`. Such a breakpoint never fires, and one on a `module!name`
/// stops the target from resuming at all until it is cleared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OtherSymbols {
    /// Where they are, lowest first.
    pub addresses: Vec<String>,
    /// Whether that is all of them. False when the name has more than are read, and, with none
    /// listed, when the lookup did not finish and it is not known whether there are any.
    pub complete: bool,
}

/// One breakpoint the session holds.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointInfo {
    /// The id the debugger prints, and that `bc`/`bd`/`be` take.
    pub id: u32,
    #[serde(flatten)]
    pub kind: BreakpointKind,
    /// Where it will fire. Absent while it is deferred — its module is not loaded, so it has no
    /// address yet, which is not the same as an address of zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The expression the engine is still holding it as, in practice only for a deferred one:
    /// a breakpoint that resolved when it was set keeps its address instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expression: Option<String>,
    /// The command string the debugger runs each time it fires (what `ioctl_trace` installs).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// For a data breakpoint, what it watches: the access, and how many bytes.
    ///
    /// Absent for a code breakpoint, which watches no region. Reported because the engine reports
    /// it — without it a data breakpoint says only that it *is* one, which cannot be checked
    /// against what was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch: Option<DataWatch>,
    /// The thread it is restricted to, or absent for any thread.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread: Option<u32>,
    pub enabled: bool,
    pub deferred: bool,
    pub one_shot: bool,
    /// How many times it must be reached before it stops the target (1 = every time).
    pub pass_count: u32,
    /// How many of those passes are still to go.
    pub passes_remaining: u32,
}

/// What a breakpoint watches for.
///
/// Tagged and flattened for the reason [`SymbolState`] is: `kind` is always a string, and the one
/// case this build cannot name adds `kind_code` beside it instead of changing the field's type.
/// Not hypothetical — DbgEng also has time and inline breakpoint types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BreakpointKind {
    /// Execution reaching an address (`bp`).
    Code,
    /// Access to a range of memory (`ba`).
    Data,
    /// A type this build does not name. `kind_code` is the engine's own value.
    Other { kind_code: u32 },
}

/// Every breakpoint a session holds — what `bl` renders, as data.
///
/// **A read that failed is the `error` branch, not an empty list**, which is the one way this
/// differs from [`BreakpointSet::breakpoints`]. There the listing is an inspection taken after a
/// mutation that has already happened, so it is best-effort and empty when it could not be read —
/// an inspection that fails must not be reported as the mutation failing. Here the listing *is*
/// the answer, and a caller that could not tell "the session holds none" from "nobody could ask"
/// would clear nothing and conclude the target was clean.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointList {
    /// The session's breakpoints, in the engine's own order.
    pub breakpoints: Vec<BreakpointInfo>,
}

/// What enabling or disabling one breakpoint left in the engine.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointStateChange {
    pub id: u32,
    pub requested_enabled: bool,
    /// The requested breakpoint as read back, or absent if the post-mutation inventory failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakpoint: Option<BreakpointInfo>,
    /// The whole post-mutation inventory, or absent if it could not be read.
    pub breakpoints: Option<Vec<BreakpointInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readback_error: Option<String>,
}

/// What a `clear_breakpoints` removed, and what the session is left holding.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointsCleared {
    /// Ids the engine confirmed it removed.
    ///
    /// **This, and not `status`, is what says the target is clean.** A call that asked and was
    /// refused every removal is an error, but a call that removed *some* of what it named is not —
    /// it mutated the target, and reporting it as a failure would send a caller to retry a
    /// removal by an id the engine has since handed to a different breakpoint. So a partial
    /// removal succeeds, with the rest named in [`Self::not_removed`].
    pub removed: Vec<u32>,
    /// The ones this call named and could not remove.
    ///
    /// Normally empty. **Not the same as "left armed"**, which is the question a caller has before
    /// resuming or detaching: an id that named nothing at all fails here too, and that target is
    /// clean. [`BreakpointRemoval::still_set`] is the fact, read from the inventory afterwards
    /// rather than inferred from the failure.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_removed: Vec<BreakpointRemoval>,
    /// What the session holds afterwards — or `null` where the listing itself could not be read.
    ///
    /// **Nullable rather than empty, unlike every other listing here**, because after clearing
    /// everything an empty list is the success state: the two meanings [`BreakpointSet`] can hold
    /// apart by context ("this call just set one, so empty is a failed read") collide on this
    /// result, and collapsing them would report an unreadable session as a clean one.
    pub remaining: Option<Vec<BreakpointInfo>>,
}

/// One breakpoint a removal named and did not get.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BreakpointRemoval {
    /// The id as it was asked for. It may name nothing at all — the engine reuses the ids of
    /// removed breakpoints, so an id held across a removal is not an identity.
    pub id: u32,
    /// The engine's own reason, carried rather than summarised: "no such breakpoint" and a link
    /// that dropped mid-removal are the same shape here and want different next moves.
    pub reason: String,
    /// Whether the session **still holds** a breakpoint with this id, read from the listing taken
    /// after the removals — `null` where that listing could not be read.
    ///
    /// **A removal that failed and a breakpoint that is armed are two different facts**, and only
    /// this one is worth acting on. The obvious reading of a failure — that the breakpoint is
    /// still there — is wrong in the ordinary case: an id naming nothing at all fails exactly like
    /// one the engine refused to remove, and leaves a target that is clean. Reporting them alike
    /// had this result contradict itself, saying a breakpoint was still set beside a
    /// [`BreakpointsCleared::remaining`] that was empty.
    ///
    /// `Some(true)` is the case to act on before resuming or detaching a live target: an `int 3`
    /// the debugger patched in and could not take out.
    pub still_set: Option<bool>,
}

// **The prose on the two types below is `//` and not `///` wherever a caller does not need it**,
// which is the opposite of this file's habit and is deliberate. These are *input* types: their doc
// comments become `description` strings in `set_breakpoint`'s inputSchema, which — unlike an
// outputSchema — is paid for on every conversation (`docs/token-budget.md`). So the rationale lives
// here, where schemars cannot see it, and the doc comments carry what a model needs to call the
// tool correctly and nothing else.
//
// `WatchAccess` is an enum on the way in and [`DataWatch::access`] is a string on the way out, and
// the asymmetry is not two spellings of one thing. Reading a breakpoint back has to cope with a
// combination of engine bits this build does not name, so that field reports them rather than
// folding them into a plausible neighbour. A *request* has no such case: a caller asking for bits
// nobody has named is asking for a debugger error, and the schema refusing it says so before a call
// is made. The two serialize to the same strings, so what a caller sends is what the result reports
// back.
//
// `WatchRequest` is one object rather than two optional fields beside the location, so "an access
// with no size" cannot be spelled — a data breakpoint needs both, and a caller supplying one of
// them would otherwise be told so by the engine after the call.

/// What a data breakpoint stops on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WatchAccess {
    Read,
    Write,
    ReadWrite,
    /// One byte only on x86/x64.
    Execute,
    /// Kernel mode on x86 only; refused elsewhere.
    Io,
}

/// The region a data breakpoint watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WatchRequest {
    pub access: WatchAccess,
    /// Bytes watched: 1, 2, 4 or 8 (1, 2 or 4 on x86). The address must be a multiple of it.
    pub size: u32,
}

impl From<WatchRequest> for dbgscope::dbgeng::DataWatch {
    fn from(watch: WatchRequest) -> Self {
        use dbgscope::dbgeng::DataAccess as Engine;
        Self {
            access: match watch.access {
                WatchAccess::Read => Engine::Read,
                WatchAccess::Write => Engine::Write,
                WatchAccess::ReadWrite => Engine::ReadWrite,
                WatchAccess::Execute => Engine::Execute,
                WatchAccess::Io => Engine::Io,
            },
            size: watch.size,
        }
    }
}

/// What a data breakpoint watches, as the engine holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DataWatch {
    /// `read`, `write`, `read_write`, `execute`, `io` — or the engine's own bits for a combination
    /// this build does not name, which is reported rather than folded into a plausible neighbour.
    pub access: String,
    /// How many bytes are watched, starting at the breakpoint's address.
    pub size: u32,
}

impl From<dbgscope::dbgeng::DataWatch> for DataWatch {
    fn from(watch: dbgscope::dbgeng::DataWatch) -> Self {
        use dbgscope::dbgeng::DataAccess as Engine;
        Self {
            access: match watch.access {
                Engine::Read => "read".to_string(),
                Engine::Write => "write".to_string(),
                Engine::ReadWrite => "read_write".to_string(),
                Engine::Execute => "execute".to_string(),
                Engine::Io => "io".to_string(),
                Engine::Other(bits) => format!("{bits:#x}"),
            },
            size: watch.size,
        }
    }
}

impl From<&dbgscope::dbgeng::BreakpointInfo> for BreakpointInfo {
    fn from(bp: &dbgscope::dbgeng::BreakpointInfo) -> Self {
        use dbgscope::dbgeng::BreakpointKind as Engine;
        Self {
            id: bp.id,
            kind: match bp.kind {
                Engine::Code => BreakpointKind::Code,
                Engine::Data => BreakpointKind::Data,
                Engine::Other(code) => BreakpointKind::Other { kind_code: code },
            },
            address: bp.address.map(addr),
            expression: bp.expression.clone(),
            command: bp.command.clone(),
            watch: bp.data.map(DataWatch::from),
            thread: bp.thread,
            enabled: bp.enabled,
            deferred: bp.deferred,
            one_shot: bp.one_shot,
            pass_count: bp.pass_count,
            passes_remaining: bp.passes_remaining,
        }
    }
}

// ---- pool -----------------------------------------------------------------

/// The exact image and PDB-backed structural family used by an allocator walk.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AllocatorLayoutInfo {
    pub module: AllocatorModuleInfo,
    pub pdb: String,
    pub fingerprint: String,
    pub semantic_family: AllocatorSemanticFamily,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AllocatorModuleInfo {
    pub name: String,
    pub image_name: String,
    pub loaded_image_name: String,
    pub base: String,
    pub size: u32,
    pub timestamp: u32,
    pub checksum: u32,
    #[serde(flatten)]
    pub symbols: SymbolState,
}

/// Which VS representation the walk behind an answer actually decoded.
///
/// Three, not two, and all three are live at once: a target is decoded by whichever shape its own
/// PDB completes, never by its build number. The two affinity variants differ in how a slot names
/// the context it belongs to — by address, or by displacement from it — which is a different
/// check rather than a different spelling, so they are reported apart. A caller comparing two
/// targets reads this before concluding anything from their chunk counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AllocatorSemanticFamily {
    InlineVs,
    AffinitySlotVs,
    AffinitySlotVsOffset,
}

impl From<&dbgscope::allocator::LayoutProvenance> for AllocatorLayoutInfo {
    fn from(layout: &dbgscope::allocator::LayoutProvenance) -> Self {
        use dbgscope::allocator::VsSemanticFamily;
        Self {
            module: AllocatorModuleInfo {
                name: layout.module.name.clone(),
                image_name: layout.module.image_name.clone(),
                loaded_image_name: layout.module.loaded_image_name.clone(),
                base: addr(layout.module.base),
                size: layout.module.size,
                timestamp: layout.module.timestamp,
                checksum: layout.module.checksum,
                symbols: layout.module.symbols.into(),
            },
            pdb: layout.module.symbol_file.clone(),
            fingerprint: layout.fingerprint.clone(),
            semantic_family: match layout.semantic_family {
                VsSemanticFamily::Inline => AllocatorSemanticFamily::InlineVs,
                VsSemanticFamily::AffinitySlots => AllocatorSemanticFamily::AffinitySlotVs,
                VsSemanticFamily::AffinitySlotsSelfRelative => {
                    AllocatorSemanticFamily::AffinitySlotVsOffset
                }
            },
        }
    }
}

/// How much of an allocator the walk behind an answer actually covered.
///
/// Every allocator answer carries this, because every one of them is drawn from a snapshot and a
/// count taken from a partial snapshot is a floor rather than a total. The ways of falling short
/// are separate values because they need different responses; a walk failing outright, or being
/// interrupted, is not a coverage state at all but the `error` branch of
/// [`Outcome`], with category [`ErrorCategory::Debugger`] or [`ErrorCategory::Interrupted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "PoolCoverage")]
pub enum AllocatorCoverage {
    /// The walk covered everything it set out to. Counts here are totals.
    Complete,
    /// It stopped because its deadline — what was left of this call's budget — ran out. What it
    /// found was really there; what is missing is unknown rather than absent, and a longer
    /// budget (a larger `WINDBG_MCP_CALL_TIMEOUT_SECS`, or an idle session) reaches more.
    DeadlineTruncated,
    /// It ran to the end without covering all of it: unreadable regions, a region that stopped
    /// mid-chunk, a traversal cap. `pool_diagnostics` says which. Unlike `deadline_truncated`,
    /// more time changes nothing.
    Partial,
    /// The caller's `stop_after_matches` threshold was reached. This is an intentional partial
    /// answer rather than a deadline or decoder failure; `walk.stop_after_matches` names the
    /// threshold that fired.
    MatchLimitReached,
}

impl AllocatorCoverage {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::DeadlineTruncated => "deadline_truncated",
            Self::Partial => "partial",
            Self::MatchLimitReached => "match_limit_reached",
        }
    }
}

impl From<dbgscope::pool::query::WalkCoverage> for AllocatorCoverage {
    fn from(coverage: dbgscope::pool::query::WalkCoverage) -> Self {
        use dbgscope::pool::query::WalkCoverage as Engine;
        match coverage {
            Engine::Complete => Self::Complete,
            Engine::BudgetExpired => Self::DeadlineTruncated,
            Engine::Partial => Self::Partial,
        }
    }
}

/// The state of the walk an answer was drawn from.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WalkInfo {
    pub coverage: AllocatorCoverage,
    /// The requested match threshold that intentionally stopped this walk. Absent when the
    /// threshold was not reached or a cached snapshot answered the query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_after_matches: Option<usize>,
    /// Chunks the walk indexed, allocated and free.
    pub chunks_walked: usize,
    pub allocated_chunks: usize,
    /// How many complaints the walk made — every one, not the capped sample it kept verbatim.
    pub diagnostics_emitted: usize,
    /// How many distinct kinds of complaint those fell into.
    pub diagnostic_categories: usize,
    /// What the walk could not read, in bytes and chunks, when there was anything. Absent on a
    /// walk that met none of it, which is the ordinary case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gaps: Option<WalkGaps>,
}

/// What a walk could not read, and what it read anyway by stepping over rather than giving up.
///
/// Sizes what `coverage` only names. `partial` says a walk fell short; these say by how much,
/// which is the difference between "a page was unreadable" and "a third of the pool was" — and
/// the diagnostics cannot answer it, because they collapse messages by shape and the counts
/// beside them count *occurrences of a shape*, not bytes or chunks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WalkGaps {
    /// Pages the debugger's valid-region query could not advance over, stepped over one at a
    /// time rather than abandoning the rest of the region behind them.
    ///
    /// Narrower than it reads, and zero on a healthy walk. A query that reports finding *nothing*
    /// in the span it was asked about has answered for every byte through to the end of it, so
    /// that ends the region rather than being stepped over, and is not counted here. What remains
    /// is the query that reports a region and cannot size it — which has said nothing about what
    /// lies behind it, and is the case stepping exists for.
    pub stalled_pages: u64,
    /// Bytes those steps filed as unreadable.
    pub skipped_bytes: u64,
    /// Bytes of committed memory read *after* a stall, in the regions that stalled — coverage a
    /// walk that gave up at the first stall would have reported as nothing at all. Large next to
    /// `skipped_bytes` means the stalls were isolated pages in otherwise healthy regions.
    pub recovered_bytes: u64,
    /// Chunk headers a backend decoder refused.
    ///
    /// **Not a count of chunks lost.** A refusal resynchronises sixteen bytes along and tries
    /// again, so one lost sync bills a refusal per sixteen bytes until it recovers: a live
    /// 26100 walk reported 106,516 of these from 542 affected extents. Read it as the size of
    /// the disruption — the chunks reported from those extents were decoded at guessed offsets
    /// and are worth less than their count suggests — rather than as a population of bad
    /// chunks, which it overstates by orders of magnitude.
    pub refused_chunks: u64,
    /// Committed bytes of a variable-size subsegment the walk declined to decode, because it
    /// could not say where a chunk began in them.
    ///
    /// A chunk of that kind is only findable from the end of the one before it, and a walk that
    /// has lost that thread does not guess: guessing is what filled a snapshot with chunks
    /// decoded at arbitrary offsets. This is what declining costs — coverage, in bytes — so that
    /// a clean `refused_chunks` cannot be mistaken for a walk that read everything.
    pub unplaced_bytes: u64,
}

impl WalkGaps {
    /// `None` when the walk met none of this, so the ordinary answer does not carry five zeroes.
    pub(crate) fn of(report: &dbgscope::pool::query::PoolSnapshotReport) -> Option<Self> {
        Self::from_measurements(report.stalls, report.refused_chunks, report.unplaced_bytes)
    }

    pub(crate) fn of_heap(report: &dbgscope::heap::HeapWalkReport) -> Option<Self> {
        Self::from_measurements(report.stalls, report.refused_headers, report.unplaced_bytes)
    }

    fn from_measurements(
        stalls: dbgscope::pool::WalkStalls,
        refused_chunks: u64,
        unplaced_bytes: u64,
    ) -> Option<Self> {
        let gaps = Self {
            stalled_pages: stalls.pages,
            skipped_bytes: stalls.skipped_bytes,
            recovered_bytes: stalls.recovered_bytes,
            refused_chunks,
            unplaced_bytes,
        };
        (gaps != Self::default()).then_some(gaps)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PoolChunkInfo {
    /// What the allocation call returned, and so what the target's own pointers hold.
    pub address: String,
    /// Where the allocator's bookkeeping starts. Rarely what a caller is holding.
    pub header_address: String,
    pub size: u64,
    pub state: PoolChunkState,
    /// The tag as the debugger prints it — a label, not a key. See [`PoolTagTotals::tag`].
    pub tag: String,
    /// The same tag as its four bytes, in memory order: what `pool_find_tag` can be handed back.
    pub raw_tag: String,
    pub pool: PoolKindName,
    pub backend: PoolBackendName,
    pub numa_node: u16,
    /// Whether this chunk sits in Driver Verifier special pool — a whole page against a guard
    /// page, so an overflow or a touch after free faults at once.
    pub special_pool: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PoolChunkState {
    Allocated,
    /// Freed and available for reuse: a pointer the target still holds to it is dangling.
    ReusableFree,
    /// Freed into a cache: likewise dangling.
    CachedFree,
    /// The walk could not read the span. A limit of the walk, not a fact about lifetime — a
    /// Verifier guard page reads exactly this way.
    Unreadable,
    /// Address space with no pages behind it, as the target's memory manager says. Nothing can
    /// be in memory that does not exist, so this is neither a chunk nor a limit of the walk.
    /// User-mode targets only: a kernel session cannot be asked, and there every span that
    /// would not read stays `unreadable`.
    Uncommitted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PoolKindName {
    NonPagedExecutable,
    NonPagedNx,
    Paged,
    PrototypePaged,
    SpecialNonPaged,
    SpecialNonPagedNx,
    SpecialPaged,
    SpecialPrototypePaged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PoolBackendName {
    Lfh,
    Vs,
    Segment,
    Large,
}

impl From<&dbgscope::pool::PoolSpan> for PoolChunkInfo {
    fn from(span: &dbgscope::pool::PoolSpan) -> Self {
        use dbgscope::pool::{PoolBackend, PoolKind, PoolState};
        Self {
            address: addr(span.usable_address),
            header_address: addr(span.header_address),
            size: span.size,
            state: match span.state {
                PoolState::Allocated => PoolChunkState::Allocated,
                PoolState::ReusableFree => PoolChunkState::ReusableFree,
                PoolState::CachedFree => PoolChunkState::CachedFree,
                PoolState::Unreadable => PoolChunkState::Unreadable,
                PoolState::Uncommitted => PoolChunkState::Uncommitted,
            },
            tag: span.display_tag.clone(),
            raw_tag: dbgscope::pool::raw_tag_hex(span.raw_tag),
            pool: match span.pool_kind {
                PoolKind::NonPagedExecutable => PoolKindName::NonPagedExecutable,
                PoolKind::NonPagedNx => PoolKindName::NonPagedNx,
                PoolKind::Paged => PoolKindName::Paged,
                PoolKind::PrototypePaged => PoolKindName::PrototypePaged,
                PoolKind::SpecialNonPaged => PoolKindName::SpecialNonPaged,
                PoolKind::SpecialNonPagedNx => PoolKindName::SpecialNonPagedNx,
                PoolKind::SpecialPaged => PoolKindName::SpecialPaged,
                PoolKind::SpecialPrototypePaged => PoolKindName::SpecialPrototypePaged,
            },
            backend: match span.backend {
                PoolBackend::Lfh => PoolBackendName::Lfh,
                PoolBackend::Vs => PoolBackendName::Vs,
                PoolBackend::Segment => PoolBackendName::Segment,
                PoolBackend::Large => PoolBackendName::Large,
            },
            numa_node: span.numa_node,
            special_pool: span.heap.special,
        }
    }
}

/// What `pool_find_tag` found.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PoolTagMatches {
    pub layout: AllocatorLayoutInfo,
    /// The tag as the caller named it, in whichever form they used.
    pub tag: String,
    /// The four bytes that name actually resolved to, in memory order. Worth reading back when
    /// `tag` was a rendering: `....` resolves to literal `.` bytes, which is rarely what was
    /// meant, and this is where that shows.
    pub raw_tag: String,
    pub scope: PoolScope,
    /// How many allocated chunks carry the tag. A floor rather than a total unless
    /// `walk.coverage` is `complete`; when it is `match_limit_reached`, this is the threshold
    /// reached by the intentional early stop.
    pub matches: usize,
    /// Their total size in bytes, over every match the walk found — not only the ones listed.
    /// This is a floor unless `walk.coverage` is `complete`.
    pub total_bytes: u64,
    /// The matches themselves, capped by the call's rendering `limit`; `matches` is the full
    /// count from this walk.
    pub chunks: Vec<PoolChunkInfo>,
    pub walk: WalkInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PoolScope {
    Both,
    Paged,
    NonPaged,
}

/// What `pool_chunk` found at an address.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PoolChunkAt {
    pub layout: AllocatorLayoutInfo,
    /// The address asked about.
    pub address: String,
    /// Whether the snapshot covers this address at all. False is *not* "free": it means the
    /// address is not pool, or sits in a region this walk never reached — check `walk.coverage`
    /// before reading it as either.
    pub covered: bool,
    /// The chunk containing the address, when one covers it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk: Option<PoolChunkInfo>,
    /// How far into that chunk the address sits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<PoolChunkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<PoolChunkInfo>,
    pub walk: WalkInfo,
}

/// What `pool_census` totalled.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PoolCensus {
    pub layout: AllocatorLayoutInfo,
    /// How many distinct tags are allocated. The listing below is capped by `limit`.
    pub distinct_tags: usize,
    pub tags: Vec<PoolTagTotals>,
    pub walk: WalkInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PoolTagTotals {
    /// The tag as the debugger prints it. A **label, not a key**: unprintable bytes render as
    /// `.` and so does a literal `.`, so several distinct tags can share one rendering — which
    /// is not hypothetical, since the heaviest two tags on a live kernel are routinely binary.
    /// Pass `raw_tag` to `pool_find_tag`, not this.
    pub tag: String,
    /// The same tag as its four bytes: `0x` and two hex digits each, in memory order. This is
    /// what identifies it, and what `pool_find_tag` accepts alongside the printed form.
    pub raw_tag: String,
    pub allocations: usize,
    pub total_bytes: u64,
    pub paged_allocations: usize,
    pub nonpaged_allocations: usize,
}

/// What `pool_diagnostics` selected.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PoolDiagnosticsReport {
    pub layout: AllocatorLayoutInfo,
    /// The substring the listing was narrowed to, when it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Categories matching the filter, commonest first, capped by `limit`.
    pub categories: Vec<DiagnosticCategory>,
    /// Verbatim messages matching the filter, capped by `limit`. A *sample*: the walk keeps
    /// only a few per category, so their number says nothing about volume — `categories` does.
    pub examples: Vec<String>,
    /// How many categories matched, before the cap.
    pub matched_categories: usize,
    /// How many kept messages matched, before the cap.
    pub matched_examples: usize,
    pub walk: WalkInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DiagnosticCategory {
    /// The message with its addresses and numbers generalised away — which is what lets it
    /// carry a count, and why a filter naming a concrete address never matches one.
    pub shape: String,
    /// Every message of this shape the walk emitted, not just the ones kept verbatim.
    pub total: usize,
}

// ---- user Segment Heap ----------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeapKindName {
    Segment,
    Nt,
    Unknown,
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeapBackendName {
    Lfh,
    Vs,
    Segment,
    Large,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeapChunkState {
    Allocated,
    ReusableFree,
    CachedFree,
    /// A span the walk could not read and **nothing established was empty** -- a page that is
    /// paged out, one absent from a dump, one the debugger refused, or one no commitment query
    /// could be made about at all. Something may have been there, so it costs the walk its
    /// coverage. It is the conservative bucket, not a claim that the process has the memory.
    Unreadable,
    /// Address space in a heap region with no pages behind it, as the target's memory manager
    /// says. A reserved subsegment tail is the allocator working, not something the walk
    /// missed, so this does *not* make the walk partial.
    Uncommitted,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapRootInfo {
    pub index: usize,
    pub address: String,
    pub kind: HeapKindName,
    pub supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl From<&dbgscope::heap::HeapRoot> for HeapRootInfo {
    fn from(root: &dbgscope::heap::HeapRoot) -> Self {
        use dbgscope::heap::HeapKind;
        Self {
            index: root.index,
            address: addr(root.address),
            kind: match root.kind {
                HeapKind::Segment => HeapKindName::Segment,
                HeapKind::Nt => HeapKindName::Nt,
                HeapKind::Unknown => HeapKindName::Unknown,
                HeapKind::Unreadable => HeapKindName::Unreadable,
            },
            supported: root.supported,
            reason: root.reason.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapAllocationInfo {
    pub heap: String,
    pub backend: HeapBackendName,
    pub state: HeapChunkState,
    pub header_address: String,
    pub user_address: String,
    pub capacity: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subsegment: Option<String>,
    pub size_class: u32,
}

impl From<&dbgscope::heap::HeapAllocation> for HeapAllocationInfo {
    fn from(allocation: &dbgscope::heap::HeapAllocation) -> Self {
        use dbgscope::heap::{HeapBackend, HeapState};
        Self {
            heap: addr(allocation.heap),
            backend: match allocation.backend {
                HeapBackend::Lfh => HeapBackendName::Lfh,
                HeapBackend::Vs => HeapBackendName::Vs,
                HeapBackend::Segment => HeapBackendName::Segment,
                HeapBackend::Large => HeapBackendName::Large,
            },
            state: match allocation.state {
                HeapState::Allocated => HeapChunkState::Allocated,
                HeapState::ReusableFree => HeapChunkState::ReusableFree,
                HeapState::CachedFree => HeapChunkState::CachedFree,
                HeapState::Unreadable => HeapChunkState::Unreadable,
                HeapState::Uncommitted => HeapChunkState::Uncommitted,
            },
            header_address: addr(allocation.header_address),
            user_address: addr(allocation.user_address),
            capacity: allocation.capacity,
            requested_size: allocation.requested_size,
            subsegment: allocation.subsegment.map(addr),
            size_class: allocation.size_class,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapScopeInfo {
    pub segment_heaps_walked: Vec<String>,
    pub nt_heaps_skipped: Vec<String>,
    pub unknown_heaps_skipped: Vec<String>,
    pub unreadable_heaps_skipped: Vec<String>,
}

impl From<&dbgscope::heap::HeapScope> for HeapScopeInfo {
    fn from(scope: &dbgscope::heap::HeapScope) -> Self {
        Self {
            segment_heaps_walked: scope
                .segment_heaps_walked
                .iter()
                .copied()
                .map(addr)
                .collect(),
            nt_heaps_skipped: scope.nt_heaps_skipped.iter().copied().map(addr).collect(),
            unknown_heaps_skipped: scope
                .unknown_heaps_skipped
                .iter()
                .copied()
                .map(addr)
                .collect(),
            unreadable_heaps_skipped: scope
                .unreadable_heaps_skipped
                .iter()
                .copied()
                .map(addr)
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapWalkInfo {
    pub coverage: AllocatorCoverage,
    pub chunks_walked: usize,
    pub allocated_chunks: usize,
    pub diagnostics_emitted: usize,
    /// Spans the walk could not read and nothing established were empty. Each one makes
    /// `coverage` partial.
    pub unreadable_gaps: usize,
    /// Spans with no pages behind them -- reserved subsegment and page-range tails, confirmed
    /// against the memory manager rather than assumed from where they lie. Reported beside
    /// `unreadable_gaps` rather than folded into it, so a reader can see what a `complete`
    /// answer forgave. Always 0 where nothing could be asked, such as a dump that records no
    /// memory information.
    pub uncommitted_gaps: usize,
    /// What the walk could not read or decode, when there was anything. Healthy results omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gaps: Option<WalkGaps>,
}

impl From<&dbgscope::heap::HeapWalkReport> for HeapWalkInfo {
    fn from(walk: &dbgscope::heap::HeapWalkReport) -> Self {
        Self {
            coverage: walk.coverage.into(),
            chunks_walked: walk.total_chunks,
            allocated_chunks: walk.allocated_chunks,
            diagnostics_emitted: walk.diagnostic_count,
            unreadable_gaps: walk.unreadable_gaps,
            uncommitted_gaps: walk.uncommitted_gaps,
            gaps: WalkGaps::of_heap(walk),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapListResult {
    pub layout: AllocatorLayoutInfo,
    pub scope: HeapScopeInfo,
    pub walk: HeapWalkInfo,
    pub heaps: Vec<HeapRootInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapAllocationsResult {
    pub layout: AllocatorLayoutInfo,
    pub scope: HeapScopeInfo,
    pub walk: HeapWalkInfo,
    pub matches: usize,
    pub allocations: Vec<HeapAllocationInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapChunkResult {
    pub layout: AllocatorLayoutInfo,
    pub scope: HeapScopeInfo,
    pub walk: HeapWalkInfo,
    pub address: String,
    /// Whether the Segment Heap snapshot covers this address at all. False is not "free": the
    /// address may not be user heap, or may sit in a region this walk never reached. Read
    /// `walk.coverage` before treating absence as evidence.
    pub covered: bool,
    /// Signed displacement from `allocation.user_address`; a header address is negative.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocation: Option<HeapAllocationInfo>,
    /// The contiguous previous allocation in the same heap, backend, and subsegment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<HeapAllocationInfo>,
    /// The contiguous next allocation in the same heap, backend, and subsegment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<HeapAllocationInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapCensusRowInfo {
    pub heap: String,
    pub backend: HeapBackendName,
    pub state: HeapChunkState,
    pub size_class: u32,
    pub chunks: usize,
    pub total_capacity: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapCensusResult {
    pub layout: AllocatorLayoutInfo,
    pub scope: HeapScopeInfo,
    pub walk: HeapWalkInfo,
    pub groups: usize,
    pub rows: Vec<HeapCensusRowInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HeapDiagnosticsResult {
    pub layout: AllocatorLayoutInfo,
    pub scope: HeapScopeInfo,
    pub walk: HeapWalkInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heap: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    pub matched_categories: usize,
    pub matched_examples: usize,
    pub categories: Vec<DiagnosticCategory>,
    pub examples: Vec<String>,
}

/// What `crash_triage` read off a bug check.
///
/// **Two provenances, kept apart on purpose.** Everything outside [`Self::analysis`] is read from
/// the engine as values — `ReadBugCheckData`, a stack walk, the module table, the current
/// process — and is as reliable as the dump. [`Self::analysis`] is `!analyze -v`'s own
/// conclusions, which are a heuristic: useful, occasionally wrong, and the reason the frames here
/// are attributed to modules independently rather than taken from it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CrashTriage {
    pub bug_check: BugCheckInfo,
    /// The process the crashing context was in — `PROCESS_NAME`, read through the engine rather
    /// than off `!analyze`. Absent when the engine could not name it.
    ///
    /// On a kernel target this is the current `_EPROCESS`'s **audit name**, so it is the full
    /// image name (`mm_exploit_v5.exe`) rather than the 15-byte `ImageFileName` field, which cuts
    /// a name that long to `mm_exploit_v5.` — a string that looks like an answer and is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    /// The innermost frame that could be a kernel driver at all — in a driver bug, the driver.
    ///
    /// Ruled out: the kernel image and the HAL (which carry the bug check itself), the framework
    /// layers that sit on a stack on somebody else's behalf (KMDF, Driver Verifier), and any
    /// **user-mode** module, since a kernel stack that unwinds past the system call boundary keeps
    /// going into `ntdll` and the caller's own `.exe`, neither of which can be a driver. A frame in
    /// *no* module is not ruled out: a freed pool page or an unloaded driver looks exactly like
    /// that, and both are what a driver bug leaves behind.
    ///
    /// **A first guess, not a verdict.** The rule is positional, so a crash whose stack runs
    /// through a layer this build does not recognise as a layer names that layer instead of the
    /// driver behind it. What *is* reliable is each frame's `module` + `rva`, computed from the
    /// engine's load bases — so [`Self::frames`] is what settles a disagreement, and
    /// `analysis.module_name` is `!analyze`'s independent guess beside this one.
    ///
    /// `None` when no captured frame qualifies, which is a real answer (the bug is in the kernel's
    /// own path, or the stack did not reach the culprit) and not a failure;
    /// [`Self::faulting_frame_note`] says which.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub faulting_frame: Option<FrameInfo>,
    /// Why there is no [`Self::faulting_frame`], when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub faulting_frame_note: Option<String>,
    /// The stack of **the context the session has selected**, innermost first, capped by the
    /// call's `frames` argument.
    ///
    /// On a freshly opened crash dump that context is the crash. It is the crash even on a session
    /// a caller had navigated away from **when the `!analyze -v` ran to completion**
    /// ([`AnalysisInfo::ran`] and not [`AnalysisInfo::truncated`]), because running it leaves the
    /// scope at the target's default — and the scope the caller chose is restored after the walk,
    /// so that normalisation costs them nothing. When it did not — `analyze: false`, no time left,
    /// an engine with no extensions, or a run the deadline cut short before it reached the reset
    /// it does partway through its own output — nothing normalises anything: a caller who has
    /// moved the context (`.thread`, `~Ns`, `.cxr` through `execute`) gets the stack they moved it
    /// to. Either way this is the same stack `backtrace` would print from that context, not a
    /// separately-discovered crash stack.
    pub frames: Vec<FrameInfo>,
    /// Whether the stack went on past the cap.
    ///
    /// Established by walking one frame further than was asked for and discarding it, so a stack
    /// that happens to be exactly `frames` long reports `false` — the distinction matters, because
    /// it decides whether an absent `faulting_frame` is a fact about the crash or an artefact of
    /// the cap. When `true`, raise `frames` and ask again.
    pub frames_truncated: bool,
    pub analysis: AnalysisInfo,
}

/// The bug check itself, exactly as the engine reports it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BugCheckInfo {
    /// The code, `0x`-prefixed and lowercase — `"0x9f"`, `"0x13a"`. Not zero-padded: this is a
    /// small enumerated value, not an address, and `0x9f` is how every bug check reference,
    /// the blue screen and `!analyze` all spell it.
    pub code: String,
    /// The bug check's name, where this build knows the code or `!analyze` printed it —
    /// `"DRIVER_POWER_STATE_FAILURE"`. Absent for a code neither could name; [`Self::code`] is
    /// still the answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `Arg1`..`Arg4`, always four, in the order the bug check screen prints them. Addresses by
    /// convention (padded, lowercase) because that is what most of them are; what each *means*
    /// is per-code, and `analysis.parameter_notes` carries `!analyze`'s explanation when it ran.
    pub parameters: Vec<String>,
}

/// One stack frame, named two ways.
///
/// `symbol` is what the debugger resolves; `module` + `rva` is what it can always compute. The
/// second is the point: a driver with no PDB has no `symbol` at all, and a bug check in one is
/// identified by the offset into its image — which is stable across reboots, unlike the load
/// address it was computed from.
///
/// One type for both stack tools: [`CrashTriage::frames`] and [`StackTrace::frames`] are the same
/// records from the same walk, so a frame from either joins the other — and anything else keyed by
/// `(module, rva)`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FrameInfo {
    /// Position in the walk; 0 is where the target is stopped.
    pub index: u32,
    /// The instruction this frame is executing at.
    pub address: String,
    /// The module holding [`Self::address`], or absent if it is in none (unloaded driver, pool).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// The offset of [`Self::address`] from that module's load base — the `1654` in
    /// `MessageManager+0x1654`. `0x`-prefixed and lowercase, and *not* padded: an offset within
    /// an image is not an address, and this is the form that can be pasted after `module+`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<String>,
    /// `module!Symbol` as the debugger resolves it, or absent when nothing resolves.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// How far past [`Self::symbol`] the instruction is, when there is a symbol. Unpadded, like
    /// [`Self::rva`], and for the same reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub displacement: Option<String>,
    /// True when the engine's "which module holds this address" lookup **failed**, rather than
    /// answering that no module does.
    ///
    /// Both leave [`Self::module`] and [`Self::rva`] absent, and they are opposite facts. "No
    /// loaded module holds this address" is a *positive finding*, and one a driver bug produces
    /// constantly — a freed pool page, an unloaded driver, a corrupted return address. "The lookup
    /// failed" is an absence of information, and reading it as the first would let one failed call
    /// be reported as evidence about the target. The distinction has always existed inside the
    /// walk, because picking a faulting frame needs it; without this field it stopped at the wire.
    ///
    /// Absent from the JSON when false, which is every frame of an ordinary walk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub attribution_failed: bool,
    /// Source attribution when this stack request asked for it. Absent when source lookup was not
    /// requested; a failed lookup is a present [`SourceAttribution`] with its own state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceAttribution>,
}

/// The call stack of the context the session has selected, as values and as the listing rendered
/// from them.
///
/// **The coordinate, not the printout.** `k` renders a frame as `module!Symbol+0x1c`, which is
/// unusable the moment the symbol does not resolve — and on a driver with no PDB it never does.
/// Every frame here carries `module` + `rva` as well, computed from the load base the engine
/// reports, which is the form that survives an unsymbolised driver and stays comparable across
/// reboots and across machines. That is what lets a frame be joined to a function in a
/// disassembler without either side knowing the other exists.
///
/// **Rendered from these same values**, as [`ModuleList`] is, so the listing and the records
/// cannot disagree ([#120](https://github.com/glslang/windbg-mcp/issues/120)). The cost is that
/// this is *not* `k`'s output: the engine's own listing has `Child-SP` and `RetAddr` columns
/// these records do not carry, and it synthesises `[Inline Frame]` rows that a stack walk does
/// not return, so a stack with inlined callees has more lines in `k` than it has frames here.
/// `execute { "command": "k" }` is that listing verbatim for anyone who wants it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StackTrace {
    /// The process/thread/frame selection the stack was walked from.
    pub context: ContextIdentity,
    /// The frames, innermost first, capped by the call's `frames` argument.
    pub frames: Vec<FrameInfo>,
    /// Whether the stack went on past the cap.
    ///
    /// Established by walking one frame further than was asked for and discarding it, exactly as
    /// [`CrashTriage::frames_truncated`] is — so a stack that happens to be exactly `frames` long
    /// reports `false`. When `true`, raise `frames` and ask again.
    pub frames_truncated: bool,
    /// Whether an explicit selection was restored after the walk.
    pub restoration: ContextRestoration,
}

/// A run of instructions, as values and as the listing rendered from them.
///
/// **The coordinate, on every instruction.** A disassembly is a contiguous range, so naming the
/// image once for the whole answer and letting each instruction inherit it is tempting, and it was
/// how this was first written. It is wrong: an instruction the engine places in **no** module has
/// nothing to inherit, and an absent field that means "look at the range" cannot also mean "there
/// is nothing to look at" — so a single unattributed instruction was silently credited to the
/// image around it. Each instruction therefore carries its own `module`, as a stack frame does,
/// and the pair is read off the instruction alone.
///
/// **Rendered from these same values**, so the listing and the records cannot disagree. It is
/// therefore not `u`'s output: no `module!Symbol+0x1c:` labels between instructions, since a stack
/// walk of labels is a second question this does not ask. `execute { "command": "u" }` is the
/// engine's own listing.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Disassembly {
    /// Where the disassembly began — the call's `address` after the debugger evaluated it, so a
    /// caller who passed `nt!KeBugCheckEx` learns what that resolved to.
    pub start: String,
    /// The other symbols of the name given, whose code this is not.
    ///
    /// Absent when that name has no other symbol, and when it was given none: an address, no
    /// address at all, or an expression that is more than a name and an offset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_symbols: Option<OtherSymbols>,
    /// The instructions, in address order.
    pub instructions: Vec<InstructionInfo>,
    /// Whether the engine stopped before `count` instructions because it could not disassemble
    /// what came next.
    ///
    /// Not an error and not a truncation: disassembly runs forward into whatever follows, and
    /// what follows the end of a function may be unmapped, unreadable, or not code. `true` means
    /// the range simply ends here — asking again with a larger `count` returns the same
    /// instructions.
    pub stopped_early: bool,
}

/// One instruction of a [`Disassembly`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct InstructionInfo {
    /// Where it is.
    pub address: String,
    /// The image holding it, or absent if it is in none — code in a pool allocation, or a driver
    /// that has unloaded. Travels with [`Self::rva`]: either both are there or neither is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Its offset from that module's load base — the half that survives a rebase, and the half an
    /// analysis server can be asked about. Absent exactly when [`Self::module`] is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<String>,
    /// True when the engine's module lookup **failed** for this address, rather than answering
    /// that no module holds it. The same distinction, and the same reason for keeping it, as
    /// [`FrameInfo::attribution_failed`]: one is a finding about the target, the other is a call
    /// that did not answer, and both otherwise arrive as an absent coordinate.
    ///
    /// Absent from the JSON when false, which is every instruction of an ordinary disassembly.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub attribution_failed: bool,
    /// PDB source attribution when the caller requested it. A resolved file name does not imply
    /// that source text is present on this host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceAttribution>,
    /// The encoding, **as the engine prints it** — `48895c2408` on x64, `d503237f` on ARM64,
    /// where that is the instruction word rather than the four bytes in memory order. It is a
    /// spelling to compare against another disassembly of the same architecture, not a byte string
    /// to match against a file: two images that disassemble differently are different builds
    /// whatever their names say, and that is the check this is for.
    pub bytes: String,
    /// The mnemonic and operands, the engine's own rendering with its column padding collapsed.
    pub text: String,
}

/// One address of a reachability answer, with the coordinate that survives a reboot.
///
/// Every address `reachable_from_dispatch` reports comes back in this shape, for the reason
/// `docs/coordinates.md` gives: a bare virtual address is a fact about one boot of one machine,
/// and everything a caller might do next with it — open the image in a disassembler, compare
/// against a previous run, ask another tool — needs the module and the offset instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CodeLocation {
    /// The virtual address, as the debugger would print it.
    pub address: String,
    /// The image holding it, or absent if it is in none — code in a pool allocation, a driver
    /// that has unloaded. Travels with [`Self::rva`]: either both are there or neither is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Its offset from that module's load base — the half that survives a rebase. Absent exactly
    /// when [`Self::module`] is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<String>,
    /// True when the engine's module lookup **failed**, rather than answering that no module
    /// holds this address. The same distinction as [`InstructionInfo::attribution_failed`], and
    /// kept for the same reason: one is about the target, the other is a call that did not answer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub attribution_failed: bool,
}

/// One image named by the locations of an answer, with the identity they are joined in.
///
/// **Carried once per image rather than on every address**, which is the same split
/// [`InstructionInfo`] makes and for a sharper reason here: a reachability answer is a *list* of
/// addresses — a call path, and a recipe with a step per branch — and a real driver's walk names
/// the same two or three images across dozens of them. The identity is 150-odd bytes of GUID,
/// timestamp and size, so repeating it per address costs kilobytes to say one thing several dozen
/// times. A location carries the module name, and this says what that name means.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImageRef {
    /// The name a location's `module` field holds — the `nt` in `nt!KeBugCheckEx`.
    pub module: String,
    /// The image's own file name (`ntkrnlmp.exe`).
    pub image_name: String,
    /// The `TimeDateStamp` + `SizeOfImage` pair a symbol server is keyed by, and the PDB
    /// signature where the engine resolved one. This is the half that says *which build*, and a
    /// decompilation of the wrong one is a silent wrong answer rather than an error.
    pub identity: ImageIdentity,
}

/// Whether a static path from the dispatch routine to the target exists.
///
/// The two are **not** symmetric, and a caller must not read them as a boolean. `Reachable` is
/// sound: a concrete path was found and is reported. `NotReachable` is best-effort within
/// everything that bounded the walk, which is why the fields beside it say what those were.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityVerdict {
    Reachable,
    NotReachable,
}

/// Why a walk gave up before exhausting the graph it was bounded to.
///
/// Distinct from a bound being hit, because the remedies are: a bound is raised on the next call,
/// a deadline means the *call* ran out of patience, and an interrupt means somebody asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WalkHalt {
    Deadline,
    Interrupted,
}

impl WalkHalt {
    /// How a sentence about this walk finishes: "this survey *ran out of time*".
    ///
    /// The twin of [`crate::walk::Halt::phrase`], and here for the reason that one is: a deadline
    /// sends a reader to the call timeout and an interrupt is their own request, so a message
    /// offering both commits to neither -- and a wording written at each site is one that will
    /// differ at one of them.
    pub(crate) fn phrase(self) -> &'static str {
        match self {
            Self::Deadline => "ran out of time",
            Self::Interrupted => "was interrupted",
        }
    }
}

/// How control left one function for the next on the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HopKind {
    Call,
    Jmp,
}

/// One step of the call path: where control left, how, and where it went.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReachabilityHop {
    pub site: CodeLocation,
    pub kind: HopKind,
    pub callee: CodeLocation,
}

/// Which way an on-path conditional branch has to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BranchDirection {
    /// Control goes to the branch's target.
    Taken,
    /// Control continues at the next instruction.
    Fallthrough,
}

/// The `IO_STACK_LOCATION` field a predicate's memory operand likely reads.
///
/// **Heuristic, and inferred from a displacement alone** — the same `+0x18`/`+0x10`/`+0x08`
/// mapping `ioctl_trace` encodes. A field named here is a hint about what a compare is testing,
/// not a fact read out of a structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IoStackField {
    IoControlCode,
    InputBufferLength,
    OutputBufferLength,
}

/// The flag-setting instruction feeding an on-path branch, decoded as far as it can be.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BranchPredicate {
    /// The compare as the debugger renders it — `cmp dword ptr [rdx+18h],222003h`.
    pub raw: String,
    /// What the memory operand's displacement suggests it reads. See [`IoStackField`]: a hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<IoStackField>,
    /// The immediate it tests against, where the compare has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The relation that holds in the required direction — `==`, `!=`, `>=`. Absent when the
    /// setter is one whose relation to a `jcc` this does not claim to derive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relation: Option<String>,
    /// True when the setter is bitwise (`test`/`and`), so the condition is
    /// `(field & value) relation 0` rather than `field relation value`. The difference is not
    /// cosmetic: `test x,m; jne` means *any* of those bits, and reading it as an equality gives a
    /// caller an input that does not take the branch.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mask: bool,
}

/// One on-path conditional branch and the direction that keeps control on the path.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BranchStep {
    pub site: CodeLocation,
    /// The branch mnemonic — `je`, `jne`, `jae`.
    pub jcc: String,
    pub required: BranchDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predicate: Option<BranchPredicate>,
}

/// The recipe for one function on the path: the branch decisions between where the function is
/// entered and where control leaves it toward the target.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RecipeSegment {
    pub start: CodeLocation,
    /// Where this segment routes to — the call or jump site to the next hop, or the target.
    pub goal: CodeLocation,
    /// The branches to satisfy, in path order. Empty means straight-line — **unless
    /// [`Self::gates_unknown`] is set**, which is the case where it means nothing at all.
    pub steps: Vec<BranchStep>,
    /// True when this segment's branches could not be recovered, so [`Self::steps`] is an unknown
    /// list rather than a short one.
    ///
    /// Two things produce it and neither is a halt: a re-disassembly of this function that failed
    /// for an ordinary reason, and a route through it the search could not reconstruct. The
    /// segment is still reported, because control does pass through this function on the way to
    /// the target — what is missing is the conditions, and satisfying every condition the recipe
    /// *does* list will not be enough. A caller generating input from a recipe must treat this as
    /// disqualifying for that segment rather than as an absence of gates.
    ///
    /// Absent from the JSON when false, which is every segment of an ordinary recipe.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gates_unknown: bool,
}

/// What a reachability walk found, as values.
///
/// The text rendering is unchanged and travels beside this. Two things about reading it. The
/// verdict is asymmetric — see [`ReachabilityVerdict`] — and there are **four** independent
/// reasons a `not_reachable` may be incomplete, each with its own remedy: a work bound
/// ([`Self::bound_hit`], whose remedy is [`Self::tables_bounded`]'s when that is set too), a time
/// or interrupt stop ([`Self::stopped`]), instructions the walk could not see past
/// ([`Self::blind_stops`]), and switches it could not follow ([`Self::unresolved_jumps`]).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Reachability {
    pub verdict: ReachabilityVerdict,
    /// Every image the locations below name, in the order they were first reached. A location
    /// carries a module name and an RVA; this is where that name's identity lives.
    pub images: Vec<ImageRef>,
    /// The entry of the function the walk started from, after the debugger resolved `from`.
    ///
    /// Absent only for a walk whose seed never disassembled, which the tool reports as an error
    /// rather than as a verdict -- so a caller reading a result at all will find it here. It is an
    /// `Option` rather than a zero because a coordinate nothing produced is worse than a field
    /// nothing filled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<CodeLocation>,
    /// Set when [`Self::from`] is in a **framework's** image rather than in a driver.
    ///
    /// The walk is then rooted in code every framework driver on the target shares: what it reaches
    /// is the framework's own call graph, and a `not_reachable` from there says nothing about
    /// whether a driver's callback reaches the target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<DriverFramework>,
    /// Where the walk **began** inside that function, when that is not its entry.
    ///
    /// A `from` naming a handler inside a dispatch routine scopes the walk past the switch, and
    /// the verdict depends on it: from one case block a sibling case is not reachable. So this is
    /// the address an answer has to be reproduced from -- re-running from [`Self::from`] would
    /// explore the siblings this walk excluded and reach a different, weaker result.
    ///
    /// Absent when the walk began at the entry, which is every `from` naming a function. It is
    /// also the address actually used rather than the one asked for: a `from` that is not an
    /// instruction boundary falls back to the entry, and this says so by being absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<CodeLocation>,
    /// The target, after the debugger resolved `address` or `module`+`rva`.
    pub target: CodeLocation,
    /// The entry of the function holding the target. Present only on a `reachable` verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containing_function: Option<CodeLocation>,
    /// Seed to target, one entry per function left. Empty on a `reachable` verdict means the
    /// target is inside the start function; on a `not_reachable` one it means nothing.
    pub path: Vec<ReachabilityHop>,
    pub functions_explored: usize,
    pub max_functions: usize,
    pub max_depth_reached: usize,
    pub max_depth: usize,
    /// Whether a work bound stopped the walk short of the graph. Raise the bounds and retry —
    /// **unless [`Self::tables_bounded`] is set**, which is the case those two arguments do not
    /// reach.
    pub bound_hit: bool,
    /// Whether the bound that stopped it was the **jump-table resolver's own**, in which case
    /// `max_functions`/`max_depth` are not the remedy: pass a specific handler address as `from` to
    /// scope past the dispatch instead.
    ///
    /// Beside [`Self::bound_hit`] rather than instead of it, because the two answer different
    /// questions. That one says the graph is partial, which is true however it happened, and is what
    /// a consumer checking "was this fully explored" has always read. This one says what to do about
    /// it, and folding them left the documented remedy pointing at arguments that cannot change the
    /// answer — a caller retried as instructed and got a graph short of the same table edges.
    ///
    /// Absent rather than `false` on the ordinary answer, so a bound nobody hit costs no bytes.
    ///
    /// `default` beside the skip, as every other omitted `bool` in this file has it, and as
    /// `a_field_serde_may_skip_is_never_required_by_the_schema` requires: without it the derived
    /// `Deserialize` still demands the field, so the ordinary answer — the one that omits it — fails
    /// its own `outputSchema`. Half the attribute was copied from
    /// [`CodeLocation::attribution_failed`] and the half that makes the omission legible was not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tables_bounded: bool,
    /// How many indirect jumps the walk **ended at** without following — a `switch` whose table it
    /// could not read or had nothing to read it with, and equally a tail jump through a register.
    ///
    /// A fourth independent reason, and the one that used to be invisible: the walk computed it and
    /// threw it away, so a `not_reachable` that stopped at a dispatch switch reported
    /// `bound_hit: false`, `stopped` absent and `blind_stops: 0` — the shape of a graph that was
    /// fully explored. Whatever each of these reaches — a switch's case blocks, a callee — is
    /// missing from the graph the verdict is about.
    ///
    /// **The remedies are per case, and this field does not say which case a jump is.** For a jump
    /// table that would not read they are the scoping one — pass a specific handler address as
    /// `from` — and, on a live kernel, a module refresh first, a table's entries being checked
    /// against the image's executable ranges that a fresh attach has no image for. For a
    /// destination computed at run time neither reaches it and nothing static will; a breakpoint
    /// answers that one. Separating the two is not available rather than unbuilt: the resolver
    /// answers per listing, and per site it has targets or nothing, so deciding that a jump *was*
    /// a switch is the analysis that did not answer.
    ///
    /// **Not all of them are switches**, which the ARM64 kernel dump is what says: ordinary `nt`
    /// routines end at indirect jumps that are tail calls through a register, 11 of them on
    /// `nt!ObpLookupObjectName` inside 24 explored functions. The dispatch switch is the case this
    /// was filed for and not the only thing it counts.
    ///
    /// Distinct from [`Self::tables_bounded`], which is the resolver stopping *short* of a table;
    /// this is one it did not answer for. And deliberately **not** distinct between "answered
    /// nothing" and "could not be asked" — an instruction set whose operands this build does not
    /// read resolves nothing, and neither does a listing in no loaded module — because the graph is
    /// short of the same edges either way and no caller can act on the difference.
    ///
    /// On a `reachable` verdict it says a *shorter* path may have been missed, the verdict itself
    /// being sound. It is **zero** for a path proved without any tables at all, which is the
    /// ordinary success inside a dispatch routine: those jumps were never offered to the resolver,
    /// so counting them would report every such answer as one that met a switch it could not
    /// follow.
    ///
    /// Absent rather than `0` on the ordinary answer, with `default` beside the skip for the reason
    /// [`Self::tables_bounded`] gives.
    #[serde(default, skip_serializing_if = "usize_is_zero")]
    pub unresolved_jumps: usize,
    /// Why the walk stopped early, when it did. Outranks [`Self::bound_hit`] in what it means:
    /// a walk that ran out of time did not explore the graph it was *bounded* to either.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    /// How many reachable instructions the walk could not see past — bytes that would not read,
    /// or an encoding this build does not decode. Nonzero means the explored graph has holes in
    /// it, and the remedy is an image rather than a larger bound or a longer clock.
    pub blind_stops: usize,
    /// One segment per function on the path. Absent when the caller asked for no recipe, or when
    /// the verdict is `not_reachable` and there is no path to describe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe: Option<Vec<RecipeSegment>>,
    /// Why the *recipe* was cut short, which can differ from [`Self::stopped`]: the walk and the
    /// recipe pass are bounded separately, and a recipe missing its last segment is a prefix
    /// rather than a shorter version of the whole.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe_stopped: Option<WalkHalt>,
}

/// One buffer-length check a case block makes against a literal.
///
/// Kept beside the sizes rather than folded into them, because a floor and a size are different
/// facts and only one of them is a size. `cmp [sp+10h],20h` / `jb fail` proves the case needs *at
/// least* 0x20 input bytes and proves nothing about what it reads; the same compare with `jne
/// fail` proves the length is exactly that. A reader deciding what to send needs the first as
/// evidence and the second as the answer.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LengthCheck {
    /// `input` or `output` — which of the two lengths is compared.
    pub field: String,
    /// The value it is compared against.
    pub value: u32,
    /// True when the path continues only on equality, which is what makes it a size.
    pub exact: bool,
    pub at: CodeLocation,
}

/// One control code a dispatch routine accepts, decoded.
///
/// The field names are the shared IOCTL-case shape a Binary Ninja or Ghidra companion answers in
/// (`docs/binja-windbg-mcp-plan.md`), so a case recovered here and a case recovered there are the
/// same record about the same driver. The decoded halves — device type, function, method, access —
/// are derived from [`Self::code`] and are what `decode_ioctl` reports for one code on its own.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IoctlCase {
    /// The control code — `0x0022e004`.
    pub code: String,
    /// Bits 16-31.
    pub device_type: u32,
    /// Bits 2-13.
    pub function: u32,
    /// `buffered`, `in_direct`, `out_direct` or `neither` — bits 0-1. `neither` is the one that
    /// hands the driver raw user-mode pointers.
    pub method: String,
    /// `any`, `read`, `write` or `read_write` — bits 14-15, and what the I/O manager gates the
    /// handle on. `any` means the code is delivered on a handle opened with no access at all.
    pub required_access: String,
    /// The RVA of the routine this case reaches, when the case block reaches one directly.
    ///
    /// Absent means the work is inline in the dispatch routine, or is reached through a pointer —
    /// never that the code is unhandled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_rva: Option<String>,
    /// The RVA of the block this code routes to. Absent only for a case whose landing site is in
    /// no module the session knows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_rva: Option<String>,
    /// The input length this case requires, when a check in the case block **proves** one.
    ///
    /// Null is "not proven", never "no requirement": a length checked against a computed value, or
    /// checked in a callee, leaves nothing here. Floors and ceilings are in [`Self::evidence`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_size: Option<u32>,
    /// The output length this case requires, on the same terms as [`Self::in_size`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_size: Option<u32>,
    /// How this case was recovered: `compare` for a compare against the control code, `jump_table`
    /// for an entry in a resolved switch table.
    pub recovered: String,
    /// Whether the value this case tested was traced from the IRP (`[[Irp+0xb8]+0x18]`) rather
    /// than read off a bare `+0x18` displacement.
    ///
    /// **Per case, because one routine can hold both.** A dispatch routine that compares some
    /// other structure's `+0x18` field before reading the real control code has a guessed case and
    /// a traced one, and a flag on the routine would let the first borrow the second's
    /// credibility. [`IoctlMap::code_proved`] is every case together.
    pub proved: bool,
    /// Whether the block this code reaches **handles** it, as far as the code says.
    ///
    /// A compare and a branch say where control goes when a code matches; they do not say the
    /// driver accepts it. `cmp code,N` / `je invalid_request` is the same shape as `je handler`,
    /// and a list reporting both as accepted sends a reader to test a code the driver refuses.
    /// `false` for a block that sets an NTSTATUS error and returns, `true` for one that reaches a
    /// routine, and **absent** where neither is visible, which is an ordinary outcome and the
    /// reason this is not a boolean.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted: Option<bool>,
    /// Where the code is recognised — the compare, or the indirect jump whose table holds it.
    pub at: CodeLocation,
    /// The length checks found in the case block, including the ones that are not sizes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<LengthCheck>,
}

/// One resolved jump table, as evidence for the cases it produced.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JumpTable {
    /// The indirect jump it feeds.
    pub at: CodeLocation,
    /// Where the table is.
    pub table: String,
    /// How many entries the bounds check admits.
    pub entries: usize,
    /// How many were read and turned into cases.
    pub followed: usize,
}

/// What control codes a driver's dispatch routine accepts.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IoctlMap {
    /// Every image the locations below name, with the identity they are joined in. The same split
    /// [`Reachability`] makes, and for the same reason: a map names one image dozens of times.
    pub images: Vec<ImageRef>,
    /// The dispatch routine the map is about, after the debugger resolved what was asked for.
    pub dispatch: CodeLocation,
    /// Set when that routine is in a **framework's** image rather than in a driver.
    ///
    /// The map below is then true of code every framework driver on the target shares, and is about
    /// no one driver — most of all, an empty `cases` there is not a driver that accepts no control
    /// codes. That is the reading `FOLLOWUPS.md` item 108 is about, and it arrives by following a
    /// `MajorFunction` entry that pointed at the framework.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<DriverFramework>,
    /// Whether the control code was traced from the IRP (`[[Irp+0xb8]+0x18]`) rather than taken
    /// from the bare `+0x18` displacement.
    ///
    /// **What an empty `cases` means turns on this.** True, it says the routine reads the control
    /// code and this pass could follow no comparison of it. False, it may equally mean the routine
    /// never read a control code and the compares below are about some other structure — a
    /// displacement is not a type.
    pub code_proved: bool,
    /// The codes recognised, in the order the routine recognises them. **A case per site**: a
    /// driver that compares one code in two places is two records, because they are two places to
    /// go and look.
    pub cases: Vec<IoctlCase>,
    /// How many were found, exact however many are listed.
    pub case_count: usize,
    /// The jump tables that were followed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<JumpTable>,
    /// Indirect **jumps** that were not followed: a switch whose table could not be resolved.
    ///
    /// A call through a pointer is not here, and deliberately: a driver reaches its imports that
    /// way, so every dispatch routine is full of them and none of them decides on a control code.
    /// What this lists is the places control could have gone somewhere this walk could not
    /// follow.
    ///
    /// This is what stops a short list reading as a complete one. Every entry is a place a code
    /// could be recognised and was not, so a map with entries here is a lower bound on what the
    /// driver accepts rather than the set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<CodeLocation>,
    /// Where the control code stopped being followable.
    ///
    /// An instruction carried it into something the walk does not model -- arithmetic
    /// against a register nobody watched, a multiply -- and a branch read the flags it
    /// wrote, so the test after it is about the code and could not be attributed to one.
    ///
    /// **The second way this list is a lower bound**, and the one that used to be invisible.
    /// A driver stepping its chain with `sub ecx,eax` had the walk follow the first code and
    /// lose the rest: HEVD reported 4 of the 28 its own header defines, with
    /// [`Self::unresolved`] empty and nothing else set, which reads as the whole set.
    ///
    /// Separate from `unresolved` because the remedies are: that one is a transfer whose
    /// destination is not a constant, this one is arithmetic this pass cannot represent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untracked: Vec<CodeLocation>,
    /// Why the walk stopped early, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    /// How many of `case_count` tested a value that was **not** traced to the IRP.
    ///
    /// Exact past the cap, as the count is. A figure taken from the cases that were kept reads
    /// `0 of 4096` under a `code_proved: false` that fired because the one the cap dropped was the
    /// unproved one, which is a result contradicting itself.
    #[serde(default, skip_serializing_if = "usize_is_zero")]
    pub unproved: usize,
    /// True when a bound ended a list early — the cases, or one table's entries.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cap_hit: bool,
    /// True when the walk ran out of sweeps before what each block knows stopped changing.
    ///
    /// A block's facts start as whatever the first path into it left and are narrowed by every
    /// path after, so a budget that runs out leaves beliefs a later edge would have taken away.
    /// Everything resting on one is **discarded** rather than reported — every jump table, and
    /// every code traced to the IRP — because a fabricated case is worse than a missing one:
    /// nothing about it says it is fabricated.
    ///
    /// What is left is what a block says on its own, which is a compare against a bare `+0x18`
    /// displacement: those are still listed, and every one of them is `proved: false`. So an empty
    /// `cases` beside this means the routine compares nothing this could read at all, and a
    /// non-empty one means these are the compares, unproved, with whatever a table would have
    /// added missing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsettled: bool,
    /// How many instructions in the routine could **not** be read or decoded.
    ///
    /// Each is a place a compare or a dispatch jump may be, so any of these makes the map
    /// incomplete in a way no other field says: nothing stopped, no bound was hit, nothing was
    /// left unresolved, and there was simply nothing there to read. The remedy is an image the
    /// session can reach rather than a longer clock.
    #[serde(default, skip_serializing_if = "usize_is_zero")]
    pub blind: usize,
}

impl IoctlMap {
    /// Why this map is short of the routine, or `None` where it is the whole of it.
    ///
    /// **Beside the fields rather than at the caller**, because the caller had to list which of
    /// them mean "incomplete" and the list went stale: `driver_surface` named `stopped`, `cap_hit`
    /// and `unsettled`, and [`Self::blind`] -- documented one field below them as making the map
    /// "incomplete in a way no other field says" -- was not in it, so a routine with instructions
    /// that could not be decoded reported a *complete* section for as long as that field existed.
    ///
    /// **Destructured exhaustively so that adding a field is a compile error right here**, which
    /// is the only arrangement that asks the question where it is answered. A count of the fields
    /// would do it too, and would be one more number to keep in step -- the shape that produced
    /// the miss in the first place.
    ///
    /// [`Self::unproved`] is the one field that looks like it belongs and does not: those cases
    /// **were** read and are reported, each carrying its own `proved: false`. Weaker evidence
    /// about what is here is not the same fact as something missing, and [`SectionStatus::Partial`]
    /// is about the second.
    ///
    /// [`Self::framework`] is the second such field, and for a sharper version of the same reason.
    /// A map rooted in a framework image ran to completion and is **exact** about the routine it was
    /// asked about; what is wrong is which routine that is, and no amount of a longer clock or a
    /// wider cap changes it. Calling it partial would send a reader to re-run the identical call.
    pub fn shortfall(&self) -> Option<&'static str> {
        let Self {
            images: _,
            dispatch: _,
            framework: _,
            code_proved: _,
            cases: _,
            case_count: _,
            tables: _,
            unproved: _,
            unresolved,
            untracked,
            stopped,
            cap_hit,
            unsettled,
            blind,
        } = self;
        let short = stopped.is_some()
            || *cap_hit
            || *unsettled
            || *blind > 0
            || !unresolved.is_empty()
            || !untracked.is_empty();
        short.then_some(
            "the map did not run to completion, so its cases are a lower bound rather than the \
             set this routine accepts. Its own `stopped`, `cap_hit`, `unsettled`, `blind` and \
             `unresolved` and `untracked` fields say which, and what each one costs the answer.",
        )
    }
}

fn usize_is_zero(value: &usize) -> bool {
    *value == 0
}

/// One sensitive API a driver imports, and where its code reaches it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImportedSink {
    /// The library as the image spells it — `ntoskrnl.exe`.
    pub library: String,
    pub name: String,
    /// Why it is on the list: `buffer_copy`, `allocation`, `physical_memory` and the rest. The
    /// category is the half a reader acts on, and the half that makes two drivers comparable
    /// without knowing either API.
    pub kind: String,
    /// The import address table slots calls go through — the coordinates a call site is matched
    /// by, and the reason this works on a driver with no symbols at all.
    ///
    /// **Almost always one.** A linker emits an import once per library, so more than one here
    /// means the import table repeats a name, which a crafted image can do and a real one does
    /// not. Bounded, with [`Self::slot_count`] exact beside it.
    pub slots: Vec<String>,
    /// How many slots carry this name in this library, exact however many are listed.
    pub slot_count: usize,
    /// Where the scanned code transfers control through that slot, as `module`+`rva` locations —
    /// a **sample** rather than the whole list when [`Self::call_site_count`] is larger.
    ///
    /// **Empty is not "never called".** A call through a pointer the driver stored earlier leaves
    /// nothing here, and neither does a call in code this scan did not reach — see
    /// [`DriverHazards::scanned`] for what it did.
    pub call_sites: Vec<CodeLocation>,
    /// How many call sites the scan found, exact however many are listed above. The count is the
    /// fact and the list is bounded, the same split `modules` makes between `matched` and rows.
    pub call_site_count: usize,
}

/// One site whose decoded control flow names the address that was asked about.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct XrefSite {
    /// Where the referencing instruction is — not the address asked about.
    pub at: CodeLocation,
    /// `call`, `jump` or `branch`. A `call` expects to be returned to, a `jump` is unconditional
    /// and usually a tail call, and a `branch` reaches the target or falls through — which is the
    /// distinction between an address that is a routine and one that is a label inside another.
    pub kind: String,
    /// The mnemonic, for a reader who wants to know which branch it was.
    pub mnemonic: String,
    /// The section the site is in. **A reference from a discardable section is dead code at run
    /// time** — a driver's `INIT` is freed once it has run — and an address alone cannot say so.
    pub section: String,
}

/// Every site in one image whose control flow reaches one address.
///
/// The reverse of the question `reachable_from_dispatch` answers, and about an **internal**
/// address rather than an import, which is the one `driver_hazards` cannot be asked.
///
/// **Four ways a real caller is not in `sites`**, none of them exotic, and an empty list is
/// evidence about the scan rather than about the target:
///
/// - **An indirect transfer is not matched.** `call rax` carries no destination to compare, so a
///   callback reached through a stored pointer is invisible — for driver work the common case.
/// - **A pointer in data is not a reference.** A dispatch table or a `MajorFunction` slot *stores*
///   the address and never branches to it, so no executable section names it.
/// - **Only this image was read.** A caller in another module is not found.
/// - **And code that did not decode says nothing**: `unreadable`, `stopped` and `cap_hit` are what
///   qualify a short answer.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Xrefs {
    /// The module scanned, and where it was loaded.
    pub module: String,
    pub base: String,
    /// The address asked about, with its module and RVA — the coordinate that survives a reboot.
    pub target: CodeLocation,
    /// The sites found, in address order, bounded like every list here with an exact count beside
    /// it.
    pub sites: Vec<XrefSite>,
    /// How many sites were found, exact however many are listed.
    pub site_count: usize,
    /// How many of each kind were found, each exact however many of that kind are listed.
    ///
    /// **Not derivable from a capped `sites`**, which is why they are separate fields: the list is
    /// in address order, so a target reached by four thousand branches and two calls lists
    /// branches alone — and *is it called at all* is the question a reader arrived with. These
    /// three answer it whatever the cap did, and they sum to [`Self::site_count`].
    pub calls: usize,
    pub jumps: usize,
    pub branches: usize,
    /// What was decoded, one entry per **contiguous** run. A section with a hole in it appears
    /// twice, which is what lets a reader see where the hole was.
    pub scanned: Vec<ScannedRange>,
    /// Executable ranges that were **not** decoded and therefore say nothing. This is what
    /// qualifies an empty `sites`: without it, a dump missing one page reports an address nothing
    /// calls and nothing says a page was missing.
    pub unreadable: Vec<ScannedRange>,
    /// Why the scan stopped early, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    /// True when the scan's own byte cap stopped it rather than the code running out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cap_hit: bool,
}

/// One privileged instruction, and what it reaches.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PrivilegedInstruction {
    pub at: CodeLocation,
    /// `port_io`, `model_specific_register`, `control_register`, `descriptor_table`,
    /// `interrupt_flag`, `cache_or_tlb`, `virtualization`, or `other` for a privileged instruction
    /// no family names. Both whether an instruction is here and which family it is are the
    /// decoder's answer, except that x86's `sgdt`, `sidt`, `sldt` and `str` need no privilege and
    /// are listed as `descriptor_table` anyway.
    pub kind: String,
    /// The mnemonic, for a reader who wants to know which of the family it was.
    pub mnemonic: String,
    /// What the image's own unwind table says about this address: `in_function`,
    /// `no_unwind_entry`, or `unverified` where there was no table to ask.
    ///
    /// **An executable section is not all instructions**, and a linear decode spells a jump table,
    /// a string literal or `TraceLogging` metadata as whatever those bytes happen to say — four of
    /// x86's one-byte port-I/O opcodes are ASCII letters. The `RUNTIME_FUNCTION` records the x64
    /// and ARM64 ABIs oblige a compiler to emit are what tells the two apart with no symbols, so
    /// this is the field that says whether a finding is in code the compiler generated.
    /// `no_unwind_entry` is a **qualification and not a verdict**: code nobody emitted an unwind
    /// record for lands there too -- measured, ARM64 `nt`'s hand-written `HalpStartupStub` does --
    /// and `crate::hazards::Standing` has the three readings.
    ///
    /// **Omitted when it is `in_function`**, which is the expected answer for real code: a thousand
    /// repetitions of the uninteresting value is what a reader pays for and skips. An absent field
    /// is `in_function`.
    #[serde(default = "in_function", skip_serializing_if = "is_in_function")]
    pub standing: String,
}

/// The `standing` an absent [`PrivilegedInstruction::standing`] means.
///
/// Read off `Standing`'s own `#[default]` rather than naming a variant here, so that which value
/// the wire omits is stated in one place -- the enum -- and these two cannot drift from it or from
/// each other.
fn in_function() -> String {
    crate::hazards::Standing::default().name().to_string()
}

/// Whether a `standing` is the one the wire leaves out.
fn is_in_function(standing: &str) -> bool {
    standing == crate::hazards::Standing::default().name()
}

/// One executable range a scan covered.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ScannedRange {
    pub section: String,
    pub start: String,
    /// Bytes decoded. Less than the section's virtual size means the scan stopped inside it, and
    /// [`DriverHazards::stopped`] or [`DriverHazards::cap_hit`] says which.
    pub bytes: u64,
}

/// Which driver framework a driver was written against, where something said so.
///
/// **Present only when a tell fired, and absent is not a negative.** Nothing here reports "this is
/// not a framework driver": an image whose import names could not be read answers the same as a WDM
/// driver, and a tool claiming the second from the first would be wrong about exactly the drivers
/// whose import tables are unreadable. `crate::framework::client_of` says what the tells are.
///
/// What it is for is the answer *above* it. The driver tools that read
/// `_DRIVER_OBJECT::MajorFunction` expect its entries to be the driver's own routines; a framework
/// client's are ordinarily the *framework's*, and without this field an answer that correctly reads
/// 28 identical pointers looks like a driver that dispatches nothing.
///
/// **Ordinarily, and only [`FrameworkTell::DispatchTable`] says it happened here.** A client passing
/// `WdfDriverInitNoDispatchOverride` keeps a dispatch table of its own, so a report carrying
/// `bind_import` alone says this driver is a framework client and says nothing about its table --
/// [`Self::note`] is written from the tells for that reason, and is the field to read rather than
/// this sentence.
///
/// (This doc comment reaches developers, not clients: `output_schemas_carry_constraints_not_prose`
/// asserts on the wire that no `description` prose survives into a served output schema. Said
/// because review read it as client-facing, which it would be in most servers.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DriverFramework {
    /// Which framework, as `kmdf` or `umdf`.
    pub framework: String,
    /// What said so. **A list because the tells are independent**: one is a fact about the image
    /// and answers with no debuggee, the other is a fact about the driver object and answers only
    /// where one was read. Neither implies the other — see `crate::framework` for the measured
    /// reason, which is a configuration flag that keeps a framework client's own dispatch table.
    pub tells: Vec<FrameworkTell>,
    /// The framework image the `MajorFunction` entries were found in, where the table was read.
    ///
    /// Named rather than implied, because the recognition is by module **name** and a name is not
    /// an identity: this is the module that matched, for a reader to check against `images`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_image: Option<String>,
    /// What it means for the answer this is attached to.
    ///
    /// **A field rather than something the renderer adds**, because a structured-aware client is
    /// served `structuredContent` *instead of* the text — so a qualification only the renderer
    /// writes is one those clients never see.
    pub note: String,
}

/// Framework recognition plus the live per-device evidence only `driver_surface` can read.
///
/// A separate shape is a wire-surface boundary, not duplication: `driver_hazards`, `ioctl_map` and
/// `reachable_from_dispatch` can recognise a framework without a live driver object, so advertising
/// callback fields in their schemas would promise values those tools cannot produce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DriverSurfaceFramework {
    #[serde(flatten)]
    pub recognition: DriverFramework,
    /// The exact framework runtime build used for callback recovery, where one was established.
    ///
    /// A framework name is not a layout identity. KMDF ships independently of the OS build, so
    /// callback offsets are selected from this image identity and never from the kernel version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<FrameworkRuntime>,
    /// Registered callback candidates recovered from measured framework state.
    ///
    /// An `unavailable` value preserves framework recognition while refusing an unmeasured layout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callbacks: Option<FrameworkCallbackRecovery>,
}

impl From<DriverFramework> for DriverSurfaceFramework {
    fn from(recognition: DriverFramework) -> Self {
        Self {
            recognition,
            runtime: None,
            callbacks: None,
        }
    }
}

/// The exact framework image a versioned decoder accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameworkRuntime {
    /// The module name used to qualify symbols (`Wdf01000`).
    pub image: String,
    /// The framework file/product version measured for this exact image identity.
    pub version: String,
    /// PE `Machine`; callback layouts are admitted per architecture as well as per build.
    pub machine: u32,
    /// PE checksum from the live module table, part of the exact layout selector.
    pub checksum: u32,
    /// The PE identity used by the layout guard, plus PDB provenance where symbols supplied it.
    pub identity: ImageIdentity,
}

/// Candidate client callbacks read from a framework driver's per-device state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameworkCallbackRecovery {
    pub status: SectionStatus,
    /// What was read, or why recovery was refused or incomplete.
    pub note: String,
    /// One row per WDM device object from the driver's chain.
    pub devices: Vec<FrameworkDeviceCallbacks>,
    /// Non-null registered methods across all device, file-object and queue records.
    pub callback_count: usize,
    /// A measured list bound was reached before a framework list ended.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cap_hit: bool,
    /// The call stopped while framework state was being read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
}

/// Framework state associated with one WDM `_DEVICE_OBJECT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameworkDeviceCallbacks {
    /// The `_DEVICE_OBJECT` reported by the ordinary device-chain section.
    pub device: String,
    /// The internal `FxDevice` accepted by the measured layout, where it could be validated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework_device: Option<String>,
    /// Device-level callbacks stored outside a file-object or queue record.
    pub callbacks: Vec<FrameworkCallback>,
    pub file_objects: Vec<FrameworkFileObjectCallbacks>,
    pub queues: Vec<FrameworkQueueCallbacks>,
    /// Target reads or invariants that failed for this device. Other devices still answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<String>,
}

/// One file-object configuration record and its registered methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameworkFileObjectCallbacks {
    pub address: String,
    pub callbacks: Vec<FrameworkCallback>,
}

/// One KMDF I/O queue and the methods registered on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameworkQueueCallbacks {
    /// The internal `FxIoQueue` address, which distinguishes queues on the same device.
    pub address: String,
    /// KMDF's dispatch mode (`sequential`, `parallel`, `manual`, or the measured numeric value).
    pub dispatch: String,
    pub callbacks: Vec<FrameworkCallback>,
}

/// One non-null method read from a measured framework callback slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameworkCallback {
    pub role: FrameworkCallbackRole,
    /// The method's live address and module+RVA. The module is what the target says; a class
    /// extension may own a queue callback registered for another client driver.
    pub location: CodeLocation,
}

/// The callback slot a framework method was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FrameworkCallbackRole {
    IoInCallerContext,
    FileCreate,
    CxFileCreate,
    FileCleanup,
    FileClose,
    IoDefault,
    IoStop,
    IoResume,
    IoRead,
    IoWrite,
    IoDeviceControl,
    IoInternalDeviceControl,
    IoCanceledOnQueue,
}

/// How a [`DriverFramework`] was recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FrameworkTell {
    /// The image imports the framework's bind routine — `WdfVersionBind` from `WdfLdr.sys`. A fact
    /// about the image, so it answers against a dump, a live target or a bare PE image.
    BindImport,
    /// Every `MajorFunction` entry read is in the framework's own image. A fact about the driver
    /// object, so it answers only where one was read — and it is the reading a caller looking at a
    /// table of identical pointers needs.
    DispatchTable,
    /// The routine this answer is about is **itself** in the framework's image, rather than in a
    /// driver that binds to it. The answer is then about framework code: true of it, and not an
    /// answer about any one driver.
    FrameworkImage,
}

/// What a driver's image says it can do.
///
/// Read off the image rather than off its behaviour, and **evidence rather than a verdict**. Three
/// things a caller has to hold on to, each of which is a way to reach a wrong conclusion from a
/// right answer:
///
/// - **An import is not a call**, and a call site is not a reachable one. Ask
///   `reachable_from_dispatch` whether a particular one can be reached from the dispatch routine.
/// - **An absent import excludes nothing.** A driver can resolve an export at run time and leave
///   no import-table entry, so this is evidence of what a driver *holds*, never of what it cannot
///   do.
/// - **The list is a judgement**, which is why [`Self::sink_list_version`] is here: a result
///   quoted later can be checked against the list that produced it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DriverHazards {
    /// The module scanned, and where it was loaded.
    pub module: String,
    pub base: String,
    /// Which framework this image was written against, where its imports said so.
    ///
    /// Free here and nowhere else: the tell is an import, and the import table is already read to
    /// build [`Self::sinks`]. It is carried because a reader of a *driver's* hazards is usually on
    /// their way to its dispatch routine, and for a framework driver that is not in this image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<DriverFramework>,
    /// The version of the curated sink list this scan used.
    pub sink_list_version: String,
    /// The sensitive imports the driver holds, in **library and name order**.
    ///
    /// It was slot order while a sink was one slot. Grouping repeated imports made the key the
    /// library and the name, which changed what the order is — a stable one either way, and this
    /// says which, because an order stated and not kept is worse than one nobody promised.
    pub sinks: Vec<ImportedSink>,
    /// The privileged instructions found, in address order, and bounded like the call sites above.
    ///
    /// **Two budgets on one list**, so that the findings an unwind entry covers and the ones it
    /// does not cannot push each other out of it. Each row's `standing` says which it is; see
    /// [`Self::uncovered_privileged`].
    pub privileged: Vec<PrivilegedInstruction>,
    /// How many were found, exact however many are listed. The **sum** of the three counts below,
    /// which is the same arithmetic [`Xrefs::site_count`] has with its three kinds.
    pub privileged_count: usize,
    /// How many are in a region the image's own unwind table covers, exact however many are
    /// listed: the findings that are in code the compiler generated.
    pub in_function_privileged: usize,
    /// How many are in bytes **no unwind entry covers**, exact however many are listed.
    ///
    /// The number that says how much of [`Self::privileged_count`] a linear decode read off data.
    /// An executable section carries jump tables, string literals and `TraceLogging` metadata
    /// beside its code, and a sweep decoding from a section's first byte to its last reports what
    /// those bytes happen to spell — on one sample kernel dump, a fifth of every finding and half
    /// of the ones it listed, with two modules supplying almost all of it.
    ///
    /// **Zero does not mean the question was asked**; [`Self::unverified_privileged`] is where an
    /// unasked one is counted, and the two must be read together.
    pub uncovered_privileged: usize,
    /// How many the unwind table could not be asked about at all, exact however many are listed.
    ///
    /// Neither placed in a function nor outside one: an x86 image has no unwind table, so every
    /// finding in one is here, and so is a finding whose query failed on a target that answered
    /// for the rest. **Counted apart from [`Self::in_function_privileged`]** — folded in, an
    /// unanswered question was reported as the answer *this is code*, which is the shape this
    /// result must never take.
    pub unverified_privileged: usize,
    /// What was decoded, one entry per **contiguous** run. A section with a hole in it appears
    /// twice, which is what lets a reader see where the hole was.
    pub scanned: Vec<ScannedRange>,
    /// Executable ranges that were **not** decoded and therefore say nothing: bytes that would not
    /// read, and any part of a section whose declared span ran past the image.
    ///
    /// Separate from [`Self::stopped`] and [`Self::cap_hit`] because it is a different fact with a
    /// different remedy — the scan ran to the end and part of the code was simply not there. It is
    /// also what qualifies an empty `privileged` or a short `sinks`: without it, a dump missing one
    /// page reports a driver with no privileged instructions and nothing says a page was missing.
    pub unreadable: Vec<ScannedRange>,
    /// Imports that are **not** on the list, counted rather than listed. The number is what says
    /// whether a short `sinks` means a small driver or a narrow list. Every one of them was
    /// **asked**; see [`Self::ordinal_imports`] for the ones that could not be.
    pub other_imports: usize,
    /// Imports named by **ordinal**, which a name-keyed list cannot be asked about.
    ///
    /// This image carries the ordinal and no name for it, and the *exporting* image need not
    /// associate one with that ordinal either -- an export declared `NONAME` is in no export-name
    /// table, so for those a name exists nowhere rather than elsewhere. Counted apart
    /// from [`Self::other_imports`], because folded in they read as imports that were checked
    /// against the list and are not on it -- so a driver importing a sensitive export by ordinal
    /// answered as holding none, which is the one shape this result must not take. Like
    /// [`Self::unnamed_libraries`] it makes `sinks` a lower bound, and [`Self::shortfall`] says
    /// so.
    pub ordinal_imports: usize,
    /// Libraries whose imports could not be named at all: bound imports, whose names live only in
    /// the table this deliberately never reads.
    pub unnamed_libraries: Vec<String>,
    /// Where the imports in [`Self::sinks`] were named from: the import directory, or -- where the
    /// loader had freed that -- the import address table.
    pub imports_named_from: ImportsNamedFrom,
    /// Why the scan stopped early, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
    /// True when the scan's own byte cap stopped it rather than the code running out. A partial
    /// answer either way, and this says the remedy is a narrower question rather than more time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cap_hit: bool,
}

/// Where a hazard scan's imports were named from.
///
/// **A value, because the two sources answer differently.** The import directory names an import
/// as the image spells it. A driver may link that directory into a **discardable** section -- HEVD's
/// ARM64 build puts it in `INIT` -- which the loader frees once the driver has started, so on a live
/// target there is nothing left to name imports from there. The import address table is kept: the
/// driver's own calls go through it, and each slot holds the address its import was bound to. So
/// an import is named from that address instead, by the **export table** of the module it is in --
/// its own library name and the export at that address -- and not by a symbol lookup, whose name at
/// an exported address need not be the export's (measured: `__C_specific_handler` is bound to an
/// address the engine names `nt!_C_specific_handler`). Where several names share the address, the
/// one on the sink list is taken where there is one: they are one function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "from", rename_all = "snake_case")]
pub enum ImportsNamedFrom {
    /// The import directory: the ordinary case.
    ImportDirectory,
    /// The import address table, because the import directory is in `discarded_section`, which the
    /// loader had freed.
    ImportAddressTable {
        discarded_section: String,
        /// Slots bound to an address no module exports -- no module there, its exports would not
        /// read, or an address it does not export. Each is an import this could not name, so a
        /// non-zero count makes `sinks` a lower bound, as `unnamed_libraries` does.
        unnamed_slots: usize,
    },
}

/// What `pool_trace` armed: one driver's pool-allocator call sites, each with a breakpoint on the
/// call and one after it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PoolTraceArmed {
    /// The driver traced, and where it is loaded.
    pub module: String,
    pub base: String,
    /// Every call site armed, one per call to a pool allocator in code that could be read.
    pub sites: Vec<TraceSite>,
    /// How many allocations the trace records before it stops the target.
    pub limit: usize,
    /// Whether this replaced a trace the session already had, which is disarmed first.
    pub replaced: bool,
    /// Bytes of the driver's code that could not be read, so any call site in them was neither
    /// found nor armed. On a live kernel that is pageable code not resident -- the driver running
    /// brings it in, and arming again then finds what it holds.
    pub unread_bytes: u64,
    /// Calls to a pool allocator the scan found and this did not arm: past the scan's cap on the
    /// call sites it lists, or not decoding again as a call or a jump. Their allocations are not
    /// recorded.
    pub unarmed_call_sites: usize,
    /// Where the driver's imports were named from, as in `driver_hazards`.
    pub imports_named_from: ImportsNamedFrom,
}

/// One armed call site.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TraceSite {
    /// The pool allocator the call reaches, as the driver imports it.
    pub allocator: String,
    pub call_site: CodeLocation,
    /// False for a site that **jumps** to the allocator: it never returns there, so it is traced
    /// at the call alone and its allocations carry no address.
    pub returns: bool,
}

/// What a pool trace has recorded so far.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PoolTrace {
    /// The driver traced.
    pub module: String,
    /// Whether the trace is still armed after this call.
    pub armed: bool,
    /// The allocations, in the order they completed.
    pub allocations: Vec<TracedAllocation>,
    /// How many allocations the trace records before it stops the target.
    pub limit: usize,
    /// Whether the limit was reached. The allocation that reached it stopped the target; later
    /// ones were let through and counted in `dropped`.
    pub full: bool,
    /// Allocations made after the trace filled, counted rather than recorded.
    pub dropped: u64,
    /// Calls seen made and not yet seen return: allocations in flight when the target stopped.
    pub pending: usize,
    /// Calls given up on while waiting for their return, so not recorded: the oldest, past a bound
    /// on how many the trace holds -- a call whose return breakpoint is gone, or that an exception
    /// unwound past, never returns to it -- or ones at a site where a hit could not say which
    /// thread it was on.
    pub unpaired_calls: u64,
    /// Hits whose arguments or result could not be read -- registers, or on x86 the stack at the
    /// call -- counted rather than recorded.
    pub unreadable_hits: u64,
    /// Breakpoints this trace set that the session no longer holds -- removed by something else,
    /// such as clearing every breakpoint -- so the sites they were on have recorded nothing since.
    pub missing_breakpoints: usize,
}

/// One allocation a pool trace saw made.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TracedAllocation {
    /// The order the call was made in, from zero, across the trace.
    pub sequence: u64,
    pub allocator: String,
    pub call_site: CodeLocation,
    /// The thread that made it: on a kernel, its `KTHREAD`.
    pub thread: String,
    /// The bytes asked for.
    pub size: u64,
    /// The tag as the debugger prints it, where the allocator takes one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// The same tag as its four bytes in memory order: what `pool_find_tag` takes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_tag: Option<String>,
    /// `POOL_FLAGS`, for `ExAllocatePool2` and `ExAllocatePool3`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_flags: Option<String>,
    /// `POOL_TYPE`, for the older allocators.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_type: Option<u32>,
    /// What the allocator returned -- the address `pool_chunk` places. Absent for a site traced
    /// at the call alone; zero where the allocation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// What `sk_call_trace` armed in an ordinary live-kernel worker.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkCallTraceArmed {
    pub schema: String,
    /// Worker-side QPC sample taken while producing this arm acknowledgement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_qpc: Option<HostQpcSample>,
    /// Unique within this worker process and copied into later reads.
    pub trace_id: String,
    /// Optional workload label supplied by the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The exact resolved entry, as a boot-local address and persistent module-relative
    /// coordinate.
    pub entry: CodeLocation,
    /// The exact image identity behind `entry`, including its PDB identity when available.
    pub images: Vec<ImageRef>,
    /// Exact validated entry prefix through the instructions that consume the four arguments.
    pub entry_bytes: String,
    pub machine: String,
    pub source_vtl: u8,
    pub argument_block_bytes: usize,
    pub limit: usize,
    pub replaced: bool,
    /// Correlation identities an ordinary KD target does not expose through this operation.
    pub identity_gaps: Vec<String>,
}

/// A bounded snapshot of the VTL0 calls retained so far.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkCallTrace {
    pub schema: String,
    /// Worker-side QPC sample taken while producing this read snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_qpc: Option<HostQpcSample>,
    pub trace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub entry: CodeLocation,
    pub images: Vec<ImageRef>,
    pub entry_bytes: String,
    pub machine: String,
    pub source_vtl: u8,
    pub calls: Vec<TracedSkCall>,
    pub limit: usize,
    pub full: bool,
    pub dropped: u64,
    pub unreadable_hits: u64,
    pub missing_breakpoint: bool,
    pub armed: bool,
    pub identity_gaps: Vec<String>,
}

/// One entry to `nt!VslpEnterIumSecureMode` on x64.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TracedSkCall {
    pub sequence: u64,
    /// High-resolution host-wide sample taken at the breakpoint hit. Optional only so records
    /// written before M7 remain readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_qpc: Option<HostQpcSample>,
    /// Host uptime at the hit, in microseconds. Unlike `host_elapsed_us`, this is comparable
    /// across worker processes on the same host and boot.
    pub host_monotonic_us: u64,
    /// Monotonic host time since the trace was armed.
    pub host_elapsed_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_rip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_pointer: Option<String>,
    /// Low byte of RCX at entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transition_kind: Option<u8>,
    /// Low word of RDX at entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<u16>,
    /// Low dword of R8 at entry. Its service-specific meaning is deliberately not guessed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_context: Option<u32>,
    /// R9 at entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument_block_pointer: Option<String>,
    /// The bounded raw block read from R9, in memory order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument_block: Option<String>,
    /// The return address on the entry stack, attributed to the exact image where possible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller: Option<CodeLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_displacement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    /// The kernel thread object, not a debugger thread index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor: Option<u32>,
    pub provenance: SkCallProvenance,
}

/// Where the fields of one secure-call event came from.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkCallProvenance {
    pub measured: Vec<String>,
    pub symbol_derived: Vec<String>,
    pub inferred: Vec<String>,
    /// Stable field names, retained instead of silently omitting failed reads.
    pub read_failures: Vec<String>,
}

/// What `hv_transition_trace` armed in a separate hypervisor KD worker.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HvTransitionTraceArmed {
    pub schema: String,
    /// Worker-side QPC sample taken while producing this arm acknowledgement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_qpc: Option<HostQpcSample>,
    pub trace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub call_site: CodeLocation,
    pub return_site: CodeLocation,
    pub images: Vec<ImageRef>,
    /// PE checksum from the live module table, part of the admitted exact-build guard.
    pub image_checksum: String,
    /// Exact prefixes of both measured handlers, in memory order.
    pub call_guard: String,
    pub return_guard: String,
    pub machine: String,
    /// DbgEng-owned code breakpoints. The engine restores their original bytes when removed.
    pub software_breakpoints: usize,
    pub limit: usize,
    pub replaced: bool,
    /// VMCS field encodings paired with each reported VMCS physical coordinate. The raw VMCS
    /// representation is architectural implementation state and is deliberately not decoded.
    pub guest_rip_field: String,
    pub guest_cr3_field: String,
    pub identity_gaps: Vec<String>,
}

/// A bounded snapshot of authoritative VTL selections retained by a hypervisor session.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HvTransitionTrace {
    pub schema: String,
    /// Worker-side QPC sample taken while producing this read snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_qpc: Option<HostQpcSample>,
    pub trace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub call_site: CodeLocation,
    pub return_site: CodeLocation,
    pub images: Vec<ImageRef>,
    pub image_checksum: String,
    pub call_guard: String,
    pub return_guard: String,
    pub machine: String,
    pub transitions: Vec<HvTransition>,
    pub limit: usize,
    pub full: bool,
    pub dropped: u64,
    pub unreadable_hits: u64,
    pub missing_breakpoints: usize,
    pub armed: bool,
    pub guest_rip_field: String,
    pub guest_cr3_field: String,
    pub identity_gaps: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HvTransitionKind {
    VtlCall,
    VtlReturn,
}

/// Coordinates of one VTL's saved VMCS. Consumers use the named VMCS field encodings from the
/// trace envelope; no VTL0 register is substituted for a value held here.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HvVmcsCoordinate {
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_address: Option<String>,
    /// Whether an architectural debugger API supplied guest RIP/CR3 values for this state.
    /// Older M5 records omit this field and are not complete M7 inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<HvGuestStateAvailability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum HvGuestStateAvailability {
    /// The exact VMCS field encodings and physical coordinate remain available, but no supported
    /// architectural debugger API exposed their values. Raw VMCS memory is never parsed.
    CoordinateOnly { reason: String },
    /// Values returned by a supported architectural debugger API, with the fields it read.
    ArchitecturalApi {
        api: String,
        guest_rip: HvGuestStateValue,
        guest_cr3: HvGuestStateValue,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HvGuestStateValue {
    pub field: String,
    pub value: String,
}

/// One selected hypervisor VTL transition.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HvTransition {
    pub sequence: u64,
    /// High-resolution host-wide sample taken at the breakpoint hit. Optional only so records
    /// written before M7 remain readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_qpc: Option<HostQpcSample>,
    /// Host uptime at the hit, in microseconds, comparable to the ordinary-kernel M4 trace.
    pub host_monotonic_us: u64,
    pub host_elapsed_us: u64,
    pub kind: HvTransitionKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_rip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_pointer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vp_index: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_vtl: Option<u8>,
    /// Selected by the hypervisor handler, never calculated as source +/- 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_vtl: Option<u8>,
    /// Hypercall control value: guest RAX for VTL call and the handler's retained R14 for return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fast_return: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_registers: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_vmcs: Option<HvVmcsCoordinate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_vmcs: Option<HvVmcsCoordinate>,
    pub provenance: HvTransitionProvenance,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HvTransitionProvenance {
    pub measured: Vec<String>,
    pub exact_build_derived: Vec<String>,
    /// Interpretations defined by the hypervisor ABI or processor architecture.
    pub architectural: Vec<String>,
    pub inferred: Vec<String>,
    pub read_failures: Vec<String>,
}

/// Which half of a hazard scan came up short, since the two are read from different things.
///
/// **A value rather than a sentence**, because the sentence is the part that was wrong: one shared
/// note said a scan "did not cover the whole image" and qualified `sinks` and `privileged`
/// together, whichever field had actually fallen short. They do not travel together. The sink
/// **set** is built from the import table before any code is decoded, and the code walk only adds
/// each sink's call sites -- so a gap on one side leaves the other side exact, and saying
/// otherwise sends a reader to re-run a scan that already answered their question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortfall {
    /// Imports that could not be named, so the set of `sinks` is a lower bound. The decoded code
    /// is untouched by it.
    Imports,
    /// Code that was not decoded, so `privileged` and each sink's `call_sites` are lower bounds.
    /// Which `sinks` were imported is untouched by it.
    Code,
    /// Both, each for its own reason.
    Both,
}

impl Shortfall {
    /// What to tell a reader: the fields this cause is about, and no others.
    pub fn note(self) -> &'static str {
        match self {
            Self::Imports => {
                "some of this driver's imports could not be named, so `sinks` is a lower bound: \
                 a sensitive import among them is not in this list. Its own `unnamed_libraries`, \
                 `ordinal_imports` and `imports_named_from` fields say which -- a bound import's \
                 names live only in a table this deliberately never reads, an ordinal import's \
                 name lives in the ordinal and no name in this image, the exporting image not \
                 being obliged to associate one with it either, and an address-table slot can be \
                 bound to an address that names no export. The code was decoded in \
                 full, so `privileged` is not qualified by this."
            }
            Self::Code => {
                "part of this driver's code was not decoded; its own `stopped`, `cap_hit` and \
                 `unreadable` fields say which part and why. So `privileged`, and each sink's \
                 `call_sites`, are what was found rather than what is there. Which `sinks` are \
                 imported is read from the import table before any of this, and is not qualified \
                 by it."
            }
            Self::Both => {
                "this scan is short on both sides, and each field says which it is about: \
                 `unnamed_libraries`, `ordinal_imports` and `imports_named_from`'s \
                 `unnamed_slots` make the set of `sinks` a lower bound, \
                 while `stopped`, `cap_hit` and `unreadable` make `privileged` and the sinks' \
                 `call_sites` lower bounds."
            }
        }
    }
}

impl DriverHazards {
    /// Which side of this scan is short of its subject, or `None` where neither is.
    ///
    /// Two halves of one miss. `driver_surface` read [`Self::stopped`] alone, so a scan its byte
    /// cap ended *and* a scan whose pages would not read both reported a complete section --
    /// while this module's own renderer printed INCOMPLETE for each. [`SectionStatus::Ok`] says
    /// everything the section reports was read, and [`Self::unreadable`] is precisely the field
    /// saying some of it was not. Naming every field then turned up
    /// [`Self::unnamed_libraries`] as well, and [`Self::ordinal_imports`] when that count was
    /// split out of [`Self::other_imports`] -- an import the list was never shown is a sink this
    /// answer may be missing, on exactly `unnamed_libraries`' terms.
    ///
    /// And **which** field is short decides what is qualified, which one note could not say: see
    /// [`Shortfall`]. Typed where [`IoctlMap::shortfall`] is prose, because that map is read from
    /// one thing and this scan from two.
    ///
    /// Exhaustively destructured for the reason [`IoctlMap::shortfall`] gives.
    ///
    /// [`Self::framework`] is not one of them: it is read from the same import table as the sinks, so
    /// a scan that answered it at all answered it exactly, and what it says is about the image's
    /// *subject* rather than about how much of the image was read. [`Shortfall::Imports`] is already
    /// what covers an import table this could not finish — including one that would have carried the
    /// framework's tell.
    pub fn shortfall(&self) -> Option<Shortfall> {
        let Self {
            module: _,
            base: _,
            framework: _,
            sink_list_version: _,
            sinks: _,
            privileged: _,
            privileged_count: _,
            // **Not a shortfall.** A finding no unwind entry covers, or one the table could not be
            // asked about, is one this *did* read and qualified on the row; a shortfall is code it
            // did not read at all, and folding the two would send a reader to re-run a scan that
            // answered their question in full.
            in_function_privileged: _,
            uncovered_privileged: _,
            unverified_privileged: _,
            scanned: _,
            other_imports: _,
            ordinal_imports,
            unreadable,
            unnamed_libraries,
            imports_named_from,
            stopped,
            cap_hit,
        } = self;
        // The import walk refuses rather than truncates, so a scan that exists at all has a whole
        // import table behind it -- a clock or a cap can only have cut the **code** short.
        let code = stopped.is_some() || *cap_hit || !unreadable.is_empty();
        // **Three channels, one side.** A bound library's names were never read; an ordinal import
        // has no name here to read; an address-table slot bound to an address that names nothing
        // could not be named either. Each leaves a sensitive import outside `sinks`, so each is the
        // import-side shortfall -- and an ordinal count folded into `other_imports`, as it was,
        // reached this predicate as nothing at all.
        let unnamed_slots = match imports_named_from {
            ImportsNamedFrom::ImportDirectory => 0,
            ImportsNamedFrom::ImportAddressTable { unnamed_slots, .. } => *unnamed_slots,
        };
        let imports = !unnamed_libraries.is_empty() || *ordinal_imports > 0 || unnamed_slots > 0;
        match (imports, code) {
            (false, false) => None,
            (true, false) => Some(Shortfall::Imports),
            (false, true) => Some(Shortfall::Code),
            (true, true) => Some(Shortfall::Both),
        }
    }
}

/// One access control entry, as the bits say and as a person reads it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AccessEntry {
    /// `allow`, `deny`, `audit`, or `other` for a type this does not name.
    pub kind: String,
    /// The raw `AceType` byte, which is what identifies a type `kind` calls `other`.
    pub ace_type: u8,
    /// `AceFlags`, as encoded. Inheritance and audit bits; a device object inherits nothing, so
    /// these are ordinarily zero and a non-zero one is worth seeing.
    pub flags: u8,
    /// The principal's SID in the textual form (`S-1-5-32-544`), when the ACE carries one where
    /// this could find it. An object ACE puts GUIDs before its SID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// The account that SID **is**, for a well-known one: `Everyone`, `SYSTEM`, `Administrators`.
    ///
    /// Absent for a SID that names a local account or a domain principal, which this cannot
    /// resolve from a debugger and does not guess at. [`Self::sid`] is the identity either way --
    /// this is the reading, and a reading is not an identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// True when this entry is **inherit-only**: it exists to be inherited and is not applied
    /// to the object carrying it.
    ///
    /// So it decides nothing about who may open this device, and [`Self::reads`] and
    /// [`Self::writes`] are false whatever the mask holds. [`Self::rights`] still names the mask,
    /// which is what a child would be given.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inherit_only: bool,
    /// True when this entry carries a conditional expression, which the kernel evaluates against
    /// the caller's token before the entry decides anything.
    ///
    /// Implies [`Self::callback`] and is the narrower of the two: a conditional ACE is a callback
    /// ACE whose application data opens with the `artx` signature. This reader does not evaluate
    /// the expression, so `kind: "allow"` with this set means the mask is granted **if** that
    /// expression is true -- a weaker claim than the kind alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub conditional: bool,
    /// True when this entry is a callback ACE, whose application data decides whether it applies.
    ///
    /// Set whenever [`Self::conditional`] is, and also for a callback ACE carrying an
    /// application-defined blob this cannot recognise. Joined to `kind` it says the entry does not
    /// simply apply, without claiming to know what decides it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub callback: bool,
    /// True when this entry's type carries a principal and the bytes that should have held one
    /// did not parse.
    ///
    /// **Different from [`Self::sid`] simply being absent**, which for an `other` entry means the
    /// SID is somewhere this reader does not look. Here the entry grants its mask to somebody and
    /// nobody can say who, which on a descriptor read out of target memory is evidence rather
    /// than a wrinkle.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub principal_unreadable: bool,
    /// The access mask, as encoded.
    pub mask: String,
    /// The rights that mask names, as a **device**'s: `FILE_READ_DATA` rather than the same bit's
    /// meaning on a registry key. An unnamed bit is in `mask` and not here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rights: Vec<String>,
    /// Whether the mask carries `FILE_READ_DATA` and `FILE_WRITE_DATA` -- the two the I/O manager
    /// checks a control code's `RequiredAccess` against.
    ///
    /// Named separately from [`Self::rights`] because this is the join to an IOCTL map: a code
    /// requiring `FILE_WRITE_DATA` cannot be sent through a handle whose ACE grants neither.
    pub reads: bool,
    pub writes: bool,
}

/// An access control list, as much of it as was there.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AccessControlList {
    pub revision: u8,
    /// What the header says it holds. Compare it with the length of [`Self::entries`]: a list
    /// shorter than its own count is one this stopped reading part-way, and the difference is the
    /// part of the gate nobody has seen.
    pub ace_count: usize,
    pub entries: Vec<AccessEntry>,
}

/// A device object's security descriptor, read as fields.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecurityDescriptor {
    /// Where it is, so a reader can go and look at the bytes.
    pub address: String,
    pub revision: u8,
    /// The `Control` word, as encoded.
    pub control: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_account: Option<String>,
    /// Whether a DACL is present at all, from the control bit rather than from whether one was
    /// found.
    ///
    /// **This and an empty [`Self::dacl`] are opposite answers, and the distinction is the whole
    /// of this field.** No DACL (`dacl_present` false) means everyone is granted everything, which
    /// is the most permissive object there is; a DACL present and empty denies everyone.
    pub dacl_present: bool,
    /// Who may open the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dacl: Option<AccessControlList>,
    /// The system ACL, which audits rather than granting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sacl: Option<AccessControlList>,
}

/// One symbolic link that reaches a device.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeviceLink {
    /// The link's own path, which is what a user-mode caller opens: `\GLOBAL??\MountPointManager`
    /// is `\\.\MountPointManager`.
    pub path: String,
    /// What the link points at, verbatim, which is how it was matched to the device.
    pub target: String,
}

/// Whether the search for symbolic links saw the whole directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkSearch {
    /// Every entry was listed **and** every link resolved. An empty list here is a fact: nothing
    /// in the directory reaches this device.
    ///
    /// So this requires [`DeviceSecurity::links_unnamed`] and
    /// [`DeviceSecurity::links_unread`] to be zero as well as the search running to the end. It
    /// used to mean only the second, which made the guarantee above false whenever a single name
    /// was paged out: a caller following the documented rule would have reported a device as
    /// unreachable on the strength of a directory it had not fully read.
    Complete,
    /// The search did not check everything, so the links listed are some of them rather than all.
    ///
    /// **Three ways to get here, and the other fields say which**: the search stopped part-way
    /// (`stopped` is set), an entry could not be named (`links_unnamed`), or a link's target would
    /// not read (`links_unread`). They are one verdict because a caller does the same thing about
    /// all three -- stop treating an empty list as proof -- and three fields because the remedies
    /// differ.
    ///
    /// This is what keeps a short list from reading as a complete one. Without it a device with no
    /// listed link looks unreachable from user mode, which is the wrong half of the answer to be
    /// wrong about.
    Partial,
    /// The directory could not be listed at all, so nothing here says anything about links.
    Unavailable,
}

/// What decides who may open a device, in one answer.
///
/// The fields are read rather than rendered, for the reason [`crate::device`] gives: whether a
/// standard user can reach this driver is assembled from a descriptor, two words of device flags
/// and a symbolic link, and a renderer's line breaks are a poor place to assemble it from.
///
/// **Three boundaries, carried here because a reader acting on this has to know them:**
///
/// - The descriptor is the **device object's**, which is what an `IRP_MJ_CREATE` by name is
///   checked against. A file opened *beneath* the device is the driver's own business, and
///   [`Self::secure_open`] is what says whether the kernel checks this descriptor there too.
/// - The links are the ones in one directory, named by [`Self::link_directory`]. A device reached
///   through a link somewhere else has an empty list here and is still reachable.
/// - An access mask is what the object manager grants, not what the driver enforces. A driver is
///   free to refuse a caller the descriptor admitted, and many do.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeviceSecurity {
    /// The object path this answers about.
    pub device: String,
    /// The symbolic link the caller named, when they named one rather than the device.
    ///
    /// Present means [`Self::device`] is not what was asked for -- it is where the link pointed,
    /// and the answer is about that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub followed_link: Option<String>,
    /// The `_DEVICE_OBJECT` itself, which is what `device_object` takes.
    pub address: String,
    /// The `_DRIVER_OBJECT` behind it, which is what `driver_object` takes.
    pub driver: String,
    /// `DeviceType`, as the number it is. `decode_ioctl` names the same field of a control code.
    pub device_type: String,
    /// `Characteristics`, whole.
    pub characteristics: String,
    /// `FILE_DEVICE_SECURE_OPEN`, the one characteristic that changes who may open this.
    ///
    /// Without it the descriptor below is checked when the device is opened **by name** and not
    /// when something is opened beneath it, so a driver that parses its own paths can be reached
    /// through a relative open by a caller the descriptor would have refused.
    pub secure_open: bool,
    /// `Flags`, whole.
    pub flags: String,
    /// `DO_EXCLUSIVE`: only one handle to this device may be open at a time.
    pub exclusive: bool,
    /// Who may open it, when the descriptor could be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityDescriptor>,
    /// Why there is no descriptor above, when there is none.
    ///
    /// **An object with no descriptor and a descriptor that would not read are different facts**,
    /// and this says which: the first is a device carrying none of its own, with whatever may or
    /// may not guard it instead left unread rather than named; the second is a target that did not
    /// answer -- the ordinary outcome on a kernel minidump, which captures no pool. The two are
    /// told apart by the reason string, so a caller branches on that rather than on the field
    /// being present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_absent: Option<String>,
    /// The directory searched for symbolic links.
    pub link_directory: String,
    /// The links found there pointing at this device, in the order the directory holds them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<DeviceLink>,
    /// Whether that search saw the whole directory. See [`LinkSearch`].
    pub link_search: LinkSearch,
    /// How many of the directory's entries were examined. Under [`LinkSearch::Complete`] that
    /// is every one this walk could name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links_examined: Option<usize>,
    /// Entries the namespace could not name at all, so they were never examined.
    ///
    /// **Outside [`Self::links_examined`], where [`Self::links_unread`] is inside it** -- which is
    /// the whole reason these are two fields rather than one. Added together with the examined
    /// count they give what the directory holds, and that identity is what a reader can check;
    /// one combined figure satisfies no identity at all and silently double-counts.
    #[serde(default, skip_serializing_if = "usize_is_zero")]
    pub links_unnamed: usize,
    /// Of the entries examined, the ones this could not check: a link whose **target** would
    /// not read, and an entry whose **type** would not, which may be a link and cannot be ruled
    /// out as one.
    ///
    /// Each is a place this device could be reachable from and was not checked, which is what
    /// stops an empty [`Self::links`] beside a non-zero count here from reading as "nothing
    /// reaches this device".
    #[serde(default, skip_serializing_if = "usize_is_zero")]
    pub links_unread: usize,
    /// Why the link search stopped early, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WalkHalt>,
}

// ---- the whole of a driver's surface --------------------------------------

/// How much of one section of a [`DriverSurface`] came back.
///
/// **Four answers rather than a flag, because a caller does something different about each.**
/// `Partial` has something in it and is missing something; `Unavailable` is a section this target
/// cannot answer at all, which is not a fault; `Error` is one that should have answered and did
/// not. Folding the last two together is the tempting mistake -- it would report a kernel minidump
/// having no object namespace as a failure of this call, and send a reader to debug the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SectionStatus {
    /// Everything this section reports was read.
    Ok,
    /// Some of it was. What is here is real; what is missing is named in the section's `note`.
    Partial,
    /// This target cannot answer it -- a dump with no namespace, a driver with no devices to read.
    /// **Not a failure**, and the `note` says which.
    Unavailable,
    /// It should have answered and did not.
    Error,
}

/// One distinct dispatch routine, and every major function that reaches it.
///
/// **Grouped by handler rather than listed per major**, which is not only compression: a driver
/// object has 28 entries and most point at one stub, so a flat list buries the two or three
/// addresses that are this driver's in twenty-odd repetitions of a kernel address. Grouping makes
/// the shape of the table the thing you read -- and it invents no judgement about which entry is
/// "the stub", because no entry is dropped.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DispatchHandler {
    /// Where the handler is.
    pub location: CodeLocation,
    /// The major functions reaching it, as `0x0e IRP_MJ_DEVICE_CONTROL`. The names are `wdm.h`'s
    /// and are used as published, a major function's index being driver ABI.
    pub majors: Vec<String>,
    /// Whether this address is inside **this driver's own image**.
    ///
    /// The half a reader acts on. A handler outside the image is the kernel's stub for a major
    /// this driver does not handle, or a filter forwarding into the driver below it; either way
    /// it is not code `driver_hazards` scanned or `ioctl_map` can map.
    pub owned: bool,
}

/// A driver's dispatch table.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DispatchSection {
    pub status: SectionStatus,
    /// What is missing or why, when anything is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The distinct handlers, in the order their lowest major function appears.
    pub handlers: Vec<DispatchHandler>,
    /// How many major functions the table holds on this target -- **derived from the target**,
    /// not the 28 `wdm.h` has said for decades. See `crate::surface::Layout::majors`.
    pub major_count: usize,
    /// `MajorFunction[0x0e]`, the IOCTL handler, which is what `ioctl_map` takes.
    ///
    /// Absent where the entry is null. Present and `owned: false` on the matching handler is the
    /// ordinary shape of a driver that does not handle IOCTLs at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_control: Option<CodeLocation>,
}

/// One device on a driver's chain, with the gate that decides who may open it.
///
/// **The same fields `device_security` answers with, minus the symbolic-link search**, and that
/// omission is a decision rather than a shortfall: the search lists a whole directory per device,
/// so running it down a chain would multiply the most expensive part of this by the device count.
/// `device_security` on one path is where the links are.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SurfaceDevice {
    /// The `_DEVICE_OBJECT` itself, which is what `device_object` takes.
    pub address: String,
    /// Its path, where the searched directory holds it under one.
    ///
    /// **Absent covers two different things and does not distinguish them**, which is why
    /// [`DevicesSection::named_in`] says what was searched: a device the object manager filed
    /// under no name at all, and one filed in some *other* directory. Both are common -- 66 of the
    /// 231 devices on a measured 26100 guest carry no name -- and telling them apart needs the
    /// object header rather than a directory listing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Why none of the fields below was read, for a device object that would not read at all.
    ///
    /// **Its own field rather than a third meaning for [`Self::security_absent`]**, which is about
    /// the descriptor and already carries two outcomes told apart by their reason string. A third
    /// crammed in there is how a field stops being something a caller can branch on -- and is the
    /// shape `device_security` spent six review rounds taking back out of one sentence.
    ///
    /// Such a device is still **on** the chain: it is one this driver created, and what is missing
    /// is what it says about itself. Dropping it would report a shorter chain rather than a hole
    /// in one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unread: Option<String>,
    /// `DeviceType`, as the number it is. `decode_ioctl` names the same field of a control code.
    ///
    /// This and the four below are absent exactly when [`Self::unread`] is present. **Absent
    /// rather than an empty string**: a caller parsing this as hex can act on a missing field and
    /// cannot act on `""`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    /// `Characteristics`, whole.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub characteristics: Option<String>,
    /// `FILE_DEVICE_SECURE_OPEN`, the one characteristic that changes who may open this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure_open: Option<bool>,
    /// `Flags`, whole.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<String>,
    /// `DO_EXCLUSIVE`: only one handle to this device may be open at a time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclusive: Option<bool>,
    /// Who may open it, when the descriptor could be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityDescriptor>,
    /// Why there is no descriptor above, when there is none. Carries the two outcomes
    /// [`DeviceSecurity::security_absent`] does, told apart the same way: by the reason string,
    /// never by the field being present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_absent: Option<String>,
}

/// Every device a driver created.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DevicesSection {
    pub status: SectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The chain, head first, in the order the driver object holds it.
    pub devices: Vec<SurfaceDevice>,
    /// How many were found, exact however many are listed.
    pub device_count: usize,
    /// Whether that directory was read **in full**.
    ///
    /// **Its own field rather than something read off [`Self::status`]**, which is `partial` for
    /// five different reasons -- a chain that stopped, a gate pass that stopped, a device object
    /// that would not read, a descriptor that would not read, and this. Inferring this one from
    /// the aggregate says the directory fell short whenever any of the other four did, which is a
    /// statement about a search that in fact completed.
    ///
    /// What it governs is whether an absent `path` is an **absence**. Read in full, a device with
    /// no path is one this directory does not hold; read in part, it may be an entry nobody
    /// reached.
    ///
    /// **Absent where no listing was attempted**, which is a third thing and not either of the
    /// other two: with no devices there is nothing for a directory to name, so it is not read, and
    /// saying it was read in full or that it fell short are both statements about a search that
    /// did not happen. It was a `bool` for one commit and the three paths that reach an empty
    /// section set it two different ways between them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub named_completely: Option<bool>,
    /// The directory searched to give the devices above a path.
    ///
    /// Here rather than implied, for the reason [`DeviceSecurity::link_directory`] is named: a
    /// device with no `path` is one *this directory* does not hold, and a reader cannot tell what
    /// that rules out without knowing what was looked in.
    pub named_in: String,
    /// How many devices that search gave no path.
    #[serde(default, skip_serializing_if = "usize_is_zero")]
    pub unnamed: usize,
}

/// The control codes the driver's IOCTL handler accepts.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IoctlSection {
    pub status: SectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// `ioctl_map`'s own answer, whole and unaltered.
    ///
    /// **Embedded rather than digested.** A summary here would be a second shape saying what the
    /// map already says, kept in step by hand -- and the point of a composite is that one call
    /// answers, which a digest sending the caller back for the detail does not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map: Option<IoctlMap>,
}

/// What the driver's image can do.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HazardsSection {
    pub status: SectionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// `driver_hazards`'s own answer, whole and unaltered, for the reason
    /// [`IoctlSection::map`] gives.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hazards: Option<DriverHazards>,
}

/// Everything this server can say about one driver, from its driver object outward.
///
/// # Why the sections answer separately
///
/// The four are read from **different things** -- a dispatch table and a device chain out of pool,
/// a control-code map out of the driver's code, an import table out of its image -- and they fail
/// independently. A dispatch routine that will not disassemble says nothing about whether the
/// import table read, and a device whose descriptor is paged out says nothing about either.
///
/// So there is no overall "did this work". Each section carries its own [`SectionStatus`], and the
/// rule that shape exists to enforce is that **a failed dispatch recovery must not discard import
/// or security evidence**: the expensive, fragile analysis is the code one, and the two that most
/// often still answer are the two a reader most often wants.
///
/// # What it needs
///
/// A **live kernel target**. A driver object is in pool and is reached by walking the object
/// namespace, and a kernel minidump captures neither -- the same boundary `device_security` has,
/// and for the same reason. `driver_hazards` and `ioctl_map` read the *image* and do answer on a
/// dump; this is the tool that joins them to the object, and the object is what is missing there.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DriverSurface {
    /// Every image the locations below name, with the identity they are joined in. The same split
    /// [`Reachability`] and [`IoctlMap`] make, and for the same reason.
    pub images: Vec<ImageRef>,
    /// The object path this answers about, after a bare name was resolved.
    pub driver: String,
    /// The `_DRIVER_OBJECT` itself, which is what `driver_object` takes.
    pub address: String,
    /// `DriverName` as the object carries it, which need not match the path it was found under.
    ///
    /// Worth comparing with [`Self::driver`] rather than assuming they agree: the name is what the
    /// driver told the I/O manager, and the path is where the object manager filed it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The image this driver object was built for, from its own `DriverStart`/`DriverSize` --
    /// **not** a module matched by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub image_base: String,
    pub image_size: String,
    /// `DriverUnload`, where the driver supplied one. Absent is the ordinary state of a driver
    /// that cannot be unloaded, and is not a failure to read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unload: Option<CodeLocation>,
    /// Which framework this driver was written against, where something said so.
    ///
    /// **The field that makes the dispatch section below readable rather than merely correct.** For a
    /// framework driver every `MajorFunction` entry is the framework's dispatcher, so the table reads
    /// as a driver that handles nothing of its own and the IOCTL section finds no control codes;
    /// both are true of the table and neither is what a caller asked. See [`DriverFramework`], and
    /// note that its absence is not a claim that this is not one.
    ///
    /// It is composed from both tells, which arrive in different sections here: the dispatch table is
    /// read with the driver object, and the import is read by the hazard scan — which runs last and
    /// may not run at all. So either may be the only one present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<DriverSurfaceFramework>,
    pub dispatch: DispatchSection,
    pub devices: DevicesSection,
    pub ioctl: IoctlSection,
    pub hazards: HazardsSection,
    /// The first section this survey's clock ran out before it could **start**, where there was
    /// one.
    ///
    /// **Without it, `error` is two facts with opposite remedies.** A section that tried and
    /// failed is about the driver -- an image that would not read, a dispatch routine outside it.
    /// A section that never began is about this call's budget. Both are `error` with a null
    /// payload, and until this field the only thing separating them was the wording of a `note`.
    ///
    /// One field rather than a flag on each, because the sections run in a fixed order on one
    /// shared clock: at most one is the *first* not to start, and every section after it is in the
    /// same state for the same reason. Naming that one is the whole fact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_started: Option<UnstartedSection>,
}

/// A section of a [`DriverSurface`] whose clock ran out before the section could begin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnstartedSection {
    /// Which one, named as the field it appears under, so a caller can go straight to it.
    pub section: SurveySection,
    /// What stopped the survey: its own deadline, or a caller's interrupt. Different remedies --
    /// more time against somebody having asked -- which is why this is not a bool.
    pub why: WalkHalt,
}

/// The sections of a [`DriverSurface`] that a clock can stop before they start.
///
/// `dispatch` is deliberately absent: it is read from the driver object's own fields, before the
/// first of these checks, and a survey that could not read those has failed as a whole rather than
/// in a section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SurveySection {
    Devices,
    Ioctl,
    Hazards,
}

impl SurveySection {
    /// The word this section is called by in a sentence, which is **not** its field name: a note
    /// reads "before the hazard section was started", and the field it points at is `hazards`.
    /// Both spellings are wanted, and keeping them in one place is what stops them drifting apart.
    pub fn in_prose(self) -> &'static str {
        match self {
            Self::Devices => "device",
            Self::Ioctl => "IOCTL",
            Self::Hazards => "hazard",
        }
    }
}

/// What `!analyze -v` concluded, kept separate from the values above because it is a heuristic.
///
/// Every field is `!analyze`'s own, extracted from its summary block. They are here because they
/// are the ones no API answers — most of all the pool tag, which `!analyze` recovers from the
/// header of the chunk a pool bug check is about.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AnalysisInfo {
    /// Whether `!analyze -v` ran and produced output. `false` is ordinary rather than a failure:
    /// the call may have asked for `analyze: false`, or the engine may have no extensions.
    pub ran: bool,
    /// Whether it was cut short by this call's deadline before it finished.
    ///
    /// The one qualification that changes how an *absent* field below reads: `!analyze` prints its
    /// summary block early, so a truncated run still carries real values — but a `pool_tag` that
    /// is missing may simply never have been reached, rather than `!analyze` having decided this
    /// bug check has none.
    pub truncated: bool,
    /// Which spelling produced it — `!analyze -v`, or `!ext.analyze -v` on an engine where the
    /// unqualified form does not resolve.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The bug check's name off `!analyze`'s own header line. Beside `bug_check.name` rather than
    /// merged into it: that field prefers this build's table, and falls back to this one only for
    /// a code the table does not know.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bug_check_name: Option<String>,
    /// The pool tag `!analyze` blamed (`FREED_POOL_TAG`, or `POOL_TAG` where it names one).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_tag: Option<String>,
    /// `FAILURE_BUCKET_ID` — the bucket this crash would be grouped under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_bucket_id: Option<String>,
    /// `MODULE_NAME`, `!analyze`'s guess at the culprit. Compare it with `faulting_frame`: for a
    /// driver without a PDB the two disagree often enough that the frame is the one to trust.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_name: Option<String>,
    /// `IMAGE_NAME`, the image behind [`Self::module_name`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_name: Option<String>,
    /// `PROCESS_NAME` as `!analyze` printed it, beside the engine's own answer above.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    /// `!analyze`'s explanation of each bug check parameter, in `Arg1`..`Arg4` order. Empty when
    /// it did not run or printed none.
    pub parameter_notes: Vec<String>,
    /// Why the analysis is missing or incomplete, when it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

// ---- memory walks ---------------------------------------------------------

/// What `walk_memory` visited, what it read at each node, and why it stopped.
///
/// The shape exists because a walk's *holes* are its most valuable output. A MASM `.for` loop
/// through `execute` answers all-or-nothing — one unmapped dereference and the whole script is
/// `0x80040205` with no rows at all — and in pool work "some of these nodes are freed" is the
/// normal case ([#103](https://github.com/glslang/windbg-mcp/issues/103)). So a value that could
/// not be read is a `null` in its own field, a node where nothing could be read is counted, and
/// the walk carries on.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MemoryWalk {
    pub mode: WalkMode,
    /// The resolved address the walk started from. Absent for a list of addresses, which has no
    /// start — every entry is one address among many rather than the place a traversal began.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    /// How many nodes the walk was asked for: `count`, or the length of the address list.
    pub requested: u32,
    /// How many it actually produced. Short of `requested` means it stopped early, and
    /// [`Self::stopped`] says why — which is never "an address would not read", for an array or
    /// a list.
    pub walked: u32,
    /// How many of those nodes yielded **no** readable value at all. A node with one unreadable
    /// field among several is not one of these; per-field `value: null` marks those.
    pub unreadable: u32,
    pub nodes: Vec<WalkNode>,
    pub stopped: WalkStop,
    /// Why *nothing* could be read, when nothing could: the debugger's own words for the first
    /// failed read.
    ///
    /// Present only when every node came back unreadable, which is the one case where this tool's
    /// answer is ambiguous. A list of freed objects legitimately reads that way — and so does a
    /// target that is not broken in, a session whose engine has let go, or a `start` pointing at
    /// nothing. Without the engine's message those are the same table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// How a walk found its nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WalkMode {
    /// Addresses supplied outright.
    List,
    /// `start + i * stride`.
    Array,
    /// The pointer at `node + next_offset`, followed.
    Chain,
}

/// One node: where it was, what it held, and whether anything there could be read.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WalkNode {
    /// Position in the walk, from 0.
    pub index: u32,
    pub address: String,
    /// The link this node held, for a chain — the address the walk went to next. `null` when the
    /// link could not be read, which for a chain is also where the walk ends, and always for a
    /// list or an array, which follow no link.
    ///
    /// **Always present, `null` included.** The two nullable fields on a walk are the ones a
    /// caller reads to find the holes, so an omitted key would make "this node's link is
    /// unreadable" and "this object came back malformed" the same observation — see
    /// [`WalkFieldValue::value`].
    pub next: Option<String>,
    pub fields: Vec<WalkFieldValue>,
    /// Whether *anything* at this node could be read. `false` is the interesting case in a
    /// use-after-free walk: the node's page is gone.
    pub readable: bool,
}

/// One field of one node.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WalkFieldValue {
    /// The column name, as the request gave it or defaulted to the offset (`+0x18`).
    pub name: String,
    /// Where this value was read from: the node's address plus the field's offset.
    pub address: String,
    /// Bytes read: 1, 2, 4 or 8.
    pub size: u32,
    /// The value, zero-extended to 64 bits and rendered in this module's one address form
    /// whatever [`Self::size`] is — so a client never has to know a field's width to compare it.
    /// `null` means the debugger could not read those bytes.
    ///
    /// **Always present, `null` included** — the one place in this module where an absent key
    /// would be wrong rather than tidy. Everywhere else `null` is the boring case and omitting it
    /// saves noise; here it *is* the finding, and a client that has to tell a missing key from a
    /// null one is doing extra work to read the answer the tool exists to give. `MemoryWalk`'s own
    /// optional fields ([`MemoryWalk::start`], [`MemoryWalk::note`]) keep the usual treatment,
    /// because "there is no start" and "nothing needed explaining" really are absences.
    pub value: Option<String>,
}

/// Why a walk ended.
///
/// Seven reasons rather than a `complete` flag, because they call for opposite responses: a chain
/// that hit a null link is *finished*, one that hit the cap has more to walk and says where from,
/// one that hit an unreadable link has more that cannot be reached from here, and one the clock
/// stopped may have all of it still there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum WalkStop {
    /// Every node asked for was visited. Holes in an array or a list are reported per node and do
    /// not stop the walk, so this is the ordinary outcome for both.
    Complete,
    /// A chain reached the requested `count` with the list still going. `next` is the address to
    /// walk from to continue.
    Cap { next: String },
    /// A chain's next pointer is null: the list ends here.
    NullLink,
    /// A chain arrived at a node it had already visited. At the head that is the ordinary end of
    /// a circular `_LIST_ENTRY`; anywhere else it is a corrupted list, which is a finding.
    Loop { at: String },
    /// A chain's next pointer could not be read, so there is no address to continue from. Only a
    /// chain ends this way — an array's next address is arithmetic and a list's was supplied.
    UnreadableLink { at: String },
    /// The call's remaining time ran out. What is missing is unknown rather than absent.
    Deadline,
    /// `interrupt` was called on this session.
    Interrupted,
}

// ---- transactional batches ------------------------------------------------

/// What a `debug_batch` did, as values.
///
/// The last tool whose whole answer was a rendering. It is also the one with the most at stake in
/// being readable by a program: a batch is run precisely when something *mutates* the target, and
/// the two questions a caller has to act on afterwards — did this commit, and did the rollback put
/// everything back — were answerable only by matching on `BATCH: FAILED` and `rollback: INCOMPLETE`
/// in prose. A transcript recording that prose records the wording, not the verdict
/// ([#87](https://github.com/glslang/windbg-mcp/issues/87)).
///
/// One thing is deliberately **not** here: each step's debugger output. It is in the text half,
/// which is where a rendering belongs, and carrying a copy of every step's captured output would
/// make the typed answer the larger of the two channels while adding no fact this does not already
/// name. What each step *changed* is a fact, and that is [`BatchStepInfo::changes`].
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BatchReportInfo {
    /// How the batch as a whole ended.
    pub outcome: BatchOutcomeName,
    /// The 1-based position the outcome is about: the step that failed, or the first one not
    /// attempted. Absent only for [`BatchOutcomeName::Committed`], where every step ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<u32>,
    /// Every step ran and every assertion held. The same fact as `outcome == committed`, named
    /// because it is the one a caller branches on.
    pub committed: bool,
    /// Whether every `always` step completed. **Read this even when `committed` is true**: a
    /// rollback that did not finish is a target left patched, and it is independent of how the
    /// steps themselves went.
    pub rollback_complete: bool,
    /// What became of the `always` block, which the flag above cannot say on its own: `false`
    /// there covers both cleanup that ran and did not finish and cleanup that was deliberately
    /// **not attempted**, and those send a caller to opposite places.
    pub rollback: RollbackDisposition,
    /// What the session holds now — the question the step list cannot answer.
    pub after: SessionAfterInfo,
    /// The budget the batch was given.
    pub budget_ms: u64,
    /// What it actually took.
    pub elapsed_ms: u64,
    /// The `steps` block, in order.
    pub steps: Vec<BatchStepInfo>,
    /// The `always` block, in order. Present whatever the outcome — including the one where it
    /// was **not run**, whose steps are listed as skipped with the reason, so this is the block to
    /// read for what is still owed rather than evidence that anything was undone. `rollback` is
    /// the field that says which.
    pub always: Vec<BatchStepInfo>,
}

/// How a batch ended. Mirrors [`crate::batch::BatchOutcome`] without its position, which is
/// [`BatchReportInfo::at`] — one field for one fact, rather than a payload on four of five
/// variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BatchOutcomeName {
    /// Every step ran and every assertion held.
    Committed,
    /// A step failed, or an assertion did not hold.
    Failed,
    /// The deadline expired.
    TimedOut,
    /// The session was torn down under it — a disconnect, or `end_session`. Nothing was wrong
    /// with the steps, so resubmitting the whole batch is the right next move.
    Abandoned,
    /// `interrupt` was called on this batch's session. The session still holds its target, so
    /// this batch can be resubmitted as it stands.
    Interrupted,
    /// A step ended the target — it ran to completion, or the step released it — so the steps
    /// after it were not attempted. Nothing failed, but this session has nothing left to run
    /// against and its `always` block ran against a target that was not there: read `always` for
    /// what could not be undone, and open a new session.
    TargetGone,
    /// A step **replaced** the debug target, so the steps after it were not attempted and the
    /// `always` block was deliberately not run — `rollback` says `not_attempted`. Cleanup applied
    /// to a target that never had the mutation writes into whatever that address means there, so
    /// dropping it is the safe direction. Whatever the steps changed is still in place on the
    /// original target, which this session can no longer reach: open one on it to put it back.
    TargetReplaced,
    /// Nothing could certify that the debugger is still holding the target the batch's steps ran
    /// against, or the process their writes landed in — it would not say what it holds or which
    /// process it is pointed at, or the session is left pointed at a different one, where a write
    /// lands in another address space. The steps after that point were not
    /// attempted and the `always` block was deliberately not run — `rollback` says
    /// `not_attempted`. Kept apart from [`Self::TargetReplaced`] because nothing identified a
    /// second target: what the steps changed is likely still in place on a target that is likely
    /// still there. **Whether this session's handle still answers is a separate question this
    /// outcome does not settle** — a batch that *names* a command which retires handles retires
    /// this one before its first step runs, reached or not — so ask `session_status` rather than
    /// reading this as a promise about the handle.
    TargetUncertain,
}

/// What became of a batch's `always` block. Mirrors [`crate::batch::Rollback`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RollbackDisposition {
    /// No `always` block was supplied, so nothing was undone and nothing was owed.
    NotSupplied,
    /// Every `always` step completed.
    Complete,
    /// The block was attempted and at least one step did not complete — it failed, or the budget
    /// ran out before it started. Something may be half restored.
    Incomplete,
    /// The block was dropped on purpose: the batch could no longer certify that the debugger
    /// holds the target its steps ran against — replaced, a debugger that would not say what it
    /// holds or which process it is in, or a session left pointed at another one. Nothing was
    /// tried and nothing was undone, which is not the same news as a rollback that failed.
    NotAttempted,
}

/// One step, as the report tells it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BatchStepInfo {
    /// 1-based position within its own block.
    pub position: u32,
    /// The step's label, or the action if it was not given one.
    pub label: String,
    /// What actually ran, after interpolation — not what was written.
    pub action: String,
    pub result: StepResultName,
    /// Why, for every result but [`StepResultName::Ok`]: the debugger's refusal, the assertion
    /// that did not hold, or why the step was never attempted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// What the debugger printed when it refused this step's action: its own reason, where
    /// `detail` is this server's. The same text as the step's output in the report, clipped the
    /// same way. Absent when the action was not refused, or the engine printed nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_output: Option<String>,
    /// What this step changed, where the executor recognised a mutation. Recorded whether or not
    /// the step then succeeded — a command that errors may already have written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes: Option<String>,
    /// A break landed while this step was running, so its output is what it had reached rather
    /// than what it would have produced.
    pub cut_short: bool,
    /// This step ended the target: it ran to completion, or the step released it. Terminal — the
    /// steps after it were not attempted, and nothing further will run on this session.
    ///
    /// Defaulted so a record written before this field existed still reads.
    #[serde(default)]
    pub target_gone: bool,
}

/// How one step ended. [`crate::batch::StepResult`] without its message, which is
/// [`BatchStepInfo::detail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepResultName {
    Ok,
    /// The debugger refused the operation.
    Failed,
    /// The action succeeded and an assertion on it did not hold.
    Unmet,
    /// Never attempted.
    Skipped,
}

/// What the session holds once the batch is done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SessionAfterInfo {
    /// The engine answered with a current instruction pointer.
    Stopped { ip: String },
    /// The target was told to run and never reported a stop.
    Running { why: String },
    /// A step released or replaced the target.
    Detached { by: String },
    /// The target ran to completion. Kept apart from [`Self::Detached`], which is a debugger verb:
    /// a detached process is still running somewhere and can be attached to again, and on a live
    /// kernel that is the difference between a machine that is up and one that is not.
    Ended { by: String },
    /// The probe failed and nothing in the batch explains it. Reported as not knowing, never
    /// guessed at.
    Uncertain { why: String },
}

impl From<&crate::batch::BatchReport> for BatchReportInfo {
    fn from(report: &crate::batch::BatchReport) -> Self {
        use crate::batch::BatchOutcome;
        let (outcome, at) = match report.outcome {
            BatchOutcome::Committed => (BatchOutcomeName::Committed, None),
            BatchOutcome::Failed { at } => (BatchOutcomeName::Failed, Some(at as u32)),
            BatchOutcome::TimedOut { at } => (BatchOutcomeName::TimedOut, Some(at as u32)),
            BatchOutcome::Abandoned { at } => (BatchOutcomeName::Abandoned, Some(at as u32)),
            BatchOutcome::Interrupted { at } => (BatchOutcomeName::Interrupted, Some(at as u32)),
            BatchOutcome::TargetGone { at } => (BatchOutcomeName::TargetGone, Some(at as u32)),
            BatchOutcome::TargetReplaced { at } => {
                (BatchOutcomeName::TargetReplaced, Some(at as u32))
            }
            BatchOutcome::TargetUncertain { at } => {
                (BatchOutcomeName::TargetUncertain, Some(at as u32))
            }
        };
        Self {
            outcome,
            at,
            // From the report's own predicates, not from `outcome` re-tested here: they are what
            // the text is rendered from, so this cannot disagree with what a reader is told.
            committed: report.committed(),
            rollback_complete: report.rollback_complete(),
            rollback: match report.rollback() {
                crate::batch::Rollback::NotSupplied => RollbackDisposition::NotSupplied,
                crate::batch::Rollback::Complete => RollbackDisposition::Complete,
                crate::batch::Rollback::Incomplete => RollbackDisposition::Incomplete,
                crate::batch::Rollback::NotAttempted => RollbackDisposition::NotAttempted,
            },
            after: (&report.after).into(),
            budget_ms: ms(report.budget),
            elapsed_ms: ms(report.elapsed),
            steps: report.steps.iter().map(BatchStepInfo::from).collect(),
            always: report.always.iter().map(BatchStepInfo::from).collect(),
        }
    }
}

impl From<&crate::batch::StepOutcome> for BatchStepInfo {
    fn from(step: &crate::batch::StepOutcome) -> Self {
        use crate::batch::StepResult;
        let (result, detail) = match &step.result {
            StepResult::Ok => (StepResultName::Ok, None),
            StepResult::Failed(why) => (StepResultName::Failed, Some(why.clone())),
            StepResult::Unmet(why) => (StepResultName::Unmet, Some(why.clone())),
            StepResult::Skipped(why) => (StepResultName::Skipped, Some(why.clone())),
        };
        Self {
            position: step.position as u32,
            label: step.label.clone(),
            action: step.rendered.clone(),
            result,
            detail,
            // Read off the refusal, not off `result`: a step whose assertions could not be checked
            // is `Failed` too, and its output is the action's answer rather than the engine's
            // reason.
            engine_output: (step.refused && !step.output.is_empty()).then(|| step.output.clone()),
            changes: step.changes.clone(),
            cut_short: step.cut_short,
            target_gone: step.target_gone,
        }
    }
}

impl From<&crate::batch::SessionAfter> for SessionAfterInfo {
    fn from(after: &crate::batch::SessionAfter) -> Self {
        use crate::batch::SessionAfter;
        match after {
            SessionAfter::Stopped { ip } => Self::Stopped { ip: ip.clone() },
            SessionAfter::Running { why } => Self::Running { why: why.clone() },
            SessionAfter::Detached { by } => Self::Detached { by: by.clone() },
            SessionAfter::Ended { by } => Self::Ended { by: by.clone() },
            SessionAfter::Uncertain { why } => Self::Uncertain { why: why.clone() },
        }
    }
}

/// What `exception_triage` read off a user-mode fault.
///
/// The user-mode counterpart to [`CrashTriage`], and it keeps its provenances apart for the same
/// reason — but there are **three** here rather than two, and the third is the one a caller must
/// not mistake for the others. [`Self::exception`] and [`Self::frames`] are reads of the dump.
/// [`ThrownErrorInfo::type_name`] is decoded from a structure the compiler's layout fixes.
/// [`ThrownErrorInfo::hresult`] is found by a **convention** — a sentinel no header states — and
/// says so in its own `hresult_confidence`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExceptionTriage {
    /// The exception itself, as the engine reports it, or as the recording has it.
    pub exception: ExceptionInfo,
    /// Where the exception is in a recording, `Sequence:Steps` in hex. Absent for any other target.
    ///
    /// With one, [`Self::frames`] are of the exception's own thread there, whichever is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
    /// What kind of fault this is, in one word: `fail_fast`, `cpp_throw`, `access_violation`,
    /// `breakpoint`, `other`. Stable across rewordings of the prose beside it.
    pub kind: String,
    /// One sentence saying what the fault *is*, where the code alone would mislead.
    ///
    /// The case this exists for is `0xc0000409`, whose name is `STATUS_STACK_BUFFER_OVERRUN` and
    /// whose system message says "an overrun of a stack-based buffer" — on any build since
    /// Windows 8 that is almost never what happened, and an investigation that believes it goes
    /// looking for corruption that is not there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// What the instruction tried to do with memory, worked out from its operands and registers:
    /// for an access violation, a guard page or a stack overflow **in a recording**, whose
    /// parameters are the recorder's and can have both the kind of access and its address wrong.
    ///
    /// One where that settles it. Several where the recording does not say which of them failed,
    /// and none where nothing that the instruction does is what the recording has.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempted: Vec<AttemptedAccess>,
    /// A thrown C++ object: the fault's own for a `cpp_throw`, and a **candidate** for a
    /// `fail_fast`.
    ///
    /// For a `cpp_throw` the debugger stopped on the throw and this is it. For a `fail_fast` it was
    /// found by scanning the crashing thread's stack, because by then the process is stopped in
    /// `abort` and the throw's own record is a local of an earlier frame — and such a record
    /// outlives the frames that held it, so it may belong to an exception the program handled
    /// rather than to this fault. [`ThrownErrorInfo::provenance`] is the field that says which of
    /// those two this is; do not read the presence of this one as a cause.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thrown: Option<ThrownErrorInfo>,
    /// The `HRESULT` a WIL fail-fast puts in its second parameter, decoded.
    ///
    /// A different retrieval route for the same fact [`Self::thrown`] carries, and which one
    /// answers is decided by the record's **parameter count**. Both are never present at once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<WilFailureInfo>,
    /// The crashing stack, innermost first.
    ///
    /// Walked from the **stored event's** register context where the target has one — a dump
    /// written for a fault — so this is the crash whatever thread the session has selected, and
    /// the selection is left where it was. Otherwise it is the current thread's stack, and
    /// [`Self::frames_from_stored_context`] says which happened.
    pub frames: Vec<FrameInfo>,
    /// Whether the stack went on past the cap, established exactly as [`StackTrace`]'s is.
    pub frames_truncated: bool,
    /// Whether [`Self::frames`] came from the stored event's context rather than from whatever
    /// thread is currently selected.
    ///
    /// `false` is not a failure — a live target has no stored event, and there is nothing to walk
    /// from but the current context. It matters because only `true` promises the crash.
    pub frames_from_stored_context: bool,
    /// Whether the target **had** a stored crash context, whatever the walk then managed.
    ///
    /// The pair distinguishes the two ways [`Self::frames_from_stored_context`] is `false`, which
    /// are not the same news: `false` here is a live target with nothing to walk from but the
    /// current thread, and `true` here with `false` there is a dump written for a fault whose own
    /// crash context the walker could not follow — usually a missing image, and so missing unwind
    /// data. Reported rather than derived from an empty `frames`, because a walk can also return
    /// nothing for reasons this cannot see.
    pub stored_crash_context: bool,
    /// The engine-local thread id carried by the exception event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_thread_engine_id: Option<u32>,
    /// The engine-local thread id selected when this triage walked an ambient stack.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_thread_engine_id: Option<u32>,
    /// Whether the selected thread is the event thread. Absent when either id could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_thread_matches_event: Option<bool>,
    /// Why the selected engine-thread id could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_thread_error: Option<String>,
    /// The process the fault happened in, where the engine could name it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
}

/// Something that an instruction tried to do with memory.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AttemptedAccess {
    /// `read`, `write` or `execute`.
    pub operation: String,
    pub address: String,
    /// How many bytes. Absent for `execute`, and where the instruction does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// An exception record, as the engine reports it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExceptionInfo {
    /// The code, `0x`-prefixed, lowercase and zero-padded to eight digits — `"0xc0000409"`. Padded
    /// unlike a bug check's, because these are read as fixed-width values everywhere they appear.
    pub code: String,
    /// What the code means, decoded. See [`StatusInfo`].
    pub decoded: StatusInfo,
    /// The instruction that raised it.
    pub address: String,
    /// `ExceptionFlags`.
    pub flags: String,
    /// Whether resuming past this one is impossible — true of every fail-fast.
    pub noncontinuable: bool,
    /// Whether the debugger saw this before the target's own handlers did.
    ///
    /// **Second-chance is the interesting one on a crash**: it means nothing in the target handled
    /// it, which for a C++ exception is the whole finding.
    ///
    /// A recording has each exception where it was raised, so there this is `true` also of one that
    /// nothing handled, but not of a fail-fast, which is given to no handler.
    pub first_chance: bool,
    /// `ExceptionInformation`, already cut to the count the record declares — never the fifteen
    /// slots it has room for. The count is load-bearing: it is what tells the two shapes of a
    /// `0xc0000409` apart.
    pub parameters: Vec<String>,
    /// Whether the exception's parameters could not be found, if it had any. Only in a recording,
    /// where TTD lists an exception without them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub parameters_missing: bool,
    /// The address of the record this one is nested inside, where there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nested_record: Option<String>,
}

/// A status value decoded every way it can be read.
///
/// **Both readings, because a bare dword does not say which space it came from.** `0xc0000005` is
/// an `NTSTATUS`; `0x80070005` is an `HRESULT` wrapping a Win32 error. The caller knows where the
/// number came from and this does not, so it reports what each reading yields rather than picking.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StatusInfo {
    /// The value, `0x`-prefixed and padded.
    pub value: String,
    /// The single most useful sentence about it, where there is one — the symbolic name and the
    /// message together when both are known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub best_effort: Option<String>,
    /// The well-known name, for the codes whose message text is unhelpful — `E_UNEXPECTED`, whose
    /// system message is the uninformative "Catastrophic failure".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbolic: Option<String>,
    /// What the host's system message table says, reading it as an `HRESULT` or Win32 error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_message: Option<String>,
    /// What `ntdll`'s message table says, reading it as an `NTSTATUS`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ntstatus_message: Option<String>,
    /// Whether the value read as an `HRESULT` is a failure — bit 31, which is the whole of an
    /// `HRESULT`'s severity.
    pub hresult_failed: bool,
    /// The severity of the value read as an `NTSTATUS`, which is a **two**-bit field in that space
    /// and therefore a different question from [`Self::hresult_failed`]: `0x80670015` is a failed
    /// `HRESULT` and reads as a *warning* here.
    pub ntstatus_severity: String,
    /// Whether bit 28, `FACILITY_NT_BIT`, is set — as an HRESULT, that the value wraps an
    /// `NTSTATUS` (`HRESULT_FROM_NT`), and that `ntstatus_message` is the message for the status
    /// inside rather than for this number. As an NTSTATUS the bit is reserved and says nothing.
    pub nt_mapped: bool,
    /// The facility as an **NTSTATUS** reads it: bits 16..=27.
    pub ntstatus_facility: u32,
    /// The facility as an **HRESULT** reads it: bits 16..=26. Bit 27 is `X`, reserved, so the two
    /// differ exactly when it is set — and a set `X` also says the value is not a well-formed
    /// HRESULT, which is worth seeing rather than folding into a facility number.
    pub hresult_facility: u32,
    /// The low sixteen bits.
    pub code: u32,
    /// Whether the customer bit is set, marking a value that is in nobody's message table.
    pub customer_defined: bool,
    /// **Where the message text came from.** The host's tables, not the target's — so a dump from
    /// a build that words an error differently is described in this machine's words. Present only
    /// when there is a message to qualify.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_provenance: Option<String>,
}

/// What could be established about a thrown C++ object.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ThrownErrorInfo {
    /// Where the object is.
    pub object: String,
    /// The thrown type, demangled — `winrt::hresult_error`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    /// The mangled name exactly as the compiler emitted it, whenever the walk reached one. It is
    /// the ground truth behind [`Self::type_name`], and the answer when demangling declines — the
    /// grammar has templates and back-references this does not decode, and a name it will not
    /// decode still pastes into a demangler that does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mangled_name: Option<String>,
    /// The object's size in bytes, from the compiler's own descriptor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    /// The `HRESULT` the object carries, decoded.
    ///
    /// Found by a sentinel that no header states — see [`Self::hresult_confidence`]. It is
    /// believable to the extent that it *decodes*: a number at an assumed offset is not evidence,
    /// and a number that resolves to a message naming the failing subsystem is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hresult: Option<StatusInfo>,
    /// How [`Self::hresult`] was found, named rather than assumed.
    ///
    /// `corroborated` when the EH graph independently named the thrown type a `winrt::hresult_error`
    /// — the sentinel then confirmed an offset that was already expected. `convention` when the
    /// type could not be read at all and the sentinel stands alone, which is the ordinary case for
    /// a minidump without the throwing module's image. A type that was read and is *not* one of
    /// these yields no `hresult` at all rather than a third confidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hresult_confidence: Option<String>,
    /// How this record was obtained, which is the whole of what can be said about whether it
    /// belongs to *this* fault.
    ///
    /// `reported` when the debugger stopped on the throw itself - the record is the event.
    /// `scanned` when it was found on the stack, and then it is a **candidate rather than a
    /// cause**: a C++ `EXCEPTION_RECORD` outlives the frames that held it, since a `try`/`catch`
    /// unwinds past one without erasing it, so the object below may be from an exception this
    /// program handled and the fault may have nothing to do with it. What settles it is whether
    /// the throw site is on the stack above, which the frames are there for a reader to check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    /// Why the type could not be named, when it could not.
    ///
    /// Nearly always the same reason, and it is a fact about **dumps** rather than about this
    /// server: the descriptors live in the throwing module's image, which a minidump does not
    /// capture, so the debugger reads them from the binary on disk. A dump from another machine
    /// has no type name and still has the `HRESULT`, which is why both routes are tried.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_note: Option<String>,
}

/// The `HRESULT` and line number a WIL fail-fast carries in its parameters.
///
/// **A convention of one library, read off real records rather than out of a header**, so it is
/// reported beside the raw parameters and never instead of them.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WilFailureInfo {
    /// The `HRESULT`, decoded — taken from parameter 1 and trimmed of its sign extension, so
    /// `0xffffffff8000ffff` is `0x8000ffff`.
    pub hresult: StatusInfo,
    /// Parameter 2, which WIL sets to the line number of the failing check. The **file** is not
    /// here: it is a string the fail-fast was handed rather than a field of the record, so it is
    /// read by disassembling back from the call.
    pub line: u64,
}

/// A duration in whole milliseconds, saturating rather than wrapping.
fn ms(d: std::time::Duration) -> u64 {
    d.as_millis().min(u128::from(u64::MAX)) as u64
}

// ---- Secure Kernel: `FOLLOWUPS.md` item 103, gate S3 ----
//
// **The `Sk` prefix is this subsystem's own spelling**, not an abbreviation invented here:
// `src/sk.rs` decodes it, `--sk-inspect` reports it, and the landmark these types are mostly about
// is called `SkLoadedModuleList` by Microsoft. The tools are `sk_`-prefixed for the same reason.
//
// # Why the decode's counters are in the typed half rather than in the report
//
// A structured-aware client forwards `structuredContent` and drops the text block, and the one
// thing a reader of this must not have to take on trust is whether a negative was earned: a decode
// that identified nothing with a non-zero [`SkReads::failed`] has read a capture it could not read
// and found nothing in it. Gate S1 put that counter inside the read primitive so no consumer could
// bypass it; putting it only in the rendered report would hand it back to whichever half of the
// result the client happens to read.

/// What one Secure Kernel capture session decoded, as values.
///
/// The whole of it travels with the **opener**, because a capture is a fixed snapshot: nothing it
/// says can change while the session is held, so there is nothing for a later call to re-read. A
/// caller that lost the text still has every figure the decode produced.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecureKernelReport {
    /// The files the capture is made of, as Hyper-V or the caller named them.
    pub capture: Vec<String>,
    /// Which SDK provider read them, and the image on disk the decode identified against.
    ///
    /// **Provenance rather than decoration.** Every address in this report is relative to a base
    /// that was accepted because the bytes in the guest matched *this* file, and the capture was
    /// parsed by *that* DLL — a figure quoted out of here can only be re-derived by somebody who
    /// knows both (`.claude/rules/measurement-provenance.md`).
    pub provider: SkProvider,
    pub identified_against: SkImageOnDisk,
    pub form: SkCaptureForm,
    /// Which virtual processor's registers the page-table root was read from, and which VTL it was
    /// read at. Both are the caller's, defaulted to VP 0 and VTL 1.
    pub vp: u32,
    pub vtl: u8,
    pub guest: SkGuest,
    /// Why this session has no VTL1 address space to read, when it has none — a VBS-off guest's
    /// capture, a provider that refused the VTL switch, or a paging mode this decode does not walk.
    ///
    /// **An answer rather than a failed open.** On a guest with Secure Kernel switched off this is
    /// *the* result of asking, so the session opens and says so; every read against it is then
    /// refused with this same sentence rather than answering zeroes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_walkable: Option<String>,
    /// Absent exactly when [`Self::not_walkable`] is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decode: Option<SkDecode>,
    pub symbols: SkSymbolHalf,
}

/// The SDK's saved-state provider that read the capture.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkProvider {
    /// The Windows Kits version the DLL was taken from.
    pub kit_version: String,
    pub dll: String,
}

/// The image on disk a mapping in the capture was identified against, as this run read it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkImageOnDisk {
    pub path: String,
    pub file_size: u64,
    pub sections: u16,
    /// The PE `TimeDateStamp` and `SizeOfImage`, which with the section names are what say a
    /// mapping in the guest *is* this image.
    pub timestamp: u32,
    pub size_of_image: u32,
}

/// Which shape of capture was read. The pair is the older form and is selected by code this bench
/// has never produced one for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SkCaptureForm {
    Vmrs,
    BinVsv,
}

/// What the capture says about the guest it was taken from, before anything is decoded.
///
/// **This is the half that separates "no Secure Kernel here" from "this did not work"**, and it is
/// reported whether or not the decode ran: a partition with VTLs `0x1` is a guest that had no VTL1
/// to capture, where `0x3` and a refused read is a capture whose VTL1 was not reachable.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkGuest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vp_count: Option<u32>,
    /// The VTLs the **partition** had enabled, as a bitmask the provider reports: `0x3` is VTL0 and
    /// VTL1, `0x1` is a guest with no Secure Kernel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_vtls: Option<String>,
    /// The same question for the virtual processor this session reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vp_vtls: Option<String>,
    /// Which VTL that processor was executing in when the capture was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_vtl: Option<u8>,
    /// The provider's own architecture code for the processor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<i32>,
    /// Questions the provider would not answer, by name. A capture with nothing to say and a
    /// provider that would not say are different facts, and a report that dropped the second would
    /// present it as the first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unanswered: Vec<SkUnanswered>,
}

/// One question the provider refused, and what it said.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkUnanswered {
    pub question: String,
    pub detail: String,
}

/// The decode itself: what was walked, what was found in it, and what it cost.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkDecode {
    /// The VTL1 page-table root, **read out of this capture**. Not reboot-stable: the same guest
    /// carries a different root on the next boot, which is why it is reported rather than assumed.
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_page: Option<SkRootPage>,
    /// Why the root page itself could not be read, which is a different failure from a walk that
    /// found nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_page_unreadable: Option<String>,
    pub walk: SkWalk,
    pub scan: SkScan,
    /// The mapping two independent structures agreed was `securekernel.exe`'s base, when one was
    /// found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<SkImage>,
    /// Every `KDBG` tag that was refused, and why. **A run where every tag was found and every one
    /// was refused is what these exist for**: without them it reads as a capture with no tags in it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<SkRejection>,
    /// The structural route to the list head, when it was asked for: find the loader entry whose
    /// `DllBase` is the base and follow its `Blink`, with no debugger data block involved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_check: Option<SkCrossCheck>,
    pub reads: SkReads,
}

/// What the root page holds, judged on all 4096 bytes.
///
/// Secure Kernel maps nothing in the low half, so its first entries are legitimately zero — judging
/// the page on its first sixteen bytes is what read it as empty for most of a session.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkRootPage {
    pub present_entries: usize,
    pub non_zero_bytes: usize,
    /// Indexes whose entry points back at this very page. Two builds measured here self-map at 388
    /// and at 309, and an unguarded descent through one of those re-enters the table 512× per level.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub self_map_indexes: Vec<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_present_index: Option<usize>,
    pub upper_half_present: usize,
}

/// How the four-level descent went, in counts.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkWalk {
    pub leaf_mappings: usize,
    /// Distinct 4 KiB frames those mappings cover, which is far smaller than the leaf count on a
    /// self-mapped tree.
    pub mapped_pages: u64,
    pub table_reads: u64,
    /// Tables whose entries were decoded, which is **higher** than the reads: one page serves at
    /// more than one level.
    pub tables_decoded: u64,
    /// Prefixes left unexpanded because the table was already expanded at this level. Counted
    /// rather than silent, and deliberately not a failure: complete virtual enumeration of a
    /// recursively self-mapped tree is combinatorial, and a `complete` that counted these would
    /// never be true.
    pub alias_prefixes_skipped: u64,
    /// Entries the processor would fault on rather than follow. Skipped, and counted.
    pub malformed_entries: u64,
    pub unreadable_tables: u64,
    pub complete: bool,
    /// Why it is not the whole tree, when it is not: a budget this walk imposes, or tables the
    /// source would not answer for. Two different things, and a reader checking one should not
    /// have to know about the other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<String>,
}

/// How the scan for PE headers went.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
pub struct SkScan {
    pub pages_scanned: u64,
    /// Pages a read did not answer for. **A page that could not be read is not a page without an
    /// image**: collapsing the two lets a refused read arrive as a clean negative.
    pub pages_unreadable: u64,
    pub pe_headers_found: usize,
    /// How many of those carry the image on disk this session was opened with.
    pub matching_the_image: usize,
    /// Whether the scan stopped at its own budget rather than at the end of the leaves.
    pub capped: bool,
}

/// The identified image, and the two landmarks inside it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkImage {
    /// Where the guest loaded it — the base every address in this session is relative to.
    pub base: String,
    /// The physical address that base maps to.
    pub gpa: String,
    pub size_of_image: u32,
    pub timestamp: u32,
    /// Bytes of the image the walk could gather, and pages of it that would not read.
    pub gathered_bytes: usize,
    pub pages_unreadable: usize,
    /// `KdDebuggerDataBlock`, found by its `KDBG` owner tag and vouched for by `KernBase`.
    pub block: String,
    /// The block's own `Size`. **Reported, never matched**: a needle built from a remembered value
    /// is what made an earlier scan report zero occurrences with the block three pages away, and
    /// the live reading disagrees with the same build's on-disk one.
    pub block_size: u32,
    /// `SkLoadedModuleList`, read out of the block's `PsLoadedModuleList` field rather than located
    /// independently — it is a bare `LIST_ENTRY` with no signature to search for.
    pub module_list: String,
    /// How many loader entries the list yielded at the open.
    pub modules: usize,
}

/// One `KDBG` hit that was refused, and why.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkRejection {
    pub at: String,
    pub why: String,
}

/// The structural cross-check: the same list head reached without reading a debugger data block.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkCrossCheck {
    /// Whether the two routes name the same head.
    ///
    /// **`None` is not a disagreement**, for [`SkLandmark::agrees`]'s reason: it is the structural
    /// route having found nothing to compare, or no identified image for it to be about. A `false`
    /// is the two routes naming different heads, which says the decode's own two witnesses are not
    /// about one structure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agrees: Option<bool>,
    /// The loader entry whose `DllBase` is the identified base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// The head its `Blink` points at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    pub pages_scanned: u64,
    pub pages_unreadable: u64,
    /// Why the structural route found nothing, and whether its budget is the reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Every physical read the decode made.
///
/// **Counted inside the read primitive**, so no consumer can bypass it: a run that found nothing
/// with a non-zero `failed` is a run whose negative has not been earned.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
pub struct SkReads {
    pub attempted: u64,
    pub failed: u64,
    /// Of those failures, the ones the source **refused** rather than could not perform — a read
    /// that answered success-with-`ReadIntercept` and zeros is protected memory, not a broken
    /// source.
    pub refused: u64,
    pub bytes: u64,
}

/// What became of the symbol half of this session.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkSymbolHalf {
    pub state: SkSymbolState,
    /// Why symbols are not loaded, when they were asked for and are not. The engine's own reason,
    /// naming the step that failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    /// The name symbols are qualified by, **as the engine named it** — never derived from the file
    /// name, which the engine mangles on collision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualifier: Option<String>,
    /// Where the engine has the image, which is its own `ImageBase` and not the guest's base. The
    /// rebase between the two is this session's arithmetic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<SymbolState>,
    /// The PDB the engine actually selected — the provenance any name out of this session travels
    /// with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdb: Option<CoordinatePdb>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_file: Option<String>,
    /// What the forced load said where it failed and the symbols were still worth keeping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload_error: Option<String>,
    /// **No types, and what the engine said instead.** The public `securekernel.pdb` carries no
    /// type information, so there is no type-driven structure walk over VTL1 in this session: the
    /// structures `src/sk.rs` decodes by hand are the ones there are. Each probe carries the
    /// engine's own reason, because a query that could not run and a PDB with no type records are
    /// one failed call from here and must not be reported as the same finding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_probes: Vec<SkTypeProbe>,
    /// The landmarks the decode found, asked for again of a PDB that has never seen the capture.
    /// Two independent routes to one address, which is this session's strongest self-check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub landmarks: Vec<SkLandmark>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SkSymbolState {
    /// The session was opened without `symbols`, so no engine was pointed at the image.
    NotRequested,
    Loaded,
    /// They were asked for and are not available; `refusal` says why, and the decode stands without
    /// them.
    Refused,
}

/// One type the engine was asked for, and what it answered.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkTypeProbe {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_id: Option<u32>,
    /// The engine's message where the probe did not answer. `No such interface supported` is the
    /// engine declining to service type queries for this module at all, which is a stronger reading
    /// than four names having been looked for and missed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

/// One address the decode and the PDB both have an answer for.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkLandmark {
    pub name: String,
    /// Where the decode found it in the guest.
    pub from_decode: String,
    /// Where the PDB puts it, rebased onto the guest's base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_symbols: Option<String>,
    /// Its offset into the image, which is the coordinate that survives a reboot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<String>,
    /// Whether the two routes name the same address. **`None` is not a disagreement**: a PDB with
    /// nothing to say about a name is a host without symbols for this build, not a broken decode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agrees: Option<bool>,
    /// What the engine calls the decode's own address — the same question asked in the other
    /// direction, which can fail differently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub named_by_decode: Option<String>,
    /// Why one of the two directions had no answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The VTL1 loader list, walked from the head the block named.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecureKernelModules {
    /// `SkLoadedModuleList` itself.
    pub head: String,
    pub modules: Vec<SkModule>,
    /// Whether the enumeration closed back on its head.
    pub complete: bool,
    /// Why it did not, when it did not — an unreadable entry, the entry limit, a null link, or a
    /// walk that left the list somewhere that is neither the head nor null.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<String>,
    /// Entries whose name could not be read. **Not the same as an entry with no name**, which the
    /// loader list legitimately has: reporting both as an empty string would let an enumeration be
    /// called complete while quietly omitting names.
    pub names_unreadable: u64,
}

/// One loader entry.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SkModule {
    /// The loader entry's own address.
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Why this entry's name could not be read, when it could not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_unreadable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_of_image: Option<u32>,
    /// Why the record itself could not be read — which is not the same as an entry whose *name*
    /// could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
}

/// Bytes read out of the guest's VTL1, by virtual address.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecureKernelRead {
    pub address: String,
    /// The physical address the first page of the range maps to, through the walk this session
    /// holds. Carried because it is the coordinate the source was actually asked for.
    pub gpa: String,
    pub requested_size: u32,
    pub read_size: u32,
    /// Uppercase hex, no separators — the same spelling `read_memory` uses.
    pub data: String,
    /// What the PDB calls the address, when this session has symbols and the address is inside the
    /// identified image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// One symbol, in the three coordinates a reader needs.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecureKernelSymbol {
    /// As the engine spells it, qualifier included.
    pub symbol: String,
    /// Where it is in the guest.
    pub address: String,
    /// Its offset into the image — the coordinate that survives a reboot and joins a disassembler.
    pub rva: String,
    /// Where the engine has it, at the image's own preferred base. Present so a figure taken from
    /// this session can be checked against a disassembler loaded at either base.
    pub engine_address: String,
    /// Bytes past the symbol, for a lookup by address. **Zero is the only value that says the
    /// address *is* the symbol** — the engine answers with the nearest preceding name at any
    /// address in the module.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub displacement: Option<u64>,
}
#[cfg(test)]
mod tests {
    use super::*;

    /// A field serde may leave out is one the schema must not call required.
    ///
    /// **The two are decided by different attributes and nothing makes them agree.** `schemars`
    /// reads a field as optional when it is an `Option` or carries `#[serde(default)]`;
    /// `#[serde(skip_serializing_if = ...)]` is what decides whether the key is *written*. A
    /// field with the second and neither of the first is required in the declared schema and
    /// absent from the payload, and a client that validates `structuredContent` against the
    /// `outputSchema` the same server handed it refuses the whole result -- not the field.
    ///
    /// Found by running `ioctl_map` against HEVD on a live ARM64 kernel: a dispatch routine that
    /// is a pure compare chain has no jump tables and nothing unresolved, and each of its cases
    /// has no length checks, so all three of `tables`, `unresolved` and `IoctlCase::evidence`
    /// were skipped and the answer -- 29 correctly recovered control codes -- was thrown away by
    /// the client with a schema error. `AccessEntry::rights` and `DeviceSecurity::links` were the
    /// same defect two tools away, found by this scan rather than by tripping over them.
    ///
    /// Scanned from the source because that is where the mistake is made and where the sixth one
    /// would be. Runtime cannot answer it: a skipped field is *absent*, and no value proves that
    /// some other value would not have skipped it.
    #[test]
    fn a_field_serde_may_skip_is_never_required_by_the_schema() {
        let source = include_str!("structured.rs");
        let (mut attribute, mut depth) = (String::new(), 0usize);
        let mut offenders = Vec::new();
        for line in source.lines() {
            let trimmed = line.trim();
            // Attributes wrap, so accumulate one until its brackets balance rather than assuming
            // rustfmt kept it on a line -- a wrapped one read as two is a silent pass.
            if depth > 0 || trimmed.starts_with("#[") {
                attribute.push_str(trimmed);
                depth += trimmed.matches('[').count();
                depth = depth.saturating_sub(trimmed.matches(']').count());
                continue;
            }
            let held = std::mem::take(&mut attribute);
            let Some(field) = trimmed.strip_prefix("pub ") else {
                continue;
            };
            let Some((name, rest)) = field.split_once(':') else {
                continue;
            };
            // An `Option` is optional to `schemars` however it is skipped, so it is exempt.
            if held.contains("skip_serializing_if")
                && !held.contains("default")
                && !rest.trim_start().starts_with("Option<")
            {
                offenders.push(name.to_string());
            }
        }
        assert!(
            offenders.is_empty(),
            "these fields are skipped when empty and required by the schema, so a result \
             without them fails its own outputSchema -- give each one `#[serde(default, ...)]`: \
             {offenders:?}"
        );
    }

    /// One address representation, and it is the lossless one.
    ///
    /// The three properties a consumer relies on: it round-trips a full 64-bit value (a JSON
    /// number would not, above 2^53), it is fixed width so lexical order matches numeric order,
    /// and it never carries the debugger's backtick — that form is text, and text is the other
    /// channel.
    #[test]
    fn addresses_have_one_lossless_representation() {
        assert_eq!(addr(0), "0x0000000000000000");
        assert_eq!(addr(0x9f), "0x000000000000009f");
        assert_eq!(addr(u64::MAX), "0xffffffffffffffff");
        // A kernel pointer past 2^53, which is where a JSON number starts lying.
        assert_eq!(addr(0xffff_8000_dead_beef), "0xffff8000deadbeef");
        assert_eq!(
            u64::from_str_radix(addr(0xffff_8000_dead_beef).trim_start_matches("0x"), 16),
            Ok(0xffff_8000_dead_beef)
        );
        assert!(addr(0xfffff803_1ab10000) < addr(0xffffffff_00000000));
        assert!(!addr(0xfffff803_1ab10000).contains('`'));
    }

    /// Both branches of an outcome are objects carrying `status`, which is what lets one output
    /// schema describe a result whichever way it went.
    #[test]
    fn an_outcome_is_discriminated_on_status() {
        let ok = serde_json::to_value(Outcome::Ok(SessionEnded {
            recovery_required: false,
            session_id: "sess-1".into(),
            released: true,
            worker_terminated: false,
            waited_ms: None,
            target_left_running: Some(true),
        }))
        .expect("serializes");
        assert_eq!(ok["status"], "ok");
        assert_eq!(ok["session_id"], "sess-1");
        assert_eq!(ok["released"], true);
        // The teardown's one irrecoverable fact, on the half a structured-aware client keeps.
        assert_eq!(ok["target_left_running"], true);
        // Absent rather than null: a consumer reading `waited_ms` gets "no answer", not "0ms".
        assert!(ok.get("waited_ms").is_none());

        let failed: Outcome<SessionEnded> = Outcome::failed_in(
            ErrorCategory::StaleSession,
            "`sess-9` is not a handle this server is holding",
            Some("sess-9".into()),
        );
        let failed = serde_json::to_value(failed).expect("serializes");
        assert_eq!(failed["status"], "error");
        assert_eq!(failed["error"]["category"], "stale_session");
        assert_eq!(failed["error"]["session_id"], "sess-9");
    }

    /// The category is a value, and every engine failure maps to one — checked here rather than
    /// left to a `_` arm, because a new failure kind silently becoming "debugger" is exactly the
    /// drift this field exists to prevent.
    #[test]
    fn every_engine_failure_has_a_category() {
        let cases = [
            (
                EngineError::Debugger("no".into()),
                ErrorCategory::Debugger,
                "debugger",
            ),
            (
                EngineError::Timeout("no".into()),
                ErrorCategory::Timeout,
                "timeout",
            ),
            (
                EngineError::Stale("no".into()),
                ErrorCategory::StaleSession,
                "stale_session",
            ),
            (
                EngineError::Lost("no".into()),
                ErrorCategory::WorkerLost,
                "worker_lost",
            ),
            (
                EngineError::Interrupted {
                    message: "no".into(),
                    engine_output: None,
                },
                ErrorCategory::Interrupted,
                "interrupted",
            ),
            (
                EngineError::NotRun("no".into()),
                ErrorCategory::NotRun,
                "not_run",
            ),
            (
                EngineError::InvalidArgument("no".into()),
                ErrorCategory::InvalidArgument,
                "invalid_argument",
            ),
            (
                EngineError::DebuggerWithOutput {
                    message: "no".into(),
                    engine_output: "zzzz\nCouldn't resolve error at 'zzz'\n".into(),
                },
                ErrorCategory::Debugger,
                "debugger",
            ),
        ];
        for (error, expected, wire) in cases {
            assert_eq!(ErrorCategory::of(&error), expected);
            assert_eq!(serde_json::to_value(expected).unwrap(), wire);
        }
    }

    /// A register's kind travels with its value, so a consumer never has to guess whether a
    /// string is a number or bytes.
    #[test]
    fn a_register_value_says_what_kind_of_value_it_is() {
        use dbgscope::dbgeng::RegisterValue as Engine;
        let int = RegisterValue::from(&Engine::Int(0xffff_8000_dead_beef));
        let json = serde_json::to_value(&int).unwrap();
        assert_eq!(json["kind"], "int");
        assert_eq!(json["value"], "0xffff8000deadbeef");

        let bytes = RegisterValue::from(&Engine::Bytes(vec![0x00, 0x1f, 0xff]));
        let json = serde_json::to_value(&bytes).unwrap();
        assert_eq!(json["kind"], "bytes");
        assert_eq!(json["bytes"], "001fff");

        let missing = RegisterValue::from(&Engine::Unavailable);
        assert_eq!(
            serde_json::to_value(&missing).unwrap(),
            serde_json::json!({ "kind": "unavailable" })
        );
    }

    /// A register holding a NaN or an infinity must not answer with `null`.
    ///
    /// JSON has no literal for either, and `serde_json` renders both as `null` — silently, so
    /// nothing on the server sees it happen. What reaches the client is then a `float` whose
    /// `value` is null: not the value, not valid against the schema this tool declares, and not
    /// something that deserializes back into the type it came from. A register legitimately holds
    /// these (uninitialised x87 state, an ARM64 `d0`), so they get a kind of their own with the
    /// exact bits beside the name.
    #[test]
    fn a_register_that_json_cannot_express_says_so_rather_than_saying_null() {
        use dbgscope::dbgeng::RegisterValue as Engine;
        let wire = |v: f64| serde_json::to_value(RegisterValue::from(&Engine::Float(v))).unwrap();

        let nan = wire(f64::NAN);
        assert_eq!(nan["kind"], "non_finite");
        assert_eq!(nan["value"], "nan");
        assert!(nan.get("value").is_some_and(|v| !v.is_null()));
        assert_eq!(wire(f64::INFINITY)["value"], "infinity");
        assert_eq!(wire(f64::NEG_INFINITY)["value"], "negative_infinity");
        // The bits are kept, so nothing about the register is lost in the retelling.
        assert_eq!(
            wire(f64::INFINITY)["bytes"],
            f64::INFINITY
                .to_le_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );

        // A finite float is untouched — it stays a number, which is the whole point of not
        // making every float a string.
        let finite = wire(1.5);
        assert_eq!(finite["kind"], "float");
        assert_eq!(finite["value"], 1.5);
    }

    /// The engine's three coverage states stay distinct across the seam: collapsing `deadline_truncated`
    /// into `partial` would tell a caller that waiting longer cannot help, when it is the one
    /// thing that would.
    #[test]
    fn pool_coverage_keeps_the_walks_own_reason() {
        use dbgscope::pool::query::WalkCoverage as Engine;
        for (engine, expected, wire) in [
            (Engine::Complete, AllocatorCoverage::Complete, "complete"),
            (
                Engine::BudgetExpired,
                AllocatorCoverage::DeadlineTruncated,
                "deadline_truncated",
            ),
            (Engine::Partial, AllocatorCoverage::Partial, "partial"),
        ] {
            assert_eq!(AllocatorCoverage::from(engine), expected);
            assert_eq!(expected.as_str(), wire);
            assert_eq!(serde_json::to_value(expected).unwrap(), wire);
        }
        let intentional = AllocatorCoverage::MatchLimitReached;
        assert_eq!(intentional.as_str(), "match_limit_reached");
        assert_eq!(
            serde_json::to_value(intentional).unwrap(),
            "match_limit_reached"
        );
    }

    #[test]
    fn allocator_layout_keeps_exact_image_pdb_and_structural_family() {
        let engine = dbgscope::allocator::LayoutProvenance {
            module: dbgscope::dbgeng::ModuleIdentity {
                name: "ntdll".into(),
                image_name: "ntdll.dll".into(),
                loaded_image_name: r"C:\Windows\System32\ntdll.dll".into(),
                symbol_file: r"C:\symbols\ntdll.pdb".into(),
                symbols: dbgscope::dbgeng::SymbolKind::Pdb,
                base: 0x7ffb_1234_0000,
                size: 0x234000,
                timestamp: 0x1234_5678,
                checksum: 0xabcdef,
            },
            fingerprint: "fnv1a64:0123456789abcdef".into(),
            semantic_family: dbgscope::allocator::VsSemanticFamily::AffinitySlots,
        };

        let wire = serde_json::to_value(AllocatorLayoutInfo::from(&engine)).unwrap();
        assert_eq!(wire["module"]["name"], "ntdll");
        assert_eq!(wire["pdb"], r"C:\symbols\ntdll.pdb");
        assert_eq!(wire["fingerprint"], "fnv1a64:0123456789abcdef");
        assert_eq!(wire["semantic_family"], "affinity_slot_vs");
        assert_eq!(wire["module"]["base"], "0x00007ffb12340000");
        assert_eq!(wire["module"]["symbols"], "pdb");
    }

    #[test]
    fn heap_requested_size_is_optional_rather_than_inferred_from_capacity() {
        let allocation = |requested_size| dbgscope::heap::HeapAllocation {
            heap: 0x10000,
            backend: dbgscope::heap::HeapBackend::Large,
            state: dbgscope::heap::HeapState::Allocated,
            header_address: 0x20000,
            user_address: 0x20000,
            capacity: 0x20000,
            requested_size,
            subsegment: None,
            size_class: 0x20000,
        };
        let unknown = serde_json::to_value(HeapAllocationInfo::from(&allocation(None))).unwrap();
        assert!(unknown.get("requested_size").is_none(), "{unknown}");
        let exact =
            serde_json::to_value(HeapAllocationInfo::from(&allocation(Some(0x1f234)))).unwrap();
        assert_eq!(exact["requested_size"], 0x1f234);
    }

    /// The gap figures answer the question `coverage` raises and cannot settle: `partial` says
    /// a walk fell short, and these say by how much. They have to come from the walk as numbers
    /// — the diagnostics cannot supply them, because they collapse messages by shape and the
    /// count beside a shape counts occurrences of *that shape*, not bytes or chunks.
    #[test]
    fn walk_gaps_carry_what_the_diagnostics_cannot() {
        let report = |stalls, refused_chunks| dbgscope::pool::query::PoolSnapshotReport {
            layout: Default::default(),
            total_chunks: 0,
            allocated_chunks: 0,
            coverage: dbgscope::pool::query::WalkCoverage::Partial,
            stopped_after_matches: None,
            diagnostics: dbgscope::pool::PoolDiagnostics::default(),
            stalls,
            refused_chunks,
            unplaced_bytes: 0,
        };

        // The ordinary walk meets none of this, and says so by saying nothing: five zeroes on
        // every pool answer would be noise on the answers that are fine.
        assert_eq!(
            WalkGaps::of(&report(dbgscope::pool::WalkStalls::default(), 0)),
            None
        );

        let gaps = WalkGaps::of(&report(
            dbgscope::pool::WalkStalls {
                pages: 3,
                skipped_bytes: 0x3000,
                recovered_bytes: 0x40000,
            },
            884,
        ))
        .expect("a walk that stalled has gaps to report");
        assert_eq!(gaps.stalled_pages, 3);
        assert_eq!(gaps.skipped_bytes, 0x3000);
        // The figure the whole measurement is for: committed memory read on the far side of a
        // stall, which a walk that abandoned the region at the first one reports as nothing.
        assert_eq!(gaps.recovered_bytes, 0x40000);
        assert_eq!(gaps.refused_chunks, 884);

        // Any one of them alone is still worth reporting — a walk can refuse chunks without
        // ever stalling, and reporting nothing there would hide the refusals entirely.
        assert!(WalkGaps::of(&report(dbgscope::pool::WalkStalls::default(), 1)).is_some());

        // The omission has to be asserted where it happens, on `WalkInfo`. `of` returning
        // `None` says nothing about whether the field then serialises as `"gaps": null`, which
        // would be a shape change on every healthy pool answer — the ones that are fine.
        let walk = |gaps| WalkInfo {
            coverage: AllocatorCoverage::Partial,
            stop_after_matches: None,
            chunks_walked: 0,
            allocated_chunks: 0,
            diagnostics_emitted: 0,
            diagnostic_categories: 0,
            gaps,
        };
        let quiet = serde_json::to_value(walk(None)).unwrap();
        assert!(quiet.get("gaps").is_none(), "{quiet}");
        let wire = serde_json::to_value(walk(Some(gaps))).unwrap();
        assert_eq!(wire["gaps"]["recovered_bytes"], 0x40000);
        assert_eq!(wire["gaps"]["refused_chunks"], 884);
    }

    #[test]
    fn heap_walk_gaps_use_the_shared_optional_shape() {
        let report = |stalls, refused_headers| dbgscope::heap::HeapWalkReport {
            coverage: dbgscope::pool::query::WalkCoverage::Complete,
            total_chunks: 0,
            allocated_chunks: 0,
            diagnostic_count: 0,
            unreadable_gaps: 0,
            uncommitted_gaps: 0,
            refused_headers,
            stalls,
            unplaced_bytes: 0,
        };

        let quiet = serde_json::to_value(HeapWalkInfo::from(&report(
            dbgscope::pool::WalkStalls::default(),
            0,
        )))
        .unwrap();
        assert!(quiet.get("gaps").is_none(), "{quiet}");

        let wire = serde_json::to_value(HeapWalkInfo::from(&report(
            dbgscope::pool::WalkStalls {
                pages: 2,
                skipped_bytes: 0x2000,
                recovered_bytes: 0x8000,
            },
            17,
        )))
        .unwrap();
        assert_eq!(wire["gaps"]["stalled_pages"], 2);
        assert_eq!(wire["gaps"]["refused_chunks"], 17);
    }

    /// A field's JSON type must not depend on its value.
    ///
    /// `symbols` and `kind` each have a branch for a code this build does not name, and the
    /// obvious spelling makes those branches objects while every other is a string. A consumer
    /// then reads the field correctly until the first target that reports something new — which
    /// is the worst possible moment to change shape. Both are tagged and flattened instead, so
    /// the field stays a string and the unnamed code arrives beside it.
    /// The wire contract of a PDB identity, which is four separate chances to produce a URL that
    /// 404s: the GUID's spelling, the age in **hex** rather than decimal, the two concatenated in
    /// that order, and `unmatched` appearing only when it is true.
    ///
    /// Offline, and next to the type, because the smoke tier can only assert this against whatever
    /// PDB a host happens to have resolved — and an age of 1 hides the hex/decimal confusion
    /// completely, which is exactly the value a real `nt` reports.
    #[test]
    fn a_pdb_identity_is_spelled_the_way_a_symbol_server_path_is() {
        let identity = |age, unmatched| {
            serde_json::to_value(PdbInfo::from(dbgscope::dbgeng::PdbIdentity {
                guid: "FE3F58BDA39D2FC13C370618D1DBDF22".into(),
                age,
                unmatched,
                file: r"c:\symbols\ntkrnlmp.pdb".into(),
            }))
            .expect("serializes")
        };

        // Age 26 is 0x1A: decimal and hex differ, which age 1 cannot show.
        let twenty_six = identity(26, false);
        assert_eq!(twenty_six["guid"], "FE3F58BDA39D2FC13C370618D1DBDF22");
        assert_eq!(twenty_six["age"], 26);
        assert_eq!(
            twenty_six["key"], "FE3F58BDA39D2FC13C370618D1DBDF221A",
            "the key appends the age in hex, not decimal"
        );
        assert!(
            twenty_six.get("unmatched").is_none(),
            "the ordinary case carries no flag: {twenty_six}"
        );

        assert_eq!(
            identity(1, true)["unmatched"],
            true,
            "a PDB that does not belong to the image has to say so"
        );
        // The local path the engine loaded is not on the wire: it is a fact about the debugger's
        // filesystem, and this record is for a client somewhere else.
        assert!(identity(1, false).get("file").is_none());
    }

    #[test]
    fn a_named_state_is_a_string_whether_or_not_it_is_one_we_know() {
        let module = |symbols| {
            serde_json::to_value(ModuleInfo {
                name: "nt".into(),
                image_name: "ntkrnlmp.exe".into(),
                loaded_image_name: None,
                start: addr(0xfffff803_1ab10000),
                end: addr(0xfffff803_1ab1b000),
                size: 0xb000,
                symbols,
                user_mode: false,
                timestamp: 0,
                checksum: 0,
                pdb: None,
                unloaded: false,
            })
            .expect("serializes")
        };
        assert_eq!(module(SymbolState::Pdb)["symbols"], "pdb");
        assert_eq!(module(SymbolState::Deferred)["symbols"], "deferred");
        let unknown = module(SymbolState::Other {
            symbol_type_code: 9,
        });
        assert_eq!(unknown["symbols"], "other");
        assert_eq!(unknown["symbol_type_code"], 9);

        let breakpoint = |kind| {
            serde_json::to_value(BreakpointInfo {
                id: 0,
                kind,
                address: Some(addr(0x1000)),
                expression: None,
                command: None,
                watch: None,
                thread: None,
                enabled: true,
                deferred: false,
                one_shot: false,
                pass_count: 1,
                passes_remaining: 1,
            })
            .expect("serializes")
        };
        assert_eq!(breakpoint(BreakpointKind::Code)["kind"], "code");
        let inline = breakpoint(BreakpointKind::Other { kind_code: 3 });
        assert_eq!(inline["kind"], "other");
        assert_eq!(inline["kind_code"], 3);
    }

    /// A walk's two nullable fields are **present and null**, never absent.
    ///
    /// They are the ones a caller reads to find the holes, which is the whole point of the tool,
    /// so an omitted key would make "the debugger could not read this" and "this object came back
    /// malformed" the same observation — and leave every client writing missing-key handling to
    /// read the ordinary answer. The rest of the module keeps `skip_serializing_if`, where an
    /// absence really is one.
    #[test]
    fn an_unreadable_value_is_a_null_not_a_missing_key() {
        let node = WalkNode {
            index: 0,
            address: addr(0x1000),
            next: None,
            fields: vec![WalkFieldValue {
                name: "value".into(),
                address: addr(0x1000),
                size: 8,
                value: None,
            }],
            readable: false,
        };
        let wire = serde_json::to_value(&node).unwrap();
        assert!(
            wire.get("next").is_some_and(serde_json::Value::is_null),
            "{wire}"
        );
        assert!(
            wire["fields"][0]
                .get("value")
                .is_some_and(serde_json::Value::is_null),
            "{wire}"
        );

        // The walk's own optionals keep the usual treatment: "there is no start" and "nothing
        // needed explaining" are absences, not findings.
        let walk = MemoryWalk {
            mode: WalkMode::List,
            start: None,
            requested: 1,
            walked: 1,
            unreadable: 1,
            nodes: vec![node],
            stopped: WalkStop::Complete,
            note: None,
        };
        let wire = serde_json::to_value(&walk).unwrap();
        assert!(wire.get("start").is_none(), "{wire}");
        assert!(wire.get("note").is_none(), "{wire}");
    }

    /// The word a module listing prints for a symbol state is the word its value carries.
    ///
    /// `modules` renders its own text now ([#120](https://github.com/glslang/windbg-mcp/issues/120)),
    /// so this column is written here rather than read out of `lm` — and a hand-written mapping
    /// beside a derived one is how `code_view` becomes `codeview` in the half a person reads. Every
    /// variant is walked, so a state added later fails this rather than diverging quietly.
    #[test]
    fn a_symbol_state_is_spelled_the_same_in_both_channels() {
        for state in [
            SymbolState::None,
            SymbolState::Deferred,
            SymbolState::Coff,
            SymbolState::CodeView,
            SymbolState::Pdb,
            SymbolState::Export,
            SymbolState::Sym,
            SymbolState::Dia,
        ] {
            let wire = serde_json::to_value(state).unwrap();
            assert_eq!(
                wire["symbols"],
                serde_json::Value::from(state.to_string()),
                "the rendered word and the serialised tag are one spelling: {wire}"
            );
        }

        // The one variant a tag cannot carry alone: the code travels with the word, in this
        // module's hex, so an unnamed symbol type is still identifiable in the text.
        let other = SymbolState::Other {
            symbol_type_code: 0x2a,
        };
        assert_eq!(other.to_string(), "other (0x2a)");
        assert_eq!(
            serde_json::to_value(other).unwrap()["symbol_type_code"],
            0x2a
        );
    }

    /// A chunk's state is four named values, and the fourth is not a kind of free.
    ///
    /// `Unreadable` is a limit of the walk — a Verifier guard page reads exactly that way — so a
    /// consumer testing "is this a use-after-free?" must be able to see it as neither allocated
    /// nor freed. Collapsing it either way turns "could not read" into a verdict.
    #[test]
    fn a_chunk_state_names_the_unreadable_case_separately() {
        let wire = |state| serde_json::to_value(state).unwrap();
        assert_eq!(wire(PoolChunkState::Allocated), "allocated");
        assert_eq!(wire(PoolChunkState::ReusableFree), "reusable_free");
        assert_eq!(wire(PoolChunkState::CachedFree), "cached_free");
        assert_eq!(wire(PoolChunkState::Unreadable), "unreadable");
    }

    /// A scan with nothing missing from it, as the base the cases below vary one field of.
    fn whole_scan() -> DriverHazards {
        DriverHazards {
            module: "mountmgr".into(),
            base: addr(0xfffff803_1ab10000),
            framework: None,
            sink_list_version: "2".into(),
            sinks: Vec::new(),
            privileged: Vec::new(),
            privileged_count: 0,
            in_function_privileged: 0,
            uncovered_privileged: 0,
            unverified_privileged: 0,
            scanned: vec![ScannedRange {
                section: ".text".into(),
                start: addr(0xfffff803_1ab11000),
                bytes: 0x8000,
            }],
            unreadable: Vec::new(),
            other_imports: 40,
            ordinal_imports: 0,
            unnamed_libraries: Vec::new(),
            imports_named_from: ImportsNamedFrom::ImportDirectory,
            stopped: None,
            cap_hit: false,
        }
    }

    /// **Each field that can shorten a hazard scan reaches its `shortfall`**, set one at a time.
    ///
    /// One at a time is the whole method: a case setting all three passes on any one of them, and
    /// two of these three were missing from the composite's hand-written list -- so a scan its own
    /// byte cap ended, and one over pages that would not read, were reported as *complete*
    /// sections. The second is the ordinary case on a dump, where an absent page would have read
    /// as a driver with no privileged instructions.
    #[test]
    fn every_field_that_shortens_a_scan_reaches_its_shortfall() {
        assert_eq!(
            whole_scan().shortfall(),
            None,
            "a scan that read every executable byte, over an import table it could name, is not \
             short of anything"
        );

        // **Which side**, not merely that there is one. `is_some()` per field was the assertion
        // that let one shared note qualify `sinks` and `privileged` together whichever had
        // actually fallen short: it is true of every cause, so it could not see the note claiming
        // the wrong one.
        let code_side = [
            (
                "the clock stopped it",
                DriverHazards {
                    stopped: Some(WalkHalt::Deadline),
                    ..whole_scan()
                },
            ),
            (
                "its own byte cap ended it -- a different remedy, the same side",
                DriverHazards {
                    cap_hit: true,
                    ..whole_scan()
                },
            ),
            (
                "it ran to the end over code it could not read, which is the case that turns a \
                 missing page into a driver with no privileged instructions",
                DriverHazards {
                    unreadable: vec![ScannedRange {
                        section: ".text".into(),
                        start: addr(0xfffff803_1ab19000),
                        bytes: 0x1000,
                    }],
                    ..whole_scan()
                },
            ),
        ];
        for (why, scan) in code_side {
            assert_eq!(
                scan.shortfall(),
                Some(Shortfall::Code),
                "a scan is short of the **code** when {why} -- and the import table was read \
                 whole, so which sinks are imported is not in doubt"
            );
        }

        let unnamed = DriverHazards {
            unnamed_libraries: vec!["FLTMGR.SYS".into()],
            ..whole_scan()
        };
        assert_eq!(
            unnamed.shortfall(),
            Some(Shortfall::Imports),
            "and short of the **imports** when a bound library's names were never read -- every \
             sink in it is one `sinks` does not have, while the code was decoded in full"
        );

        // **The import side has two channels and this is the second one**, which is the whole
        // reason it is a field rather than a number folded into `other_imports`: there it reached
        // this predicate as nothing at all, and a driver importing a sensitive export by ordinal
        // answered as a complete scan that found none.
        let by_ordinal = DriverHazards {
            ordinal_imports: 2,
            ..whole_scan()
        };
        assert_eq!(
            by_ordinal.shortfall(),
            Some(Shortfall::Imports),
            "an ordinal import is a name this image does not carry, so `sinks` is a lower bound \
             for the same reason a bound library makes it one"
        );

        // **And the third channel: an address-table slot that named nothing.** Named from the
        // table because the loader freed the import directory, a scan is short of its imports
        // exactly when a slot was bound to an address naming no export -- and is not short merely
        // for having been named that way.
        let from_the_table = |unnamed_slots| DriverHazards {
            imports_named_from: ImportsNamedFrom::ImportAddressTable {
                discarded_section: "INIT".into(),
                unnamed_slots,
            },
            ..whole_scan()
        };
        assert_eq!(
            from_the_table(1).shortfall(),
            Some(Shortfall::Imports),
            "a slot bound to no export is an import `sinks` does not have"
        );
        assert_eq!(
            from_the_table(0).shortfall(),
            None,
            "every slot named is a whole import table, whichever half it was read from"
        );

        let both = DriverHazards {
            unnamed_libraries: vec!["FLTMGR.SYS".into()],
            cap_hit: true,
            ..whole_scan()
        };
        assert_eq!(both.shortfall(), Some(Shortfall::Both));

        // **And each note qualifies its own side and says the other is not in doubt.** The
        // sentence is the part that was wrong, so it is asserted rather than left to read well.
        let imports = Shortfall::Imports.note();
        assert!(
            imports.contains("`sinks` is a lower bound") && imports.contains("`privileged` is not"),
            "the import-side note qualifies `sinks` and clears `privileged`: {imports}"
        );
        // And it names **both** channels, because one note serves either cause and a reader sent
        // to `unnamed_libraries` alone would find it empty on a scan short of ordinals.
        assert!(
            imports.contains("`unnamed_libraries`") && imports.contains("`ordinal_imports`"),
            "the import-side note names the two fields that say which channel it was: {imports}"
        );
        let code = Shortfall::Code.note();
        assert!(
            code.contains("`privileged`") && code.contains("is not qualified by it"),
            "the code-side note qualifies `privileged` and clears the sink set: {code}"
        );
        assert!(
            Shortfall::Both.note().contains("both sides"),
            "and the third says so rather than picking one"
        );
    }

    /// A map with nothing missing from it, as the base the cases below vary one field of.
    fn whole_map() -> IoctlMap {
        IoctlMap {
            images: Vec::new(),
            dispatch: CodeLocation {
                address: addr(0xfffff803_1ab12340),
                module: Some("mountmgr".into()),
                rva: Some("0x2340".into()),
                attribution_failed: false,
            },
            framework: None,
            code_proved: true,
            cases: Vec::new(),
            case_count: 0,
            tables: Vec::new(),
            unresolved: Vec::new(),
            untracked: Vec::new(),
            stopped: None,
            unproved: 0,
            cap_hit: false,
            unsettled: false,
            blind: 0,
        }
    }

    /// **Each field that can shorten an IOCTL map reaches its `shortfall`**, set one at a time.
    ///
    /// `blind` is the one this test is really for: it was added documented as making the map
    /// "incomplete in a way no other field says", and the composite's list of fields to check did
    /// not grow with it.
    #[test]
    fn every_field_that_shortens_a_map_reaches_its_shortfall() {
        assert_eq!(
            whole_map().shortfall(),
            None,
            "a map that settled over a routine it read entirely is the whole of it"
        );

        for (what, map) in [
            (
                "one the clock stopped",
                IoctlMap {
                    stopped: Some(WalkHalt::Deadline),
                    ..whole_map()
                },
            ),
            (
                "one a bound ended",
                IoctlMap {
                    cap_hit: true,
                    ..whole_map()
                },
            ),
            (
                "one whose beliefs never settled, where everything resting on a fact was discarded",
                IoctlMap {
                    unsettled: true,
                    ..whole_map()
                },
            ),
            (
                "one with instructions that would not decode, each a place a compare may be",
                IoctlMap {
                    blind: 3,
                    ..whole_map()
                },
            ),
            (
                "one where the control code stopped being followable, so a compare after it was \
                 a test on the code that could not be attributed",
                IoctlMap {
                    untracked: vec![CodeLocation {
                        address: addr(0xfffff803_1ab123a0),
                        module: Some("mountmgr".into()),
                        rva: Some("0x23a0".into()),
                        attribution_failed: false,
                    }],
                    ..whole_map()
                },
            ),
            (
                "and one with an indirect transfer nobody followed, which the renderer already \
                 calls a lower bound rather than the set",
                IoctlMap {
                    unresolved: vec![CodeLocation {
                        address: addr(0xfffff803_1ab12380),
                        module: Some("mountmgr".into()),
                        rva: Some("0x2380".into()),
                        attribution_failed: false,
                    }],
                    ..whole_map()
                },
            ),
        ] {
            assert!(
                map.shortfall().is_some(),
                "a map is short of its routine when it is {what}"
            );
        }

        // **And `unproved` is not one of them**, which is the distinction this predicate is at
        // risk of losing next: those cases were read and are reported, each saying of itself that
        // it is unproved. Weaker evidence about what is here is not something missing.
        let unproved = IoctlMap {
            unproved: 4,
            ..whole_map()
        };
        assert_eq!(
            unproved.shortfall(),
            None,
            "a map whose cases are unproved is the whole of the routine, less certainly"
        );
    }
}
