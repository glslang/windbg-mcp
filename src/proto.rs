//! The supervisor↔worker wire protocol.
//!
//! A debug session lives in its own child process (see [`crate::worker`]), so the work a tool
//! wants done has to survive being *serialized* — which is the one real constraint this
//! architecture imposes. The old in-process design marshalled a closure onto the engine thread;
//! a closure cannot cross a process boundary, so the closures became the variants of
//! [`EngineOp`].
//!
//! One line of JSON per message in each direction, on a **channel of the protocol's own**: a pair
//! of anonymous pipes the supervisor creates and the worker inherits, requests down one and
//! messages up the other. The worker's standard handles carry none of it.
//!
//! That is a correctness property, not tidiness. The channel used to be the worker's stdin and
//! stdout, which is the same stdout any code in that process can write to — DbgEng's own output
//! is captured through `IDebugOutputCallbacks` and never lands there, but an extension DLL that
//! prints to the console directly does. A stray *unterminated* line then swallowed the message
//! written after it, and the supervisor drops what it cannot parse: the reply is lost, and since
//! only a `Done` removes a waiter, the caller times out and its session stays busy — and so
//! unreclaimable — for the life of the server. One stray `printf` cost a session permanently.
//!
//! An anonymous pipe has no name to open and is reachable only through an inherited handle, so
//! nothing outside this pair of processes can write on it, and inside the worker nothing but
//! `worker::emit` holds it. "Stray output cannot corrupt a reply" is therefore a
//! property of the plumbing rather than a convention about who prints where — which is what lets
//! the framing stay line-delimited and cheap.

use std::num::NonZeroU32;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::batch::BatchOp;
use crate::kdconn::Connection;
use crate::target::Opening;
use crate::walk::WalkOp;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SymbolQuery {
    Exact { name: String },
    Nearest { expression: String },
    Pattern { pattern: String, limit: u32 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MemoryPattern {
    Bytes { kind: String, bytes: Vec<u8> },
    Pointer { value: u64 },
}

/// The stable key used to mutate one DbgEng event filter.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum EventFilterSelector {
    /// A non-exception event. These occupy the stable first range of the filter table.
    SpecificEvent { index: u32 },
    /// An exception, keyed by code because arbitrary-filter indexes move after removal.
    Exception { code: u32 },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum EventFilterExecution {
    Break,
    SecondChanceBreak,
    Output,
    Ignore,
    Remove,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum EventFilterContinuation {
    Handled,
    NotHandled,
}

/// One unit of debugger work, as it crosses the process boundary.
///
/// The variants are deliberately **tool-shaped, not DbgEng-shaped**. Several tools are more than
/// one engine call — `reachable_from_dispatch` disassembles a whole call graph, `run_to_address`
/// resolves an expression and then runs — and splitting those into per-primitive round trips
/// would let another call for the same session interleave between the parts, so the walk could
/// see a target that moved underneath it. One op is one indivisible job on the worker's engine
/// thread, which is exactly the guarantee the single queued closure used to provide.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EngineOp {
    /// Reader-side control only: retain a remote kernel controller on supervisor loss.
    PreserveKernel,
    // ---- openers: the first op sent to a freshly spawned worker ----
    OpenDump {
        path: String,
    },
    OpenTrace {
        path: String,
    },
    AttachKernelLocal,
    /// The one op carrying a **secret**. [`Connection`] serializes as the bare string it always
    /// was — this channel is a pair of anonymous pipes, and nothing outside these two processes
    /// can read it — but renders redacted everywhere else, so the `Debug` this enum derives
    /// cannot become the leak. See [`crate::kdconn`].
    AttachKernel {
        connection: Connection,
        #[serde(default)]
        experimental_break_on_connect: bool,
        /// This worker is the DbgEng half of the server-managed Secure Kernel KD composite.
        /// Its paired controller, not native KD's `qd`, owns target restoration and release.
        #[serde(default)]
        managed_secure_kernel_peer: bool,
    },
    AttachProcess {
        pid: u32,
        /// Executable basename resolved by the supervisor for a name-based attach. The worker
        /// revalidates it immediately before attaching.
        #[serde(default)]
        expected_name: Option<String>,
        /// Kernel creation time of the process selected by name. The worker opens that exact
        /// instance and holds its process object through attach, preventing PID reuse between the
        /// supervisor's selection and DbgEng's commit. Absent only for an explicit PID attach.
        #[serde(default)]
        expected_creation_time: Option<u64>,
    },
    Launch {
        command_line: String,
        #[serde(default)]
        working_directory: Option<String>,
        /// A complete replacement environment. `None` inherits; `Some([])` is deliberately empty.
        #[serde(default)]
        environment: Option<Vec<(String, String)>>,
        #[serde(default)]
        debug_children: bool,
    },
    /// Open a Hyper-V capture and decode the Secure Kernel in its VTL1 — `FOLLOWUPS.md` item 103,
    /// gate S3's opener.
    ///
    /// **The one opener whose target is not a debuggee.** What the worker ends up holding is a
    /// file, read through the SDK's saved-state provider, and the engine beside it has at most the
    /// *image* open so symbols can be resolved against it ([`crate::sksession`]). Everything the
    /// session can answer is decoded here, at the open, because a capture is a fixed snapshot: no
    /// later call re-reads it, and the whole decode travels back on this op's summary.
    ///
    /// Boxed for `clippy::large_enum_variant`: the request carries five paths and every
    /// [`WorkerRequest`] would otherwise pay for the largest thing any op can hold.
    OpenSecureKernel(Box<crate::sksession::Request>),
    /// The VTL1 loader list this session's decode walked.
    SkModules,
    /// `size` bytes of VTL1 at a guest virtual address, through the address space the walk found.
    ///
    /// Its own op rather than a flag on [`Self::ReadMemory`], and the reason is the whole of S3's
    /// refusal rule: `ReadMemory` reaches the **engine**, whose target in this session is the image
    /// on disk, so routing a VTL1 address through it would read a file and answer as though it had
    /// read the guest.
    SkRead {
        address: u64,
        size: u32,
    },
    /// A name resolved against the image, or the name of an address — both in the guest's
    /// coordinates, which is the rebase gate S2 exists for.
    SkSymbol {
        name: Option<String>,
        address: Option<u64>,
    },
    /// Bind the live Secure Kernel controller to a selected VP set. The opener validates provider
    /// identities and the build profile but does not alter guest execution; arming is separate.
    OpenSecureKernelLive(Box<crate::skdispatch::OpenRequest>),
    /// Open a server-managed Secure Kernel KD facade. The worker owns the live controller and
    /// named-pipe lifecycle; a background `SkKdServe` job gives WinDbg the execution lease.
    OpenSecureKernelKd(Box<crate::kdtarget::ManagedRequest>),
    /// Serve the generated KD pipe until the peer disconnects, a bound expires, or teardown asks
    /// the worker to release it. Submitted by the supervisor after a successful opener.
    SkKdServe,
    /// Save the VTL1 baseline and arm one to four guarded execution breakpoints.
    SkLiveArm {
        breakpoints: Vec<crate::sklive::BreakpointGuard>,
        #[serde(default)]
        mode: crate::sklive::ArmMode,
    },
    /// Pump the existing `vmwp` dispatcher until it holds the exact owned vector-1 event.
    SkLiveWait,
    /// Pause the selected VP, plant a transient guarded execute breakpoint at its measured RIP,
    /// and retain the resulting vector-1 event through the ordinary live wait path.
    SkLiveBreak,
    /// Re-read the complete evidence retained for the current stop without touching the target.
    SkLiveRegisters,
    /// Read live VTL1 through the validated page-table walk while the named stop is held.
    SkLiveRead {
        address: u64,
        size: u32,
    },
    /// Compare, replace and retain a small stopped VTL1 range for rollback before release.
    SkLiveWrite {
        epoch: crate::skcontrol::StopEpoch,
        write: crate::sklive::GuardedMemoryWrite,
    },
    /// Consume the current stop epoch and arm one step. CR3 writes use a bounded successor
    /// breakpoint; other instructions use trap flag.
    SkLiveStep {
        epoch: crate::skcontrol::StopEpoch,
        guard: crate::sklive::StepGuard,
    },
    /// Consume the current stop epoch, replace the guarded hardware breakpoint set while the
    /// dispatcher event is held, and resume armed for the next natural stop.
    SkLiveContinueToBreakpoints {
        epoch: crate::skcontrol::StopEpoch,
        breakpoints: Vec<crate::sklive::BreakpointGuard>,
    },
    /// Consume the current stop and plant up to 64 one-shot `INT3` patches under a VM-wide pause.
    /// The immediately following wait resumes until the owned vector-3 handler catches one.
    SkLiveContinueToSoftwareBreakpoints {
        epoch: crate::skcontrol::StopEpoch,
        instructions: Vec<crate::sklive::InstructionGuard>,
    },
    /// Consume the current stop epoch, restore the complete baseline and resume.
    SkLiveContinue {
        epoch: crate::skcontrol::StopEpoch,
    },
    /// Arm the exact-build M6 service trace and keep its wait/decode/restore loop on this worker's
    /// engine thread. The worker publishes [`WorkerMessage::ServiceTraceArmed`] only after every
    /// guard and hardware slot has been acknowledged.
    SkServiceTraceRun {
        epoch: crate::skcontrol::StopEpoch,
        trace_id: String,
        label: Option<String>,
        limits: crate::skservicetrace::TraceLimits,
    },
    /// Read the immutable completed prefix of the named service trace. The request reader answers
    /// non-stopping reads directly; a stopping read is queued only after it sets the shared stop
    /// bit and wakes the exact scoped wait, so its reply follows engine-thread restoration.
    SkServiceTraceRead {
        trace_id: String,
        stop: bool,
    },

    // ---- ordinary work ----
    CreateDump {
        path: String,
        content: crate::structured::DumpContent,
        overwrite: bool,
    },
    /// A raw command run with **no watchdog at all** — `index_trace`'s, and nothing else's.
    ///
    /// Every other command-executing tool takes [`Self::BoundedCommand`]. The split used to be
    /// wider and was decided on cost: dbgscope's watchdog polled a `done` flag on a 200ms sleep,
    /// so arming one rounded a command's runtime up to a multiple of that quantum and a 30ms
    /// point query became a 200ms one (`DECISIONS.md`, 2026-08-02). The watchdog parks on a
    /// condvar now, the quantum is gone, and the rule is the simpler one that measurement was
    /// always going to reach: bound everything except this.
    ///
    /// This one stays out because here the abort is worse than the wedge. `!ttdext.index -force`
    /// deletes an unloadable `.idx` before rebuilding it, so a Ctrl+Break part-way through can
    /// leave a trace with no usable index at all — and the long run is productive work rather
    /// than a runaway, which finishes and frees the session on its own.
    ///
    /// The criterion is **what an abort destroys**, not how long the command runs, which is what
    /// separates this from the other TTD tools. A `!tt` seek or a `ttd_*` query on an unindexed
    /// trace can also build an index and run long, but that one is in memory: breaking it in
    /// abandons work and damages nothing, so those are bounded like everything else.
    ///
    /// Named for what it is, rather than left as the general "raw command" door it was, because
    /// the way this split comes back is a tool added by copy-paste taking the unbounded path
    /// without anyone deciding to. `only_index_trace_runs_a_command_unbounded` in `server.rs` is
    /// what actually holds the line; the name is what makes it obvious at the call site.
    ///
    /// That test covers the **ops**, and it is only half the rule — a typed op can run a command
    /// too, which is how `set_breakpoint` stayed unbounded through the first draft of this change.
    /// `worker::tests::every_unbounded_execute_in_this_worker_is_accounted_for` is the
    /// other half, over the `Execute` calls themselves.
    UnboundedCommand {
        command: String,
    },
    /// A raw command bounded by dbgscope's watchdog, which Ctrl+Breaks the engine before the
    /// caller gives up rather than letting a runaway command pin the session.
    ///
    /// What crosses the boundary is **the caller's remaining patience**, not the watchdog
    /// deadline: how much of the tool call's budget was left when the supervisor wrote this
    /// request. The watchdog deadline is derived from it in the worker, because only the worker
    /// knows the other half — how long the request then sat in *its* queue behind a command
    /// already running. Deriving it on the supervisor's side (where a request is written the
    /// moment it is submitted, and waits on the far side of the pipe) would credit that wait to
    /// nobody, and a command that queued for most of the budget would then run a full budget
    /// *after* its caller had already given up. Filled in by the supervisor's pump; the value
    /// callers construct is ignored.
    BoundedCommand {
        command: String,
        patience_ms: u32,
    },
    /// A command plus the `WaitForEvent` pump that actually moves the target (`g`, `p`, `t`,
    /// and their TTD reverses).
    CommandAndWait {
        command: String,
        timeout_ms: u32,
    },
    /// The same run as [`Self::CommandAndWait`], **split at the point the target starts moving**:
    /// the worker reports [`WorkerMessage::Resumed`] once `Execute` has set the run state, and
    /// this op's own reply is the *stop*, whenever that arrives.
    ///
    /// One op rather than two — a "start" and a later "collect" — because the engine thread must
    /// be *inside* `WaitForEvent` for the target to move at all. `Execute` only sets the run
    /// state; nothing happens until something pumps, so a design where the worker returns to its
    /// queue between the two would resume a target that then sits still. The thread therefore
    /// stays in the pump for the whole run and the milestone is what crosses the pipe early.
    ///
    /// `timeout_ms` is the bound the *worker* breaks the target in at, and it is not the caller's
    /// patience: the whole point of this op is that its caller goes away and comes back, so a
    /// deadline sized from one tool call's clock would break in on a target the caller is still
    /// happy to leave running. It is what `continue_async` was asked for, and it is the only
    /// thing keeping the pump from being an unbounded wait nobody knows about.
    Resume {
        command: String,
        timeout_ms: u32,
    },
    /// The selected instruction pointer, context, and containing image coordinate.
    CurrentLocation {
        patience_ms: u32,
    },
    Evaluate {
        expression: String,
        #[serde(default)]
        context: Option<crate::structured::ContextSelector>,
        patience_ms: u32,
    },
    Symbols {
        query: SymbolQuery,
        #[serde(default)]
        context: Option<crate::structured::ContextSelector>,
        patience_ms: u32,
    },
    InspectType {
        module: String,
        name: String,
        #[serde(default)]
        address: Option<String>,
        max_bytes: u32,
        #[serde(default)]
        context: Option<crate::structured::ContextSelector>,
        patience_ms: u32,
    },
    Locals {
        context: crate::structured::ContextSelector,
        limit: u32,
        patience_ms: u32,
    },
    SetSourcePath {
        path: String,
        append: bool,
    },
    /// The user-mode processes this session holds, as typed engine/system id pairs.
    ///
    /// DbgEng uses its own small integer to select a process and the operating system uses a PID.
    /// They are different namespaces, so both cross the worker boundary and neither is inferred
    /// from the other. `limit` bounds only what is returned; the worker still counts the complete
    /// engine inventory so a short listing cannot read as the whole session.
    Processes {
        /// How many rows to return. Bounded by the supervisor before it gets here.
        limit: u32,
    },
    /// The threads in the current or explicitly selected process, in both id namespaces.
    Threads {
        /// A user-mode process to inspect. Kernel thread rows are processors and have no process
        /// selector in this first context contract.
        #[serde(default)]
        process: Option<crate::structured::ContextIdSelector>,
        /// How many rows to return. Bounded by the supervisor before it gets here.
        limit: u32,
    },
    /// A bounded, sectioned hang/deadlock survey over one user process or a kernel target's
    /// processor rows. Thread stacks, target-recorded CPU accounting and host wait chains fail
    /// independently; only a concrete closed WCT owner chain is called a deadlock.
    HangTriage {
        /// User-mode process to inspect. Omit for the selected process. Refused on kernel targets.
        #[serde(default)]
        process: Option<crate::structured::ContextIdSelector>,
        process_limit: u32,
        thread_limit: u32,
        frames: u32,
        /// Filled by the supervisor from the caller's remaining clock.
        patience_ms: u32,
    },
    /// Detect and load the target-matched SOS provider, then collect runtime, managed-thread,
    /// current managed stack and current exception evidence as independently statused sections.
    ManagedTriage {
        thread_limit: u32,
        frame_limit: u32,
        module_limit: u32,
        patience_ms: u32,
    },
    /// Run a bounded managed heap census, optionally listing objects matching one SOS type filter.
    ManagedHeap {
        #[serde(default)]
        type_filter: Option<String>,
        limit: u32,
        patience_ms: u32,
    },
    /// Inspect one managed object and optionally ask SOS for its GC roots.
    ManagedObject {
        address: u64,
        roots: bool,
        limit: u32,
        patience_ms: u32,
    },
    /// Query one user-mode virtual-memory region or list a bounded address range.
    VirtualMemory {
        #[serde(default)]
        process: Option<crate::structured::ContextIdSelector>,
        #[serde(default)]
        address: Option<u64>,
        start: u64,
        #[serde(default)]
        end: Option<u64>,
        limit: u32,
        patience_ms: u32,
    },
    /// Search a bounded user-mode address range while retaining unreadable and uncommitted holes.
    SearchMemory {
        #[serde(default)]
        process: Option<crate::structured::ContextIdSelector>,
        start: u64,
        size: u64,
        pattern: MemoryPattern,
        limit: u32,
        patience_ms: u32,
    },
    /// Enumerate a stopped live-local process's handles, or inspect one caller-supplied handle.
    Handles {
        #[serde(default)]
        process: Option<crate::structured::ContextIdSelector>,
        #[serde(default)]
        handle: Option<u64>,
        #[serde(default)]
        after: Option<u64>,
        limit: u32,
        patience_ms: u32,
    },
    /// Every call to the functions `patterns` name, across a TTD replay, as values; with `decode`,
    /// each call to a function with a declared signature decoded by it.
    TtdCalls {
        patterns: Vec<String>,
        limit: u32,
        decode: bool,
        patience_ms: u32,
    },
    /// Every access of the kinds `access` (TTD's `rwec` letters) names to `[start, end)`, across
    /// a TTD replay, as values.
    TtdMemory {
        start: u64,
        end: u64,
        access: String,
        limit: u32,
        patience_ms: u32,
    },
    /// A TTD replay's timeline: modules loaded and unloaded, threads created and ended,
    /// exceptions.
    TtdEvents {
        limit: u32,
        patience_ms: u32,
    },
    /// What a recorded program wrote to its standard streams — or, with `all_handles`, to every
    /// handle — read from the write calls' own buffers.
    TtdConsole {
        all_handles: bool,
        limit: u32,
        patience_ms: u32,
    },
    /// Code in `[start, end)` of a TTD replay that a recorded write produced before it ran, and
    /// code that ran with no recorded write to it, outside every image or changed in one.
    TtdWrittenCode {
        start: u64,
        end: u64,
        limit: u32,
        patience_ms: u32,
    },
    /// Where the value of a location in a TTD replay came from, traced back writer by writer.
    TtdOrigin {
        #[serde(default)]
        at: Option<TtdAt>,
        location: OriginQuery,
        max_steps: u32,
        patience_ms: u32,
    },
    /// The target's registers, as text (`r`) *and* as values.
    ///
    /// `all` is the caller's choice between the integer registers — which is what `r` prints, and
    /// what almost every question is about — and the whole bank including x87, vector and
    /// subregister views, which on x64 is several hundred entries and would otherwise ride along
    /// with every single call.
    Registers {
        all: bool,
    },
    /// Change one full integer register in an explicitly selected debugger context.
    WriteRegister {
        name: String,
        value: u64,
        #[serde(default)]
        expected: Option<u64>,
        #[serde(default)]
        context: Option<crate::structured::ContextSelector>,
    },
    /// The loaded modules, as values *and* as the listing rendered from them.
    ///
    /// `filter` is a module-name pattern, refused by the supervisor only when it is blank and
    /// normalised in the worker — where it has to be, because the pattern the values are matched
    /// by is the one the listing is rendered from, and [#120] left exactly one of each.
    ///
    /// `limit` is how many rows that listing prints in all — the loaded and unloaded halves share
    /// it — defaulted and clamped by the supervisor as every other row cap here is.
    ///
    /// `refresh` resynchronises the engine's inventory with the target before the listing is
    /// taken ([#85]). What it is *not* is a symbol-server operation — the reload is unqualified
    /// and unforced, so the modules it discovers are deferred rather than fetched.
    ///
    /// **It carries a `patience_ms`, and until `FOLLOWUPS.md` item 54 it said why it could not.**
    /// The reload is a direct engine call rather than a command, which by [`Self::Backtrace`]'s
    /// rule meant nothing could bound it — and that was an expectation rather than a measurement.
    /// Measured on a live ARM64 kernel over 115200-baud serial, the one link here slow enough for
    /// a reload to sit in: `SetInterrupt` ends one within milliseconds, so dbgscope's
    /// `reload_symbols_bounded` can carry the caller's clock. [`Self::ReadMemory`] made the same
    /// move for the same reason. The bound only spends anything on a **cold** reload — the first
    /// after an attach read 181 modules in 3.9s there, and a repeat 57ms from the engine's cache —
    /// and a reload stopped part-way leaves the inventory *smaller* than it started, which is what
    /// [`crate::structured::ModuleRefresh::stopped`] is for.
    ///
    /// [#85]: https://github.com/glslang/windbg-mcp/issues/85
    /// [#120]: https://github.com/glslang/windbg-mcp/issues/120
    Modules {
        #[serde(default)]
        filter: Option<String>,
        limit: usize,
        #[serde(default)]
        refresh: bool,
        patience_ms: u32,
    },
    /// The current thread's call stack, as values and as the listing rendered from them.
    ///
    /// One op rather than a raw `k` command because the answer this tool exists to give
    /// is each frame's `module` + `rva`, and that is two engine questions per frame — where the
    /// instruction is, and which image holds it — that only the worker can ask. It is the same
    /// walk [`Self::CrashTriage`] does, through the same helper, so the frames of the two tools
    /// are the same records rather than two renderings that agree by inspection.
    ///
    /// **The stack walk remains unbounded; the optional source lookups do not.** Walking frames
    /// and resolving their ordinary names are direct engine calls. An `interrupt` ends one that
    /// waits for symbols, and no time limit does (`FOLLOWUPS.md` item 56). When `source` is true,
    /// however, each additional file/line lookup runs through dbgscope's bounded symbol API and
    /// shares `patience_ms`.
    ///
    /// Which cuts the other way too, and is the half that was missed: a typed op that *does* run a
    /// command carries one. [`Self::SetBreakpoint`] is that case, and
    /// `worker::tests::every_unbounded_execute_in_this_worker_is_accounted_for` is what
    /// stops the next one being an accident. So the absence of a `patience_ms` here is a claim
    /// rather than a preference.
    ///
    /// **A claim about what can be bounded, though, and not about `Execute`** — which is how it was
    /// first written, because for a long time the two coincided. They have come apart three times
    /// since. `SetBreakpoint` kept its patience when its command became a direct engine call,
    /// because `SetInterrupt` reaches the symbolic resolve inside it. [`Self::ReadMemory`] gained
    /// one with no command in sight, because a read taken a page at a time can be stopped between
    /// pages ([dbgscope#95](https://github.com/glslang/dbgscope/issues/95)). And [`Self::Modules`]
    /// gained one when `SetInterrupt` was measured reaching the reload behind `refresh`, which this
    /// paragraph had listed as unboundable on the strength of its being a direct call. The question
    /// to ask of a new op is therefore whether anything can stop the call underneath it — not
    /// whether it runs text, and not whether it looks as though it could.
    Backtrace {
        /// How many frames to walk. Bounded by the supervisor before it gets here.
        frames: u32,
        /// A temporary process/thread selection, restored before the operation returns.
        #[serde(default)]
        context: Option<crate::structured::ContextSelector>,
        #[serde(default)]
        source: bool,
        patience_ms: u32,
    },
    /// Correlate one live x64 thread's ordinary, unwind, call-site and CET shadow-stack evidence.
    /// Collection and guarded thread selection remain on the worker's engine thread.
    StackLineage {
        /// How many frames to walk. Bounded by the supervisor before it gets here.
        frames: u32,
        /// Operating-system thread id, or `None` for the already-selected current thread.
        #[serde(default)]
        thread_system_id: Option<u32>,
        /// Register context to inspect: the selected current thread, or a dump's stored exception.
        #[serde(default)]
        context: crate::lineage::ContextSource,
    },
    /// A run of instructions, as values and as the listing rendered from them.
    ///
    /// One op rather than `u` for [`Self::Backtrace`]'s reason: the answer is each instruction's
    /// `module` + `rva`, which is the engine's own walk plus a containment test the worker has to
    /// make. `address` is still an *expression* — a symbol, `module+0x1c`, a register — because
    /// that is what a caller has, and only the worker can ask the debugger to evaluate it.
    ///
    /// The disassembly itself remains unbounded, as the `u` it replaces was: it is a direct
    /// engine walk. Optional per-instruction source lookups are separately bounded by the
    /// caller's remaining patience and report their own stopped state.
    Disassemble {
        /// The expression to start at, or `None` for the current instruction pointer.
        #[serde(default)]
        address: Option<String>,
        /// How many instructions to render. Bounded by the supervisor before it gets here.
        count: u32,
        /// Resolve a PDB source line for every returned instruction.
        #[serde(default)]
        source: bool,
        /// Bounds only the optional source work; the underlying disassembly remains a direct
        /// engine walk.
        patience_ms: u32,
    },
    /// Set a breakpoint and report it, plus what the session now holds.
    ///
    /// **Typed, since dbgscope#126.** This ran `bp <expression>` as text until then, on the
    /// reasoning that `bp`'s syntax was the point — a condition, a command string, `/1` for
    /// one-shot. That did not survive contact with the caller: two of those three need a quoted
    /// string, and quotes are exactly what `reject_command_breakers` refuses in the operand, so
    /// the only part of the syntax reachable through the tool was `/1`, which is one flag bit.
    /// What the text path did cost was real — the operand had to be screened because a `"` opens a
    /// command string WinDbg runs on every hit, and the id had to be recovered by diffing `bl`
    /// either side, since a successful `bp` prints nothing at all.
    ///
    /// So both halves are parameters now. [`Self::command`] is the one that could not be sent
    /// before at any price: it reaches the engine through `SetCommand`, where a `;` separates
    /// nothing and a `"` opens nothing, so there is nothing to escape and nothing to screen.
    ///
    /// **It keeps its `patience_ms`, and the reason is unchanged even though the command is gone.**
    /// A symbolic location is resolved *eagerly* by the engine — measured at 2445 ms for a cold
    /// `KERNELBASE!CreateFileW` over `srv*`, against 151 ms warm — so the block moved from an
    /// `Execute` a watchdog could Ctrl+Break to a direct engine call, and the question was whether
    /// anything could still reach it. `SetInterrupt` can, which is what
    /// `DebugEngine::set_breakpoint_bounded` is built on, so the bound survived the move. Typed ops
    /// around this one carry no patience because nothing there can be interrupted at all; this one
    /// is not an exception to that rule but an instance of it.
    SetBreakpoint {
        #[serde(default)]
        coordinate: Option<Box<crate::structured::ImageCoordinate>>,
        expression: String,
        /// A debugger command to run on every hit, as `bp`'s quoted trailing argument was.
        /// `ioctl_trace` is what needs it.
        #[serde(default)]
        command: Option<String>,
        /// Remove itself the first time it is hit — `bp /1`, as a flag.
        ///
        /// It was reachable before this op was typed, by putting `/1` in the expression, which
        /// worked only because the expression was interpolated into a command line. `/1` is not a
        /// location, so it cannot go there any more and has a parameter of its own.
        #[serde(default)]
        one_shot: bool,
        /// Stop only on the nth arrival — `bp`'s trailing `Passes` argument, reachable through the
        /// expression before for the same reason `/1` was. `None` and `Some(1)` are the same to
        /// the engine.
        #[serde(default)]
        pass_count: Option<u32>,
        /// Makes this a **data** breakpoint — `ba` — over the region it names, where `None` makes
        /// it a code one, `bp`.
        ///
        /// The last thing dbgscope#126 named that had no tool to reach it. The primitive has taken
        /// a [`crate::structured::WatchRequest`]'s worth of parameters since dbgscope#127 and the
        /// *read* side has reported them since — `BreakpointKind::Data` beside a `watch` — so a
        /// caller could see a data breakpoint it had no way to set except through `execute`.
        ///
        /// One field rather than a kind beside a watch, for the reason
        /// [`crate::structured::WatchRequest`] is one object: the combination that cannot exist —
        /// a data breakpoint with nothing to watch — is then not spellable.
        #[serde(default)]
        watch: Option<crate::structured::WatchRequest>,
        patience_ms: u32,
    },
    /// Every breakpoint the session holds — `bl`, as values.
    ///
    /// **No `patience_ms`, and that is the rule rather than an omission.** A listing is a walk of
    /// the engine's own breakpoint objects with nothing in it that can block on a symbol server or
    /// a KD round trip per row, so there is nothing for a watchdog to break into.
    /// [`Self::SetBreakpoint`] carries one because resolving a *location* can block; the ops
    /// around it carry none for this reason, and this is one of them.
    Breakpoints,
    /// Arm or disarm one existing breakpoint and read its state back.
    SetBreakpointEnabled {
        id: u32,
        enabled: bool,
    },
    /// Remove breakpoints by id, or every one the session holds — `bc`.
    ///
    /// `None` is all of them, and the tool never leaves that to a default: `clear_breakpoints`
    /// refuses a call that names neither ids nor `all`, so "remove everything" is something a
    /// caller said rather than something an omitted field meant. By the time it is an op, the
    /// choice has been made.
    ClearBreakpoints {
        #[serde(default)]
        ids: Option<Vec<u32>>,
    },
    /// A range of target memory, as bytes and as a hex dump.
    ///
    /// **It carries a `patience_ms`, and it did not until
    /// [dbgscope#95](https://github.com/glslang/dbgscope/issues/95).** By the rule
    /// [`Self::Backtrace`] states, the absence of one is a claim that nothing can bound this op —
    /// and for a typed read that claim was true while `read_memory` was a single `ReadVirtual`
    /// with nothing between its start and its return. It is false now: a bounded read takes the
    /// range a page at a time and checks the deadline before each one, so the bound exists and
    /// this op has to carry the caller's clock to it. The same move [`Self::SetBreakpoint`] made
    /// when `set_breakpoint_bounded` appeared, and for the same reason — an op is bounded when the
    /// call underneath it can be, not when it happens to run a command.
    ///
    /// What it buys is the megabyte. `MAX_READ_BYTES` allows 1 MiB in one call, which over a KD
    /// link is seconds of wire and, on a link that is up but slow, longer than the caller waits —
    /// leaving this worker inside a read nobody is listening for. The residual is one page, since
    /// that is the granularity the deadline is observed at; a small read is still a single
    /// `ReadVirtual` and is bounded in name only, which is honest and costs nothing where such a
    /// read is one round trip anyway.
    ReadMemory {
        #[serde(default)]
        coordinate: Option<Box<crate::structured::ImageCoordinate>>,
        address: String,
        size: u32,
        patience_ms: u32,
    },
    /// Compare, write and read back one bounded virtual-memory range.
    WriteMemory {
        #[serde(default)]
        coordinate: Option<Box<crate::structured::ImageCoordinate>>,
        address: String,
        data: Vec<u8>,
        #[serde(default)]
        expected: Option<Vec<u8>>,
        #[serde(default)]
        context: Option<crate::structured::ContextSelector>,
        patience_ms: u32,
    },
    /// DbgEng's specific-event and exception-filter table.
    EventFilters,
    /// Change one event filter and return its readback.
    SetEventFilter {
        selector: EventFilterSelector,
        execution: EventFilterExecution,
        continuation: EventFilterContinuation,
    },
    /// A structure traversal: a list of addresses, an array, or a pointer chain, with named
    /// fields read out of every node ([`crate::walk`]).
    ///
    /// One indivisible job for the usual reason and one of its own. The usual one: it is up to a
    /// thousand reads, and letting another call for the same session interleave would let the
    /// table describe a target that moved between its rows. Its own: the walk is a **long run of
    /// reads with no command behind it**, so dbgscope's watchdog — which bounds an `Execute` —
    /// has nothing to bound. The only thing that keeps it inside its caller's wait is the
    /// deadline it checks between nodes, and that arithmetic needs the queue wait only the worker
    /// can see.
    ///
    /// `patience_ms` lives inside [`WalkOp`], filled in and derived exactly as
    /// [`Self::BoundedCommand`]'s is.
    Walk(WalkOp),
    SymbolPath {
        setting: SymbolPathSetting,
        reload: String,
    },
    RunToAddress {
        #[serde(default)]
        coordinate: Option<Box<crate::structured::ImageCoordinate>>,
        address: String,
        timeout_ms: u32,
    },
    Reachability(ReachabilityOp),
    /// What a driver's image says it can do: which sensitive APIs it imports and where each is
    /// called, and which privileged instructions its code contains.
    ///
    /// One indivisible job for the same reason [`Self::Reachability`] is: it decodes a driver's
    /// whole executable image, which is a run of engine calls rather than one, and letting another
    /// call for this session interleave would put two readers on one engine thread.
    DriverHazards {
        /// The module to scan, as `lm m <module>` matches it.
        module: String,
        /// Whatever is left of the caller's own clock when this reaches the front of the queue,
        /// filled in by the supervisor's pump.
        patience_ms: u32,
    },
    /// Every site in one image whose decoded control flow reaches one address — the reverse of
    /// [`Self::Reachability`], and about an **internal** address rather than an import.
    ///
    /// One indivisible job for the same reason [`Self::DriverHazards`] is: it decodes a whole
    /// executable image, which is a run of engine calls rather than one.
    Xrefs {
        /// The module to scan, as the module inventory names it. The image holding the target
        /// unless the caller named another.
        module: Option<String>,
        /// The target, exactly as the caller gave it: an absolute address or expression, or a
        /// module and RVA. Resolved in the worker, which is the side with an engine.
        address: Option<String>,
        target_module: Option<String>,
        rva: Option<String>,
        /// Whatever is left of the caller's own clock when this reaches the front of the queue,
        /// filled in by the supervisor's pump.
        patience_ms: u32,
    },
    /// What decides who may open a device: the `_DEVICE_OBJECT`'s **own** security descriptor,
    /// the two words of device flags that qualify it, and the symbolic links that reach it.
    ///
    /// **Its own, and not its object header's**, which for a device is null. The `Device` object
    /// type carries `TypeInfo.SecurityProcedure = nt!IopGetSetSecurityObject`, so the kernel keeps
    /// the descriptor in the body and checks it there. Reading the header's field instead reports
    /// every guarded device as having none at all -- which is what this sentence used to describe,
    /// and what a live target caught the implementation doing.
    ///
    /// One indivisible job for the reason [`Self::Reachability`] is, and more plainly than any of
    /// them: it walks the object namespace, reads a descriptor out of pool, and lists a directory
    /// resolving every link in it. That is hundreds of reads of a namespace another call could
    /// move underneath it.
    DeviceSecurity {
        /// The object path, as `!object` would take it -- `\Device\MountPointManager`. A
        /// symbolic link is followed once, so the name a user-mode caller knows works too.
        device: String,
        /// Whatever is left of the caller's own clock when this reaches the front of the queue,
        /// filled in by the supervisor's pump.
        patience_ms: u32,
    },
    /// Everything this server can say about one driver, from its driver object outward.
    ///
    /// One indivisible job, and the most plainly so of any of them: it walks the object namespace
    /// to a driver object, follows the chain of devices it created reading a security descriptor
    /// out of pool for each, disassembles its IOCTL dispatch routine and parses its whole image.
    /// That is four analyses over one target, and letting another call for this session interleave
    /// would let them describe four different moments.
    DriverSurface {
        /// The driver object: a path (`\\Driver\\mountmgr`), or the bare name under `\\Driver` or
        /// `\\FileSystem`.
        driver: String,
        /// Whatever is left of the caller's own clock when this reaches the front of the queue,
        /// filled in by the supervisor's pump.
        patience_ms: u32,
    },
    /// Which control codes a driver's dispatch routine accepts, recovered from its own code.
    ///
    /// One indivisible job for the reason [`Self::Reachability`] is: it disassembles a function
    /// and reads the image behind it, which is a run of engine calls rather than one.
    IoctlMap {
        /// The dispatch routine, as a symbol or an address -- what `uf` would take.
        dispatch: String,
        /// Whatever is left of the caller's own clock when this reaches the front of the queue,
        /// filled in by the supervisor's pump.
        patience_ms: u32,
    },
    /// An IRP's current stack location, `!irp` — with the IRP itself defaulted **here** rather than
    /// by the caller.
    ///
    /// `irp` is `None` when the caller wants the one a dispatch routine was entered with, and that
    /// is the whole reason this is an op rather than a [`Self::BoundedCommand`] the supervisor
    /// builds: where a dispatch routine's second argument lives is the *target's* calling
    /// convention, and only the worker can ask which one that is. Built as a command line the
    /// supervisor had to hardcode one, so it hardcoded x64's `@rdx` and a caller on any other
    /// target got a register that is not there.
    IrpStack {
        /// The IRP, as an expression the debugger evaluates, or `None` for the dispatch entry's
        /// own argument.
        #[serde(default)]
        irp: Option<String>,
        /// Whatever is left of the caller's own clock when this reaches the front of the queue,
        /// filled in by the supervisor's pump.
        patience_ms: u32,
    },
    /// A logging breakpoint on a dispatch routine that prints each control code and continues.
    ///
    /// [`Self::SetBreakpoint`] with a command the *worker* writes, for [`Self::IrpStack`]'s reason
    /// and one more: the command dereferences the IRP at fixed offsets, so it is wrong on a target
    /// whose `_IRP` has a different layout as well as on one whose second argument is elsewhere.
    /// The supervisor can know neither.
    IoctlTrace {
        /// The dispatch routine, as a symbol or an address — what `bp` would take.
        dispatch: String,
        /// Whatever is left of the caller's own clock when this reaches the front of the queue,
        /// filled in by the supervisor's pump. Carried for the reason [`Self::SetBreakpoint`]
        /// carries one: the symbolic location is resolved eagerly and `SetInterrupt` reaches it.
        patience_ms: u32,
    },
    /// A pool query. Like [`Self::Reachability`] this is one indivisible job: a query may have
    /// to walk every pool page, and letting another call for the same session interleave would
    /// let the walk describe a target that moved underneath it.
    ///
    /// `patience_ms` is the caller's remaining patience, filled in and derived exactly as
    /// [`Self::BoundedCommand`]'s is, and for the same reason: a walk that outlives its caller is a
    /// walk nobody is waiting for holding a session nobody can use. Without it the walk takes
    /// dbgscope's `DEFAULT_WALK_BUDGET`, which knows nothing about this server's deadline and is
    /// wrong in both directions — too long for a host configured with a short
    /// `WINDBG_MCP_CALL_TIMEOUT_SECS`, and needlessly short for the default one, where it stops
    /// with minutes still to spend and hands back a partial snapshot.
    Pool {
        query: PoolOp,
        patience_ms: u32,
    },
    /// Arm a trace of one driver's pool allocations: a breakpoint on each pool-allocator call site
    /// in its readable code and one after it, and a breakpoint callback that records each call as
    /// the target runs. Replaces a trace the session already holds. Records nothing by itself --
    /// the allocations are made during whatever run comes next.
    PoolTraceArm {
        /// The driver, as `modules` names it.
        module: String,
        /// How many allocations to record before stopping the target.
        limit: usize,
        /// The scan that finds the call sites is a whole-image decode, bounded like
        /// [`Self::DriverHazards`]'s.
        patience_ms: u32,
    },
    /// What the session's pool trace has recorded, and with `stop`, disarm it.
    PoolTraceRead {
        stop: bool,
    },
    /// Arm one exact-build breakpoint at `nt!VslpEnterIumSecureMode` and record its x64 calling
    /// context as VTL0 enters VTL1. The target is not resumed by this operation.
    SkCallTraceArm {
        /// A bounded caller label copied into every report so a guest workload can carry the same
        /// identifier without the debugger inferring one from timing.
        label: Option<String>,
        /// How many calls to retain before stopping the target.
        limit: usize,
        /// Bounds the symbol resolve that places the breakpoint.
        patience_ms: u32,
    },
    /// Read the VTL0 Secure Kernel calls retained by this session and optionally disarm the trace.
    SkCallTraceRead {
        stop: bool,
    },
    /// Arm exact-build software breakpoints on `HvCallVtlCall` and `HvCallVtlReturn` in a
    /// separate hypervisor KD worker. The target is not resumed by this operation.
    HvTransitionTraceArm {
        label: Option<String>,
        limit: usize,
        patience_ms: u32,
    },
    /// Read authoritative VTL selections and saved-state coordinates retained by this worker.
    HvTransitionTraceRead {
        stop: bool,
    },
    /// A user-mode Segment Heap query, with the same queue-aware deadline and interrupt
    /// semantics as [`Self::Pool`].
    Heap {
        query: HeapOp,
        patience_ms: u32,
    },
    /// Everything a bug check is, in one job: the code and its four parameters, the crashing
    /// stack with each frame attributed to a module, the process — and, when `analyze` is set,
    /// `!analyze -v`'s own conclusions beside them ([`crate::triage`]).
    ///
    /// Indivisible for the usual reason and one more. The usual one: it is half a dozen engine
    /// calls, and a stack walk whose module attribution came from a target that moved in between
    /// would report frames against the wrong load bases — which is the single field this tool
    /// exists to get right. The extra one: `analyze` is a *command*, so the caller's patience has
    /// to be spent across the gathering and the analysis together, and only one side of the pipe
    /// can do that arithmetic.
    ///
    /// `patience_ms` is the caller's remaining patience, filled in exactly as
    /// [`Self::BoundedCommand`]'s is. It bounds the `!analyze` only — the typed reads are bounded
    /// by the dump, not by a watchdog — so a triage that runs out of clock still answers with
    /// everything the engine gave it and an analysis that says why it is missing.
    CrashTriage {
        /// How many stack frames to walk. Bounded by the supervisor before it gets here.
        frames: u32,
        /// Whether to run `!analyze -v` at all.
        analyze: bool,
        patience_ms: u32,
    },
    /// A user-mode fault as fields: the exception record, what kind of fault it is, the thrown
    /// object where there was one, and the crashing stack ([`crate::fault`]).
    ///
    /// [`Self::CrashTriage`]'s counterpart, and indivisible for a sharper version of the same
    /// reason. The reads chain: the record's parameters name a `ThrowInfo` whose RVAs are relative
    /// to an image base in the *same* record, and the stack scan that finds a buried throw is
    /// bounded by a stack pointer read from the stored context. A target that moved between any
    /// two of those would have the later read resolved against state the earlier one did not
    /// describe — and the result would be a plausible answer rather than an error, which is the
    /// failure mode this whole tool exists to avoid.
    ExceptionTriage {
        /// How many stack frames to walk. Bounded by the supervisor before it gets here.
        frames: u32,
        /// Whether to scan the crashing thread's stack for a C++ throw the fault buried.
        ///
        /// On by default and worth being able to turn off: it is the only *search* here, and on a
        /// target whose stack is large and mostly unreadable it is reads that buy nothing.
        scan_stack: bool,
        /// The bound of listing a recording's exceptions, which only a replay needs.
        patience_ms: u32,
    },
    /// A whole transaction: ordered steps, their assertions, and the rollback block that runs
    /// whatever happens to them ([`crate::batch`]).
    ///
    /// The most emphatic case for one op being one indivisible job. The point of a batch is that
    /// the caller's timeout cannot land between a mutation and its undo — which is only true
    /// because the sequence crosses the boundary once, as a value, and the worker owns the
    /// deadline. Splitting it into per-step round trips would put the client back in the middle
    /// of it, which is the design this replaces.
    Batch(BatchOp),
    /// Ctrl+Break whatever this worker's engine is running, and answer without going near the
    /// engine thread.
    ///
    /// **The second op the reader acts on where it reads it**, and here it is the entire point
    /// rather than an ordering detail: an interrupt queued behind the operation it is meant to stop
    /// would be read after that operation ended, which is a request that can never do anything.
    /// So this one is answered by the reader outright and never queued at all.
    ///
    /// **`job` is `None` for a caller that names only a session, and `Some` for one that holds a
    /// run.** The `interrupt` tool is the first: it names a session, and which job that session is
    /// running is decided inside the worker between the request being written and it being read,
    /// so the binding is made where the answer is — the reader reads the running job and raises
    /// the interrupt under one lock, and the engine thread clears that job under the same lock and
    /// drains anything still pending before it starts the next one. An interrupt therefore reaches
    /// the job that was running when it arrived, or nothing at all; it can never land on the one
    /// after it.
    ///
    /// `break_in` is the second, and for it that guarantee is not enough. Its caller holds a
    /// handle to *one run*, the supervisor knows which job that run is, and the run may have
    /// stopped between the check and this request arriving — so an unbound interrupt would be
    /// bound here to whatever the worker had started next: a queued `pool_census`, or the run
    /// after this one. Naming the job makes the reader refuse rather than rebind. The id is the
    /// supervisor's own, never a client's, so this is not a new thing for a caller to get wrong.
    ///
    /// What it cannot do is bounded by `SetInterrupt` itself: a live-kernel wait whose target has
    /// never connected does not poll, so an `attach_kernel` parked on a dead link is unreachable
    /// this way and only [`Self::EndSession`] ends it.
    Interrupt {
        /// The job this break is for, or `None` for "whatever is running".
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job: Option<u64>,
    },
    /// Release the target. The supervisor tears the worker down afterwards — under
    /// process-per-session a worker outlives its target for no reason.
    ///
    /// **The one op that acts before it is dequeued.** Every other variant is nothing until the
    /// engine thread reaches it, but a [`Self::Batch`] can be running when this arrives, and this
    /// would then queue behind every step it has left — so the grace would expire mid-transaction
    /// and the worker be terminated with the target still patched. The worker's *request reader*
    /// therefore acts on this one where it reads it: it tells any running batch to stop at its
    /// next step and roll back ([`WorkerMessage::RollingBack`], which says how long that leaves),
    /// and only then queues the op for the engine thread, which reaches it with the transaction
    /// already unwound. The reader can do that because it is never blocked by the engine — it
    /// drains this channel into an in-process queue and nothing more.
    ///
    /// Carrying the signal on *this* op rather than on one of its own is what keeps it honest: a
    /// request the session's gate refuses never reaches the worker, so nothing can tell a batch to
    /// stop except a teardown that is really happening — and every request that does reach the
    /// worker is followed by the supervisor terminating it, so the flag it sets cannot outlive the
    /// session it belongs to.
    ///
    /// It does not interrupt a step already inside DbgEng; the batch stops at the next step
    /// boundary. Interrupting the engine itself is a different mechanism (`SetInterrupt`, bound to
    /// job identity) and is not this.
    EndSession,
}

/// A symbol-path mutation that can be applied to either one session or a worker before it opens
/// its target.
///
/// `reload` is deliberately not part of this value. It belongs to the session the caller changed:
/// replaying a module-qualified reload in an unrelated future target could fail its open for a
/// module it does not even contain. A worker given this as startup state applies it before the
/// target is opened, so that target loads against the configured path without a replayed reload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolPathSetting {
    pub path: String,
    pub append: bool,
}

/// A TTD position on the wire: `Sequence:Steps`, as two numbers rather than TTD's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TtdAt {
    pub sequence: u64,
    pub steps: u64,
}

/// What `ttd_origin` traces: bytes of memory, or a register.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OriginQuery {
    Memory { address: u64, size: u32 },
    Register { name: String },
}

impl EngineOp {
    /// The `patience_ms` this op carries, for the supervisor's pump to fill in as it writes the
    /// request — or `None` for an op that derives no deadline from its caller's.
    ///
    /// Named here, next to the variants, rather than as a `match` inside [`crate::engine::pump`],
    /// because the failure it prevents is silent: a variant that grows a `patience_ms` and is not
    /// added to that `match` compiles, ships, and takes whatever the field's default happens to
    /// be. That is exactly what [`Self::Pool`] did — it carried none at all and quietly took
    /// dbgscope's default walk budget instead of this server's deadline.
    pub fn patience_slot(&mut self) -> Option<&mut u32> {
        match self {
            Self::BoundedCommand { patience_ms, .. }
            | Self::CurrentLocation { patience_ms }
            | Self::Evaluate { patience_ms, .. }
            | Self::Symbols { patience_ms, .. }
            | Self::InspectType { patience_ms, .. }
            | Self::Locals { patience_ms, .. }
            | Self::Backtrace { patience_ms, .. }
            | Self::Disassemble { patience_ms, .. }
            | Self::SetBreakpoint { patience_ms, .. }
            | Self::ReadMemory { patience_ms, .. }
            | Self::WriteMemory { patience_ms, .. }
            | Self::Modules { patience_ms, .. }
            | Self::Pool { patience_ms, .. }
            | Self::Heap { patience_ms, .. }
            | Self::CrashTriage { patience_ms, .. }
            | Self::ExceptionTriage { patience_ms, .. }
            | Self::HangTriage { patience_ms, .. }
            | Self::ManagedTriage { patience_ms, .. }
            | Self::ManagedHeap { patience_ms, .. }
            | Self::ManagedObject { patience_ms, .. }
            | Self::VirtualMemory { patience_ms, .. }
            | Self::SearchMemory { patience_ms, .. }
            | Self::Handles { patience_ms, .. }
            | Self::TtdCalls { patience_ms, .. }
            | Self::TtdMemory { patience_ms, .. }
            | Self::TtdEvents { patience_ms, .. }
            | Self::TtdConsole { patience_ms, .. }
            | Self::TtdOrigin { patience_ms, .. }
            | Self::TtdWrittenCode { patience_ms, .. }
            | Self::Walk(WalkOp { patience_ms, .. })
            | Self::Reachability(ReachabilityOp { patience_ms, .. })
            | Self::DriverHazards { patience_ms, .. }
            | Self::PoolTraceArm { patience_ms, .. }
            | Self::SkCallTraceArm { patience_ms, .. }
            | Self::HvTransitionTraceArm { patience_ms, .. }
            | Self::Xrefs { patience_ms, .. }
            | Self::IoctlMap { patience_ms, .. }
            | Self::IrpStack { patience_ms, .. }
            | Self::IoctlTrace { patience_ms, .. }
            | Self::DeviceSecurity { patience_ms, .. }
            | Self::DriverSurface { patience_ms, .. }
            | Self::Batch(BatchOp { patience_ms, .. }) => Some(patience_ms),
            _ => None,
        }
    }

    /// A `modules` listing, with this server's row cap applied to a caller who named none.
    ///
    /// Here rather than at the call site because that is where the allocator ops' defaults are,
    /// and because the number is a judgement about the *caller's* budget rather than about the
    /// engine — see [`DEFAULT_MODULE_ROWS`].
    ///
    /// **At least one row**, which is the one clamp here that is not about size. The note under a
    /// listing says the unloaded images it counts are "listed above", and the budget guarantees
    /// each half a share of anything left — so every count in the note describes rows that are
    /// actually there, *unless* the listing is allowed to carry none at all. A caller asking for
    /// counts alone is asking for `matched` and `loaded`, which one row carries as well as none.
    pub fn modules(filter: Option<String>, limit: Option<u32>, refresh: bool) -> Self {
        Self::Modules {
            filter,
            limit: limit
                .unwrap_or(DEFAULT_MODULE_ROWS)
                .clamp(1, MAX_MODULE_ROWS) as usize,
            refresh,
            // Filled in by the supervisor's pump from the caller's remaining clock, as every
            // `patience_ms` is (`Self::patience_slot`).
            patience_ms: 0,
        }
    }

    /// Whether this op creates the worker's target, and so reports the `Committed`/`Opened`
    /// milestones below.
    pub fn is_opener(&self) -> bool {
        matches!(
            self,
            Self::OpenDump { .. }
                | Self::OpenTrace { .. }
                | Self::AttachKernelLocal
                | Self::AttachKernel { .. }
                | Self::AttachProcess { .. }
                | Self::Launch { .. }
                | Self::OpenSecureKernel(_)
                | Self::OpenSecureKernelLive(_)
                | Self::OpenSecureKernelKd(_)
        )
    }

    /// The target this op opens, where its architecture can be read before an engine exists.
    ///
    /// Read by the supervisor *before* it spawns a worker, because that architecture decides
    /// which process the worker's engine lives in and there is no undoing the choice later — see
    /// [`crate::worker::TARGET_FLAG`]. Which openers are here, and which are deliberately not,
    /// is [`Opening`]'s own doc: the ones absent from it all take this build's image.
    pub fn opening(&self) -> Option<Opening> {
        match self {
            Self::OpenDump { path } => Some(Opening::Dump(PathBuf::from(path))),
            Self::AttachProcess { pid, .. } => Some(Opening::Process(*pid)),
            _ => None,
        }
    }

    /// What kind of thing this op makes the session's target, for the questions that stay live
    /// long after the open.
    ///
    /// **Every opener is named**, and the wildcard arm means "opens nothing" rather than "some
    /// other kind of target". A variant added without a line here is `None` — which
    /// [`crate::worker::may_ask_the_os`], the one caller, treats as *do not ask the host about it*,
    /// so the cost of forgetting is a correction not made rather than a wrong answer given.
    pub fn target_origin(&self) -> Option<TargetOrigin> {
        match self {
            Self::Launch { .. } | Self::AttachProcess { .. } => Some(TargetOrigin::LocalProcess),
            Self::OpenDump { .. } => Some(TargetOrigin::Dump),
            Self::OpenTrace { .. } => Some(TargetOrigin::Replay),
            Self::AttachKernel { .. } | Self::AttachKernelLocal => Some(TargetOrigin::Kernel),
            // A guest's kernel: the process ids in it are the captured machine's and were never
            // this host's, which is exactly what this variant means and what keeps
            // `may_ask_the_os` from asking Windows about one.
            Self::OpenSecureKernel(_)
            | Self::OpenSecureKernelLive(_)
            | Self::OpenSecureKernelKd(_) => Some(TargetOrigin::Kernel),
            _ => None,
        }
    }
}

/// What a session's target *is*, as distinct from what file or process id names it.
///
/// The distinction that matters to every user of this: **whose machine the target's process ids
/// belong to.** A live local process's are this host's and can be asked about; a dump's and a
/// trace's were some host's at some point in the past and have since been reissued to whatever is
/// running now; a kernel's are the debugged machine's and were never this host's at all. Dumps and
/// traces remain distinct because preserved crash context and replay navigation have different
/// evidence and state-neutrality contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOrigin {
    /// A user-mode process running on this machine, now — `launch` or `attach_process`.
    LocalProcess,
    /// A user or kernel crash dump whose process ids no longer name live host processes.
    Dump,
    /// A TTD replay whose process ids no longer name live host processes.
    Replay,
    /// A kernel, live or dumped. Its process ids are the target machine's.
    Kernel,
}

/// `reachable_from_dispatch`'s arguments, after the supervisor has applied its defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReachabilityOp {
    pub from: String,
    pub address: Option<String>,
    pub module: Option<String>,
    pub rva: Option<String>,
    pub max_functions: usize,
    pub max_depth: usize,
    pub recipe: bool,
    /// **It now carries one**, and the absence used to be the defect. This walk has no command
    /// behind it for dbgscope's watchdog to bound, so between-function checking was the only
    /// bound there could be and there was none: `max_functions` and `max_depth` came from the
    /// caller uncapped, and a large enough pair pinned the session's engine for as long as the
    /// walk took (`FOLLOWUPS.md` item 13). The bounds are clamped now as well, but a clamp is a
    /// bound on *work* and this is a bound on *time*, which is what a caller's timeout is.
    pub patience_ms: u32,
}

/// The pool tools' arguments, after the supervisor has applied its defaults.
///
/// One variant per question rather than one op with optional fields: the three answers have
/// different shapes, and a caller that asked for a census should not be able to get a chunk
/// lookup back because a field defaulted.
///
/// `refresh` forces a fresh walk of the pool. It is off by default because walking every pool
/// page is expensive enough that repeating it per query would make the tools unusable — the
/// snapshot is cached per session and invalidated when the debugger reports the session
/// changed. Pass it after resuming the target, when the cached view is a photograph of a
/// target that has since moved.
///
/// **Built through the constructors below, never by hand.** Two callers now ask these questions —
/// the pool tools and a [`crate::batch`] step — and the defaults are part of the *answer's* shape
/// rather than of one tool's argument parsing. Spelling them out at each call site is how the two
/// come to disagree about what `limit` means.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PoolOp {
    /// Allocated chunks carrying `tag`, optionally stopping a new walk at a match threshold.
    FindTag {
        tag: String,
        /// `Some(true)` paged only, `Some(false)` nonpaged only, `None` both.
        paged: Option<bool>,
        refresh: bool,
        stop_after_matches: Option<NonZeroU32>,
        limit: usize,
    },
    /// The chunk containing `address`, with its immediate neighbours.
    Chunk { address: String, refresh: bool },
    /// Per-tag totals across the whole snapshot, heaviest consumer first.
    Census { refresh: bool, limit: usize },
    /// The walk's own diagnostics, verbatim, optionally narrowed to a substring.
    ///
    /// A real walk emits tens of thousands of these across a hundred-plus categories, so
    /// the summaries the other tools print necessarily truncate. When a specific heap or
    /// address is under suspicion, the one line that explains it is reliably *not* in the
    /// truncated head — hence a filter rather than a bigger cap.
    Diagnostics {
        filter: Option<String>,
        refresh: bool,
        limit: usize,
    },
}

/// Most rows or lines an allocator answer will render in one response.
///
/// The worker builds the whole reply as a single `String` before it crosses the pipe, so an
/// unbounded `limit` is a request to allocate a snapshot-sized buffer — hundreds of thousands
/// of chunks, or ~19k diagnostic lines on an idle machine. Clamping costs a caller nothing
/// they can act on; a worker killed mid-session costs them the session.
pub const MAX_ROWS: u32 = 2000;

fn clamp_rows(limit: Option<u32>, default: u32) -> usize {
    limit.unwrap_or(default).min(MAX_ROWS) as usize
}

/// Rows a `modules` listing prints, in all, when the caller names no `limit`.
///
/// **A caller-context guard, which is not what the cap above is.** [`MAX_ROWS`] is there because
/// the worker builds an allocator answer in one buffer before it crosses the pipe; a module table
/// costs the worker nothing worth naming. What it costs is the *caller*: the whole table is the
/// largest single answer this server gives — some 54 KB of JSON on this repo's own kernel sample,
/// a fifth of a whole tool surface — and a local model pays for every byte of it twice, once in
/// its window and once in the prefill that has to read it. A caller after one driver has `filter`;
/// a caller after the inventory raises this and spends the context deliberately. The counts are
/// reported either way, so a cut listing is never mistaken for the whole table.
/// [`docs/token-budget.md`](https://github.com/glslang/windbg-mcp/blob/main/docs/token-budget.md)
/// has the measurement this was chosen against.
pub const DEFAULT_MODULE_ROWS: u32 = 64;

/// Most rows a `modules` listing will print, however large a `limit` asks for.
///
/// Past any real module table — a kernel loads a few hundred — so it is how a caller says "all of
/// them" without first knowing how many there are, rather than a limit anyone meets by accident.
pub const MAX_MODULE_ROWS: u32 = 2000;

impl PoolOp {
    /// Rows each question prints when the caller names no `limit`.
    const FIND_TAG_ROWS: u32 = 64;
    const CENSUS_ROWS: u32 = 40;
    const DIAGNOSTIC_LINES: u32 = 60;

    /// Allocated chunks carrying `tag`, optionally stopping a new walk at a match threshold.
    pub fn find_tag(
        tag: String,
        paged: Option<bool>,
        refresh: Option<bool>,
        stop_after_matches: Option<NonZeroU32>,
        limit: Option<u32>,
    ) -> Self {
        Self::FindTag {
            tag,
            paged,
            refresh: refresh.unwrap_or(false),
            stop_after_matches,
            limit: clamp_rows(limit, Self::FIND_TAG_ROWS),
        }
    }

    /// The chunk containing `address`, with its immediate neighbours.
    pub fn chunk(address: String, refresh: Option<bool>) -> Self {
        Self::Chunk {
            address,
            refresh: refresh.unwrap_or(false),
        }
    }

    /// Per-tag totals across the whole snapshot.
    pub fn census(refresh: Option<bool>, limit: Option<u32>) -> Self {
        Self::Census {
            refresh: refresh.unwrap_or(false),
            limit: clamp_rows(limit, Self::CENSUS_ROWS),
        }
    }

    /// The walk's own diagnostics, optionally narrowed.
    pub fn diagnostics(filter: Option<String>, refresh: Option<bool>, limit: Option<u32>) -> Self {
        Self::Diagnostics {
            filter,
            refresh: refresh.unwrap_or(false),
            limit: clamp_rows(limit, Self::DIAGNOSTIC_LINES),
        }
    }

    /// Whether this query **must** walk, rather than possibly being served from the session's
    /// cached snapshot.
    ///
    /// The distinction matters only when there is no time to walk in: a query that can be answered
    /// from the cache costs nothing and should be, while one that has to walk and cannot finish
    /// produces a truncated snapshot that dbgscope discards rather than caches — so it is work for
    /// nobody, twice over. The worker refuses that one instead of doing it.
    pub fn refreshes(&self) -> bool {
        match self {
            Self::FindTag { refresh, .. }
            | Self::Chunk { refresh, .. }
            | Self::Census { refresh, .. }
            | Self::Diagnostics { refresh, .. } => *refresh,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum HeapBackendFilter {
    Lfh,
    Vs,
    Segment,
    Large,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum HeapStateFilter {
    Allocated,
    ReusableFree,
    CachedFree,
    Unreadable,
    Uncommitted,
}

/// The five user Segment Heap tools after defaults and output caps are applied.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HeapOp {
    List {
        refresh: bool,
    },
    Allocations {
        heap: Option<String>,
        backend: Option<HeapBackendFilter>,
        state: HeapStateFilter,
        min_capacity: Option<u64>,
        max_capacity: Option<u64>,
        refresh: bool,
        limit: usize,
    },
    Chunk {
        address: String,
        refresh: bool,
    },
    Census {
        heap: Option<String>,
        refresh: bool,
        limit: usize,
    },
    Diagnostics {
        heap: Option<String>,
        filter: Option<String>,
        refresh: bool,
        limit: usize,
    },
}

impl HeapOp {
    const ALLOCATION_ROWS: u32 = 64;
    const CENSUS_ROWS: u32 = 40;
    const DIAGNOSTIC_ROWS: u32 = 60;

    pub fn list(refresh: Option<bool>) -> Self {
        Self::List {
            refresh: refresh.unwrap_or(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn allocations(
        heap: Option<String>,
        backend: Option<HeapBackendFilter>,
        state: Option<HeapStateFilter>,
        min_capacity: Option<u64>,
        max_capacity: Option<u64>,
        refresh: Option<bool>,
        limit: Option<u32>,
    ) -> Self {
        Self::Allocations {
            heap,
            backend,
            state: state.unwrap_or(HeapStateFilter::Allocated),
            min_capacity,
            max_capacity,
            refresh: refresh.unwrap_or(false),
            limit: clamp_rows(limit, Self::ALLOCATION_ROWS),
        }
    }

    pub fn chunk(address: String, refresh: Option<bool>) -> Self {
        Self::Chunk {
            address,
            refresh: refresh.unwrap_or(false),
        }
    }

    pub fn census(heap: Option<String>, refresh: Option<bool>, limit: Option<u32>) -> Self {
        Self::Census {
            heap,
            refresh: refresh.unwrap_or(false),
            limit: clamp_rows(limit, Self::CENSUS_ROWS),
        }
    }

    pub fn diagnostics(
        heap: Option<String>,
        filter: Option<String>,
        refresh: Option<bool>,
        limit: Option<u32>,
    ) -> Self {
        Self::Diagnostics {
            heap,
            filter,
            refresh: refresh.unwrap_or(false),
            limit: clamp_rows(limit, Self::DIAGNOSTIC_ROWS),
        }
    }

    pub fn refreshes(&self) -> bool {
        match self {
            Self::List { refresh }
            | Self::Allocations { refresh, .. }
            | Self::Chunk { refresh, .. }
            | Self::Census { refresh, .. }
            | Self::Diagnostics { refresh, .. } => *refresh,
        }
    }
}

/// A request down the worker's stdin. `id` is echoed on every message the op produces.
#[derive(Debug, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub id: u64,
    pub op: EngineOp,
    /// Supervisor-held starting state for an opener. Absent on every ordinary request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_symbol_path: Option<SymbolPathSetting>,
    /// Whether the caller supplied a `session_id`, and so is owed the guarantee a handle buys.
    ///
    /// **The one thing the worker cannot work out for itself and has to be told.** A session whose
    /// target was replaced is retired, and a retired session still serves calls that name *no*
    /// handle — deliberately, because the worker is the server's current target and a caller who
    /// asked for no guarantee gets whatever it now holds (`engine::On::Default`,
    /// `SessionState::accepts_default`). The worker refuses a queued call whose target was swapped
    /// out from under it, which is a guarantee only a handle-bound caller was ever given; without
    /// this field that refusal would swallow the handle-less flow too and leave the replacement
    /// unreachable through the one route documented to reach it. Raised by Codex on
    /// [#389](https://github.com/glslang/windbg-mcp/pull/389).
    ///
    /// Defaulted so a request written by an older build still parses, though the build identity on
    /// `WorkerMessage::Ready` means that cannot happen — and `false` is the conservative default
    /// either way: it refuses nothing.
    #[serde(default)]
    pub handle_bound: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecureKernelKdPhase {
    Discovering,
    Arming,
    WaitingForPeer,
    Stopped,
    Running,
    Reconnecting,
    Releasing,
    Released,
    RecoveryRequired,
}

/// A message up the worker's stdout.
#[derive(Debug, Serialize, Deserialize)]
pub enum WorkerMessage {
    /// The engine was created; the worker will accept requests. Sent once, before anything
    /// else, so the supervisor never registers a session behind a worker that cannot debug.
    ///
    /// **`build` is this worker's own [`crate::BUILD_VERSION`]**, and the supervisor refuses a
    /// worker whose build is not its own. That is not paranoia about a channel both ends of which
    /// come from one `cargo build`: the supervisor normally re-executes *itself*, so the two could
    /// not differ — but a 32-bit user dump is served by a *second image*
    /// (`crate::engine::worker_images`), which an operator copies into place by hand and can
    /// therefore leave a release behind. Nothing else in this protocol would notice: an older
    /// worker speaks a JSON shape close enough to deserialize and wrong in ways that surface as
    /// debugger errors much later.
    Ready { build: String },
    /// The engine could not be created and this worker is exiting. Distinct from a failed
    /// operation: no argument the caller can change makes the next attempt work.
    ///
    /// **Also synthesised by the supervisor**, by the thread that parses this channel, for a line
    /// it cannot read at all — which on an anonymous pipe with one writer means a worker of a
    /// different build rather than stray output. The worker is then not exiting, but everything
    /// the operative clause above says of it holds, and the alternative was a handshake that
    /// waited out its whole timeout in silence.
    Fatal { message: String },
    /// The opener's target was **created or claimed** — the dump is loaded, the process is
    /// spawned, the KD connection is taken. Everything after this point can fail without the
    /// target ceasing to exist, which is the difference between "open again" and "do not open
    /// again, you would start a second one".
    Committed { id: u64 },
    /// The opener's wait returned: the target is loaded and stopped. Only the follow-up
    /// diagnostic (`lm`, `vertarget`, …) is left, so a failure from here on costs nothing but
    /// that report. This is also what moves a kernel attach out of the state it can park in
    /// forever.
    Opened { id: u64 },
    /// Current lifecycle state of the server-managed Secure Kernel KD facade. It belongs to the
    /// session rather than one request, so status remains observable while the serving job runs.
    SecureKernelKdPhase { phase: SecureKernelKdPhase },
    /// An ordinary live-control wait retained a stop and began an absolute, operator-fixed pause
    /// window. This is session state rather than a request result: the supervisor must enforce it
    /// even if the caller keeps sending requests or disappears after receiving the stop.
    SecureKernelPauseStarted { max_pause_ms: u64 },
    /// The ordinary controller released the retained stop for a step or continue before the pause
    /// window expired.
    SecureKernelPauseEnded,
    /// An [`EngineOp::Resume`]'s target is moving: `Execute` returned and the engine reports it
    /// running. The pump that will answer that op is about to start.
    ///
    /// A milestone rather than the reply for the same reason [`Self::Committed`] is one: it says
    /// something the supervisor has to act on while the op it belongs to is still running — here,
    /// that the execution handle it is holding is now real and `continue_async` may return. The
    /// reply that follows is the stop, and it may be minutes away.
    ///
    /// Sent **only** when the target is actually moving. A command that failed, or that left the
    /// engine not running, answers `Done` with the failure and never sends this — so a supervisor
    /// that has seen this has a target that is running, rather than one that was asked to run.
    Resumed { id: u64 },
    /// An [`EngineOp::SkServiceTraceRun`] has completed its exact-build proof, installed every
    /// guarded hardware slot and resumed into its worker-owned loop. Its final `Done` follows only
    /// after the recorder is sealed and the complete debug-register baseline is restored.
    ServiceTraceArmed {
        id: u64,
        armed: crate::skservicetrace::ServiceTraceArmed,
    },
    /// An [`EngineOp::EndSession`] found a batch in flight and told it to stop; it will be done —
    /// stopped, rolled back and reported — within `within_ms`. `id` is that request's, like every
    /// other message here.
    ///
    /// A milestone rather than part of the reply, for the same reason [`Self::Committed`] is: it
    /// says something the supervisor has to act on while the op it belongs to is still running.
    /// The teardown is already waiting on that op's `Done` when this arrives, and extends its wait
    /// by what this says — for that one session and no other. Absent, the ordinary short grace
    /// stands.
    ///
    /// The figure is a **field, not a sentence in the reply**, because the supervisor computes a
    /// deadline from it, and it is the worker's to compute: only that process knows what budget the
    /// batch is running under and how much of it is spent. It covers the step in flight as well as
    /// the rollback, since the signal cannot reach a step already inside DbgEng — a grace sized for
    /// the rollback alone would expire mid-step, which is the whole failure being fixed, arriving a
    /// little later.
    RollingBack { id: u64, within_ms: u32 },
    /// The debuggee this worker holds is **no longer the one its session was opened for**, and
    /// every handle naming that session has to be retired.
    ///
    /// Sent by the op that *found* it rather than by the one that caused it, because the two are
    /// often not the same op and sometimes not an op at all: a `.opendump` inside a `.if`, a
    /// `.foreach` or an alias names nothing a text scan can match
    /// (`crate::server::changes_debug_target`), and a breakpoint's command runs at a hit this
    /// server never sees. Even a `.opendump` that runs replaces nothing by itself — it adds a
    /// target, and the `g` after it is the op that makes that one current (`docs/sessions.md`,
    /// measured in `FOLLOWUPS.md` item 105). So the worker compares what the engine holds against
    /// what it held at the open, after every op, and this is what it says when the two differ.
    ///
    /// A milestone rather than part of the reply, for the reason [`Self::Committed`] is one: the
    /// supervisor has to act on it, and — the whole point here — it has to act on it **before**
    /// this op's own answer reaches its caller, which one pipe read in order is what guarantees.
    /// It belongs to no particular caller either: the retirement is the *session's*, and the
    /// caller of the op that happened to notice is not necessarily the one that did it.
    ///
    /// `why` is a sentence for the caller whose next call is refused, so it says what changed
    /// rather than naming an engine field.
    TargetReplaced { id: u64, why: String },
    /// The op finished. `Err` is a failure with the engine's own text, and — where the worker
    /// knows better than "the debugger said no" — what kind of failure it was.
    Done {
        id: u64,
        result: Result<Output, Failed>,
    },
    /// One of this worker's own `tracing` records, mirrored so the supervisor owns every record
    /// either process made — see [`crate::logbridge`] for why that is worth a message.
    ///
    /// The only variant that belongs to **no request**, which is what it is: a worker logs from
    /// its engine thread, from its request reader, and from paths that run after every request is
    /// answered. It is intercepted where the channel is read and never reaches the routing that
    /// the rest of these go through, because there is no `id` to route it by.
    ///
    /// The worker still writes the same record to its inherited stderr. This copy is not that one
    /// arriving by another road: it is the one that can be read from the *client's* machine.
    Log {
        /// Milliseconds since the Unix epoch, stamped in the worker — where it happened, which is
        /// not where it is filed.
        at_ms: u64,
        level: crate::logbridge::Level,
        /// The `tracing` target, kept rather than assumed: a worker's records are not all
        /// `windbg_mcp::worker`, and the one from a dependency is the one worth seeing whole.
        target: String,
        message: String,
        /// Records this worker had to drop before this one, its queue having filled. Zero on
        /// every ordinary message — a gap in a log has to be reported, or a reader takes it for a
        /// stretch where nothing happened.
        #[serde(default)]
        dropped: u32,
    },
}

/// A failed op, as it crosses the pipe.
///
/// The message was once the whole of it, and a supervisor reading only a message has to call
/// every failure a debugger failure. Two are emphatically not: a walk stopped because somebody
/// asked it to stop, and a query that was **never run** because too little of the caller's budget
/// was left to run it in. Both used to arrive looking like a target that had misbehaved, which is
/// the opposite of what each one means.
///
/// `PartialEq` and `Clone` because a `debug_batch` step's failure is one of these too
/// ([`crate::batch::Debuggee`]), and the batch compares and scripts them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Failed {
    pub message: String,
    /// `None` means the ordinary case: the debugger ran it and it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<crate::structured::ErrorCategory>,
    /// What the debugger printed during the command that failed, kept out of `message` so a
    /// caller can tell the engine's account from this server's (`FOLLOWUPS.md` item 126).
    ///
    /// The `HRESULT` in `message` says little on its own — `0x80040205` is the engine's answer to
    /// a mistyped command, to an argument naming nothing and to `||1s` on a system not yet loaded
    /// alike — and this is where the line saying which one arrives, beside whatever earlier
    /// segments of the command printed and, where the command left the target running, what the
    /// pump to a stop printed after it (`worker::settled`). It starts on a failure of the
    /// debugger's own ([`Self::printed`] names no category), and `worker::cut_short` keeps it when
    /// a break turns that failure into an interruption; `engine::engine_error` keeps it for those
    /// two categories and drops it from every other, which are this server's statements. `None`
    /// when the failure had no capture or the engine printed nothing in it but blank lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_output: Option<String>,
}

impl Failed {
    /// A failure of a kind the worker can name.
    pub fn categorised(
        category: crate::structured::ErrorCategory,
        message: impl Into<String>,
    ) -> Self {
        Self {
            message: message.into(),
            category: Some(category),
            engine_output: None,
        }
    }

    /// A debugger failure, carrying what the engine printed during the command that failed.
    ///
    /// Blank output is no output: a capture holding nothing but line breaks says nothing a caller
    /// could read, and an empty field would read as though it did.
    pub fn printed(message: impl Into<String>, engine_output: Option<&str>) -> Self {
        Self {
            message: message.into(),
            category: None,
            engine_output: engine_output
                .filter(|printed| !printed.trim().is_empty())
                .map(str::to_string),
        }
    }

    /// Adds something the caller needs to know *besides* why this failed, keeping the category.
    ///
    /// For a fact about the **session** rather than about the failure — one that is still true
    /// afterwards and that the caller is left holding. A post-commit failure hands back a live
    /// session handle, so "this session cannot load its SOS" has to travel with the error or it
    /// travels nowhere: the summary that would otherwise carry it is never built.
    pub fn and_note(mut self, note: &str) -> Self {
        if !self.message.is_empty() && !self.message.ends_with('\n') {
            self.message.push('\n');
        }
        self.message.push_str(note);
        self
    }
}

/// What an [`EngineOp::Interrupt`] did about the job it was for — see [`Output::raised`].
///
/// Every variant is an `Ok`: none of them is a failure, and only the first sent anything to the
/// engine. What separates them is which of the two questions a reader is asking, and they do not
/// partition the same way — `Raised` and `AlreadyPending` and `Barred` all mean *this run is going
/// to stop*, while only `Raised` means *this request is why*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Interrupted {
    /// Ctrl+Break was raised on the engine by this request.
    Raised,
    /// A break was already lodged for that job and it is stopping; nothing further was sent.
    ///
    /// At most one break per job — a [`crate::batch`] told to stop runs its rollback as part of
    /// the same job, so a second interrupt aimed at it would land on a restore command.
    AlreadyPending,
    /// The job named is not the one on the engine thread, and has been barred from starting.
    ///
    /// The answer to breaking in a run that is still queued behind another operation: there is no
    /// pump to interrupt, and letting it start would set a target going that its caller has
    /// already asked to stop, for up to the bound it named. It is also the answer where that job
    /// has *already finished*, because the worker cannot tell the two apart — barring one that
    /// has run is a no-op, since ids are never reused, and claiming to know which case it was
    /// would be a precision nothing here has.
    Barred,
    /// Nothing was running on the engine at all.
    NothingRunning,
    /// The job is a [`crate::batch`] running its rollback, which no break may reach.
    Sealed,
}

impl Interrupted {
    /// Whether the job this was about is going to stop — or, for [`Self::Barred`], never start.
    ///
    /// What `break_in` reports as `requested`.
    pub fn stopping(self) -> bool {
        matches!(self, Self::Raised | Self::AlreadyPending | Self::Barred)
    }

    /// Whether *this request* raised the break, rather than finding one already there.
    ///
    /// What the transcript records as `delivered`: that event explains a later truncated result,
    /// and a request that sent nothing explains nothing.
    pub fn delivered(self) -> bool {
        matches!(self, Self::Raised)
    }
}

/// The ordinary case, so a bare `Err(message)?` keeps reading as it did.
///
/// Spelled out for the two string types rather than blanket over `ToString`, which cannot be
/// written: it would overlap the reflexive `From<Failed> for Failed`.
impl From<String> for Failed {
    fn from(message: String) -> Self {
        Self {
            message,
            category: None,
            engine_output: None,
        }
    }
}

impl From<&str> for Failed {
    fn from(message: &str) -> Self {
        Self::from(message.to_string())
    }
}

/// What an op produced: the text every client has always received, plus the typed answer for
/// the tools that have one.
///
/// Two channels rather than one, because they answer to different readers and neither is a
/// projection of the other. The text is a rendering — aligned columns, caveats, advice on what
/// to do next — and a program reading it is parsing prose that exists to be reworded. `data` is
/// the same answer as values, and it is built **here**, on the side of the pipe where the engine's
/// own types are still in hand ([`crate::structured`]). Sending only the text and re-deriving
/// values on the supervisor's side would be the mistake
/// [#77](https://github.com/glslang/windbg-mcp/issues/77) was: a figure recovered from a
/// rendering measures the rendering.
///
/// `data` is already the *whole* structured result — `{"status": "ok", …}` — rather than a bare
/// payload, so the supervisor forwards it untouched and never has to know which tool asked.
///
/// `Clone` because one reply can have several readers: an asynchronous run's stop is filed on its
/// session and read by every `wait_for_stop` that asks, rather than delivered to the first one and
/// gone. Every field is plain data, so the clone is a few strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Output {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    /// An opener's typed facts about the target it just opened, and nothing else's.
    ///
    /// Its own field rather than [`Self::data`] because an opener is the one op whose typed answer
    /// **cannot be finished here**: it is keyed by a session handle the supervisor mints, and this
    /// process does not know it. So the worker sends the half it does know — as a value, on the
    /// side of the pipe where the engine's own types are in hand — and the supervisor folds it
    /// into [`crate::structured::OpenedSession`]. Re-deriving it over there from the report text
    /// would be [#77](https://github.com/glslang/windbg-mcp/issues/77) again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<crate::structured::TargetSummary>,
    /// Where an [`EngineOp::Resume`]'s run stopped, and nothing else's.
    ///
    /// [`Self::summary`]'s shape and [`Self::summary`]'s reason: this is the second op whose typed
    /// answer cannot be finished here. A stop is reported to its caller inside a record keyed by
    /// the *execution handle* the supervisor minted, which this process has never heard of — so
    /// the worker sends the half it knows, as a value, and the supervisor folds it in.
    ///
    /// It travels **instead of** [`Self::data`] rather than beside it, which is the one way this
    /// differs from `summary`. The synchronous path answers with `Outcome<StopReport>` in `data`
    /// and is complete as it stands; this one is going to be rebuilt on the far side either way,
    /// and a `StopReport` carries the debugger's whole output — so sending both would put a copy
    /// of it on the wire for nobody.
    ///
    /// **Boxed**, which is the one thing here that is not about meaning. A `StopReport` carries a
    /// command, three positions and the debugger's whole output, and every `WorkerMessage::Done`
    /// pays for the largest thing any reply can hold whether or not it holds one — so an inline
    /// field would widen every message on this channel for the benefit of one op. The allocation
    /// happens on a path that has just pumped a target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<Box<crate::structured::StopReport>>,
    /// What an [`EngineOp::Interrupt`] did, for that one op.
    ///
    /// The third field here that exists because only one side can answer it — but the other way
    /// round from [`Self::summary`] and [`Self::stop`], which the supervisor finishes. This one
    /// the *worker* alone knows: whether a Ctrl+Break was actually raised depends on what its
    /// engine thread was doing at the moment the request was read, and that is a fact with a
    /// lifetime of microseconds on the far side of a pipe.
    ///
    /// It is not "the request succeeded", which is what `Ok` already says, and the difference is
    /// the whole reason it is here: most of what this op can do is `Ok` and raises nothing.
    ///
    /// **A variant rather than a `bool`, because its two readers want different questions
    /// answered** and one flag made them the same. `break_in` asks *is this run going to stop* —
    /// for which a break already pending, or a queued run barred from starting, is a yes. The
    /// transcript asks *did this request raise a break*, because its `interrupt` event exists to
    /// explain a later truncated result, and a second request that sent nothing explains nothing.
    /// Collapsed into one bool, whichever reader lost had a plausible wrong answer.
    ///
    /// `None` is any op that is not an interrupt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raised: Option<Interrupted>,
    /// What ending the session did to a live process the engine held, for the one op that ends
    /// one: `Some(true)` where a process this server **attached** to was detached and left
    /// running, `Some(false)` where the target was one the session takes with it, `None` where
    /// there was no live process — a dump, a trace, or a target that had already gone.
    ///
    /// Same shape and the same reason as [`Self::summary`]. Only this side can answer it — the
    /// engine is what knows an attached live process from anything else, and it stops knowing the
    /// moment the session ends — while only the supervisor can finish the result it belongs in,
    /// which is keyed by a session handle this process never sees. Re-deriving it over there from
    /// the session's *kind* would be a second source for a fact the rendered text already takes
    /// from this one, and the two would drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_left_running: Option<bool>,
    /// What a Secure Kernel capture opener decoded, for that one op.
    ///
    /// [`Self::summary`]'s shape and reason — the answer is keyed by a session handle this process
    /// has never heard of, so the worker sends the value and the supervisor folds it in — but
    /// **beside** the summary rather than inside it. `TargetSummary` is the engine's answer about a
    /// debuggee and this session has none; the tool surface's own reason is
    /// [`crate::structured::SkOpenOutcome`]'s, where holding it in `TargetSummary` was measured
    /// inlining its schema into seven openers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sk: Option<Box<crate::structured::SecureKernelReport>>,
}

impl Output {
    /// A reply with text only — every op that has no typed shape yet.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            data: None,
            summary: None,
            stop: None,
            target_left_running: None,
            raised: None,
            sk: None,
        }
    }

    /// A reply carrying both, from a payload that is serialized here so no caller can forget
    /// the `status` discriminator that makes an outcome one shape.
    pub fn typed<T: Serialize>(text: impl Into<String>, payload: T) -> Self {
        let data = serde_json::to_value(crate::structured::Outcome::Ok(payload));
        Self {
            text: text.into(),
            // A payload that will not serialize is a bug in a `structured` type, not a debugger
            // failure, and it must not cost the caller the text they asked for.
            data: match data {
                Ok(value) => Some(value),
                Err(error) => {
                    tracing::error!("structured payload did not serialize: {error}");
                    None
                }
            },
            summary: None,
            stop: None,
            target_left_running: None,
            raised: None,
            sk: None,
        }
    }

    /// A reply whose payload already has its own success/failure discriminator.
    ///
    /// `create_dump` uses this because a completed failed write may carry file and target-state
    /// evidence; wrapping it in the generic [`crate::structured::Outcome`] would discard that
    /// evidence on the error branch.
    pub fn outcome<T: Serialize>(text: impl Into<String>, outcome: T) -> Self {
        let data = serde_json::to_value(outcome);
        Self {
            text: text.into(),
            data: match data {
                Ok(value) => Some(value),
                Err(error) => {
                    tracing::error!("structured outcome did not serialize: {error}");
                    None
                }
            },
            summary: None,
            stop: None,
            target_left_running: None,
            raised: None,
            sk: None,
        }
    }

    /// An asynchronous run's reply: where it stopped, as text and as the value the supervisor
    /// folds into the record its handle keys. See [`Self::stop`].
    pub fn stopped(text: impl Into<String>, stop: crate::structured::StopReport) -> Self {
        Self {
            text: text.into(),
            data: None,
            summary: None,
            stop: Some(Box::new(stop)),
            target_left_running: None,
            raised: None,
            sk: None,
        }
    }

    /// An opener's reply: the report, and the facts behind it for the supervisor to fold in.
    pub fn opened(text: impl Into<String>, summary: crate::structured::TargetSummary) -> Self {
        Self {
            text: text.into(),
            data: None,
            summary: Some(summary),
            stop: None,
            target_left_running: None,
            raised: None,
            sk: None,
        }
    }

    /// A Secure Kernel capture opener's reply: the report, the session's one limitation, and the
    /// decode the supervisor folds into [`crate::structured::SkOpenedSession`].
    pub fn opened_capture(
        text: impl Into<String>,
        summary: crate::structured::TargetSummary,
        capture: crate::structured::SecureKernelReport,
    ) -> Self {
        Self {
            sk: Some(Box::new(capture)),
            ..Self::opened(text, summary)
        }
    }

    /// The teardown's reply: what it said, and what became of a live process it held.
    pub fn released(text: impl Into<String>, target_left_running: Option<bool>) -> Self {
        Self {
            text: text.into(),
            data: None,
            summary: None,
            stop: None,
            target_left_running,
            raised: None,
            sk: None,
        }
    }
    /// An [`EngineOp::Interrupt`]'s reply: what the worker did about the job it was for. See
    /// [`Self::raised`].
    pub fn interrupted(text: impl Into<String>, raised: Interrupted) -> Self {
        Self {
            raised: Some(raised),
            ..Self::text(text)
        }
    }
}

impl From<String> for Output {
    fn from(text: String) -> Self {
        Self::text(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_attach_options_survive_the_worker_wire() {
        for enabled in [false, true] {
            for managed_peer in [false, true] {
                let op = EngineOp::AttachKernel {
                    connection: Connection::new("net:port=50000,key=1.2.3.4"),
                    experimental_break_on_connect: enabled,
                    managed_secure_kernel_peer: managed_peer,
                };
                let encoded = serde_json::to_value(&op).unwrap();
                let decoded: EngineOp = serde_json::from_value(encoded).unwrap();
                assert!(matches!(
                    decoded,
                    EngineOp::AttachKernel {
                        experimental_break_on_connect,
                        managed_secure_kernel_peer,
                        ..
                    } if experimental_break_on_connect == enabled
                        && managed_secure_kernel_peer == managed_peer
                ));
            }
        }
    }

    #[test]
    fn stack_lineage_context_and_thread_survive_the_worker_wire() {
        for context in [
            crate::lineage::ContextSource::Current,
            crate::lineage::ContextSource::StoredException,
        ] {
            for thread_system_id in [None, Some(0x1234)] {
                let op = EngineOp::StackLineage {
                    frames: 64,
                    thread_system_id,
                    context,
                };
                let encoded = serde_json::to_value(&op).unwrap();
                let decoded: EngineOp = serde_json::from_value(encoded).unwrap();
                assert!(matches!(
                    decoded,
                    EngineOp::StackLineage {
                        frames: 64,
                        thread_system_id: decoded_thread_system_id,
                        context: decoded_context,
                    } if decoded_thread_system_id == thread_system_id && decoded_context == context
                ));
            }
        }
    }

    /// Every op that *carries* a caller's patience must hand it out, and no other op may claim to.
    ///
    /// Checked against the serialized form rather than against a second list, because that is the
    /// one thing a hand-written `match` cannot get out of step with: the field is either in the
    /// JSON this op crosses the pipe as, or it is not. `Pool` is the reason — it reached the worker
    /// with no patience at all, and the walk took dbgscope's 120s default however long its caller
    /// was actually willing to wait ([#75](https://github.com/glslang/windbg-mcp/issues/75)).
    #[test]
    fn an_op_that_carries_a_deadline_hands_it_to_the_pump() {
        let mut ops = vec![
            EngineOp::UnboundedCommand {
                command: "lm".into(),
            },
            EngineOp::BoundedCommand {
                command: "s -b 0 L?0x1000 41".into(),
                patience_ms: 0,
            },
            EngineOp::Registers { all: false },
            EngineOp::CurrentLocation { patience_ms: 0 },
            EngineOp::Evaluate {
                expression: "@rip".into(),
                context: None,
                patience_ms: 0,
            },
            EngineOp::Symbols {
                query: SymbolQuery::Exact {
                    name: "nt!KeBugCheckEx".into(),
                },
                context: None,
                patience_ms: 0,
            },
            EngineOp::InspectType {
                module: "nt".into(),
                name: "_EPROCESS".into(),
                address: None,
                max_bytes: 4096,
                context: None,
                patience_ms: 0,
            },
            EngineOp::Locals {
                context: crate::structured::ContextSelector {
                    process: None,
                    thread: None,
                    frame: Some(0),
                },
                limit: 128,
                patience_ms: 0,
            },
            EngineOp::SetSourcePath {
                path: "C:\\src".into(),
                append: false,
            },
            EngineOp::Backtrace {
                frames: 32,
                context: None,
                source: true,
                patience_ms: 0,
            },
            EngineOp::Disassemble {
                address: None,
                count: 16,
                source: true,
                patience_ms: 0,
            },
            EngineOp::SetBreakpoint {
                coordinate: None,
                expression: "nt!KeBugCheckEx".into(),
                command: None,
                one_shot: false,
                pass_count: None,
                watch: None,
                patience_ms: 0,
            },
            EngineOp::ReadMemory {
                coordinate: None,
                address: "0x1000".into(),
                size: 1024 * 1024,
                patience_ms: 0,
            },
            EngineOp::WriteMemory {
                coordinate: None,
                address: "0x1000".into(),
                data: vec![0x90],
                expected: Some(vec![0xcc]),
                context: None,
                patience_ms: 0,
            },
            EngineOp::modules(None, None, true),
            EngineOp::Pool {
                query: PoolOp::census(None, None),
                patience_ms: 0,
            },
            EngineOp::Heap {
                query: HeapOp::list(None),
                patience_ms: 0,
            },
            EngineOp::CrashTriage {
                frames: 16,
                analyze: true,
                patience_ms: 0,
            },
            EngineOp::ExceptionTriage {
                frames: 16,
                scan_stack: true,
                patience_ms: 0,
            },
            EngineOp::HangTriage {
                process: None,
                process_limit: 32,
                thread_limit: 64,
                frames: 16,
                patience_ms: 0,
            },
            EngineOp::VirtualMemory {
                process: None,
                address: None,
                start: 0,
                end: None,
                limit: 128,
                patience_ms: 0,
            },
            EngineOp::SearchMemory {
                process: None,
                start: 0x1000,
                size: 0x1000,
                pattern: MemoryPattern::Bytes {
                    kind: "bytes".into(),
                    bytes: vec![0x41],
                },
                limit: 64,
                patience_ms: 0,
            },
            EngineOp::Handles {
                process: None,
                handle: None,
                after: None,
                limit: 128,
                patience_ms: 0,
            },
            EngineOp::TtdCalls {
                patterns: vec!["kernelbase!WriteFile".into()],
                limit: 50,
                decode: true,
                patience_ms: 0,
            },
            EngineOp::TtdMemory {
                start: 0x1000,
                end: 0x1008,
                access: "rw".into(),
                limit: 50,
                patience_ms: 0,
            },
            EngineOp::TtdEvents {
                limit: 50,
                patience_ms: 0,
            },
            EngineOp::TtdConsole {
                all_handles: false,
                limit: 200,
                patience_ms: 0,
            },
            EngineOp::TtdOrigin {
                at: Some(TtdAt {
                    sequence: 0x36,
                    steps: 0x202b,
                }),
                location: OriginQuery::Memory {
                    address: 0x1000,
                    size: 1,
                },
                max_steps: 32,
                patience_ms: 0,
            },
            EngineOp::TtdOrigin {
                at: None,
                location: OriginQuery::Register { name: "w8".into() },
                max_steps: 32,
                patience_ms: 0,
            },
            EngineOp::TtdWrittenCode {
                start: 0,
                end: u64::MAX,
                limit: 50,
                patience_ms: 0,
            },
            EngineOp::SkCallTraceArm {
                label: Some("known-call-1".into()),
                limit: 4,
                patience_ms: 0,
            },
            EngineOp::Walk(
                WalkOp::new(Some(vec!["0x1000".into()]), None, None, None, None, None)
                    .expect("a one-address walk"),
            ),
            EngineOp::Batch(BatchOp {
                budget_ms: 1_000,
                patience_ms: 0,
                steps: Vec::new(),
                always: Vec::new(),
            }),
            EngineOp::Resume {
                command: "g".into(),
                timeout_ms: 60_000,
            },
            EngineOp::Interrupt { job: None },
            EngineOp::EndSession,
        ];
        for op in &mut ops {
            let carries = serde_json::to_string(&op)
                .expect("every op is plain data")
                .contains("patience_ms");
            let handed = op.patience_slot().is_some();
            assert_eq!(
                carries, handed,
                "{op:?} carries patience_ms={carries} but hands it out={handed}; the supervisor \
                 fills in exactly what this returns, so the two disagreeing is a deadline that is \
                 never set"
            );
        }
    }

    /// And what it hands out is the field the worker then reads, not a copy of it.
    #[test]
    fn the_slot_the_pump_writes_is_the_one_that_crosses_the_pipe() {
        let mut op = EngineOp::Pool {
            query: PoolOp::find_tag("Tgsm".into(), None, None, None, None),
            patience_ms: 0,
        };
        *op.patience_slot().expect("a pool query carries one") = 42_000;
        let EngineOp::Pool { patience_ms, .. } = op else {
            unreachable!("still a pool query")
        };
        assert_eq!(patience_ms, 42_000);
    }

    #[test]
    fn a_find_tag_match_threshold_does_not_change_its_rendering_limit() {
        let Some(threshold) = NonZeroU32::new(3) else {
            unreachable!()
        };
        let PoolOp::FindTag {
            stop_after_matches,
            limit,
            ..
        } = PoolOp::find_tag("Tgsm".into(), None, None, Some(threshold), Some(1))
        else {
            unreachable!("still a tag query")
        };
        assert_eq!(stop_after_matches.map(NonZeroU32::get), Some(3));
        assert_eq!(limit, 1);
    }

    /// The module listing's cap is the supervisor's to apply, like the allocator ones — so a
    /// worker is told a number rather than an intention, and the default cannot differ between
    /// the two roles.
    #[test]
    fn a_module_listings_row_cap_is_applied_before_crossing_the_worker_pipe() {
        let EngineOp::Modules {
            limit,
            filter,
            refresh,
            ..
        } = EngineOp::modules(Some("nt".into()), None, false)
        else {
            unreachable!("still a module listing")
        };
        assert_eq!(limit, DEFAULT_MODULE_ROWS as usize);
        assert_eq!(
            filter.as_deref(),
            Some("nt"),
            "the pattern is the worker's to normalise"
        );
        assert!(!refresh, "a caller who asked for none gets none");

        let EngineOp::Modules { limit, refresh, .. } =
            EngineOp::modules(None, Some(u32::MAX), true)
        else {
            unreachable!()
        };
        assert_eq!(limit, MAX_MODULE_ROWS as usize);
        assert!(
            refresh,
            "the resynchronisation is the caller's to ask for and is passed through as asked"
        );

        // And never nothing: a listing carrying no rows at all would leave the note counting
        // unloaded images it says are listed above it.
        let EngineOp::Modules { limit, .. } = EngineOp::modules(None, Some(0), false) else {
            unreachable!()
        };
        assert_eq!(limit, 1);
    }

    #[test]
    fn heap_defaults_and_row_caps_are_applied_before_crossing_the_worker_pipe() {
        let HeapOp::Allocations { state, limit, .. } =
            HeapOp::allocations(None, None, None, None, None, None, Some(u32::MAX))
        else {
            unreachable!()
        };
        assert!(matches!(state, HeapStateFilter::Allocated));
        assert_eq!(limit, MAX_ROWS as usize);

        let HeapOp::Census { limit, .. } = HeapOp::census(None, None, None) else {
            unreachable!()
        };
        assert_eq!(limit, 40);
        let HeapOp::Diagnostics { limit, .. } = HeapOp::diagnostics(None, None, None, None) else {
            unreachable!()
        };
        assert_eq!(limit, 60);
    }
}
