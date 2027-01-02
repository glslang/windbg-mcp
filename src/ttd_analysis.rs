//! Typed answers about a Time Travel Debugging replay: the call, memory and event queries, what a
//! recorded program printed (`ttd_console`), and where a value came from (`ttd_origin`). A call
//! listing also decodes each call's arguments by the function's declared signature
//! (`crate::ttd_args`).
//!
//! Every fact here is read from TTD's data model through dbgscope's typed queries
//! (`dbgscope::dbgeng::ttd`), never parsed out of `dx` text — the three query tools used to
//! answer with a rendering and no count, which a caller could neither page nor trust to be whole.
//!
//! The two analyses, and the argument decoding, are compositions of those queries and move the
//! replay to do it, so all three run inside dbgscope's `ttd_excursion` and report where it put the
//! replay back.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::ops::Range;
use std::rc::Rc;

use dbgscope::dbgeng::{
    Bounded, DbgEngError, DebugEngine, Effect, Flow, Instruction, InstructionSet, Interruption,
    Lanes, Operand, RegisterOperand, RegisterValue, ReplayLanding, TtdAccessKind, TtdAccessMask,
    TtdCall, TtdEventKind, TtdListing, TtdMemoryAccess, TtdPosition, VectorOperand,
};

use crate::proto::{Failed, OriginQuery, Output, TtdAt};
use crate::structured::{self, ErrorCategory, WalkHalt, addr};
use crate::symname::{self, Unknown};
use crate::{ttd_args, ttd_x86};

/// The calls a recorded program's console output is read from.
///
/// `kernelbase` and not `kernel32`, because `kernel32!WriteFile` forwards there and both are
/// recorded — measured: five calls each for a program that wrote five times — so asking for both
/// would read every write twice.
const CONSOLE_FUNCTIONS: [&str; 3] = [
    "kernelbase!WriteFile",
    "kernelbase!WriteConsoleA",
    "kernelbase!WriteConsoleW",
];

/// The most of one write's buffer that is read. Past it the text is cut and says so.
const WRITE_CAP: u64 = 4096;

/// The most inputs one computed hop is traced through, so a wide instruction cannot spend a
/// whole trace's step budget on its own operands.
const MAX_INPUTS: usize = 4;

/// How a TTD failure reaches the caller: a refusal they can act on gets its category.
pub(crate) fn ttd_failed(error: DbgEngError) -> Failed {
    match error {
        DbgEngError::NotAReplay => Failed::categorised(
            ErrorCategory::InvalidArgument,
            "the target is not a Time Travel Debugging replay; open a trace to query one",
        ),
        DbgEngError::InvalidTtdQuery(message) => {
            Failed::categorised(ErrorCategory::InvalidArgument, message)
        }
        // The model answers a pattern that names no function, or a register it does not know,
        // with `E_INVALIDARG` and a sentence saying which; that is the caller's to fix.
        DbgEngError::Context { ref source, .. } if source.code().0 as u32 == 0x8007_0057 => {
            Failed::categorised(ErrorCategory::InvalidArgument, error.to_string())
        }
        other => Failed::from(other.to_string()),
    }
}

/// A failure inside an excursion. Where the replay could not be put back, the failure says where
/// it was left: the next request starts from there, and its caller would otherwise not know.
fn excursion_failed(error: DbgEngError, landing: ReplayLanding) -> Failed {
    let mut failed = ttd_failed(error);
    let landing = structured::ReplayLanding::from(landing);
    if !landing.rewound {
        failed.message = format!("{}\n{}", failed.message, replay_line(&landing).trim_end());
    }
    failed
}

/// Runs `body`, which is given the replay's position and moves it, and puts the replay back. What
/// `body` has under way when the time is up is broken into.
///
/// A millisecond late, as `budget` rounds down and a break may not come before `halt` says why it
/// did. With no time left there is no break, and `body` stops at its first [`unless_halted`].
pub(crate) fn excursion<R>(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    body: impl FnOnce(&DebugEngine, TtdPosition) -> R,
) -> Result<(R, ReplayLanding), DbgEngError> {
    e.ttd_excursion(budget().map_or(0, |left| left.saturating_add(1)), body)
}

/// What `work` gives, or why it was halted.
///
/// That is asked after the work as well as before it, because a break ends a symbol download and
/// fails a read: what `work` gives then can be less than is there, or an error, and is dropped.
pub(crate) fn unless_halted<T>(
    halt: &dyn Fn() -> Option<WalkHalt>,
    work: impl FnOnce() -> T,
) -> Result<T, WalkHalt> {
    if let Some(why) = halt() {
        return Err(why);
    }
    let given = work();
    halt().map_or(Ok(given), Err)
}

pub(crate) fn halt_of(interruption: Interruption) -> WalkHalt {
    match interruption {
        Interruption::Deadline { .. } => WalkHalt::Deadline,
        Interruption::OnRequest => WalkHalt::Interrupted,
    }
}

/// `module!symbol+0x10`, when the address resolves in what is left of the caller's time.
///
/// Bounded because a module whose symbols are deferred loads them on its first lookup, which a
/// listing's own bound has stopped covering by then. Once the time is gone no lookup is made and
/// the row keeps only its address.
pub(crate) fn symbol_text(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    address: u64,
) -> Option<String> {
    let symbol = e.symbol_at_bounded(address, budget()?).ok()?.value?;
    Some(match symbol.displacement {
        0 => symbol.name,
        d => format!("{}+{d:#x}", symbol.name),
    })
}

fn listing_halt<T>(listing: &TtdListing<T>) -> Option<WalkHalt> {
    listing.cut_short.map(halt_of)
}

/// What a listing says about its own completeness, as one line of text.
fn listing_line(kept: usize, total: u64, complete: bool, halted: Option<WalkHalt>) -> String {
    match (complete, halted) {
        (true, _) if kept as u64 == total => format!("{total} found."),
        (true, _) => format!("{kept} of {total} shown; raise `limit` to see more."),
        (false, Some(halt)) => {
            format!(
                "At least {total} found, {kept} shown: the query {} before it finished.",
                halt.phrase()
            )
        }
        (false, None) => {
            format!("At least {total} found, {kept} shown: the query did not finish.")
        }
    }
}

/// `patterns` as TTD is asked for them: each as the caller wrote it, and after a name that several
/// symbols have, the pattern that matches all of them.
///
/// TTD takes a name for one symbol, the one the debugger resolves it to, and answers for that
/// alone: asked for `kernelbase!RegOpenKeyExW` on Windows 11 build 26300 it found no calls in a
/// program that made two, because that name is also a stub's. [`symname`] has the rest. The name
/// itself is kept, so nothing it found is lost, and a function both find has its calls counted
/// once.
fn every_symbol(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    patterns: &[String],
) -> Result<Vec<String>, Unknown> {
    let mut asked = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        asked.push(pattern.clone());
        if let Some(named) = symname::symbols_of(e, budget, pattern, None)?
            && named.may_be_several()
        {
            asked.push(named.pattern);
        }
    }
    Ok(asked)
}

/// `ttd_calls`: every call to the functions `patterns` name, typed, and with `decode` each call
/// to a function with a declared signature decoded by it.
pub(crate) fn calls(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    patterns: Vec<String>,
    limit: usize,
    decode: bool,
) -> Result<Output, Failed> {
    let asked = match every_symbol(e, budget, &patterns) {
        Ok(asked) => asked,
        Err(Unknown::Stopped(why)) => return Ok(no_calls(patterns, why)),
        Err(Unknown::Failed(error)) => return Err(ttd_failed(error)),
    };
    let Some(budget_ms) = budget() else {
        return Ok(no_calls(patterns, WalkHalt::Deadline));
    };
    let refs: Vec<&str> = asked.iter().map(String::as_str).collect();
    let listing = e.ttd_calls(&refs, limit, budget_ms).map_err(ttd_failed)?;
    let mut calls: Vec<structured::TtdCallRecord> = listing
        .records
        .iter()
        .map(|call| call_record(e, budget, call))
        .collect();
    let decode = match decode {
        true => decode_calls(e, budget, halt, &listing.records, &mut calls)?,
        false => None,
    };
    let report = structured::TtdCallList {
        patterns,
        calls,
        total: listing.total,
        complete: listing.complete,
        halted: listing_halt(&listing),
        decode,
    };
    Ok(Output::typed(render_calls(&report), report))
}

/// The target as [`ttd_args`] reads it, at the replay's current position.
pub(crate) struct ReplayMachine<'a> {
    pub(crate) e: &'a DebugEngine,
    pub(crate) budget: &'a dyn Fn() -> Option<u32>,
}

impl ttd_args::Machine for ReplayMachine<'_> {
    fn read(&self, address: u64, size: usize) -> Option<Vec<u8>> {
        self.e.read_memory(address, size).ok()
    }
    fn register(&self, name: &str) -> Option<u64> {
        self.e.integer_register(name).ok()
    }
    fn symbol(&self, address: u64) -> Option<String> {
        symbol_text(self.e, self.budget, address)
    }
}

/// Each listed call to a function with a declared signature, decoded by it (`FOLLOWUPS.md` item
/// 143): the arguments at the call's start, the outputs at its end. `None` when no listed call's
/// function has one, so a listing of anything else neither moves the replay nor says it did.
fn decode_calls(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    calls: &[TtdCall],
    records: &mut [structured::TtdCallRecord],
) -> Result<Option<structured::TtdDecode>, Failed> {
    let set = e.instruction_set();
    let (Some(pointer), Some(pc)) = (ttd_args::pointer_width(set), ttd_args::program_counter(set))
    else {
        return Ok(None);
    };
    let known: Vec<(usize, ttd_args::Signature)> = calls
        .iter()
        .enumerate()
        .filter_map(|(index, call)| Some((index, ttd_args::signature(&call.function)?)))
        .collect();
    if known.is_empty() {
        return Ok(None);
    }
    let excursion = excursion(e, budget, |e, _| {
        // Decoding selects each call's thread; the excursion's rewind confirms the thread it
        // started on as well as the position, so that thread is put back first.
        let home = e.current_thread_system_id().ok();
        let machine = ReplayMachine { e, budget };
        let mut system_calls = None;
        let mut decoded = Vec::new();
        let mut stopped = (None, None);
        for (index, signature) in &known {
            let call = &calls[*index];
            match unless_halted(halt, || {
                decode_call(
                    e,
                    &machine,
                    set,
                    pointer,
                    pc,
                    call,
                    &mut system_calls,
                    signature,
                )
            }) {
                Ok(Ok(Some(call))) => decoded.push((*index, call)),
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    stopped = (None, Some(format!("a read failed: {error}")));
                    break;
                }
                Err(why) => {
                    stopped = (Some(why), None);
                    break;
                }
            }
        }
        if let Some(home) = home {
            let _ = select_thread(e, home);
        }
        (decoded, stopped)
    });
    // dbgscope refuses an excursion before moving the replay when it cannot mark where it is, and
    // the listing is already in hand: it is returned undecoded, saying why, and nothing is said
    // about a replay that never moved.
    let ((decoded, (halted, failed)), landing) = match excursion {
        Ok(done) => done,
        Err(error) => {
            return Ok(Some(structured::TtdDecode {
                known: known.len() as u64,
                decoded: 0,
                halted: None,
                failed: Some(format!("decoding did not start: {error}")),
                replay: None,
            }));
        }
    };
    let mut whole = 0;
    for (index, (arguments, returned, complete)) in decoded {
        whole += u64::from(complete);
        records[index].arguments = Some(arguments);
        records[index].returned = returned;
    }
    Ok(Some(structured::TtdDecode {
        known: known.len() as u64,
        decoded: whole,
        halted,
        failed,
        replay: Some(landing.into()),
    }))
}

/// Most system calls listed to bound a next read. Past the last one listed, an output is left as
/// the return showed it.
const SYSTEM_CALL_LIMIT: usize = 50_000;

/// Where each thread's calls into `ntdll`'s system-call stubs start, as far as the listing reached:
/// a value the kernel writes back is written by one, so a read after the thread's next one may be
/// of what that call wrote.
#[derive(Debug)]
pub(crate) struct SystemCalls {
    /// By unique thread id, in position order.
    starts: HashMap<u32, Vec<TtdPosition>>,
    /// The last start the listing speaks for, when it did not list them all.
    reached: Option<TtdPosition>,
}

impl SystemCalls {
    /// Every `ntdll!Nt*` call the recording made, up to `limit`. `None` when there is no time to
    /// ask or the query failed, so that nothing is read past a return unbounded.
    pub(crate) fn list(
        e: &DebugEngine,
        budget: &dyn Fn() -> Option<u32>,
        limit: usize,
    ) -> Option<Self> {
        let timeout = budget()?;
        let listing = e.ttd_calls(&["ntdll!Nt*"], limit, timeout).ok()?;
        Some(Self::from_listing(&listing))
    }

    /// How far past `call`'s return its thread's next read of an output counts: up to the
    /// thread's next system call, which could write the output too, or to the end of the trace
    /// when it makes none (`Some(None)`). `None` — look for no read — when there is no listing,
    /// it does not reach that far, or `call` has no return.
    pub(crate) fn read_until(listed: Option<&Self>, call: &TtdCall) -> Option<Option<TtdPosition>> {
        listed?.next(call.unique_thread_id, call.end?)
    }

    fn from_listing(listing: &TtdListing<TtdCall>) -> Self {
        let whole = listing.complete && listing.records.len() as u64 == listing.total;
        let reached = (!whole).then(|| {
            listing.records.last().map_or(
                TtdPosition {
                    sequence: 0,
                    steps: 0,
                },
                |call| call.start,
            )
        });
        let mut starts: HashMap<u32, Vec<TtdPosition>> = HashMap::new();
        for call in listing
            .records
            .iter()
            .filter(|call| names_a_system_call(&call.function))
        {
            starts
                .entry(call.unique_thread_id)
                .or_default()
                .push(call.start);
        }
        // Each thread's first call after a return is found by its start, not the listing's order.
        for starts in starts.values_mut() {
            starts.sort_unstable();
        }
        Self { starts, reached }
    }

    /// Where `thread`'s first system call at or after `after` starts: `Some(None)` when it makes
    /// none, and `None` when the listing does not reach far enough to say.
    pub(crate) fn next(&self, thread: u32, after: TtdPosition) -> Option<Option<TtdPosition>> {
        // Sorted by start, so the first at or after `after` is found by halving.
        let found = self.starts.get(&thread).and_then(|starts| {
            starts
                .get(starts.partition_point(|start| *start < after))
                .copied()
        });
        match (found, self.reached) {
            (Some(start), _) => Some(Some(start)),
            (None, None) => Some(None),
            (None, Some(_)) => None,
        }
    }
}

/// Whether a function `ntdll!Nt*` matched is a system call. ntdll's own helpers named `Ntdll*`
/// match it too and are not: measured on ARM64, `NtdllpFreeStringRoutine` ran four steps after
/// `NtOpenKey` returned and before the program read the handle it wrote, so counting it as a
/// system call left that handle unsettled.
fn names_a_system_call(function: &str) -> bool {
    let name = function.rsplit_once('!').map_or(function, |(_, name)| name);
    !name
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ntdll"))
}

/// The windows a next read is looked for in after a return at `end`, cut at `until`: the rest of
/// the return's sequence, the next fifteen, then up to 256 on, since the read is usually close and
/// one never made costs every window.
fn next_read_windows(
    end: TtdPosition,
    until: Option<TtdPosition>,
) -> Vec<(TtdPosition, TtdPosition)> {
    let at = |sequence: u64| TtdPosition { sequence, steps: 0 };
    let edges = [
        end,
        at(end.sequence.saturating_add(1)),
        at(end.sequence.saturating_add(16)),
        at(end.sequence.saturating_add(256)),
    ];
    let mut windows = Vec::new();
    for window in edges.windows(2) {
        let from = window[0];
        let to = until.map_or(window[1], |until| until.min(window[1]));
        if to <= from {
            break;
        }
        windows.push((from, to));
    }
    windows
}

/// The program's next access, on `call`'s thread, to the `width` bytes at `address` after `call`
/// returned and before `until`: what tells a value the kernel wrote when the replay does not show
/// it at the return (see [`ttd_args`]). Another thread's write before it is returned instead, as
/// [`settling`] says.
pub(crate) fn next_access(
    e: &DebugEngine,
    call: &TtdCall,
    address: u64,
    width: u64,
    until: Option<TtdPosition>,
) -> Result<Option<TtdMemoryAccess>, DbgEngError> {
    let mask = TtdAccessMask {
        read: true,
        write: true,
        ..TtdAccessMask::default()
    };
    let Some(end) = call.end else {
        return Ok(None);
    };
    for (from, to) in next_read_windows(end, until) {
        let accesses = e.ttd_accesses_in(address..address.saturating_add(width), from, to, mask)?;
        if let Some(access) = settling(accesses, call.unique_thread_id) {
            return Ok(Some(access));
        }
    }
    Ok(None)
}

/// Of `accesses` in trace order, the one that says what `thread` next saw: its own first access,
/// unless another thread wrote the bytes before that, in which case that write — which is not a
/// read, so [`read_value`] takes no value from it. Another thread's read changes nothing and is
/// passed over.
fn settling(accesses: Vec<TtdMemoryAccess>, thread: u32) -> Option<TtdMemoryAccess> {
    accesses
        .into_iter()
        .find(|access| access.unique_thread_id == thread || access.kind != TtdAccessKind::Read)
}

/// The `width` bytes at `address` as `access` read them: `None` unless it is a read of all of them.
pub(crate) fn read_value(access: &TtdMemoryAccess, address: u64, width: u64) -> Option<u64> {
    if access.kind != TtdAccessKind::Read || access.size > 8 || width == 0 || width > 8 {
        return None;
    }
    let offset = address.checked_sub(access.address)?;
    if offset.checked_add(width)? > access.size {
        return None;
    }
    let mask = if width == 8 {
        u64::MAX
    } else {
        (1u64 << (width * 8)) - 1
    };
    Some((access.value >> (offset * 8)) & mask)
}

/// Makes the thread whose system id is `system` the current one, since a position's registers
/// are the current thread's and a seek does not choose it. `false` when the session has no such
/// thread.
pub(crate) fn select_thread(e: &DebugEngine, system: u32) -> Result<bool, DbgEngError> {
    if e.current_thread_system_id()? == system {
        return Ok(true);
    }
    let Some(engine) = e
        .session_threads()?
        .into_iter()
        .find(|(_, id)| *id == system)
        .map(|(engine, _)| engine)
    else {
        return Ok(false);
    };
    e.set_current_thread_engine_id(engine)?;
    Ok(true)
}

/// One call: its words read where the calling convention puts them at the start, its inputs
/// read there, and — when it returned — its outputs and return value read at the end. `None` for
/// a call the replay cannot be placed at the entry of, on the call's own thread: the convention
/// says where the arguments are only there, and another thread's registers are not this call's.
/// The flag says whether every argument's word was read. An output the return cannot settle is
/// read where the program next read it, before the thread's next system call: `system_calls` is
/// listed the first time one is needed, and shared by every call decoded.
#[allow(clippy::too_many_arguments)]
fn decode_call(
    e: &DebugEngine,
    machine: &ReplayMachine,
    set: dbgscope::dbgeng::InstructionSet,
    pointer: u64,
    pc: &str,
    call: &TtdCall,
    system_calls: &mut Option<Option<SystemCalls>>,
    signature: &ttd_args::Signature,
) -> Result<Option<DecodedCall>, DbgEngError> {
    use ttd_args::Machine as _;
    e.ttd_seek(call.start)?;
    if !select_thread(e, call.thread_id)? || machine.register(pc) != Some(call.function_address) {
        return Ok(None);
    }
    let words = signature.entry_words(set, machine);
    let complete = words.iter().all(Option::is_some);
    let mut arguments = signature.at_call(&words, pointer, machine);
    let mut returned = None;
    if let Some(end) = call.end {
        if signature.reads_at_return(pointer) {
            e.ttd_seek(end)?;
            if select_thread(e, call.thread_id)? {
                let mut failed = None;
                let mut next = |address: u64, width: u64| {
                    let listed = system_calls.get_or_insert_with(|| {
                        SystemCalls::list(e, machine.budget, SYSTEM_CALL_LIMIT)
                    });
                    let until = SystemCalls::read_until(listed.as_ref(), call)?;
                    match next_access(e, call, address, width, until) {
                        Ok(access) => access.and_then(|access| {
                            Some((
                                read_value(&access, address, width)?,
                                access.start.to_string(),
                            ))
                        }),
                        Err(error) => {
                            failed.get_or_insert(error);
                            None
                        }
                    }
                };
                signature.at_return(&words, pointer, machine, &mut arguments, &mut next);
                if let Some(error) = failed {
                    return Err(error);
                }
            }
        }
        returned = call
            .return_value
            .and_then(|raw| signature.returned(raw, pointer, machine));
    }
    let arguments = arguments
        .into_iter()
        .map(|argument| structured::TtdArgument {
            name: argument.name,
            value: argument.word.map(addr),
            meaning: argument.meaning,
            at_return: argument.at_return,
            unchanged: argument.unchanged,
            read_at: argument.read_at,
        })
        .collect();
    Ok(Some((arguments, returned, complete)))
}

/// A decoded call: its arguments, its return value named, and whether every word was read.
type DecodedCall = (Vec<structured::TtdArgument>, Option<String>, bool);

/// The answer when the query was stopped before TTD was asked.
fn no_calls(patterns: Vec<String>, halted: WalkHalt) -> Output {
    let report = structured::TtdCallList {
        patterns,
        calls: Vec::new(),
        total: 0,
        complete: false,
        halted: Some(halted),
        decode: None,
    };
    Output::typed(render_calls(&report), report)
}

fn call_record(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    call: &TtdCall,
) -> structured::TtdCallRecord {
    structured::TtdCallRecord {
        function: call.function.clone(),
        function_address: addr(call.function_address),
        return_address: addr(call.return_address),
        caller: symbol_text(e, budget, call.return_address),
        return_value: call.return_value.map(addr),
        return_unread: call.return_unread,
        parameters: call.parameters.iter().map(|word| word.map(addr)).collect(),
        arguments: None,
        returned: None,
        thread_id: call.thread_id,
        unique_thread_id: call.unique_thread_id,
        start: call.start.to_string(),
        end: call.end.map(|end| end.to_string()),
    }
}

pub(crate) fn render_calls(report: &structured::TtdCallList) -> String {
    let mut out = format!(
        "Calls to {}: {}\n",
        report.patterns.join(", "),
        listing_line(
            report.calls.len(),
            report.total,
            report.complete,
            report.halted
        )
    );
    for call in &report.calls {
        let returned = match (call.return_value.as_deref(), call.returned.as_deref()) {
            (Some(value), Some(meaning)) if !meaning.starts_with("0x") => {
                format!(" -> {meaning} ({value})")
            }
            (Some(value), _) => format!(" -> {value}"),
            (None, _) if call.return_unread => " -> ?".into(),
            (None, _) => String::new(),
        };
        let caller = call
            .caller
            .as_deref()
            .map(|caller| format!(" from {caller}"))
            .unwrap_or_default();
        let arguments = match &call.arguments {
            Some(arguments) => arguments
                .iter()
                .map(|argument| {
                    let shown = argument
                        .meaning
                        .as_deref()
                        .or(argument.value.as_deref())
                        .unwrap_or("?");
                    format!("{}={shown}", argument.name)
                })
                .collect::<Vec<_>>()
                .join(", "),
            None => call
                .parameters
                .iter()
                .map(|word| word.as_deref().unwrap_or("?"))
                .collect::<Vec<_>>()
                .join(", "),
        };
        out.push_str(&format!(
            "{:>12} .. {:<12} tid {:#x}  {}({arguments}){returned}{caller}\n",
            call.start,
            call.end.as_deref().unwrap_or("not found"),
            call.thread_id,
            call.function,
        ));
        for argument in call.arguments.iter().flatten() {
            if let Some(at_return) = &argument.at_return {
                let note = match (&argument.read_at, argument.unchanged) {
                    (Some(at), false) => format!(" (as the program next read it, at {at})"),
                    (Some(at), true) => {
                        format!(" (unchanged since the call, as the program next read it at {at})")
                    }
                    (None, true) => {
                        " (unchanged since the call: the recording may not hold the write)".into()
                    }
                    (None, false) => String::new(),
                };
                out.push_str(&format!(
                    "{:>28}{} at return: {at_return}{note}\n",
                    "", argument.name,
                ));
            }
        }
    }
    let unreturned = report.calls.iter().filter(|c| c.end.is_none()).count();
    if unreturned > 0 {
        out.push_str(&format!(
            "No return was found for {unreturned} of them: still running when the recording \
             ended, left by an exception, or called again from the same place first, as in a \
             recursion.\n"
        ));
    }
    if report.calls.iter().any(|call| {
        call.return_unread
            || call.arguments.is_none() && call.parameters.iter().any(Option::is_none)
    }) {
        out.push_str(
            "`?` is a value TTD does not give reliably: a structure or another one over 8 \
             bytes, an argument beside one, or a `float` or `double` that x86 code returned.\n",
        );
    }
    if let Some(decode) = &report.decode {
        out.push_str(&format!(
            "Arguments decoded for {} of {} calls to a function with a declared signature",
            decode.decoded, decode.known
        ));
        let part = report
            .calls
            .iter()
            .filter(|call| {
                call.arguments
                    .as_ref()
                    .is_some_and(|arguments| arguments.iter().any(|a| a.value.is_none()))
            })
            .count();
        if part > 0 {
            out.push_str(&format!(
                "; {part} more in part, an argument the replay could not read"
            ));
        }
        out.push_str(&match (&decode.failed, decode.halted) {
            (Some(why), _) => format!("; {why}.\n"),
            (None, Some(halt)) => format!("; the decoding {}.\n", halt.phrase()),
            (None, None) => ".\n".into(),
        });
        if let Some(replay) = &decode.replay {
            out.push_str(&replay_line(replay));
        }
    }
    out
}

fn access_kind(kind: &TtdAccessKind) -> (structured::TtdAccessKind, Option<String>) {
    match kind {
        TtdAccessKind::Read => (structured::TtdAccessKind::Read, None),
        TtdAccessKind::Write => (structured::TtdAccessKind::Write, None),
        TtdAccessKind::Execute => (structured::TtdAccessKind::Execute, None),
        TtdAccessKind::CodeFetch => (structured::TtdAccessKind::CodeFetch, None),
        TtdAccessKind::Other(name) => (structured::TtdAccessKind::Other, Some(name.clone())),
    }
}

/// `ttd_memory`: every access of the kinds `access` names to `[start, end)`, typed.
pub(crate) fn memory(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    start: u64,
    end: u64,
    access: &str,
    limit: usize,
) -> Result<Output, Failed> {
    let mask = TtdAccessMask::parse(access).map_err(ttd_failed)?;
    let (accesses, total, complete, halted) = match budget() {
        None => (Vec::new(), 0, false, Some(WalkHalt::Deadline)),
        Some(budget_ms) => {
            let listing = e
                .ttd_memory(start, end, mask, limit, budget_ms)
                .map_err(ttd_failed)?;
            let halted = listing_halt(&listing);
            let accesses = listing
                .records
                .iter()
                .map(|access| access_record(e, budget, access))
                .collect();
            (accesses, listing.total, listing.complete, halted)
        }
    };
    let report = structured::TtdMemoryList {
        start: addr(start),
        end: addr(end),
        access: mask.letters(),
        accesses,
        total,
        complete,
        halted,
    };
    Ok(Output::typed(render_memory(&report), report))
}

fn access_record(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    access: &TtdMemoryAccess,
) -> structured::TtdMemoryAccessRecord {
    let (kind, kind_name) = access_kind(&access.kind);
    structured::TtdMemoryAccessRecord {
        kind,
        kind_name,
        address: addr(access.address),
        size: access.size,
        value: addr(access.value),
        instruction: addr(access.instruction),
        symbol: symbol_text(e, budget, access.instruction),
        thread_id: access.thread_id,
        unique_thread_id: access.unique_thread_id,
        position: access.start.to_string(),
    }
}

pub(crate) fn render_memory(report: &structured::TtdMemoryList) -> String {
    let mut out = format!(
        "Accesses ({}) to [{}, {}): {}\n",
        report.access,
        report.start,
        report.end,
        listing_line(
            report.accesses.len(),
            report.total,
            report.complete,
            report.halted
        )
    );
    for access in &report.accesses {
        let kind = access
            .kind_name
            .clone()
            .unwrap_or_else(|| format!("{:?}", access.kind).to_lowercase());
        out.push_str(&format!(
            "{:>12}  {kind:<9} {} size {} value {}  by {}{}\n",
            access.position,
            access.address,
            access.size,
            access.value,
            access.instruction,
            access
                .symbol
                .as_deref()
                .map(|symbol| format!(" {symbol}"))
                .unwrap_or_default(),
        ));
    }
    out
}

/// `ttd_events`: the recording's timeline, typed.
pub(crate) fn events(
    e: &DebugEngine,
    budget_ms: Option<u32>,
    limit: usize,
) -> Result<Output, Failed> {
    let (events, total, complete, halted) = match budget_ms {
        None => (Vec::new(), 0, false, Some(WalkHalt::Deadline)),
        Some(budget_ms) => {
            let listing = e.ttd_events(limit, budget_ms).map_err(ttd_failed)?;
            let halted = listing_halt(&listing);
            let events = listing.records.iter().map(event_record).collect();
            (events, listing.total, listing.complete, halted)
        }
    };
    let report = structured::TtdEventList {
        events,
        total,
        complete,
        halted,
    };
    Ok(Output::typed(render_events(&report), report))
}

fn event_record(event: &dbgscope::dbgeng::TtdEvent) -> structured::TtdEventRecord {
    use structured::TtdEventType as Type;
    let module = |m: &dbgscope::dbgeng::TtdModule| structured::TtdEventModule {
        path: m.name.clone(),
        base: addr(m.base),
        size: m.size,
        checksum: m.checksum,
        timestamp: m.timestamp,
    };
    let thread = |t: &dbgscope::dbgeng::TtdThread| structured::TtdEventThread {
        unique_id: t.unique_id,
        id: t.id,
    };
    let mut record = structured::TtdEventRecord {
        position: event.position.to_string(),
        event_type: Type::Other,
        type_name: None,
        module: None,
        thread: None,
        exception: None,
    };
    match &event.kind {
        TtdEventKind::ModuleLoaded(m) => {
            record.event_type = Type::ModuleLoaded;
            record.module = Some(module(m));
        }
        TtdEventKind::ModuleUnloaded(m) => {
            record.event_type = Type::ModuleUnloaded;
            record.module = Some(module(m));
        }
        TtdEventKind::ThreadCreated(t) => {
            record.event_type = Type::ThreadCreated;
            record.thread = Some(thread(t));
        }
        TtdEventKind::ThreadTerminated(t) => {
            record.event_type = Type::ThreadTerminated;
            record.thread = Some(thread(t));
        }
        TtdEventKind::Exception(e) => {
            record.event_type = Type::Exception;
            record.exception = Some(structured::TtdEventException {
                code: format!("{:#010x}", e.code),
                address: addr(e.address),
                flags: format!("{:#x}", e.flags),
                nested_record: e.nested.map(addr),
            });
        }
        TtdEventKind::Other(name) => record.type_name = Some(name.clone()),
        // dbgscope's enum may grow; a kind this build cannot name is still an event.
        #[allow(unreachable_patterns)]
        _ => {}
    }
    record
}

pub(crate) fn render_events(report: &structured::TtdEventList) -> String {
    let mut out = format!(
        "Trace events: {}\n",
        listing_line(
            report.events.len(),
            report.total,
            report.complete,
            report.halted
        )
    );
    for event in &report.events {
        let kind = event
            .type_name
            .clone()
            .unwrap_or_else(|| format!("{:?}", event.event_type));
        let detail = match event {
            structured::TtdEventRecord {
                module: Some(m), ..
            } => format!("{} at {} size {:#x}", m.path, m.base, m.size),
            structured::TtdEventRecord {
                thread: Some(t), ..
            } => format!("thread {:#x} (unique {})", t.id, t.unique_id),
            structured::TtdEventRecord {
                exception: Some(e), ..
            } => {
                let nested = e.nested_record.as_deref();
                let nested = nested.map(|at| format!(" nested in {at}"));
                format!(
                    "{} at {} flags {}{}",
                    e.code,
                    e.address,
                    e.flags,
                    nested.unwrap_or_default()
                )
            }
            _ => String::new(),
        };
        out.push_str(&format!("{:>22}  {kind:<16} {detail}\n", event.position));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// ttd_console

/// Pointer width of the target's user mode, from its instruction set.
fn pointer_bytes(set: InstructionSet) -> Option<u64> {
    match set {
        InstructionSet::Amd64 | InstructionSet::Arm64 => Some(8),
        InstructionSet::X86 => Some(4),
        _ => None,
    }
}

/// Where the standard handles live, as `(PEB.ProcessParameters, StandardInput)` offsets.
///
/// Fixed by the ABI rather than read from `ntdll`'s types, so a trace whose symbols do not load
/// still answers: `RTL_USER_PROCESS_PARAMETERS` opens with four `ULONG`s, a console handle and a
/// `ULONG` of console flags, and the three standard handles follow it — `0x20`/`0x28`/`0x30` at
/// 64 bits, `0x18`/`0x1c`/`0x20` at 32 (both measured against `dt`).
fn standard_handle_offsets(pointer: u64) -> (u64, u64) {
    match pointer {
        8 => (0x20, 0x20),
        _ => (0x10, 0x18),
    }
}

fn read_pointer(e: &DebugEngine, address: u64, pointer: u64) -> Result<u64, DbgEngError> {
    let bytes = e.read_memory(address, pointer as usize)?;
    let mut value = [0u8; 8];
    value[..bytes.len().min(8)].copy_from_slice(&bytes[..bytes.len().min(8)]);
    Ok(u64::from_le_bytes(value))
}

/// The process's standard handles as its parameters hold them at the current position:
/// `[input, output, error]`.
fn standard_handles(e: &DebugEngine, pointer: u64) -> Result<[u64; 3], DbgEngError> {
    let (parameters_at, first) = standard_handle_offsets(pointer);
    let peb = e.current_process_peb()?;
    let parameters = read_pointer(e, peb + parameters_at, pointer)?;
    Ok([
        read_pointer(e, parameters + first, pointer)?,
        read_pointer(e, parameters + first + pointer, pointer)?,
        read_pointer(e, parameters + first + 2 * pointer, pointer)?,
    ])
}

/// Which standard stream a handle is, compared at the target's pointer width.
fn classify_handle(handle: u64, standard: [u64; 3], pointer: u64) -> structured::ConsoleStream {
    use structured::ConsoleStream as Stream;
    let mask = match pointer {
        4 => u64::from(u32::MAX),
        _ => u64::MAX,
    };
    let is = |other: u64| other & mask == handle & mask && other & mask != 0;
    match (is(standard[1]), is(standard[2]), is(standard[0])) {
        (true, true, _) => Stream::StdoutAndStderr,
        (true, false, _) => Stream::Stdout,
        (false, true, _) => Stream::Stderr,
        (false, false, true) => Stream::Stdin,
        (false, false, false) => Stream::Other,
    }
}

/// Calls made inside another listed call on the same thread, dropped: a write API that delegates
/// to another would otherwise print every byte twice.
///
/// A call with no return holds none. An exception may have left it, and then what its thread wrote
/// since is its own. When the same place calls the function again, TTD gives the call that the
/// exception left the later one's return. The listing passes that on where it cannot tell the two
/// apart, as at the first step of a sequence on x64 and x86 (`FOLLOWUPS.md` item 175), so it is taken
/// back first. Two calls to one function also end together when the first ends in a jump to the
/// second, which none of [`CONSOLE_FUNCTIONS`] does.
fn outermost(mut calls: Vec<TtdCall>) -> Vec<TtdCall> {
    let mut returns = BTreeSet::new();
    for call in calls.iter_mut().rev() {
        if let Some(end) = call.end
            && !returns.insert((call.unique_thread_id, call.function_address, end))
        {
            (call.end, call.return_value) = (None, None);
        }
    }
    let mut kept: Vec<TtdCall> = Vec::with_capacity(calls.len());
    for call in calls {
        let inside = kept.iter().any(|outer| {
            outer.unique_thread_id == call.unique_thread_id
                && outer.start < call.start
                && outer.end.is_some_and(|end| call.start < end)
        });
        if !inside {
            kept.push(call);
        }
    }
    kept
}

/// The text a write carried: UTF-16 for a wide console call, otherwise bytes read as UTF-8.
fn decode_text(bytes: &[u8], wide: bool) -> String {
    if wide {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// The words a write call was given: where to, from where, and how much.
struct Written {
    handle: u64,
    buffer: u64,
    length: u64,
}

/// What `call` wrote, read where it starts. `None` when it was to no standard stream, unless
/// `all_handles` are asked for.
fn console_write(
    e: &DebugEngine,
    pointer: u64,
    call: &TtdCall,
    written: Written,
    all_handles: bool,
) -> Result<Option<structured::ConsoleWrite>, DbgEngError> {
    let Written {
        handle,
        buffer,
        length,
    } = written;
    e.ttd_seek(call.start)?;
    let standard = standard_handles(e, pointer)?;
    let stream = classify_handle(handle, standard, pointer);
    if stream == structured::ConsoleStream::Other && !all_handles {
        return Ok(None);
    }
    let wide = call.function.ends_with("WriteConsoleW");
    // A `DWORD` in all three: the upper half of the register carrying it is left unspecified by
    // both 64-bit calling conventions. A console call counts characters, a file write bytes.
    let length = length & u64::from(u32::MAX);
    let bytes = if wide {
        length.saturating_mul(2)
    } else {
        length
    };
    let wanted = bytes.min(WRITE_CAP);
    let (text, unreadable) = match e.read_memory(buffer, wanted as usize) {
        Ok(read) => (decode_text(&read, wide), None),
        Err(error) => (String::new(), Some(error.to_string())),
    };
    Ok(Some(structured::ConsoleWrite {
        position: call.start.to_string(),
        thread_id: call.thread_id,
        stream,
        handle: addr(handle),
        function: call.function.clone(),
        length: bytes,
        text,
        truncated: wanted < bytes,
        succeeded: call.return_value.map(|value| value as u32 != 0),
        unreadable,
    }))
}

/// `ttd_console`: what the recorded program wrote to its standard streams, read from the write
/// calls' own buffers at the moment of each call.
pub(crate) fn console(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    all_handles: bool,
    limit: usize,
) -> Result<Output, Failed> {
    let pointer = pointer_bytes(e.instruction_set()).ok_or_else(|| {
        Failed::categorised(
            ErrorCategory::InvalidArgument,
            "the console of a trace is read for x86, x64 and ARM64 targets only",
        )
    })?;
    let source: Vec<String> = CONSOLE_FUNCTIONS.iter().map(|f| f.to_string()).collect();
    let Some(budget_ms) = budget() else {
        return Err(Failed::categorised(
            ErrorCategory::Timeout,
            "no time was left to read the trace's console",
        ));
    };
    let listing = e
        .ttd_calls(&CONSOLE_FUNCTIONS, limit, budget_ms)
        .map_err(ttd_failed)?;
    let mut halted = listing_halt(&listing);
    let mut complete = listing.complete && listing.records.len() as u64 == listing.total;
    let calls_found = listing.total;
    let calls = outermost(listing.records);

    let (read, landing) = excursion(e, budget, |e, _| {
        let mut writes = Vec::new();
        let mut other = 0u64;
        let mut stopped = None;
        for call in &calls {
            let word = |index: usize| call.parameters.get(index).copied().flatten();
            let (Some(handle), Some(buffer), Some(length)) = (word(0), word(1), word(2)) else {
                continue;
            };
            match unless_halted(halt, || {
                let written = Written {
                    handle,
                    buffer,
                    length,
                };
                console_write(e, pointer, call, written, all_handles)
            }) {
                Ok(write) => match write? {
                    Some(write) => writes.push(write),
                    None => other += 1,
                },
                Err(why) => {
                    stopped = Some(why);
                    break;
                }
            }
        }
        Ok((writes, other, stopped))
    })
    .map_err(ttd_failed)?;
    let (writes, other_handles, stopped) = match read {
        Ok(read) => read,
        Err(error) => return Err(excursion_failed(error, landing)),
    };
    if stopped.is_some() {
        complete = false;
        halted = halted.or(stopped);
    }
    let report = structured::ConsoleTranscript {
        source,
        writes,
        calls: calls_found,
        other_handles,
        complete,
        halted,
        replay: landing.into(),
    };
    Ok(Output::typed(render_console(&report), report))
}

pub(crate) fn render_console(report: &structured::ConsoleTranscript) -> String {
    use structured::ConsoleStream as Stream;
    let mut out = format!(
        "{} write call(s) found ({}); {} shown",
        report.calls,
        report.source.join(", "),
        report.writes.len()
    );
    if report.other_handles > 0 {
        out.push_str(&format!(
            ", {} to other handles left out",
            report.other_handles
        ));
    }
    out.push_str(match (report.complete, report.halted) {
        (true, _) => ".\n",
        (false, Some(WalkHalt::Deadline)) => "; the read ran out of time before the end.\n",
        (false, Some(WalkHalt::Interrupted)) => "; the read was interrupted before the end.\n",
        (false, None) => "; more calls than `limit` were found.\n",
    });
    for write in &report.writes {
        let stream = match write.stream {
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
            Stream::StdoutAndStderr => "stdout+err",
            Stream::Stdin => "stdin",
            Stream::Other => "other",
        };
        let text = match &write.unreadable {
            Some(why) => format!("<unreadable: {why}>"),
            None => format!("{:?}", write.text),
        };
        out.push_str(&format!(
            "{:>12}  {stream:<10} {}{}{}\n",
            write.position,
            text,
            if write.truncated { " (cut)" } else { "" },
            match write.succeeded {
                Some(true) => "",
                Some(false) => " (the call failed)",
                None => " (the call never returned)",
            }
        ));
    }
    // What the streams carried: a write that failed, or never returned, asked for text that may
    // not have reached them, so it is listed above and left out here.
    for stream in [Stream::Stdout, Stream::Stderr] {
        let joined: String = report
            .writes
            .iter()
            .filter(|w| w.stream == stream && w.succeeded == Some(true))
            .map(|w| w.text.as_str())
            .collect();
        if !joined.is_empty() {
            out.push_str(&format!(
                "--- {} ---\n{joined}{}",
                if stream == Stream::Stdout {
                    "stdout"
                } else {
                    "stderr"
                },
                if joined.ends_with('\n') { "" } else { "\n" }
            ));
        }
    }
    out.push_str(&replay_line(&report.replay));
    out
}

pub(crate) fn replay_line(replay: &structured::ReplayLanding) -> String {
    match (replay.rewound, replay.position.as_deref()) {
        (true, Some(at)) => format!("The replay was put back at {at}.\n"),
        (_, at) => format!(
            "The replay could not be put back where it was{}.\n",
            at.map(|at| format!("; it is at {at}")).unwrap_or_default()
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// ttd_origin

/// One name for part of a register, and the bytes of the whole register it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct View {
    /// As TTD's register searches take it.
    pub(crate) name: String,
    pub(crate) offset: u32,
    pub(crate) width: u32,
    /// The bytes a write through this name changes: its own, and on x64 and A64 a 32-bit write's
    /// zeroing of the upper half as well.
    pub(crate) footprint: (u32, u32),
}

impl View {
    fn new(name: impl Into<String>, offset: u32, width: u32, footprint: (u32, u32)) -> Self {
        Self {
            name: name.into(),
            offset,
            width,
            footprint,
        }
    }
}

/// Every way `set` names part of the register `full`, widest first. `full` is TTD's spelling of
/// the whole register, except for x86's vector registers: TTD knows those by their low half only,
/// so the widest name stands for one here.
fn register_views(set: InstructionSet, full: &str) -> Option<Vec<View>> {
    let full = full.to_ascii_lowercase();
    match set {
        InstructionSet::Arm64 => {
            if full == "sp" {
                return Some(vec![
                    View::new("sp", 0, 8, (0, 8)),
                    View::new("wsp", 0, 4, (0, 8)),
                ]);
            }
            if let Some(number) = full.strip_prefix('v') {
                let number: u32 = number.parse().ok()?;
                // A scalar write through any of these clears the rest of the vector.
                return (number <= 31).then(|| {
                    [("q", 16), ("v", 16), ("d", 8), ("s", 4), ("h", 2), ("b", 1)]
                        .into_iter()
                        .map(|(letter, width)| {
                            View::new(format!("{letter}{number}"), 0, width, (0, 16))
                        })
                        .collect()
                });
            }
            let number: u32 = full.strip_prefix('x')?.parse().ok()?;
            (number <= 30).then(|| {
                vec![
                    View::new(format!("x{number}"), 0, 8, (0, 8)),
                    View::new(format!("w{number}"), 0, 4, (0, 8)),
                ]
            })
        }
        InstructionSet::Amd64 | InstructionSet::X86 if full.starts_with("zmm") => {
            let number: u32 = full.strip_prefix("zmm")?.parse().ok()?;
            let count = if set == InstructionSet::Amd64 { 32 } else { 8 };
            // An SSE write leaves what is above it. A VEX one clears it, and the decoder says so
            // by listing the whole register as written.
            (number < count).then(|| {
                [("zmm", 64), ("ymm", 32), ("xmm", 16)]
                    .into_iter()
                    .map(|(letters, width)| {
                        View::new(format!("{letters}{number}"), 0, width, (0, width))
                    })
                    .collect()
            })
        }
        InstructionSet::Amd64 => {
            const LEGACY: [(&str, &str, &str, &str, &str); 4] = [
                ("rax", "eax", "ax", "al", "ah"),
                ("rbx", "ebx", "bx", "bl", "bh"),
                ("rcx", "ecx", "cx", "cl", "ch"),
                ("rdx", "edx", "dx", "dl", "dh"),
            ];
            const INDEX: [(&str, &str, &str, &str); 4] = [
                ("rsi", "esi", "si", "sil"),
                ("rdi", "edi", "di", "dil"),
                ("rbp", "ebp", "bp", "bpl"),
                ("rsp", "esp", "sp", "spl"),
            ];
            if let Some((q, d, w, l, h)) = LEGACY.iter().find(|row| row.0 == full) {
                return Some(vec![
                    View::new(*q, 0, 8, (0, 8)),
                    View::new(*d, 0, 4, (0, 8)),
                    View::new(*w, 0, 2, (0, 2)),
                    View::new(*l, 0, 1, (0, 1)),
                    View::new(*h, 1, 1, (1, 2)),
                ]);
            }
            if let Some((q, d, w, l)) = INDEX.iter().find(|row| row.0 == full) {
                return Some(vec![
                    View::new(*q, 0, 8, (0, 8)),
                    View::new(*d, 0, 4, (0, 8)),
                    View::new(*w, 0, 2, (0, 2)),
                    View::new(*l, 0, 1, (0, 1)),
                ]);
            }
            let number: u32 = full.strip_prefix('r')?.parse().ok()?;
            (8..=15).contains(&number).then(|| {
                vec![
                    View::new(format!("r{number}"), 0, 8, (0, 8)),
                    View::new(format!("r{number}d"), 0, 4, (0, 8)),
                    View::new(format!("r{number}w"), 0, 2, (0, 2)),
                    View::new(format!("r{number}b"), 0, 1, (0, 1)),
                ]
            })
        }
        InstructionSet::X86 => {
            const LEGACY: [(&str, &str, &str, &str); 4] = [
                ("eax", "ax", "al", "ah"),
                ("ebx", "bx", "bl", "bh"),
                ("ecx", "cx", "cl", "ch"),
                ("edx", "dx", "dl", "dh"),
            ];
            if let Some((d, w, l, h)) = LEGACY.iter().find(|row| row.0 == full) {
                return Some(vec![
                    View::new(*d, 0, 4, (0, 4)),
                    View::new(*w, 0, 2, (0, 2)),
                    View::new(*l, 0, 1, (0, 1)),
                    View::new(*h, 1, 1, (1, 2)),
                ]);
            }
            let (d, w) = [("esi", "si"), ("edi", "di"), ("ebp", "bp"), ("esp", "sp")]
                .into_iter()
                .find(|row| row.0 == full)?;
            Some(vec![View::new(d, 0, 4, (0, 4)), View::new(w, 0, 2, (0, 2))])
        }
        _ => None,
    }
}

/// The five registers the debugger prints by name rather than number, with a `w` for their 32-bit
/// views. TTD's register searches take the numbered names.
const A64_ALIASES: [(&str, &str); 10] = [
    ("xip0", "x16"),
    ("wip0", "w16"),
    ("xip1", "x17"),
    ("wip1", "w17"),
    ("xpr", "x18"),
    ("wpr", "w18"),
    ("fp", "x29"),
    ("wfp", "w29"),
    ("lr", "x30"),
    ("wlr", "w30"),
];

/// The register the decoder or a caller spelled `name` as: the whole of it, as
/// [`register_views`] takes it, and the view `name` is. The A64 decoder spells five registers as
/// the debugger does ([`A64_ALIASES`]), and the x64 one the low bytes of r8 to r15 as `r8l`.
pub(crate) fn resolve_register(set: InstructionSet, name: &str) -> Option<(String, View)> {
    let name = name.to_ascii_lowercase();
    let name = match set {
        InstructionSet::Arm64 => A64_ALIASES
            .iter()
            .find(|(alias, _)| *alias == name)
            .map_or(name, |(_, numbered)| numbered.to_string()),
        InstructionSet::Amd64 if name.starts_with('r') && name.ends_with('l') => {
            format!("{}b", &name[..name.len() - 1])
        }
        _ => name,
    };
    let vector = name
        .strip_prefix(['q', 'v', 'd', 's', 'h', 'b'])
        .filter(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()));
    let full = match set {
        InstructionSet::Arm64 if name == "wsp" => "sp".to_string(),
        InstructionSet::Arm64 if vector.is_some() => format!("v{}", vector.unwrap_or_default()),
        InstructionSet::Amd64 | InstructionSet::X86
            if ["xmm", "ymm", "zmm"].iter().any(|v| name.starts_with(v)) =>
        {
            format!("zmm{}", &name[3..])
        }
        InstructionSet::Arm64 => match name.strip_prefix('w') {
            Some(rest) => format!("x{rest}"),
            None => name.clone(),
        },
        _ => {
            // Every x86 spelling is in exactly one row, so the row that holds it is the register.
            let candidates = [
                "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "eax", "ebx", "ecx", "edx",
                "esi", "edi", "ebp", "esp",
            ];
            let mut full = None;
            for candidate in candidates
                .iter()
                .map(|c| c.to_string())
                .chain((8..=15).map(|n| format!("r{n}")))
            {
                if register_views(set, &candidate)
                    .is_some_and(|views| views.iter().any(|v| v.name == name))
                {
                    full = Some(candidate);
                    break;
                }
            }
            full?
        }
    };
    let view = register_views(set, &full)?
        .into_iter()
        .find(|v| v.name == name)?;
    Some((full, view))
}

fn is_zero_register(set: InstructionSet, name: &str) -> bool {
    set == InstructionSet::Arm64 && matches!(name, "xzr" | "wzr")
}

/// A location being traced: bytes of memory, or bytes of a register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Loc {
    Memory {
        address: u64,
        size: u64,
    },
    Register {
        full: String,
        offset: u32,
        size: u32,
    },
}

impl Loc {
    fn structured(&self, set: InstructionSet) -> structured::OriginLocation {
        match self {
            Loc::Memory { address, size } => structured::OriginLocation::Memory {
                address: addr(*address),
                size: *size,
            },
            Loc::Register { full, offset, size } => structured::OriginLocation::Register {
                name: register_label(set, full, *offset, *size),
            },
        }
    }
}

/// A register's bytes as a name: the view that is exactly those bytes, else `x8[1..2]` — of the
/// narrowest name that holds them for an x86 vector register, so part of what an SSE instruction
/// moved is part of `xmm0` rather than of `zmm0`.
fn register_label(set: InstructionSet, full: &str, offset: u32, size: u32) -> String {
    let views = register_views(set, full).unwrap_or_default();
    if let Some(view) = views.iter().find(|v| v.offset == offset && v.width == size) {
        return view.name.clone();
    }
    let name = views
        .iter()
        .rfind(|v| full.starts_with("zmm") && offset + size <= v.width)
        .map_or(full, |v| v.name.as_str());
    format!("{name}[{offset}..{}]", offset + size)
}

/// What was learned about one location: how it got its value, and the inputs to trace next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hop {
    pub(crate) how: structured::OriginHow,
    pub(crate) inputs: Vec<Loc>,
    /// What the same location still owes: bytes the write found did not cover, which an older
    /// write supplied. Traced back from the same writer.
    pub(crate) rest: Vec<Loc>,
    pub(crate) note: Option<String>,
}

impl Hop {
    pub(crate) fn leaf(how: structured::OriginHow, note: Option<String>) -> Self {
        Self {
            how,
            inputs: Vec::new(),
            rest: Vec::new(),
            note,
        }
    }
}

/// The memory reads an instruction made, from TTD's record of it rather than its operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Read {
    pub(crate) address: u64,
    pub(crate) size: u64,
}

pub(crate) fn operand_register(operand: &Operand) -> Option<&RegisterOperand> {
    match operand {
        Operand::Register(register) => Some(register),
        _ => None,
    }
}

fn has_memory_operand(ins: &Instruction) -> bool {
    ins.operands
        .iter()
        .any(|operand| matches!(operand, Operand::Memory(_)))
}

/// Whether `ins` enters the kernel. A 32-bit program does it on x64 Windows by a far jump into
/// 64-bit code, none of which is in its recording: the jump is the last instruction recorded
/// before the call has returned (`jmp 0033:…`, measured 2026-12-30). A far branch's encoding ends
/// with the selector, which the decoder does not give, and one to `0023` stays in 32-bit code.
pub(crate) fn is_system_call(ins: &Instruction) -> bool {
    let far = |operand: &Operand| matches!(operand, Operand::Other(name) if name.starts_with("farbranch"));
    matches!(
        ins.mnemonic.as_str(),
        "svc" | "syscall" | "sysenter" | "int" | "hvc" | "smc"
    ) || (ins.operands.iter().any(far) && ins.bytes.ends_with("3300"))
}

/// Whether the decoder could not say what `ins` does. A64's gives an instruction it does not know
/// one undecoded operand; x86's gives bytes that are no instruction no operand and no known flow.
fn undecoded(ins: &Instruction) -> bool {
    matches!(ins.operands.as_slice(), [Operand::Undecoded(_)])
        || matches!(ins.flow, Flow::Unknown | Flow::Unreadable)
}

/// The whole register a decoded operand belongs to, with its view.
pub(crate) fn decoded_register(
    set: InstructionSet,
    register: &RegisterOperand,
) -> Option<(String, View)> {
    resolve_register(set, &register.name)
}

/// What an operand names of each register in it: of `x8` all, and of the registers in an A64 list,
/// `{v0.s,v1.s}[1]`, the elements it says.
fn operand_views(set: InstructionSet, operand: &Operand) -> Vec<(String, View)> {
    match operand {
        Operand::Register(register) => decoded_register(set, register).into_iter().collect(),
        Operand::Vector(list) => list
            .registers
            .iter()
            .map(|register| {
                let alone = VectorOperand {
                    registers: vec![register.clone()],
                    ..list.clone()
                };
                let bytes = list.bytes();
                // A write to one element keeps the others, and one to the lower half clears the
                // upper.
                let footprint = match list.lanes {
                    Lanes::One(_) => (bytes.start, bytes.end),
                    Lanes::All(_) => (0, register.width),
                };
                let width = bytes.end - bytes.start;
                let view = View::new(alone.to_string(), bytes.start, width, footprint);
                (register.full.clone(), view)
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// How a register got the bytes `[offset, offset + size)` from the instruction that wrote it,
/// through the view `written`.
///
/// Bytes outside what the write reached kept a value an older writer gave them, so they are owed
/// back past this one — `mov al,cl` changes one byte of `rax` and leaves seven — as
/// [`memory_hop`] owes the bytes a store did not cover.
///
/// `reads` is what TTD recorded the instruction reading — the source of a load, whatever its
/// addressing — so no effective address is computed here.
pub(crate) fn register_hop(
    set: InstructionSet,
    ins: &Instruction,
    full: &str,
    offset: u32,
    size: u32,
    written: &View,
    reads: &[Read],
) -> Hop {
    let start = offset.max(written.footprint.0);
    let end = (offset + size).min(written.footprint.1);
    if start >= end {
        return Hop::leaf(
            structured::OriginHow::Unresolved,
            Some(format!(
                "the write to `{}` does not reach these bytes",
                written.name
            )),
        );
    }
    let mut rest = Vec::new();
    if offset < start {
        rest.push(Loc::Register {
            full: full.into(),
            offset,
            size: start - offset,
        });
    }
    if end < offset + size {
        rest.push(Loc::Register {
            full: full.into(),
            offset: end,
            size: offset + size - end,
        });
    }
    let mut hop = register_write(set, ins, full, start, end - start, written, reads);
    hop.rest = rest;
    hop
}

/// [`register_hop`] for bytes the write reached.
fn register_write(
    set: InstructionSet,
    ins: &Instruction,
    full: &str,
    offset: u32,
    size: u32,
    written: &View,
    reads: &[Read],
) -> Hop {
    use structured::OriginHow as How;
    if undecoded(ins) {
        return Hop::leaf(
            How::Unresolved,
            Some("the writing instruction was not decoded".into()),
        );
    }
    // A return address is the value of the register a call puts it in, which is A64's link
    // register. An x86 call writes the stack pointer too — the old pointer moved, not a return
    // address.
    if matches!(ins.flow, Flow::Call(_)) && is_link_register(set, full) {
        return Hop::leaf(How::ReturnAddress, None);
    }
    if is_system_call(ins) {
        return Hop::leaf(How::SystemCall, None);
    }
    if set != InstructionSet::Arm64 {
        return ttd_x86::register_write(set, ins, full, offset, size, written, reads);
    }
    // Bytes the write reached only by zero-extending: the instruction wrote zeros there.
    if offset >= written.offset + written.width {
        return Hop::leaf(
            How::Constant,
            Some(format!("zeroed by a write to `{}`", written.name)),
        );
    }
    let relative = offset.saturating_sub(written.offset);
    let size = size.min(written.offset + written.width - offset);

    // What an exclusive store writes is whether it stored, which none of its operands says.
    if is_exclusive_store(ins) {
        return computed(ins, Vec::new(), Vec::new());
    }
    if let Some(slot) = load_slot(set, ins, full) {
        return load_hop(ins, slot, relative, size, reads);
    }
    if has_memory_operand(ins) && ins.effect != Effect::LoadAddress {
        if let Some(Operand::Vector(list)) = ins.operands.first()
            && let Some(slot) = list.registers.iter().position(|r| r.full == full)
        {
            return structure_load(ins, list, slot, offset..offset + size, reads);
        }
        return moved_hop(ins, full);
    }
    // The decoder calls it a move where that leaves the source in the register and nothing else.
    // `ins`, and an `fmov` to an upper half, keep the rest of it, and only what was written is asked
    // about here. `dup` puts the source there more than once.
    if is_move(ins.effect) || matches!(ins.mnemonic.as_str(), "ins" | "fmov" | "dup") {
        return copied_hop(ins, relative, size);
    }
    let is_full = |register: &RegisterOperand| {
        decoded_register(set, register).is_some_and(|(register, _)| register == full)
    };
    let registers: Vec<&RegisterOperand> =
        ins.operands.iter().filter_map(operand_register).collect();
    let destination = registers.iter().position(|register| is_full(register));
    // Three-operand forms do not read their destination, except where the decoder says one does:
    // `movk` keeps the halves it does not replace.
    let reads_destination = ins.reads.iter().any(is_full);
    let sources: Vec<&RegisterOperand> = registers
        .iter()
        .enumerate()
        .filter(|(index, _)| Some(*index) != destination || reads_destination)
        .map(|(_, register)| *register)
        .collect();
    // `pacibsp` signs `x30` with `sp` and names neither.
    let unnamed: Vec<&RegisterOperand> = ins
        .reads
        .iter()
        .filter(|read| !registers.iter().any(|named| named.full == read.full))
        .collect();

    if ins.effect == Effect::LoadAddress {
        let bases: Vec<Loc> = ins
            .operands
            .iter()
            .filter_map(|operand| match operand {
                Operand::Memory(memory) => Some(memory),
                _ => None,
            })
            .flat_map(|memory| [memory.base.as_ref(), memory.index.as_ref()])
            .flatten()
            .filter_map(|register| decoded_register(set, register))
            .map(|(full, view)| Loc::Register {
                full,
                offset: 0,
                size: view.width,
            })
            .collect();
        return match bases.is_empty() {
            true => Hop::leaf(How::Constant, Some("an address the code encodes".into())),
            false => Hop {
                how: How::Computed,
                inputs: bases,
                rest: Vec::new(),
                note: Some("an address computed from registers".into()),
            },
        };
    }
    // Bitwise operations keep bytes in place; anything else may mix them, so its inputs
    // are traced whole.
    let in_place = matches!(ins.effect, Effect::BitXor | Effect::BitAnd | Effect::BitOr);
    let mut inputs = Vec::new();
    let mut unfollowed = Vec::new();
    let mut zero = false;
    for source in sources.into_iter().chain(unnamed) {
        if is_zero_register(set, &source.name) {
            zero = true;
            continue;
        }
        let Some((full, view)) = decoded_register(set, source) else {
            unfollowed.push(source.name.clone());
            continue;
        };
        let input = if in_place && relative < view.width {
            Loc::Register {
                full,
                offset: view.offset + relative,
                size: size.min(view.width - relative),
            }
        } else {
            Loc::Register {
                full,
                offset: view.offset,
                size: view.width,
            }
        };
        if !inputs.contains(&input) {
            inputs.push(input);
        }
    }
    if zero && inputs.is_empty() && unfollowed.is_empty() && !reads_flags(ins) {
        return Hop::leaf(How::Constant, None);
    }
    computed(ins, inputs, unfollowed)
}

/// How an A64 move left `size` bytes, from byte `at` of those it wrote. It has two operands, what
/// it writes and then what it moves there, as every encoding does that the decoder takes for one
/// (2026-12-31).
fn copied_hop(ins: &Instruction, at: u32, size: u32) -> Hop {
    use structured::OriginHow as How;
    let set = InstructionSet::Arm64;
    let source = ins.operands.get(1);
    let views = source.map(|source| operand_views(set, source));
    let (full, view) = match (views.and_then(|mut views| views.pop()), source) {
        (Some(view), _) => view,
        (None, Some(Operand::Immediate(_))) => return Hop::leaf(How::Constant, None),
        (None, Some(Operand::Register(register))) if is_zero_register(set, &register.name) => {
            return Hop::leaf(How::Constant, Some("the zero register".into()));
        }
        (None, _) => {
            return Hop::leaf(
                How::Unresolved,
                Some("a move with no source this can follow".into()),
            );
        }
    };
    let part = |(_, bytes): (usize, Range<u32>)| Loc::Register {
        full: full.clone(),
        offset: view.offset + bytes.start,
        size: bytes.end - bytes.start,
    };
    // `dup v0.4s,w3` puts the same four bytes in each element.
    let source = |at: u32| match ins.operands.first() {
        Some(Operand::Vector(filled)) if ins.mnemonic == "dup" => at % filled.element,
        _ => at,
    };
    let sources = (at..at + size).map(source).filter(|at| *at < view.width);
    let inputs = ranges(sources.map(|at| (0, at)));
    if !inputs.is_empty() {
        return Hop {
            how: How::Copied,
            inputs: inputs.into_iter().map(part).collect(),
            rest: Vec::new(),
            note: None,
        };
    }
    // Past the source's width: zeros, or copies of its sign bit, which is the one byte of it they
    // depend on.
    match ins.effect {
        Effect::MoveSigned => Hop {
            how: How::Computed,
            inputs: vec![part((0, view.width - 1..view.width))],
            rest: Vec::new(),
            note: Some(format!("sign-extended from `{}`", view.name)),
        },
        _ => Hop::leaf(
            How::Constant,
            Some("zero-extended from a narrower register".into()),
        ),
    }
}

fn is_link_register(set: InstructionSet, full: &str) -> bool {
    set == InstructionSet::Arm64 && full == "x30"
}

/// Which of the registers an A64 load fills `full` is, as `(slot, filled)`; `None` when the
/// instruction did not load it. A move from memory fills one register and a pair load two. What a
/// structure load fills is in its list.
///
/// The decoder gives the pair loads and the atomics [`Effect::Other`], its effects being about one
/// register, so a load is told by its shape instead: the registers the instruction writes that are
/// named before its memory operand, each once. `ldadd x1,x2,[x0]` names two and loads only `x2`,
/// and `ldadd x8,x8,[x9]` names one twice; the decoder's write list says which.
fn load_slot(set: InstructionSet, ins: &Instruction, full: &str) -> Option<(usize, usize)> {
    let memory = ins
        .operands
        .iter()
        .position(|operand| matches!(operand, Operand::Memory(_)))?;
    if !is_move(ins.effect) && ins.effect != Effect::Other {
        return None;
    }
    // A pair load reads for both of the registers it names, and one of them can be the zero
    // register, which is in no list of what is written.
    if begins_with(ins, &["ldp", "ldnp", "ldxp", "ldaxp"]) {
        let named = ins.operands.iter().map_while(operand_register);
        let slot = named
            .map(|register| decoded_register(set, register))
            .position(|register| register.is_some_and(|(name, _)| name == full))?;
        return Some((slot, 2));
    }
    let writes = |name: &str| {
        name == full
            || ins
                .writes
                .iter()
                .any(|w| decoded_register(set, w).is_some_and(|(w, _)| w == name))
    };
    let mut filled: Vec<String> = Vec::new();
    for operand in &ins.operands[..memory] {
        let Some((name, _)) = operand_register(operand).and_then(|r| decoded_register(set, r))
        else {
            continue;
        };
        if writes(&name) && !filled.contains(&name) {
            filled.push(name);
        }
    }
    let slot = filled.iter().position(|name| name == full)?;
    Some((slot, filled.len()))
}

/// How a loaded register got its bytes: from its share of what TTD recorded the load reading.
fn load_hop(
    ins: &Instruction,
    (slot, filled): (usize, usize),
    relative: u32,
    size: u32,
    reads: &[Read],
) -> Hop {
    use structured::OriginHow as How;
    let Some(read) = whole(reads) else {
        return no_read();
    };
    // Each register filled takes an equal share of what was read, in order: eight bytes each
    // for `ldp x1,x2`, four for `ldpsw`, which sign-extends them. The decoder gives the pair
    // forms `Other`, so `ldpsw`'s sign is read from its name.
    let element = (read.size / filled as u64).max(1);
    let base = read.address + slot as u64 * element;
    let relative = u64::from(relative);
    if relative >= element {
        return match ins.effect == Effect::MoveSigned || ins.mnemonic == "ldpsw" {
            true => Hop {
                how: How::Computed,
                inputs: vec![Loc::Memory {
                    address: base + element - 1,
                    size: 1,
                }],
                rest: Vec::new(),
                note: Some("sign-extended from a narrower load".into()),
            },
            false => Hop::leaf(
                How::Constant,
                Some("zero-extended from a narrower load".into()),
            ),
        };
    }
    Hop {
        how: How::Loaded,
        inputs: vec![Loc::Memory {
            address: base + relative,
            size: u64::from(size).min(element - relative),
        }],
        rest: Vec::new(),
        note: None,
    }
}

/// All of what TTD lists an A64 access in, which can be a part for each register, in either order.
fn whole(parts: &[Read]) -> Option<Read> {
    let first = parts.iter().map(|part| part.address).min()?;
    let end = parts.iter().map(|part| part.address + part.size).max()?;
    Some(Read {
        address: first,
        size: end - first,
    })
}

fn no_read() -> Hop {
    Hop::leaf(
        structured::OriginHow::Unresolved,
        Some("no memory read was recorded at the load".into()),
    )
}

/// The fewest ranges that hold `bytes`, each of which is a register's place in a list and a byte of
/// it. Where there is one thing the bytes are of, its place is 0.
fn ranges(bytes: impl IntoIterator<Item = (usize, u32)>) -> Vec<(usize, Range<u32>)> {
    let mut parts: Vec<(usize, Range<u32>)> = Vec::new();
    for (place, byte) in bytes.into_iter().collect::<BTreeSet<_>>() {
        match parts.last_mut() {
            Some((last, part)) if *last == place && part.end == byte => part.end += 1,
            _ => parts.push((place, byte..byte + 1)),
        }
    }
    parts
}

/// Which byte of which register in `list` goes with byte `at` of the memory an A64 structure load or
/// store moves. `ld1` and `st1` go through the registers one after another, and the others deal
/// elements out to them in turn. `None` past the last.
fn structure_byte(ins: &Instruction, list: &VectorOperand, at: u32) -> Option<(usize, u32)> {
    let count = list.registers.len() as u32;
    let element = at / list.element;
    let (register, lane) = match list.lanes {
        Lanes::One(lane) => (element, lane),
        Lanes::All(lanes) if matches!(ins.mnemonic.as_str(), "ld1" | "st1") => {
            (element / lanes, element % lanes)
        }
        Lanes::All(_) => (element % count, element / count),
    };
    let byte = lane * list.element + at % list.element;
    (register < count && byte < list.bytes().end).then_some((register as usize, byte))
}

/// How an A64 structure load left `bytes` of the register in place `slot` of its list.
fn structure_load(
    ins: &Instruction,
    list: &VectorOperand,
    slot: usize,
    bytes: Range<u32>,
    reads: &[Read],
) -> Hop {
    use structured::OriginHow as How;
    let Some(read) = whole(reads) else {
        return no_read();
    };
    // `ld1r` and the like read one element for each register, and put it in every place there.
    let repeats = ins.mnemonic.ends_with('r');
    let source = |byte: u32| {
        let byte = if repeats { byte % list.element } else { byte };
        (0..read.size as u32).find(|at| structure_byte(ins, list, *at) == Some((slot, byte)))
    };
    let Some(sources) = bytes.map(source).collect::<Option<Vec<u32>>>() else {
        return no_read();
    };
    let part = |bytes: Range<u32>| Loc::Memory {
        address: read.address + u64::from(bytes.start),
        size: (bytes.end - bytes.start).into(),
    };
    let inputs = ranges(sources.iter().map(|at| (0, *at)));
    if inputs.len() <= MAX_INPUTS {
        return Hop {
            how: How::Loaded,
            inputs: inputs.into_iter().map(|(_, bytes)| part(bytes)).collect(),
            rest: Vec::new(),
            note: None,
        };
    }
    // `ld2 {v0.16b,v1.16b},[x0]` puts sixteen of the bytes it reads in each, no two side by side.
    let element = list.element;
    let (first, last) = (sources[0] / element, sources[sources.len() - 1] / element);
    Hop {
        how: How::Computed,
        inputs: vec![part(first * element..(last + 1) * element)],
        rest: Vec::new(),
        note: Some(format!(
            "one {element}-byte element in every {} of these, from the first",
            list.registers.len()
        )),
    }
}

/// How an A64 access left `full`, a register it moved on, as `ldr x1,[x0],#8` does `x0`.
fn moved_hop(ins: &Instruction, full: &str) -> Hop {
    // How far a step of a copy or a fill goes is for the processor to choose.
    if full == "sp" || begins_with(ins, &["cpy", "set"]) {
        return stopped_at_a_move(ins, full);
    }
    let base = Loc::Register {
        full: full.into(),
        offset: 0,
        size: 8,
    };
    // By an amount the instruction holds, or by a register: `ld1 {v0.16b},[x0],x1`.
    let by = ins.operands.last().and_then(operand_register);
    let by = by.and_then(|register| decoded_register(InstructionSet::Arm64, register));
    let by = by.map(|(full, view)| Loc::Register {
        full,
        offset: 0,
        size: view.width,
    });
    let by = by.filter(|by| *by != base);
    computed(ins, [base].into_iter().chain(by).collect(), Vec::new())
}

/// The hop for a register that is not followed past the instruction that moved it on. A stack
/// pointer is one: each push, pop, call and return would be a hop of its own, so a walk that
/// followed them would spend itself counting the stack.
pub(crate) fn stopped_at_a_move(ins: &Instruction, full: &str) -> Hop {
    Hop::leaf(
        structured::OriginHow::Unresolved,
        Some(format!("`{full}` was moved by `{}`", ins.mnemonic)),
    )
}

/// The hop for bytes `ins` made out of `inputs`, noting what else went into them: registers this
/// does not trace, the flags, and inputs past [`MAX_INPUTS`].
pub(crate) fn computed(
    ins: &Instruction,
    mut inputs: Vec<Loc>,
    mut unfollowed: Vec<String>,
) -> Hop {
    let more = inputs.len().saturating_sub(MAX_INPUTS);
    inputs.truncate(MAX_INPUTS);
    if reads_flags(ins) && !inputs.is_empty() {
        unfollowed.push("flags".into());
    }
    let note = match (not_followed(&unfollowed), more) {
        (None, 0) if inputs.is_empty() => {
            Some("from the processor's flags or state, which this does not trace".into())
        }
        (note, 0) => note,
        (None, more) => Some(format!("and from {more} more input(s), not followed")),
        (Some(note), more) => Some(format!("{note}, and {more} more input(s)")),
    };
    Hop {
        how: structured::OriginHow::Computed,
        inputs,
        rest: Vec::new(),
        note,
    }
}

/// The instructions besides `cmovcc` that make a value of the flags as well as of what they read,
/// which the decoder does not say: the flags are not a register to it. x86's first, `adc` being
/// A64's too. One that reads the flags and nothing else needs no entry, and the direction flag,
/// which says only which way a string instruction steps, has none.
const READS_FLAGS: [&str; 24] = [
    "adc", "sbb", "rcl", "rcr", "adcx", "adox", "daa", "das", "aaa", "aas", "adcs", "sbc", "sbcs",
    "ngc", "ngcs", "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg",
];

fn reads_flags(ins: &Instruction) -> bool {
    ins.mnemonic.starts_with("cmov") || READS_FLAGS.contains(&ins.mnemonic.as_str())
}

/// The note for inputs a computation read that are not registers this can trace, so a branch
/// that stops short says so rather than looking complete.
fn not_followed(names: &[String]) -> Option<String> {
    match names {
        [] => None,
        names => Some(format!(
            "also read {}, which this does not trace",
            names
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn is_move(effect: Effect) -> bool {
    matches!(effect, Effect::Move | Effect::MoveSigned)
}

/// How the bytes `[address, address + size)` got their value from the store at `write` that
/// overlaps them.
pub(crate) fn memory_hop(
    set: InstructionSet,
    ins: &Instruction,
    address: u64,
    size: u64,
    write: Read,
    reads: &[Read],
) -> Hop {
    let start = address.max(write.address);
    let end = (address + size).min(write.address + write.size);
    let mut rest = Vec::new();
    if address < start {
        rest.push(Loc::Memory {
            address,
            size: start - address,
        });
    }
    if end < address + size {
        rest.push(Loc::Memory {
            address: end,
            size: address + size - end,
        });
    }
    let mut hop = memory_store(set, ins, start, end - start, write, reads);
    hop.rest = rest;
    hop
}

/// [`memory_hop`] for bytes the store covered.
fn memory_store(
    set: InstructionSet,
    ins: &Instruction,
    start: u64,
    covered: u64,
    write: Read,
    reads: &[Read],
) -> Hop {
    use structured::OriginHow as How;
    if undecoded(ins) {
        return Hop::leaf(
            How::Unresolved,
            Some("the writing instruction was not decoded".into()),
        );
    }
    if matches!(ins.flow, Flow::Call(_)) {
        return Hop::leaf(How::ReturnAddress, None);
    }
    if set != InstructionSet::Arm64 {
        return ttd_x86::memory_store(set, ins, start, covered, write, reads);
    }
    a64_store(ins, start, covered, write).unwrap_or_else(|| {
        Hop::leaf(
            How::Unresolved,
            Some("a store with no source this can follow".into()),
        )
    })
}

/// Whether the A64 instruction's name begins with one of `names`, as the byte, halfword and
/// ordered forms of one do: `casalb` is a `cas`.
fn begins_with(ins: &Instruction, names: &[&str]) -> bool {
    names.iter().any(|name| ins.mnemonic.starts_with(name))
}

/// `stxr`, `stlxp` and the like, which name the status they return before what they store.
fn is_exclusive_store(ins: &Instruction) -> bool {
    begins_with(ins, &["stx", "stlx"])
}

/// The register an exclusive store leaves its status in, 0 where it stored, unless that is the zero
/// register, which keeps nothing.
fn exclusive_status(ins: &Instruction) -> Option<String> {
    if !is_exclusive_store(ins) {
        return None;
    }
    let status = ins.operands.first().and_then(operand_register)?;
    decoded_register(InstructionSet::Arm64, status).map(|(full, _)| full)
}

/// [`memory_store`] for A64, or `None` for a store that is not one of those told apart here.
///
/// What a store names before its memory operand is what it stores and, for some, something else as
/// well. A register that forms the address is inside that operand, so one that is named before it
/// too is stored: `str x0,[x0]` stores `x0`.
fn a64_store(ins: &Instruction, start: u64, covered: u64, write: Read) -> Option<Hop> {
    use structured::OriginHow as How;
    let named: Vec<&RegisterOperand> = ins.operands.iter().map_while(operand_register).collect();
    let into = start - write.address;
    let whole = (0, write.size);
    let old = |(at, size): (u64, u64)| Loc::Memory {
        address: write.address + at,
        size,
    };
    let stores = |inputs: Vec<Loc>| Hop {
        how: How::Stored,
        inputs,
        rest: Vec::new(),
        note: None,
    };
    // `st1 {v0.16b,v1.16b},[x0]` and the like, whose list is the one operand before the memory.
    if let Some(Operand::Vector(list)) = ins.operands.first() {
        let sources = (into..into + covered).map(|at| structure_byte(ins, list, at as u32));
        let sources = ranges(sources.collect::<Option<Vec<_>>>()?).into_iter();
        let part = |(place, bytes): (usize, Range<u32>)| Loc::Register {
            full: list.registers[place].full.clone(),
            offset: bytes.start,
            size: bytes.end - bytes.start,
        };
        return Some(stores(sources.map(part).collect()));
    }
    // `cas x8,x2,[x0]` stores `x2` where `x8` is what was there, and `casp` pairs. The comparison
    // is of all of it, whichever of its bytes are asked about.
    if begins_with(ins, &["cas"]) {
        let (compared, stored) = named.split_at(named.len() / 2);
        let mut inputs = vec![old(whole)];
        inputs.extend(shares(stored, (into, covered))?);
        inputs.extend(shares(compared, whole)?);
        return Some(computed(ins, inputs, Vec::new()));
    }
    // `ldadd x1,x2,[x0]`, which gives `x2` what was there, and `stadd x1,[x0]`. A bit of a sum or
    // of the larger of two numbers can depend on bits of other bytes.
    let bitwise = ["ldclr", "ldeor", "ldset", "stclr", "steor", "stset"];
    let numeric = [
        "ldadd", "ldsmax", "ldsmin", "ldumax", "ldumin", "stadd", "stsmax", "stsmin", "stumax",
        "stumin",
    ];
    let bytes = match () {
        () if begins_with(ins, &bitwise) => Some((into, covered)),
        () if begins_with(ins, &numeric) => Some(whole),
        () => None,
    };
    if let Some(bytes) = bytes {
        let mut inputs = vec![old(bytes)];
        inputs.extend(shares(named.get(..1)?, bytes)?);
        return Some(computed(ins, inputs, Vec::new()));
    }
    let stored = match () {
        () if is_exclusive_store(ins) => named.get(1..)?,
        // `swp x1,x2,[x0]` gives `x2` what was there.
        () if begins_with(ins, &["swp"]) => named.get(..1)?,
        () if is_move(ins.effect) || begins_with(ins, &["stp", "stnp", "stgp"]) => &named[..],
        () => return None,
    };
    let inputs = shares(stored, (into, covered))?;
    Some(match inputs.is_empty() {
        true => Hop::leaf(How::Constant, Some("the zero register".into())),
        false => stores(inputs),
    })
}

/// What fills `size` bytes, from byte `at`, of a store that each of `registers` fills its own share
/// of, in order: bytes that cross into the next share came from two registers, as all sixteen of
/// `stp x1,x2,[sp]` did. The zero register's share is left out. `None` where they do not reach
/// that far.
fn shares(registers: &[&RegisterOperand], (at, size): (u64, u64)) -> Option<Vec<Loc>> {
    let set = InstructionSet::Arm64;
    let width = u64::from(registers.first()?.width.max(1));
    let (mut at, end) = (at, at + size);
    let mut parts = Vec::new();
    while at < end {
        let within = at % width;
        let take = (width - within).min(end - at);
        let register = registers.get((at / width) as usize)?;
        match decoded_register(set, register) {
            Some((full, view)) => parts.push(Loc::Register {
                full,
                offset: view.offset + within as u32,
                size: take as u32,
            }),
            None if is_zero_register(set, &register.name) => {}
            None => return None,
        }
        at += take;
    }
    Some(parts)
}

/// A location still to trace, and where to trace it back from.
struct Pending {
    loc: Loc,
    before: TtdPosition,
    parent: Option<usize>,
}

/// How one location got its value, and the instruction that gave it where one is named.
struct Traced {
    writer: Option<(TtdPosition, Instruction)>,
    /// The bytes written, where they are known and are no more than eight.
    value: Option<u64>,
    hop: Hop,
}

/// Why a hop could not be traced: the clock or a request, which stops the whole trace, or an
/// engine failure, which ends only this branch.
#[derive(Debug)]
enum Stop {
    Halted(WalkHalt),
    Failed(String),
}

impl From<DbgEngError> for Stop {
    fn from(error: DbgEngError) -> Self {
        Stop::Failed(error.to_string())
    }
}

/// A bounded search's answer. A value that arrived is used even beside `cut_short` — dbgscope
/// keeps one only when the call finished — and the clock's own check stops the trace after it.
fn bounded<T>(result: Result<Bounded<T>, DbgEngError>) -> Result<T, Stop> {
    let bounded = result?;
    match (bounded.value, bounded.cut_short) {
        (Some(value), _) => Ok(value),
        (None, Some(why)) => Err(Stop::Halted(halt_of(why))),
        (None, None) => Err(Stop::Failed("the search returned no answer".into())),
    }
}

/// Moves the replay to `position` and onto the thread executing there, and confirms the
/// instruction pointer is the instruction TTD recorded at it.
///
/// The confirmation is what makes every hop trustworthy: a position is a point on one thread's
/// timeline, and a replay placed there on another thread would decode that thread's instruction
/// and search that thread's registers.
fn place(e: &DebugEngine, position: TtdPosition) -> Result<Option<u64>, Stop> {
    e.ttd_seek(position)?;
    let executed = e.ttd_accesses_at(
        position,
        TtdAccessMask {
            execute: true,
            code_fetch: true,
            ..TtdAccessMask::default()
        },
    )?;
    let Some(execute) = executed.first() else {
        // No instruction ran at this position — the start of a sequence, say — so there is
        // nothing to check the thread against.
        return Ok(None);
    };
    if !select_thread(e, execute.thread_id)? {
        return Err(Stop::Failed(format!(
            "thread {:#x} ran the instruction at {position} and is not in the session",
            execute.thread_id
        )));
    }
    let pc = e.instruction_pointer()?;
    if pc != execute.instruction {
        return Err(Stop::Failed(format!(
            "the replay could not be placed on the instruction TTD recorded at {position}"
        )));
    }
    Ok(Some(pc))
}

fn reads_at(e: &DebugEngine, position: TtdPosition) -> Result<Vec<Read>, Stop> {
    Ok(e.ttd_accesses_at(
        position,
        TtdAccessMask {
            read: true,
            ..TtdAccessMask::default()
        },
    )?
    .into_iter()
    .filter(|access| access.kind == TtdAccessKind::Read)
    .map(|access| Read {
        address: access.address,
        size: access.size,
    })
    .collect())
}

/// What `ins` read: what TTD `listed`, or what is at its base for the A64 loads it lists nothing for
/// (2026-12-31), none of which adds an index to that. Of the loads of a list of registers those are
/// `ld1r` to `ld4r`, and an `ld1`, `ld2` or `ld4` whose list runs on from `v31` to `v0`. `held` gives
/// what a register held before it.
fn reads_of(
    set: InstructionSet,
    ins: &Instruction,
    listed: Vec<Read>,
    held: impl Fn(&str) -> Option<u64>,
) -> Vec<Read> {
    let unlisted = ["ldpsw", "ldnp", "ldtr", "ld1", "ld2", "ld3", "ld4"];
    if !listed.is_empty() || set != InstructionSet::Arm64 || !begins_with(ins, &unlisted) {
        return listed;
    }
    let read = |operand: &Operand| {
        let Operand::Memory(memory) = operand else {
            return None;
        };
        let (base, _) = decoded_register(set, memory.base.as_ref()?)?;
        Some(Read {
            address: held(&base)?.wrapping_add_signed(memory.displacement),
            size: memory.size?.into(),
        })
    };
    ins.operands.iter().filter_map(read).collect()
}

fn instruction_at(e: &DebugEngine, pc: u64) -> Result<Instruction, Stop> {
    e.disassemble(pc, 1)?
        .into_iter()
        .next()
        .ok_or_else(|| Stop::Failed(format!("no instruction could be read at {}", addr(pc))))
}

/// No more than eight little-endian bytes as a number.
fn number(bytes: &[u8]) -> Option<u64> {
    let mut word = [0u8; 8];
    word.get_mut(..bytes.len())?.copy_from_slice(bytes);
    (!bytes.is_empty()).then(|| u64::from_le_bytes(word))
}

/// How many steps of a thread are read back in the first query for a register's writer — each
/// further one reads four times as many — and how many instructions are looked at before TTD's own
/// search is asked. Reading 1,024 steps took 22 ms where one search took 21 to 117 (2026-12-30).
const FIRST_LOOK: u64 = 64;
const LOOK: u64 = 1024;

/// What going back past the start of a sequence counts for, in instructions looked at. It steps
/// the replay and reads the register there, 7 to 25 ms, and a thread that does little but call the
/// kernel has one every few instructions.
const CROSSING: u64 = 64;

/// What [`Hunt`] asks of a replay, about one thread and the bytes of one register.
///
/// A trait so that the rules of the hunt — where it stops, what it passes over, when it asks TTD —
/// are tested on a timeline written out by hand. A recorded one needs a recorder and elevation,
/// which CI does not have.
trait Timeline {
    /// The instructions the thread ran at the steps `from..to` of `sequence`, oldest first.
    fn ran(&self, sequence: u64, from: u64, to: u64) -> Result<Vec<TtdMemoryAccess>, Stop>;
    /// The instruction `ran` records, from its code as it was then.
    fn decode(&self, ran: &TtdMemoryAccess) -> Result<Rc<Instruction>, Stop>;
    /// What the thread ran before the instruction at `position`, in whichever sequence that was.
    fn previous(&self, position: TtdPosition) -> Result<Previous, Stop>;
    /// The register's bytes where the instruction at `position` is about to run, or `None` where
    /// the engine cannot read them.
    fn bytes(&self, position: TtdPosition) -> Result<Option<Vec<u8>>, Stop>;
    /// TTD's own search for the register, back from `position`.
    fn search(&self, position: TtdPosition) -> Result<Searched, Stop>;
}

enum Previous {
    Ran(TtdMemoryAccess),
    /// The instruction asked about is the thread's first in the recording.
    Nothing,
    Unknown,
}

enum Searched {
    /// The instruction TTD says changed the register.
    Changed(TtdMemoryAccess),
    Nothing,
    /// TTD takes no name that covers these bytes.
    Refused,
}

/// What the hunt for a register's writer came to.
#[derive(Debug, PartialEq, Eq)]
enum Sought {
    /// The instruction at `position` wrote some of the bytes, through `view`.
    Writer {
        position: TtdPosition,
        view: View,
        note: Option<String>,
    },
    /// The kernel left them there, during the call made at this position.
    SystemCall(TtdPosition),
    Nothing,
    /// No writer can be named: why, and the instruction to look at where there is one.
    Lost {
        at: Option<TtdPosition>,
        why: String,
    },
}

/// How the hunt came to an instruction, with the one that ran after it where that is known.
#[derive(Clone, Copy)]
enum Via {
    /// It is in the sequence being read.
    Sequence { next: TtdPosition },
    /// It is the thread's last one before the sequence that was being read.
    Crossing { next: TtdPosition },
    /// TTD's search answered it.
    Search,
}

/// The hunt for the last instruction before `before` that wrote any of a register's bytes.
///
/// **What ran is read first and TTD's own search is asked last**, because that search does not
/// always answer the last write. Where it does not, and what a name it is asked about stands for,
/// is on dbgscope's `ttd_previous_register_write`. It shapes this in three ways:
///
/// - the search does not see the instruction one step before the position it is asked from, where a
///   load leaves its register for the store after it to read. So it is asked from the step after
///   the last instruction looked at;
/// - the instruction it answers need not write the register, nor come before that position, nor be
///   this thread's. So it is judged like any other;
/// - it moves the replay, so a second name is asked about from a fresh seek.
///
/// TTD also records every instruction it replays, with its position, thread and address, and the
/// decoder says which registers each writes. Over 4,000 instructions in four recordings, x64 and
/// x86, no register changed inside a sequence that it does not list (2026-12-30); between
/// sequences one can, the kernel having run. For A64 its lists were held against the
/// architecture's encodings: over 4.8 million words of code in the SDK's four ARM64 debugger DLLs
/// they leave out no general register an instruction writes. Nor did one change unlisted over
/// 24,644 instructions in three recordings. Vector registers did, each over an instruction that
/// was not decoded and that names it: see [`may_have_written`].
struct Hunt<'a> {
    timeline: &'a dyn Timeline,
    set: InstructionSet,
    /// The thread whose register it is, by system id.
    thread: u32,
    full: &'a str,
    offset: u32,
    size: u32,
    before: TtdPosition,
    /// The bytes at `before`, whose writer is wanted.
    now: Option<Vec<u8>>,
}

impl Hunt<'_> {
    fn label(&self) -> String {
        register_label(self.set, self.full, self.offset, self.size)
    }

    fn run(&self) -> Result<Sought, Stop> {
        // Nothing at or after this instruction wrote the bytes. Each turn of the loop moves it
        // earlier or ends the hunt.
        let mut edge = self.before;
        // The step after `edge`, where that is known to be one: the place to ask TTD from, whose
        // search does not see `edge` there.
        let mut ask_from = None;
        // Instructions looked at since TTD last answered, and in all.
        let (mut looked, mut total) = (0, 0u64);
        loop {
            let (mut unread, mut chunk) = (edge.steps, FIRST_LOOK);
            while unread > 0 && (looked < LOOK || ask_from.is_none()) {
                let from = unread.saturating_sub(chunk);
                for ran in self.timeline.ran(edge.sequence, from, unread)?.iter().rev() {
                    if let Some(sought) = self.judge(ran, Via::Sequence { next: edge })? {
                        return Ok(sought);
                    }
                    (looked, total) = (looked + 1, total + 1);
                    (ask_from, edge) = (Some(edge), ran.start);
                }
                (unread, chunk) = (from, chunk * 4);
            }
            if looked < LOOK || ask_from.is_none() {
                // The start of the sequence. The one before it may be another thread's.
                match self.timeline.previous(edge)? {
                    Previous::Ran(ran) => {
                        if let Some(sought) = self.judge(&ran, Via::Crossing { next: edge })? {
                            return Ok(sought);
                        }
                        (looked, total) = (looked + CROSSING, total + 1);
                        (ask_from, edge) = (None, ran.start);
                        continue;
                    }
                    Previous::Nothing => return Ok(Sought::Nothing),
                    Previous::Unknown => {}
                }
            }
            match self.timeline.search(ask_from.unwrap_or(edge))? {
                Searched::Nothing => return Ok(Sought::Nothing),
                Searched::Refused => {
                    return Ok(Sought::Lost {
                        at: None,
                        why: format!(
                            "TTD's search does not cover `{}`, and none of the {total} \
                             instructions this thread ran before {} wrote it",
                            self.label(),
                            self.before
                        ),
                    });
                }
                Searched::Changed(ran) if ran.start >= edge || ran.thread_id != self.thread => {
                    let fault = match ran.start >= edge {
                        true => "is not before it",
                        false => "another thread ran",
                    };
                    return Ok(Sought::Lost {
                        at: None,
                        why: format!(
                            "asked what wrote `{}` before {edge}, TTD answered {}, which {fault}",
                            self.label(),
                            ran.start
                        ),
                    });
                }
                Searched::Changed(ran) => {
                    if let Some(sought) = self.judge(&ran, Via::Search)? {
                        return Ok(sought);
                    }
                    // What changed was another part of what TTD searched for, or it named the
                    // instruction after the one that did it.
                    (ask_from, edge, looked) = (None, ran.start, 0);
                }
            }
        }
    }

    /// What the instruction `ran` settles, or `None` where the hunt goes on past it.
    fn judge(&self, ran: &TtdMemoryAccess, via: Via) -> Result<Option<Sought>, Stop> {
        let position = ran.start;
        let lost = |at, why| Ok(Some(Sought::Lost { at, why }));
        let instruction = self.timeline.decode(ran)?;
        if let Some(view) = written_view(self.set, &instruction, self.full, self.offset, self.size)
        {
            // What it left is read where the next instruction runs. If that is not what was there
            // at the end, something came between that the decoder does not list. (After the last
            // instruction of a sequence that reading is of what the kernel left, which is not told
            // apart from what the instruction did.)
            if let Via::Sequence { next } | Via::Crossing { next } = via
                && next != self.before
                && self.differed(next)? == Some(true)
            {
                return lost(
                    None,
                    format!(
                        "`{}` changed between {next} and {}, where no instruction is listed as \
                         writing it",
                        self.label(),
                        self.before
                    ),
                );
            }
            return Ok(Some(Sought::Writer {
                position,
                view,
                note: matches!(via, Via::Search).then(|| {
                    "found by TTD's search, which passes over a write that changed nothing".into()
                }),
            }));
        }
        let call = is_system_call(&instruction);
        if call && is_system_call_result(self.full) {
            return Ok(Some(Sought::SystemCall(position)));
        }
        let unknown = undecoded(&instruction) && may_have_written(&instruction, self.full);
        if matches!(via, Via::Sequence { .. }) && !call && !unknown {
            return Ok(None);
        }
        let differed = match self.differed(position)? {
            // An A64 vector instruction says which register it writes even where the decoder says
            // no more, so one that left the same bytes there is still the last to write them: `movi
            // v0.16b,#0` over zeros. Going on would name whatever had put the older zeros there.
            Some(false) if unknown && self.full.starts_with('v') => None,
            differed => differed,
        };
        match (differed, via) {
            (Some(false), _) => Ok(None),
            (Some(true), _) if call => Ok(Some(Sought::SystemCall(position))),
            (None, _) if call => lost(
                Some(position),
                format!(
                    "the kernel may have changed `{}` during this call, and it cannot be read to \
                     tell",
                    self.label()
                ),
            ),
            (_, _) if unknown => lost(
                Some(position),
                format!(
                    "this instruction was not decoded, and may be what wrote `{}`",
                    self.label()
                ),
            ),
            (Some(true), Via::Crossing { next }) => lost(
                None,
                format!(
                    "`{}` changed after the instruction at {position} and before the one this \
                     thread ran next, at {next}, and the first does not write it: the kernel set \
                     it, as it does to deliver an exception",
                    self.label()
                ),
            ),
            (Some(true), _) | (None, Via::Search) => lost(
                Some(position),
                format!(
                    "`{}` changed over this instruction, which is not listed as writing it",
                    self.label()
                ),
            ),
            (None, _) => Ok(None),
        }
    }

    /// Whether the bytes at `position` were other than they are at the end, where both are known.
    fn differed(&self, position: TtdPosition) -> Result<Option<bool>, Stop> {
        let Some(now) = &self.now else {
            return Ok(None);
        };
        Ok(self.timeline.bytes(position)?.map(|then| then != *now))
    }
}

/// Whether a system call returns its result in `full`, so that the call wrote it even where it
/// holds what it held before.
fn is_system_call_result(full: &str) -> bool {
    matches!(full, "rax" | "eax" | "x0")
}

/// Whether an instruction the decoder did not take apart may be one that wrote `full`.
///
/// A64's names the encoding space of such a one, and leaves most vector instructions that way: of
/// the words in the same four DLLs that would write a vector register, two thirds, `movi
/// v16.16b,#0` the commonest and some of the rest data between functions. What it leaves in these
/// two spaces reaches vector registers only, and A64 puts the one written in the low five bits.
fn may_have_written(ins: &Instruction, full: &str) -> bool {
    let [Operand::Undecoded(space)] = ins.operands.as_slice() else {
        return true;
    };
    if !matches!(space.as_str(), "advanced-simd" | "floating-point") {
        return true;
    }
    let Some(number) = full.strip_prefix('v').and_then(|n| n.parse::<u32>().ok()) else {
        return false;
    };
    u32::from_str_radix(&ins.bytes, 16).map_or(true, |word| word & 0x1f == number)
}

fn joined(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        (a, b) => a.or(b),
    }
}

/// A replay, for one thread's register.
struct Replay<'a> {
    e: &'a DebugEngine,
    set: InstructionSet,
    budget: &'a dyn Fn() -> Option<u32>,
    halt: &'a dyn Fn() -> Option<WalkHalt>,
    /// The thread, by system id.
    thread: u32,
    full: &'a str,
    offset: u32,
    size: u32,
    /// What has been decoded, by address.
    decoded: RefCell<HashMap<u64, Rc<Instruction>>>,
}

const EXECUTE: TtdAccessMask = TtdAccessMask {
    read: false,
    write: false,
    execute: true,
    code_fetch: false,
};

impl Replay<'_> {
    fn go_on(&self) -> Result<(), Stop> {
        (self.halt)().map_or(Ok(()), |why| Err(Stop::Halted(why)))
    }

    fn budget_ms(&self) -> Result<u32, Stop> {
        (self.budget)().ok_or(Stop::Halted(WalkHalt::Deadline))
    }

    /// Moves the replay to `position` with this thread the current one.
    fn stand(&self, position: TtdPosition) -> Result<(), Stop> {
        self.go_on()?;
        self.e.ttd_seek(position)?;
        match select_thread(self.e, self.thread)? {
            true => Ok(()),
            false => Err(Stop::Failed(format!(
                "thread {:#x} is not in the session at {position}",
                self.thread
            ))),
        }
    }

    fn ran_at(&self, position: TtdPosition) -> Result<Option<TtdMemoryAccess>, Stop> {
        Ok(self
            .e
            .ttd_accesses_at(position, EXECUTE)?
            .into_iter()
            .find(|ran| ran.kind == TtdAccessKind::Execute))
    }
}

impl Timeline for Replay<'_> {
    fn ran(&self, sequence: u64, from: u64, to: u64) -> Result<Vec<TtdMemoryAccess>, Stop> {
        self.go_on()?;
        let at = |steps| TtdPosition { sequence, steps };
        Ok(self
            .e
            .ttd_accesses_in(0..u64::MAX, at(from), at(to), EXECUTE)?
            .into_iter()
            .filter(|ran| ran.kind == TtdAccessKind::Execute && ran.thread_id == self.thread)
            .collect())
    }

    /// From memory where the replay stands, which is right unless the code has been written since
    /// it ran — an unpacker's, or a JIT's. TTD records the bytes it ran, up to eight, so that is
    /// seen, and the instruction is then read where it ran. One of more than eight bytes is always
    /// read there, as the rest of it could have been written since. On x64 up to one in fifty are
    /// that long, and a search that reads a thousand takes 15 to 40% longer for it (2026-12-30).
    fn decode(&self, ran: &TtdMemoryAccess) -> Result<Rc<Instruction>, Stop> {
        let known = self.decoded.borrow().get(&ran.instruction).cloned();
        if let Some(known) = known.filter(|known| is_what_ran(self.set, known, ran)) {
            return Ok(known);
        }
        let here = instruction_at(self.e, ran.instruction)
            .ok()
            .filter(|here| is_what_ran(self.set, here, ran) && !undecoded(here));
        let instruction = Rc::new(match here {
            Some(here) => here,
            None => {
                self.stand(ran.start)?;
                instruction_at(self.e, ran.instruction)?
            }
        });
        self.decoded
            .borrow_mut()
            .insert(ran.instruction, instruction.clone());
        Ok(instruction)
    }

    /// By stepping the replay back, which follows the thread over the sequences other threads ran
    /// in between. It can come to a position with no instruction listed at it.
    fn previous(&self, position: TtdPosition) -> Result<Previous, Stop> {
        self.stand(position)?;
        let Some(landed) = bounded(self.e.ttd_step_back(self.budget_ms()?))? else {
            return Ok(Previous::Nothing);
        };
        Ok(match self.ran_at(landed)? {
            Some(ran) if ran.thread_id == self.thread => Previous::Ran(ran),
            _ => Previous::Unknown,
        })
    }

    fn bytes(&self, position: TtdPosition) -> Result<Option<Vec<u8>>, Stop> {
        self.stand(position)?;
        Ok(register_bytes(
            self.e,
            self.set,
            self.full,
            self.offset,
            self.size,
        ))
    }

    fn search(&self, position: TtdPosition) -> Result<Searched, Stop> {
        let mut latest = None;
        let mut answered = false;
        for name in searched_names(self.set, self.full, self.offset, self.size) {
            self.stand(position)?;
            match self.e.ttd_previous_register_write(&name, self.budget_ms()?) {
                Ok(found) => {
                    answered = true;
                    latest = latest.max(bounded(Ok(found))?.map(|write| write.position));
                }
                // A name this TTD does not search for.
                Err(DbgEngError::Context { ref source, .. })
                    if source.code().0 as u32 == 0x8007_0057 => {}
                Err(error) => return Err(error.into()),
            }
        }
        match latest {
            None if answered => Ok(Searched::Nothing),
            None => Ok(Searched::Refused),
            Some(position) => self
                .ran_at(position)?
                .map(Searched::Changed)
                .ok_or_else(|| Stop::Failed(format!("no instruction was recorded at {position}"))),
        }
    }
}

/// Whether `ins` is known to be the instruction `ran` records, by the bytes TTD gives for it: up
/// to eight, so a longer one is not.
fn is_what_ran(set: InstructionSet, ins: &Instruction, ran: &TtdMemoryAccess) -> bool {
    match set {
        // Printed as the instruction word, which is what TTD gives: so for each of 319,436 looked
        // at in seven recordings (2026-12-31).
        InstructionSet::Arm64 => {
            u32::from_str_radix(&ins.bytes, 16).is_ok_and(|word| word == ran.value as u32)
        }
        _ => {
            let recorded: String = ran
                .value
                .to_le_bytes()
                .iter()
                .take(ran.size as usize)
                .map(|byte| format!("{byte:02x}"))
                .collect();
            ins.bytes == recorded
        }
    }
}

/// The names TTD is asked about for the bytes `[offset, offset + size)` of `full`. On ARM64 it
/// takes a name for itself alone, and on x64 and x86 for the bytes it covers.
fn searched_names(set: InstructionSet, full: &str, offset: u32, size: u32) -> Vec<String> {
    let end = offset + size;
    let views = register_views(set, full).unwrap_or_default();
    match set {
        InstructionSet::Arm64 => views
            .into_iter()
            .filter(|view| view.footprint.0 < end && offset < view.footprint.1)
            .map(|view| view.name)
            .collect(),
        // The narrowest that covers them all, so that fewer writes to other bytes answer.
        _ => views
            .into_iter()
            .rev()
            .find(|view| view.offset <= offset && end <= view.offset + view.width.min(8))
            .map(|view| view.name)
            .into_iter()
            .collect(),
    }
}

/// The bytes `[offset, offset + size)` of `full` where the replay stands, on the current thread.
/// `None` for those the engine does not give: on x64 it names an x86 vector register's upper
/// halves and holds no value for them. It has an ARM64 one whole, as `q0` and not as `v0`.
fn register_bytes(
    e: &DebugEngine,
    set: InstructionSet,
    full: &str,
    offset: u32,
    size: u32,
) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = match (full.strip_prefix("zmm"), full.strip_prefix('v')) {
        (Some(number), _) => (0..4)
            .map(|lane| {
                let lane = e.integer_register(&format!("xmm{number}/{lane}")).ok()?;
                Some((lane as u32).to_le_bytes())
            })
            .collect::<Option<Vec<_>>>()?
            .concat(),
        (_, Some(number)) => {
            let name = format!("q{number}");
            let mut registers = e.register_values().ok()?.into_iter();
            match registers.find(|register| register.name == name)?.value {
                RegisterValue::Bytes(bytes) => bytes,
                _ => return None,
            }
        }
        _ => {
            let printed = A64_ALIASES
                .iter()
                .find(|(_, numbered)| set == InstructionSet::Arm64 && *numbered == full)
                .map_or(full, |(printed, _)| *printed);
            [printed, full]
                .iter()
                .find_map(|name| e.integer_register(name).ok())?
                .to_le_bytes()
                .to_vec()
        }
    };
    bytes
        .get(offset as usize..(offset + size) as usize)
        .map(<[u8]>::to_vec)
}

/// The view of `full` through which `ins` wrote any byte of `[offset, offset + size)`, from the
/// registers the decoder says it writes.
///
/// The decoder lists the whole register where the instruction names part of it: `ldrb w8,[x9]`
/// writes `x8`, `mov eax,ecx` writes `rax`, and `vmovups xmm0,[rcx]` writes `zmm0`. The operand
/// that names it says how much of it was written, and the rest of what is listed was zeroed — or
/// kept, where that is one element of an A64 vector: `ins v0.s[1],w3`.
///
/// Not on x86 or x64 for an operand of one or two bytes, a write to which clears nothing: where
/// more is listed the instruction wrote it too, as `mul al` writes `ax` and `push sp` moves `rsp`.
pub(crate) fn written_view(
    set: InstructionSet,
    ins: &Instruction,
    full: &str,
    offset: u32,
    size: u32,
) -> Option<View> {
    let named = |listed: &View| {
        ins.operands
            .iter()
            .flat_map(|operand| operand_views(set, operand))
            .find(|(register, view)| {
                register == full
                    && listed.offset <= view.offset
                    && view.offset + view.width <= listed.offset + listed.width
                    && (set == InstructionSet::Arm64 || view.width >= 4)
            })
            .map(|(_, view)| match set {
                InstructionSet::Arm64 => view,
                _ => View {
                    footprint: listed.footprint,
                    ..view
                },
            })
    };
    ins.writes
        .iter()
        .filter_map(|register| decoded_register(set, register))
        .filter(|(register, _)| register == full)
        .map(|(_, listed)| named(&listed).unwrap_or(listed))
        .map(|view| match set {
            InstructionSet::Arm64 => view,
            _ => ttd_x86::written(set, ins, view),
        })
        .find(|view| view.footprint.0 < offset + size && offset < view.footprint.1)
}

/// One traced location: its writer and how it wrote, or why there is none.
fn trace_one(
    e: &DebugEngine,
    set: InstructionSet,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    pending: &Pending,
) -> Result<Traced, Stop> {
    place(e, pending.before)?;
    match &pending.loc {
        Loc::Memory { address, size } => {
            trace_memory(e, set, budget, halt, *address, *size, pending.before)
        }
        Loc::Register { full, offset, size } => {
            let replay = Replay {
                e,
                set,
                budget,
                halt,
                thread: e.current_thread_system_id()?,
                full,
                offset: *offset,
                size: *size,
                decoded: RefCell::default(),
            };
            trace_register(&replay, pending.before)
        }
    }
}

/// The instruction at `position`, with the replay moved there.
fn placed(e: &DebugEngine, position: TtdPosition) -> Result<Instruction, Stop> {
    let pc = place(e, position)?
        .ok_or_else(|| Stop::Failed(format!("no instruction was recorded at {position}")))?;
    instruction_at(e, pc)
}

fn trace_register(replay: &Replay<'_>, before: TtdPosition) -> Result<Traced, Stop> {
    use structured::OriginHow as How;
    let Replay {
        e,
        set,
        thread,
        full,
        offset,
        size,
        ..
    } = *replay;
    let hunt = Hunt {
        timeline: replay,
        set,
        thread,
        full,
        offset,
        size,
        before,
        now: replay.bytes(before)?,
    };
    let value = |from: u32, to: u32| {
        let now = hunt.now.as_ref()?;
        number(now.get((from - offset) as usize..(to - offset) as usize)?)
    };
    let (at, hop, value) = match hunt.run()? {
        Sought::Writer {
            position,
            view,
            note,
        } => {
            let instruction = placed(e, position)?;
            let held = |full: &str| number(&register_bytes(e, set, full, 0, 8)?);
            let reads = reads_of(set, &instruction, reads_at(e, position)?, held);
            let mut hop = register_hop(set, &instruction, full, offset, size, &view, &reads);
            hop.note = joined(hop.note, note);
            // As a memory step gives the bytes its store covered: the rest of the location is
            // owed to an older writer.
            let start = offset.max(view.footprint.0);
            let end = (offset + size).min(view.footprint.1);
            return Ok(Traced {
                writer: Some((position, instruction)),
                value: value(start, end),
                hop,
            });
        }
        Sought::SystemCall(position) => (
            Some(position),
            Hop::leaf(How::SystemCall, None),
            value(offset, offset + size),
        ),
        Sought::Nothing => (None, Hop::leaf(How::NoEarlierWrite, None), None),
        Sought::Lost { at, why } => (at, Hop::leaf(How::Unresolved, Some(why)), None),
    };
    let writer = match at {
        Some(position) => Some((position, placed(e, position)?)),
        None => None,
    };
    Ok(Traced { writer, value, hop })
}

fn trace_memory(
    e: &DebugEngine,
    set: InstructionSet,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    address: u64,
    size: u64,
    before: TtdPosition,
) -> Result<Traced, Stop> {
    let now = e.read_memory(address, size as usize).ok();
    let memory = Shown {
        e,
        set,
        budget,
        halt,
    };
    let Some(Wrote { position, covering }) = last_write(&memory, address, size)? else {
        return Ok(Traced {
            writer: None,
            value: None,
            hop: Hop::leaf(structured::OriginHow::NoEarlierWrite, None),
        });
    };
    if let Some(now) = &now
        && let Some(traced) = unrecorded_write(&memory, set, address, now, position, before)?
    {
        return Ok(traced);
    }
    let instruction = placed(e, position)?;
    let listed: Vec<Read> = e
        .ttd_accesses_at(position, TtdAccessMask::WRITES)?
        .iter()
        .filter(|access| access.kind == TtdAccessKind::Write)
        .map(|write| Read {
            address: write.address,
            size: write.size,
        })
        .collect();
    let covering = store_among(set, &listed, address, size).unwrap_or(covering);
    let reads = reads_at(e, position)?;
    let hop = memory_hop(set, &instruction, address, size, covering, &reads);
    let start = address.max(covering.address);
    let end = (address + size).min(covering.address + covering.size);
    // Not the value given with the write above, which can be the one it replaced: see
    // `ttd_accesses_in`.
    let value =
        now.and_then(|now| number(now.get((start - address) as usize..(end - address) as usize)?));
    Ok(Traced {
        writer: Some((position, instruction)),
        value,
        hop,
    })
}

/// The store that reached `[address, address + size)`, of the writes TTD lists at one position.
///
/// On ARM64 it is all of them together, as [`load_hop`] takes the reads: the registers of a pair
/// share out the whole of what it stored, and TTD lists a write for each of the two, in either
/// order (2026-12-31).
fn store_among(set: InstructionSet, listed: &[Read], address: u64, size: u64) -> Option<Read> {
    let reached = |w: &&Read| w.address < address + size && address < w.address + w.size;
    let one = listed.iter().find(reached)?;
    if set != InstructionSet::Arm64 {
        return Some(*one);
    }
    whole(listed)
}

/// A recorded write.
#[derive(Clone, Copy)]
struct Wrote {
    position: TtdPosition,
    covering: Read,
}

/// The replay's memory, and what TTD holds of the writes to it. A trait for the reason
/// [`Timeline`] is one.
trait Memory {
    /// The last write TTD lists to any of the bytes, back from where the replay stands.
    fn search(&self, address: u64, size: u64) -> Result<Option<Wrote>, Stop>;
    /// Whether the write listed at `position` was made. TTD lists one for an exclusive store that
    /// failed, too.
    fn made(&self, position: TtdPosition) -> Result<bool, Stop>;
    /// Moves the replay to `position` — or, where there is no such position, on to the next there
    /// is — and answers where it came to.
    fn arrive(&self, position: TtdPosition) -> Result<TtdPosition, Stop>;
    fn read(&self, address: u64, size: usize) -> Option<Vec<u8>>;
}

struct Shown<'a> {
    e: &'a DebugEngine,
    set: InstructionSet,
    budget: &'a dyn Fn() -> Option<u32>,
    halt: &'a dyn Fn() -> Option<WalkHalt>,
}

impl Memory for Shown<'_> {
    fn search(&self, address: u64, size: u64) -> Result<Option<Wrote>, Stop> {
        let budget_ms = (self.budget)().ok_or(Stop::Halted(WalkHalt::Deadline))?;
        let writes = TtdAccessMask::WRITES;
        let found = bounded(self.e.ttd_previous_access(writes, address, size, budget_ms))?;
        Ok(found.map(|write| Wrote {
            position: write.position,
            covering: Read {
                address: write.address,
                size: write.size,
            },
        }))
    }

    /// By the status it left, where it is an exclusive store that keeps one. Of 156 in a recording
    /// of `arm64_accesses.rs` (2026-12-31), the 112 that left 0 stored, and the 44 that did not
    /// changed nothing. One that discards it, as `stxr wzr` does, is taken to have stored: none of
    /// 355 in the code of 17 Windows and debugger files does that.
    fn made(&self, position: TtdPosition) -> Result<bool, Stop> {
        if self.set != InstructionSet::Arm64 {
            return Ok(true);
        }
        let Some(status) = exclusive_status(&placed(self.e, position)?) else {
            return Ok(true);
        };
        let thread = self.e.current_thread_system_id()?;
        self.arrive(TtdPosition {
            steps: position.steps + 1,
            ..position
        })?;
        let left = match select_thread(self.e, thread)? {
            true => register_bytes(self.e, self.set, &status, 0, 4),
            false => None,
        };
        Ok(left.is_none_or(|left| left == [0; 4]))
    }

    fn arrive(&self, position: TtdPosition) -> Result<TtdPosition, Stop> {
        if let Some(why) = (self.halt)() {
            return Err(Stop::Halted(why));
        }
        match self.e.ttd_seek(position) {
            Ok(()) => Ok(position),
            Err(DbgEngError::TtdSeekMissed {
                arrived: Some(arrived),
                ..
            }) => Ok(arrived),
            Err(error) => Err(error.into()),
        }
    }

    fn read(&self, address: u64, size: usize) -> Option<Vec<u8>> {
        self.e.read_memory(address, size).ok()
    }
}

/// The last write that was recorded, and made, to any of the bytes before where the replay stands.
fn last_write(memory: &dyn Memory, address: u64, size: u64) -> Result<Option<Wrote>, Stop> {
    loop {
        match memory.search(address, size)? {
            Some(wrote) if !memory.made(wrote.position)? => {
                memory.arrive(wrote.position)?;
            }
            found => return Ok(found),
        }
    }
}

/// The answer for bytes that the last recorded write to them, at `wrote`, did not leave: something
/// that is not recorded wrote them since. `None` where the write left every one of `now`, the bytes
/// at `address` as they are at `before`.
///
/// It was the kernel, another process, or one of a few instructions: of 39 that store, tried on
/// x64 (2026-12-30), TTD listed no write for `maskmovdqu`, its `v` form, `maskmovq` and
/// `movdir64b`, and of those in `arm64_accesses.rs` (2026-12-31) none for `dc zva`, `stnp`, `sttr`
/// and the `st1`, `st2` and `st4` whose registers run on from `v31` to `v0`. The replay's memory
/// shows what they wrote, and where a load is about to run it is what the load read — so for each
/// of 41,806 loads in four recordings on x64 and x86, and 13,482 in two on ARM64. Without this a
/// buffer cleared and then filled by `ReadFile` is traced to what cleared it.
///
/// What wrote them is not named, as the replay does not show the bytes from when they were written.
/// A file read into a buffer was seen there from the next call's return in one case and from the
/// third's in another. What `stnp` stored was there from the start of its sequence, before it ran,
/// and what `sttr` stored was not there yet at the next instruction.
fn unrecorded_write(
    memory: &dyn Memory,
    set: InstructionSet,
    address: u64,
    now: &[u8],
    wrote: TtdPosition,
    before: TtdPosition,
) -> Result<Option<Traced>, Stop> {
    // From `before`, as the replay can be at the write. A step past the last of a sequence, asked
    // for from there, can show what was in memory at another time: see `ttd_seek`.
    memory.arrive(before)?;
    let after = memory.arrive(TtdPosition {
        steps: wrote.steps + 1,
        ..wrote
    })?;
    if after >= before {
        return Ok(None);
    }
    let Some(changed) = memory
        .read(address, now.len())
        .and_then(|then| differing(&then, now))
    else {
        return Ok(None);
    };
    let (first, bytes) = (address + changed.start as u64, &now[changed.clone()]);
    let (without, with) = comes_to_show(after, before, &mut |position| {
        let arrived = memory.arrive(position)?;
        let there = memory.read(first, bytes.len());
        Ok((arrived, there.is_some_and(|there| there == bytes)))
    })?;
    let unlisted = match set {
        InstructionSet::Arm64 => "`dc zva`, `stnp` and `sttr`",
        _ => "a few instructions, `maskmovdqu` among them",
    };
    let others = match changed.len() == now.len() {
        true => "other bytes".to_string(),
        false => format!("others in the {} byte(s) at {}", bytes.len(), addr(first)),
    };
    let end = first + bytes.len() as u64;
    let rest = [(address, first), (end, address + now.len() as u64)]
        .into_iter()
        .filter(|(start, end)| start < end)
        .map(|(start, end)| Loc::Memory {
            address: start,
            size: end - start,
        })
        .collect();
    Ok(Some(Traced {
        writer: None,
        value: number(bytes),
        hop: Hop {
            how: structured::OriginHow::UnrecordedWrite,
            inputs: Vec::new(),
            rest,
            note: Some(format!(
                "the last recorded write, at {wrote}, left {others}, and the replay shows these \
                 at {with} and not at {without}; the kernel and other processes write without \
                 being recorded, and so do {unlisted}"
            )),
        },
    }))
}

/// The smallest range that holds every byte in which `then` and `now` differ.
fn differing(then: &[u8], now: &[u8]) -> Option<std::ops::Range<usize>> {
    let differs = |at: &usize| then.get(*at) != now.get(*at);
    let first = (0..now.len()).find(differs)?;
    let last = (0..now.len()).rfind(differs)?;
    Some(first..last + 1)
}

/// Narrows down where something comes to show between `after`, where it does not, and `before`,
/// where it does, by halving the sequences between: a place found without it and a later one found
/// with it. Of several times it came that is one, and need be neither the first nor the last.
/// `probe` answers where it arrived, which may be later than it was sent, and whether the thing
/// shows there.
fn comes_to_show(
    after: TtdPosition,
    before: TtdPosition,
    probe: &mut dyn FnMut(TtdPosition) -> Result<(TtdPosition, bool), Stop>,
) -> Result<(TtdPosition, TtdPosition), Stop> {
    let (mut without, mut with) = (after, before);
    let (mut low, mut high) = (after.sequence, before.sequence + 1);
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        let (arrived, shown) = probe(TtdPosition {
            sequence: middle,
            steps: 0,
        })?;
        // Where nothing ran in between, that is the place where it is already known to show.
        if shown || arrived >= with {
            (with, high) = (with.min(arrived), middle);
        } else {
            (without, low) = (arrived, arrived.sequence);
        }
    }
    Ok((without, with))
}

/// `ttd_origin`: where the value of a location came from, traced back writer by writer.
pub(crate) fn origin(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    at: Option<TtdAt>,
    query: OriginQuery,
    max_steps: usize,
) -> Result<Output, Failed> {
    let set = e.instruction_set();
    let root = match query {
        OriginQuery::Memory { address, size } => Loc::Memory {
            address,
            size: u64::from(size),
        },
        OriginQuery::Register { name } => {
            let (full, view) = resolve_register(set, name.trim()).ok_or_else(|| {
                Failed::categorised(
                    ErrorCategory::InvalidArgument,
                    format!(
                        "`{name}` is not a register this can trace on this target: give a \
                         general-purpose register or a vector one"
                    ),
                )
            })?;
            Loc::Register {
                full,
                offset: view.offset,
                size: view.width,
            }
        }
    };
    let (traced, landing) = excursion(e, budget, |e, here| -> Result<_, DbgEngError> {
        let start = match at {
            Some(at) => {
                let position = TtdPosition {
                    sequence: at.sequence,
                    steps: at.steps,
                };
                match unless_halted(halt, || e.ttd_seek(position)) {
                    Ok(sought) => sought?,
                    Err(why) => return Ok((position, Vec::new(), Some(why), 1)),
                }
                position
            }
            None => here,
        };
        let mut steps: Vec<structured::OriginStep> = Vec::new();
        let mut stack = vec![Pending {
            loc: root.clone(),
            before: start,
            parent: None,
        }];
        let mut halted = None;
        while let Some(pending) = stack.pop() {
            if steps.len() >= max_steps {
                stack.push(pending);
                break;
            }
            let index = steps.len();
            let mut step = structured::OriginStep {
                parent: pending.parent,
                location: pending.loc.structured(set),
                before: pending.before.to_string(),
                how: structured::OriginHow::Unresolved,
                position: None,
                instruction_address: None,
                instruction: None,
                symbol: None,
                value: None,
                note: None,
            };
            match unless_halted(halt, || trace_one(e, set, budget, halt, &pending)) {
                Err(why) | Ok(Err(Stop::Halted(why))) => {
                    halted = Some(why);
                    stack.push(pending);
                    break;
                }
                Ok(Err(Stop::Failed(why))) => step.note = Some(why),
                Ok(Ok(Traced { writer, value, hop })) => {
                    step.how = hop.how;
                    step.note = hop.note;
                    step.value = value.map(addr);
                    match &writer {
                        Some((position, instruction)) => {
                            step.position = Some(position.to_string());
                            step.instruction_address = Some(addr(instruction.address));
                            step.instruction = Some(instruction.text.clone());
                            step.symbol = symbol_text(e, budget, instruction.address);
                        }
                        None => {
                            if let Loc::Memory { address, .. } = &pending.loc {
                                step.symbol = symbol_text(e, budget, *address);
                            }
                        }
                    }
                    let from = writer.map_or(pending.before, |(position, _)| position);
                    // Pushed in reverse so the first input is followed first, which keeps
                    // one value's chain contiguous in the steps.
                    for loc in hop.rest.into_iter().rev() {
                        stack.push(Pending {
                            loc,
                            before: from,
                            parent: pending.parent,
                        });
                    }
                    for loc in hop.inputs.into_iter().rev() {
                        stack.push(Pending {
                            loc,
                            before: from,
                            parent: Some(index),
                        });
                    }
                }
            }
            steps.push(step);
        }
        Ok((start, steps, halted, stack.len() as u64))
    })
    .map_err(ttd_failed)?;
    let (start, steps, halted, unexplored) = match traced {
        Ok(traced) => traced,
        Err(error) => return Err(excursion_failed(error, landing)),
    };
    let report = structured::OriginTrace {
        at: start.to_string(),
        steps,
        complete: unexplored == 0,
        halted,
        unexplored,
        replay: landing.into(),
    };
    Ok(Output::typed(render_origin(&report), report))
}

pub(crate) fn render_origin(report: &structured::OriginTrace) -> String {
    use structured::OriginHow as How;
    let mut out = format!(
        "Origin traced back from {}: {} step(s){}.\n",
        report.at,
        report.steps.len(),
        match (report.complete, report.halted) {
            (true, _) => ", every branch reached its end".to_string(),
            (false, Some(halt)) => format!(
                "; the trace {} with {} input(s) still to follow",
                halt.phrase(),
                report.unexplored
            ),
            (false, None) => format!(
                "; the step limit was reached with {} input(s) still to follow",
                report.unexplored
            ),
        }
    );
    let depth = |mut index: usize| {
        let mut depth = 0;
        while let Some(parent) = report.steps[index].parent {
            depth += 1;
            index = parent;
        }
        depth
    };
    for (index, step) in report.steps.iter().enumerate() {
        let location = match &step.location {
            structured::OriginLocation::Memory { address, size } => {
                format!("{size} byte(s) at {address}")
            }
            structured::OriginLocation::Register { name } => name.clone(),
        };
        let how = match step.how {
            How::Stored => "stored",
            How::Loaded => "loaded",
            How::Copied => "copied",
            How::Computed => "computed",
            How::Constant => "a constant",
            How::ReturnAddress => "a return address",
            How::SystemCall => "written by a system call",
            How::NoEarlierWrite => "no write recorded before",
            How::UnrecordedWrite => "changed by no recorded write",
            How::Unresolved => "not followed",
        };
        let mut line = format!("{}[{index}] {location} <- {how}", "  ".repeat(depth(index)));
        if step.how == How::NoEarlierWrite {
            line.push_str(&format!(" {}", step.before));
        }
        if let (Some(position), Some(instruction)) = (&step.position, &step.instruction) {
            line.push_str(&format!(" at {position} by `{instruction}`"));
        }
        if let Some(symbol) = &step.symbol {
            line.push_str(&format!(" in {symbol}"));
        }
        if let Some(value) = &step.value {
            line.push_str(&format!(" (value {value})"));
        }
        if let Some(note) = &step.note {
            line.push_str(&format!(" — {note}"));
        }
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&replay_line(&report.replay));
    out
}

#[cfg(test)]
mod recorded;

#[cfg(test)]
mod tests {
    use super::*;
    use dbgscope::dbgeng::MemoryOperand;
    use structured::OriginHow as How;

    #[test]
    fn test_an_exception_event_says_which_it_is() {
        let event = |nested| dbgscope::dbgeng::TtdEvent {
            position: TtdPosition {
                sequence: 0x3a,
                steps: 0,
            },
            kind: TtdEventKind::Exception(dbgscope::dbgeng::TtdException {
                code: 0xc000_0005,
                flags: 0x10,
                address: 0x7ff6_bcac_5046,
                nested,
            }),
        };
        let record = event_record(&event(None));
        let exception = record
            .exception
            .as_ref()
            .expect("an exception's own fields");
        assert_eq!(exception.code, "0xc0000005");
        assert_eq!(exception.address, "0x00007ff6bcac5046");
        assert_eq!(exception.flags, "0x10");
        assert_eq!(exception.nested_record, None);

        let report = structured::TtdEventList {
            total: 2,
            complete: true,
            events: vec![record, event_record(&event(Some(0x9_f2c0)))],
            halted: None,
        };
        let text = render_events(&report);
        assert!(
            text.contains("0xc0000005 at 0x00007ff6bcac5046 flags 0x10\n"),
            "{text}"
        );
        assert!(
            text.contains("flags 0x10 nested in 0x000000000009f2c0\n"),
            "{text}"
        );
    }

    fn reg(name: &str, full: &str, width: u32) -> RegisterOperand {
        RegisterOperand {
            name: name.into(),
            full: full.into(),
            width,
        }
    }

    fn memory(base: RegisterOperand) -> Operand {
        Operand::Memory(MemoryOperand {
            size: None,
            segment: None,
            base: Some(base),
            index: None,
            scale: 1,
            displacement: 0,
            address: None,
        })
    }

    fn instruction(mnemonic: &str, operands: Vec<Operand>, effect: Effect) -> Instruction {
        Instruction {
            address: 0x1000,
            bytes: String::new(),
            text: mnemonic.into(),
            mnemonic: mnemonic.into(),
            operands,
            flow: Flow::Fallthrough,
            privileged: false,
            privilege: None,
            effect,
            condition: None,
            writes_flags: false,
            writes: Vec::new(),
            reads: Vec::new(),
        }
    }

    fn arm_view(name: &str) -> View {
        resolve_register(InstructionSet::Arm64, name).unwrap().1
    }

    fn x64_view(name: &str) -> View {
        resolve_register(InstructionSet::Amd64, name).unwrap().1
    }

    /// An A64 word as the decoder hands it to the walk — not an instruction built by hand, whose
    /// effect is whatever the test's author assumed it to be.
    fn a64(word: u32) -> Instruction {
        dbgscope::dbgeng::decode_instruction(&word.to_be_bytes(), 0x1000, InstructionSet::Arm64)
    }

    fn x64(bytes: &[u8]) -> Instruction {
        dbgscope::dbgeng::decode_instruction(bytes, 0x1000, InstructionSet::Amd64)
    }

    fn x86(bytes: &[u8]) -> Instruction {
        dbgscope::dbgeng::decode_instruction(bytes, 0x1000, InstructionSet::X86)
    }

    fn register(full: &str, offset: u32, size: u32) -> Loc {
        Loc::Register {
            full: full.into(),
            offset,
            size,
        }
    }

    #[test]
    fn register_names_resolve_to_the_whole_register_ttd_searches() {
        let set = InstructionSet::Amd64;
        assert_eq!(resolve_register(set, "al").unwrap().0, "rax");
        assert_eq!(resolve_register(set, "ah").unwrap().1.offset, 1);
        assert_eq!(resolve_register(set, "r9d").unwrap().0, "r9");
        assert_eq!(resolve_register(set, "SIL").unwrap().0, "rsi");
        // The x64 decoder's spelling of `r9b`, which TTD refuses.
        assert_eq!(resolve_register(set, "r9l").unwrap().1.name, "r9b");
        // Every width of a vector register is one register here too, under its widest name.
        for (name, width) in [("xmm15", 16), ("ymm15", 32), ("zmm15", 64)] {
            let (full, view) = resolve_register(set, name).unwrap();
            assert_eq!((full.as_str(), view.width), ("zmm15", width), "{name}");
        }
        assert!(resolve_register(set, "xmm32").is_none());
        assert!(resolve_register(InstructionSet::X86, "xmm8").is_none());
        assert!(resolve_register(set, "st0").is_none());
        let arm = InstructionSet::Arm64;
        assert_eq!(resolve_register(arm, "w8").unwrap().0, "x8");
        // The A64 decoder's spellings of x29 and x30 are not TTD's.
        assert_eq!(
            resolve_register(arm, "fp").unwrap(),
            ("x29".into(), arm_view("x29"))
        );
        assert_eq!(resolve_register(arm, "wlr").unwrap().1.name, "w30");
        // And x16 to x18 as `xip0`, `xip1` and `xpr`, which a pair load into them names.
        assert_eq!(resolve_register(arm, "xip0").unwrap().0, "x16");
        assert_eq!(resolve_register(arm, "wip1").unwrap().1.name, "w17");
        assert_eq!(resolve_register(arm, "xpr").unwrap().0, "x18");
        assert_eq!(a64(0x694d_5050).writes[0].name, "xip0");
        // Every width of a vector register is one register to the walk, so a `str q0` and an
        // `ldr d0` meet at `v0`.
        for name in ["q0", "v0", "d0", "s0", "h0", "b0"] {
            assert_eq!(resolve_register(arm, name).unwrap().0, "v0", "{name}");
        }
        assert_eq!(resolve_register(arm, "d31").unwrap().1.width, 8);
        assert!(resolve_register(arm, "q32").is_none());
        assert!(resolve_register(arm, "sp").is_some_and(|(full, _)| full == "sp"));
        assert_eq!(
            resolve_register(InstructionSet::X86, "dh").unwrap().0,
            "edx"
        );
    }

    #[test]
    fn a_byte_store_is_traced_to_the_register_it_stored() {
        // `strb w8,[x9]` — the measured store of the flag's first byte.
        let ins = instruction(
            "strb",
            vec![
                Operand::Register(reg("w8", "x8", 4)),
                memory(reg("x9", "x9", 8)),
            ],
            Effect::Move,
        );
        let write = Read {
            address: 0x2000,
            size: 1,
        };
        let hop = memory_hop(InstructionSet::Arm64, &ins, 0x2000, 1, write, &[]);
        assert_eq!(hop.how, How::Stored);
        assert_eq!(
            hop.inputs,
            [Loc::Register {
                full: "x8".into(),
                offset: 0,
                size: 1
            }]
        );
        assert!(hop.rest.is_empty());
    }

    #[test]
    fn bytes_a_write_did_not_cover_are_still_traced() {
        // Four bytes asked about, a one-byte store found: the other three came from earlier.
        // `mov [rcx],al`.
        let write = Read {
            address: 0x4001,
            size: 1,
        };
        let hop = memory_hop(
            InstructionSet::Amd64,
            &x64(&[0x88, 0x01]),
            0x4000,
            4,
            write,
            &[],
        );
        assert_eq!(hop.how, How::Stored);
        assert_eq!(
            hop.rest,
            [
                Loc::Memory {
                    address: 0x4000,
                    size: 1
                },
                Loc::Memory {
                    address: 0x4002,
                    size: 2
                }
            ]
        );
    }

    #[test]
    fn a_store_of_an_immediate_is_a_constant() {
        // `mov byte ptr [rcx],5`, and `str wzr,[x0]`, whose source is the zero register.
        let write = Read {
            address: 0x10,
            size: 1,
        };
        let mov = x64(&[0xc6, 0x01, 0x05]);
        let hop = memory_hop(InstructionSet::Amd64, &mov, 0x10, 1, write, &[]);
        assert_eq!(hop.how, How::Constant);
        let hop = memory_hop(
            InstructionSet::Arm64,
            &a64(0xb900_001f),
            0x10,
            1,
            write,
            &[],
        );
        assert_eq!(hop.how, How::Constant);
    }

    #[test]
    fn a_load_is_traced_to_the_bytes_ttd_recorded_it_reading() {
        // `ldr w8,[sp,#0x14]`: the address comes from TTD's record, not the operand.
        let ins = instruction(
            "ldr",
            vec![
                Operand::Register(reg("w8", "x8", 4)),
                memory(reg("sp", "sp", 8)),
            ],
            Effect::Move,
        );
        let hop = register_hop(
            InstructionSet::Arm64,
            &ins,
            "x8",
            0,
            1,
            &arm_view("w8"),
            &[Read {
                address: 0x0020_9dd3_f574,
                size: 4,
            }],
        );
        assert_eq!(hop.how, How::Loaded);
        assert_eq!(
            hop.inputs,
            [Loc::Memory {
                address: 0x0020_9dd3_f574,
                size: 1
            }]
        );
    }

    #[test]
    fn a_pair_load_takes_the_slot_of_the_traced_register() {
        let arm = InstructionSet::Arm64;
        // `ldp x1,x2,[sp]` as the decoder gives it: `Other`, a pair being two registers' worth.
        let ldp = a64(0xa940_0be1);
        assert_eq!((ldp.mnemonic.as_str(), ldp.effect), ("ldp", Effect::Other));
        let read = [Read {
            address: 0x5000,
            size: 16,
        }];
        let hop = register_hop(arm, &ldp, "x2", 0, 8, &arm_view("x2"), &read);
        assert_eq!(hop.how, How::Loaded);
        assert_eq!(
            hop.inputs,
            [Loc::Memory {
                address: 0x5008,
                size: 8
            }]
        );
        // `ldpsw x1,x2,[sp]` reads four bytes for each and sign-extends them.
        let ldpsw = a64(0x6940_0be1);
        assert_eq!(ldpsw.mnemonic, "ldpsw");
        let read = [Read {
            address: 0x5000,
            size: 8,
        }];
        let hop = register_hop(arm, &ldpsw, "x2", 0, 4, &arm_view("x2"), &read);
        assert_eq!(
            hop.inputs,
            [Loc::Memory {
                address: 0x5004,
                size: 4
            }]
        );
        let hop = register_hop(arm, &ldpsw, "x2", 4, 4, &arm_view("x2"), &read);
        assert_eq!(hop.how, How::Computed);
        assert_eq!(
            hop.inputs,
            [Loc::Memory {
                address: 0x5007,
                size: 1
            }]
        );
        // `ldadd x1,x2,[x0]` names two registers and loads one; `ldadd x8,x8,[x9]` names one twice.
        let read = [Read {
            address: 0x6000,
            size: 8,
        }];
        for (word, loaded) in [(0xf821_0002, "x2"), (0xf828_0128, "x8")] {
            let ldadd = a64(word);
            assert_eq!(ldadd.mnemonic, "ldadd");
            let hop = register_hop(arm, &ldadd, loaded, 0, 8, &arm_view(loaded), &read);
            assert_eq!(hop.how, How::Loaded, "{loaded}");
            assert_eq!(
                hop.inputs,
                [Loc::Memory {
                    address: 0x6000,
                    size: 8
                }],
                "{loaded}"
            );
        }
    }

    #[test]
    fn bytes_a_register_write_did_not_reach_are_owed_to_an_older_writer() {
        let set = InstructionSet::Amd64;
        // `mov al,cl` writes one byte of rax and keeps seven.
        let hop = register_hop(set, &x64(&[0x88, 0xc8]), "rax", 0, 8, &x64_view("al"), &[]);
        assert_eq!(hop.how, How::Copied);
        assert_eq!(hop.inputs, [register("rcx", 0, 1)]);
        assert_eq!(hop.rest, [register("rax", 1, 7)]);
        // `mov ah,cl` writes the second, so the first is owed as well.
        let hop = register_hop(set, &x64(&[0x88, 0xcc]), "rax", 0, 8, &x64_view("ah"), &[]);
        assert_eq!(hop.inputs, [register("rcx", 0, 1)]);
        assert_eq!(hop.rest, [register("rax", 0, 1), register("rax", 2, 6)]);
        // `mov eax,ecx` reaches all eight, zeroing the upper four, so nothing is owed.
        let hop = register_hop(set, &x64(&[0x8b, 0xc1]), "rax", 0, 8, &x64_view("eax"), &[]);
        assert_eq!(hop.inputs, [register("rcx", 0, 4)]);
        assert!(hop.rest.is_empty());
    }

    #[test]
    fn a_sign_extended_byte_depends_on_the_sign_of_its_source() {
        let set = InstructionSet::Amd64;
        let movsx = x64(&[0x48, 0x0f, 0xbe, 0xc1]);
        assert_eq!(
            (movsx.mnemonic.as_str(), movsx.effect),
            ("movsx", Effect::MoveSigned)
        );
        let hop = register_hop(set, &movsx, "rax", 3, 1, &x64_view("rax"), &[]);
        assert_eq!(hop.how, How::Computed);
        assert_eq!(hop.inputs, [register("rcx", 0, 1)]);
        let movzx = x64(&[0x0f, 0xb6, 0xc1]);
        let hop = register_hop(set, &movzx, "rax", 3, 1, &x64_view("eax"), &[]);
        assert_eq!(hop.how, How::Constant);
        // And from memory: `ldrsb x8,[x9]` against `ldrb w8,[x9]`.
        let arm = InstructionSet::Arm64;
        let read = [Read {
            address: 0x8000,
            size: 1,
        }];
        let hop = register_hop(arm, &a64(0x3980_0128), "x8", 3, 1, &arm_view("x8"), &read);
        assert_eq!(hop.how, How::Computed);
        assert_eq!(
            hop.inputs,
            [Loc::Memory {
                address: 0x8000,
                size: 1
            }]
        );
        let hop = register_hop(arm, &a64(0x3940_0128), "x8", 3, 1, &arm_view("w8"), &read);
        assert_eq!(hop.how, How::Constant);
    }

    #[test]
    fn an_instruction_that_keeps_part_of_its_destination_reads_it() {
        let arm = InstructionSet::Arm64;
        // `movk x8,#1,lsl #16` replaces bytes 2 and 3 and keeps the other six.
        let movk = a64(0xf2a0_0028);
        assert_eq!(movk.mnemonic, "movk");
        let hop = register_hop(arm, &movk, "x8", 0, 1, &arm_view("x8"), &[]);
        assert_eq!(hop.how, How::Computed);
        assert_eq!(hop.inputs, [register("x8", 0, 8)]);
        // `mov x8,#1` reads nothing, and is still a constant.
        let hop = register_hop(arm, &a64(0xd280_0028), "x8", 0, 1, &arm_view("x8"), &[]);
        assert_eq!(hop.how, How::Constant);
    }

    #[test]
    fn a_store_is_traced_to_every_register_it_stored() {
        let arm = InstructionSet::Arm64;
        // `stp x1,x2,[sp]`: two bytes across the slot boundary came from both registers.
        let write = Read {
            address: 0x3000,
            size: 16,
        };
        let hop = memory_hop(arm, &a64(0xa900_0be1), 0x3007, 2, write, &[]);
        assert_eq!(hop.how, How::Stored);
        assert_eq!(hop.inputs, [register("x1", 7, 1), register("x2", 0, 1)]);
        let hop = memory_hop(arm, &a64(0xa900_0be1), 0x300a, 2, write, &[]);
        assert_eq!(hop.inputs, [register("x2", 2, 2)]);
        // A register that also forms the address is still the data it is named as:
        // `stp x1,x2,[x1]`, `str x0,[x0]` and x64's `mov [rax],rax`.
        let hop = memory_hop(arm, &a64(0xa900_0821), 0x3000, 16, write, &[]);
        assert_eq!(hop.inputs, [register("x1", 0, 8), register("x2", 0, 8)]);
        let quad = Read {
            address: 0x3000,
            size: 8,
        };
        let hop = memory_hop(arm, &a64(0xf900_0000), 0x3000, 8, quad, &[]);
        assert_eq!(hop.inputs, [register("x0", 0, 8)]);
        let mov = x64(&[0x48, 0x89, 0x00]);
        let hop = memory_hop(InstructionSet::Amd64, &mov, 0x3000, 8, quad, &[]);
        assert_eq!(hop.how, How::Stored);
        assert_eq!(hop.inputs, [register("rax", 0, 8)]);
    }

    /// What is said of bytes `[at, at + size)` of what the A64 store `word` wrote, `width` of them
    /// at 0x3000, where TTD lists a read of the same bytes too.
    fn a64_stored(word: u32, width: u64, (at, size): (u64, u64)) -> Hop {
        let write = Read {
            address: 0x3000,
            size: width,
        };
        let address = write.address + at;
        memory_hop(
            InstructionSet::Arm64,
            &a64(word),
            address,
            size,
            write,
            &[write],
        )
    }

    fn stored_there(at: u64, size: u64) -> Loc {
        Loc::Memory {
            address: 0x3000 + at,
            size,
        }
    }

    #[test]
    fn an_exclusive_store_stores_what_it_names_after_its_status() {
        // `stxr w8,x1,[x0]`, `stlxrb w8,w1,[x0]` and `stlxp w8,x1,x2,[x0]`.
        let hop = a64_stored(0xc808_7c01, 8, (2, 4));
        assert_eq!(hop.how, How::Stored);
        assert_eq!(hop.inputs, [register("x1", 2, 4)]);
        let hop = a64_stored(0x0808_fc01, 1, (0, 1));
        assert_eq!(hop.inputs, [register("x1", 0, 1)]);
        let hop = a64_stored(0xc828_8801, 16, (7, 2));
        assert_eq!(hop.how, How::Stored);
        assert_eq!(hop.inputs, [register("x1", 7, 1), register("x2", 0, 1)]);
        // The status is not what a read listed there read.
        let read = [Read {
            address: 0x3000,
            size: 8,
        }];
        let arm = InstructionSet::Arm64;
        let status = arm_view("w8");
        let hop = register_hop(arm, &a64(0xc808_7c01), "x8", 0, 4, &status, &read);
        assert_eq!((hop.how, hop.inputs.len()), (How::Computed, 0));
        assert!(hop.note.unwrap().contains("state"));
    }

    #[test]
    fn a_compare_and_swap_stores_its_second_half_where_the_first_matches() {
        // `cas x8,x2,[x0]`: the same byte of `x2`, and all of the two that are compared.
        let hop = a64_stored(0xc8a8_7c02, 8, (3, 1));
        assert_eq!(hop.how, How::Computed);
        assert_eq!(
            hop.inputs,
            [
                stored_there(0, 8),
                register("x2", 3, 1),
                register("x8", 0, 8)
            ]
        );
        // `casalb w8,w2,[x0]` compares one byte.
        let hop = a64_stored(0x08e8_fc02, 1, (0, 1));
        assert_eq!(
            hop.inputs,
            [
                stored_there(0, 1),
                register("x2", 0, 1),
                register("x8", 0, 1)
            ]
        );
        // `casp x10,x11,x12,x13,[x0]`.
        let hop = a64_stored(0x482a_7c0c, 16, (9, 1));
        assert_eq!(
            hop.inputs,
            [
                stored_there(0, 16),
                register("x13", 1, 1),
                register("x10", 0, 8),
                register("x11", 0, 8)
            ]
        );
    }

    #[test]
    fn an_atomic_operation_is_traced_to_what_was_there_too() {
        // `ldadd x1,x2,[x0]`, which gives `x2` what was there, and `stadd x1,[x0]`; and then `clr`,
        // `eor`, `set`, `smax`, `smin`, `umax` and `umin` for the `add`. One bit goes into the same
        // bit of the second three, and can go into others of the rest.
        for operation in 0..8 {
            let (at, size) = match operation {
                1..=3 => (3, 1),
                _ => (0, 8),
            };
            for form in [0xf821_0002, 0xf821_001f] {
                let word = form | operation << 12;
                let hop = a64_stored(word, 8, (3, 1));
                assert_eq!(hop.how, How::Computed, "{word:08x}");
                let data = register("x1", at as u32, size as u32);
                assert_eq!(hop.inputs, [stored_there(at, size), data], "{word:08x}");
            }
        }
        // `ldaddb w1,w2,[x0]` adds one byte of `w1`.
        let hop = a64_stored(0x3821_0002, 1, (0, 1));
        assert_eq!(hop.inputs, [stored_there(0, 1), register("x1", 0, 1)]);
        // `swp x1,x2,[x0]` keeps nothing of it, and stores nothing of `x2`.
        let hop = a64_stored(0xf821_8002, 8, (3, 1));
        assert_eq!(hop.how, How::Stored);
        assert_eq!(hop.inputs, [register("x1", 3, 1)]);
    }

    #[test]
    fn a_structure_store_is_traced_to_the_elements_it_stored() {
        for (word, width, part, inputs) in [
            // `st1 {v0.16b,v1.16b,v2.16b,v3.16b},[x1]` stores all of one register after another.
            (0x4c00_2020, 64, (35, 1), vec![register("v2", 3, 1)]),
            (
                0x4c00_2020,
                64,
                (15, 2),
                vec![register("v0", 15, 1), register("v1", 0, 1)],
            ),
            // `st1 {v31.16b,v0.16b},[x1]`, in the order of its list, and `st1 {v0.8b,v1.8b},[x1]`.
            (
                0x4c00_a03f,
                32,
                (0, 32),
                vec![register("v31", 0, 16), register("v0", 0, 16)],
            ),
            (0x0c00_a020, 16, (9, 1), vec![register("v1", 1, 1)]),
            // `st2 {v0.16b,v1.16b},[x1],x4` takes a byte from each in turn, `st3
            // {v0.8h,v1.8h,v2.8h},[x1]` two and `st4 {v0.2s,v1.2s,v2.2s,v3.2s},[x1]` four.
            (0x4c84_8020, 32, (3, 1), vec![register("v1", 1, 1)]),
            (
                0x4c84_8020,
                32,
                (3, 4),
                vec![register("v0", 2, 2), register("v1", 1, 2)],
            ),
            (0x4c00_4420, 48, (9, 1), vec![register("v1", 3, 1)]),
            (0x0c00_0820, 32, (21, 1), vec![register("v1", 5, 1)]),
            // `st1 {v0.s}[1],[x1]` and `st2 {v0.d,v1.d}[1],[x1]`.
            (0x0d00_9020, 4, (3, 1), vec![register("v0", 7, 1)]),
            (0x4d20_8420, 16, (9, 1), vec![register("v1", 9, 1)]),
        ] {
            let hop = a64_stored(word, width, part);
            assert_eq!((hop.how, hop.inputs), (How::Stored, inputs), "{word:08x}");
        }
        // One register's bytes do not run on into another's.
        assert_eq!(ranges([(1, 4), (0, 3), (0, 2)]), [(0, 2..4), (1, 4..5)]);
    }

    #[test]
    fn a_store_that_is_not_known_is_not_given_a_source() {
        // `dc zva,x0`, for which TTD lists no write, `dc civac,x0` and `dc gva,x0`, which leave the
        // data alone, and `stg x1,[x0]`, which stores a tag of `x1`.
        for word in [0xd50b_7420, 0xd50b_7e20, 0xd50b_7460, 0xd920_0801] {
            let hop = a64_stored(word, 16, (3, 1));
            assert_eq!(hop.how, How::Unresolved, "{word:08x}");
        }
        // A ninth byte, where `str x1,[x0]`, `swp x1,x2,[x0]`, `ldadd x1,x2,[x0]`, `st1 {v0.8b},[x0]`
        // and `st1 {v0.d}[1],[x0]` store eight.
        for word in [
            0xf900_0001,
            0xf821_8002,
            0xf821_0002,
            0x0c00_7000,
            0x4d00_8400,
        ] {
            let hop = a64_stored(word, 16, (8, 1));
            assert_eq!(hop.how, How::Unresolved, "{word:08x}");
        }
    }

    #[test]
    fn a_pair_load_reads_for_the_zero_register_too() {
        let arm = InstructionSet::Arm64;
        let read = |size| {
            [Read {
                address: 0x3000,
                size,
            }]
        };
        // `ldp`, `ldnp`, `ldxp` and `ldaxp xzr,x1,[x0]`.
        for word in [0xa940_041f, 0xa840_041f, 0xc87f_041f, 0xc87f_841f] {
            let pair = a64(word);
            let hop = register_hop(arm, &pair, "x1", 0, 8, &arm_view("x1"), &read(16));
            assert_eq!(hop.how, How::Loaded, "{word:08x}");
            assert_eq!(hop.inputs, [stored_there(8, 8)], "{word:08x}");
        }
        // `ldpsw x1,xzr,[x0]`: four bytes are `x1`'s, and the rest of it is their sign.
        let ldpsw = a64(0x6940_7c01);
        let hop = register_hop(arm, &ldpsw, "x1", 4, 4, &arm_view("x1"), &read(8));
        assert_eq!(hop.how, How::Computed);
        assert_eq!(hop.inputs, [stored_there(3, 1)]);
    }

    /// What is said of all of `full` after the A64 instruction `word`, for which TTD lists a read of
    /// `read` bytes at 0x3000 unless that is none.
    fn a64_left(word: u32, full: &str, read: u64) -> Hop {
        let arm = InstructionSet::Arm64;
        let ins = a64(word);
        let size = if full.starts_with('v') { 16 } else { 8 };
        let view = written_view(arm, &ins, full, 0, size).unwrap();
        let read = Read {
            address: 0x3000,
            size: read,
        };
        let reads = if read.size == 0 { &[][..] } else { &[read] };
        register_hop(arm, &ins, full, 0, size, &view, reads)
    }

    #[test]
    fn a_base_that_an_access_moved_on_is_computed_from_what_it_was() {
        // `ldrb w9,[x0],#1`, `ldr x1,[x0,#8]!`, `ldp x1,x2,[x0],#0x10`, `ldraa x1,[x0,#8]!`,
        // `str x1,[x0],#8`, `stp x1,x2,[x0,#-0x10]!` and `ld1 {v0.16b},[x0],#0x10`. None of it is
        // from what was read there, nor from what was stored.
        for word in [
            0x3840_1409,
            0xf840_8c01,
            0xa8c1_0801,
            0xf820_1c01,
            0xf800_8401,
            0xa9bf_0801,
            0x4cdf_7000,
        ] {
            let hop = a64_left(word, "x0", 16);
            assert_eq!(hop.how, How::Computed, "{word:08x}");
            assert_eq!(hop.inputs, [register("x0", 0, 8)], "{word:08x}");
            assert_eq!(hop.note, None, "{word:08x}");
        }
        // `ld1 {v0.16b},[x0],x1` and `st1 {v0.16b},[x0],x1` move it by `x1`, and `[x0],x0` by itself.
        for (word, by) in [(0x4cc1_7000, 1), (0x4c81_7000, 1), (0x4cc0_7000, 0)] {
            let hop = a64_left(word, "x0", 16);
            assert_eq!(hop.how, How::Computed, "{word:08x}");
            let inputs = [register("x0", 0, 8), register("x1", 0, 8)];
            assert_eq!(hop.inputs, inputs[..=by], "{word:08x}");
        }
        // What `ldrb w9,[x0],#1` loaded is still from memory.
        assert_eq!(a64_left(0x3840_1409, "x9", 1).how, How::Loaded);
    }

    #[test]
    fn a_register_that_is_not_followed_past_a_move_says_what_moved_it() {
        // `stp fp,lr,[sp,#-0x20]!`, `ldr x19,[sp],#0x10`, and `cpyfm [x0]!,[x1]!,x2!`, which moves two
        // and counts down a third.
        for (word, full, name) in [
            (0xa9be_7bfd, "sp", "stp"),
            (0xf841_07f3, "sp", "ldr"),
            (0x1941_0440, "x0", "cpyfm"),
            (0x1941_0440, "x1", "cpyfm"),
            (0x1941_0440, "x2", "cpyfm"),
        ] {
            let hop = a64_left(word, full, 16);
            assert_eq!((hop.how, hop.inputs.len()), (How::Unresolved, 0), "{name}");
            let note = format!("`{full}` was moved by `{name}`");
            assert_eq!(hop.note, Some(note));
        }
        // `sub sp,sp,#0x20` names it, and is followed as any subtraction is.
        let hop = a64_left(0xd100_83ff, "sp", 0);
        assert_eq!(
            (hop.how, hop.inputs),
            (How::Computed, vec![register("sp", 0, 8)])
        );
    }

    #[test]
    fn a_signed_return_address_is_traced_to_the_one_that_was_signed() {
        // `pacibsp` and `autibsp`, with `sp`; `paciaz`, `xpaclri`; and `pacia1716`, of `x17` with `x16`.
        for (word, inputs) in [
            (0xd503_237f, &["x30", "sp"][..]),
            (0xd503_23ff, &["x30", "sp"]),
            (0xd503_231f, &["x30"]),
            (0xd503_20ff, &["x30"]),
            (0xd503_211f, &["x17", "x16"]),
        ] {
            let hop = a64_left(word, inputs[0], 0);
            let inputs: Vec<Loc> = inputs.iter().map(|full| register(full, 0, 8)).collect();
            assert_eq!((hop.how, hop.inputs), (How::Computed, inputs), "{word:08x}");
        }
    }

    #[test]
    fn a_structure_load_is_traced_to_the_elements_it_read() {
        // `at` and `size` of `full`, for which `read` bytes were read at 0x3000.
        let of = |word: u32, full: &str, (at, size): (u32, u32), read: u64| {
            let arm = InstructionSet::Arm64;
            let ins = a64(word);
            let view = written_view(arm, &ins, full, at, size).unwrap();
            let read = Read {
                address: 0x3000,
                size: read,
            };
            let reads = if read.size == 0 { &[][..] } else { &[read] };
            register_hop(arm, &ins, full, at, size, &view, reads)
        };
        for (word, full, part, read, inputs) in [
            // `ld1 {v0.16b,v1.16b},[x0]`, with a base it moves on, and `ld1 {v31.16b,v0.16b},[x0]`,
            // which goes on from the last register to the first.
            (0x4c40_a000, "v1", (3, 2), 32, vec![stored_there(19, 2)]),
            (0x4cdf_a000, "v1", (3, 2), 32, vec![stored_there(19, 2)]),
            (0x4c40_a01f, "v0", (0, 1), 32, vec![stored_there(16, 1)]),
            // `ld2 {v0.16b,v1.16b},[x0]` gives each a byte in turn, `ld3 {v0.8h,v1.8h,v2.8h},[x0]`
            // two, and `ld4 {v0.4s,v1.4s,v2.4s,v3.4s},[x0]` four.
            (0x4c40_8000, "v1", (3, 1), 32, vec![stored_there(7, 1)]),
            (
                0x4c40_8000,
                "v0",
                (3, 2),
                32,
                vec![stored_there(6, 1), stored_there(8, 1)],
            ),
            (0x4c40_4400, "v2", (5, 1), 48, vec![stored_there(17, 1)]),
            (
                0x4c40_0800,
                "v3",
                (0, 16),
                64,
                [12, 28, 44, 60].map(|at| stored_there(at, 4)).to_vec(),
            ),
            // `ld1r {v0.16b},[x0]` puts one byte in every place, and `ld2r {v0.4h,v1.4h},[x0]` two in
            // each of four.
            (0x4d40_c000, "v0", (3, 13), 1, vec![stored_there(0, 1)]),
            (0x0d60_c400, "v1", (5, 1), 4, vec![stored_there(3, 1)]),
            // `ld1 {v0.s}[1],[x0]` and `ld2 {v0.d,v1.d}[1],[x0]`.
            (0x0d40_9000, "v0", (7, 1), 4, vec![stored_there(3, 1)]),
            (0x4d60_8400, "v1", (9, 1), 16, vec![stored_there(9, 1)]),
        ] {
            let hop = of(word, full, part, read);
            assert_eq!((hop.how, hop.inputs), (How::Loaded, inputs), "{word:08x}");
            assert_eq!((hop.rest, hop.note), (vec![], None), "{word:08x}");
        }
        // More of `ld2`'s and `ld3`'s than there are inputs to give are said to be in what those
        // elements are part of, which begins and ends with one.
        for (word, full, part, input, note) in [
            (
                0x4c40_8000,
                "v1",
                (0, 16),
                stored_there(1, 31),
                "one 1-byte element in every 2 of these, from the first",
            ),
            (
                0x4c40_4400,
                "v2",
                (3, 8),
                stored_there(10, 26),
                "one 2-byte element in every 3 of these, from the first",
            ),
        ] {
            let hop = of(word, full, part, 48);
            assert_eq!((hop.how, hop.inputs), (How::Computed, vec![input]));
            assert_eq!(hop.note.unwrap(), note);
        }
        // `ld1 {v0.8b,v1.8b},[x0]` clears the upper halves, and `ld1 {v0.s}[1],[x0]` keeps what it
        // does not load.
        let hop = of(0x0c40_a000, "v1", (9, 1), 16);
        assert_eq!(hop.how, How::Constant);
        assert_eq!(hop.note.unwrap(), "zeroed by a write to `v1.8b`");
        let hop = of(0x0d40_9000, "v0", (2, 4), 4);
        assert_eq!(hop.inputs, [stored_there(0, 2)]);
        assert_eq!(hop.rest, [register("v0", 2, 2)]);
        for at in [3, 8] {
            let ins = a64(0x0d40_9000);
            assert_eq!(written_view(InstructionSet::Arm64, &ins, "v0", at, 1), None);
        }
        let hop = of(0x4d40_c000, "v0", (3, 1), 0);
        assert_eq!((hop.how, hop.inputs.len()), (How::Unresolved, 0));
        assert!(hop.note.unwrap().contains("no memory read"));
    }

    #[test]
    fn a_load_ttd_lists_no_read_for_reads_what_is_at_its_base() {
        let of = |word, listed: &[Read]| {
            let held = |full: &str| (full == "x1").then_some(0x3000);
            reads_of(InstructionSet::Arm64, &a64(word), listed.to_vec(), held)
        };
        // `ldpsw x2,x3,[x1,#-8]` and `[x1],#8`, which reads where the base was; `ldnp q0,q1,[x1,#0x20]`;
        // `ldtrsh x2,[x1,#-1]`; `ld1r {v0.4s},[x1]`; `ld2r {v0.2d,v1.2d},[x1],x2`; `ld3r
        // {v0.2s,v1.2s,v2.2s},[x1]`; and `ld4r {v0.8h,v1.8h,v2.8h,v3.8h},[x1],#8`. And of those whose
        // list goes on from the last register to the first: `ld1 {v31.16b,v0.16b},[x1]`, `ld2
        // {v31.4s,v0.4s},[x1],#0x20` and `ld4 {v31.b,v0.b,v1.b,v2.b}[11],[x1]`.
        for (word, address, size) in [
            (0x697f_0c22, 0x2ff8, 8),
            (0x68c1_0c22, 0x3000, 8),
            (0xac41_0420, 0x3020, 32),
            (0x789f_f822, 0x2fff, 2),
            (0x4d40_c820, 0x3000, 4),
            (0x4de2_cc20, 0x3000, 16),
            (0x0d40_e820, 0x3000, 12),
            (0x4dff_e420, 0x3000, 8),
            (0x4c40_a03f, 0x3000, 32),
            (0x4cdf_883f, 0x3000, 32),
            (0x4d60_2c3f, 0x3000, 4),
        ] {
            assert_eq!(of(word, &[]), [Read { address, size }], "{word:08x}");
        }
        // TTD lists what `ldr x2,[x1]` reads. `ldg x2,[x1]` reads a tag and not what is there, and the
        // pointer `ldraa x2,[x1]` is given is signed. What `x0` held is not known.
        for word in [0xf940_0022, 0xd960_0022, 0xf820_0422, 0x4d40_c800] {
            assert_eq!(of(word, &[]), [], "{word:08x}");
        }
        let listed = [Read {
            address: 0x4000,
            size: 8,
        }];
        assert_eq!(of(0x68c1_0c22, &listed), listed);
    }

    #[test]
    fn a_copy_of_an_element_is_traced_to_that_element() {
        let arm = InstructionSet::Arm64;
        let of = |word: u32, full: &str, (at, size): (u32, u32)| {
            let ins = a64(word);
            let view = written_view(arm, &ins, full, at, size).unwrap();
            register_hop(arm, &ins, full, at, size, &view, &[])
        };
        for (word, full, part, inputs) in [
            // `mov v1.16b,v0.16b`, `mov v1.8b,v0.8b`, `fmov d1,d0` and `dup d1,v0.d[1]`.
            (0x4ea0_1c01, "v1", (9, 1), vec![register("v0", 9, 1)]),
            (0x0ea0_1c01, "v1", (3, 1), vec![register("v0", 3, 1)]),
            (0x1e60_4001, "v1", (3, 1), vec![register("v0", 3, 1)]),
            (0x5e18_0401, "v1", (2, 1), vec![register("v0", 10, 1)]),
            // `dup v1.16b,v0.b[3]` fills all of it with one byte, and `dup v1.4s,w2` with four.
            (0x4e07_0401, "v1", (0, 16), vec![register("v0", 3, 1)]),
            (0x4e04_0c41, "v1", (6, 1), vec![register("x2", 2, 1)]),
            (
                0x4e04_0c41,
                "v1",
                (3, 2),
                vec![register("x2", 0, 1), register("x2", 3, 1)],
            ),
            // `umov w1,v0.b[3]`, `smov x1,v0.h[2]` and `fmov x1,v0.d[1]`.
            (0x0e07_3c01, "x1", (0, 1), vec![register("v0", 3, 1)]),
            (0x4e0a_2c01, "x1", (1, 1), vec![register("v0", 5, 1)]),
            (0x9eae_0001, "x1", (3, 1), vec![register("v0", 11, 1)]),
        ] {
            let hop = of(word, full, part);
            assert_eq!((hop.how, hop.inputs), (How::Copied, inputs), "{word:08x}");
            assert_eq!((hop.rest, hop.note), (vec![], None), "{word:08x}");
        }
        // `ins v0.d[1],x1`, `fmov v0.d[1],x1`, `ins v0.d[1],v1.d[0]` and, of itself, `ins
        // v0.d[1],v0.d[0]` keep the other half, so an older instruction left what is there.
        for (word, input) in [
            (0x4e18_1c20, register("x1", 0, 8)),
            (0x9eaf_0020, register("x1", 0, 8)),
            (0x6e18_0420, register("v1", 0, 8)),
            (0x6e18_0400, register("v0", 0, 8)),
        ] {
            let hop = of(word, "v0", (0, 16));
            assert_eq!(
                (hop.how, hop.inputs),
                (How::Copied, vec![input]),
                "{word:08x}"
            );
            assert_eq!(hop.rest, [register("v0", 0, 8)], "{word:08x}");
            assert_eq!(written_view(arm, &a64(word), "v0", 7, 1), None);
        }
        // What is past the element is its sign in `smov x1,v0.h[2]` and nothing in the others, and
        // `mov v1.8b,v0.8b`, `fmov d1,d0`, `dup d1,v0.d[1]` and `dup v1.2s,w2` clear the upper half.
        let hop = of(0x4e0a_2c01, "x1", (2, 6));
        assert_eq!(
            (hop.how, hop.inputs),
            (How::Computed, vec![register("v0", 5, 1)])
        );
        assert_eq!(hop.note.unwrap(), "sign-extended from `v0.h[2]`");
        for (word, full, at) in [
            (0x0e07_3c01, "x1", 1),
            (0x0e07_3c01, "x1", 5),
            (0x0ea0_1c01, "v1", 9),
            (0x1e60_4001, "v1", 9),
            (0x5e18_0401, "v1", 9),
            (0x0e04_0c41, "v1", 9),
        ] {
            let hop = of(word, full, (at, 1));
            assert_eq!((hop.how, hop.inputs), (How::Constant, vec![]), "{word:08x}");
        }
        // `ins v0.d[1],xzr` and `dup v0.2d,xzr`.
        for word in [0x4e18_1fe0, 0x4e08_0fe0] {
            assert_eq!(of(word, "v0", (9, 1)).how, How::Constant, "{word:08x}");
        }
    }

    #[test]
    fn an_arm64_store_is_all_the_writes_listed_for_it() {
        let quad = |address| Read { address, size: 8 };
        let listed = [quad(0x3000), quad(0x3008)];
        let (arm, x64) = (InstructionSet::Arm64, InstructionSet::Amd64);
        let whole = Read {
            address: 0x3000,
            size: 16,
        };
        assert_eq!(store_among(arm, &listed, 0x300a, 2), Some(whole));
        // `pushad` stores eight registers, and its hop is of one of them.
        assert_eq!(store_among(x64, &listed, 0x300a, 2), Some(quad(0x3008)));
        assert_eq!(store_among(arm, &listed, 0x3010, 2), None);
    }

    #[test]
    fn only_the_link_register_holds_a_return_address() {
        // An x86 call writes rsp too, and what it leaves there is the old pointer moved.
        let call = x64(&[0xe8, 0, 0, 0, 0]);
        let hop = register_hop(
            InstructionSet::Amd64,
            &call,
            "rsp",
            0,
            8,
            &x64_view("rsp"),
            &[],
        );
        assert_ne!(hop.how, How::ReturnAddress);
        let bl = a64(0x9400_0000);
        let hop = register_hop(
            InstructionSet::Arm64,
            &bl,
            "x30",
            0,
            8,
            &arm_view("x30"),
            &[],
        );
        assert_eq!(hop.how, How::ReturnAddress);
    }

    #[test]
    fn an_xor_with_a_key_is_computed_from_its_register_input() {
        // `eor w8,w8,#0x5a` on A64 reads w8; x64's `xor al,5Ah` reads al as its destination.
        let arm = instruction(
            "eor",
            vec![
                Operand::Register(reg("w8", "x8", 4)),
                Operand::Register(reg("w8", "x8", 4)),
                Operand::Immediate(0x5a),
            ],
            Effect::BitXor,
        );
        let hop = register_hop(
            InstructionSet::Arm64,
            &arm,
            "x8",
            0,
            1,
            &arm_view("w8"),
            &[],
        );
        assert_eq!(hop.how, How::Computed);
        assert_eq!(
            hop.inputs,
            [Loc::Register {
                full: "x8".into(),
                offset: 0,
                size: 1
            }]
        );
        let xor = x64(&[0x34, 0x5a]);
        let al = x64_view("al");
        let hop = register_hop(InstructionSet::Amd64, &xor, "rax", 0, 1, &al, &[]);
        assert_eq!(hop.how, How::Computed);
        assert_eq!(
            hop.inputs,
            [Loc::Register {
                full: "rax".into(),
                offset: 0,
                size: 1
            }]
        );
    }

    #[test]
    fn a_register_cleared_by_itself_is_a_constant() {
        let ins = instruction(
            "xor",
            vec![
                Operand::Register(reg("eax", "rax", 4)),
                Operand::Register(reg("eax", "rax", 4)),
            ],
            Effect::BitXor,
        );
        let eax = resolve_register(InstructionSet::Amd64, "eax").unwrap().1;
        let hop = register_hop(InstructionSet::Amd64, &ins, "rax", 0, 4, &eax, &[]);
        assert_eq!(hop.how, How::Constant);
    }

    #[test]
    fn upper_bytes_a_32_bit_write_zeroed_are_a_constant() {
        let ins = instruction(
            "mov",
            vec![
                Operand::Register(reg("eax", "rax", 4)),
                Operand::Register(reg("ecx", "rcx", 4)),
            ],
            Effect::Move,
        );
        let eax = resolve_register(InstructionSet::Amd64, "eax").unwrap().1;
        let hop = register_hop(InstructionSet::Amd64, &ins, "rax", 4, 4, &eax, &[]);
        assert_eq!(hop.how, How::Constant);
        let hop = register_hop(InstructionSet::Amd64, &ins, "rax", 0, 4, &eax, &[]);
        assert_eq!(hop.how, How::Copied);
        assert_eq!(
            hop.inputs,
            [Loc::Register {
                full: "rcx".into(),
                offset: 0,
                size: 4
            }]
        );
    }

    #[test]
    fn a_return_address_and_a_system_call_end_a_branch() {
        let mut call = instruction("bl", vec![Operand::Target(0x1000)], Effect::Other);
        call.flow = Flow::Call(Some(0x1000));
        let lr = arm_view("x30");
        assert_eq!(
            register_hop(InstructionSet::Arm64, &call, "x30", 0, 8, &lr, &[]).how,
            How::ReturnAddress
        );
        let svc = instruction("svc", vec![Operand::Immediate(0)], Effect::Other);
        let x0 = arm_view("x0");
        assert_eq!(
            register_hop(InstructionSet::Arm64, &svc, "x0", 0, 8, &x0, &[]).how,
            How::SystemCall
        );
    }

    /// The copy a real program makes: `memcpy` moves the bytes through a vector register — on
    /// ARM64, measured in the runtime's `memcpy_unaligned`, `ldr q0,[x1]` then `str q0,[x0]`.
    #[test]
    fn a_vector_store_and_load_are_followed_through_the_vector_register() {
        let arm = InstructionSet::Arm64;
        let store = instruction(
            "str",
            vec![
                Operand::Register(reg("q0", "v0", 16)),
                memory(reg("x0", "x0", 8)),
            ],
            Effect::Move,
        );
        // The sixth byte of a 16-byte store is the sixth byte of the vector register.
        let write = Read {
            address: 0x2000,
            size: 16,
        };
        let hop = memory_hop(arm, &store, 0x2005, 1, write, &[]);
        assert_eq!(hop.how, How::Stored);
        assert_eq!(
            hop.inputs,
            [Loc::Register {
                full: "v0".into(),
                offset: 5,
                size: 1
            }]
        );
        let mut load = instruction(
            "ldr",
            vec![
                Operand::Register(reg("q0", "v0", 16)),
                memory(reg("x1", "x1", 8)),
            ],
            Effect::Move,
        );
        load.writes = vec![reg("q0", "v0", 16)];
        let hop = register_hop(
            arm,
            &load,
            "v0",
            5,
            1,
            &arm_view("q0"),
            &[Read {
                address: 0x7000,
                size: 16,
            }],
        );
        assert_eq!(hop.how, How::Loaded);
        assert_eq!(
            hop.inputs,
            [Loc::Memory {
                address: 0x7005,
                size: 1
            }]
        );
        // The scan for a register TTD will not search matches on what the decoder says an
        // instruction wrote: the load wrote `v0`; the store, which only reads it, did not.
        assert_eq!(
            written_view(arm, &load, "v0", 5, 1).map(|view| view.name),
            Some("q0".into())
        );
        assert_eq!(written_view(arm, &store, "v0", 5, 1), None);
        assert_eq!(written_view(arm, &load, "v1", 0, 16), None);
        // `ldr b0,[x1]` loads one byte and clears the other fifteen, as no x64 write of one does.
        let byte = a64(0x3d40_0020);
        let view = written_view(arm, &byte, "v0", 1, 1).unwrap();
        let hop = register_hop(arm, &byte, "v0", 1, 1, &view, &[]);
        assert_eq!(hop.note.as_deref(), Some("zeroed by a write to `b0`"));
    }

    #[test]
    fn a_computation_says_which_inputs_it_did_not_follow() {
        let ins = instruction(
            "add",
            vec![
                Operand::Register(reg("x8", "x8", 8)),
                Operand::Register(reg("x9", "x9", 8)),
                Operand::Register(reg("za", "za", 8)),
            ],
            Effect::Add,
        );
        let hop = register_hop(
            InstructionSet::Arm64,
            &ins,
            "x8",
            0,
            8,
            &arm_view("x8"),
            &[],
        );
        assert_eq!(hop.how, How::Computed);
        assert_eq!(
            hop.inputs,
            [Loc::Register {
                full: "x9".into(),
                offset: 0,
                size: 8
            }]
        );
        assert_eq!(
            hop.note.as_deref(),
            Some("also read `za`, which this does not trace")
        );
        // `cmpxchg16b [rdi]` stores what two pairs of registers and the memory decide between them.
        let ins = x64(&[0x48, 0x0f, 0xc7, 0x0f]);
        let whole = Read {
            address: 0x2000,
            size: 16,
        };
        let hop = memory_hop(InstructionSet::Amd64, &ins, 0x2000, 8, whole, &[whole]);
        assert_eq!((hop.how, hop.inputs.len()), (How::Computed, MAX_INPUTS));
        assert_eq!(
            hop.note.as_deref(),
            Some("and from 1 more input(s), not followed")
        );
    }

    #[test]
    fn a_result_that_depends_on_the_flags_says_so() {
        use InstructionSet::{Amd64, Arm64, X86};
        let also = Some("also read `flags`, which this does not trace");
        let only = Some("from the processor's flags or state, which this does not trace");
        for (set, ins, mnemonic, to, inputs, note) in [
            (
                Amd64,
                x64(&[0x48, 0x0f, 0x44, 0xc1]),
                "cmove",
                "rax",
                2,
                also,
            ),
            (X86, x86(&[0x0f, 0x44, 0xc1]), "cmove", "eax", 2, also),
            (Amd64, x64(&[0x48, 0x11, 0xc8]), "adc", "rax", 2, also),
            (X86, x86(&[0xd1, 0xd0]), "rcl", "eax", 1, also),
            (Amd64, x64(&[0x48, 0x01, 0xc8]), "add", "rax", 2, None),
            (X86, x86(&[0x19, 0xc0]), "sbb", "eax", 0, only),
            (Amd64, x64(&[0x0f, 0x94, 0xc0]), "sete", "rax", 0, only),
            (Arm64, a64(0x9a89_1108), "csel", "x8", 2, also),
            (Arm64, a64(0x9a87_24e7), "cinc", "x7", 1, also),
            (Arm64, a64(0x9a02_0020), "adc", "x0", 2, also),
            (Arm64, a64(0x8b02_0020), "add", "x0", 2, None),
            (Arm64, a64(0x9a9f_37e0), "cset", "x0", 0, only),
            (Arm64, a64(0x9a1f_03e0), "adc", "x0", 0, only),
        ] {
            assert_eq!(ins.mnemonic, mnemonic);
            let (full, view) = resolve_register(set, to).unwrap();
            let hop = register_hop(set, &ins, &full, 0, 1, &view, &[]);
            assert_eq!(hop.how, How::Computed, "{mnemonic}");
            assert_eq!(hop.inputs.len(), inputs, "{mnemonic}");
            assert_eq!(hop.note.as_deref(), note, "{mnemonic}");
        }
        // `mul x0,xzr,xzr` depends on nothing at all.
        let hop = register_hop(Arm64, &a64(0x9b1f_7fe0), "x0", 0, 1, &arm_view("x0"), &[]);
        assert_eq!((hop.how, hop.note), (How::Constant, None));
    }

    fn at(sequence: u64, steps: u64) -> TtdPosition {
        TtdPosition { sequence, steps }
    }

    /// One thread's timeline, written out by hand: what it ran, what a register held as each
    /// instruction was about to run, and what TTD's own search answers.
    struct Made {
        set: InstructionSet,
        full: String,
        view: View,
        /// Oldest first. A hunt starts from one of these, which it does not look at.
        ran: Vec<(TtdPosition, Rc<Instruction>, Option<u64>)>,
        /// TTD's answer by the position it is asked from. Asked from any other, the test fails.
        answers: Vec<(TtdPosition, Option<TtdPosition>)>,
        refuses: bool,
        /// The replay cannot be stepped back over the start of a sequence.
        stuck: bool,
        /// Those of `ran` that another thread ran. Only TTD's search names them.
        others: Vec<TtdPosition>,
    }

    impl Made {
        fn of(set: InstructionSet, register: &str) -> Self {
            let (full, view) = resolve_register(set, register).unwrap();
            Self {
                set,
                full,
                view,
                ran: Vec::new(),
                answers: Vec::new(),
                refuses: false,
                stuck: false,
                others: Vec::new(),
            }
        }

        /// Adds an instruction, with the whole register's value as it was about to run — or
        /// nothing, for a register the engine cannot read.
        fn ran(mut self, at: TtdPosition, ins: Instruction, held: impl Into<Option<u64>>) -> Self {
            self.ran.push((at, Rc::new(ins), held.into()));
            self
        }

        /// Asks about `width` bytes from `offset` instead of all the register's name covers.
        fn only(mut self, offset: u32, width: u32) -> Self {
            (self.view.offset, self.view.width) = (offset, width);
            self
        }

        fn answering(mut self, from: TtdPosition, with: Option<TtdPosition>) -> Self {
            self.answers.push((from, with));
            self
        }

        fn row(&self, index: usize) -> TtdMemoryAccess {
            let start = self.ran[index].0;
            let thread = 1 + u32::from(self.others.contains(&start));
            TtdMemoryAccess {
                kind: TtdAccessKind::Execute,
                address: index as u64,
                size: 1,
                value: 0,
                instruction: index as u64,
                thread_id: thread,
                unique_thread_id: thread,
                start,
                end: start,
            }
        }

        /// Who wrote the register last before the newest instruction, in a few words.
        fn hunt(&self) -> String {
            let before = self.ran.last().unwrap().0;
            let hunt = Hunt {
                timeline: self,
                set: self.set,
                thread: 1,
                full: &self.full,
                offset: self.view.offset,
                size: self.view.width,
                before,
                now: self.bytes(before).unwrap(),
            };
            match hunt.run().unwrap() {
                Sought::Writer {
                    position,
                    view,
                    note,
                } => match note {
                    Some(note) => format!("{} at {position}: {note}", view.name),
                    None => format!("{} at {position}", view.name),
                },
                Sought::SystemCall(position) => format!("the call at {position}"),
                Sought::Nothing => "nothing".into(),
                Sought::Lost { at: Some(at), why } => format!("lost at {at}: {why}"),
                Sought::Lost { at: None, why } => format!("lost: {why}"),
            }
        }
    }

    impl Timeline for Made {
        fn ran(&self, sequence: u64, from: u64, to: u64) -> Result<Vec<TtdMemoryAccess>, Stop> {
            Ok((0..self.ran.len())
                .map(|index| self.row(index))
                .filter(|row| {
                    row.start.sequence == sequence
                        && (from..to).contains(&row.start.steps)
                        && row.thread_id == 1
                })
                .collect())
        }

        fn decode(&self, ran: &TtdMemoryAccess) -> Result<Rc<Instruction>, Stop> {
            Ok(self.ran[ran.instruction as usize].1.clone())
        }

        fn previous(&self, position: TtdPosition) -> Result<Previous, Stop> {
            if self.stuck {
                return Ok(Previous::Unknown);
            }
            Ok((0..self.ran.len())
                .rev()
                .map(|index| self.row(index))
                .find(|row| row.start < position && row.thread_id == 1)
                .map_or(Previous::Nothing, Previous::Ran))
        }

        fn bytes(&self, position: TtdPosition) -> Result<Option<Vec<u8>>, Stop> {
            let held = self.ran.iter().find(|row| row.0 == position).unwrap().2;
            let part = self.view.offset as usize..(self.view.offset + self.view.width) as usize;
            Ok(held.map(|held| held.to_le_bytes()[part].to_vec()))
        }

        fn search(&self, position: TtdPosition) -> Result<Searched, Stop> {
            if self.refuses {
                return Ok(Searched::Refused);
            }
            let answer = self.answers.iter().find(|(from, _)| *from == position);
            let (_, answer) = answer.unwrap_or_else(|| panic!("TTD was asked from {position}"));
            Ok(match answer {
                None => Searched::Nothing,
                Some(at) => Searched::Changed(
                    self.row(self.ran.iter().position(|row| row.0 == *at).unwrap()),
                ),
            })
        }
    }

    const NOP: &[u8] = &[0x90];
    const SYSCALL: &[u8] = &[0x0f, 0x05];
    /// `mov eax,22h`.
    const EAX_22: &[u8] = &[0xb8, 0x22, 0, 0, 0];

    #[test]
    fn a_write_that_changed_nothing_is_still_the_last_one() {
        // TTD's search answers 5:0 here, the last write that changed `eax`. It is not asked.
        let made = Made::of(InstructionSet::Amd64, "eax")
            .ran(at(5, 0), x64(EAX_22), 0x11)
            .ran(at(5, 1), x64(NOP), 0x22)
            .ran(at(5, 2), x64(EAX_22), 0x22)
            .ran(at(5, 3), x64(NOP), 0x22)
            .ran(at(5, 4), x64(NOP), 0x22);
        assert_eq!(made.hunt(), "eax at 5:2");
    }

    #[test]
    fn a_write_to_other_bytes_of_the_register_is_passed_over() {
        // `mov ah,66h` after `mov al,55h`, asked of each half.
        let halves = |register| {
            Made::of(InstructionSet::Amd64, register)
                .ran(at(5, 0), x64(&[0xb0, 0x55]), 0)
                .ran(at(5, 1), x64(&[0xb4, 0x66]), 0x55)
                .ran(at(5, 2), x64(NOP), 0x6655)
        };
        assert_eq!(halves("al").hunt(), "al at 5:0");
        assert_eq!(halves("ah").hunt(), "ah at 5:1");
        // And a 32-bit write reaches the bytes it cleared.
        let upper = Made::of(InstructionSet::Amd64, "rax")
            .only(4, 4)
            .ran(at(5, 0), x64(EAX_22), 0xffff_0000_0000)
            .ran(at(5, 1), x64(&[0xb0, 0x55]), 0x22)
            .ran(at(5, 2), x64(NOP), 0x55);
        assert_eq!(upper.hunt(), "eax at 5:0");
    }

    #[test]
    fn a_write_to_another_element_of_a_vector_is_passed_over() {
        // `ld1 {v0.16b},[x0]`, `ins v0.s[1],w1` and `ld1 {v0.b}[2],[x0]`, asked of a byte that each
        // left. What the register held is not known, so only the decoder says so.
        let byte = |offset| {
            Made::of(InstructionSet::Arm64, "q0")
                .only(offset, 1)
                .ran(at(5, 0), a64(0x4c40_7000), None)
                .ran(at(5, 1), a64(0x4e0c_1c20), None)
                .ran(at(5, 2), a64(0x0d40_0800), None)
                .ran(at(5, 3), a64(0xd503_201f), None)
                .hunt()
        };
        assert_eq!(byte(3), "v0.16b at 5:0");
        assert_eq!(byte(4), "v0.s[1] at 5:1");
        assert_eq!(byte(2), "v0.b[2] at 5:2");
    }

    /// `eax` written once at the start of a sequence, and then `count` instructions that leave it.
    fn long_ago(count: u64) -> Made {
        let made = Made::of(InstructionSet::Amd64, "eax").ran(at(5, 0), x64(EAX_22), 0x11);
        (1..=count).fold(made, |made, step| made.ran(at(5, step), x64(NOP), 0x22))
    }

    #[test]
    fn ttd_is_asked_only_past_what_was_read_and_never_where_it_cannot_see() {
        // The writer is among the instructions read.
        assert_eq!(long_ago(LOOK).hunt(), "eax at 5:0");
        // It is not here. The queries are of 64, 256 and 1,024 steps, so the oldest one read is
        // that many back, and the step TTD is asked from is the one after it.
        let count = LOOK * 4;
        let oldest = count - (64 + 256 + 1024);
        let made = long_ago(count).answering(at(5, oldest + 1), Some(at(5, 0)));
        assert_eq!(
            made.hunt(),
            "eax at 5:0: found by TTD's search, which passes over a write that changed nothing"
        );
        let made = long_ago(count).answering(at(5, oldest + 1), None);
        assert_eq!(made.hunt(), "nothing");
        // `ldr x1,[x0]` and then `nop`s: what is said of the search is true on ARM64 too.
        let loaded = Made::of(InstructionSet::Arm64, "x1").ran(at(5, 0), a64(0xf940_0001), 0x11);
        let made = (1..=count)
            .fold(loaded, |made, step| {
                made.ran(at(5, step), a64(0xd503_201f), 0x22)
            })
            .answering(at(5, oldest + 1), Some(at(5, 0)));
        assert_eq!(
            made.hunt(),
            "x1 at 5:0: found by TTD's search, which passes over a write that changed nothing"
        );
    }

    #[test]
    fn an_answer_about_other_bytes_sends_the_hunt_further_back() {
        // TTD is asked about `rax` for its upper half, and answers a write to `al`.
        let mut made = Made::of(InstructionSet::Amd64, "rax")
            .only(4, 4)
            .ran(at(5, 0), x64(EAX_22), 0xffff_0000_0000)
            .ran(at(5, 1), x64(&[0xb0, 0x55]), 0x22);
        let count = LOOK * 4;
        for step in 2..=count {
            made = made.ran(at(5, step), x64(NOP), 0x55);
        }
        let made = made.answering(at(5, count - 1344 + 1), Some(at(5, 1)));
        // `mov eax,22h` cleared it, and is then found by reading: there is nothing to say of
        // TTD's search.
        assert_eq!(made.hunt(), "eax at 5:0");
    }

    #[test]
    fn an_answer_that_is_not_earlier_ends_the_hunt() {
        // Measured: from the first step of a sequence, TTD can name a later position. Taken, the
        // hunt would go round for as long as its clock let it.
        for answered in [at(9, 0), at(9, 1)] {
            let made = Made::of(InstructionSet::Amd64, "ecx")
                .ran(at(9, 0), x64(NOP), 7)
                .ran(at(9, 1), x64(NOP), 7);
            let mut made = made.answering(at(9, 1), Some(answered));
            made.stuck = true;
            let said = made.hunt();
            assert!(said.contains("which is not before it"), "{said}");
        }
    }

    #[test]
    fn what_another_thread_wrote_is_not_taken_for_this_ones() {
        // Measured: from the first step of a sequence, TTD can name another thread's write.
        let mut made = Made::of(InstructionSet::Amd64, "eax")
            .ran(at(8, 0), x64(EAX_22), 0x11)
            .ran(at(9, 0), x64(NOP), 0x22)
            .answering(at(9, 0), Some(at(8, 0)));
        made.stuck = true;
        assert_eq!(
            made.hunt(),
            "eax at 8:0: found by TTD's search, which passes over a write that changed nothing"
        );
        made.others.push(at(8, 0));
        let said = made.hunt();
        assert!(said.starts_with("lost: "), "{said}");
        assert!(said.contains("8:0, which another thread ran"), "{said}");
    }

    #[test]
    fn a_register_changed_between_two_sequences_was_changed_by_the_kernel() {
        // `rcx` as it is after the last instruction of one sequence and at the start of the next.
        let across = |last: Instruction, before: u64, after: u64| {
            Made::of(InstructionSet::Amd64, "rbx")
                .ran(at(5, 0), x64(&[0x48, 0x89, 0xc3]), 0)
                .ran(at(5, 1), last, before)
                .ran(at(8, 0), x64(NOP), after)
                .ran(at(8, 1), x64(NOP), after)
        };
        // By the call that was made there.
        assert_eq!(across(x64(SYSCALL), 1, 2).hunt(), "the call at 5:1");
        assert_eq!(across(x64(SYSCALL), 1, 1).hunt(), "rbx at 5:0");
        // By no instruction of the program's, where there was no call. It is not named as one.
        let said = across(x64(NOP), 1, 2).hunt();
        assert!(
            said.starts_with("lost: `rbx` changed after the instruction at 5:1"),
            "{said}"
        );
        assert_eq!(across(x64(NOP), 1, 1).hunt(), "rbx at 5:0");
    }

    #[test]
    fn a_system_calls_result_is_the_calls_whatever_it_was_before() {
        let called = |register, before: u64, after: u64| {
            Made::of(InstructionSet::Amd64, register)
                .ran(at(5, 0), x64(EAX_22), 0)
                .ran(at(6, 0), x64(SYSCALL), before)
                .ran(at(7, 0), x64(NOP), after)
        };
        assert_eq!(called("rax", 0x22, 0).hunt(), "the call at 6:0");
        // Success is 0, and so was the service's number.
        assert_eq!(called("rax", 0, 0).hunt(), "the call at 6:0");
        // The processor itself leaves the return address in `rcx`, which the decoder lists.
        assert_eq!(called("rcx", 1, 2).hunt(), "rcx at 6:0");
        let far = [0xea, 0x78, 0x56, 0x34, 0x12, 0x33, 0];
        let wow = Made::of(InstructionSet::X86, "eax")
            .ran(at(6, 0), x86(&far), 0x55)
            .ran(at(7, 0), x86(NOP), 0x55);
        assert_eq!(wow.hunt(), "the call at 6:0");
    }

    #[test]
    fn a_register_that_cannot_be_read_is_not_followed_past_a_call() {
        // `vmovdqu ymm3,[rcx]`, then a call the kernel may have changed `ymm3` in.
        let load = [0xc5, 0xfe, 0x6f, 0x19];
        let across = |last: &[u8]| {
            let mut made = Made::of(InstructionSet::Amd64, "ymm3")
                .ran(at(5, 0), x64(&load), None)
                .ran(at(5, 1), x64(last), None)
                .ran(at(8, 0), x64(NOP), None);
            made.refuses = true;
            made.hunt()
        };
        assert_eq!(across(NOP), "ymm3 at 5:0");
        let said = across(SYSCALL);
        assert!(
            said.starts_with("lost at 5:1: the kernel may have changed `ymm3`"),
            "{said}"
        );
    }

    #[test]
    fn a_register_ttd_does_not_search_says_how_far_it_was_looked_for() {
        let mut made = Made::of(InstructionSet::Amd64, "ymm3");
        for step in 0..=LOOK * 4 {
            made = made.ran(at(5, step), x64(NOP), None);
        }
        made.refuses = true;
        assert_eq!(
            made.hunt(),
            "lost: TTD's search does not cover `ymm3`, and none of the 1344 instructions this \
             thread ran before 5:1000 wrote it"
        );
    }

    #[test]
    fn a_change_that_no_listed_write_made_is_not_put_on_an_older_one() {
        // `mov eax,22h` left 22h. Something the decoder lists nowhere made it 33h.
        let made = Made::of(InstructionSet::Amd64, "eax")
            .ran(at(5, 0), x64(EAX_22), 0x11)
            .ran(at(5, 1), x64(NOP), 0x22)
            .ran(at(5, 2), x64(NOP), 0x33);
        let said = made.hunt();
        assert!(
            said.starts_with("lost: `eax` changed between 5:1 and 5:2"),
            "{said}"
        );
        // The same where the writer is the last of its sequence.
        let made = Made::of(InstructionSet::Amd64, "eax")
            .ran(at(5, 0), x64(EAX_22), 0x11)
            .ran(at(8, 0), x64(NOP), 0x22)
            .ran(at(8, 1), x64(NOP), 0x33);
        let said = made.hunt();
        assert!(
            said.starts_with("lost: `eax` changed between 8:0 and 8:1"),
            "{said}"
        );
    }

    #[test]
    fn a_threads_first_instruction_has_nothing_before_it() {
        let made = Made::of(InstructionSet::Amd64, "rcx").ran(at(0x74, 0), x64(NOP), 9);
        assert_eq!(made.hunt(), "nothing");
    }

    #[test]
    fn going_back_over_a_system_call_counts_for_more_than_an_instruction() {
        // `mov rbx,rax`, and then two hundred times round a loop of one instruction and one call.
        // Each time counts for 65, so TTD is asked after sixteen of them — where reading back to
        // the start would find the same writer, some two hundred steps back of the replay later.
        let mut made =
            Made::of(InstructionSet::Amd64, "rbx").ran(at(0, 0), x64(&[0x48, 0x89, 0xc3]), 0);
        for call in 1..=200 {
            made = made
                .ran(at(call, 0), x64(NOP), 7)
                .ran(at(call, 1), x64(SYSCALL), 7);
        }
        let made = made
            .ran(at(201, 0), x64(NOP), 7)
            .answering(at(201 - 16, 1), Some(at(0, 0)));
        let said = made.hunt();
        assert!(
            said.starts_with("rbx at 0:0: found by TTD's search"),
            "{said}"
        );
    }

    #[test]
    fn a_vector_instruction_that_was_not_decoded_is_passed_over_only_for_another_register() {
        // `ldr q16,[x0]`, `movi v16.16b,#0`, and `mov w8,w9` where the walk starts. The decoder
        // does not take the second apart, and it is what cleared `v16`.
        let (load, clear) = (0x3dc0_0010, 0x4f00_e410);
        assert!(undecoded(&a64(clear)));
        let cleared = |register, load| {
            let mut made = Made::of(InstructionSet::Arm64, register)
                .ran(at(5, 0), a64(load), None)
                .ran(at(5, 1), a64(clear), None)
                .ran(at(5, 2), a64(0x2a09_03e8), None);
            made.refuses = true;
            made.hunt()
        };
        let said = cleared("q16", load);
        assert_eq!(
            said,
            "lost at 5:1: this instruction was not decoded, and may be what wrote `q16`"
        );
        // The same load of `q17`, which that instruction does not name.
        assert_eq!(cleared("q17", load + 1), "q17 at 5:0");
        // And it does not reach a general register, whose bytes need not be readable to say so.
        assert_eq!(cleared("x1", 0xf940_0001), "x1 at 5:0");

        // Where the register can be read, zeros over zeros are still that instruction's.
        let over = |before: u64, after: u64| {
            Made::of(InstructionSet::Arm64, "d16")
                .ran(at(5, 0), a64(load), 1)
                .ran(at(5, 1), a64(clear), before)
                .ran(at(5, 2), a64(0x2a09_03e8), after)
                .hunt()
        };
        for before in [0, 7] {
            let said = over(before, 0);
            assert!(
                said.starts_with("lost at 5:1: this instruction was not decoded"),
                "{said}"
            );
        }
    }

    #[test]
    fn an_unknown_instruction_that_left_a_register_it_does_not_name_is_passed_over() {
        // Nothing says what these write, so what the register held on either side of them does.
        // `06` is no x64 instruction, and `04000000h` is in SVE's part of A64.
        let eax = |before: u64, after: u64| {
            Made::of(InstructionSet::Amd64, "eax")
                .ran(at(5, 0), x64(EAX_22), 0x11)
                .ran(at(5, 1), x64(&[0x06]), before)
                .ran(at(5, 2), x64(NOP), after)
                .hunt()
        };
        let x1 = |before: u64, after: u64| {
            Made::of(InstructionSet::Arm64, "x1")
                .ran(at(5, 0), a64(0xf940_0001), 0x11)
                .ran(at(5, 1), a64(0x0400_0000), before)
                .ran(at(5, 2), a64(0x2a09_03e8), after)
                .hunt()
        };
        // `vmovdqu ymm3,[rcx]`: a vector register is no different on x64.
        let ymm3 = |before: u64, after: u64| {
            Made::of(InstructionSet::Amd64, "ymm3")
                .only(0, 8)
                .ran(at(5, 0), x64(&[0xc5, 0xfe, 0x6f, 0x19]), 0x11)
                .ran(at(5, 1), x64(&[0x06]), before)
                .ran(at(5, 2), x64(NOP), after)
                .hunt()
        };
        assert!(undecoded(&x64(&[0x06])) && undecoded(&a64(0x0400_0000)));
        assert_eq!(eax(0x22, 0x22), "eax at 5:0");
        assert_eq!(x1(0x22, 0x22), "x1 at 5:0");
        assert_eq!(ymm3(0x22, 0x22), "ymm3 at 5:0");
        for said in [eax(0x22, 0x33), x1(0x22, 0x33), ymm3(0x22, 0x33)] {
            assert!(
                said.starts_with("lost at 5:1: this instruction was not decoded"),
                "{said}"
            );
        }
    }

    #[test]
    fn a_register_is_searched_for_under_the_names_that_find_its_bytes() {
        let names = |set, name: &str| {
            let (full, view) = resolve_register(set, name).unwrap();
            searched_names(set, &full, view.offset, view.width)
        };
        // Measured on ARM64: `x8` does not see a write to `w8`, so both are asked for either.
        assert_eq!(names(InstructionSet::Arm64, "w8"), ["x8", "w8"]);
        // On x64 a name sees any write to its bytes, so the narrowest that covers them is enough.
        let x64 = InstructionSet::Amd64;
        assert_eq!(names(x64, "al"), ["al"]);
        assert_eq!(names(x64, "ah"), ["ah"]);
        assert_eq!(names(x64, "ax"), ["ax"]);
        assert_eq!(searched_names(x64, "rax", 1, 2), ["eax"]);
        assert_eq!(searched_names(x64, "rax", 4, 1), ["rax"]);
        // Of a vector register it watches the low eight bytes, by the SSE name.
        assert_eq!(searched_names(x64, "zmm3", 0, 8), ["xmm3"]);
        assert!(searched_names(x64, "zmm3", 8, 1).is_empty());
        assert!(names(x64, "xmm3").is_empty());
    }

    /// Memory as a replay shows it: the positions there are, and the bytes at 1000h from each of
    /// some of them on. And what TTD says of the writes to it: where each was. Those of `failed`
    /// were not made.
    struct Told {
        there: Vec<TtdPosition>,
        held: Vec<(TtdPosition, &'static [u8])>,
        stands: std::cell::Cell<TtdPosition>,
        /// It came where it stands by asking for a step its sequence does not have, from in it.
        astray: std::cell::Cell<bool>,
        written: Vec<TtdPosition>,
        failed: Vec<TtdPosition>,
    }

    fn wrote(position: TtdPosition) -> Wrote {
        let covering = Read {
            address: 0x1000,
            size: 1,
        };
        Wrote { position, covering }
    }

    impl Memory for Told {
        fn search(&self, _: u64, _: u64) -> Result<Option<Wrote>, Stop> {
            let last = self.written.iter().rfind(|at| **at < self.stands.get());
            Ok(last.copied().map(wrote))
        }

        fn made(&self, position: TtdPosition) -> Result<bool, Stop> {
            Ok(!self.failed.contains(&position))
        }

        fn arrive(&self, position: TtdPosition) -> Result<TtdPosition, Stop> {
            let next = self.there.iter().find(|there| **there >= position);
            let next = *next.expect("a seek past the end");
            let from = self.stands.replace(next);
            let missed = next != position && from.sequence == position.sequence;
            let stayed = next == from && self.astray.get();
            self.astray.set(missed || stayed);
            Ok(next)
        }

        fn read(&self, address: u64, size: usize) -> Option<Vec<u8>> {
            assert!(!self.astray.get(), "shown as it was at another time");
            let from = address as usize - 0x1000;
            let shown = self
                .held
                .iter()
                .rfind(|(from, _)| *from <= self.stands.get());
            shown.map(|(_, bytes)| bytes[from..from + size].to_vec())
        }
    }

    /// What is said of all the bytes at 1000h at C:4, the last recorded write to them being at 5:3.
    fn supplied(held: &[(TtdPosition, &'static [u8])]) -> Option<Traced> {
        supplied_on(InstructionSet::Amd64, held)
    }

    fn supplied_on(set: InstructionSet, held: &[(TtdPosition, &'static [u8])]) -> Option<Traced> {
        supplied_since(set, held, at(5, 3))
    }

    /// The same, with that write at `wrote`, where the replay is left by what looks at it.
    fn supplied_since(
        set: InstructionSet,
        held: &[(TtdPosition, &'static [u8])],
        wrote: TtdPosition,
    ) -> Option<Traced> {
        let told = Told {
            // Nothing ran in sequences 7 and 8, so a seek there goes on to 9.
            there: [
                (5, 3),
                (5, 4),
                (6, 0),
                (9, 0),
                (0xa, 0),
                (0xb, 0),
                (0xc, 0),
                (0xc, 4),
            ]
            .map(|(sequence, steps)| at(sequence, steps))
            .to_vec(),
            held: held.to_vec(),
            stands: wrote.into(),
            astray: false.into(),
            written: Vec::new(),
            failed: Vec::new(),
        };
        let now = held.last().unwrap().1;
        unrecorded_write(&told, set, 0x1000, now, wrote, at(0xc, 4)).unwrap()
    }

    #[test]
    fn a_store_that_failed_is_not_what_wrote_the_bytes() {
        let written = [at(2, 9), at(0x31, 7), at(0x31, 8)];
        // What wrote the bytes a read at 40:0 got.
        let last = |failed: &[TtdPosition]| {
            let told = Told {
                there: written.to_vec(),
                held: Vec::new(),
                stands: at(0x40, 0).into(),
                astray: false.into(),
                written: written.to_vec(),
                failed: failed.to_vec(),
            };
            let found = last_write(&told, 0x1000, 1).unwrap();
            found.map(|wrote| wrote.position)
        };
        assert_eq!(last(&[]), Some(at(0x31, 8)));
        assert_eq!(last(&[at(0x31, 8)]), Some(at(0x31, 7)));
        assert_eq!(last(&written[1..]), Some(at(2, 9)));
        assert_eq!(last(&written), None);
        // An older one that failed is no matter.
        assert_eq!(last(&[at(0x31, 7)]), Some(at(0x31, 8)));
    }

    #[test]
    fn only_an_exclusive_store_that_keeps_its_status_says_whether_it_stored() {
        // `stxr w8,x1,[x0]` and `stlxp w8,w1,w2,[x0]`.
        for word in [0xc808_7c01, 0x8828_8801] {
            assert_eq!(
                exclusive_status(&a64(word)).as_deref(),
                Some("x8"),
                "{word:08x}"
            );
        }
        // `stxr wzr,x1,[x0]`, `ldxr x1,[x0]`, `stlr x1,[x0]`, `cas x8,x2,[x0]` and `str x8,[x0]`.
        for word in [
            0xc81f_7c01,
            0xc85f_7c01,
            0xc89f_fc01,
            0xc8a8_7c02,
            0xf900_0008,
        ] {
            assert_eq!(exclusive_status(&a64(word)), None, "{word:08x}");
        }
    }

    #[test]
    fn bytes_the_last_recorded_write_did_not_leave_are_not_traced_to_it() {
        // A buffer cleared to 11h at 5:3 and filled by a call's `MZ`.
        let filled = supplied(&[(at(5, 4), b"\x11\x11"), (at(0xa, 0), b"MZ")]).unwrap();
        assert_eq!(filled.hop.how, How::UnrecordedWrite);
        assert_eq!(filled.value, Some(0x5a4d));
        assert!(
            filled.writer.is_none() && filled.hop.inputs.is_empty() && filled.hop.rest.is_empty()
        );
        let note = filled.hop.note.unwrap();
        assert!(note.contains("at 5:3, left other bytes"), "{note}");
        assert!(note.contains("shows these at A:0 and not at 9:0"), "{note}");
        // The write left what is there now, so it is what wrote it.
        assert!(supplied(&[(at(5, 4), b"\x11\x11")]).is_none());
        // The same bytes can come, go and come back at B:0. The two positions are of one of those
        // times: here the last, and then the first.
        let twice = |came, went| {
            let held = [
                (at(5, 4), &b"\x11\x11"[..]),
                (came, b"MZ"),
                (went, b"\0\0"),
                (at(0xb, 0), b"MZ"),
            ];
            supplied(&held).unwrap().hop.note.unwrap()
        };
        let note = twice(at(6, 0), at(9, 0));
        assert!(note.contains("these at B:0 and not at A:0"), "{note}");
        let note = twice(at(9, 0), at(0xa, 0));
        assert!(note.contains("these at 9:0 and not at 6:0"), "{note}");
    }

    #[test]
    fn what_a_write_left_is_read_from_where_the_replay_shows_it() {
        // The write at 5:4 ended its sequence, so the step after it comes to 6:0. Asked for from
        // the write, the replay can show what was there at another time.
        let held = [(at(6, 0), &b""[..]), (at(0xa, 0), b"M")];
        let filled = supplied_since(InstructionSet::Arm64, &held, at(5, 4)).unwrap();
        let note = filled.hop.note.unwrap();
        assert!(note.contains("at 5:4, left other bytes"), "{note}");
        assert!(note.contains("shows these at A:0 and not at 9:0"), "{note}");
    }

    #[test]
    fn an_unrecorded_write_names_the_stores_ttd_leaves_out_on_that_processor() {
        for (set, named, not) in [
            (InstructionSet::Amd64, "`maskmovdqu`", "`dc zva`"),
            (InstructionSet::Arm64, "`dc zva`", "`maskmovdqu`"),
        ] {
            let held = [(at(5, 4), &b"\x11"[..]), (at(0xa, 0), b"M")];
            let note = supplied_on(set, &held).unwrap().hop.note.unwrap();
            assert!(note.contains(named) && !note.contains(not), "{note}");
        }
    }

    #[test]
    fn only_the_bytes_that_changed_are_put_down_to_an_unrecorded_write() {
        let part = supplied(&[(at(5, 4), b"abcdef"), (at(0xb, 0), b"abXdYf")]).unwrap();
        assert_eq!(part.value, Some(u64::from_le_bytes(*b"XdY\0\0\0\0\0")));
        // The others are still that write's, or an older one's.
        let memory = |address, size| Loc::Memory { address, size };
        assert_eq!(part.hop.rest, [memory(0x1000, 2), memory(0x1005, 1)]);
        let note = part.hop.note.unwrap();
        assert!(
            note.contains("left others in the 3 byte(s) at 0x0000000000001002"),
            "{note}"
        );
        assert!(note.contains("shows these at B:0 and not at A:0"), "{note}");
    }

    #[test]
    fn where_bytes_first_show_is_found_wherever_seeks_arrive() {
        // Shown from the sequence after the write, from one a missed seek passed over, and from
        // the last.
        for (from, note) in [
            (at(6, 0), "shows these at 6:0 and not at 5:4"),
            (at(9, 0), "shows these at 9:0 and not at 6:0"),
            (at(0xc, 0), "shows these at C:0 and not at B:0"),
            (at(0xc, 4), "shows these at C:4 and not at C:0"),
        ] {
            let found = supplied(&[(at(5, 4), b"\x11"), (from, b"M")]).unwrap();
            let said = found.hop.note.unwrap();
            assert!(said.contains(note), "{said}");
        }
    }

    #[test]
    fn an_instruction_is_the_one_that_ran_only_if_its_bytes_are() {
        let recorded = |code: &[u8]| {
            let mut value = [0; 8];
            let most = code.len().min(8);
            value[..most].copy_from_slice(&code[..most]);
            let mut row = Made::of(InstructionSet::Amd64, "rax")
                .ran(at(5, 0), x64(NOP), None)
                .row(0);
            (row.size, row.value) = (code.len() as u64, u64::from_le_bytes(value));
            row
        };
        let amd64 = InstructionSet::Amd64;
        assert!(is_what_ran(amd64, &x64(EAX_22), &recorded(EAX_22)));
        // A byte of it patched since, and an instruction that begins with the same one.
        assert!(!is_what_ran(
            amd64,
            &x64(EAX_22),
            &recorded(&[0xb8, 0x23, 0, 0, 0])
        ));
        assert!(!is_what_ran(amd64, &x64(NOP), &recorded(&[0x90, 0x90])));
        // Past the eighth byte TTD keeps nothing, and here that is where the register is named:
        // eight prefixes, then `mov cx,1234h` or `mov ax,1234h`.
        let long = [
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0xb9, 0x34, 0x12,
        ];
        let mut since = long;
        since[8] = 0xb8;
        assert_eq!(x64(&since).writes[0].name, "ax");
        assert!(!is_what_ran(amd64, &x64(&since), &recorded(&long)));
        let word = 0xf940_0001u32;
        let arm = InstructionSet::Arm64;
        assert!(is_what_ran(arm, &a64(word), &recorded(&word.to_le_bytes())));
        assert!(!is_what_ran(
            arm,
            &a64(word + 1),
            &recorded(&word.to_le_bytes())
        ));
    }

    #[test]
    fn a_write_goes_to_the_stream_whose_handle_it_used() {
        use structured::ConsoleStream as Stream;
        let standard = [0x84, 0x88, 0x8c];
        assert_eq!(classify_handle(0x88, standard, 8), Stream::Stdout);
        assert_eq!(classify_handle(0x8c, standard, 8), Stream::Stderr);
        assert_eq!(classify_handle(0xe0, standard, 8), Stream::Other);
        assert_eq!(
            classify_handle(0x88, [0x84, 0x88, 0x88], 8),
            Stream::StdoutAndStderr
        );
        // A null standard handle names no stream, so a write to handle 0 is not "stdin".
        assert_eq!(classify_handle(0, [0, 0x88, 0x8c], 8), Stream::Other);
        // At 32 bits only the low half is the handle.
        assert_eq!(
            classify_handle(0xdead_0000_0000_0088, standard, 4),
            Stream::Stdout
        );
    }

    #[test]
    fn a_next_read_is_the_threads_own_unless_another_thread_wrote_first() {
        let access = |kind, thread, sequence| TtdMemoryAccess {
            kind,
            address: 0x1000,
            size: 8,
            value: sequence,
            instruction: 0,
            thread_id: thread,
            unique_thread_id: thread,
            start: TtdPosition { sequence, steps: 0 },
            end: TtdPosition { sequence, steps: 1 },
        };
        let read = |thread, sequence| access(TtdAccessKind::Read, thread, sequence);
        let write = |thread, sequence| access(TtdAccessKind::Write, thread, sequence);
        let found = |accesses: Vec<TtdMemoryAccess>| {
            settling(accesses, 1).map(|access| (access.unique_thread_id, access.start.sequence))
        };
        assert_eq!(
            found(vec![read(2, 5), read(1, 6)]),
            Some((1, 6)),
            "another thread's read changes nothing"
        );
        assert_eq!(
            found(vec![write(2, 5), read(1, 6)]),
            Some((2, 5)),
            "what the thread then reads is that write"
        );
        assert_eq!(found(vec![write(1, 5), read(1, 6)]), Some((1, 5)));
        assert_eq!(found(vec![read(2, 5)]), None);
    }

    #[test]
    fn a_next_read_counts_only_where_it_read_the_whole_output() {
        let access = |kind, address, size, value| TtdMemoryAccess {
            kind,
            address,
            size,
            value,
            instruction: 0,
            thread_id: 1,
            unique_thread_id: 1,
            start: TtdPosition {
                sequence: 1,
                steps: 0,
            },
            end: TtdPosition {
                sequence: 1,
                steps: 1,
            },
        };
        let read = |address, size, value| access(TtdAccessKind::Read, address, size, value);
        assert_eq!(read_value(&read(0x100, 8, 0xd8), 0x100, 8), Some(0xd8));
        assert_eq!(
            read_value(&read(0x100, 8, 0x1122_3344_5566_7788), 0x104, 4),
            Some(0x1122_3344),
            "the upper half of a wider read"
        );
        assert_eq!(
            read_value(&read(0x104, 4, 0xd8), 0x100, 8),
            None,
            "its upper half"
        );
        assert_eq!(
            read_value(&read(0x100, 4, 0xd8), 0x100, 8),
            None,
            "its lower half"
        );
        assert_eq!(
            read_value(&access(TtdAccessKind::Write, 0x100, 8, 0xd8), 0x100, 8),
            None,
            "written over before it was read"
        );
    }

    #[test]
    fn a_next_read_is_bounded_by_the_threads_next_system_call_as_far_as_they_were_listed() {
        let at = |sequence: u64, steps: u64| TtdPosition { sequence, steps };
        let call = |start: TtdPosition, thread: u32| TtdCall {
            function: "ntdll!NtClose".into(),
            function_address: 0,
            return_address: 0,
            return_value: Some(0),
            return_unread: false,
            parameters: vec![],
            thread_id: thread,
            unique_thread_id: thread,
            start,
            end: Some(start),
        };
        let listing = |records: Vec<TtdCall>, total: u64, complete: bool| TtdListing {
            total,
            complete,
            cut_short: None,
            records,
        };
        let calls = vec![call(at(3, 0), 1), call(at(4, 0), 2), call(at(9, 0), 1)];

        let all = SystemCalls::from_listing(&listing(calls.clone(), 3, true));
        assert_eq!(all.next(1, at(2, 1)), Some(Some(at(3, 0))));
        assert_eq!(
            all.next(1, at(3, 1)),
            Some(Some(at(9, 0))),
            "not thread 2's"
        );
        assert_eq!(all.next(1, at(9, 1)), Some(None), "none after: unbounded");
        assert_eq!(all.next(2, at(4, 1)), Some(None));

        // Cut by the limit: the listing speaks for the calls it reached and no further.
        let cut = SystemCalls::from_listing(&listing(calls.clone(), 7, true));
        assert_eq!(cut.next(1, at(3, 1)), Some(Some(at(9, 0))));
        assert_eq!(
            cut.next(1, at(9, 1)),
            None,
            "past what was listed: not known"
        );
        assert_eq!(cut.next(2, at(4, 1)), None);
        let stopped = SystemCalls::from_listing(&listing(calls.clone(), 3, false));
        assert_eq!(stopped.next(2, at(4, 1)), None, "a query cut short");

        // ntdll's own helpers match `ntdll!Nt*` and are not system calls.
        let helper = TtdCall {
            function: "ntdll!NtdllpFreeStringRoutine".into(),
            ..call(at(2, 5), 1)
        };
        let with_helper = vec![calls[0].clone(), helper, calls[2].clone()];
        let with_helper = SystemCalls::from_listing(&listing(with_helper, 3, true));
        assert_eq!(with_helper.next(1, at(2, 1)), Some(Some(at(3, 0))));
        assert!(names_a_system_call("ntdll!NtOpenKey") && names_a_system_call("NtClose"));
        assert!(!names_a_system_call("ntdll!NtdllpAllocateStringRoutine"));
        assert!(!names_a_system_call("NTDLL!NTDLLDEFWINDOWPROC_W"));

        // Listed out of order, a thread's next call is still the earliest after the return.
        let shuffled = vec![calls[2].clone(), calls[1].clone(), calls[0].clone()];
        let shuffled = SystemCalls::from_listing(&listing(shuffled, 3, true));
        assert_eq!(shuffled.next(1, at(2, 1)), Some(Some(at(3, 0))));

        // A call's bound is its own thread's next system call after it returned.
        let returned = |start: TtdPosition, end: TtdPosition, thread: u32, unique: u32| TtdCall {
            thread_id: thread,
            unique_thread_id: unique,
            end: Some(end),
            ..call(start, unique)
        };
        let until = |call: &TtdCall| SystemCalls::read_until(Some(&all), call);
        assert_eq!(
            until(&returned(at(1, 0), at(3, 1), 9, 1)),
            Some(Some(at(9, 0))),
            "from its return"
        );
        assert_eq!(
            until(&returned(at(1, 0), at(2, 1), 2, 1)),
            Some(Some(at(3, 0))),
            "by its unique id"
        );
        assert_eq!(
            SystemCalls::read_until(None, &returned(at(1, 0), at(2, 1), 1, 1)),
            None
        );
        let running = TtdCall {
            end: None,
            ..call(at(1, 0), 1)
        };
        assert_eq!(until(&running), None, "it has not returned");
    }

    #[test]
    fn the_windows_a_next_read_is_looked_for_in_stop_at_the_bound() {
        let at = |sequence: u64, steps: u64| TtdPosition { sequence, steps };
        assert_eq!(
            next_read_windows(at(0x10, 1), None),
            [
                (at(0x10, 1), at(0x11, 0)),
                (at(0x11, 0), at(0x20, 0)),
                (at(0x20, 0), at(0x110, 0))
            ]
        );
        assert_eq!(
            next_read_windows(at(0x10, 1), Some(at(0x14, 0))),
            [(at(0x10, 1), at(0x11, 0)), (at(0x11, 0), at(0x14, 0))]
        );
        assert_eq!(
            next_read_windows(at(0x10, 1), Some(at(0x10, 9))),
            [(at(0x10, 1), at(0x10, 9))],
            "a system call in the return's own sequence"
        );
        assert!(next_read_windows(at(0x10, 1), Some(at(0x10, 1))).is_empty());
    }

    /// A break while `work` runs can leave it with less than is there and no sign of it, so what it
    /// gave is dropped. And no work is begun once there is a reason to stop.
    #[test]
    fn what_was_read_while_a_halt_came_is_dropped() {
        let (halted, done) = (std::cell::Cell::new(None), std::cell::Cell::new(0));
        let halt = || halted.get();
        let work = |meanwhile: Option<WalkHalt>| {
            unless_halted(&halt, || {
                done.set(done.get() + 1);
                halted.set(meanwhile);
                done.get()
            })
        };
        assert_eq!(work(None), Ok(1));
        assert_eq!(
            work(Some(WalkHalt::Interrupted)),
            Err(WalkHalt::Interrupted)
        );
        assert_eq!(work(None), Err(WalkHalt::Interrupted));
        assert_eq!(done.get(), 2, "the third was not begun");
    }

    #[test]
    fn a_listing_says_how_many_it_shows_of_what_it_found() {
        assert_eq!(listing_line(7, 7, true, None), "7 found.");
        assert_eq!(
            listing_line(2, 7, true, None),
            "2 of 7 shown; raise `limit` to see more."
        );
        assert_eq!(
            listing_line(2, 7, false, Some(WalkHalt::Deadline)),
            "At least 7 found, 2 shown: the query ran out of time before it finished."
        );
    }

    #[test]
    fn a_write_nested_in_another_on_its_thread_is_read_once() {
        let call = |start: u64, end: Option<u64>, thread: u32| TtdCall {
            function: "kernelbase!WriteFile".into(),
            function_address: 0,
            return_address: 0,
            return_value: end.map(|_| 1),
            return_unread: false,
            parameters: vec![Some(0x88), Some(0x1000), Some(4)],
            thread_id: thread,
            unique_thread_id: thread,
            start: TtdPosition {
                sequence: 1,
                steps: start,
            },
            end: end.map(|steps| TtdPosition { sequence: 1, steps }),
        };
        // Each kept call's thread and start, and its end when it returned.
        let kept = |calls: Vec<TtdCall>| -> Vec<(u32, u64, Option<u64>)> {
            outermost(calls)
                .iter()
                .map(|call| {
                    assert_eq!(call.end.is_some(), call.return_value.is_some());
                    let end = call.end.map(|end| end.steps);
                    (call.unique_thread_id, call.start.steps, end)
                })
                .collect()
        };
        let jumped_to = TtdCall {
            function_address: 0x1000,
            ..call(90, Some(100), 1)
        };
        let nested = vec![
            call(0, Some(100), 1),
            call(10, Some(20), 1),
            call(10, Some(20), 2),
            call(30, None, 1),
            jumped_to,
        ];
        assert_eq!(kept(nested), [(1, 0, Some(100)), (2, 10, Some(20))]);

        // An exception left the calls at 0, 30 and 50, and the thread went on. The place of the
        // last two called again at 70, and TTD gives all three the return of that call.
        let left = vec![
            call(0, None, 1),
            call(10, Some(20), 1),
            call(30, Some(80), 1),
            call(40, Some(45), 1),
            call(50, Some(80), 1),
            call(60, Some(80), 2),
            call(70, Some(80), 1),
        ];
        assert_eq!(
            kept(left),
            [
                (1, 0, None),
                (1, 10, Some(20)),
                (1, 30, None),
                (1, 40, Some(45)),
                (1, 50, None),
                (2, 60, Some(80)),
                (1, 70, Some(80)),
            ]
        );
    }

    #[test]
    fn a_listed_call_says_which_of_its_values_are_missing() {
        let call = |parameters: &[Option<u64>], end: Option<&str>| structured::TtdCallRecord {
            function: "app!f".into(),
            function_address: addr(0x1000),
            return_address: addr(0x2000),
            caller: None,
            return_value: None,
            return_unread: false,
            parameters: parameters.iter().map(|word| word.map(addr)).collect(),
            arguments: None,
            returned: None,
            thread_id: 1,
            unique_thread_id: 1,
            start: "10:0".into(),
            end: end.map(Into::into),
        };
        let said = |calls: Vec<structured::TtdCallRecord>| {
            render_calls(&structured::TtdCallList {
                patterns: vec!["app!f".into()],
                total: calls.len() as u64,
                calls,
                complete: true,
                halted: None,
                decode: None,
            })
        };

        // Nothing missing: a function that returns nothing is not one whose value is.
        let whole = said(vec![call(&[Some(5)], Some("11:0"))]);
        assert!(whole.contains("app!f(0x0000000000000005)\n"), "{whole}");
        assert!(
            !whole.contains('?') && !whole.contains("No return"),
            "{whole}"
        );

        let beside = said(vec![call(&[Some(5), None], Some("11:0"))]);
        assert!(
            beside.contains("app!f(0x0000000000000005, ?)\n"),
            "{beside}"
        );
        assert!(beside.contains("`?` is a value TTD"), "{beside}");
        let unread = said(vec![structured::TtdCallRecord {
            return_unread: true,
            ..call(&[], Some("11:0"))
        }]);
        assert!(unread.contains("app!f() -> ?\n"), "{unread}");
        assert!(unread.contains("`?` is a value TTD"), "{unread}");

        let running = said(vec![call(&[], None), call(&[], Some("11:0"))]);
        assert!(running.contains("10:0 .. not found"), "{running}");
        assert!(
            running.contains("No return was found for 1 of them"),
            "{running}"
        );

        // A client reads the same three in the fields: a missing argument keeps its place.
        let row = serde_json::to_value(call(&[Some(5), None], None)).expect("a record is JSON");
        assert_eq!(
            row["parameters"],
            serde_json::json!(["0x0000000000000005", null])
        );
        for absent in ["end", "return_value", "return_unread"] {
            assert!(row.get(absent).is_none(), "{absent}: {row}");
        }
    }

    #[test]
    fn a_write_that_did_not_succeed_is_listed_and_not_joined() {
        let write = |text: &str, succeeded| structured::ConsoleWrite {
            position: "1:0".into(),
            thread_id: 1,
            stream: structured::ConsoleStream::Stdout,
            handle: addr(0x88),
            function: "kernelbase!WriteFile".into(),
            length: text.len() as u64,
            text: text.into(),
            truncated: false,
            succeeded,
            unreadable: None,
        };
        let report = structured::ConsoleTranscript {
            source: Vec::new(),
            writes: vec![
                write("printed\n", Some(true)),
                write("refused\n", Some(false)),
                write("pending\n", None),
            ],
            calls: 3,
            other_handles: 0,
            complete: true,
            halted: None,
            replay: structured::ReplayLanding {
                rewound: true,
                position: Some("1:0".into()),
                started_at: None,
            },
        };
        let text = render_console(&report);
        assert!(text.contains("\"refused\\n\" (the call failed)"), "{text}");
        assert!(
            text.contains("\"pending\\n\" (the call never returned)"),
            "{text}"
        );
        let joined = text
            .split("--- stdout ---\n")
            .nth(1)
            .expect("a stdout section");
        assert!(joined.starts_with("printed\nThe replay"), "{text}");
    }

    #[test]
    fn a_failure_says_where_it_left_a_replay_it_could_not_put_back() {
        let at = |steps| TtdPosition { sequence: 2, steps };
        let stranded = excursion_failed(
            DbgEngError::NotAReplay,
            ReplayLanding::NotRewound {
                from: Some(at(1)),
                left_at: Some(at(9)),
            },
        );
        assert!(
            stranded
                .message
                .ends_with("could not be put back where it was; it is at 2:9."),
            "{}",
            stranded.message
        );
        let home = excursion_failed(
            DbgEngError::NotAReplay,
            ReplayLanding::Rewound { to: at(1) },
        );
        assert_eq!(home.message, ttd_failed(DbgEngError::NotAReplay).message);
    }

    #[test]
    fn console_text_is_read_as_the_call_wrote_it() {
        assert_eq!(decode_text(b"hi\n", false), "hi\n");
        assert_eq!(decode_text(&[0x68, 0, 0x69, 0], true), "hi");
        assert_eq!(decode_text(&[0xff, b'a'], false), "\u{fffd}a");
    }
}
