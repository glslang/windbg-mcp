//! A trace's handle table and memory map at a position, rebuilt from the system calls it recorded
//! (`FOLLOWUPS.md` item 144): what `handles` and `virtual_memory` answer on a trace.
//!
//! A recording holds neither. DbgEng's `QueryVirtual` fails on one with `0x8000FFFF`, and a
//! handle's basic data with the same, measured 2026-12-14, while every call that built both is
//! recorded. So each call to the `ntdll` stubs in [`TRACKED`] — the ones that open, duplicate and
//! close handles, and allocate, protect, free, map and unmap memory — is read once: its arguments
//! where the call starts, what it wrote back where it returns. The calls that had returned by a
//! position are applied in the order they returned.
//!
//! **The stubs are the source, and that is the limit.** A handle that existed before the recording
//! began is not seen, and neither is one that a call outside [`TRACKED`], a direct system call or
//! another process — duplicating a handle in, allocating memory remotely — created. Measured on
//! the analysis fixture, TTD starts recording after process start-up: the modules it imports are
//! already mapped, and the current directory's handle and the standard handles already open. Closing a handle the fold
//! never saw opened is counted as `unmatched`, not shown. Memory is the same, except that images
//! come from the recording's module events, so an image is a region whoever mapped it. A thread's
//! stack is reserved by the kernel, and is seen only where the program commits more of it.
//!
//! **What a call wrote back is read at its return, and where that cannot say, where the program
//! next read it.** TTD records only the program's own reads, so a value the kernel wrote is in the
//! recording from the program's first read of it (`crate::ttd_args`), and whether the replay
//! shows it already at the return depends on the recording. Measured on the analysis fixture: on
//! its own, every handle and base read at the return is the one the program goes on to pass —
//! `NtCreateFile` returned `0xcc` before `NtWriteFile` and `NtReadFile` were passed `0xcc`. Recorded
//! beside two other recordings, the same call's handle read `NULL` at its return, as it did at the
//! call, and the program's first access to it after was a read of `0xd8`, four sequences on. So a
//! slot that reads the same at the return as at the call is settled by that read ([`settle`]) —
//! the same rule `ttd_calls` decodes by, through the same query
//! ([`crate::ttd_analysis::next_access`]). The read counts only before the thread's next system
//! call, which could have written the slot too, so the system calls are listed with the calls.
//! A listing of them cut short is kept with the timeline rather than made again at every question,
//! so a call that returned past where it reached is not settled by a read, and an answer resting
//! on one whose output was hidden says it is not complete. A listing that could not be made at all
//! leaves the timeline unkept, so the next question makes it again.
//!
//! **Each call is read once per trace.** A recording does not change, so what was read is kept for
//! the worker's life ([`TIMELINE`]), and a question at a later position reads only the calls not
//! read yet. Reading moves the replay, inside an excursion that puts it back.

use std::collections::BTreeMap;
use std::sync::Mutex;

use dbgscope::dbgeng::{
    DbgEngError, DebugEngine, InstructionSet, TtdCall, TtdEventKind, TtdPosition,
};

use crate::proto::Failed;
use crate::structured::{self, ErrorCategory, WalkHalt, addr};
use crate::ttd_analysis::{
    ReplayMachine, SystemCalls, excursion, halt_of, next_access, read_value, select_thread,
    ttd_failed, unless_halted,
};
use crate::ttd_args::{self, Named, ObjectName};

/// The stub families the calls are listed from. A name the build of `ntdll` does not export fails
/// the whole query, measured: "No symbols found that match the specified pattern(s)". So the
/// families are named by prefixes that every build has, and [`TRACKED`] picks out the calls it
/// reads. A `Zw` name is the same routine and is not listed twice (measured: `NtClose` and
/// `ZwClose` together find the fifteen calls `NtClose` alone does).
const PATTERNS: [&str; 9] = [
    "ntdll!NtCreate*",
    "ntdll!NtOpen*",
    "ntdll!NtClose",
    "ntdll!NtDuplicateObject",
    "ntdll!NtAllocateVirtualMemory*",
    "ntdll!NtProtectVirtualMemory",
    "ntdll!NtFreeVirtualMemory",
    "ntdll!NtMapViewOfSection*",
    "ntdll!NtUnmapViewOfSection*",
];

/// The most calls one trace's listing keeps; past it the answer says it is not whole.
const MAX_CALLS: usize = 1 << 20;

/// The most timeline events read for the modules.
const MAX_EVENTS: usize = 1 << 16;

const SEC_IMAGE: u64 = 0x100_0000;
const SEC_RESERVE: u64 = 0x400_0000;
const DUPLICATE_CLOSE_SOURCE: u64 = 1;
const MEM_COMMIT: u64 = 0x1000;
const MEM_RESERVE: u64 = 0x2000;
const MEM_DECOMMIT: u64 = 0x4000;
const MEM_RELEASE: u64 = 0x8000;
const PAGE: u64 = 0x1000;

/// What a tracked call does, by the index of each parameter it is read for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Does {
    /// Writes a handle to the object it creates or opens through the pointer at `out`; the object
    /// is named by the `OBJECT_ATTRIBUTES` at `attributes`, where the call takes one.
    Opens {
        out: usize,
        attributes: Option<usize>,
        kind: &'static str,
    },
    /// `NtCreateSection(Ex)`: opens a section, remembering whether it is for an image and the
    /// file it was created from, since a view of it is what a mapped image is.
    CreatesSection,
    /// `NtCreateUserProcess`: a process and its first thread.
    CreatesProcess,
    Duplicates,
    Closes,
    Allocates {
        size: usize,
        kind: usize,
        protect: usize,
    },
    Protects,
    Frees,
    Maps {
        size: usize,
        protect: usize,
        /// `CommitSize`, which `NtMapViewOfSectionEx` does not take.
        commit: Option<usize>,
    },
    Unmaps,
}

/// A stub read, and how many argument words it takes.
struct Tracked {
    name: &'static str,
    words: usize,
    does: Does,
}

const fn opens(name: &'static str, words: usize, kind: &'static str) -> Tracked {
    Tracked {
        name,
        words,
        does: Does::Opens {
            out: 0,
            attributes: Some(2),
            kind,
        },
    }
}

const fn token(name: &'static str, words: usize, out: usize) -> Tracked {
    Tracked {
        name,
        words,
        does: Does::Opens {
            out,
            attributes: None,
            kind: "Token",
        },
    }
}

/// The calls the state is rebuilt from. Every one is a handle, a pointer or an integer no wider
/// than a pointer in each parameter, which is what [`ttd_args::slot_words`] reads; the parameter
/// lists are the native API's (`ntifs.h`, `winternl.h`, and for the two Microsoft's metadata does
/// not carry, `NtProtectVirtualMemory` and `NtCreateThreadEx`, their published prototypes).
const TRACKED: &[Tracked] = &[
    opens("NtCreateFile", 11, "File"),
    opens("NtOpenFile", 6, "File"),
    opens("NtCreateNamedPipeFile", 14, "File"),
    opens("NtCreateMailslotFile", 8, "File"),
    opens("NtCreateKey", 7, "Key"),
    opens("NtCreateKeyTransacted", 8, "Key"),
    opens("NtOpenKey", 3, "Key"),
    opens("NtOpenKeyEx", 4, "Key"),
    opens("NtOpenKeyTransacted", 4, "Key"),
    opens("NtOpenKeyTransactedEx", 5, "Key"),
    opens("NtOpenSection", 3, "Section"),
    opens("NtCreateEvent", 5, "Event"),
    opens("NtOpenEvent", 3, "Event"),
    opens("NtCreateMutant", 4, "Mutant"),
    opens("NtOpenMutant", 3, "Mutant"),
    opens("NtCreateSemaphore", 5, "Semaphore"),
    opens("NtOpenSemaphore", 3, "Semaphore"),
    opens("NtCreateTimer", 4, "Timer"),
    opens("NtOpenTimer", 3, "Timer"),
    opens("NtCreateIoCompletion", 4, "IoCompletion"),
    opens("NtCreateDirectoryObject", 3, "Directory"),
    opens("NtOpenDirectoryObject", 3, "Directory"),
    opens("NtOpenSymbolicLinkObject", 3, "SymbolicLink"),
    opens("NtCreateJobObject", 3, "Job"),
    opens("NtOpenJobObject", 3, "Job"),
    opens("NtOpenProcess", 4, "Process"),
    opens("NtCreateProcessEx", 9, "Process"),
    opens("NtOpenThread", 4, "Thread"),
    opens("NtCreateThreadEx", 11, "Thread"),
    token("NtOpenProcessToken", 3, 2),
    token("NtOpenProcessTokenEx", 4, 3),
    token("NtOpenThreadToken", 4, 3),
    token("NtOpenThreadTokenEx", 5, 4),
    Tracked {
        name: "NtCreateSection",
        words: 7,
        does: Does::CreatesSection,
    },
    Tracked {
        name: "NtCreateSectionEx",
        words: 9,
        does: Does::CreatesSection,
    },
    Tracked {
        name: "NtCreateUserProcess",
        words: 11,
        does: Does::CreatesProcess,
    },
    Tracked {
        name: "NtDuplicateObject",
        words: 7,
        does: Does::Duplicates,
    },
    Tracked {
        name: "NtClose",
        words: 1,
        does: Does::Closes,
    },
    Tracked {
        name: "NtAllocateVirtualMemory",
        words: 6,
        does: Does::Allocates {
            size: 3,
            kind: 4,
            protect: 5,
        },
    },
    Tracked {
        name: "NtAllocateVirtualMemoryEx",
        words: 7,
        does: Does::Allocates {
            size: 2,
            kind: 3,
            protect: 4,
        },
    },
    Tracked {
        name: "NtProtectVirtualMemory",
        words: 5,
        does: Does::Protects,
    },
    Tracked {
        name: "NtFreeVirtualMemory",
        words: 4,
        does: Does::Frees,
    },
    Tracked {
        name: "NtMapViewOfSection",
        words: 10,
        does: Does::Maps {
            size: 6,
            protect: 9,
            commit: Some(4),
        },
    },
    Tracked {
        name: "NtMapViewOfSectionEx",
        words: 9,
        does: Does::Maps {
            size: 4,
            protect: 6,
            commit: None,
        },
    },
    Tracked {
        name: "NtUnmapViewOfSection",
        words: 2,
        does: Does::Unmaps,
    },
    Tracked {
        name: "NtUnmapViewOfSectionEx",
        words: 3,
        does: Does::Unmaps,
    },
];

/// The tracked stub a call is to, by the name TTD gives it: `ntdll!` and the `Nt` name, or the
/// `Zw` one, which is the same routine.
fn tracked(function: &str) -> Option<&'static Tracked> {
    let (module, name) = function.rsplit_once('!')?;
    if !module.eq_ignore_ascii_case("ntdll") {
        return None;
    }
    let name = match name.strip_prefix("Zw") {
        Some(rest) => format!("Nt{rest}"),
        None => name.to_string(),
    };
    TRACKED.iter().find(|tracked| tracked.name == name)
}

/// A handle a call opened.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Opening {
    handle: u64,
    kind: &'static str,
    /// `None` for a call that takes no `OBJECT_ATTRIBUTES`.
    name: Option<ObjectName>,
    /// A section created for an image, and the handle of the file it was created from.
    image: bool,
    file: Option<u64>,
    /// A section created `SEC_RESERVE` over the page file, whose views start reserved.
    reserve: bool,
}

/// What one call changed, as far as the state rebuilt here is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Change {
    /// Nothing kept here: the call failed, or acted on another process.
    Nothing,
    Opened(Vec<Opening>),
    /// A handle copied: `from` is the source when it is this process's, `to` the copy when this
    /// process received it.
    Duplicated {
        from: Option<u64>,
        to: Option<u64>,
        closes: bool,
    },
    Closed(u64),
    Allocated {
        base: u64,
        size: u64,
        reserve: bool,
        commit: bool,
        protect: u32,
    },
    Protected {
        base: u64,
        size: u64,
        protect: u32,
    },
    Freed {
        base: u64,
        size: u64,
        release: bool,
    },
    Mapped {
        section: u64,
        base: u64,
        size: u64,
        protect: u32,
        /// How much of the view the call committed: `CommitSize`, which matters only for a view
        /// of a section that starts reserved.
        commit: u64,
    },
    Unmapped {
        base: u64,
        /// The image last loaded at `base` by the call's return, start and end: the extent of a
        /// view no recorded call mapped.
        image: Option<(u64, u64)>,
    },
}

/// One call, read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Read {
    Changed(Change),
    /// Its effect could not be read: the replay could not be placed at the call on its own
    /// thread, or an argument the effect depends on did not read.
    Unread,
}

fn is_current_process(word: u64, pointer: u64) -> bool {
    let all = if pointer == 8 { u64::MAX } else { 0xffff_ffff };
    word & all == all
}

fn read_word(machine: &dyn ttd_args::Machine, address: u64, pointer: u64) -> Option<u64> {
    if address == 0 {
        return None;
    }
    let bytes = machine.read(address, pointer as usize)?;
    let mut word = [0u8; 8];
    word[..bytes.len().min(8)].copy_from_slice(&bytes[..bytes.len().min(8)]);
    Some(u64::from_le_bytes(word))
}

/// The page-aligned range `size` bytes at `base` cover; `None` when it is empty or wraps.
fn pages(base: u64, size: u64) -> Option<(u64, u64)> {
    if size == 0 {
        return None;
    }
    let end = base.checked_add(size)?.checked_add(PAGE - 1)? & !(PAGE - 1);
    Some((base & !(PAGE - 1), end))
}

/// Whether a call succeeded, by the `NTSTATUS` it returned. What a failed call's out-parameters
/// hold at its return is whatever was there before — a stale value that reads as a handle — so
/// they are not read at all, and it changed nothing but what [`by_status`] excepts.
fn succeeded(status: Option<u64>) -> bool {
    status.is_some_and(|status| (status as u32 as i32) >= 0)
}

/// What a call's status alone settles, before its words are read: a call that recorded none is
/// unread, since whether it did anything is not known, and one that failed changed nothing — but
/// for `NtDuplicateObject`, which [`failed_duplicate`] reads.
fn by_status(status: Option<u64>, does: Does) -> Option<Read> {
    match status {
        None => Some(Read::Unread),
        Some(_) if succeeded(status) || does == Does::Duplicates => None,
        Some(_) => Some(Read::Changed(Change::Nothing)),
    }
}

/// What a failed `NtDuplicateObject` did: closed its source, when this process's and asked to.
/// `DUPLICATE_CLOSE_SOURCE` closes the source *"regardless of any error status returned"*, as
/// `DuplicateHandle`'s documentation puts it, so the close happened though no copy was made.
fn failed_duplicate(words: &[Option<u64>], pointer: u64) -> Read {
    let word = |index: usize| words.get(index).copied().flatten();
    match (word(0), word(1), word(6)) {
        (Some(process), Some(source), Some(options)) => Read::Changed(
            if is_current_process(process, pointer) && options & DUPLICATE_CLOSE_SOURCE != 0 {
                Change::Closed(source)
            } else {
                Change::Nothing
            },
        ),
        _ => Read::Unread,
    }
}

/// One call's effect: its words where the call starts, what it wrote back where it returns.
#[allow(clippy::too_many_arguments)]
fn read_call(
    e: &DebugEngine,
    machine: &ReplayMachine,
    set: InstructionSet,
    pointer: u64,
    pc: &str,
    call: &TtdCall,
    tracked: &Tracked,
    system_calls: Option<&SystemCalls>,
) -> Result<Read, DbgEngError> {
    use ttd_args::Machine as _;
    // A call with no return is applied nowhere (`applied`), so there is nothing to read of it.
    let Some(end) = call.end else {
        return Ok(Read::Unread);
    };
    if let Some(read) = by_status(call.return_value, tracked.does) {
        return Ok(read);
    }
    e.ttd_seek(call.start)?;
    if !select_thread(e, call.thread_id)? || machine.register(pc) != Some(call.function_address) {
        return Ok(Read::Unread);
    }
    let words = ttd_args::slot_words(set, machine, tracked.words);
    if !succeeded(call.return_value) {
        return Ok(failed_duplicate(&words, pointer));
    }
    let pending = match at_call(machine, pointer, &words, tracked) {
        AtCall::Done(read) => return Ok(read),
        AtCall::Pending(pending) => pending,
    };
    let before: Vec<(u64, Option<u64>)> = slots(&pending)
        .into_iter()
        .map(|address| (address, read_word(machine, address, pointer)))
        .collect();
    e.ttd_seek(end)?;
    if !select_thread(e, call.thread_id)? {
        return Ok(Read::Unread);
    }
    // A read counts only before the thread's next system call, which could write the slot too;
    // with no listing that reaches the return, none is looked for.
    let until = SystemCalls::read_until(system_calls, call);
    let mut failed = None;
    let read = at_return(pending, &mut |address| {
        let before = before
            .iter()
            .find(|(at, _)| *at == address)
            .and_then(|(_, value)| *value);
        let after = read_word(machine, address, pointer);
        settle(before, after, || {
            let Some(until) = until else {
                return Next::Other;
            };
            match next_access(e, call, address, pointer, until) {
                Ok(access) => access
                    .and_then(|access| read_value(&access, address, pointer))
                    .map_or(Next::Other, Next::Read),
                Err(error) => {
                    failed.get_or_insert(error);
                    Next::Other
                }
            }
        })
    });
    match failed {
        Some(error) => Err(error),
        None => Ok(read),
    }
}

/// Every address a call's pending reads come from: what it wrote back, and the sizes beside it.
fn slots(pending: &[(Pending, u64)]) -> Vec<u64> {
    let mut slots = Vec::new();
    for (pending, address) in pending {
        slots.push(*address);
        match pending {
            Pending::Allocation { size, .. }
            | Pending::Protection { size, .. }
            | Pending::Free { size, .. }
            | Pending::View { size, .. } => slots.push(*size),
            Pending::Handle { .. } | Pending::Duplicate { .. } => {}
        }
    }
    slots
}

/// A slot a call wrote back, as the program found it once the call had returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// Different at the return from at the call, or read by the program after it.
    Known(u64),
    /// The same at the return as at the call, and not read by the program next: either the call
    /// wrote back what was there, or the recording does not hold its write.
    Unconfirmed(u64),
}

impl Slot {
    fn value(self) -> u64 {
        match self {
            Self::Known(value) | Self::Unconfirmed(value) => value,
        }
    }
}

/// What the call's thread did next with a slot, once the call had returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// It read this value there.
    Read(u64),
    /// It wrote there first, read only part of it, or did not touch it within reach.
    Other,
}

/// What a call wrote back to a slot, from what the replay shows there at the call (`before`) and
/// at the return (`after`); `next`, the program's own next access, is asked only when those two
/// cannot say. A value that differs across the call is the call's. One that does not may be what
/// the call wrote back — a commit at the base it was given — or a write the recording does not
/// hold yet at the return, and the program's next read tells which.
fn settle(before: Option<u64>, after: Option<u64>, next: impl FnOnce() -> Next) -> Option<Slot> {
    if let (Some(before), Some(after)) = (before, after)
        && before != after
    {
        return Some(Slot::Known(after));
    }
    match next() {
        Next::Read(value) => Some(Slot::Known(value)),
        Next::Other => after.map(Slot::Unconfirmed),
    }
}

/// What a call's words where it starts settle: its effect already, or the out-pointers to read
/// once it has returned.
enum AtCall {
    Done(Read),
    Pending(Vec<(Pending, u64)>),
}

/// What a successful call does, from its `words` where it starts. A memory call made on another
/// process changes nothing here; the current process is the pseudo-handle, a word of all ones,
/// and a call whose process word did not read is unread rather than taken for another's. A real
/// handle to this process — `OpenProcess` of its own id — is taken for another's: telling the two
/// apart would take following which process each handle was opened on.
fn at_call(
    machine: &dyn ttd_args::Machine,
    pointer: u64,
    words: &[Option<u64>],
    tracked: &Tracked,
) -> AtCall {
    let word = |index: usize| words.get(index).copied().flatten();
    let named = |index: usize| match word(index) {
        Some(0) => Some(ObjectName {
            root: 0,
            name: Named::None,
        }),
        Some(address) => Some(ttd_args::object_name(machine, address, pointer)),
        None => None,
    };
    // Whether the process a word names is this one: `None` when it did not read.
    let ours = |index: usize| word(index).map(|w| is_current_process(w, pointer));
    // A memory call is read only on this process.
    let elsewhere = |index: usize| match ours(index) {
        Some(true) => None,
        Some(false) => Some(AtCall::Done(Read::Changed(Change::Nothing))),
        None => Some(AtCall::Done(Read::Unread)),
    };
    // The inputs, and the out-pointers to read once the call has returned.
    let mut pending: Vec<(Pending, u64)> = Vec::new();
    let change_at_call = match tracked.does {
        Does::Opens {
            out,
            attributes,
            kind,
        } => {
            let Some(out) = word(out) else {
                return AtCall::Done(Read::Unread);
            };
            let name = match attributes {
                Some(index) => match named(index) {
                    Some(name) => Some(name),
                    None => return AtCall::Done(Read::Unread),
                },
                None => None,
            };
            pending.push((
                Pending::Handle {
                    kind,
                    name,
                    image: false,
                    file: None,
                    reserve: false,
                },
                out,
            ));
            None
        }
        Does::CreatesSection => {
            let (Some(out), Some(name), Some(flags)) = (word(0), named(2), word(5)) else {
                return AtCall::Done(Read::Unread);
            };
            let file = word(6).filter(|file| *file != 0);
            let image = flags & SEC_IMAGE != 0;
            pending.push((
                Pending::Handle {
                    kind: "Section",
                    name: Some(name),
                    image,
                    file,
                    // Over a file, or for an image, `SEC_RESERVE` does nothing.
                    reserve: flags & SEC_RESERVE != 0 && !image && file.is_none(),
                },
                out,
            ));
            None
        }
        Does::CreatesProcess => {
            let (Some(process), Some(thread)) = (word(0), word(1)) else {
                return AtCall::Done(Read::Unread);
            };
            for (out, kind) in [(process, "Process"), (thread, "Thread")] {
                pending.push((
                    Pending::Handle {
                        kind,
                        name: None,
                        image: false,
                        file: None,
                        reserve: false,
                    },
                    out,
                ));
            }
            None
        }
        Does::Duplicates => {
            let (Some(from_ours), Some(source), Some(to_ours), Some(target), Some(options)) =
                (ours(0), word(1), ours(2), word(3), word(6))
            else {
                return AtCall::Done(Read::Unread);
            };
            let from = from_ours.then_some(source);
            let closes = from.is_some() && options & DUPLICATE_CLOSE_SOURCE != 0;
            if to_ours && target != 0 {
                pending.push((Pending::Duplicate { from, closes }, target));
                None
            } else {
                Some(Change::Duplicated {
                    from,
                    to: None,
                    closes,
                })
            }
        }
        Does::Closes => match word(0) {
            Some(handle) => Some(Change::Closed(handle)),
            None => return AtCall::Done(Read::Unread),
        },
        Does::Allocates {
            size,
            kind,
            protect,
        } => {
            if let Some(done) = elsewhere(0) {
                return done;
            }
            let (Some(base), Some(size), Some(kind), Some(protect)) =
                (word(1), word(size), word(kind), word(protect))
            else {
                return AtCall::Done(Read::Unread);
            };
            let Some(reserve) = reserves(kind, || read_word(machine, base, pointer)) else {
                return AtCall::Done(Read::Unread);
            };
            pending.push((
                Pending::Allocation {
                    size,
                    reserve,
                    commit: kind & MEM_COMMIT != 0,
                    protect,
                },
                base,
            ));
            None
        }
        Does::Protects => {
            if let Some(done) = elsewhere(0) {
                return done;
            }
            let (Some(base), Some(size), Some(protect)) = (word(1), word(2), word(3)) else {
                return AtCall::Done(Read::Unread);
            };
            pending.push((Pending::Protection { size, protect }, base));
            None
        }
        Does::Frees => {
            if let Some(done) = elsewhere(0) {
                return done;
            }
            let (Some(base), Some(size), Some(kind)) = (word(1), word(2), word(3)) else {
                return AtCall::Done(Read::Unread);
            };
            if kind & (MEM_RELEASE | MEM_DECOMMIT) == 0 {
                return AtCall::Done(Read::Changed(Change::Nothing));
            }
            pending.push((
                Pending::Free {
                    size,
                    release: kind & MEM_RELEASE != 0,
                },
                base,
            ));
            None
        }
        Does::Maps {
            size,
            protect,
            commit,
        } => {
            if let Some(done) = elsewhere(1) {
                return done;
            }
            let commit = commit.map_or(Some(0), word);
            let (Some(section), Some(base), Some(size), Some(protect), Some(commit)) =
                (word(0), word(2), word(size), word(protect), commit)
            else {
                return AtCall::Done(Read::Unread);
            };
            pending.push((
                Pending::View {
                    section,
                    size,
                    protect,
                    commit,
                },
                base,
            ));
            None
        }
        Does::Unmaps => {
            if let Some(done) = elsewhere(0) {
                return done;
            }
            match word(1) {
                Some(base) => Some(Change::Unmapped { base, image: None }),
                None => return AtCall::Done(Read::Unread),
            }
        }
    };
    match change_at_call {
        Some(change) => AtCall::Done(Read::Changed(change)),
        None => AtCall::Pending(pending),
    }
}

/// Whether an allocation reserves: asked to, or a commit given no base, which the kernel reserves
/// as well — measured, `VirtualAlloc(NULL, size, MEM_COMMIT, ...)` succeeds and reaches
/// `NtAllocateVirtualMemory` with `MEM_COMMIT` alone. `given` reads the base passed; `None` when
/// the answer turns on it and it did not read.
fn reserves(kind: u64, given: impl FnOnce() -> Option<u64>) -> Option<bool> {
    if kind & MEM_RESERVE != 0 {
        return Some(true);
    }
    if kind & MEM_COMMIT == 0 {
        return Some(false);
    }
    given().map(|base| base == 0)
}

/// A call's effect, from the out-pointers [`at_call`] left, each settled by `slot`. A handle has to
/// be [`Slot::Known`]: a successful open writes a new one, so a slot that reads as it was is not a
/// handle anyone can name. A base or a size may be what was passed, but is never zero: no call that
/// succeeded writes one back, so a zero there is a write the recording does not hold — the `NULL`
/// base `VirtualAlloc` passes, read back where the replay does not show the kernel's.
fn at_return(pending: Vec<(Pending, u64)>, slot: &mut dyn FnMut(u64) -> Option<Slot>) -> Read {
    let mut opened = Vec::new();
    for (pending, address) in pending {
        let Some(found) = slot(address) else {
            return Read::Unread;
        };
        let handle = match found {
            Slot::Known(value) => Some(value),
            Slot::Unconfirmed(_) => None,
        };
        let value = found.value();
        if value == 0 && !matches!(pending, Pending::Handle { .. } | Pending::Duplicate { .. }) {
            return Read::Unread;
        }
        let mut at_return = |address: u64| slot(address).map(Slot::value).filter(|size| *size != 0);
        let change = match pending {
            Pending::Handle {
                kind,
                name,
                image,
                file,
                reserve,
            } => {
                let Some(handle) = handle else {
                    return Read::Unread;
                };
                opened.push(Opening {
                    handle,
                    kind,
                    name,
                    image,
                    file,
                    reserve,
                });
                continue;
            }
            Pending::Duplicate { from, closes } => {
                let Some(handle) = handle else {
                    return Read::Unread;
                };
                Change::Duplicated {
                    from,
                    to: Some(handle),
                    closes,
                }
            }
            Pending::Allocation {
                size,
                reserve,
                commit,
                protect,
            } => {
                let Some(size) = at_return(size) else {
                    return Read::Unread;
                };
                Change::Allocated {
                    base: value,
                    size,
                    reserve,
                    commit,
                    protect: protect as u32,
                }
            }
            Pending::Protection { size, protect } => {
                let Some(size) = at_return(size) else {
                    return Read::Unread;
                };
                Change::Protected {
                    base: value,
                    size,
                    protect: protect as u32,
                }
            }
            Pending::Free { size, release } => {
                let Some(size) = at_return(size) else {
                    return Read::Unread;
                };
                Change::Freed {
                    base: value,
                    size,
                    release,
                }
            }
            Pending::View {
                section,
                size,
                protect,
                commit,
            } => {
                let Some(size) = at_return(size) else {
                    return Read::Unread;
                };
                Change::Mapped {
                    section,
                    base: value,
                    size,
                    protect: protect as u32,
                    commit,
                }
            }
        };
        return Read::Changed(change);
    }
    Read::Changed(Change::Opened(opened))
}

/// What is read at a call's return, with the address it is read from: the handle or base the
/// call wrote back, and for memory the size beside it, an address too.
enum Pending {
    Handle {
        kind: &'static str,
        name: Option<ObjectName>,
        image: bool,
        file: Option<u64>,
        reserve: bool,
    },
    Duplicate {
        from: Option<u64>,
        closes: bool,
    },
    Allocation {
        size: u64,
        reserve: bool,
        commit: bool,
        protect: u64,
    },
    Protection {
        size: u64,
        protect: u64,
    },
    Free {
        size: u64,
        release: bool,
    },
    View {
        section: u64,
        size: u64,
        protect: u64,
        commit: u64,
    },
}

/// A handle as the recording created it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Handle {
    /// The object's type, from the call that created it; `None` for a copy of a handle the fold
    /// never saw opened.
    kind: Option<&'static str>,
    /// The name, joined to the name of the directory handle it was relative to when that is
    /// known; `None` where the fold does not know it.
    name: Option<Named>,
    /// The directory handle a name is relative to, when the fold does not know that one's name.
    relative_to: Option<u64>,
    /// A section created for an image, and the name of its file.
    image: bool,
    file: Option<String>,
    /// A section created `SEC_RESERVE` over the page file, whose views start reserved.
    reserve: bool,
    /// The call that opened it, and the one that closed it: indexes into the trace's calls.
    opened: usize,
    closed: Option<usize>,
}

/// Where a region's backing came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backing {
    Private,
    Mapped,
    Image,
    /// Memory the fold knows only from a protection change: allocated before the recording, or by
    /// a call it does not see.
    Unknown,
}

/// A page range with one state. Indexes are into the trace's calls.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Span {
    start: u64,
    end: u64,
    committed: bool,
    protect: Option<u32>,
    /// `None` when the reservation this is part of was not seen.
    allocation_base: Option<u64>,
    allocation_protect: Option<u32>,
    backing: Backing,
    image: Option<String>,
    created: Option<usize>,
    protected: Option<usize>,
}

/// The spans, in address order and never overlapping.
#[derive(Debug, Default, Clone)]
struct Map {
    spans: Vec<Span>,
}

impl Map {
    fn split(&mut self, at: u64) {
        // In address order, so the one span that can hold `at` is found by halving.
        let index = self.spans.partition_point(|s| s.end <= at);
        if self.spans.get(index).is_some_and(|s| s.start < at) {
            let mut tail = self.spans[index].clone();
            tail.start = at;
            self.spans[index].end = at;
            self.spans.insert(index + 1, tail);
        }
    }

    /// The spans inside `[start, end)`, split so that none crosses either end.
    fn within(&mut self, start: u64, end: u64) -> std::ops::Range<usize> {
        self.split(start);
        self.split(end);
        let first = self.spans.partition_point(|s| s.end <= start);
        let last = self.spans.partition_point(|s| s.start < end);
        first..last.max(first)
    }

    /// What in `[start, end)` no span covers.
    fn gaps(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut at = start;
        for span in &self.spans {
            if span.end <= at {
                continue;
            }
            if span.start >= end {
                break;
            }
            if span.start > at {
                out.push((at, span.start));
            }
            at = span.end;
        }
        if at < end {
            out.push((at, end));
        }
        out
    }

    /// Puts a span into a range nothing covers.
    fn put(&mut self, span: Span) {
        let index = self.spans.partition_point(|s| s.start < span.start);
        self.spans.insert(index, span);
    }

    /// Removes what is in `[start, end)`; whether there was anything.
    fn clear(&mut self, start: u64, end: u64) -> bool {
        let range = self.within(start, end);
        let any = !range.is_empty();
        self.spans.drain(range);
        any
    }
}

/// The state the calls applied so far built.
#[derive(Debug, Default)]
struct Folded {
    open: BTreeMap<u64, Handle>,
    /// The last handle by each value that was closed, for a question about one no longer open.
    closed: BTreeMap<u64, Handle>,
    memory: Map,
    /// Closes of a handle no applied call opened.
    unmatched_handles: u64,
    /// Frees and unmaps of memory no applied call allocated or mapped.
    unmatched_memory: u64,
}

/// `dir\name`, the way the object manager joins a relative name to its directory.
fn joined(directory: &str, name: &str) -> String {
    match (directory.ends_with('\\'), name.is_empty()) {
        (_, true) => directory.to_string(),
        (true, false) => format!("{directory}{name}"),
        (false, false) => format!("{directory}\\{name}"),
    }
}

impl Folded {
    fn named(&self, name: &Option<ObjectName>) -> (Option<Named>, Option<u64>) {
        match name {
            None => (Some(Named::None), None),
            Some(ObjectName { root: 0, name }) => (Some(name.clone()), None),
            Some(ObjectName {
                root,
                name: Named::Name(name),
            }) => match self.open.get(root) {
                // Joined, it is relative to whatever its directory was: nothing, or a handle
                // this fold never saw opened.
                Some(Handle {
                    name: Some(Named::Name(directory)),
                    relative_to,
                    ..
                }) => (Some(Named::Name(joined(directory, name))), *relative_to),
                _ => (Some(Named::Name(name.clone())), Some(*root)),
            },
            Some(ObjectName { name, .. }) => (Some(name.clone()), None),
        }
    }

    fn close(&mut self, handle: u64, call: usize) {
        match self.open.remove(&handle) {
            Some(mut closed) => {
                closed.closed = Some(call);
                self.closed.insert(handle, closed);
            }
            None => self.unmatched_handles += 1,
        }
    }

    fn apply(&mut self, call: usize, change: &Change) {
        match change {
            Change::Nothing => {}
            Change::Opened(openings) => {
                for opening in openings {
                    let (name, relative_to) = self.named(&opening.name);
                    let file =
                        opening
                            .file
                            .and_then(|file| self.open.get(&file))
                            .and_then(|file| match &file.name {
                                Some(Named::Name(name)) => Some(name.clone()),
                                _ => None,
                            });
                    self.open.insert(
                        opening.handle,
                        Handle {
                            kind: Some(opening.kind),
                            name,
                            relative_to,
                            image: opening.image,
                            file,
                            reserve: opening.reserve,
                            opened: call,
                            closed: None,
                        },
                    );
                }
            }
            Change::Duplicated { from, to, closes } => {
                let source = from.and_then(|from| self.open.get(&from).cloned());
                if *closes && let Some(from) = *from {
                    self.close(from, call);
                }
                if let Some(to) = to {
                    let copy = match source {
                        Some(source) => Handle {
                            opened: call,
                            closed: None,
                            ..source
                        },
                        None => Handle {
                            kind: None,
                            name: None,
                            relative_to: None,
                            image: false,
                            file: None,
                            reserve: false,
                            opened: call,
                            closed: None,
                        },
                    };
                    self.open.insert(*to, copy);
                }
            }
            Change::Closed(handle) => self.close(*handle, call),
            Change::Allocated {
                base,
                size,
                reserve,
                commit,
                protect,
            } => {
                let Some((start, end)) = pages(*base, *size) else {
                    return;
                };
                if *reserve {
                    self.memory.clear(start, end);
                    self.memory.put(Span {
                        start,
                        end,
                        committed: *commit,
                        protect: commit.then_some(*protect),
                        allocation_base: Some(start),
                        allocation_protect: Some(*protect),
                        backing: Backing::Private,
                        image: None,
                        created: Some(call),
                        protected: None,
                    });
                } else if *commit {
                    let range = self.memory.within(start, end);
                    for span in &mut self.memory.spans[range] {
                        span.committed = true;
                        span.protect = Some(*protect);
                        span.protected = Some(call);
                    }
                    for (start, end) in self.memory.gaps(start, end) {
                        self.memory.put(Span {
                            start,
                            end,
                            committed: true,
                            protect: Some(*protect),
                            allocation_base: None,
                            allocation_protect: None,
                            backing: Backing::Private,
                            image: None,
                            created: Some(call),
                            protected: None,
                        });
                    }
                }
            }
            Change::Protected {
                base,
                size,
                protect,
            } => {
                let Some((start, end)) = pages(*base, *size) else {
                    return;
                };
                let range = self.memory.within(start, end);
                for span in &mut self.memory.spans[range] {
                    span.committed = true;
                    span.protect = Some(*protect);
                    span.protected = Some(call);
                }
                for (start, end) in self.memory.gaps(start, end) {
                    self.memory.put(Span {
                        start,
                        end,
                        committed: true,
                        protect: Some(*protect),
                        allocation_base: None,
                        allocation_protect: None,
                        backing: Backing::Unknown,
                        image: None,
                        created: None,
                        protected: Some(call),
                    });
                }
            }
            Change::Freed {
                base,
                size,
                release,
            } => {
                let Some((start, end)) = pages(*base, *size) else {
                    return;
                };
                if *release {
                    if !self.memory.clear(start, end) {
                        self.unmatched_memory += 1;
                    }
                    return;
                }
                let range = self.memory.within(start, end);
                if range.is_empty() {
                    self.unmatched_memory += 1;
                }
                for span in &mut self.memory.spans[range] {
                    span.committed = false;
                    span.protect = None;
                    span.protected = Some(call);
                }
            }
            Change::Mapped {
                section,
                base,
                size,
                protect,
                commit,
            } => {
                let Some((start, end)) = pages(*base, *size) else {
                    return;
                };
                let section = self.open.get(section);
                let image = section.is_some_and(|section| section.image);
                // A view of a section created `SEC_RESERVE` is committed only as far as the map
                // asked, and the rest is reserved until a commit into it. Pages committed through
                // another view, or by another process, are not seen.
                let reserved_from = if section.is_some_and(|section| section.reserve) {
                    pages(start, *commit).map_or(start, |(_, committed)| committed.min(end))
                } else {
                    end
                };
                self.memory.clear(start, end);
                for (from, to, committed) in
                    [(start, reserved_from, true), (reserved_from, end, false)]
                {
                    if from == to {
                        continue;
                    }
                    // An image view's protection is each section's, not the one passed.
                    self.memory.put(Span {
                        start: from,
                        end: to,
                        committed,
                        protect: (committed && !image).then_some(*protect),
                        allocation_base: Some(start),
                        allocation_protect: (!image).then_some(*protect),
                        backing: if image {
                            Backing::Image
                        } else {
                            Backing::Mapped
                        },
                        image: section
                            .filter(|section| section.image)
                            .and_then(|section| section.file.clone()),
                        created: Some(call),
                        protected: None,
                    });
                }
            }
            Change::Unmapped { base, image } => {
                let view = self
                    .memory
                    .spans
                    .iter()
                    .find(|s| s.start <= *base && *base < s.end)
                    .and_then(|s| s.allocation_base);
                match (view, image) {
                    (Some(view), _) => self
                        .memory
                        .spans
                        .retain(|s| s.allocation_base != Some(view)),
                    // No recorded call mapped it, so its extent is the image's the module events
                    // gave, or failing that the one span known to be at the address: protections
                    // changed inside an image mapped before the recording are spans of their own.
                    (None, Some((start, end))) => {
                        self.unmatched_memory += 1;
                        self.memory.clear(*start, *end);
                    }
                    (None, None) => {
                        self.unmatched_memory += 1;
                        self.memory
                            .spans
                            .retain(|s| !(s.start <= *base && *base < s.end));
                    }
                }
            }
        }
    }
}

/// A module the recording had loaded at a position.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Module {
    base: u64,
    end: u64,
    image: String,
}

/// The modules loaded at `position`, from the recording's load and unload events in order.
fn modules_at(events: &[(TtdPosition, ModuleEvent)], position: TtdPosition) -> Vec<Module> {
    let mut loaded: BTreeMap<u64, Module> = BTreeMap::new();
    for (_, event) in events.iter().take_while(|(at, _)| *at <= position) {
        match event {
            ModuleEvent::Loaded(module) => {
                loaded.insert(module.base, module.clone());
            }
            ModuleEvent::Unloaded(base) => {
                loaded.remove(base);
            }
        }
    }
    loaded.into_values().collect()
}

/// The image last loaded at `address` by `call`'s return, start and end, whether or not it has
/// been unloaded since, so the answer does not depend on where TTD logs an unload against the
/// unmap that makes it. Measured on ARM64, it logs it first: a DLL the fixture freed and the five
/// that went with it were each logged unloaded 7 to 149 sequences before their
/// `NtUnmapViewOfSection` started.
fn image_at(
    events: &[(TtdPosition, ModuleEvent)],
    address: u64,
    call: &TtdCall,
) -> Option<(u64, u64)> {
    events
        .iter()
        .take_while(|(at, _)| call.end.is_none_or(|end| *at <= end))
        .filter_map(|(_, event)| match event {
            ModuleEvent::Loaded(module) if module.base <= address && address < module.end => {
                Some((module.base, module.end))
            }
            _ => None,
        })
        .last()
}

/// A call as read, with an unmap given the image at its address.
fn with_image(read: Read, events: &[(TtdPosition, ModuleEvent)], call: &TtdCall) -> Read {
    match read {
        Read::Changed(Change::Unmapped { base, .. }) => Read::Changed(Change::Unmapped {
            base,
            image: image_at(events, base, call),
        }),
        read => read,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ModuleEvent {
    Loaded(Module),
    Unloaded(u64),
}

/// The regions at a position: the spans the calls built, with every loaded module's range an
/// image whoever mapped it.
fn regions(mut map: Map, modules: &[Module]) -> Vec<Span> {
    for module in modules {
        let range = map.within(module.base, module.end);
        for span in &mut map.spans[range] {
            span.backing = Backing::Image;
            span.image = Some(module.image.clone());
            span.allocation_base = span.allocation_base.or(Some(module.base));
        }
        for (start, end) in map.gaps(module.base, module.end) {
            map.put(Span {
                start,
                end,
                committed: true,
                protect: None,
                allocation_base: Some(module.base),
                allocation_protect: None,
                backing: Backing::Image,
                image: Some(module.image.clone()),
                created: None,
                protected: None,
            });
        }
    }
    map.spans
}

/// A trace's tracked calls and what has been read of them.
struct Timeline {
    /// In the order they started.
    calls: Vec<TtdCall>,
    /// What each of `calls[..reads.len()]` changed.
    reads: Vec<Read>,
    modules: Vec<(TtdPosition, ModuleEvent)>,
    /// Where each thread's system calls start, which bound a read past a call's return.
    system_calls: Option<SystemCalls>,
    /// The calls and events were listed whole and the system calls listed at all; only then is
    /// the timeline kept.
    whole: bool,
    halted: Option<WalkHalt>,
    /// The files of the trace it was listed from, as the engine names them.
    trace: Option<Vec<String>>,
}

/// Whether a timeline listed from `kept`'s files answers for `now`'s: the same files, read both
/// times. A trace the engine would not name is listed afresh.
fn same_trace(kept: &Option<Vec<String>>, now: &Option<Vec<String>>) -> bool {
    kept.is_some() && kept == now
}

/// The trace's timeline, once listed whole; reads are added as later positions need them. It is
/// kept for the trace it was listed from and listed again for any other: a worker holds one
/// session, but a raw `.opendump` of another recording and a `g` moves its engine onto that.
static TIMELINE: Mutex<Option<Timeline>> = Mutex::new(None);

fn listed(e: &DebugEngine, budget: &dyn Fn() -> Option<u32>) -> Result<Timeline, Failed> {
    let mut timeline = Timeline {
        calls: Vec::new(),
        reads: Vec::new(),
        modules: Vec::new(),
        system_calls: None,
        whole: false,
        halted: Some(WalkHalt::Deadline),
        trace: None,
    };
    let Some(budget_ms) = budget() else {
        return Ok(timeline);
    };
    let calls = e
        .ttd_calls(&PATTERNS, MAX_CALLS, budget_ms)
        .map_err(ttd_failed)?;
    let calls_whole = calls.complete && calls.records.len() as u64 == calls.total;
    let mut halted = calls.cut_short.map(halt_of);
    timeline.calls = calls
        .records
        .into_iter()
        .filter(|call| tracked(&call.function).is_some())
        .collect();
    timeline.calls.sort_by_key(|call| call.start);
    let events_whole = match budget() {
        Some(budget_ms) => {
            let events = e.ttd_events(MAX_EVENTS, budget_ms).map_err(ttd_failed)?;
            halted = halted.or(events.cut_short.map(halt_of));
            for event in &events.records {
                match &event.kind {
                    TtdEventKind::ModuleLoaded(module) => timeline.modules.push((
                        event.position,
                        ModuleEvent::Loaded(Module {
                            base: module.base,
                            end: module.base.saturating_add(module.size),
                            image: module.name.clone(),
                        }),
                    )),
                    TtdEventKind::ModuleUnloaded(module) => timeline
                        .modules
                        .push((event.position, ModuleEvent::Unloaded(module.base))),
                    _ => {}
                }
            }
            timeline.modules.sort_by_key(|(at, _)| *at);
            events.complete && events.records.len() as u64 == events.total
        }
        None => {
            halted = halted.or(Some(WalkHalt::Deadline));
            false
        }
    };
    timeline.system_calls = SystemCalls::list(e, budget, MAX_CALLS);
    timeline.whole = calls_whole && events_whole && timeline.system_calls.is_some();
    timeline.halted = halted;
    Ok(timeline)
}

/// Which of `calls` (in the order they started) had returned by `position`, in the order they
/// returned: a call's effect is its return's, so one still running at the position is not in it,
/// and of two calls on two threads the one that returned first is applied first.
fn applied(calls: &[TtdCall], position: TtdPosition) -> Vec<usize> {
    let mut applied: Vec<usize> = (0..calls.len())
        .filter(|index| calls[*index].end.is_some_and(|end| end <= position))
        .collect();
    applied.sort_by_key(|index| (calls[*index].end, *index));
    applied
}

/// Whether an answer rests on every call up to its position: the listing was whole, reading got
/// as far as the position without failing, and no call's effect was left unread.
fn complete(whole: bool, read: usize, needed: usize, failed: bool, unread: u64) -> bool {
    whole && read == needed && !failed && unread == 0
}

/// The state at the replay's position, with the calls its facts name.
struct View<'a> {
    calls: &'a [TtdCall],
    folded: Folded,
    modules: Vec<Module>,
    recorded: structured::RecordedState,
}

/// Reads what the replay's position needs that has not been read, folds the calls that had
/// returned by it, and hands the result to `answer`.
fn at_position<T>(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    answer: impl FnOnce(View) -> T,
) -> Result<T, Failed> {
    let position = e.ttd_position().map_err(ttd_failed)?.ok_or_else(|| {
        Failed::categorised(
            ErrorCategory::Debugger,
            "the replay's position could not be read",
        )
    })?;
    let set = e.instruction_set();
    let (Some(pointer), Some(pc)) = (ttd_args::pointer_width(set), ttd_args::program_counter(set))
    else {
        return Err(Failed::categorised(
            ErrorCategory::InvalidArgument,
            format!("rebuilding a trace's state is not supported for {set:?} code"),
        ));
    };
    // A poisoned lock means a panic mid-read; what it held is still facts already read.
    let mut kept = TIMELINE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let trace = e.dump_files().ok();
    if kept
        .as_ref()
        .is_some_and(|kept| !same_trace(&kept.trace, &trace))
    {
        *kept = None;
    }
    // A listing cut short is used for this answer and not kept, so the next one lists again.
    let mut fresh = None;
    if kept.is_none() {
        let mut timeline = listed(e, budget)?;
        timeline.trace = trace;
        if timeline.whole && timeline.trace.is_some() {
            *kept = Some(timeline);
        } else {
            fresh = Some(timeline);
        }
    }
    let Some(timeline) = fresh.as_mut().or(kept.as_mut()) else {
        return Err(Failed::from(
            "the trace's calls were not listed".to_string(),
        ));
    };
    let needed = timeline
        .calls
        .partition_point(|call| call.start <= position);
    let mut halted = timeline.halted;
    let mut failed = None;
    let mut replay = None;
    if timeline.reads.len() < needed {
        let calls = &timeline.calls;
        let reads = &mut timeline.reads;
        let system_calls = timeline.system_calls.as_ref();
        let modules = &timeline.modules;
        let excursion = excursion(e, budget, |e, _| {
            // Reading selects each call's thread; the excursion's rewind confirms the thread it
            // started on as well as the position, so that thread is put back first.
            let home = e.current_thread_system_id().ok();
            let machine = ReplayMachine { e, budget };
            let mut stopped = (None, None);
            while reads.len() < needed {
                let call = &calls[reads.len()];
                let Some(tracked) = tracked(&call.function) else {
                    reads.push(Read::Changed(Change::Nothing));
                    continue;
                };
                // These are kept for the next answer too, so one that was cut short may not be.
                match unless_halted(halt, || {
                    read_call(e, &machine, set, pointer, pc, call, tracked, system_calls)
                }) {
                    Ok(Ok(read)) => reads.push(with_image(read, modules, call)),
                    Ok(Err(error)) => {
                        stopped.1 = Some(format!("a read failed: {error}"));
                        break;
                    }
                    Err(why) => {
                        stopped.0 = Some(why);
                        break;
                    }
                }
            }
            if let Some(home) = home {
                let _ = select_thread(e, home);
            }
            stopped
        });
        match excursion {
            Ok(((stop, error), landing)) => {
                halted = halted.or(stop);
                failed = error;
                replay = Some(landing.into());
            }
            Err(error) => failed = Some(format!("reading the calls did not start: {error}")),
        }
    }
    let read = timeline.reads.len().min(needed);
    let (folded, applied, unread) =
        fold(&timeline.reads, &applied(&timeline.calls[..read], position));
    let later = timeline
        .calls
        .iter()
        .filter(|call| call.end.is_none_or(|end| end > position))
        .count();
    let recorded = structured::RecordedState {
        position: position.to_string(),
        applied,
        unread,
        // Each answer counts its own: set by the tool from `folded`.
        unmatched: 0,
        later: later as u64,
        complete: complete(timeline.whole, read, needed, failed.is_some(), unread),
        halted,
        failed,
        replay,
    };
    let modules = modules_at(&timeline.modules, position);
    Ok(answer(View {
        calls: &timeline.calls,
        folded,
        modules,
        recorded,
    }))
}

/// The state `reads` build applied in `order`, with how many were applied and how many could not
/// be read: an unread call is in the second count and not the first.
fn fold(reads: &[Read], order: &[usize]) -> (Folded, u64, u64) {
    let mut folded = Folded::default();
    let (mut applied, mut unread) = (0, 0);
    for index in order {
        match &reads[*index] {
            Read::Changed(change) => {
                folded.apply(*index, change);
                applied += 1;
            }
            Read::Unread => unread += 1,
        }
    }
    (folded, applied, unread)
}

/// Placeholder until the worker, which selected the process, says how it was put back.
fn not_needed() -> structured::ContextRestoration {
    structured::ContextRestoration {
        status: structured::ContextRestorationStatus::NotNeeded,
        error: None,
        current: None,
    }
}

fn recorded_call(calls: &[TtdCall], index: usize) -> structured::RecordedCall {
    let call = &calls[index];
    structured::RecordedCall {
        function: call.function.clone(),
        start: call.start.to_string(),
        // An answer names only calls that had returned by its position (`applied`).
        end: call.end.map(|end| end.to_string()).unwrap_or_default(),
        thread_id: call.thread_id,
    }
}

fn handle_name(name: &Named) -> structured::HandleName {
    let (state, value) = match name {
        Named::None => (structured::HandleNameState::Absent, None),
        Named::Name(name) => (structured::HandleNameState::Present, Some(name.clone())),
        Named::Unreadable => (structured::HandleNameState::Unreadable, None),
    };
    structured::HandleName {
        state,
        value,
        error: None,
    }
}

fn handle_row(calls: &[TtdCall], value: u64, handle: &Handle) -> structured::HandleInfo {
    structured::HandleInfo {
        handle: addr(value),
        object: None,
        object_type_index: None,
        attributes: None,
        granted_access: None,
        handle_count: None,
        pointer_count: None,
        type_name: handle.kind.map(|kind| structured::HandleName {
            state: structured::HandleNameState::Present,
            value: Some(kind.to_string()),
            error: None,
        }),
        object_name: handle.name.as_ref().map(handle_name),
        inspection_error: None,
        opened: Some(recorded_call(calls, handle.opened)),
        closed: handle.closed.map(|index| recorded_call(calls, index)),
        relative_to: handle.relative_to.map(addr),
    }
}

/// `handles` on a trace: the handles open at the replay's position that the recorded calls
/// opened, or what one handle was.
pub(crate) fn handles(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    process: structured::ProcessIdentity,
    handle: Option<u64>,
    after: Option<u64>,
    limit: usize,
) -> Result<structured::HandleList, Failed> {
    at_position(e, budget, halt, |view| {
        let View {
            calls,
            folded,
            mut recorded,
            ..
        } = view;
        recorded.unmatched = folded.unmatched_handles;
        let (rows, total, truncated, continuation) = match handle {
            // An open handle, or the last one by that value that was closed: a handle used after
            // its close names what it was.
            Some(value) => {
                let row = folded
                    .open
                    .get(&value)
                    .or_else(|| folded.closed.get(&value))
                    .map(|found| handle_row(calls, value, found));
                let total = usize::from(row.is_some());
                (row.into_iter().collect(), total, false, None)
            }
            None => {
                let open: Vec<(&u64, &Handle)> = folded
                    .open
                    .iter()
                    .filter(|(value, _)| after.is_none_or(|after| **value > after))
                    .collect();
                let shown: Vec<structured::HandleInfo> = open
                    .iter()
                    .take(limit)
                    .map(|(value, found)| handle_row(calls, **value, found))
                    .collect();
                let truncated = shown.len() < open.len();
                let continuation = truncated
                    .then(|| shown.last().map(|row| row.handle.clone()))
                    .flatten();
                (shown, folded.open.len(), truncated, continuation)
            }
        };
        structured::HandleList {
            process,
            source: "recorded_system_calls".into(),
            handles: rows,
            total,
            truncated,
            continuation,
            note: None,
            restoration: not_needed(),
            recorded: Some(recorded),
        }
    })
}

fn protection(raw: u32) -> structured::VirtualProtection {
    structured::VirtualProtection {
        raw,
        flags: crate::memmap::protection_flags(raw),
    }
}

fn region_row(calls: &[TtdCall], span: Span) -> structured::VirtualMemoryRegion {
    let (state, state_raw) = if span.committed {
        (structured::VirtualMemoryState::Committed, MEM_COMMIT as u32)
    } else {
        (structured::VirtualMemoryState::Reserved, MEM_RESERVE as u32)
    };
    let (kind, kind_raw) = match span.backing {
        Backing::Private => (structured::VirtualMemoryKind::Private, 0x2_0000),
        Backing::Mapped => (structured::VirtualMemoryKind::Mapped, 0x4_0000),
        Backing::Image => (structured::VirtualMemoryKind::Image, 0x100_0000),
        Backing::Unknown => (structured::VirtualMemoryKind::Unknown, 0),
    };
    structured::VirtualMemoryRegion {
        base: addr(span.start),
        end: addr(span.end),
        size: span.end - span.start,
        allocation_base: span.allocation_base.map(addr),
        state,
        state_raw,
        allocation_protection: span.allocation_protect.map(protection),
        protection: span.protect.map(protection),
        kind,
        kind_raw,
        module: None,
        image: span.image,
        created: span.created.map(|index| recorded_call(calls, index)),
        protected: span.protected.map(|index| recorded_call(calls, index)),
    }
}

/// `virtual_memory` on a trace: the regions the recorded calls and modules account for at the
/// replay's position, one containing `address` or those from `start`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn virtual_memory(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    halt: &dyn Fn() -> Option<WalkHalt>,
    process: structured::ProcessIdentity,
    address: Option<u64>,
    start: u64,
    end: Option<u64>,
    limit: usize,
) -> Result<structured::VirtualMemoryMap, Failed> {
    at_position(e, budget, halt, |view| {
        memory_map(view, process, address, start, end, limit)
    })
}

/// The map a [`View`] answers: one region holding `address`, or up to `limit` from `start`.
fn memory_map(
    view: View,
    process: structured::ProcessIdentity,
    address: Option<u64>,
    start: u64,
    end: Option<u64>,
    limit: usize,
) -> structured::VirtualMemoryMap {
    let View {
        calls,
        folded,
        modules,
        mut recorded,
    } = view;
    recorded.unmatched = folded.unmatched_memory;
    let spans = regions(folded.memory, &modules);
    // Whole only if the range was and the map it was read from was.
    let rebuilt = recorded.complete;
    let map = |query_address, range_start, range_end, regions, complete: bool, continuation| {
        structured::VirtualMemoryMap {
            process,
            query_address,
            range_start,
            range_end,
            regions,
            complete: complete && rebuilt,
            continuation,
            note: None,
            restoration: not_needed(),
            recorded: Some(recorded),
        }
    };
    if let Some(address) = address {
        let found = spans
            .into_iter()
            .find(|span| span.start <= address && address < span.end);
        let (range_start, range_end) = match &found {
            Some(span) => (addr(span.start), Some(addr(span.end))),
            None => (addr(address), None),
        };
        let rows = found
            .map(|span| region_row(calls, span))
            .into_iter()
            .collect();
        return map(
            Some(addr(address)),
            range_start,
            range_end,
            rows,
            true,
            None,
        );
    }
    let mut inside = spans
        .into_iter()
        .filter(|span| span.end > start && end.is_none_or(|end| span.start < end))
        .peekable();
    let mut rows = Vec::new();
    while rows.len() < limit {
        let Some(span) = inside.next() else {
            break;
        };
        rows.push(region_row(calls, span));
    }
    let continuation = inside.peek().map(|span| addr(span.start));
    map(
        None,
        addr(start),
        end.map(addr),
        rows,
        continuation.is_none(),
        continuation,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(index: usize) -> Option<usize> {
        Some(index)
    }

    fn file(handle: u64, root: u64, name: &str) -> Change {
        Change::Opened(vec![Opening {
            handle,
            kind: "File",
            name: Some(ObjectName {
                root,
                name: Named::Name(name.into()),
            }),
            image: false,
            file: None,
            reserve: false,
        }])
    }

    fn folded(changes: &[Change]) -> Folded {
        let mut folded = Folded::default();
        for (index, change) in changes.iter().enumerate() {
            folded.apply(index, change);
        }
        folded
    }

    fn name(handle: &Handle) -> &str {
        match &handle.name {
            Some(Named::Name(name)) => name,
            other => panic!("not a name: {other:?}"),
        }
    }

    #[test]
    fn every_tracked_stub_is_listed_by_a_pattern_and_reads_its_own_words() {
        for tracked in TRACKED {
            let listed = PATTERNS.iter().any(|pattern| {
                let pattern = pattern.strip_prefix("ntdll!").unwrap();
                match pattern.strip_suffix('*') {
                    Some(prefix) => tracked.name.starts_with(prefix),
                    None => tracked.name == pattern,
                }
            });
            assert!(listed, "{} is in no pattern", tracked.name);
            let highest = match tracked.does {
                Does::Opens {
                    out, attributes, ..
                } => out.max(attributes.unwrap_or(0)),
                Does::CreatesSection => 6,
                Does::CreatesProcess => 1,
                Does::Duplicates => 6,
                Does::Closes => 0,
                Does::Allocates {
                    size,
                    kind,
                    protect,
                } => size.max(kind).max(protect),
                Does::Protects => 3,
                Does::Frees => 3,
                Does::Maps {
                    size,
                    protect,
                    commit,
                } => size.max(protect).max(commit.unwrap_or(0)).max(2),
                Does::Unmaps => 1,
            };
            assert!(
                highest < tracked.words,
                "{} reads word {highest} of {}",
                tracked.name,
                tracked.words
            );
        }
        assert_eq!(tracked("ntdll!ZwClose").map(|t| t.name), Some("NtClose"));
        assert_eq!(tracked("NTDLL!NtClose").map(|t| t.name), Some("NtClose"));
        assert!(tracked("kernelbase!NtClose").is_none(), "a program's own");
        assert!(tracked("ntdll!NtQueryKey").is_none());
    }

    /// A handle value is reused once closed, so what is open at a position is the last opening
    /// by that value, and a closed one still names what it was.
    #[test]
    fn a_handle_is_open_from_its_return_to_its_close_and_its_value_is_reused() {
        let changes = [
            file(0xcc, 0, "\\??\\C:\\work\\out.txt"),
            Change::Closed(0xcc),
            Change::Opened(vec![Opening {
                handle: 0xcc,
                kind: "Key",
                name: Some(ObjectName {
                    root: 0,
                    name: Named::Name("\\REGISTRY\\MACHINE".into()),
                }),
                image: false,
                file: None,
                reserve: false,
            }]),
        ];
        let at_close = folded(&changes[..2]);
        assert!(at_close.open.is_empty());
        let closed = &at_close.closed[&0xcc];
        assert_eq!(name(closed), "\\??\\C:\\work\\out.txt");
        assert_eq!((closed.opened, closed.closed), (0, stamp(1)));

        let reused = folded(&changes);
        assert_eq!(reused.open[&0xcc].kind, Some("Key"));
        assert_eq!(reused.open[&0xcc].opened, 2);
        assert_eq!(reused.unmatched_handles, 0);
    }

    #[test]
    fn a_close_of_a_handle_never_seen_opened_is_counted_not_shown() {
        let state = folded(&[Change::Closed(0x88)]);
        assert!(state.open.is_empty() && state.closed.is_empty());
        assert_eq!(state.unmatched_handles, 1);
        assert_eq!(state.unmatched_memory, 0);
    }

    /// `RegOpenKeyExW(HKEY_LOCAL_MACHINE, "SOFTWARE\\...")` opens the subkey relative to the
    /// handle it opened for the root, so the name is the two joined; relative to a handle the
    /// fold never saw opened, the name is kept as passed and says what it is relative to.
    #[test]
    fn a_relative_name_is_joined_to_its_directory_when_that_is_known() {
        let state = folded(&[
            file(0xcc, 0, "\\REGISTRY\\MACHINE"),
            file(0xd4, 0xcc, "SOFTWARE\\Microsoft"),
            file(0xd8, 0x70, "ttd-fixture-output.txt"),
        ]);
        assert_eq!(
            name(&state.open[&0xd4]),
            "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft"
        );
        assert_eq!(state.open[&0xd4].relative_to, None);
        assert_eq!(name(&state.open[&0xd8]), "ttd-fixture-output.txt");
        assert_eq!(state.open[&0xd8].relative_to, Some(0x70));

        // Joined to a directory that is itself relative to a handle never seen, a name is relative
        // to that handle too: `Logs\today.txt` under `0x70`, not a path from the root.
        let nested = folded(&[file(0xd8, 0x70, "Logs"), file(0xdc, 0xd8, "today.txt")]);
        assert_eq!(name(&nested.open[&0xdc]), "Logs\\today.txt");
        assert_eq!(nested.open[&0xdc].relative_to, Some(0x70));
    }

    #[test]
    fn a_duplicate_copies_what_it_is_of_and_can_close_its_source() {
        let state = folded(&[
            file(0xcc, 0, "\\Device\\Null"),
            Change::Duplicated {
                from: Some(0xcc),
                to: Some(0xe0),
                closes: true,
            },
            Change::Duplicated {
                from: Some(0x10),
                to: Some(0xe4),
                closes: false,
            },
        ]);
        assert!(!state.open.contains_key(&0xcc), "closed as the source");
        assert_eq!(name(&state.open[&0xe0]), "\\Device\\Null");
        assert_eq!(state.open[&0xe0].opened, 1);
        assert_eq!(
            state.open[&0xe4].kind, None,
            "a copy of a handle never seen"
        );
        assert_eq!(state.open[&0xe4].name, None);
    }

    fn span(state: &Folded, at: u64) -> &Span {
        state
            .memory
            .spans
            .iter()
            .find(|s| s.start <= at && at < s.end)
            .unwrap_or_else(|| panic!("nothing at {at:#x}: {:?}", state.memory.spans))
    }

    /// The unpacking pattern: allocated read-write, made executable later, by a second call the
    /// region names separately.
    #[test]
    fn a_region_keeps_the_call_that_allocated_it_and_the_one_that_last_protected_it() {
        let state = folded(&[
            Change::Allocated {
                base: 0x1_0000,
                size: 0x1000,
                reserve: true,
                commit: true,
                protect: 0x04,
            },
            Change::Protected {
                base: 0x1_0000,
                size: 0x1000,
                protect: 0x20,
            },
        ]);
        let region = span(&state, 0x1_0000);
        assert_eq!((region.start, region.end), (0x1_0000, 0x1_1000));
        assert_eq!(region.protect, Some(0x20));
        assert_eq!(region.allocation_protect, Some(0x04));
        assert_eq!(region.allocation_base, Some(0x1_0000));
        assert_eq!(region.backing, Backing::Private);
        assert_eq!((region.created, region.protected), (stamp(0), stamp(1)));
    }

    #[test]
    fn protecting_part_of_a_region_splits_it() {
        let state = folded(&[
            Change::Allocated {
                base: 0x1_0000,
                size: 0x3000,
                reserve: true,
                commit: true,
                protect: 0x04,
            },
            Change::Protected {
                base: 0x1_1000,
                size: 0x1000,
                protect: 0x20,
            },
        ]);
        let shape: Vec<(u64, u64, Option<u32>)> = state
            .memory
            .spans
            .iter()
            .map(|s| (s.start, s.end, s.protect))
            .collect();
        assert_eq!(
            shape,
            [
                (0x1_0000, 0x1_1000, Some(0x04)),
                (0x1_1000, 0x1_2000, Some(0x20)),
                (0x1_2000, 0x1_3000, Some(0x04)),
            ]
        );
        assert!(
            state
                .memory
                .spans
                .iter()
                .all(|s| s.allocation_base == Some(0x1_0000))
        );
    }

    /// A thread's stack is reserved by the kernel, so its growth commits into a reservation the
    /// fold never saw: a region, with no allocation base to claim.
    #[test]
    fn a_commit_into_an_unseen_reservation_is_a_region_without_a_base() {
        let state = folded(&[
            Change::Allocated {
                base: 0x2_0000,
                size: 0x6000,
                reserve: false,
                commit: true,
                protect: 0x104,
            },
            Change::Protected {
                base: 0x9_0000,
                size: 0x1000,
                protect: 0x02,
            },
        ]);
        let stack = span(&state, 0x2_0000);
        assert_eq!(stack.allocation_base, None);
        assert_eq!(stack.backing, Backing::Private);
        assert_eq!(stack.created, stamp(0));
        let protected = span(&state, 0x9_0000);
        assert_eq!(protected.backing, Backing::Unknown);
        assert_eq!((protected.created, protected.protected), (None, stamp(1)));
    }

    /// `VirtualAlloc(NULL, size, MEM_COMMIT, ...)` reaches the kernel with `MEM_COMMIT` alone,
    /// which reserves as well when it is given no base: an allocation of its own. Given a base, it
    /// commits into a reservation already there; given one that did not read, which it did is
    /// unknown.
    #[test]
    fn a_commit_given_no_base_reserves_as_well() {
        let words: Vec<Option<u64>> = [u64::MAX, 0x100, 0, 0x108, MEM_COMMIT, 4]
            .into_iter()
            .map(Some)
            .collect();
        let tracked = tracked("ntdll!NtAllocateVirtualMemory").expect("a tracked stub");
        let committed = |given: Vec<(u64, u64)>| match at_call(&Memory(given), 8, &words, tracked) {
            AtCall::Done(read) => read,
            AtCall::Pending(pending) => at_return(pending, &mut |address| {
                Some(Slot::Known(if address == 0x100 {
                    0x6_0000
                } else {
                    0x2000
                }))
            }),
        };
        let allocated = |reserve| {
            Read::Changed(Change::Allocated {
                base: 0x6_0000,
                size: 0x2000,
                reserve,
                commit: true,
                protect: 4,
            })
        };
        assert_eq!(
            committed(vec![(0x100, 0)]),
            allocated(true),
            "given no base"
        );
        assert_eq!(
            committed(vec![(0x100, 0x6_0000)]),
            allocated(false),
            "given one"
        );
        assert_eq!(
            committed(Vec::new()),
            Read::Unread,
            "given one that did not read"
        );
        assert_eq!(
            reserves(MEM_COMMIT | MEM_RESERVE, || panic!("not read")),
            Some(true)
        );
        assert_eq!(
            reserves(0x8_0000, || panic!("not read")),
            Some(false),
            "MEM_RESET"
        );
    }

    /// A view of a section created `SEC_RESERVE` over the page file is reserved until a page is
    /// committed into it, but for what the map itself committed; over a file the flag does nothing.
    #[test]
    fn a_view_of_a_reserved_section_is_committed_only_where_something_committed_it() {
        // The decode: the flag kept for a page-file section only, and `CommitSize` read where the
        // call takes one.
        let memory = Memory(vec![(0x100, 0x88), (0x200, 0x2_0000), (0x208, 0x4000)]);
        let created = |file| match effect(
            &memory,
            8,
            "ntdll!NtCreateSection",
            &[0x100, 0xf_001f, 0, 0, 4, SEC_RESERVE, file],
        ) {
            Read::Changed(Change::Opened(opened)) => opened[0].reserve,
            other => panic!("{other:?}"),
        };
        assert!(created(0), "over the page file");
        assert!(!created(0x44), "over a file");
        let mapped = |commit| {
            Read::Changed(Change::Mapped {
                section: 0x88,
                base: 0x2_0000,
                size: 0x4000,
                protect: 4,
                commit,
            })
        };
        assert_eq!(
            effect(
                &memory,
                8,
                "ntdll!NtMapViewOfSection",
                &[0x88, u64::MAX, 0x200, 0, 0x1800, 0, 0x208, 1, 0, 4]
            ),
            mapped(0x1800)
        );
        assert_eq!(
            effect(
                &memory,
                8,
                "ntdll!NtMapViewOfSectionEx",
                &[0x88, u64::MAX, 0x200, 0, 0x208, 0, 4, 0, 0]
            ),
            mapped(0),
            "a call with no CommitSize commits none"
        );

        // The fold.
        let section = |reserve| {
            Change::Opened(vec![Opening {
                handle: 0x88,
                kind: "Section",
                name: None,
                image: false,
                file: None,
                reserve,
            }])
        };
        let view = |commit| Change::Mapped {
            section: 0x88,
            base: 0x2_0000,
            size: 0x4000,
            protect: 4,
            commit,
        };
        let state = folded(&[section(true), view(0x1800)]);
        let head = span(&state, 0x2_0000);
        assert_eq!(
            (head.end, head.committed, head.protect),
            (0x2_2000, true, Some(4)),
            "what the map committed, to the page"
        );
        let rest = span(&state, 0x2_2000);
        assert_eq!(
            (rest.end, rest.committed, rest.protect),
            (0x2_4000, false, None)
        );
        assert_eq!(
            (rest.allocation_base, rest.allocation_protect),
            (Some(0x2_0000), Some(4))
        );
        let page = Change::Allocated {
            base: 0x2_1000,
            size: 0x1000,
            reserve: false,
            commit: true,
            protect: 4,
        };
        let state = folded(&[section(true), view(0), page.clone()]);
        assert!(!span(&state, 0x2_0000).committed);
        assert!(
            span(&state, 0x2_1000).committed,
            "the page committed into it"
        );
        assert!(!span(&state, 0x2_2000).committed);
        let state = folded(&[
            section(true),
            view(0),
            page,
            Change::Unmapped {
                base: 0x2_0000,
                image: None,
            },
        ]);
        assert!(
            state.memory.spans.is_empty(),
            "unmapped whole: {:?}",
            state.memory.spans
        );
        let state = folded(&[section(false), view(0)]);
        assert_eq!(state.memory.spans.len(), 1, "{:?}", state.memory.spans);
        assert!(span(&state, 0x2_3000).committed, "any other section's view");
    }

    #[test]
    fn freeing_releases_or_decommits_and_counts_what_it_never_saw() {
        let allocated = Change::Allocated {
            base: 0x1_0000,
            size: 0x2000,
            reserve: true,
            commit: true,
            protect: 0x04,
        };
        let decommitted = folded(&[
            allocated.clone(),
            Change::Freed {
                base: 0x1_0000,
                size: 0x1000,
                release: false,
            },
        ]);
        assert!(!span(&decommitted, 0x1_0000).committed);
        assert_eq!(span(&decommitted, 0x1_0000).protect, None);
        assert!(span(&decommitted, 0x1_1000).committed);

        let released = folded(&[
            allocated,
            Change::Freed {
                base: 0x1_0000,
                size: 0x2000,
                release: true,
            },
            Change::Freed {
                base: 0x5_0000,
                size: 0x1000,
                release: true,
            },
        ]);
        assert!(released.memory.spans.is_empty());
        assert_eq!(released.unmatched_memory, 1);
        assert_eq!(released.unmatched_handles, 0);
    }

    #[test]
    fn a_view_of_an_image_section_is_an_image_named_by_its_file() {
        let state = folded(&[
            file(0xa0, 0, "\\??\\C:\\work\\payload.dll"),
            Change::Opened(vec![Opening {
                handle: 0xa4,
                kind: "Section",
                name: Some(ObjectName {
                    root: 0,
                    name: Named::None,
                }),
                image: true,
                file: Some(0xa0),
                reserve: false,
            }]),
            Change::Mapped {
                section: 0xa4,
                base: 0x7ff0_0000,
                size: 0x5000,
                protect: 0x04,
                commit: 0,
            },
            Change::Mapped {
                section: 0x99,
                base: 0x40_0000,
                size: 0x1000,
                protect: 0x02,
                commit: 0,
            },
        ]);
        let image = span(&state, 0x7ff0_0000);
        assert_eq!(image.backing, Backing::Image);
        assert_eq!(image.image.as_deref(), Some("\\??\\C:\\work\\payload.dll"));
        assert_eq!(
            image.protect, None,
            "a section's protections, not the one passed"
        );
        let data = span(&state, 0x40_0000);
        assert_eq!((data.backing, data.protect), (Backing::Mapped, Some(0x02)));

        let unmapped = {
            let mut state = state;
            state.apply(
                4,
                &Change::Unmapped {
                    base: 0x7ff0_0000,
                    image: None,
                },
            );
            state.apply(
                5,
                &Change::Unmapped {
                    base: 0x1234_0000,
                    image: None,
                },
            );
            state
        };
        assert!(unmapped.memory.spans.iter().all(|s| s.start != 0x7ff0_0000));
        assert_eq!(unmapped.unmatched_memory, 1);
    }

    /// Every loaded module is an image region, whether or not a recorded call mapped it, and a
    /// region a call made inside one is part of that image.
    #[test]
    fn modules_are_images_and_cover_what_was_changed_inside_them() {
        let state = folded(&[Change::Protected {
            base: 0x18_1000,
            size: 0x1000,
            protect: 0x04,
        }]);
        let modules = [Module {
            base: 0x18_0000,
            end: 0x18_4000,
            image: "C:\\Windows\\System32\\ntdll.dll".into(),
        }];
        type Shape = (u64, u64, Backing, Option<u64>, Option<u32>);
        let shape: Vec<Shape> = regions(state.memory, &modules)
            .into_iter()
            .map(|s| (s.start, s.end, s.backing, s.allocation_base, s.protect))
            .collect();
        assert_eq!(
            shape,
            [
                (0x18_0000, 0x18_1000, Backing::Image, Some(0x18_0000), None),
                (
                    0x18_1000,
                    0x18_2000,
                    Backing::Image,
                    Some(0x18_0000),
                    Some(0x04)
                ),
                (0x18_2000, 0x18_4000, Backing::Image, Some(0x18_0000), None),
            ]
        );
    }

    #[test]
    fn calls_are_applied_once_returned_and_in_the_order_they_returned() {
        let at = |sequence| TtdPosition { sequence, steps: 0 };
        let call = |start, end| TtdCall {
            function: "ntdll!NtClose".into(),
            function_address: 0,
            return_address: 0,
            return_value: Some(0),
            return_unread: false,
            parameters: Vec::new(),
            thread_id: 1,
            unique_thread_id: 1,
            start: at(start),
            end: Some(at(end)),
        };
        // The first call starts first and returns last, as a call on one thread can around a
        // shorter one on another.
        let calls = [call(1, 5), call(2, 3)];
        assert_eq!(applied(&calls, at(4)), [1], "the first has not returned");
        assert_eq!(
            applied(&calls, at(5)),
            [1, 0],
            "returned at the position itself"
        );
        assert!(applied(&calls, at(2)).is_empty());
        // One that never returned is not applied anywhere, the end of the recording included.
        let running = TtdCall {
            end: None,
            ..call(1, 1)
        };
        let calls = [running, call(2, 3)];
        assert_eq!(applied(&calls, at(u64::MAX)), [1]);
    }

    /// Pointer-sized values at addresses, as a call's out-pointers find them where it returned.
    struct Memory(Vec<(u64, u64)>);

    impl ttd_args::Machine for Memory {
        fn read(&self, address: u64, size: usize) -> Option<Vec<u8>> {
            let (_, value) = self.0.iter().find(|(at, _)| *at == address)?;
            Some(value.to_le_bytes()[..size].to_vec())
        }
        fn register(&self, _: &str) -> Option<u64> {
            None
        }
        fn symbol(&self, _: u64) -> Option<String> {
            None
        }
    }

    /// `at_call` then, where it leaves out-pointers, `at_return`: one call read whole.
    fn effect(memory: &Memory, pointer: u64, function: &str, words: &[u64]) -> Read {
        let tracked = tracked(function).expect("a tracked stub");
        let words: Vec<Option<u64>> = words.iter().copied().map(Some).collect();
        match at_call(memory, pointer, &words, tracked) {
            AtCall::Done(read) => read,
            AtCall::Pending(pending) => at_return(pending, &mut |address| {
                read_word(memory, address, pointer).map(Slot::Known)
            }),
        }
    }

    #[test]
    fn a_slot_that_reads_the_same_across_the_call_is_settled_by_the_programs_next_read() {
        let never = || -> Next { panic!("asked although the return already said") };
        assert_eq!(
            settle(Some(0), Some(0xcc), never),
            Some(Slot::Known(0xcc)),
            "changed across the call: the call's"
        );
        // Measured: recorded beside two other recordings, `NtCreateFile`'s handle read NULL at the
        // call and at the return, and the program's next access was a read of the real one.
        assert_eq!(
            settle(Some(0), Some(0), || Next::Read(0xd8)),
            Some(Slot::Known(0xd8))
        );
        // A commit at the base it was given writes that base back: the same, and written over
        // before it is read again.
        assert_eq!(
            settle(Some(0x6000), Some(0x6000), || Next::Other),
            Some(Slot::Unconfirmed(0x6000))
        );
        // Unreadable at the call: the return alone cannot say.
        assert_eq!(
            settle(None, Some(0x104), || Next::Read(0x104)),
            Some(Slot::Known(0x104))
        );
        assert_eq!(settle(None, None, || Next::Other), None);
    }

    #[test]
    fn a_handle_that_cannot_be_confirmed_is_unread_and_a_base_that_cannot_still_applies() {
        // The base the commit below was given, which decides it commits into a reservation.
        let given = Memory(vec![(0x100, 0x6_0000)]);
        let pending = |tracked_name: &str, words: &[u64]| {
            let tracked = tracked(tracked_name).expect("a tracked stub");
            let words: Vec<Option<u64>> = words.iter().copied().map(Some).collect();
            match at_call(&given, 8, &words, tracked) {
                AtCall::Pending(pending) => pending,
                AtCall::Done(read) => panic!("{tracked_name} settled at the call: {read:?}"),
            }
        };
        let open = pending("ntdll!NtOpenKey", &[0x100, 0x2_0019, 0]);
        assert_eq!(
            at_return(open, &mut |_| Some(Slot::Unconfirmed(0))),
            Read::Unread
        );
        let commit = pending(
            "ntdll!NtAllocateVirtualMemory",
            &[u64::MAX, 0x100, 0, 0x108, MEM_COMMIT, 4],
        );
        assert_eq!(
            at_return(commit, &mut |address| Some(Slot::Unconfirmed(
                if address == 0x100 { 0x6_0000 } else { 0x6000 }
            ))),
            Read::Changed(Change::Allocated {
                base: 0x6_0000,
                size: 0x6000,
                reserve: false,
                commit: true,
                protect: 4,
            })
        );
    }

    #[test]
    fn a_zero_base_or_size_is_a_write_the_recording_does_not_hold() {
        let tracked = tracked("ntdll!NtAllocateVirtualMemory").expect("a tracked stub");
        let words: Vec<Option<u64>> = [u64::MAX, 0x100, 0, 0x108, MEM_COMMIT | MEM_RESERVE, 4]
            .into_iter()
            .map(Some)
            .collect();
        let allocate = || match at_call(&Memory(Vec::new()), 8, &words, tracked) {
            AtCall::Pending(pending) => pending,
            AtCall::Done(read) => panic!("settled at the call: {read:?}"),
        };
        let returned = |base: u64, size: u64| {
            at_return(allocate(), &mut |address| {
                Some(Slot::Unconfirmed(if address == 0x100 {
                    base
                } else {
                    size
                }))
            })
        };
        assert_eq!(returned(0, 0x6000), Read::Unread, "the NULL base it passed");
        assert_eq!(returned(0x6_0000, 0), Read::Unread, "a size of nothing");
        assert!(matches!(returned(0x6_0000, 0x6000), Read::Changed(_)));
    }

    #[test]
    fn a_call_that_failed_is_not_read() {
        assert!(succeeded(Some(0)));
        assert!(succeeded(Some(0x4000_0035)), "an informational status");
        assert!(
            !succeeded(Some(0xc000_0034)),
            "STATUS_OBJECT_NAME_NOT_FOUND"
        );
        assert!(
            !succeeded(Some(0xffff_ffff_c000_0034)),
            "the same, sign-extended in a 64-bit register"
        );
        assert!(!succeeded(Some(0x8000_0005)), "a warning is not a success");
        assert!(!succeeded(None), "no return was recorded");

        assert_eq!(
            by_status(None, Does::Closes),
            Some(Read::Unread),
            "no status recorded: whether it did anything is not known"
        );
        assert_eq!(
            by_status(Some(0xc000_0008), Does::Closes),
            Some(Read::Changed(Change::Nothing))
        );
        assert_eq!(by_status(Some(0), Does::Closes), None, "read what it did");
        assert_eq!(
            by_status(Some(0xc000_0008), Does::Duplicates),
            None,
            "failed, and may still have closed its source"
        );
    }

    #[test]
    fn a_failed_duplicate_still_closes_a_source_it_was_asked_to() {
        const ME: u64 = u64::MAX;
        let words = |process: u64, options: u64| -> Vec<Option<u64>> {
            [process, 0x44, ME, 0x100, 0, 0, options].map(Some).to_vec()
        };
        assert_eq!(
            failed_duplicate(&words(ME, DUPLICATE_CLOSE_SOURCE), 8),
            Read::Changed(Change::Closed(0x44))
        );
        assert_eq!(
            failed_duplicate(&words(ME, 0), 8),
            Read::Changed(Change::Nothing),
            "not asked to close it"
        );
        assert_eq!(
            failed_duplicate(&words(0x1c4, DUPLICATE_CLOSE_SOURCE), 8),
            Read::Changed(Change::Nothing),
            "another process's handle"
        );
        let mut options_unread = words(ME, DUPLICATE_CLOSE_SOURCE);
        options_unread[6] = None;
        assert_eq!(failed_duplicate(&options_unread, 8), Read::Unread);
    }

    #[test]
    fn a_memory_call_on_another_process_changes_nothing_here() {
        const ME: u64 = u64::MAX;
        const OTHER: u64 = 0x1c4;
        // The base and the size each call passes by address, as the kernel left them.
        let memory = Memory(vec![(0x100, 0x2_0000), (0x108, 0x1000)]);
        let protect = 0x20;
        type Words = fn(u64) -> Vec<u64>;
        let calls: [(&str, Words, Change); 5] = [
            (
                "ntdll!NtAllocateVirtualMemory",
                |process| vec![process, 0x100, 0, 0x108, MEM_COMMIT | MEM_RESERVE, 4],
                Change::Allocated {
                    base: 0x2_0000,
                    size: 0x1000,
                    reserve: true,
                    commit: true,
                    protect: 4,
                },
            ),
            (
                "ntdll!NtProtectVirtualMemory",
                |process| vec![process, 0x100, 0x108, 0x20, 0x110],
                Change::Protected {
                    base: 0x2_0000,
                    size: 0x1000,
                    protect,
                },
            ),
            (
                "ntdll!NtFreeVirtualMemory",
                |process| vec![process, 0x100, 0x108, MEM_RELEASE],
                Change::Freed {
                    base: 0x2_0000,
                    size: 0x1000,
                    release: true,
                },
            ),
            (
                "ntdll!NtMapViewOfSection",
                |process| vec![0x88, process, 0x100, 0, 0, 0, 0x108, 1, 0, 4],
                Change::Mapped {
                    section: 0x88,
                    base: 0x2_0000,
                    size: 0x1000,
                    protect: 4,
                    commit: 0,
                },
            ),
            (
                "ntdll!NtUnmapViewOfSection",
                |process| vec![process, 0x2_0000],
                Change::Unmapped {
                    base: 0x2_0000,
                    image: None,
                },
            ),
        ];
        for (function, words, change) in calls {
            assert_eq!(
                effect(&memory, 8, function, &words(ME)),
                Read::Changed(change),
                "{function} on this process"
            );
            assert_eq!(
                effect(&memory, 8, function, &words(OTHER)),
                Read::Changed(Change::Nothing),
                "{function} on another"
            );
            // A process word that did not read is not another process.
            let unread: Vec<Option<u64>> = words(ME)
                .into_iter()
                .map(|w| (w != ME).then_some(w))
                .collect();
            assert!(
                matches!(
                    at_call(&memory, 8, &unread, tracked(function).expect("tracked")),
                    AtCall::Done(Read::Unread)
                ),
                "{function} on a process that did not read"
            );
        }
        // A 32-bit process's pseudo-handle is all ones in 32 bits.
        let memory = Memory(vec![(0x100, 0x2_0000), (0x108, 0x1000)]);
        assert_ne!(
            effect(
                &memory,
                4,
                "ntdll!NtUnmapViewOfSection",
                &[0xffff_ffff, 0x2_0000]
            ),
            Read::Changed(Change::Nothing)
        );

        // A handle duplicated in from another process is a new handle here, of nothing known; one
        // duplicated out of this process and closing its source is a close here and nothing else.
        let memory = Memory(vec![(0x100, 0x2a8)]);
        let duplicate = |source_process, target_process, options| {
            effect(
                &memory,
                8,
                "ntdll!NtDuplicateObject",
                &[source_process, 0x44, target_process, 0x100, 0, 0, options],
            )
        };
        assert_eq!(
            duplicate(OTHER, ME, DUPLICATE_CLOSE_SOURCE),
            Read::Changed(Change::Duplicated {
                from: None,
                to: Some(0x2a8),
                closes: false
            })
        );
        assert_eq!(
            duplicate(ME, OTHER, DUPLICATE_CLOSE_SOURCE),
            Read::Changed(Change::Duplicated {
                from: Some(0x44),
                to: None,
                closes: true
            })
        );
        let target_unread = [
            Some(ME),
            Some(0x44),
            None,
            Some(0x100),
            Some(0),
            Some(0),
            Some(0),
        ];
        assert!(
            matches!(
                at_call(
                    &memory,
                    8,
                    &target_unread,
                    tracked("ntdll!NtDuplicateObject").expect("tracked")
                ),
                AtCall::Done(Read::Unread)
            ),
            "a target process that did not read"
        );
    }

    #[test]
    fn an_answer_is_complete_only_if_every_call_to_its_position_was_listed_and_read() {
        assert!(complete(true, 3, 3, false, 0));
        assert!(
            !complete(false, 3, 3, false, 0),
            "the listing was cut short"
        );
        assert!(
            !complete(true, 2, 3, false, 0),
            "reading stopped before the position"
        );
        assert!(!complete(true, 3, 3, true, 0), "a read failed");
        assert!(
            !complete(true, 3, 3, false, 1),
            "a call's effect was not read"
        );
    }

    #[test]
    fn a_module_is_loaded_between_its_load_and_unload_events() {
        let module = Module {
            base: 0x10_0000,
            end: 0x10_8000,
            image: "a.dll".into(),
        };
        let at = |sequence| TtdPosition { sequence, steps: 0 };
        let events = [
            (at(2), ModuleEvent::Loaded(module.clone())),
            (at(9), ModuleEvent::Unloaded(0x10_0000)),
        ];
        assert!(modules_at(&events, at(1)).is_empty());
        assert_eq!(modules_at(&events, at(5)), [module]);
        assert!(modules_at(&events, at(9)).is_empty());
    }

    #[test]
    fn unmapping_an_image_mapped_before_the_recording_clears_all_of_it() {
        let at = |sequence| TtdPosition { sequence, steps: 0 };
        let call = |start, end| TtdCall {
            function: "ntdll!NtUnmapViewOfSection".into(),
            function_address: 0,
            return_address: 0,
            return_value: Some(0),
            return_unread: false,
            parameters: Vec::new(),
            thread_id: 1,
            unique_thread_id: 1,
            start: at(start),
            end: Some(at(end)),
        };
        let dll = Module {
            base: 0x7ff0_0000,
            end: 0x7ff0_9000,
            image: "old.dll".into(),
        };
        // As TTD logs it: the unload well before the unmap that removes the image.
        let smaller = Module {
            end: 0x7ff0_2000,
            image: "new.dll".into(),
            ..dll.clone()
        };
        let events = vec![
            (at(1), ModuleEvent::Loaded(dll.clone())),
            (at(5), ModuleEvent::Unloaded(dll.base)),
            (at(20), ModuleEvent::Loaded(smaller)),
        ];
        let whole = Some((dll.base, dll.end));
        assert_eq!(
            image_at(&events, dll.base, &call(8, 10)),
            whole,
            "unloaded before the unmap"
        );
        let inside = [
            (at(1), ModuleEvent::Loaded(dll.clone())),
            (at(9), ModuleEvent::Unloaded(dll.base)),
        ];
        assert_eq!(
            image_at(&inside, dll.base, &call(8, 10)),
            whole,
            "or inside it"
        );
        assert_eq!(
            image_at(&events, 0x7ff0_2000, &call(8, 10)),
            whole,
            "any address in it"
        );
        assert_eq!(
            image_at(&events, dll.base, &call(21, 22)),
            Some((dll.base, 0x7ff0_2000)),
            "a later load at the address replaces it"
        );
        assert_eq!(image_at(&events, 0x7ff1_0000, &call(8, 10)), None);

        // Two protection changes inside it, which no recorded call mapped, then the unmap.
        let protected = [
            Change::Protected {
                base: 0x7ff0_1000,
                size: 0x1000,
                protect: 0x04,
            },
            Change::Protected {
                base: 0x7ff0_5000,
                size: 0x1000,
                protect: 0x40,
            },
        ];
        let unmapped = |image| {
            let mut changes = protected.to_vec();
            changes.push(Change::Unmapped {
                base: dll.base,
                image,
            });
            folded(&changes)
        };
        let state = unmapped(image_at(&events, dll.base, &call(8, 10)));
        assert!(state.memory.spans.is_empty(), "{:?}", state.memory.spans);
        assert_eq!(
            state.unmatched_memory, 1,
            "an unmap of a view never seen mapped"
        );
        let unknown = unmapped(None);
        assert_eq!(
            unknown.memory.spans.len(),
            2,
            "with no extent, only a span at the address goes"
        );
    }

    #[test]
    fn an_unread_call_is_counted_as_unread_and_not_as_applied() {
        let reads = [
            Read::Changed(file(0xcc, 0, "\\Device\\Null")),
            Read::Unread,
            Read::Changed(Change::Nothing),
        ];
        let (state, applied, unread) = fold(&reads, &[0, 1, 2]);
        assert_eq!((applied, unread), (2, 1));
        assert!(state.open.contains_key(&0xcc));
    }

    #[test]
    fn a_timeline_answers_only_for_the_trace_it_was_listed_from() {
        let one = Some(vec!["C:\\traces\\one01.run".to_string()]);
        let other = Some(vec!["C:\\traces\\other01.run".to_string()]);
        assert!(same_trace(&one, &one.clone()));
        assert!(
            !same_trace(&one, &other),
            "another recording, opened in the same worker"
        );
        assert!(!same_trace(&one, &None), "the engine would not name it");
        assert!(!same_trace(&None, &None));
    }

    #[test]
    fn a_map_is_complete_only_if_the_calls_it_was_rebuilt_from_were_read() {
        let view = |complete| View {
            calls: &[],
            folded: Folded::default(),
            modules: Vec::new(),
            recorded: structured::RecordedState {
                position: "5:0".into(),
                applied: 0,
                unread: 1,
                unmatched: 0,
                later: 0,
                complete,
                halted: None,
                failed: None,
                replay: None,
            },
        };
        let process = structured::ProcessIdentity {
            engine_id: 0,
            system_id: 4,
            selected: true,
            peb: None,
            inspection_error: None,
        };
        for address in [None, Some(0x1000)] {
            let map = |complete| memory_map(view(complete), process.clone(), address, 0, None, 10);
            assert!(map(true).complete, "{address:?}");
            assert!(
                !map(false).complete,
                "a range walked whole over a map not read whole: {address:?}"
            );
        }
    }
}
