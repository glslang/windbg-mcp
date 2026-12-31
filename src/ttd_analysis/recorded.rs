//! What `ttd_origin` says of where bytes came from, held against a recording.
//!
//! The unit tests beside the code pin what each rule is, on instructions and timelines written out
//! by hand. Whether the rules are true of what a processor did is a question for a recording, and
//! this asks it of a sample of one, from a clock rather than a count:
//!
//! - **Every hop**, a byte at a time. A byte copied, loaded or stored has to be the byte it is
//!   said to come from. A byte of a listed register that is said to be kept has to be unchanged. A
//!   byte computed has to come out the same whenever its inputs do, or an input is missing; a
//!   constant is the case of none. The flags are an input where the hop's note names them, and any
//!   other thing a note says is not traced leaves the byte unchecked.
//! - **Every register that changed**, which has to be one the instruction is listed as writing, or
//!   one an instruction that was not decoded is allowed to have written. The hunt goes by that.
//! - **Every exclusive store that says it failed**, which has to have left the memory as it was,
//!   and is not to be taken for what wrote it.
//! - **Every hunt** for a register's writer, from the end of some of those runs. It cannot name an
//!   instruction before the last one the register was seen to change over.
//! - **Loads**, traced one step back. The writer has to be the last write TTD lists before the
//!   load, of those that were made, and to leave what TTD recorded the load reading; where the
//!   bytes are put down to an unrecorded write, that last one has to have left others. (What a
//!   write left is read from the replay: the value TTD lists with one is at times what was there
//!   before it.)
//!
//! Nothing here is a second opinion on *which* instruction is meant to be a move: a move called a
//! computation passes, its inputs being what it read. That is what the unit tests are for.
//!
//! Gated on the recording, any `.run` file:
//!
//! ```text
//! $env:WINDBG_MCP_SMOKE_TTD_ORIGIN = "C:\traces\app01.run"
//! cargo test --bins what_is_said_of_a_recording -- --nocapture
//! ```
//!
//! It needs the engine bundle with its `ttd` directory beside this test binary, whose path `cargo
//! test --bins --no-run` prints. Run it by itself, as above: DbgEng holds one debuggee to a process,
//! and `sksym`'s gated test opens another.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::*;
use structured::OriginHow as How;

type State = HashMap<String, Vec<u8>>;

struct Recording {
    e: DebugEngine,
    set: InstructionSet,
    /// The registers asked about, with how many of each one's bytes the engine gives.
    registers: Vec<(String, u32)>,
    first: TtdPosition,
    last: TtdPosition,
}

impl Recording {
    fn open(path: &str) -> Self {
        let e = DebugEngine::new();
        e.open_trace(path).unwrap();
        e.wait_for_event(60_000).unwrap();
        let set = e.instruction_set();
        let numbered = |letters: &str, count: u32, width: u32| -> Vec<(String, u32)> {
            (0..count)
                .filter(|n| register_views(set, &format!("{letters}{n}")).is_some())
                .map(|n| (format!("{letters}{n}"), width))
                .collect()
        };
        let named = |names: &[&str], width: u32| -> Vec<(String, u32)> {
            names.iter().map(|name| (name.to_string(), width)).collect()
        };
        let registers = match set {
            InstructionSet::Arm64 => [
                numbered("x", 31, 8),
                named(&["sp"], 8),
                numbered("v", 32, 16),
            ]
            .concat(),
            InstructionSet::Amd64 => [
                named(&["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"], 8),
                numbered("r", 16, 8),
                numbered("zmm", 16, 16),
            ]
            .concat(),
            _ => [
                named(&["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"], 4),
                numbered("zmm", 8, 16),
            ]
            .concat(),
        };
        let (first, last) = e.ttd_lifetime().unwrap();
        Self {
            e,
            set,
            registers,
            first,
            last,
        }
    }

    /// Every register where `ran` is about to run, and the flags as `flags`.
    fn state(&self, ran: &TtdMemoryAccess) -> Option<State> {
        self.e.ttd_seek(ran.start).ok()?;
        select_thread(&self.e, ran.thread_id)
            .ok()
            .filter(|there| *there)?;
        let read = |(full, width): &(String, u32)| {
            Some((
                full.clone(),
                register_bytes(&self.e, self.set, full, 0, *width)?,
            ))
        };
        let mut state: State = self
            .registers
            .iter()
            .filter(|(full, _)| !full.starts_with('v'))
            .filter_map(read)
            .collect();
        if self.set == InstructionSet::Arm64 {
            // The vector registers all at once: the engine takes as long over one.
            for register in self.e.register_values().ok()? {
                if let Some(number) = register.name.strip_prefix('q')
                    && let RegisterValue::Bytes(bytes) = register.value
                {
                    state.insert(format!("v{number}"), bytes);
                }
            }
        }
        let flags = match self.set {
            InstructionSet::Arm64 => "cpsr",
            _ => "efl",
        };
        if let Ok(flags) = self.e.integer_register(flags) {
            state.insert("flags".into(), flags.to_le_bytes().to_vec());
        }
        Some(state)
    }

    fn memory(&self) -> Shown<'_> {
        Shown {
            e: &self.e,
            set: self.set,
            budget: &|| Some(60_000),
            halt: &|| None,
        }
    }

    /// What the first 150 steps of a sequence did of the kinds `mask` names.
    fn window(&self, sequence: u64, mask: TtdAccessMask) -> Vec<TtdMemoryAccess> {
        let at = |steps| TtdPosition { sequence, steps };
        self.e
            .ttd_accesses_in(0..u64::MAX, at(0), at(150), mask)
            .unwrap_or_default()
    }

    /// The sequences of the recording, in the order of [`evenly`].
    fn sequences(&self) -> impl Iterator<Item = u64> + use<> {
        let first = self.first.sequence;
        evenly(self.last.sequence - first).map(move |at| first + at)
    }
}

/// Every number below `count` once, in an order that covers them evenly wherever it is left off.
/// The multiples of a prime reach every one unless it divides `count`. Where all three of these do,
/// and `count` is then 2,837,407 or a multiple of it, the numbers are taken in order.
fn evenly(count: u64) -> impl Iterator<Item = u64> {
    let stride = [137, 139, 149]
        .into_iter()
        .find(|prime| !count.is_multiple_of(*prime))
        .unwrap_or(1);
    (0..count).map(move |pick| pick * stride % count)
}

/// How often each thing was seen, and what was wrong, by instruction and with the first case.
#[derive(Default)]
struct Findings {
    seen: BTreeMap<String, u64>,
    wrong: BTreeMap<String, (u64, String)>,
}

impl Findings {
    fn saw(&mut self, what: impl Into<String>) {
        *self.seen.entry(what.into()).or_default() += 1;
    }

    fn wrong(&mut self, what: String, example: String) {
        self.wrong.entry(what).or_insert((0, example)).0 += 1;
    }
}

/// One byte an instruction is said to have written, and what its inputs held before it ran, where
/// all of them could be read.
struct Claim {
    /// `rax` or `memory`, and which byte of it: of the register, or of the memory written.
    place: String,
    byte: u32,
    address: Option<u64>,
    /// What a byte of memory was.
    was: Option<u8>,
    hop: Hop,
    inputs: Option<Vec<u8>>,
    /// The flags, where the hop's note says they went into the byte, and otherwise none.
    flags: Option<Vec<u8>>,
}

/// What each byte came out as, by the instruction that computed it — its code as well as its
/// address, which can be patched between two runs — and what went in.
type Computed = HashMap<(u64, String, String, u32, Vec<u8>), u8>;

/// Whether the decoder says that `ins` writes `full`.
fn is_listed(r: &Recording, ins: &Instruction, full: &str) -> bool {
    let named = |w| decoded_register(r.set, w).is_some_and(|(name, _)| name == full);
    ins.writes.iter().any(named)
}

/// Everything that is said of `ins`, from the state before it.
fn claims(
    r: &Recording,
    ins: &Instruction,
    accesses: &[TtdMemoryAccess],
    then: &State,
) -> (Vec<Claim>, Vec<(String, u32)>) {
    let of = |kind: TtdAccessKind| accesses.iter().filter(move |access| access.kind == kind);
    let listed = |kind: TtdAccessKind| -> Vec<Read> {
        let read = |a: &TtdMemoryAccess| Read {
            address: a.address,
            size: a.size,
        };
        of(kind).map(read).collect()
    };
    let held = |full: &str| number(then.get(full)?);
    let reads = reads_of(r.set, ins, listed(TtdAccessKind::Read), held);
    let writes = listed(TtdAccessKind::Write);
    let memory = |address: u64| {
        of(TtdAccessKind::Read)
            .find(|a| (a.address..a.address + a.size.min(8)).contains(&address))
            .map(|a| a.value.to_le_bytes()[(address - a.address) as usize])
            .or_else(|| r.e.read_memory(address, 1).ok().map(|byte| byte[0]))
    };
    let values = |hop: &Hop| -> Option<Vec<u8>> {
        let mut all = Vec::new();
        for input in &hop.inputs {
            match input {
                Loc::Memory { address, size } => {
                    for at in 0..*size {
                        all.push(memory(address + at)?);
                    }
                }
                Loc::Register { full, offset, size } => all.extend_from_slice(
                    then.get(full)?
                        .get(*offset as usize..(offset + size) as usize)?,
                ),
            }
        }
        Some(all)
    };
    let flags = |hop: &Hop| match &hop.note {
        Some(note) if note.contains("flags") => then.get("flags").cloned(),
        _ => Some(Vec::new()),
    };
    let (mut claims, mut kept) = (Vec::new(), Vec::new());
    for (full, width) in &r.registers {
        if !is_listed(r, ins, full) || !then.contains_key(full) {
            continue;
        }
        for byte in 0..*width {
            let Some(view) = written_view(r.set, ins, full, byte, 1) else {
                kept.push((full.clone(), byte));
                continue;
            };
            let hop = register_hop(r.set, ins, full, byte, 1, &view, &reads);
            claims.push(Claim {
                place: full.clone(),
                byte,
                address: None,
                was: None,
                inputs: values(&hop),
                flags: flags(&hop),
                hop,
            });
        }
    }
    for write in &writes {
        for address in write.address..write.address + write.size.min(64) {
            let whole = store_among(r.set, &writes, address, 1).unwrap_or(*write);
            let hop = memory_hop(r.set, ins, address, 1, whole, &reads);
            claims.push(Claim {
                place: "memory".into(),
                byte: (address - whole.address) as u32,
                address: Some(address),
                was: memory(address),
                inputs: values(&hop),
                flags: flags(&hop),
                hop,
            });
        }
    }
    (claims, kept)
}

/// Why `claim` is not true of `after`, the byte as the instruction left it, where it is not.
fn refuted(
    ran: &TtdMemoryAccess,
    ins: &Instruction,
    claim: &Claim,
    after: u8,
    computed: &mut Computed,
) -> Option<String> {
    let Claim {
        place, byte, hop, ..
    } = claim;
    let note = hop.note.as_deref().unwrap_or_default();
    let said = |what: String| Some(format!("{place}[{byte}] {:?} {what}", hop.how));
    match hop.how {
        // An input can be out of the engine's reach: it gives no more than 16 bytes of `ymm0`.
        How::Copied | How::Loaded | How::Stored => match &claim.inputs {
            Some(inputs) if inputs[..] != [after] => said(format!(
                "from {:?}, which held {inputs:x?}, and is {after:x}",
                hop.inputs
            )),
            _ => None,
        },
        How::Constant | How::Computed => {
            let meant = match () {
                () if note.contains("zero") || note.contains("cleared") => Some(0),
                () if note.contains("every bit set") => Some(0xff),
                () => None,
            };
            if meant.is_some_and(|meant| meant != after) {
                return said(format!("({note}), and is {after:x}"));
            }
            // One of the two bytes it read, whichever the flags chose.
            if hop.how == How::Computed && ins.mnemonic.starts_with("cmov") {
                return match &claim.inputs {
                    Some(inputs) if !inputs.contains(&after) => said(format!(
                        "from {:?}, which held {inputs:x?}, and is {after:x}",
                        hop.inputs
                    )),
                    _ => None,
                };
            }
            // What a note says is not traced or not followed is an input too, and of those only
            // the flags were read.
            let flags = ["set", "sbb", "lahf", "pushf", "cset", "adc"];
            let flags = note == "also read `flags`, which this does not trace"
                || flags.iter().any(|name| ins.mnemonic.starts_with(name));
            if note.contains("more input") || (note.contains("this does not trace") && !flags) {
                return None;
            }
            let key = (
                ran.instruction,
                ins.bytes.clone(),
                place.clone(),
                *byte,
                [claim.inputs.clone()?, claim.flags.clone()?].concat(),
            );
            let known = *computed.entry(key).or_insert(after);
            (known != after).then(|| {
                said(format!(
                    "from {:?} was {known:x}, now {after:x}",
                    hop.inputs
                ))
            })?
        }
        _ => None,
    }
}

/// Checks what is said of each instruction in runs of up to 150, and hunts from the ends of as
/// many of them as a third of the time allows. Answers how many instructions that was.
fn hops(r: &Recording, found: &mut Findings, most: Duration) -> u64 {
    let began = Instant::now();
    let mut computed = Computed::new();
    let mut instructions = 0;
    let (mut hunting, mut rounds) = (Duration::ZERO, 0);
    let data = TtdAccessMask {
        read: true,
        write: true,
        ..TtdAccessMask::default()
    };
    for sequence in r.sequences() {
        if began.elapsed() >= most {
            break;
        }
        let ran = r.window(sequence, EXECUTE);
        let mut accesses: HashMap<TtdPosition, Vec<TtdMemoryAccess>> = HashMap::new();
        for access in r.window(sequence, data) {
            accesses.entry(access.start).or_default().push(access);
        }
        let Some(mut then) = ran.first().and_then(|first| r.state(first)) else {
            continue;
        };
        // The last instruction each register was seen to change over.
        let mut changed: HashMap<String, TtdPosition> = HashMap::new();
        let mut end = &ran[0];
        for pair in ran.windows(2) {
            let (here, next) = (&pair[0], &pair[1]);
            let Ok(ins) = instruction_at(&r.e, here.instruction) else {
                break;
            };
            let of_this = accesses.get(&here.start).map_or(&[][..], Vec::as_slice);
            let (claims, kept) = claims(r, &ins, of_this, &then);
            let Some(now) = r.state(next) else {
                break;
            };
            instructions += 1;
            end = next;
            let name = format!("{} `{}`", ins.mnemonic, ins.text);
            for (full, byte) in kept {
                found.saw("kept");
                let of = |state: &State| state.get(&full).map(|bytes| bytes[byte as usize]);
                if of(&now) != of(&then) {
                    let what = format!("{}: {full}[{byte}] kept, and changed", here.start);
                    found.wrong(name.clone(), what);
                }
            }
            let status = exclusive_status(&ins).and_then(|status| now.get(&status));
            let failed = status.is_some_and(|status| status[..4] != [0; 4]);
            // This leaves the replay at `next`, where it was.
            if status.is_some() && r.memory().made(here.start).unwrap() == failed {
                let what = format!("{}: failed is {failed}, and taken not to be", here.start);
                found.wrong(name.clone(), what);
            }
            for claim in claims {
                let after = match claim.address {
                    Some(address) => r.e.read_memory(address, 1).ok().map(|byte| byte[0]),
                    None => now
                        .get(&claim.place)
                        .map(|bytes| bytes[claim.byte as usize]),
                };
                let Some(after) = after else { continue };
                if failed && claim.address.is_some() {
                    found.saw("Failed");
                    if claim.was != Some(after) {
                        let what = format!("{}: failed, and stored {after:x}", here.start);
                        found.wrong(name.clone(), what);
                    }
                    continue;
                }
                found.saw(format!("{:?}", claim.hop.how));
                if let Some(why) = refuted(here, &ins, &claim, after, &mut computed) {
                    found.wrong(name.clone(), format!("{}: {why}", here.start));
                }
            }
            for (full, bytes) in &now {
                if then.get(full) == Some(bytes) {
                    continue;
                }
                changed.insert(full.clone(), here.start);
                if full == "flags" {
                    continue;
                }
                if !(is_listed(r, &ins, full) || (undecoded(&ins) && may_have_written(&ins, full)))
                {
                    let what = format!("{}: {full} changed, and is not listed", here.start);
                    found.wrong(name.clone(), what);
                }
                // One of A64's vector registers was read above with the rest, and is not in a hunt.
                let alone = register_bytes(&r.e, r.set, full, 0, bytes.len() as u32);
                if alone.as_ref() != Some(bytes) {
                    let what = format!("{}: {full} is {bytes:x?}, read as {alone:x?}", next.start);
                    found.wrong(name.clone(), what);
                }
            }
            then = now;
        }
        if hunting * 3 <= began.elapsed() {
            let start = Instant::now();
            hunts(r, found, end, &changed, rounds, most / 6);
            hunting += start.elapsed();
            rounds += 1;
        }
    }
    instructions
}

/// Hunts for the writer of each register from where `end` is about to run, for as long as `most`.
/// Each round begins with another register, so that being cut short does not always cost the same
/// ones.
fn hunts(
    r: &Recording,
    found: &mut Findings,
    end: &TtdMemoryAccess,
    changed: &HashMap<String, TtdPosition>,
    round: usize,
    most: Duration,
) {
    let began = Instant::now();
    let count = r.registers.len();
    for (full, width) in r
        .registers
        .iter()
        .cycle()
        .skip(round * 37 % count)
        .take(count)
    {
        if began.elapsed() >= most {
            break;
        }
        let replay = Replay {
            e: &r.e,
            set: r.set,
            budget: &|| Some(60_000),
            halt: &|| None,
            thread: end.thread_id,
            full,
            offset: 0,
            size: *width,
            decoded: RefCell::default(),
        };
        let hunt = Hunt {
            timeline: &replay,
            set: r.set,
            thread: end.thread_id,
            full,
            offset: 0,
            size: *width,
            before: end.start,
            now: replay.bytes(end.start).unwrap(),
        };
        let sought = hunt.run().unwrap();
        let named = match &sought {
            Sought::Writer { position, note, .. } => {
                found.saw(match note {
                    None => "hunts that read back to a writer",
                    Some(_) => "hunts that ended on TTD's answer",
                });
                Some(*position)
            }
            Sought::SystemCall(position) => {
                found.saw("hunts that ended on a system call");
                Some(*position)
            }
            Sought::Nothing => {
                found.saw("hunts that found no write");
                None
            }
            // It can still say which instruction to look at, and that is held to the same.
            Sought::Lost { at, .. } => {
                found.saw("hunts that named no writer");
                *at
            }
        };
        if let Some(last) = changed.get(full)
            && named.is_none_or(|named| named < *last)
        {
            let what = format!("from {} changed last at {last}: {sought:?}", end.start);
            found.wrong(format!("the hunt for {full}"), what);
        }
    }
}

/// Traces one load of each sequence a step back. Answers how many that was.
fn loads(r: &Recording, found: &mut Findings, most: Duration) -> u64 {
    let began = Instant::now();
    let mut loads = 0;
    let read = TtdAccessMask {
        read: true,
        ..TtdAccessMask::default()
    };
    for (pick, sequence) in r.sequences().enumerate() {
        if began.elapsed() >= most {
            break;
        }
        let mut reads = r.window(sequence, read);
        reads.retain(|a| a.kind == TtdAccessKind::Read && (1..=8).contains(&a.size));
        if reads.is_empty() {
            continue;
        }
        // Every other time the first, which is where TTD's search has been seen to go wrong.
        let load = reads.swap_remove(pick % 2 * (pick * 31 % reads.len()));
        if place(&r.e, load.start).is_err() {
            continue;
        }
        loads += 1;
        let (address, size) = (load.address, load.size);
        let traced = trace_memory(
            &r.e,
            r.set,
            &|| Some(60_000),
            &|| None,
            address,
            size,
            load.start,
        )
        .unwrap();
        found.saw(format!("loads {:?}", traced.hop.how));
        let name = format!(
            "the load at {} of {size} byte(s) at {}",
            load.start,
            addr(address)
        );
        let held = |at: u64| load.value.to_le_bytes()[(at - address) as usize];
        // The bytes the answer is about, and the last recorded write to any of the load's.
        let owed = |at: u64| {
            traced.hop.rest.iter().any(|rest| {
                matches!(rest, Loc::Memory { address, size } if (*address..address + size).contains(&at))
            })
        };
        let about: Vec<u64> = (address..address + size).filter(|at| !owed(*at)).collect();
        // From TTD's list rather than its search, which is what is being checked.
        let writes = |from, to| {
            r.e.ttd_accesses_in(address..address + size, from, to, TtdAccessMask::WRITES)
                .unwrap()
        };
        let listed = writes(r.first, load.start);
        let mut listed = listed.iter().rev().map(|wrote| wrote.start);
        let wrote = listed.find(|wrote| r.memory().made(*wrote).unwrap());
        if traced.hop.how == How::NoEarlierWrite {
            if let Some(wrote) = wrote {
                found.wrong(name, format!("said to have no write, and {wrote} is one"));
            }
            continue;
        }
        let wrote = wrote.unwrap();
        let next = TtdPosition {
            steps: wrote.steps + 1,
            ..wrote
        };
        // Where the write ended its sequence this comes to the start of the next, to which the
        // kernel may have written since. The replay is at the write now, and from there it can show
        // what was in that memory at another time (see `ttd_seek`). From the end it does not.
        let ended = r.e.ttd_seek(next).is_err();
        if ended {
            let _ = r.e.ttd_seek(r.last);
            let _ = r.e.ttd_seek(next);
        }
        let left: Vec<Option<u8>> = (address..address + size)
            .map(|at| r.e.read_memory(at, 1).ok().map(|byte| byte[0]))
            .collect();
        let left = |at: u64| left[(at - address) as usize];
        match traced.writer {
            Some((position, _)) => {
                if position != wrote {
                    found.wrong(name, format!("put down to {position}, not {wrote}"));
                } else if let Some(at) = about
                    .iter()
                    .find(|at| left(**at).is_some_and(|left| left != held(**at)))
                {
                    let what = format!("{wrote} left another byte at {}", addr(*at));
                    found.wrong(name, what);
                }
            }
            None => {
                if !ended && about.iter().all(|at| left(*at) == Some(held(*at))) {
                    found.wrong(name, format!("said to be unrecorded, and {wrote} left it"));
                }
            }
        }
    }
    loads
}

#[test]
fn every_sequence_is_picked_once() {
    for count in [0, 1, 137, 138, 9_453, 137 * 139, 137 * 139 * 149] {
        let mut times = vec![0; count as usize];
        evenly(count).for_each(|at| times[at as usize] += 1);
        assert!(times.iter().all(|&times| times == 1), "{count}");
    }
}

#[test]
fn what_is_said_of_a_recording_is_what_it_shows() {
    let Some(path) = std::env::var_os("WINDBG_MCP_SMOKE_TTD_ORIGIN") else {
        println!(
            "SKIPPED: set WINDBG_MCP_SMOKE_TTD_ORIGIN=<path to a .run file> to hold what \
             ttd_origin says against a recording"
        );
        return;
    };
    let r = Recording::open(path.to_str().unwrap());
    let mut found = Findings::default();
    let began = Instant::now();
    let instructions = hops(&r, &mut found, Duration::from_secs(30));
    let loads = loads(&r, &mut found, Duration::from_secs(12));
    println!(
        "RAN: {instructions} instructions and {loads} loads of {:?} in {:.0?}: {:#?}",
        r.set,
        began.elapsed(),
        found.seen
    );
    for (what, (count, example)) in &found.wrong {
        println!("  WRONG x{count} {what} — {example}");
    }
    assert!(
        instructions > 500 && loads > 5,
        "too little of the recording was read"
    );
    assert!(
        found.wrong.is_empty(),
        "{} thing(s) said of it are not so",
        found.wrong.len()
    );
}
