//! How x86 and x64 instructions got the bytes they wrote, for `ttd_origin`. `crate::ttd_analysis`
//! finds the writers and reads A64's instructions itself.
//!
//! **Only a move is a move.** [`into_register`] and [`into_memory`] name the instructions that put
//! bytes somewhere unchanged, and everything else is computed from what the decoder says it read.
//! So an instruction missing from the lists here costs a hop its precision — the walk goes on to
//! every input rather than to the one that supplied the byte — and does not send the walk after a
//! value the instruction never used. The default was the other way round while only ARM64 had been
//! measured, where such an instruction is a pair load or an atomic: on x64 (2026-12-30) an SSE load
//! read as a computation on its register's old value, so a `memcpy` was followed to whatever that
//! register had held, and `lock xadd` read as a plain store.

use dbgscope::dbgeng::{Effect, Instruction, InstructionSet, Operand, RegisterOperand};

use crate::structured::OriginHow as How;
use crate::ttd_analysis::{
    Hop, Loc, Read, View, computed, decoded_register, operand_register, resolve_register,
};

/// Where a move took its bytes.
#[derive(Debug, Clone, Copy)]
enum Source<'a> {
    Register(&'a RegisterOperand),
    /// The memory TTD recorded the instruction reading.
    Memory,
    Immediate,
}

/// What a move leaves in the bytes of its destination that it does not fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rest {
    Zeros,
    /// Copies of the source's sign bit.
    Sign,
    /// What was there, which an older write supplied.
    Kept,
}

/// Bytes an instruction put somewhere unchanged: `width` of them, from byte `at` of the source to
/// byte `to` of the destination.
#[derive(Debug, Clone, Copy)]
struct Move<'a> {
    source: Source<'a>,
    at: u32,
    to: u32,
    width: u32,
    rest: Rest,
}

/// Wider than anything one instruction moves, for a source that fills its destination.
const WHOLE: u32 = 1 << 16;

impl<'a> Move<'a> {
    /// All `width` bytes of `source`, from its first.
    fn of(source: Source<'a>, width: u32) -> Self {
        Self {
            source,
            at: 0,
            to: 0,
            width,
            rest: Rest::Zeros,
        }
    }

    /// The whole of an operand.
    fn from_operand(ins: &'a Instruction, at: usize) -> Option<Self> {
        let operand = ins.operands.get(at)?;
        Some(Self::of(source_of(operand)?, width_of(operand)?))
    }
}

/// The moves spelled with a destination and a source.
///
/// VEX's three-operand forms of the partial ones take their other bytes from a second register,
/// and a masked write keeps some of the destination's, so neither is a move here.
fn between_operands(ins: &Instruction) -> Option<Move<'_>> {
    let [to, from] = ins.operands.as_slice() else {
        return None;
    };
    if ins.reads.iter().any(|register| is_mask(&register.name)) {
        return None;
    }
    let source = source_of(from)?;
    let width = width_of(from)?.min(width_of(to)?);
    let loads = matches!(source, Source::Memory);
    let moved = |at, to, width, rest| {
        Some(Move {
            source,
            at,
            to,
            width,
            rest,
        })
    };
    match vector_name(ins) {
        "mov" | "movzx" | "movnti" | "movd" | "movaps" | "movups" | "movapd" | "movupd"
        | "movdqa" | "movdqu" | "movdqa32" | "movdqa64" | "movdqu8" | "movdqu16" | "movdqu32"
        | "movdqu64" | "lddqu" | "movntdq" | "movntdqa" | "movntps" | "movntpd" => {
            moved(0, 0, width, Rest::Zeros)
        }
        "movsx" | "movsxd" => moved(0, 0, width, Rest::Sign),
        "movq" => moved(0, 0, width.min(8), Rest::Zeros),
        // From memory these two clear the rest of the register; between registers they leave it.
        "movss" | "movsd" => {
            let scalar = if ins.mnemonic.ends_with("ss") { 4 } else { 8 };
            let rest = if loads { Rest::Zeros } else { Rest::Kept };
            moved(0, 0, width.min(scalar), rest)
        }
        "movlps" | "movlpd" => moved(0, 0, 8, Rest::Kept),
        "movhps" | "movhpd" if loads => moved(0, 8, 8, Rest::Kept),
        "movhps" | "movhpd" => moved(8, 0, 8, Rest::Kept),
        "movhlps" => moved(8, 0, 8, Rest::Kept),
        "movlhps" => moved(0, 8, 8, Rest::Kept),
        _ => None,
    }
}

/// How `ins` moved bytes into the register `full`: into its operand `named`, or into a register it
/// writes without naming.
fn into_register<'a>(ins: &'a Instruction, named: Option<usize>, full: &str) -> Option<Move<'a>> {
    if let Some(Widened { sign_alone, .. }) = widened(&ins.mnemonic) {
        let source = ins.reads.first()?;
        // `cdq` and its kin write nothing but the sign, so what they move is no bytes, from past
        // the source's last.
        let width = if sign_alone { 0 } else { source.width };
        return Some(Move {
            source: Source::Register(source),
            at: source.width - width,
            to: 0,
            width,
            rest: Rest::Sign,
        });
    }
    let read = Move::of(Source::Memory, WHOLE);
    match ins.mnemonic.as_str() {
        "xchg" => Move::from_operand(ins, 1usize.checked_sub(named?)?),
        // The source register takes the destination's old value.
        "xadd" if named == Some(1) => Move::from_operand(ins, 0),
        // So does the accumulator, which already held it where the two compared equal.
        "cmpxchg" if named != Some(0) => Move::from_operand(ins, 0),
        "cmpxchg8b" | "cmpxchg16b" => {
            let half = if ins.mnemonic == "cmpxchg8b" { 4 } else { 8 };
            Some(Move {
                at: if full.ends_with("dx") { half } else { 0 },
                ..Move::of(Source::Memory, half)
            })
        }
        "pop" | "lodsb" | "lodsw" | "lodsd" | "lodsq" if named == Some(0) => Some(read),
        // Each from its own place, the lowest first. The fourth is the stack pointer's, which is
        // passed over.
        "popad" | "popa" => {
            let each = if ins.mnemonic == "popad" { 4 } else { 2 };
            let places = ["edi", "esi", "ebp", "", "ebx", "edx", "ecx", "eax"];
            let place = places.iter().position(|name| *name == full)?;
            Some(Move {
                at: place as u32 * each,
                ..Move::of(Source::Memory, each)
            })
        }
        "xlatb" => Some(read),
        "leave" if matches!(full, "rbp" | "ebp") => Some(read),
        _ if named == Some(0) => between_operands(ins),
        _ => None,
    }
}

/// How `ins` moved bytes into the memory it wrote.
fn into_memory(ins: &Instruction) -> Option<Move<'_>> {
    let read = Move::of(Source::Memory, WHOLE);
    match ins.mnemonic.as_str() {
        "push" => Move::from_operand(ins, 0),
        "pop" => Some(read),
        "xchg" | "stosb" | "stosw" | "stosd" | "stosq" => Move::from_operand(ins, 1),
        // A string instruction's memory is implied rather than an operand of its own, which is
        // what tells its `movsd` from SSE's. A `rep` one is recorded a step for each element.
        "movsb" | "movsw" | "movsd" | "movsq" if is_string(ins) => Some(read),
        _ if matches!(ins.operands.first(), Some(Operand::Memory(_))) => between_operands(ins),
        _ => None,
    }
}

struct Widened {
    /// The register it writes, by the name as wide as what it writes.
    to: &'static str,
    /// It writes only copies of the sign, and not the value beside them.
    sign_alone: bool,
}

/// The instructions that sign-extend the accumulator in place, or put its sign in the data
/// register. They name no operand.
fn widened(mnemonic: &str) -> Option<Widened> {
    let (to, sign_alone) = match mnemonic {
        "cbw" => ("ax", false),
        "cwde" => ("eax", false),
        "cdqe" => ("rax", false),
        "cwd" => ("dx", true),
        "cdq" => ("edx", true),
        "cqo" => ("rdx", true),
        _ => return None,
    };
    Some(Widened { to, sign_alone })
}

/// Why what `ins` wrote does not depend on anything it read, where it does not.
fn constant(ins: &Instruction) -> Option<&'static str> {
    let itself = of_one_register(ins);
    // The decoder's own answer: `xor`, `sub`, `pxor` and `xorps`, with their `v` forms, read
    // nothing when both sources are one register. Over 8.3 million instructions of system images
    // the only other to name one register twice and read nothing was the undefined `ud0`
    // (2026-12-30).
    if itself && ins.reads.is_empty() {
        return Some("a register cleared by itself");
    }
    if itself && vector_name(ins).starts_with("pcmpeq") {
        return Some("every bit set, by comparing a register with itself");
    }
    let (Some(Operand::Immediate(mask)), Some(width)) =
        (ins.operands.last(), ins.operands.first().and_then(width_of))
    else {
        return None;
    };
    let ones = u64::MAX >> (64 - 8 * width.clamp(1, 8));
    match ins.effect {
        Effect::BitAnd if *mask == 0 => Some("cleared by a mask of zero"),
        Effect::BitOr if mask & ones == ones => Some("every bit set by the mask"),
        _ => None,
    }
}

/// Whether `ins` leaves its destination as it was unless something holds: a condition for
/// `cmovcc`, a source that is not zero for a bit scan. The decoder lists such a register as written
/// and not as read, so what it held is an input to be added here. These are all the instructions of
/// which iced says that, of those that write a register this traces.
fn may_keep(ins: &Instruction) -> bool {
    ins.mnemonic.starts_with("cmov")
        || matches!(ins.mnemonic.as_str(), "bsf" | "bsr" | "lar" | "lsl")
}

/// Whether `ins` may leave a register alone altogether, so that where it would write 32 bits of one
/// the 32 above are cleared or are what they were. A processor was seen to do both with each of
/// these (an i7-14700, 2026-12-30), and to clear them for `cmovcc` whatever its condition.
fn may_not_write(ins: &Instruction) -> bool {
    matches!(
        ins.mnemonic.as_str(),
        "bsf" | "bsr" | "lar" | "lsl" | "cmpxchg" | "cmpxchg8b"
    )
}

/// The registers `ins` reads as data without naming them, less the first letter of their names. One
/// of them can be what its memory is addressed through as well, and the decoder then lists it once,
/// or twice where the two are different parts of it. The list is from decoding every opcode with
/// memory that no register addresses (2026-12-30).
fn unnamed_data(ins: &Instruction) -> &'static [&'static str] {
    match vector_name(ins) {
        "cmpxchg" => &["ax"],
        "cmpxchg8b" | "cmpxchg16b" => &["ax", "bx", "cx", "dx"],
        "mul" | "imul" if ins.operands.len() == 1 => &["ax"],
        // A byte divides `ax` alone.
        "div" | "idiv" if matches!(&ins.operands[..], [Operand::Memory(by)] if by.size == Some(1)) => {
            &["ax"]
        }
        "div" | "idiv" => &["ax", "dx"],
        "mulx" => &["dx"],
        "pcmpestri" | "pcmpestrm" | "pcmpestri64" | "pcmpestrm64" => &["ax", "dx"],
        _ => &[],
    }
}

/// Whether each byte `ins` wrote came only from the same byte of what it read, so that a byte is
/// traced to a byte rather than to whole operands.
fn byte_by_byte(ins: &Instruction) -> bool {
    matches!(ins.effect, Effect::BitXor | Effect::BitAnd | Effect::BitOr)
        || ins.mnemonic.starts_with("cmov")
        || matches!(
            vector_name(ins),
            "not"
                | "andn"
                | "pxor"
                | "pxord"
                | "pxorq"
                | "xorps"
                | "xorpd"
                | "pand"
                | "pandd"
                | "pandq"
                | "andps"
                | "andpd"
                | "pandn"
                | "pandnd"
                | "pandnq"
                | "andnps"
                | "andnpd"
                | "por"
                | "pord"
                | "porq"
                | "orps"
                | "orpd"
                | "paddb"
                | "psubb"
        )
}

/// `view` with what `ins` wrote of it put right, where the decoder's list says more: a move that
/// keeps the rest of its destination, `vzeroupper`, which is listed as writing every vector
/// register whole, and `cwde` and its kin, which name no operand to say how much they write.
pub(crate) fn written(set: InstructionSet, ins: &Instruction, view: View) -> View {
    if ins.mnemonic == "vzeroupper" {
        return View {
            footprint: (16, 64),
            ..view
        };
    }
    if let Some((_, narrow)) = widened(&ins.mnemonic).and_then(|w| resolve_register(set, w.to)) {
        return View {
            footprint: view.footprint,
            ..narrow
        };
    }
    match between_operands(ins) {
        Some(Move {
            to,
            width,
            rest: Rest::Kept,
            ..
        }) => View {
            footprint: (view.offset + to, view.offset + to + width),
            ..view
        },
        _ => view,
    }
}

/// How the bytes `[offset, offset + size)` of `full` came from `ins`, which wrote them through
/// `view`.
pub(crate) fn register_write(
    set: InstructionSet,
    ins: &Instruction,
    full: &str,
    offset: u32,
    size: u32,
    view: &View,
    reads: &[Read],
) -> Hop {
    let end = offset + size;
    // The operand it was written through, where one names it.
    let named = ins.operands.iter().position(|operand| {
        operand_register(operand)
            .and_then(|register| decoded_register(set, register))
            .is_some_and(|(register, named)| register == full && named.name == view.name)
    });
    if ins.mnemonic.starts_with("vzero") {
        return Hop::leaf(
            How::Constant,
            Some(format!("cleared by `{}`", ins.mnemonic)),
        );
    }
    let moved = into_register(ins, named, full);
    let filled = moved.map_or(view.width, |moved| view.width.min(moved.to + moved.width));
    // Whether the bytes asked about reach past what it would have written, in a register it may have
    // left alone.
    let left = may_not_write(ins) && end > view.offset + filled;
    // Before asking what the instruction made: `or ecx,-1` sets every bit of `ecx` and clears the
    // rest of `rcx`.
    if offset >= view.offset + view.width && !left {
        return Hop::leaf(
            How::Constant,
            Some(format!("zeroed by a write to `{}`", view.name)),
        );
    }
    if let Some(why) = constant(ins) {
        return Hop::leaf(How::Constant, Some(why.into()));
    }
    if let Some(moved) = moved.filter(|_| !left) {
        let first = view.offset + moved.to;
        let (start, end) = (offset.max(first), end.min(first + moved.width));
        if start < end {
            return moved_from(set, moved, start - first, end - start, reads, How::Loaded);
        }
        return match (moved.rest, moved.source) {
            (Rest::Sign, source) => sign_of(set, source, moved.at + moved.width, reads),
            (Rest::Zeros, Source::Memory) => Hop::leaf(
                How::Constant,
                Some("zero-extended from a narrower load".into()),
            ),
            (Rest::Zeros, _) => Hop::leaf(
                How::Constant,
                Some("zero-extended from a narrower register".into()),
            ),
            // Not written at all, which [`written`] says before a walk gets here.
            (Rest::Kept, _) => Hop::leaf(
                How::Unresolved,
                Some(format!("`{}` does not write these bytes", ins.mnemonic)),
            ),
        };
    }
    if ins.effect == Effect::LoadAddress {
        return address(set, address_registers(ins));
    }
    if ins.mnemonic == "enter" && !is_stack_pointer(full) {
        // The new frame pointer is where on the stack the old one was pushed.
        let made_of = ins
            .reads
            .iter()
            .filter(|read| is_stack_pointer(&read.full) && read.width == view.width);
        return address(set, made_of);
    }
    if named.is_none() && is_stack_pointer(full) && ins.reads.iter().any(|r| r.full == full) {
        // A push, a pop, a call or a return moved it. Each would be a hop of its own, so a walk
        // that followed them would spend itself counting the stack.
        return Hop::leaf(
            How::Unresolved,
            Some(format!("`{full}` was moved by `{}`", ins.mnemonic)),
        );
    }
    if let Some(hop) = processor_state(ins) {
        return hop;
    }
    // Of one register with itself, `sbb` is the carry flag spread over it.
    if ins.mnemonic == "sbb" && of_one_register(ins) {
        return computed(ins, Vec::new(), Vec::new());
    }
    let bytes = byte_by_byte(ins).then(|| {
        let relative = offset - view.offset;
        (relative, size.min(view.width - relative))
    });
    let (mut inputs, unfollowed) = register_inputs(set, ins, Some((full, named)), bytes);
    if left || may_keep(ins) {
        let kept = Loc::Register {
            full: full.into(),
            offset,
            size: match left {
                true => size,
                false => size.min(view.offset + view.width - offset),
            },
        };
        if !inputs.contains(&kept) {
            inputs.insert(0, kept);
        }
    }
    // A string instruction steps its pointers and count, and `leave` moves the stack pointer to
    // the frame, whatever the memory they also read holds.
    let reads = match named.is_none() && (is_string(ins) || ins.mnemonic == "leave") {
        true => &[],
        false => reads,
    };
    // A broadcast reads one element for every part of the register, as in
    // `vpandd zmm1,zmm2,[rcx]{1to16}`, so all of what it read is an input to each byte.
    let broadcast = reads.iter().map(|read| read.size).sum::<u64>() < u64::from(view.width);
    match (bytes.filter(|_| !broadcast), lowest(reads)) {
        (Some((at, size)), Some(first)) => inputs.push(Loc::Memory {
            address: first + u64::from(at),
            size: u64::from(size),
        }),
        _ => inputs.extend(reads.iter().map(|read| Loc::Memory {
            address: read.address,
            size: read.size,
        })),
    }
    computed(ins, inputs, unfollowed)
}

/// How the bytes `[start, start + covered)` of memory came from `ins`, whose write to `write`
/// covered them.
pub(crate) fn memory_store(
    set: InstructionSet,
    ins: &Instruction,
    start: u64,
    covered: u64,
    write: Read,
    reads: &[Read],
) -> Hop {
    if let Some(why) = constant(ins) {
        return Hop::leaf(How::Constant, Some(why.into()));
    }
    let into = (start - write.address) as u32;
    let size = covered as u32;
    if let Some(moved) = into_memory(ins) {
        return match moved.width.checked_sub(into) {
            Some(left) if left > 0 => {
                moved_from(set, moved, into, size.min(left), reads, How::Copied)
            }
            _ => Hop::leaf(
                How::Constant,
                Some("zero-extended from a narrower register".into()),
            ),
        };
    }
    if let Some(hop) = processor_state(ins) {
        return hop;
    }
    // What it read where it wrote is the old value of these bytes, and the registers it read as
    // data are the other half of what a read-modify-write put there.
    let bytes = byte_by_byte(ins).then_some((into, size));
    let mut inputs: Vec<Loc> = Vec::new();
    for read in reads {
        let old =
            read.address < write.address + write.size && write.address < read.address + read.size;
        inputs.push(match (old, bytes) {
            (true, Some(_)) => Loc::Memory {
                address: start,
                size: covered,
            },
            _ => Loc::Memory {
                address: read.address,
                size: read.size,
            },
        });
    }
    let (registers, unfollowed) = register_inputs(set, ins, None, bytes);
    inputs.extend(registers);
    computed(ins, inputs, unfollowed)
}

/// The hop for bytes a move carried: `size` of them, from byte `into` of what it moved. Bytes from
/// memory are `memory`'s kind of hop, a load's or a copy's.
fn moved_from(
    set: InstructionSet,
    moved: Move<'_>,
    into: u32,
    size: u32,
    reads: &[Read],
    memory: How,
) -> Hop {
    let at = moved.at + into;
    let (how, input) = match moved.source {
        Source::Immediate => return Hop::leaf(How::Constant, None),
        Source::Memory => {
            let Some(first) = lowest(reads) else {
                return Hop::leaf(
                    How::Unresolved,
                    Some("no memory read was recorded for it".into()),
                );
            };
            let input = Loc::Memory {
                address: first + u64::from(at),
                size: u64::from(size),
            };
            (memory, input)
        }
        Source::Register(register) => {
            let Some((full, view)) = decoded_register(set, register) else {
                return Hop::leaf(
                    How::Unresolved,
                    Some(format!("`{}` is not a register this traces", register.name)),
                );
            };
            let input = Loc::Register {
                full,
                offset: view.offset + at,
                size,
            };
            // A register's bytes are stored to memory and copied to another register.
            let how = match memory {
                How::Copied => How::Stored,
                _ => How::Copied,
            };
            (how, input)
        }
    };
    Hop {
        how,
        inputs: vec![input],
        rest: Vec::new(),
        note: None,
    }
}

/// The hop for bytes that are copies of a source's sign, which is the one byte of it they depend
/// on: the last before `end`.
fn sign_of(set: InstructionSet, source: Source<'_>, end: u32, reads: &[Read]) -> Hop {
    let last = Move {
        source,
        at: end.saturating_sub(1),
        to: 0,
        width: 1,
        rest: Rest::Zeros,
    };
    let hop = moved_from(set, last, 0, 1, reads, How::Loaded);
    if hop.inputs.is_empty() {
        return hop;
    }
    Hop {
        how: How::Computed,
        note: Some(match source {
            Source::Register(register) => format!("sign-extended from `{}`", register.name),
            _ => "sign-extended from a narrower load".into(),
        }),
        ..hop
    }
}

/// The hop for a register given an address, which is made of `registers`.
fn address<'a>(set: InstructionSet, registers: impl Iterator<Item = &'a RegisterOperand>) -> Hop {
    let inputs: Vec<Loc> = registers
        .filter_map(|register| decoded_register(set, register))
        .map(|(full, view)| Loc::Register {
            full,
            offset: view.offset,
            size: view.width,
        })
        .collect();
    match inputs.is_empty() {
        true => Hop::leaf(How::Constant, Some("an address the code encodes".into())),
        false => Hop {
            how: How::Computed,
            inputs,
            rest: Vec::new(),
            note: Some("an address computed from registers".into()),
        },
    }
}

/// The instructions that save or restore processor state in bulk, whose layout is not taken apart.
/// TTD lists a write for each register `pushad` stores, and for each frame pointer a nested `enter`
/// does, and a hop is given one of them without its place among the rest.
fn processor_state(ins: &Instruction) -> Option<Hop> {
    let name = ins.mnemonic.trim_start_matches(['f', 'n', 'x']);
    let bulk = match name {
        "enter" => !matches!(ins.operands.get(1), Some(Operand::Immediate(0))),
        _ => ["save", "rstor", "pusha"]
            .iter()
            .any(|start| name.starts_with(start)),
    };
    bulk.then(|| {
        Hop::leaf(
            How::Unresolved,
            Some(format!(
                "`{}` moves processor state in bulk, which this does not take apart",
                ins.mnemonic
            )),
        )
    })
}

/// The registers `ins` read as data, as locations — the same `bytes` of each for an operation that
/// works byte by byte — and the names of those this does not trace.
///
/// `target` is the register being written, with the operand naming it, for an instruction that
/// makes a register from its own old value without naming it.
fn register_inputs(
    set: InstructionSet,
    ins: &Instruction,
    target: Option<(&str, Option<usize>)>,
    bytes: Option<(u32, u32)>,
) -> (Vec<Loc>, Vec<String>) {
    let mut inputs = Vec::new();
    let mut unfollowed = Vec::new();
    for register in &ins.reads {
        if !is_data(ins, register, target) {
            continue;
        }
        let Some((full, view)) = decoded_register(set, register) else {
            unfollowed.push(register.name.clone());
            continue;
        };
        let (at, size) = match bytes {
            Some((at, size)) if at < view.width => (at, size.min(view.width - at)),
            _ => (0, view.width),
        };
        let input = Loc::Register {
            full,
            offset: view.offset + at,
            size,
        };
        if !inputs.contains(&input) {
            inputs.push(input);
        }
    }
    (inputs, unfollowed)
}

/// Whether `register`, which `ins` read, was read for its value rather than only to say where some
/// memory is. An operand that is only written counts where it is that address too, as in
/// `popcnt rax,[rax]`, because the decoder does not say which operands are read.
fn is_data(
    ins: &Instruction,
    register: &RegisterOperand,
    target: Option<(&str, Option<usize>)>,
) -> bool {
    if matches!(
        register.name.as_str(),
        "cs" | "ds" | "es" | "fs" | "gs" | "ss"
    ) {
        return false;
    }
    if let Some((full, None)) = target
        && is_string(ins)
    {
        // Each of a string instruction's pointers, and its count, is stepped from itself.
        return register.full == full;
    }
    if ins
        .operands
        .iter()
        .filter_map(operand_register)
        .any(|operand| operand.name == register.name)
    {
        return true;
    }
    if is_stack_pointer(&register.full) {
        return false;
    }
    if !address_registers(ins).any(|address| address.name == register.name) {
        return true;
    }
    // An address, and data too where that is the same part of the register. Another part is read
    // beside it, as `eax` is beside the `rax` of `cmpxchg [rax],ecx`.
    unnamed_data(ins).contains(&register.full.trim_start_matches(['r', 'e']))
        && !ins
            .reads
            .iter()
            .any(|read| read.full == register.full && read.name != register.name)
}

/// The registers the instruction's memory operand is addressed through.
fn address_registers(ins: &Instruction) -> impl Iterator<Item = &RegisterOperand> {
    ins.operands
        .iter()
        .filter_map(|operand| match operand {
            Operand::Memory(memory) => Some(memory),
            _ => None,
        })
        .flat_map(|memory| [memory.base.as_ref(), memory.index.as_ref()])
        .flatten()
}

/// The mnemonic without the `v` of a VEX or EVEX encoding.
fn vector_name(ins: &Instruction) -> &str {
    ins.mnemonic.strip_prefix('v').unwrap_or(&ins.mnemonic)
}

/// Whether the instruction's last two operands, its sources, are one register.
fn of_one_register(ins: &Instruction) -> bool {
    matches!(
        ins.operands.as_slice(),
        [.., Operand::Register(a), Operand::Register(b)] if a.name == b.name
    )
}

/// Whether the instruction is one of the string ones, whose memory the decoder reports as an
/// implied operand (`memoryesrdi`).
fn is_string(ins: &Instruction) -> bool {
    ins.operands
        .iter()
        .any(|operand| matches!(operand, Operand::Other(name) if name.starts_with("memory")))
}

fn is_stack_pointer(full: &str) -> bool {
    matches!(full, "rsp" | "esp")
}

fn is_mask(name: &str) -> bool {
    matches!(name.as_bytes(), [b'k', b'0'..=b'7'])
}

fn source_of(operand: &Operand) -> Option<Source<'_>> {
    match operand {
        Operand::Register(register) => Some(Source::Register(register)),
        Operand::Memory(_) => Some(Source::Memory),
        Operand::Immediate(_) => Some(Source::Immediate),
        _ => None,
    }
}

fn width_of(operand: &Operand) -> Option<u32> {
    match operand {
        Operand::Register(register) => Some(register.width),
        Operand::Memory(memory) => memory.size,
        Operand::Immediate(_) => Some(WHOLE),
        _ => None,
    }
}

/// Where the memory an instruction read starts. TTD may record one operand's read in pieces.
fn lowest(reads: &[Read]) -> Option<u64> {
    reads.iter().map(|read| read.address).min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ttd_analysis::{memory_hop, register_hop, written_view};
    use dbgscope::dbgeng::decode_instruction;

    const X64: InstructionSet = InstructionSet::Amd64;
    const X86: InstructionSet = InstructionSet::X86;

    /// The memory an instruction read as its source, and the memory it wrote. Read back, the
    /// second is the old value of what it wrote.
    const SOURCE: u64 = 0x2000;
    const TARGET: u64 = 0x3000;

    fn read(address: u64, size: u64) -> Vec<Read> {
        vec![Read { address, size }]
    }

    fn decoded(set: InstructionSet, asm: &str, code: &[u8]) -> Instruction {
        let ins = decode_instruction(code, 0x1000, set);
        let name = asm.trim_start_matches("rep ").trim_start_matches("lock ");
        assert_eq!(Some(ins.mnemonic.as_str()), name.split(' ').next(), "{asm}");
        assert_eq!(ins.bytes.len(), 2 * code.len(), "{asm}");
        ins
    }

    /// An input as `cx[0..4]`, `zmm1[8..16]`, `m[..]` for the memory read and `old[..]` for the
    /// memory written: the same words for x64's `rcx` and x86's `ecx`.
    fn place(loc: &Loc) -> (String, u64, u64) {
        match loc {
            Loc::Memory { address, size } if *address >= TARGET => {
                ("old".into(), address - TARGET, *size)
            }
            Loc::Memory { address, size } => ("m".into(), address - SOURCE, *size),
            Loc::Register { full, offset, size } => {
                let name = full.trim_start_matches(['r', 'e']);
                (name.into(), u64::from(*offset), u64::from(*size))
            }
        }
    }

    /// What is said of each of `bytes`, with neighbours that are said the same of joined up.
    /// `from all of` is several bytes that each came from the whole of an input, and `from` is
    /// each from its own byte of it.
    fn told(bytes: Vec<Option<Hop>>) -> String {
        struct Run {
            from: usize,
            how: Option<How>,
            inputs: Vec<(String, u64, u64)>,
            whole: bool,
        }
        let mut runs: Vec<Run> = Vec::new();
        for (at, hop) in bytes.iter().enumerate() {
            let how = hop.as_ref().map(|hop| hop.how);
            let inputs: Vec<_> = hop
                .iter()
                .flat_map(|hop| hop.inputs.iter().map(place))
                .collect();
            if let Some(run) = runs.last_mut()
                && run.how == how
                && run.inputs.len() == inputs.len()
            {
                let one = at - run.from == 1;
                let same = run.inputs == inputs;
                let next = run
                    .inputs
                    .iter()
                    .zip(&inputs)
                    .all(|(had, has)| had.0 == has.0 && has.2 == 1 && has.1 == had.1 + had.2);
                if same && (inputs.is_empty() || one || run.whole) {
                    run.whole = !inputs.is_empty();
                    continue;
                }
                if next && !run.whole {
                    for input in &mut run.inputs {
                        input.2 += 1;
                    }
                    continue;
                }
            }
            runs.push(Run {
                from: at,
                how,
                inputs,
                whole: false,
            });
        }
        let ends: Vec<usize> = runs.iter().skip(1).map(|run| run.from).collect();
        runs.iter()
            .zip(ends.into_iter().chain([bytes.len()]))
            .map(|(run, end)| {
                let how = run
                    .how
                    .map_or("kept".into(), |how| format!("{how:?}").to_ascii_lowercase());
                let inputs: Vec<String> = run
                    .inputs
                    .iter()
                    .map(|(name, at, size)| format!("{name}[{at}..{}]", at + size))
                    .collect();
                let from = match (inputs.is_empty(), run.whole) {
                    (true, _) => "",
                    (false, true) => " from all of ",
                    (false, false) => " from ",
                };
                format!("{}..{end} {how}{from}{}", run.from, inputs.join(", "))
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Where each byte of `register` came from once `code` had run. `kept` is one it did not
    /// write.
    fn register_on(
        set: InstructionSet,
        asm: &str,
        code: &[u8],
        register: &str,
        reads: &[Read],
    ) -> String {
        let ins = decoded(set, asm, code);
        let (full, named) = resolve_register(set, register).unwrap();
        told(
            (named.offset..named.offset + named.width)
                .map(|at| {
                    let view = written_view(set, &ins, &full, at, 1)?;
                    Some(register_hop(set, &ins, &full, at, 1, &view, reads))
                })
                .collect(),
        )
    }

    /// Where each of the `size` bytes `code` wrote to memory came from.
    fn memory_on(set: InstructionSet, asm: &str, code: &[u8], size: u64, reads: &[Read]) -> String {
        let ins = decoded(set, asm, code);
        let write = Read {
            address: TARGET,
            size,
        };
        told(
            (TARGET..TARGET + size)
                .map(|at| Some(memory_hop(set, &ins, at, 1, write, reads)))
                .collect(),
        )
    }

    fn register(asm: &str, code: &[u8], register: &str, reads: &[Read]) -> String {
        let [x64, x86] = [X64, X86].map(|set| register_on(set, asm, code, register, reads));
        assert_eq!(x64, x86, "{asm}");
        x64
    }

    fn memory(asm: &str, code: &[u8], size: u64, reads: &[Read]) -> String {
        let [x64, x86] = [X64, X86].map(|set| memory_on(set, asm, code, size, reads));
        assert_eq!(x64, x86, "{asm}");
        x64
    }

    #[test]
    fn a_vector_load_is_followed_to_the_memory_it_read() {
        let m = read(SOURCE, 32);
        for (asm, code, to, said) in [
            // An SSE load leaves what is above its register, and a VEX one clears it.
            (
                "movups xmm0,[rcx]",
                &[0x0f, 0x10, 0x01][..],
                "ymm0",
                "0..16 loaded from m[0..16]; 16..32 kept",
            ),
            (
                "vmovups xmm0,[rcx]",
                &[0xc5, 0xf8, 0x10, 0x01],
                "ymm0",
                "0..16 loaded from m[0..16]; 16..32 constant",
            ),
            (
                "vmovdqu ymm0,[rcx]",
                &[0xc5, 0xfe, 0x6f, 0x01],
                "zmm0",
                "0..32 loaded from m[0..32]; 32..64 constant",
            ),
            // A scalar load clears the rest of the register.
            (
                "movss xmm0,[rcx]",
                &[0xf3, 0x0f, 0x10, 0x01],
                "xmm0",
                "0..4 loaded from m[0..4]; 4..16 constant",
            ),
            (
                "movsd xmm0,[rcx]",
                &[0xf2, 0x0f, 0x10, 0x01],
                "xmm0",
                "0..8 loaded from m[0..8]; 8..16 constant",
            ),
            (
                "movq xmm0,[rcx]",
                &[0xf3, 0x0f, 0x7e, 0x01],
                "xmm0",
                "0..8 loaded from m[0..8]; 8..16 constant",
            ),
            // These fill one half and leave the other.
            (
                "movlps xmm2,[rcx]",
                &[0x0f, 0x12, 0x11],
                "xmm2",
                "0..8 loaded from m[0..8]; 8..16 kept",
            ),
            (
                "movhps xmm2,[rcx]",
                &[0x0f, 0x16, 0x11],
                "xmm2",
                "0..8 kept; 8..16 loaded from m[0..8]",
            ),
        ] {
            assert_eq!(register(asm, code, to, &m), said, "{asm}");
        }
    }

    #[test]
    fn a_move_between_registers_is_followed_to_the_bytes_it_moved() {
        for (asm, code, to, said) in [
            (
                "movaps xmm1,xmm0",
                &[0x0f, 0x28, 0xc8][..],
                "xmm1",
                "0..16 copied from zmm0[0..16]",
            ),
            // Where the load of this name clears the rest, the move leaves it.
            (
                "movss xmm0,xmm1",
                &[0xf3, 0x0f, 0x10, 0xc1],
                "xmm0",
                "0..4 copied from zmm1[0..4]; 4..16 kept",
            ),
            (
                "movsd xmm0,xmm1",
                &[0xf2, 0x0f, 0x10, 0xc1],
                "xmm0",
                "0..8 copied from zmm1[0..8]; 8..16 kept",
            ),
            (
                "movq xmm0,xmm1",
                &[0xf3, 0x0f, 0x7e, 0xc1],
                "xmm0",
                "0..8 copied from zmm1[0..8]; 8..16 constant",
            ),
            (
                "movhlps xmm0,xmm1",
                &[0x0f, 0x12, 0xc1],
                "xmm0",
                "0..8 copied from zmm1[8..16]; 8..16 kept",
            ),
            (
                "movlhps xmm0,xmm1",
                &[0x0f, 0x16, 0xc1],
                "xmm0",
                "0..8 kept; 8..16 copied from zmm1[0..8]",
            ),
            (
                "movd xmm0,eax",
                &[0x66, 0x0f, 0x6e, 0xc0],
                "xmm0",
                "0..4 copied from ax[0..4]; 4..16 constant",
            ),
            (
                "movd eax,xmm0",
                &[0x66, 0x0f, 0x7e, 0xc0],
                "eax",
                "0..4 copied from zmm0[0..4]",
            ),
            (
                "movzx eax,cl",
                &[0x0f, 0xb6, 0xc1],
                "eax",
                "0..1 copied from cx[0..1]; 1..4 constant",
            ),
        ] {
            assert_eq!(register(asm, code, to, &[]), said, "{asm}");
        }
        let movq = register_on(
            X64,
            "movq xmm0,rax",
            &[0x66, 0x48, 0x0f, 0x6e, 0xc0],
            "xmm0",
            &[],
        );
        assert_eq!(movq, "0..8 copied from ax[0..8]; 8..16 constant");
    }

    #[test]
    fn a_sign_extension_spreads_the_sign_of_its_last_byte() {
        for (asm, code, to, said) in [
            (
                "movsx eax,cl",
                &[0x0f, 0xbe, 0xc1][..],
                "eax",
                "0..1 copied from cx[0..1]; 1..4 computed from all of cx[0..1]",
            ),
            (
                "movsx eax,byte ptr [rcx]",
                &[0x0f, 0xbe, 0x01],
                "eax",
                "0..1 loaded from m[0..1]; 1..4 computed from all of m[0..1]",
            ),
            // These name no operand. The first leaves `al` where it is.
            (
                "cbw",
                &[0x66, 0x98],
                "ax",
                "0..1 kept; 1..2 computed from ax[0..1]",
            ),
            (
                "cwde",
                &[0x98],
                "eax",
                "0..2 copied from ax[0..2]; 2..4 computed from all of ax[1..2]",
            ),
            // And these write the sign alone, to another register.
            (
                "cwd",
                &[0x66, 0x99],
                "edx",
                "0..2 computed from all of ax[1..2]; 2..4 kept",
            ),
            ("cdq", &[0x99], "edx", "0..4 computed from all of ax[3..4]"),
        ] {
            assert_eq!(register(asm, code, to, &read(SOURCE, 1)), said, "{asm}");
        }
        for (asm, code, to, said) in [
            (
                "cdqe",
                &[0x48, 0x98][..],
                "rax",
                "0..4 copied from ax[0..4]; 4..8 computed from all of ax[3..4]",
            ),
            (
                "cqo",
                &[0x48, 0x99],
                "rdx",
                "0..8 computed from all of ax[7..8]",
            ),
            (
                "movsxd rax,ecx",
                &[0x48, 0x63, 0xc1],
                "rax",
                "0..4 copied from cx[0..4]; 4..8 computed from all of cx[3..4]",
            ),
            // A 32-bit write clears the rest of the register, whatever it did below.
            (
                "cwde",
                &[0x98],
                "rax",
                "0..2 copied from ax[0..2]; 2..4 computed from all of ax[1..2]; 4..8 constant",
            ),
        ] {
            assert_eq!(register_on(X64, asm, code, to, &[]), said, "{asm}");
        }
    }

    #[test]
    fn vzeroupper_clears_what_is_above_the_low_halves_and_nothing_else() {
        let upper = register("vzeroupper", &[0xc5, 0xf8, 0x77], "zmm7", &[]);
        assert_eq!(upper, "0..16 kept; 16..64 constant");
        let all = register("vzeroall", &[0xc5, 0xfc, 0x77], "zmm7", &[]);
        assert_eq!(all, "0..64 constant");
    }

    #[test]
    fn what_depends_on_nothing_it_read_is_a_constant() {
        for (asm, code, to, said) in [
            ("xor eax,eax", &[0x31, 0xc0][..], "eax", "0..4 constant"),
            (
                "pxor xmm0,xmm0",
                &[0x66, 0x0f, 0xef, 0xc0],
                "ymm0",
                "0..16 constant; 16..32 kept",
            ),
            (
                "vpxor xmm0,xmm1,xmm1",
                &[0xc5, 0xf1, 0xef, 0xc1],
                "ymm0",
                "0..32 constant",
            ),
            (
                "pcmpeqd xmm0,xmm0",
                &[0x66, 0x0f, 0x76, 0xc0],
                "xmm0",
                "0..16 constant",
            ),
            ("or eax,-1", &[0x83, 0xc8, 0xff], "eax", "0..4 constant"),
            ("and eax,0", &[0x83, 0xe0, 0x00], "eax", "0..4 constant"),
            (
                "mov eax,22h",
                &[0xb8, 0x22, 0, 0, 0],
                "eax",
                "0..4 constant",
            ),
            // But with another mask, or another register, they do.
            (
                "or eax,1",
                &[0x83, 0xc8, 0x01],
                "eax",
                "0..4 computed from ax[0..4]",
            ),
            (
                "xor eax,ecx",
                &[0x31, 0xc8],
                "eax",
                "0..4 computed from ax[0..4], cx[0..4]",
            ),
        ] {
            assert_eq!(register(asm, code, to, &[]), said, "{asm}");
        }
        let lea = [0x48, 0x8d, 0x05, 0, 0, 0, 0];
        assert_eq!(
            register_on(X64, "lea rax,[rip]", &lea, "rax", &[]),
            "0..8 constant"
        );
    }

    #[test]
    fn a_constant_says_what_made_it() {
        // `or ecx,-1` sets the four bytes it names and clears the four above them.
        let ins = decoded(X64, "or ecx,-1", &[0x83, 0xc9, 0xff]);
        let note = |offset| {
            let view = written_view(X64, &ins, "rcx", offset, 1).unwrap();
            register_hop(X64, &ins, "rcx", offset, 1, &view, &[])
                .note
                .unwrap()
        };
        assert_eq!(note(0), "every bit set by the mask");
        assert_eq!(note(4), "zeroed by a write to `ecx`");
    }

    #[test]
    fn what_is_not_a_known_move_is_computed_from_what_it_read() {
        for (asm, code, to, said) in [
            (
                "add eax,ecx",
                &[0x01, 0xc8][..],
                "eax",
                "0..4 computed from all of ax[0..4], cx[0..4]",
            ),
            (
                "mul ecx",
                &[0xf7, 0xe1],
                "edx",
                "0..4 computed from all of cx[0..4], ax[0..4]",
            ),
            (
                "div ecx",
                &[0xf7, 0xf1],
                "eax",
                "0..4 computed from all of cx[0..4], ax[0..4], dx[0..4]",
            ),
            // Named is the half of `ax` that went in, and written is all of it.
            (
                "mul al",
                &[0xf6, 0xe0],
                "ax",
                "0..2 computed from all of ax[0..1]",
            ),
            (
                "div al",
                &[0xf6, 0xf0],
                "ax",
                "0..2 computed from all of ax[0..1], ax[0..2]",
            ),
            (
                "andn eax,ecx,edx",
                &[0xc4, 0xe2, 0x70, 0xf2, 0xc2],
                "eax",
                "0..4 computed from cx[0..4], dx[0..4]",
            ),
            (
                "pxor xmm0,xmm1",
                &[0x66, 0x0f, 0xef, 0xc1],
                "xmm0",
                "0..16 computed from zmm0[0..16], zmm1[0..16]",
            ),
            // A move by its name in other sets of instructions, and a shuffle in this one.
            (
                "punpcklwd xmm0,xmm1",
                &[0x66, 0x0f, 0x61, 0xc1],
                "xmm0",
                "0..16 computed from all of zmm0[0..16], zmm1[0..16]",
            ),
            // What was there stays where the condition does not hold.
            (
                "cmove eax,ecx",
                &[0x0f, 0x44, 0xc1],
                "eax",
                "0..4 computed from ax[0..4], cx[0..4]",
            ),
            (
                "cmove ax,cx",
                &[0x66, 0x0f, 0x44, 0xc1],
                "ax",
                "0..2 computed from ax[0..2], cx[0..2]",
            ),
            // And where a bit scan was of a zero.
            (
                "bsf eax,ecx",
                &[0x0f, 0xbc, 0xc1],
                "al",
                "0..1 computed from ax[0..1], cx[0..4]",
            ),
            (
                "bsr eax,ecx",
                &[0x0f, 0xbd, 0xc1],
                "al",
                "0..1 computed from ax[0..1], cx[0..4]",
            ),
        ] {
            assert_eq!(register(asm, code, to, &[]), said, "{asm}");
        }
        let code = [0x48, 0x0f, 0x44, 0xc1];
        let said = register_on(X64, "cmove rax,rcx", &code, "rax", &[]);
        assert_eq!(said, "0..8 computed from ax[0..8], cx[0..8]");
        let said = register(
            "cmove eax,[ecx]",
            &[0x0f, 0x44, 0x01],
            "eax",
            &read(SOURCE, 4),
        );
        assert_eq!(said, "0..4 computed from ax[0..4], m[0..4]");
        // The accumulator is multiplied here as well as used for the address.
        let mul = [0xf7, 0x20];
        let said = register_on(X86, "mul dword ptr [eax]", &mul, "edx", &read(SOURCE, 4));
        assert_eq!(said, "0..4 computed from all of ax[0..4], m[0..4]");
        // And here a register that is named.
        let add = [0x03, 0x12];
        let said = register_on(X86, "add edx,[edx]", &add, "edx", &read(SOURCE, 4));
        assert_eq!(said, "0..4 computed from all of dx[0..4], m[0..4]");
        // An address is the registers it is made of.
        let lea = [0x8d, 0x04, 0x91];
        let said = register_on(X86, "lea eax,[ecx+edx*4]", &lea, "eax", &[]);
        assert_eq!(said, "0..4 computed from all of cx[0..4], dx[0..4]");
    }

    #[test]
    fn what_may_not_be_written_may_not_be_cleared_above_either() {
        // Where these write nothing, all of `rax` is what it was. `cmovcc` clears the upper half
        // whichever way its condition went.
        for (asm, code, upper, whole) in [
            (
                "bsf eax,ecx",
                &[0x0f, 0xbc, 0xc1][..],
                "0..1 computed from ax[4..5], cx[0..4]",
                "0..1 computed from ax[0..8], cx[0..4]",
            ),
            (
                "bsr eax,ecx",
                &[0x0f, 0xbd, 0xc1],
                "0..1 computed from ax[4..5], cx[0..4]",
                "0..1 computed from ax[0..8], cx[0..4]",
            ),
            (
                "lar eax,ecx",
                &[0x0f, 0x02, 0xc1],
                "0..1 computed from ax[4..5], cx[0..2]",
                "0..1 computed from ax[0..8], cx[0..2]",
            ),
            (
                "lsl eax,ecx",
                &[0x0f, 0x03, 0xc1],
                "0..1 computed from ax[4..5], cx[0..2]",
                "0..1 computed from ax[0..8], cx[0..2]",
            ),
            (
                "cmpxchg ecx,edx",
                &[0x0f, 0xb1, 0xd1],
                "0..1 computed from ax[4..5], cx[0..4], dx[0..4], ax[0..4]",
                "0..1 computed from ax[0..8], cx[0..4], dx[0..4], ax[0..4]",
            ),
            // Of more inputs than four, the four that are followed.
            (
                "cmpxchg8b [rcx]",
                &[0x0f, 0xc7, 0x09],
                "0..1 computed from ax[4..5], cx[0..4], bx[0..4], ax[0..4]",
                "0..1 computed from ax[0..8], cx[0..4], bx[0..4], ax[0..4]",
            ),
            (
                "cmove eax,ecx",
                &[0x0f, 0x44, 0xc1],
                "0..1 constant",
                "0..1 computed from ax[0..4], cx[0..4]",
            ),
        ] {
            let ins = decoded(X64, asm, code);
            let said = |offset, size| {
                let view = written_view(X64, &ins, "rax", offset, size).unwrap();
                told(vec![Some(register_hop(
                    X64,
                    &ins,
                    "rax",
                    offset,
                    size,
                    &view,
                    &[],
                ))])
            };
            assert_eq!(said(4, 1), upper, "{asm}");
            assert_eq!(said(0, 8), whole, "{asm}");
        }
        // Of `eax` alone it is what it was compared with, written or not.
        assert_eq!(
            register_on(X64, "cmpxchg ecx,edx", &[0x0f, 0xb1, 0xd1], "eax", &[]),
            "0..4 copied from cx[0..4]"
        );
    }

    #[test]
    fn a_register_read_without_being_named_is_an_input_though_it_is_an_address_too() {
        let m = read(SOURCE, 16);
        for (asm, code, to, said) in [
            (
                "mulx ecx,eax,[edx]",
                &[0xc4, 0xe2, 0x7b, 0xf6, 0x0a][..],
                "ecx",
                "0..4 computed from all of dx[0..4], m[0..16]",
            ),
            (
                "pcmpestri xmm0,[edx],3",
                &[0x66, 0x0f, 0x3a, 0x61, 0x02, 3],
                "ecx",
                "0..4 computed from all of zmm0[0..16], dx[0..4], ax[0..4], m[0..16]",
            ),
            (
                "div dword ptr [edx]",
                &[0xf7, 0x32],
                "eax",
                "0..4 computed from all of dx[0..4], ax[0..4], m[0..16]",
            ),
            // A byte divides `ax`, so `edx` is an address alone here.
            (
                "div byte ptr [edx]",
                &[0xf6, 0x32],
                "ax",
                "0..2 computed from all of ax[0..2], m[0..16]",
            ),
            // This one's other register is where it writes, and `edx` an address alone.
            (
                "mul dword ptr [edx]",
                &[0xf7, 0x22],
                "eax",
                "0..4 computed from all of ax[0..4], m[0..16]",
            ),
            (
                "mul dword ptr [edx]",
                &[0xf7, 0x22],
                "edx",
                "0..4 computed from all of ax[0..4], m[0..16]",
            ),
        ] {
            assert_eq!(register_on(X86, asm, code, to, &m), said, "{asm}");
        }
        let old = read(TARGET, 4);
        for (asm, code, said) in [
            (
                "cmpxchg [eax],ecx",
                [0x0f, 0xb1, 0x08],
                "0..4 computed from all of old[0..4], ax[0..4], cx[0..4]",
            ),
            (
                "cmpxchg [edx],ecx",
                [0x0f, 0xb1, 0x0a],
                "0..4 computed from all of old[0..4], cx[0..4], ax[0..4]",
            ),
        ] {
            assert_eq!(memory_on(X86, asm, &code, 4, &old), said, "{asm}");
        }
        // The new value of the pair is in `ecx` and `ebx`, and the fifth input is the last half of
        // what it was compared with.
        let pair = [0x0f, 0xc7, 0x09];
        let old = read(TARGET, 8);
        assert_eq!(
            memory_on(X86, "cmpxchg8b [ecx]", &pair, 8, &old),
            "0..8 computed from all of old[0..8], cx[0..4], bx[0..4], ax[0..4]"
        );
        // Where the address is another part of the register than the data, it is an address alone.
        for (asm, code, size, said) in [
            (
                "cmpxchg [rax+rcx],ecx",
                &[0x0f, 0xb1, 0x0c, 0x08][..],
                4,
                "0..4 computed from all of old[0..4], cx[0..4], ax[0..4]",
            ),
            (
                "cmpxchg8b [rax]",
                &[0x0f, 0xc7, 0x08],
                8,
                "0..8 computed from all of old[0..8], cx[0..4], bx[0..4], ax[0..4]",
            ),
            (
                "cmpxchg [eax],rcx",
                &[0x67, 0x48, 0x0f, 0xb1, 0x08],
                8,
                "0..8 computed from all of old[0..8], cx[0..8], ax[0..8]",
            ),
        ] {
            let old = read(TARGET, size);
            assert_eq!(memory_on(X64, asm, code, size, &old), said, "{asm}");
        }
    }

    #[test]
    fn a_masked_move_is_not_followed_as_a_move() {
        // The bytes `k1` leaves out are the register's own.
        let code = [0x62, 0xf1, 0x7f, 0x49, 0x6f, 0x01];
        let ins = decoded(X64, "vmovdqu8 zmm0{k1},[rcx]", &code);
        let view = written_view(X64, &ins, "zmm0", 0, 1).unwrap();
        let hop = register_hop(X64, &ins, "zmm0", 0, 1, &view, &read(SOURCE, 64));
        assert_eq!(hop.how, How::Computed);
        assert_eq!(
            hop.inputs.iter().map(place).collect::<Vec<_>>(),
            [("zmm0".into(), 0, 64), ("m".into(), 0, 64)]
        );
        assert!(hop.note.unwrap().contains("`k1`"));
    }

    #[test]
    fn a_broadcast_is_traced_to_the_whole_of_the_element_it_read() {
        // The fifth byte is made from the element's first, and no fifth was read.
        let code = [0x62, 0xf1, 0x6d, 0x58, 0xdb, 0x09];
        for set in [X64, X86] {
            let ins = decoded(set, "vpandd zmm1,zmm2,[ecx]{1to16}", &code);
            let view = written_view(set, &ins, "zmm1", 4, 1).unwrap();
            let hop = register_hop(set, &ins, "zmm1", 4, 1, &view, &read(SOURCE, 4));
            assert_eq!(
                hop.inputs.iter().map(place).collect::<Vec<_>>(),
                [("zmm2".into(), 4, 1), ("m".into(), 0, 4)]
            );
        }
    }

    #[test]
    fn an_exchange_moves_each_side_to_the_other() {
        let m = read(TARGET, 4);
        for (asm, code, to, said) in [
            (
                "xchg eax,ecx",
                &[0x91][..],
                "eax",
                "0..4 copied from cx[0..4]",
            ),
            ("xchg eax,ecx", &[0x91], "ecx", "0..4 copied from ax[0..4]"),
            (
                "xchg [rcx],eax",
                &[0x87, 0x01],
                "eax",
                "0..4 loaded from old[0..4]",
            ),
            (
                "xadd [rcx],eax",
                &[0x0f, 0xc1, 0x01],
                "eax",
                "0..4 loaded from old[0..4]",
            ),
            (
                "xadd ecx,eax",
                &[0x0f, 0xc1, 0xc1],
                "eax",
                "0..4 copied from cx[0..4]",
            ),
            (
                "xadd ecx,eax",
                &[0x0f, 0xc1, 0xc1],
                "ecx",
                "0..4 computed from all of cx[0..4], ax[0..4]",
            ),
            (
                "cmpxchg [rcx],edx",
                &[0x0f, 0xb1, 0x11],
                "eax",
                "0..4 loaded from old[0..4]",
            ),
        ] {
            let reads = if asm.contains('[') { &m[..] } else { &[] };
            assert_eq!(register(asm, code, to, reads), said, "{asm}");
        }
        // Each half of a pair takes its half of what was there.
        let pair = [0x0f, 0xc7, 0x09];
        let old = read(TARGET, 8);
        let [low, high] = ["eax", "edx"].map(|to| register("cmpxchg8b [rcx]", &pair, to, &old));
        assert_eq!(low, "0..4 loaded from old[0..4]");
        assert_eq!(high, "0..4 loaded from old[4..8]");
        let pair = [0x48, 0x0f, 0xc7, 0x09];
        let old = read(TARGET, 16);
        let [low, high] =
            ["rax", "rdx"].map(|to| register_on(X64, "cmpxchg16b [rcx]", &pair, to, &old));
        assert_eq!(low, "0..8 loaded from old[0..8]");
        assert_eq!(high, "0..8 loaded from old[8..16]");
        assert_eq!(
            memory("xchg [rcx],eax", &[0x87, 0x01], 4, &m),
            "0..4 stored from ax[0..4]"
        );
        assert_eq!(
            memory("lock xadd [rcx],eax", &[0xf0, 0x0f, 0xc1, 0x01], 4, &m),
            "0..4 computed from all of old[0..4], ax[0..4]"
        );
        assert_eq!(
            memory("cmpxchg [rcx],edx", &[0x0f, 0xb1, 0x11], 4, &m),
            "0..4 computed from all of old[0..4], dx[0..4], ax[0..4]"
        );
    }

    #[test]
    fn a_store_is_followed_to_the_bytes_it_stored() {
        for (asm, code, size, said) in [
            (
                "mov [rcx],eax",
                &[0x89, 0x01][..],
                4,
                "0..4 stored from ax[0..4]",
            ),
            (
                "mov [rcx],ah",
                &[0x88, 0x21],
                1,
                "0..1 stored from ax[1..2]",
            ),
            (
                "mov byte ptr [rcx],5",
                &[0xc6, 0x01, 0x05],
                1,
                "0..1 constant",
            ),
            (
                "movups [rcx],xmm0",
                &[0x0f, 0x11, 0x01],
                16,
                "0..16 stored from zmm0[0..16]",
            ),
            (
                "movss [rcx],xmm0",
                &[0xf3, 0x0f, 0x11, 0x01],
                4,
                "0..4 stored from zmm0[0..4]",
            ),
            (
                "movlps [rcx],xmm2",
                &[0x0f, 0x13, 0x11],
                8,
                "0..8 stored from zmm2[0..8]",
            ),
            (
                "movhps [rcx],xmm2",
                &[0x0f, 0x17, 0x11],
                8,
                "0..8 stored from zmm2[8..16]",
            ),
            (
                "vmovdqu [rcx],ymm0",
                &[0xc5, 0xfe, 0x7f, 0x01],
                32,
                "0..32 stored from zmm0[0..32]",
            ),
            (
                "movnti [rcx],eax",
                &[0x0f, 0xc3, 0x01],
                4,
                "0..4 stored from ax[0..4]",
            ),
            // Not a move of the bytes it stored: one of sixteen, and the flags.
            (
                "pextrb [rcx],xmm0,3",
                &[0x66, 0x0f, 0x3a, 0x14, 0x01, 0x03],
                1,
                "0..1 computed from zmm0[0..16]",
            ),
            ("sete [rcx]", &[0x0f, 0x94, 0x01], 1, "0..1 computed"),
            ("fxsave [rcx]", &[0x0f, 0xae, 0x01], 16, "0..16 unresolved"),
        ] {
            assert_eq!(memory(asm, code, size, &[]), said, "{asm}");
        }
    }

    #[test]
    fn a_read_modify_write_is_computed_from_what_was_there() {
        let old = read(TARGET, 4);
        for (asm, code, said) in [
            (
                "xor [rcx],eax",
                &[0x31, 0x01][..],
                "0..4 computed from old[0..4], ax[0..4]",
            ),
            (
                "add [rcx],eax",
                &[0x01, 0x01],
                "0..4 computed from all of old[0..4], ax[0..4]",
            ),
            (
                "inc dword ptr [rcx]",
                &[0xff, 0x01],
                "0..4 computed from all of old[0..4]",
            ),
        ] {
            assert_eq!(memory(asm, code, 4, &old), said, "{asm}");
        }
        let key = memory(
            "xor byte ptr [rcx],5Ah",
            &[0x80, 0x31, 0x5a],
            1,
            &read(TARGET, 1),
        );
        assert_eq!(key, "0..1 computed from old[0..1]");
    }

    #[test]
    fn a_string_instruction_copies_its_memory_and_steps_its_pointers() {
        let m = read(SOURCE, 1);
        // Its memory is no operand of its own, which is what tells its `movsd` from SSE's.
        assert_eq!(
            memory("rep movsb", &[0xf3, 0xa4], 1, &m),
            "0..1 copied from m[0..1]"
        );
        assert_eq!(
            memory("movsd", &[0xa5], 4, &read(SOURCE, 4)),
            "0..4 copied from m[0..4]"
        );
        assert_eq!(
            memory("rep stosb", &[0xf3, 0xaa], 1, &[]),
            "0..1 stored from ax[0..1]"
        );
        assert_eq!(
            register("lodsb", &[0xac], "al", &m),
            "0..1 loaded from m[0..1]"
        );
        assert_eq!(
            register("xlatb", &[0xd7], "al", &m),
            "0..1 loaded from m[0..1]"
        );
        for name in ["edi", "esi", "ecx"] {
            assert_eq!(
                register_on(X86, "rep movsb", &[0xf3, 0xa4], name, &m),
                format!("0..4 computed from all of {}[0..4]", &name[1..])
            );
        }
        assert_eq!(
            register_on(X64, "rep stosb", &[0xf3, 0xaa], "rcx", &[]),
            "0..8 computed from all of cx[0..8]"
        );
    }

    #[test]
    fn the_stack_is_followed_and_its_pointer_is_not() {
        let m = read(SOURCE, 8);
        assert_eq!(
            register("pop rax", &[0x58], "eax", &m),
            "0..4 loaded from m[0..4]"
        );
        assert_eq!(
            register("leave", &[0xc9], "ebp", &m),
            "0..4 loaded from m[0..4]"
        );
        assert_eq!(
            memory("push rax", &[0x50], 4, &[]),
            "0..4 stored from ax[0..4]"
        );
        assert_eq!(memory("push 5", &[0x6a, 0x05], 4, &[]), "0..4 constant");
        assert_eq!(
            memory("push [rcx]", &[0xff, 0x31], 4, &m),
            "0..4 copied from m[0..4]"
        );
        assert_eq!(
            memory("pop [rcx]", &[0x8f, 0x01], 4, &m),
            "0..4 copied from m[0..4]"
        );
        assert_eq!(
            memory("call", &[0xe8, 0, 0, 0, 0], 4, &[]),
            "0..4 returnaddress"
        );
        for (asm, code) in [
            ("push rax", &[0x50][..]),
            ("push sp", &[0x66, 0x54]),
            ("pop rax", &[0x58]),
            ("call", &[0xe8, 0, 0, 0, 0]),
            ("ret", &[0xc3]),
        ] {
            assert_eq!(register(asm, code, "esp", &m), "0..4 unresolved", "{asm}");
        }
        // A frame's end is not the stack counting itself.
        assert_eq!(
            register_on(X86, "leave", &[0xc9], "esp", &m),
            "0..4 computed from all of bp[0..4]"
        );
    }

    #[test]
    fn a_frame_pointer_comes_from_the_stack_pointer_and_not_from_the_one_it_replaced() {
        let (plain, nested) = ([0xc8, 0x10, 0, 0], [0xc8, 0x10, 0, 3]);
        for (asm, code) in [("enter 16,0", &plain), ("enter 16,3", &nested)] {
            // The nested one reads outer frames' pointers, which only go to the stack.
            let outer = read(SOURCE, 16);
            for (set, to, said) in [
                (X64, "rbp", "0..8 computed from all of sp[0..8]"),
                (X86, "ebp", "0..4 computed from all of sp[0..4]"),
                (X86, "esp", "0..4 unresolved"),
            ] {
                assert_eq!(register_on(set, asm, code, to, &outer), said, "{asm}");
            }
        }
        // Its 16-bit form writes two bytes of it, from as many.
        let short = [0x66, 0xc8, 0x10, 0, 0];
        assert_eq!(
            register("enter 16,0", &short, "ebp", &[]),
            "0..2 computed from all of sp[0..2]; 2..4 kept"
        );
        for (set, size) in [(X64, 8), (X86, 4)] {
            assert_eq!(
                memory_on(set, "enter 16,0", &plain, size, &[]),
                format!("0..{size} computed from all of bp[0..{size}]")
            );
        }
        // Which of its four values a write of this one stored is not told from the write.
        assert_eq!(memory("enter 16,3", &nested, 4, &[]), "0..4 unresolved");
    }

    #[test]
    fn every_register_popped_at_once_comes_from_its_own_place() {
        // As TTD lists them: a read for each register, and none of the stack pointer's place.
        let popped = |each: u64| -> Vec<Read> {
            let places = [0, 1, 2, 4, 5, 6, 7];
            let at = |place| SOURCE + place * each;
            places
                .map(|n| (at(n), each))
                .map(|(address, size)| Read { address, size })
                .into()
        };
        for (to, wide, narrow) in [
            ("edi", "m[0..4]", "m[0..2]"),
            ("esi", "m[4..8]", "m[2..4]"),
            ("ebp", "m[8..12]", "m[4..6]"),
            ("ebx", "m[16..20]", "m[8..10]"),
            ("edx", "m[20..24]", "m[10..12]"),
            ("ecx", "m[24..28]", "m[12..14]"),
            ("eax", "m[28..32]", "m[14..16]"),
        ] {
            assert_eq!(
                register_on(X86, "popad", &[0x61], to, &popped(4)),
                format!("0..4 loaded from {wide}")
            );
            assert_eq!(
                register_on(X86, "popa", &[0x66, 0x61], to, &popped(2)),
                format!("0..2 loaded from {narrow}; 2..4 kept")
            );
        }
        let pointer = register_on(X86, "popad", &[0x61], "esp", &popped(4));
        assert_eq!(pointer, "0..4 unresolved");
        // TTD lists eight writes for these, and which of them one is is not told from it.
        for (asm, code, size) in [("pushad", &[0x60][..], 4), ("pusha", &[0x66, 0x60], 2)] {
            let said = memory_on(X86, asm, code, size, &[]);
            assert_eq!(said, format!("0..{size} unresolved"), "{asm}");
        }
    }

    #[test]
    fn a_32_bit_program_enters_the_kernel_by_a_far_jump() {
        let far = decode_instruction(&[0xea, 0x78, 0x56, 0x34, 0x12, 0x33, 0], 0x1000, X86);
        assert!(crate::ttd_analysis::is_system_call(&far));
        let near = decode_instruction(&[0xe9, 0, 0, 0, 0], 0x1000, X86);
        assert!(!crate::ttd_analysis::is_system_call(&near));
        // One that stays in 32-bit code enters nothing.
        let within = decode_instruction(&[0xea, 0x78, 0x56, 0x34, 0x12, 0x23, 0], 0x1000, X86);
        assert!(!crate::ttd_analysis::is_system_call(&within));
    }
}
