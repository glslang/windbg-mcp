//! What an instruction that failed in a recording had tried to do with memory.
//!
//! The record of an access violation says it in two parameters: whether it was a read, a write or a
//! jump, and where. **In a recording both can be wrong**, because TTD's recorder runs the program's
//! instructions itself and makes that record. What it was seen to have:
//!
//! * as a read: a jump to what cannot be executed, and a write to what cannot be read either;
//! * most addresses rounded down to 32 bytes;
//! * of an x64 address only the low 48 bits, or all ones where the highest of those is set, as it is
//!   in the kernel's addresses and in the `0xdddddddddddddddd` of freed memory.
//!
//! Of an instruction that exchanges a value it has what the processor says, which for what is no
//! address is all ones as well.
//!
//! The instruction and its registers are right, and say everything that it does with memory. So
//! this takes those, and of the record only which of them it can be about.
//!
//! Measured 2027-01-01 (TTD 1.11.584.0), by making the same accesses with and without the recorder:
//! the tests have what it put down. A first access to a guard page and a stack overflow are
//! recorded in the same way. ARM64 was not measured, and is not worked out here.

use dbgscope::dbgeng::InstructionSet;
use iced_x86::{
    Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};

/// One thing that an instruction does with memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    /// `read`, `write` or `execute`.
    pub operation: &'static str,
    pub address: u64,
    /// How many bytes, where the instruction says. Not for its own execution.
    pub size: Option<u64>,
}

/// A thread that is about to run an instruction.
pub struct Stopped<'a> {
    pub set: InstructionSet,
    /// The address of the instruction.
    pub ip: u64,
    /// What is there, as far as it can be read.
    pub code: &'a [u8],
    /// A register by its name, `rax` or `eax`.
    pub register: &'a dyn Fn(&str) -> Option<u64>,
    /// What `gs` is relative to in 64-bit code, and `fs` in 32-bit code.
    pub teb: Option<u64>,
}

/// The most bytes that an instruction has.
pub const LONGEST_INSTRUCTION: u64 = 15;

/// The smallest part of memory that has a protection of its own.
const PAGE: u64 = 0x1000;

/// What the recorder rounds down to.
const BLOCK: u64 = 32;

impl Stopped<'_> {
    /// What the instruction does with memory that the recording can mean by a `how` (the record's
    /// first parameter: 0 for a read, 1 for a write) at `at` (its second).
    ///
    /// More than one where the recording does not say which failed, as for a `movsb` between two
    /// places in one block. None where the instruction does nothing of the kind, or is neither
    /// x64's nor x86's.
    pub fn attempted(&self, how: u64, at: u64) -> Vec<Access> {
        let (bits, kept) = match self.set {
            InstructionSet::X86 => (32, u64::from(u32::MAX)),
            InstructionSet::Amd64 => (64, (1 << 48) - 1),
            _ => return Vec::new(),
        };
        // No address of the program's: one of the kernel's, or none at all.
        let outside = |address: u64| address >> 47 != 0;
        let mut decoder = Decoder::with_ip(bits, self.code, self.ip, DecoderOptions::NONE);
        let instruction = decoder.decode();
        let length = match instruction.is_invalid() {
            true => LONGEST_INSTRUCTION,
            false => instruction.len() as u64,
        };

        // What can be executed can be read. So where a read failed in the instruction's own page or
        // in its own bytes, it was the instruction that could not be. Nor does a read fail where only
        // the low 48 bits of its address are such a place, since the recorder goes by those.
        let ip = self.ip & kept;
        let page_end = (ip | (PAGE - 1)) + 1;
        let own = page_end - PAGE..page_end.max(ip + length);
        if how != 1 && (own.contains(&at) || outside(self.ip)) {
            let runs_on = !outside(self.ip) && at >= page_end;
            return vec![Access {
                operation: "execute",
                address: if runs_on { at } else { self.ip },
                size: None,
            }];
        }

        let means = |address: u64, size: u64| {
            let is =
                |first: u64| at == first & !(BLOCK - 1) || at.wrapping_sub(first) < size.max(1);
            is(address) || is(address & kept) || (at == u64::MAX && outside(address))
        };
        let mut found = Vec::new();
        for used in InstructionInfoFactory::new()
            .info(&instruction)
            .used_memory()
        {
            let operation = match used.access() {
                OpAccess::Read | OpAccess::CondRead if how != 1 => "read",
                // The processor asks for both at once, and calls that a write.
                OpAccess::Write
                | OpAccess::CondWrite
                | OpAccess::ReadWrite
                | OpAccess::ReadCondWrite => "write",
                _ => continue,
            };
            let address = used.virtual_address(0, |name, _, _| self.value(name));
            let past = self.past_its_operand(&instruction);
            let (Some(address), Some(past)) = (address, past) else {
                continue;
            };
            // Where an operand's address has fewer bits than the code's, a processor goes round the
            // end of those. The recorder does not, and it is what ran this.
            let address = address.wrapping_add(past) & (u64::MAX >> (64 - bits));
            // What a repeated instruction does with memory has no size here. Each time has one.
            let size = match used.memory_size().size() {
                0 => instruction.memory_size().size() as u64,
                size => size as u64,
            };
            let access = Access {
                operation,
                address,
                size: (size != 0).then_some(size),
            };
            if means(address, size) && !found.contains(&access) {
                found.push(access);
            }
        }
        found
    }

    /// How far from its operand an instruction goes: 0 for all but the ones that test a bit, whose
    /// number can be that of one in front of the operand or behind it.
    fn past_its_operand(&self, instruction: &Instruction) -> Option<u64> {
        let tests_a_bit = matches!(
            instruction.mnemonic(),
            Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
        );
        if !tests_a_bit || instruction.op1_kind() != OpKind::Register {
            return Some(0);
        }
        let number = instruction.op1_register();
        let (bytes, unused) = (number.size() as i64, 64 - 8 * number.size());
        let number = (self.value(number)? << unused) as i64 >> unused;
        Some((number.div_euclid(8 * bytes) * bytes) as u64)
    }

    /// What a register in an operand adds to its address.
    fn value(&self, register: Register) -> Option<u64> {
        let wide = self.set == InstructionSet::Amd64;
        if register.is_segment_register() {
            return match register {
                Register::GS if wide => self.teb,
                Register::FS if !wide => self.teb,
                Register::FS | Register::GS => None,
                _ => Some(0),
            };
        }
        // A vector register has an index for each of several addresses.
        if !register.is_gpr() {
            return None;
        }
        let whole = match wide {
            true => register.full_register(),
            false => register.full_register32(),
        };
        let value = (self.register)(&format!("{whole:?}").to_ascii_lowercase())?;
        Some(value & (u64::MAX >> (64 - 8 * register.size())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the recorder put down for some accesses, and what the processor refused when the same
    /// program ran without it. Of what is no address that says nothing, and it is what the register
    /// had.
    ///
    /// Of each: the instruction, its bytes, its registers, what the recording has, and what it was.
    #[test]
    fn test_what_was_attempted_is_what_the_processor_refused() {
        type Row = (
            &'static str,
            &'static [u8],
            &'static [(&'static str, u64)],
            (u64, u64),
            (&'static str, u64, u64),
        );
        // All of 64-bit code, and all given one address, which matters for `rip` alone.
        let rows: &[Row] = &[
            (
                "mov eax,[rcx]",
                &[0x8b, 0x01],
                &[("rcx", 0x3000_101c)],
                (0, 0x3000_1000),
                ("read", 0x3000_101c, 4),
            ),
            (
                "mov [rcx],al",
                &[0x88, 0x01],
                &[("rcx", 0x3000_101d)],
                (0, 0x3000_1000),
                ("write", 0x3000_101d, 1),
            ),
            (
                "mov [rcx+rdx*8+10h],rax",
                &[0x48, 0x89, 0x44, 0xd1, 0x10],
                &[("rcx", 0x3000_1000), ("rdx", 5)],
                (0, 0x3000_1020),
                ("write", 0x3000_1038, 8),
            ),
            (
                "a write to what can be read",
                &[0x89, 0x01],
                &[("rcx", 0x3000_2234)],
                (1, 0x3000_2234),
                ("write", 0x3000_2234, 4),
            ),
            (
                "inc dword [rcx]",
                &[0xff, 0x01],
                &[("rcx", 0x3000_1024)],
                (0, 0x3000_1020),
                ("write", 0x3000_1024, 4),
            ),
            (
                "lock xadd [rcx],eax",
                &[0xf0, 0x0f, 0xc1, 0x01],
                &[("rcx", 0x3000_1028)],
                (1, 0x3000_1028),
                ("write", 0x3000_1028, 4),
            ),
            (
                "cmpxchg16b [rcx]",
                &[0x48, 0x0f, 0xc7, 0x09],
                &[("rcx", 0x3000_1030)],
                (0, 0x3000_1020),
                ("write", 0x3000_1030, 16),
            ),
            (
                "push [rcx], which also writes the stack",
                &[0xff, 0x31],
                &[("rcx", 0x3000_1038), ("rsp", 0x70_ff00)],
                (0, 0x3000_1020),
                ("read", 0x3000_1038, 8),
            ),
            (
                "vmovups ymm0,[rcx], whose address is not rounded",
                &[0xc5, 0xfc, 0x10, 0x01],
                &[("rcx", 0x3000_1070)],
                (0, 0x3000_1070),
                ("read", 0x3000_1070, 32),
            ),
            (
                "mov eax,[rcx] that begins in a page that can be read",
                &[0x8b, 0x01],
                &[("rcx", 0x1a6_0ede_0ffe)],
                (0, 0x1a6_0ede_1000),
                ("read", 0x1a6_0ede_0ffe, 4),
            ),
            (
                "mov eax,[rip+1ffah]",
                &[0x8b, 0x05, 0xfa, 0x1f, 0x00, 0x00],
                &[],
                (0, 0x2000_2000),
                ("read", 0x2000_2000, 4),
            ),
            (
                "mov eax,gs:[rcx]",
                &[0x65, 0x8b, 0x01],
                &[("rcx", 0x700_0000)],
                (0, 0xbe_d8b2_c000),
                ("read", 0xbe_d8b2_c000, 4),
            ),
            (
                "rep movsb, part of the way, of which the write failed",
                &[0xf3, 0xa4],
                &[("rsi", 0x3000_0264), ("rdi", 0x3000_1000), ("rcx", 200)],
                (0, 0x3000_1000),
                ("write", 0x3000_1000, 1),
            ),
            (
                "rep stosd",
                &[0xf3, 0xab],
                &[("rdi", 0x3000_1000), ("rcx", 275)],
                (0, 0x3000_1000),
                ("write", 0x3000_1000, 4),
            ),
            (
                "fxsave [rcx]",
                &[0x0f, 0xae, 0x01],
                &[("rcx", 0x3000_1200)],
                (0, 0x3000_1200),
                ("write", 0x3000_1200, 512),
            ),
            (
                "mov eax,[ecx]",
                &[0x67, 0x8b, 0x01],
                &[("rcx", 0x3000_1060)],
                (0, 0x3000_1060),
                ("read", 0x3000_1060, 4),
            ),
            (
                "bt [rcx],rdx, of a bit behind its operand",
                &[0x48, 0x0f, 0xa3, 0x11],
                &[("rcx", 0x3000_0fc0), ("rdx", 64 * 8 + 9)],
                (0, 0x3000_1000),
                ("read", 0x3000_1000, 8),
            ),
            (
                "bts [rcx],rdx, of a bit in front of its operand",
                &[0x48, 0x0f, 0xab, 0x11],
                &[("rcx", 0x3000_1040), ("rdx", -9i64 as u64)],
                (0, 0x3000_1020),
                ("write", 0x3000_1038, 8),
            ),
            (
                "bt dword [rcx],7",
                &[0x0f, 0xba, 0x21, 0x07],
                &[("rcx", 0x3000_1021)],
                (0, 0x3000_1020),
                ("read", 0x3000_1021, 4),
            ),
            (
                "rep movsq, whose write begins in a page that can be written",
                &[0xf3, 0x48, 0xa5],
                &[("rsi", 0x3000_0260), ("rdi", 0x3000_0ffc), ("rcx", 18)],
                (0, 0x3000_1000),
                ("write", 0x3000_0ffc, 8),
            ),
            (
                "mov rax,[rcx+18h] of a null pointer",
                &[0x48, 0x8b, 0x41, 0x18],
                &[("rcx", 0)],
                (0, 0),
                ("read", 0x18, 8),
            ),
            (
                "xlatb",
                &[0xd7],
                &[("rbx", 0x3000_1080), ("rax", 0)],
                (0, 0x3000_1080),
                ("read", 0x3000_1080, 1),
            ),
            (
                "mov eax,[rcx] of what is no address",
                &[0x8b, 0x01],
                &[("rcx", 0x8000_0000_0000_0010)],
                (0, 0),
                ("read", 0x8000_0000_0000_0010, 4),
            ),
            (
                "mov [rcx],eax of what is no address",
                &[0x89, 0x01],
                &[("rcx", 0x4141_4141_4141_4141)],
                (0, 0x4141_4141_4140),
                ("write", 0x4141_4141_4141_4141, 4),
            ),
            (
                "mov [rcx],eax of the kernel's",
                &[0x89, 0x01],
                &[("rcx", 0xffff_f780_0010_0010)],
                (0, u64::MAX),
                ("write", 0xffff_f780_0010_0010, 4),
            ),
            (
                "xchg [rcx],eax of the kernel's",
                &[0x87, 0x01],
                &[("rcx", 0xffff_f780_0010_0010)],
                (1, 0xffff_f780_0010_0010),
                ("write", 0xffff_f780_0010_0010, 4),
            ),
            (
                "xchg [rcx],eax of what is no address",
                &[0x87, 0x01],
                &[("rcx", 0x4141_4141_4141_4141)],
                (0, u64::MAX),
                ("write", 0x4141_4141_4141_4141, 4),
            ),
            (
                "mov eax,[rcx] of what is no address by one bit",
                &[0x8b, 0x01],
                &[("rcx", 0x8000_2000_0010)],
                (0, u64::MAX),
                ("read", 0x8000_2000_0010, 4),
            ),
            (
                "mov [rcx+18h],rax with what freed memory is filled with",
                &[0x48, 0x89, 0x41, 0x18],
                &[("rcx", 0xdddd_dddd_dddd_dddd)],
                (0, u64::MAX),
                ("write", 0xdddd_dddd_dddd_ddf5, 8),
            ),
            (
                "call [rcx] with the same, which also writes the stack",
                &[0xff, 0x11],
                &[("rcx", 0xdddd_dddd_dddd_dddd), ("rsp", 0x70_ff00)],
                (0, u64::MAX),
                ("read", 0xdddd_dddd_dddd_dddd, 8),
            ),
        ];
        for (what, code, registers, (how, at), (operation, address, size)) in rows {
            let stopped = Stopped {
                set: InstructionSet::Amd64,
                ip: 0x2000_0000,
                code,
                register: &|name| {
                    let mut registers = registers.iter();
                    registers.find(|(known, _)| *known == name).map(|at| at.1)
                },
                teb: Some(0xbe_d1b2_c000),
            };
            let tried = Access {
                operation,
                address: *address,
                size: Some(*size),
            };
            assert_eq!(stopped.attempted(*how, *at), [tried], "{what}");
        }
    }

    /// A jump to what cannot be executed is recorded as a read, and often of a nearby address.
    #[test]
    fn test_a_jump_to_what_cannot_be_executed_is_told_from_a_read() {
        let at = |ip, code| Stopped {
            set: InstructionSet::Amd64,
            ip,
            code,
            register: &|_| Some(0x2000_2000),
            teb: None,
        };
        let execute = |address| {
            [Access {
                operation: "execute",
                address,
                size: None,
            }]
        };
        // There is no reading what was never there.
        assert_eq!(at(0, &[]).attempted(0, 0), execute(0));
        assert_eq!(at(0x1234, &[]).attempted(0, 0x1234), execute(0x1234));
        let free = 0x4000_0015;
        assert_eq!(at(free, &[0x90]).attempted(0, 0x4000_001c), execute(free));
        let none = 0x4141_4141_4141_4141;
        assert_eq!(at(none, &[]).attempted(0, 0x4141_4141_4141), execute(none));
        // The last is where a `ret` is, in all but its highest bit.
        let freed = 0xdddd_dddd_dddd_dddd;
        for (ip, code) in [
            (0xffff_f780_0010_0010, &[][..]),
            (freed, &[]),
            (0x8000_0000_2000_0100, &[0xc3]),
        ] {
            assert_eq!(at(ip, code).attempted(0, u64::MAX), execute(ip));
        }

        // `mov rax,imm64` that runs on into a page that cannot be executed: all of it, and what is
        // in front of that page, where no more can be read.
        let long = [0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0];
        let next = 0x2000_2000;
        assert_eq!(at(next - 2, &long).attempted(0, next), execute(next));
        assert_eq!(at(next - 2, &long[..2]).attempted(0, next), execute(next));
        // `mov eax,[rip]` that ends where its page does, and reads the next one.
        let read = [Access {
            operation: "read",
            address: next,
            size: Some(4),
        }];
        let relative = [0x8b, 0x05, 0, 0, 0, 0];
        assert_eq!(at(next - 6, &relative).attempted(0, next), read);
        // `mov [rcx],eax` into its own page, which can be executed and not written.
        let write = [Access {
            operation: "write",
            address: next,
            size: Some(4),
        }];
        assert_eq!(at(next + 0x10, &[0x89, 0x01]).attempted(1, next), write);
    }

    #[test]
    fn test_an_address_takes_as_much_of_a_register_as_its_operand_names() {
        let stopped = |set, code| Stopped {
            set,
            ip: 0x2000_0000,
            code,
            register: &|name| match name {
                "rcx" => Some(0xabcd_0000_3000_1060),
                "ecx" => Some(0x3000_1060),
                "rbx" => Some(0x3000_1040),
                "rax" => Some(0x1122_3321),
                "rdx" => Some(0xffff_fff7),
                _ => None,
            },
            teb: Some(0x3000_0000),
        };
        use InstructionSet::{Amd64, X86};
        let found = |set, code| {
            let found = stopped(set, code).attempted(0, 0x3000_1060);
            found.iter().map(|one| one.address).collect::<Vec<_>>()
        };
        // `mov eax,[ecx]` and `xlatb` in 64-bit code, and `mov eax,[ecx]` in 32-bit code.
        assert_eq!(found(Amd64, &[0x67, 0x8b, 0x01]), [0x3000_1060]);
        assert_eq!(found(Amd64, &[0xd7]), [0x3000_1061]);
        assert_eq!(found(X86, &[0x8b, 0x01]), [0x3000_1060]);
        // `mov eax,fs:[1060h]`, which is relative to the thread's block in 32-bit code alone.
        let absolute = [0x64, 0x8b, 0x04, 0x25, 0x60, 0x10, 0, 0];
        assert!(found(Amd64, &absolute).is_empty());
        assert_eq!(found(X86, &[0x64, 0xa1, 0x60, 0x10, 0, 0]), [0x3000_1060]);
        // `mov eax,fs:[0b0023060h]`, which goes round the end of 32 bits from a block at 7ffde000h.
        let round = Stopped {
            teb: Some(0x7ffd_e000),
            ..stopped(X86, &[0x64, 0xa1, 0x60, 0x30, 0x02, 0xb0])
        };
        assert_eq!(round.attempted(0, 0x3000_1060)[0].address, 0x3000_1060);
        // `bt [ecx],edx` of bit -9, in the four bytes in front.
        let bit = [0x67, 0x0f, 0xa3, 0x11];
        let found = stopped(Amd64, &bit).attempted(0, 0x3000_1040);
        assert_eq!(found[0].address, 0x3000_105c);
        // And of a null pointer, for which a processor would go round the end of 32 bits.
        let null = Stopped {
            register: &|name| Some(if name == "rdx" { 0xffff_fff7 } else { 0 }),
            ..stopped(Amd64, &bit)
        };
        let found = null.attempted(0, u64::MAX);
        assert_eq!(found[0].address, 0xffff_ffff_ffff_fffc);
    }

    #[test]
    fn test_what_the_recording_does_not_settle_is_not_settled_here() {
        let stopped = |code| Stopped {
            set: InstructionSet::X86,
            ip: 0x2000_0000,
            code,
            register: &|name| match name {
                "esi" => Some(0x3000_1044),
                "edi" => Some(0x3000_1041),
                "ecx" => Some(0x3000_0fc0),
                _ => None,
            },
            teb: None,
        };
        // `movsb` inside one block.
        let (read, write) = (("read", 0x3000_1044), ("write", 0x3000_1041));
        let either = [read, write].map(|(operation, address)| Access {
            operation,
            address,
            size: Some(1),
        });
        let found = stopped(&[0xa4]).attempted(0, 0x3000_1040);
        assert_eq!(found.len(), 2);
        assert!(either.iter().all(|one| found.contains(one)), "{found:?}");
        // The same where the recording has a write, and `cmpsb` of one byte with itself.
        assert_eq!(stopped(&[0xa4]).attempted(1, 0x3000_1040), [either[1]]);
        let itself = Stopped {
            register: &|_| Some(0x3000_1044),
            ..stopped(&[0xa6])
        };
        assert_eq!(itself.attempted(0, 0x3000_1040), [either[0]]);
        // `movsb` to what is no address, for which the recording would have all ones.
        let half = Stopped {
            set: InstructionSet::Amd64,
            register: &|name| match name {
                "rsi" => Some(0x3000_1044),
                _ => Some(0xdddd_dddd_dddd_dddd),
            },
            ..stopped(&[0xa4])
        };
        assert_eq!(half.attempted(0, 0x3000_1040), [either[0]]);
        // `bt [ecx],edx` and `mov eax,[eax]` with a register that could not be read, `int 20h`, and
        // no instruction at all.
        assert_eq!(stopped(&[0x0f, 0xa3, 0x11]).attempted(0, 0x3000_0fc0), []);
        assert_eq!(stopped(&[0x8b, 0x00]).attempted(0, 0x3000_1000), []);
        assert_eq!(stopped(&[0xcd, 0x20]).attempted(0, 0xffff_ffff), []);
        assert_eq!(stopped(&[]).attempted(0, 0x3000_1000), []);
        // `mov eax,[rcx]` of an address that a program can have, where the recording has none.
        let known = Stopped {
            set: InstructionSet::Amd64,
            register: &|_| Some(0x3000_1044),
            ..stopped(&[0x8b, 0x01])
        };
        assert_eq!(known.attempted(0, u64::MAX), []);
        // The same `movsb`, in code that it is no instruction of.
        let other = Stopped {
            set: InstructionSet::Arm64,
            ..stopped(&[0xa4])
        };
        assert_eq!(other.attempted(0, 0x3000_1040), []);
    }
}
