//! A TTD call's arguments, decoded by the function's declared signature (`FOLLOWUPS.md` item 143).
//!
//! The signatures are [`ttd_signatures.json`](ttd_signatures.json), generated from Microsoft's
//! Win32 and WDK metadata by `tools/winmd_signatures`. Its README says where the metadata comes
//! from and how to extend the list.
//!
//! **The words come from the calling convention at the function's entry, not from TTD's call
//! record.** The record holds as many words as the function's symbols declare. Public symbols
//! declare none, so it holds `TTD.DefaultParameterCount`, which is four, and `CreateFileW` takes
//! seven.
//!
//! **An input is read at the call, an output at the return.** An output is what an out-pointer
//! points at. It is read at the return and compared with what it held at the call. TTD records
//! only the program's own reads and writes, so a value the kernel wrote is in the recording only
//! from the program's first read of it. An output that reads back unchanged may therefore be one
//! the recording never saw written, and [`Argument::unchanged`] says so rather than presenting the
//! stale value as the answer. It says so only when the comparison covered the whole output: not a
//! preview of it, and not a structure that shows data through a pointer it holds (`WSABUF`), whose
//! own bytes can stay the same while that data changes.
//!
//! **An output of one value is settled by the program's next read of it.** Whether the replay
//! shows a kernel write at the return depends on the recording, not on the call: the fixture
//! recorded alone shows `NtCreateFile`'s handle there every time, and recorded beside other
//! recordings its handle read `NULL` at the return and the real one at the program's first read,
//! four sequences on. So an output of up to 8 bytes that reads the same at the return as at the
//! call, or does not read at one of them, is read again where the program next read it, and
//! [`Argument::read_at`] says where. That read counts only before the thread's next system call,
//! which could write the same address: the caller makes that bound, and on this fixture the
//! program's read came before any. Nor does it count after another thread wrote the address, since
//! what the program read then was that thread's value. A buffer or string is not read again: the program reads one in
//! pieces, so no single read says what all of it held.
//!
//! **A declared size or count bounds every read of what it measures.** The metadata names, for a
//! parameter, the one holding its size in bytes or its count of elements, and every shape the
//! table uses is one of these:
//!
//! - a byte buffer (`void*`, `BYTE*`, and a socket's `char*`) is read for its size, NUL or not,
//!   and shown as text or hex;
//! - a string with a count (`GetEnvironmentVariableW`'s buffer) is read to its NUL or its count,
//!   whichever comes first;
//! - an array (`WaitForMultipleObjects`' handles) is read element by element, up to
//!   [`ARRAY_CAP`];
//! - a structure is read by its layout where the size holds it, and as that many bytes where it
//!   does not (`VirtualQuery` passed less than a `MEMORY_BASIC_INFORMATION`); a pointer to a
//!   pointer (`NtAllocateVirtualMemory`'s base) is read as the pointer it is.
//!
//! The size or count is a value or, for an output, the address of one (`RegQueryValueExW`'s
//! `lpcbData`): then it is the capacity at the call and what was written at the return, and the
//! output is read for the lesser — or not bounded at all when the capacity could not be read, since
//! what a failed call writes there is the size it needed. Two structures are this pair inside a structure — a length and
//! then a pointer (`WSABUF`, `CRYPT_INTEGER_BLOB`) — and are read the same way, as is
//! `UNICODE_STRING`.
//!
//! **A call is decoded only in the module that declares it, or one that exports the same
//! function.** A program can have a `CreateFileW` of its own, and the table's prototype would
//! read its words as a path and an access mask.

use std::collections::HashMap;
use std::sync::LazyLock;

use dbgscope::dbgeng::InstructionSet;
use serde::Deserialize;

/// The longest string read, in characters.
const STRING_CAP: u64 = 512;

/// The most bytes of a sized buffer shown.
const BUFFER_CAP: u64 = 64;

/// The most elements of a counted array shown.
const ARRAY_CAP: u64 = 8;

/// The other modules exporting a declaring module's functions under the same names, so a call
/// recorded in one of them is the declared function: the API's own stub in the module the
/// metadata names, and the implementation behind it. Measured with `GetProcAddress` against each
/// candidate on Windows 26100 (ARM64), for every function in the table: of `kernel32`'s 93, 90
/// are exported by `kernelbase` as well; of `advapi32`'s 29, 18 by `kernelbase` (all the registry
/// functions but `RegDeleteKeyW`, and three process and token ones) and 17 of those by `kernel32`,
/// the services by `sechost` and CryptoAPI by `cryptsp`; `shell32`'s by `windows.storage`. Every
/// other module's functions are exported by that module alone. Module names are DbgEng's, which
/// writes a `.` in a module name as `_`.
const ALSO_EXPORTED_BY: &[(&str, &[&str])] = &[
    ("kernel32", &["kernelbase"]),
    (
        "advapi32",
        &["kernel32", "kernelbase", "sechost", "cryptsp"],
    ),
    ("shell32", &["windows_storage"]),
];

/// How many pointers a decode follows from an argument: into a structure, and from it into one
/// more (`OBJECT_ATTRIBUTES` to its `UNICODE_STRING`, then to the characters).
const DEPTH: usize = 2;

/// The most bytes read in one request. A string's end is not known before it is read, so it is
/// read in pieces that never cross a page, and a piece that does not read is tried again smaller
/// (16 bytes, then one character): a read is all or nothing, and one running past what the
/// recording holds would otherwise lose the characters before it too.
const CHUNK: u64 = 128;

#[derive(Deserialize)]
struct Table {
    functions: HashMap<String, Function>,
    names: HashMap<String, Names>,
    /// Each structure's layout for 64-bit targets and for 32-bit ones, from the definition for
    /// that width; `None` at a width the metadata has no single definition for.
    structs: HashMap<String, [Option<Struct>; 2]>,
}

#[derive(Deserialize)]
struct Function {
    /// The module the metadata imports the function from, `kernel32` for `KERNEL32.dll`.
    dll: String,
    returns: String,
    params: Vec<Param>,
}

#[derive(Deserialize)]
struct Param {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    dir: Direction,
    /// The parameter holding this one's size in bytes.
    #[serde(default)]
    bytes_param: Option<usize>,
    /// The parameter holding this one's count of elements or characters.
    #[serde(default)]
    count_param: Option<usize>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Direction {
    In,
    Out,
    Inout,
}

#[derive(Deserialize)]
struct Names {
    flags: bool,
    #[serde(default)]
    size: Option<u64>,
    values: Vec<(String, i64)>,
}

#[derive(Deserialize)]
struct Struct {
    size: u64,
    fields: Vec<Field>,
}

#[derive(Deserialize)]
struct Field {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    at: u64,
}

/// The table, parsed once. `None` only if the checked-in file does not parse, which
/// `the_table_parses_and_every_name_it_uses_has_an_entry` would have failed on first.
static TABLE: LazyLock<Option<Table>> =
    LazyLock::new(|| serde_json::from_str(include_str!("ttd_signatures.json")).ok());

/// A type as the table spells it: `u32`, `wstr`, `enum:FILE_SHARE_MODE`, `ptr:struct:X`, ...
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ty<'a> {
    Void,
    Bool(u64),
    Int { size: u64, signed: bool },
    Float(u64),
    WStr,
    AStr,
    Handle(&'a str),
    Status(&'a str),
    Enum(&'a str),
    Ptr(Box<Ty<'a>>),
    Struct(&'a str),
    Array(u64, Box<Ty<'a>>),
    FnPtr,
    Opaque,
}

fn parse(text: &str, pointer: u64) -> Ty<'_> {
    if let Some(inner) = text.strip_prefix("ptr:") {
        return Ty::Ptr(Box::new(parse(inner, pointer)));
    }
    if let Some(rest) = text.strip_prefix("array:") {
        return match rest.split_once(':') {
            Some((count, inner)) => match count.parse() {
                Ok(count) => Ty::Array(count, Box::new(parse(inner, pointer))),
                Err(_) => Ty::Opaque,
            },
            None => Ty::Opaque,
        };
    }
    if let Some((kind, name)) = text.split_once(':') {
        return match kind {
            "handle" => Ty::Handle(name),
            "status" => Ty::Status(name),
            "enum" => Ty::Enum(name),
            "struct" => Ty::Struct(name),
            _ => Ty::Opaque,
        };
    }
    let int = |size, signed| Ty::Int { size, signed };
    match text {
        "void" => Ty::Void,
        "bool" => Ty::Bool(4),
        "bool8" => Ty::Bool(1),
        "i8" => int(1, true),
        "u8" => int(1, false),
        "i16" => int(2, true),
        "u16" => int(2, false),
        "i32" => int(4, true),
        "u32" => int(4, false),
        "i64" => int(8, true),
        "u64" => int(8, false),
        "isize" => int(pointer, true),
        "usize" => int(pointer, false),
        "f32" => Ty::Float(4),
        "f64" => Ty::Float(8),
        "wstr" => Ty::WStr,
        "astr" => Ty::AStr,
        "fnptr" => Ty::FnPtr,
        _ => Ty::Opaque,
    }
}

/// Which of a structure's two layouts applies.
fn layout_index(pointer: u64) -> usize {
    usize::from(pointer != 8)
}

fn mask(size: u64) -> u64 {
    match size {
        0 => 0,
        8.. => u64::MAX,
        size => (1u64 << (size * 8)) - 1,
    }
}

fn sign_extend(value: u64, size: u64) -> i64 {
    match size {
        1 => value as u8 as i8 as i64,
        2 => value as u16 as i16 as i64,
        4 => value as u32 as i32 as i64,
        _ => value as i64,
    }
}

fn le(bytes: &[u8]) -> u64 {
    let mut word = [0u8; 8];
    let n = bytes.len().min(8);
    word[..n].copy_from_slice(&bytes[..n]);
    u64::from_le_bytes(word)
}

/// What a decode reads the target through, at the replay's current position.
pub(crate) trait Machine {
    /// `size` bytes at `address`, or `None` when they cannot all be read.
    fn read(&self, address: u64, size: usize) -> Option<Vec<u8>>;
    /// An integer register by the engine's name for it.
    fn register(&self, name: &str) -> Option<u64>;
    /// `module!symbol+0x10` for a code address.
    fn symbol(&self, address: u64) -> Option<String>;
}

/// The target as it read at the return, but for one output's bytes, as the program next read
/// them.
struct Overlay<'a> {
    machine: &'a dyn Machine,
    address: u64,
    bytes: Vec<u8>,
}

impl Machine for Overlay<'_> {
    fn read(&self, address: u64, size: usize) -> Option<Vec<u8>> {
        let (start, end) = (
            self.address,
            self.address.saturating_add(self.bytes.len() as u64),
        );
        let last = address.checked_add(size as u64)?;
        if address >= start && last <= end {
            let at = (address - start) as usize;
            return Some(self.bytes[at..at + size].to_vec());
        }
        let mut bytes = self.machine.read(address, size)?;
        for (at, byte) in (address..).zip(bytes.iter_mut()) {
            if (start..end).contains(&at) {
                *byte = self.bytes[(at - start) as usize];
            }
        }
        Some(bytes)
    }
    fn register(&self, name: &str) -> Option<u64> {
        self.machine.register(name)
    }
    fn symbol(&self, address: u64) -> Option<String> {
        self.machine.symbol(address)
    }
}

/// A function's declared signature, found by the name TTD gives a call.
pub(crate) struct Signature {
    function: &'static Function,
    table: &'static Table,
}

/// The signature for `module!name`, or `None` for a function the table does not list or a module
/// that does not export it.
///
/// The module has to be the one the metadata declares the function in, or one of
/// [`ALSO_EXPORTED_BY`] for it: `kernel32!CreateFileW` is a stub calling
/// `kernelbase!CreateFileW`, and both are recorded, while a program's own `CreateFileW` is not
/// the API. A `Zw` name finds its `Nt` twin, since the two are one routine in user mode.
pub(crate) fn signature(function: &str) -> Option<Signature> {
    let table = TABLE.as_ref()?;
    let (module, name) = function.rsplit_once('!')?;
    let found = table.functions.get(name).or_else(|| {
        let rest = name.strip_prefix("Zw")?;
        table.functions.get(&format!("Nt{rest}"))
    })?;
    let module = module.to_ascii_lowercase();
    let exported = module == found.dll
        || ALSO_EXPORTED_BY
            .iter()
            .any(|(declared, others)| *declared == found.dll && others.contains(&module.as_str()));
    exported.then_some(Signature {
        function: found,
        table,
    })
}

/// The register holding the program counter, which says whether a call's start is its entry.
pub(crate) fn program_counter(set: InstructionSet) -> Option<&'static str> {
    match set {
        InstructionSet::Arm64 => Some("pc"),
        InstructionSet::Amd64 => Some("rip"),
        InstructionSet::X86 => Some("eip"),
        _ => None,
    }
}

/// Pointer width of the target's user mode.
pub(crate) fn pointer_width(set: InstructionSet) -> Option<u64> {
    match set {
        InstructionSet::Amd64 | InstructionSet::Arm64 => Some(8),
        InstructionSet::X86 => Some(4),
        _ => None,
    }
}

/// `count` argument words at a function's entry, for a function every one of whose parameters is
/// a handle, a pointer or an integer no wider than one, so that each takes one slot: the system
/// calls `crate::ttd_fold` reads, two of which (`NtProtectVirtualMemory`, `NtCreateThreadEx`) are
/// not in Microsoft's metadata. Where the words are, and when that is true, is
/// [`Signature::entry_words`]'s.
pub(crate) fn slot_words(
    set: InstructionSet,
    machine: &dyn Machine,
    count: usize,
) -> Vec<Option<u64>> {
    let slot = pointer_width(set).unwrap_or(8);
    convention_words(set, machine, &vec![Some(slot); count])
}

/// The words at a function's entry for parameters of these sizes; a size that is unknown or wider
/// than eight bytes ends the list (see [`Signature::entry_words`]).
fn convention_words(
    set: InstructionSet,
    machine: &dyn Machine,
    sizes: &[Option<u64>],
) -> Vec<Option<u64>> {
    let (registers, stack_pointer, first, slot): (&[&str], &str, u64, u64) = match set {
        InstructionSet::Arm64 => (
            &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
            "sp",
            0,
            8,
        ),
        InstructionSet::Amd64 => (&["rcx", "rdx", "r8", "r9"], "rsp", 0x28, 8),
        InstructionSet::X86 => (&[], "esp", 4, 4),
        _ => return vec![None; sizes.len()],
    };
    let stack = machine.register(stack_pointer);
    let mut offset = first;
    let mut out = Vec::with_capacity(sizes.len());
    let mut lost = false;
    for (index, size) in sizes.iter().enumerate() {
        let size = size.filter(|size| *size <= 8);
        let Some(size) = size.filter(|_| !lost) else {
            lost = true;
            out.push(None);
            continue;
        };
        if let Some(register) = registers.get(index) {
            out.push(machine.register(register));
            continue;
        }
        let width = size.max(1).next_multiple_of(slot);
        let word = stack.and_then(|sp| {
            let bytes = machine.read(sp.wrapping_add(offset), width as usize)?;
            Some(le(&bytes))
        });
        out.push(word);
        offset += width;
    }
    out
}

/// What an `OBJECT_ATTRIBUTES` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObjectName {
    /// `RootDirectory`: the handle the name is relative to, or zero.
    pub root: u64,
    pub name: Named,
}

/// An object's name as its `OBJECT_ATTRIBUTES` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Named {
    /// `ObjectName` is NULL: the object has no name.
    None,
    Name(String),
    /// The structure, its `UNICODE_STRING` or all of the characters could not be read.
    Unreadable,
}

/// The name an `OBJECT_ATTRIBUTES` at `address` gives, read whole through its `UNICODE_STRING`'s
/// length. A name of which the recording holds only part is [`Named::Unreadable`] rather than
/// shortened, since a shortened path names some other object. Laid out by the table's
/// definitions for the pointer width.
pub(crate) fn object_name(machine: &dyn Machine, address: u64, pointer: u64) -> ObjectName {
    let unreadable = ObjectName {
        root: 0,
        name: Named::Unreadable,
    };
    let Some(table) = TABLE.as_ref() else {
        return unreadable;
    };
    let field = |layout: &str, name: &str| -> Option<u64> {
        let layout = table.layout(layout, pointer)?;
        Some(layout.fields.iter().find(|field| field.name == name)?.at)
    };
    let word = |at: u64, size: u64| Some(le(&machine.read(at, size as usize)?));
    let read = || -> Option<ObjectName> {
        let root = word(
            address + field("OBJECT_ATTRIBUTES", "RootDirectory")?,
            pointer,
        )?;
        let string = word(address + field("OBJECT_ATTRIBUTES", "ObjectName")?, pointer)?;
        if string == 0 {
            return Some(ObjectName {
                root,
                name: Named::None,
            });
        }
        let length = word(string + field("UNICODE_STRING", "Length")?, 2)?;
        let buffer = word(string + field("UNICODE_STRING", "Buffer")?, pointer)?;
        let decoder = Decoder {
            table,
            pointer,
            machine,
        };
        let name = match decoder.read_chunked(buffer, length, false, true) {
            Some((data, _)) if data.len() as u64 == length => Named::Name(decode(&data, true)),
            _ => Named::Unreadable,
        };
        Some(ObjectName { root, name })
    };
    read().unwrap_or(unreadable)
}

/// One argument, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Argument {
    pub name: String,
    /// The word passed, by the calling convention. `None` when it could not be read.
    pub word: Option<u64>,
    /// The word by its declared type, read at the call.
    pub meaning: Option<String>,
    /// What an output pointed at when the call returned.
    pub at_return: Option<String>,
    /// The output held the same bytes at the return as at the call, compared over all of it.
    pub unchanged: bool,
    /// Where [`Self::at_return`] was read when it was not at the return: the program's next read
    /// of the output (see the module documentation).
    pub read_at: Option<String>,
    /// What an output pointed at when the call was made, kept to compare with the return.
    before: Option<Snapshot>,
    /// The size or count the argument's parameter declares, as it read at the call.
    extent: Option<Extent>,
}

/// What a declared size or count measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    /// A buffer's bytes, shown as text or hex.
    Bytes,
    /// A string's characters, read to its NUL or the count.
    Chars,
    /// An array's elements, each by its type.
    Elements,
}

/// How far an argument's data runs, by the parameter the metadata names for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Extent {
    unit: Unit,
    len: u64,
}

/// What an output held, kept to compare across the call.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot {
    bytes: Vec<u8>,
    /// The bytes are all of the output, not a preview cut at a cap or by memory that did not read.
    whole: bool,
}

impl Signature {
    fn types(&self, pointer: u64) -> Vec<Ty<'static>> {
        self.function
            .params
            .iter()
            .map(|p| parse(&p.ty, pointer))
            .collect()
    }

    /// The argument words at the function's entry, one per parameter.
    ///
    /// The integer registers first — `x0`–`x7` on ARM64, `rcx`/`rdx`/`r8`/`r9` on x64 — then the
    /// stack: from `sp` on ARM64, from `rsp+0x28` on x64 (past the return address and the
    /// caller's 32-byte home space) and from `esp+4` on x86, where an 8-byte parameter takes two
    /// 4-byte slots. Only true at the function's first instruction, on the call's own thread: on
    /// x86 and x64 where the stack words sit depends on whether the return address has been pushed
    /// yet, and past the entry the registers are the callee's. The caller places the replay there
    /// and does not decode a call it cannot.
    ///
    /// A parameter wider than eight bytes ends the list, because where the ones after it are
    /// depends on rules this does not model; the table's functions pass none.
    pub(crate) fn entry_words(
        &self,
        set: InstructionSet,
        machine: &dyn Machine,
    ) -> Vec<Option<u64>> {
        let slot = pointer_width(set).unwrap_or(8);
        let sizes: Vec<Option<u64>> = self
            .types(slot)
            .iter()
            .map(|ty| self.table.size(ty, slot))
            .collect();
        convention_words(set, machine, &sizes)
    }

    /// Whether anything is read at the return: an output, or a returned string.
    pub(crate) fn reads_at_return(&self, pointer: u64) -> bool {
        self.function
            .params
            .iter()
            .any(|p| p.dir != Direction::In && parse(&p.ty, pointer) != Ty::Opaque)
            || matches!(
                parse(&self.function.returns, pointer),
                Ty::WStr | Ty::AStr | Ty::Ptr(_)
            )
    }

    /// Every argument decoded as far as the call can say: inputs read, outputs' prior contents
    /// kept for [`Self::at_return`].
    pub(crate) fn at_call(
        &self,
        words: &[Option<u64>],
        pointer: u64,
        machine: &dyn Machine,
    ) -> Vec<Argument> {
        let decoder = Decoder {
            table: self.table,
            pointer,
            machine,
        };
        let types = self.types(pointer);
        self.function
            .params
            .iter()
            .zip(&types)
            .enumerate()
            .map(|(index, (param, ty))| {
                let word = words.get(index).copied().flatten();
                let mut argument = Argument {
                    name: param.name.clone(),
                    word,
                    meaning: None,
                    at_return: None,
                    unchanged: false,
                    read_at: None,
                    before: None,
                    extent: None,
                };
                let Some(word) = word else {
                    return argument;
                };
                let extent = self.extent(param, ty, words, pointer, machine);
                argument.extent = extent;
                match (param.dir, ty) {
                    // What a string or buffer the callee fills held before it did, kept to compare.
                    (Direction::Out, _) => {
                        argument.before = decoder.pointee(ty, word, extent);
                    }
                    (Direction::Inout, Ty::Ptr(_)) => {
                        argument.before = decoder.pointee(ty, word, extent);
                        argument.meaning = Some(decoder.argument(ty, word, extent));
                    }
                    _ => argument.meaning = Some(decoder.argument(ty, word, extent)),
                }
                argument
            })
            .collect()
    }

    /// The outputs, read at the return and compared with what they held at the call.
    ///
    /// `next` is the program's next read, after the return and on the call's thread, of `width`
    /// bytes at an address, when no other thread wrote them first: the value it read and where. It is
    /// asked only about an output of one value that the return cannot settle (see the module
    /// documentation).
    pub(crate) fn at_return(
        &self,
        words: &[Option<u64>],
        pointer: u64,
        machine: &dyn Machine,
        arguments: &mut [Argument],
        next: &mut dyn FnMut(u64, u64) -> Option<(u64, String)>,
    ) {
        let decoder = Decoder {
            table: self.table,
            pointer,
            machine,
        };
        let types = self.types(pointer);
        for ((param, ty), argument) in self.function.params.iter().zip(&types).zip(arguments) {
            // An in-out string (`CreateProcessW`'s command line) is the caller's, read at the call.
            let string = matches!(ty, Ty::WStr | Ty::AStr);
            if param.dir == Direction::In || (string && param.dir == Direction::Inout) {
                continue;
            }
            let Some(word) = argument.word.filter(|word| *word != 0) else {
                continue;
            };
            // A length passed by address is the capacity at the call and what was written at the
            // return: the output is the lesser. With no capacity read at the call there is no
            // bound, since what the return holds may be the size a failed call needed, not one
            // the buffer has.
            let now = self.extent(param, ty, words, pointer, machine);
            let extent = argument.extent.map(|call| Extent {
                len: now.map_or(call.len, |now| call.len.min(now.len)),
                ..call
            });
            let after = decoder.pointee(ty, word, extent);
            argument.at_return = Some(decoder.argument(ty, word, extent));
            // A prefix, since the return's length can be less than the call's capacity. A string's
            // snapshot carries its terminator, so one cut shorter is not a prefix of what it was.
            argument.unchanged = match (&argument.before, &after) {
                (Some(before), Some(after)) => {
                    after.whole && before.bytes.get(..after.bytes.len()) == Some(&after.bytes[..])
                }
                _ => false,
            };
            // Bytes that changed across the call are the call's: the return already says.
            let Some(width) = self.one_value(ty, extent, pointer) else {
                continue;
            };
            if let (Some(before), Some(after)) = (&argument.before, &after)
                && before.bytes != after.bytes
            {
                continue;
            }
            let Some((value, at)) = next(word, width) else {
                continue;
            };
            let read = Overlay {
                machine,
                address: word,
                bytes: value.to_le_bytes()[..width as usize].to_vec(),
            };
            let decoder = Decoder {
                table: self.table,
                pointer,
                machine: &read,
            };
            argument.at_return = Some(decoder.argument(ty, word, extent));
            argument.unchanged = argument
                .before
                .as_ref()
                .is_some_and(|before| before.whole && before.bytes == read.bytes);
            argument.read_at = Some(at);
        }
    }

    /// The width of an output that is one value of up to 8 bytes, which one read can settle.
    fn one_value(&self, ty: &Ty, extent: Option<Extent>, pointer: u64) -> Option<u64> {
        let (Ty::Ptr(inner), None) = (ty, extent) else {
            return None;
        };
        self.table
            .size(inner, pointer)
            .filter(|size| (1..=8).contains(size))
    }

    /// The return value by its declared type, when it says more than the raw word.
    pub(crate) fn returned(&self, raw: u64, pointer: u64, machine: &dyn Machine) -> Option<String> {
        let ty = parse(&self.function.returns, pointer);
        if matches!(ty, Ty::Void | Ty::Opaque) {
            return None;
        }
        let decoder = Decoder {
            table: self.table,
            pointer,
            machine,
        };
        let size = self.table.size(&ty, pointer)?.min(8);
        Some(decoder.value(
            &ty,
            &raw.to_le_bytes()[..size as usize],
            DEPTH,
            Role::Return,
        ))
    }

    /// How far an argument's data runs, from the size or count the metadata names a parameter for,
    /// at the replay's current position; `None` for a shape a size does not bound (see the module
    /// documentation).
    fn extent(
        &self,
        param: &Param,
        ty: &Ty,
        words: &[Option<u64>],
        pointer: u64,
        machine: &dyn Machine,
    ) -> Option<Extent> {
        let (index, in_bytes) = match (param.bytes_param, param.count_param) {
            (Some(index), _) => (index, true),
            (None, Some(index)) => (index, false),
            (None, None) => return None,
        };
        // A structure is read by its layout when the size holds it, and as the bytes the size
        // says otherwise; this is the layout's size, to compare.
        let mut layout = None;
        let unit = match ty {
            Ty::AStr | Ty::WStr if in_bytes => Unit::Bytes,
            Ty::AStr | Ty::WStr => Unit::Chars,
            Ty::Ptr(inner) if in_bytes => match **inner {
                Ty::Void | Ty::Int { size: 1, .. } => Unit::Bytes,
                Ty::Struct(_) => {
                    layout = self.table.size(inner, pointer);
                    Unit::Bytes
                }
                _ => return None,
            },
            Ty::Ptr(inner) if self.table.size(inner, pointer).is_some_and(|size| size > 0) => {
                Unit::Elements
            }
            _ => return None,
        };
        let word = words.get(index).copied().flatten()?;
        let len = match parse(&self.function.params.get(index)?.ty, pointer) {
            Ty::Int { size, .. } => word & mask(size),
            Ty::Ptr(inner) => match *inner {
                Ty::Int { size, .. } if word != 0 => {
                    le(&machine.read(word, size as usize)?) & mask(size)
                }
                _ => return None,
            },
            _ => return None,
        };
        if layout.is_some_and(|size| len >= size) {
            return None;
        }
        Some(Extent { unit, len })
    }
}

impl Table {
    fn layout(&self, name: &str, pointer: u64) -> Option<&Struct> {
        self.structs.get(name)?[layout_index(pointer)].as_ref()
    }

    /// Whether showing a value of `ty` reads memory outside the value's own bytes: a string, or a
    /// pointer to something with a size, in the value or in one of its fields. `WSABUF`'s bytes are
    /// a length and an address, and what it shows is the data at the address.
    fn follows(&self, ty: &Ty, pointer: u64) -> bool {
        match ty {
            Ty::WStr | Ty::AStr => true,
            Ty::Ptr(inner) => self.followed(inner, pointer).is_some(),
            Ty::Array(_, inner) => self.follows(inner, pointer),
            Ty::Struct(name) => self.layout(name, pointer).is_some_and(|layout| {
                layout
                    .fields
                    .iter()
                    .any(|field| self.follows(&parse(&field.ty, pointer), pointer))
            }),
            _ => false,
        }
    }

    /// How many bytes a pointer to `inner` is followed for when shown, or `None` where only its
    /// address is: `void`, an opaque type and a function have nothing to read by.
    fn followed(&self, inner: &Ty, pointer: u64) -> Option<u64> {
        match inner {
            Ty::Void | Ty::Opaque | Ty::FnPtr => None,
            other => self.size(other, pointer).filter(|size| *size > 0),
        }
    }

    fn size(&self, ty: &Ty, pointer: u64) -> Option<u64> {
        Some(match ty {
            Ty::Void => 0,
            Ty::Bool(size) | Ty::Float(size) | Ty::Int { size, .. } => *size,
            Ty::Status(_) => 4,
            Ty::Enum(name) => self.names.get(*name).and_then(|n| n.size).unwrap_or(4),
            Ty::Struct(name) => self.layout(name, pointer)?.size,
            Ty::Array(count, inner) => count * self.size(inner, pointer)?,
            Ty::WStr | Ty::AStr | Ty::Handle(_) | Ty::Ptr(_) | Ty::FnPtr | Ty::Opaque => pointer,
        })
    }
}

/// Whether a value is an argument or what a call returned, which decides how `-1` reads as a
/// `HANDLE`: returned, it is `INVALID_HANDLE_VALUE`; passed, it is as often the current
/// process's pseudo-handle.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Argument,
    Return,
}

struct Decoder<'a> {
    table: &'a Table,
    pointer: u64,
    machine: &'a dyn Machine,
}

impl Decoder<'_> {
    /// An argument by its type: a scalar from the word, a pointer followed, as far as `extent`
    /// says its data runs.
    fn argument(&self, ty: &Ty, word: u64, extent: Option<Extent>) -> String {
        match (ty, extent) {
            (_, Some(_)) if word == 0 => return "NULL".into(),
            (
                _,
                Some(Extent {
                    unit: Unit::Bytes,
                    len,
                }),
            ) => return self.bytes_at(word, len),
            (Ty::WStr | Ty::AStr, Some(Extent { len, .. })) => {
                return self.string_at(word, matches!(ty, Ty::WStr), Some(len));
            }
            (Ty::Ptr(inner), Some(Extent { len, .. })) => return self.elements(inner, word, len),
            _ => {}
        }
        let size = self
            .table
            .size(ty, self.pointer)
            .unwrap_or(self.pointer)
            .min(8);
        self.value(
            ty,
            &word.to_le_bytes()[..size as usize],
            DEPTH,
            Role::Argument,
        )
    }

    /// The bytes an output points at, to compare across the call: a buffer's declared bytes, a
    /// string's characters, an array's elements, or the pointee by its type's size — each only as
    /// far as [`BUFFER_CAP`], [`STRING_CAP`] or [`ARRAY_CAP`], and marked whole when that was all of
    /// it.
    fn pointee(&self, ty: &Ty, word: u64, extent: Option<Extent>) -> Option<Snapshot> {
        if word == 0 {
            return None;
        }
        match (ty, extent) {
            (
                _,
                Some(Extent {
                    unit: Unit::Bytes,
                    len,
                }),
            ) => {
                let (bytes, _) = self.read_chunked(word, len.min(BUFFER_CAP), false, false)?;
                let whole = bytes.len() as u64 == len;
                Some(Snapshot { bytes, whole })
            }
            (Ty::WStr | Ty::AStr, _) => {
                let wide = matches!(ty, Ty::WStr);
                let unit = if wide { 2 } else { 1 };
                let count = extent.map(|extent| extent.len);
                let limit = count.unwrap_or(STRING_CAP).min(STRING_CAP);
                let (mut bytes, ended) = self.read_chunked(word, limit * unit, true, wide)?;
                let whole = ended
                    || count.is_some_and(|count| {
                        count <= STRING_CAP && bytes.len() as u64 == count * unit
                    });
                // The terminator is part of what is compared: `A` written over `AB` changed it.
                if ended {
                    bytes.resize(bytes.len() + unit as usize, 0);
                }
                Some(Snapshot { bytes, whole })
            }
            // An element's or a structure's own bytes are not what it shows when it holds a
            // pointer the rendering follows, so its snapshot is not whole then.
            (Ty::Ptr(inner), Some(Extent { len, .. })) => {
                let size = self.table.size(inner, self.pointer)?;
                let shown = len.min(ARRAY_CAP);
                let bytes = self.machine.read(word, (shown * size) as usize)?;
                Some(Snapshot {
                    bytes,
                    whole: shown == len && !self.table.follows(inner, self.pointer),
                })
            }
            (Ty::Ptr(inner), None) => {
                let size = self.table.size(inner, self.pointer)?;
                let bytes = self.machine.read(word, size as usize)?;
                Some(Snapshot {
                    bytes,
                    whole: !self.table.follows(inner, self.pointer),
                })
            }
            _ => None,
        }
    }

    /// The first [`ARRAY_CAP`] of `count` elements at `address`, each by its type.
    fn elements(&self, inner: &Ty, address: u64, count: u64) -> String {
        let Some(size) = self
            .table
            .size(inner, self.pointer)
            .filter(|size| *size > 0)
        else {
            return format!("{address:#x}");
        };
        let shown = count.min(ARRAY_CAP);
        let Some(bytes) = self.machine.read(address, (shown * size) as usize) else {
            return format!("{address:#x} (unreadable)");
        };
        let items: Vec<String> = bytes
            .chunks_exact(size as usize)
            .map(|element| self.value(inner, element, DEPTH - 1, Role::Argument))
            .collect();
        let cut = if shown < count {
            format!(" (first {shown} of {count})")
        } else {
            String::new()
        };
        format!("[{}]{cut}", items.join(", "))
    }

    /// A value from its bytes, by its type; pointers followed `depth` more times.
    fn value(&self, ty: &Ty, bytes: &[u8], depth: usize, role: Role) -> String {
        let raw = le(bytes);
        match ty {
            Ty::Void | Ty::Opaque => format!("{raw:#x}"),
            Ty::Bool(_) => if raw == 0 { "FALSE" } else { "TRUE" }.into(),
            Ty::Int { size, signed: true } => sign_extend(raw, *size).to_string(),
            Ty::Int { .. } if raw < 0x1_0000 => raw.to_string(),
            Ty::Int { .. } => format!("{raw:#x}"),
            Ty::Float(4) => f32::from_bits(raw as u32).to_string(),
            Ty::Float(_) => f64::from_bits(raw).to_string(),
            Ty::Handle(name) => self.handle(name, raw, role),
            Ty::Status(name) => self.status(name, raw as u32),
            Ty::Enum(name) => self.enumeration(name, raw),
            Ty::FnPtr if raw == 0 => "NULL".into(),
            Ty::FnPtr => self
                .machine
                .symbol(raw)
                .unwrap_or_else(|| format!("{raw:#x}")),
            Ty::WStr | Ty::AStr => self.string_at(raw, matches!(ty, Ty::WStr), None),
            Ty::Ptr(_) if raw == 0 => "NULL".into(),
            Ty::Ptr(inner) => self.pointed(inner, raw, depth),
            Ty::Struct(name) => self.structure(name, bytes, depth),
            Ty::Array(..) => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        }
    }

    fn pointed(&self, inner: &Ty, address: u64, depth: usize) -> String {
        let size = self.table.followed(inner, self.pointer);
        let (Some(size), Some(depth)) = (size, depth.checked_sub(1)) else {
            return format!("{address:#x}");
        };
        match self.machine.read(address, size as usize) {
            Some(bytes) => format!("&{}", self.value(inner, &bytes, depth, Role::Argument)),
            None => format!("{address:#x} (unreadable)"),
        }
    }

    fn handle(&self, name: &str, raw: u64, role: Role) -> String {
        let raw = raw & mask(self.pointer);
        if raw == 0 {
            return "NULL".into();
        }
        let signed = sign_extend(raw, self.pointer);
        if name == "HANDLE" && signed == -1 && role == Role::Argument {
            return "-1 (the current process, or INVALID_HANDLE_VALUE)".into();
        }
        // A predefined key is `(HKEY)(ULONG_PTR)(LONG)0x80000002`: sign-extended at 64 bits, so
        // a value compares as the 32-bit constant it was written as.
        self.table
            .names
            .get(name)
            .and_then(|names| names.values.iter().find(|(_, v)| *v == signed))
            .map_or_else(|| format!("{raw:#x}"), |(n, _)| n.clone())
    }

    fn status(&self, name: &str, raw: u32) -> String {
        self.table
            .names
            .get(name)
            .and_then(|names| names.values.iter().find(|(_, v)| *v as u32 == raw))
            .map_or_else(|| format!("{raw:#x}"), |(n, _)| n.clone())
    }

    fn enumeration(&self, name: &str, raw: u64) -> String {
        let Some(names) = self.table.names.get(name) else {
            return format!("{raw:#x}");
        };
        // `raw` is already the enumeration's width, read from that many bytes; the members are
        // stored sign-extended, so they are cut to it to compare.
        let width = mask(names.size.unwrap_or(4));
        let value = raw;
        if let Some((n, _)) = names
            .values
            .iter()
            .find(|(_, v)| *v as u64 & width == value)
        {
            return n.clone();
        }
        if !names.flags {
            return if value < 0x1_0000 {
                value.to_string()
            } else {
                format!("{value:#x}")
            };
        }
        flags(value, &names.values, width)
    }

    fn structure(&self, name: &str, bytes: &[u8], depth: usize) -> String {
        let Some(layout) = self.table.layout(name, self.pointer) else {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        };
        if let Some(text) = self.counted(layout, bytes) {
            return text;
        }
        let fields: Vec<String> = layout
            .fields
            .iter()
            .filter_map(|field| {
                let ty = parse(&field.ty, self.pointer);
                let size = self.table.size(&ty, self.pointer)?;
                let start = field.at as usize;
                let slice = bytes.get(start..start + size as usize)?;
                if slice.iter().all(|b| *b == 0) {
                    return None;
                }
                Some(format!(
                    "{}={}",
                    field.name,
                    self.value(&ty, slice, depth, Role::Argument)
                ))
            })
            .collect();
        format!("{{{}}}", fields.join(", "))
    }

    /// A structure that is a length and the data it measures, read for the length and no further,
    /// by its shape. `UNICODE_STRING` and `STRING` are a byte length, a capacity and a string that
    /// need not end in NUL; `WSABUF` and `CRYPT_INTEGER_BLOB` are a byte length and a buffer.
    fn counted(&self, layout: &Struct, bytes: &[u8]) -> Option<String> {
        let read = |field: &Field, size: usize| {
            let start = field.at as usize;
            Some(le(bytes.get(start..start + size)?))
        };
        if let [length, buffer] = layout.fields.as_slice() {
            let Ty::Int { size, .. } = parse(&length.ty, self.pointer) else {
                return None;
            };
            if !matches!(buffer.ty.as_str(), "astr" | "ptr:u8" | "ptr:void") {
                return None;
            }
            let len = read(length, size as usize)?;
            let address = read(buffer, self.pointer as usize)?;
            if address == 0 {
                return Some("NULL".into());
            }
            return Some(self.bytes_at(address, len));
        }
        let [length, capacity, buffer] = layout.fields.as_slice() else {
            return None;
        };
        let wide = match buffer.ty.as_str() {
            "wstr" => true,
            "astr" => false,
            _ => return None,
        };
        if length.ty != "u16" || capacity.ty != "u16" {
            return None;
        }
        let len = read(length, 2)?;
        let address = read(buffer, self.pointer as usize)?;
        if address == 0 {
            return Some("NULL".into());
        }
        let cap = if wide { STRING_CAP * 2 } else { STRING_CAP };
        let read = self.read_chunked(address, len.min(cap), false, wide);
        // Cut short by the cap, or by the recording holding only part of it.
        Some(match read {
            Some((data, _)) => {
                let text = decode(&data, wide);
                let cut = (data.len() as u64) < len;
                format!("{text:?}{}", if cut { " (cut)" } else { "" })
            }
            None => format!("{address:#x} (unreadable)"),
        })
    }

    /// A string, read to its NUL or `count` characters, whichever is first.
    fn string_at(&self, address: u64, wide: bool, count: Option<u64>) -> String {
        if address == 0 {
            return "NULL".into();
        }
        // The low 64 KiB are never mapped, which is what lets an API take an ordinal or an atom
        // where it takes a string (`GetProcAddress`, `MAKEINTRESOURCE`).
        if address < 0x1_0000 {
            return format!("#{address}");
        }
        let unit = if wide { 2 } else { 1 };
        let limit = count.unwrap_or(STRING_CAP).min(STRING_CAP);
        match self.read_chunked(address, limit * unit, true, wide) {
            Some((data, ended)) => {
                let counted = count.is_some_and(|count| data.len() as u64 == count * unit);
                let cut = if ended || counted { "" } else { " (cut)" };
                format!("{:?}{cut}", decode(&data, wide))
            }
            None => format!("{address:#x} (unreadable)"),
        }
    }

    /// Up to `limit` bytes from `address`, stopping at a NUL when `to_nul`; with whether one was
    /// found. `None` when not even the first piece reads.
    fn read_chunked(
        &self,
        address: u64,
        limit: u64,
        to_nul: bool,
        wide: bool,
    ) -> Option<(Vec<u8>, bool)> {
        let unit: u64 = if wide { 2 } else { 1 };
        let mut out = Vec::new();
        let mut at = address;
        let mut step = CHUNK;
        while (out.len() as u64) < limit {
            let to_page = 0x1000 - (at & 0xfff);
            let want = step.min(to_page).min(limit - out.len() as u64);
            let Some(chunk) = self.machine.read(at, want as usize) else {
                if want > unit {
                    step = if want > 16 { 16 } else { unit };
                    continue;
                }
                if out.is_empty() {
                    return None;
                }
                break;
            };
            out.extend_from_slice(&chunk);
            at += want;
            if to_nul {
                let end = out
                    .chunks_exact(unit as usize)
                    .position(|c| c.iter().all(|b| *b == 0));
                if let Some(end) = end {
                    out.truncate(end * unit as usize);
                    return Some((out, true));
                }
            }
        }
        Some((out, !to_nul))
    }

    /// A buffer's first bytes: as text when they are, otherwise as hex.
    fn bytes_at(&self, address: u64, size: u64) -> String {
        let wanted = size.min(BUFFER_CAP);
        let Some((bytes, _)) = self.read_chunked(address, wanted, false, false) else {
            return format!("{address:#x} (unreadable)");
        };
        let shown = bytes.len() as u64;
        let cut = if shown < size {
            format!(" (first {shown} of {size} bytes)")
        } else {
            String::new()
        };
        // NUL counts as text, escaped: a buffer sized for more than it was filled with is text
        // and then zeros, and reads better as `"payload\0\0"` than as hex.
        match std::str::from_utf8(&bytes) {
            Ok(text)
                if text
                    .chars()
                    .all(|c| !c.is_control() || c.is_whitespace() || c == '\0') =>
            {
                format!("{text:?}{cut}")
            }
            _ => format!(
                "{}{cut}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
        }
    }
}

fn decode(bytes: &[u8], wide: bool) -> String {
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

/// A flag word as the names whose bits it carries, the widest first, so `FILE_GENERIC_READ` is
/// named rather than the five rights it is made of; then whatever bits no name covers.
fn flags(value: u64, members: &[(String, i64)], width: u64) -> String {
    let mut candidates: Vec<(usize, u64)> = members
        .iter()
        .enumerate()
        .map(|(order, (_, bits))| (order, *bits as u64 & width))
        .filter(|(_, bits)| *bits != 0 && bits & value == *bits)
        .collect();
    candidates.sort_by_key(|(order, bits)| (std::cmp::Reverse(bits.count_ones()), *order));
    let mut left = value;
    let mut chosen = Vec::new();
    for (order, bits) in candidates {
        if bits & left != 0 {
            left &= !bits;
            chosen.push(order);
        }
    }
    chosen.sort_unstable();
    let mut parts: Vec<String> = chosen.into_iter().map(|i| members[i].0.clone()).collect();
    if left != 0 {
        parts.push(format!("{left:#x}"));
    }
    // No bits set, in a set with no member for none: `0`, not an empty string.
    if parts.is_empty() {
        return "0".into();
    }
    parts.join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A target made of the registers and memory a test gives it.
    #[derive(Default)]
    struct Fake {
        registers: HashMap<&'static str, u64>,
        memory: Vec<(u64, Vec<u8>)>,
        symbols: HashMap<u64, &'static str>,
    }

    impl Fake {
        fn reg(mut self, name: &'static str, value: u64) -> Self {
            self.registers.insert(name, value);
            self
        }
        fn bytes(mut self, address: u64, bytes: impl Into<Vec<u8>>) -> Self {
            self.memory.push((address, bytes.into()));
            self
        }
        fn wide(self, address: u64, text: &str) -> Self {
            let bytes: Vec<u8> = text
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            self.bytes(address, bytes)
        }
        /// The registers of an ARM64 call whose arguments are `words`.
        fn arm64(words: &[u64]) -> Self {
            const X: [&str; 8] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
            words
                .iter()
                .zip(X)
                .fold(Self::default(), |fake, (word, x)| fake.reg(x, *word))
        }
    }

    impl Machine for Fake {
        fn read(&self, address: u64, size: usize) -> Option<Vec<u8>> {
            self.memory.iter().find_map(|(base, bytes)| {
                let start = address.checked_sub(*base)? as usize;
                bytes.get(start..start + size).map(<[u8]>::to_vec)
            })
        }
        fn register(&self, name: &str) -> Option<u64> {
            self.registers.get(name).copied()
        }
        fn symbol(&self, address: u64) -> Option<String> {
            self.symbols.get(&address).map(|s| s.to_string())
        }
    }

    fn table() -> &'static Table {
        TABLE.as_ref().expect("the checked-in table parses")
    }

    fn decoded(function: &str, fake: &Fake) -> (Signature, Vec<Option<u64>>, Vec<Argument>) {
        let signature = signature(function).expect("a listed function");
        let words = signature.entry_words(InstructionSet::Arm64, fake);
        let arguments = signature.at_call(&words, 8, fake);
        (signature, words, arguments)
    }

    /// `NtProtectVirtualMemory` is not in the metadata, so its five words are read by slot: the
    /// registers first, then the stack past the convention's home space, each one slot wide.
    #[test]
    fn a_call_with_no_signature_has_its_words_read_one_slot_each() {
        let x64 = Fake::default()
            .reg("rcx", 1)
            .reg("rdx", 2)
            .reg("r8", 3)
            .reg("r9", 4)
            .reg("rsp", 0x1000)
            .bytes(0x1028, [5u64.to_le_bytes(), 6u64.to_le_bytes()].concat());
        assert_eq!(
            slot_words(InstructionSet::Amd64, &x64, 6),
            [1, 2, 3, 4, 5, 6].map(Some)
        );
        let x86 = Fake::default()
            .reg("esp", 0x2000)
            .bytes(0x2004, [7u32.to_le_bytes(), 8u32.to_le_bytes()].concat());
        assert_eq!(slot_words(InstructionSet::X86, &x86, 2), [Some(7), Some(8)]);
        let arm64 = Fake::arm64(&[9, 10]);
        assert_eq!(
            slot_words(InstructionSet::Arm64, &arm64, 3),
            [Some(9), Some(10), None],
            "a register the machine does not have is not a word"
        );
    }

    /// An `OBJECT_ATTRIBUTES` at 0x1000 whose `UNICODE_STRING` is at 0x2000, laid out for 64 bits.
    fn attributes(root: u64, string: u64, length: u16, buffer: u64) -> Fake {
        let mut attributes = vec![0u8; 48];
        attributes[0..4].copy_from_slice(&48u32.to_le_bytes());
        attributes[8..16].copy_from_slice(&root.to_le_bytes());
        attributes[16..24].copy_from_slice(&string.to_le_bytes());
        let mut unicode = vec![0u8; 16];
        unicode[0..2].copy_from_slice(&length.to_le_bytes());
        unicode[2..4].copy_from_slice(&length.to_le_bytes());
        unicode[8..16].copy_from_slice(&buffer.to_le_bytes());
        Fake::default()
            .bytes(0x1000, attributes)
            .bytes(0x2000, unicode)
    }

    #[test]
    fn an_object_name_is_read_whole_by_its_length_or_not_at_all() {
        let named = attributes(0x70, 0x2000, 8, 0x3000).wide(0x3000, "out.txt");
        assert_eq!(
            object_name(&named, 0x1000, 8),
            ObjectName {
                root: 0x70,
                name: Named::Name("out.".into()),
            },
            "the length, in bytes, not the terminator"
        );
        let unnamed = attributes(0, 0, 0, 0);
        assert_eq!(object_name(&unnamed, 0x1000, 8).name, Named::None);
        // The recording holds the first two characters of four.
        let partial = attributes(0, 0x2000, 8, 0x3000).bytes(0x3000, *b"o\0u\0");
        assert_eq!(
            object_name(&partial, 0x1000, 8).name,
            Named::Unreadable,
            "a shortened path names some other object"
        );
        assert_eq!(
            object_name(&Fake::default(), 0x1000, 8).name,
            Named::Unreadable
        );
    }

    fn meaning<'a>(arguments: &'a [Argument], name: &str) -> &'a str {
        arguments
            .iter()
            .find(|a| a.name == name)
            .and_then(|a| a.meaning.as_deref())
            .unwrap_or_else(|| panic!("{name} has a meaning: {arguments:#?}"))
    }

    /// The generator's output is what the decoder reads, so its shape is checked where the
    /// decoder is: every type a function names parses, every enumeration and status type it names
    /// has its values, and every structure a parameter points at has a layout. A size parameter
    /// must exist. `WSAPROTOCOL_INFOW` is the one structure the generator cannot lay out (it says
    /// so when run), and it renders as its address.
    #[test]
    fn the_table_parses_and_every_name_it_uses_has_an_entry() {
        let table = table();
        assert!(table.functions.len() >= 150, "{}", table.functions.len());
        let check = |ty: &Ty, at: &str| match ty {
            Ty::Enum(name) => assert!(table.names.contains_key(*name), "{at}: {name}"),
            Ty::Struct(name) if *name != "WSAPROTOCOL_INFOW" => {
                assert!(table.structs.contains_key(*name), "{at}: {name}")
            }
            _ => {}
        };
        for (name, function) in &table.functions {
            for param in &function.params {
                let ty = parse(&param.ty, 8);
                let at = format!("{name}.{}", param.name);
                match &ty {
                    Ty::Ptr(inner) => check(inner, &at),
                    other => check(other, &at),
                }
                for index in [param.bytes_param, param.count_param].into_iter().flatten() {
                    assert!(
                        index < function.params.len(),
                        "{at}: size parameter {index}"
                    );
                }
            }
            check(&parse(&function.returns, 8), name);
            assert!(!function.dll.is_empty(), "{name} names its module");
        }
        for (name, layouts) in &table.structs {
            for layout in layouts.iter().flatten() {
                for field in &layout.fields {
                    assert!(field.at < layout.size, "{name}.{}", field.name);
                }
            }
        }
        // Two structures the headers define apart for 32-bit targets, laid out from that
        // definition: `MEMORY_BASIC_INFORMATION` has no `PartitionId` there, and `WSADATA` puts
        // its strings before its counts.
        let at = |name: &str, width: usize, field: &str| {
            let layout = table.structs[name][width].as_ref().unwrap();
            layout.fields.iter().find(|f| f.name == field).map(|f| f.at)
        };
        let basic = table.structs["MEMORY_BASIC_INFORMATION"][1]
            .as_ref()
            .unwrap();
        assert_eq!(basic.size, 28);
        assert_eq!(at("MEMORY_BASIC_INFORMATION", 1, "PartitionId"), None);
        assert_eq!(at("MEMORY_BASIC_INFORMATION", 1, "RegionSize"), Some(12));
        assert_eq!(at("MEMORY_BASIC_INFORMATION", 1, "Type"), Some(24));
        assert_eq!(at("MEMORY_BASIC_INFORMATION", 0, "RegionSize"), Some(24));
        assert_eq!(at("WSADATA", 1, "szDescription"), Some(4));
        assert_eq!(at("WSADATA", 1, "iMaxSockets"), Some(390));
        assert_eq!(at("WSADATA", 0, "iMaxSockets"), Some(4));
        assert!(table.names["NTSTATUS"].values.len() > 1000);
        assert!(table.names["WIN32_ERROR"].values.len() > 1000);
    }

    /// `CreateFileW` takes seven arguments, and the four TTD's record carries without types are
    /// not enough to name the file it creates and how. Read from the registers by the
    /// convention, the path is the string the program passed, the flag words are named, and a
    /// `DWORD` in a register whose upper half the caller left set reads as the `DWORD`.
    #[test]
    fn create_file_reads_its_path_and_names_its_flags() {
        let fake = Fake::arm64(&[0x15000, 0x4000_0000, 0xdead_beef_0000_0003, 0, 2, 0x80, 0])
            .wide(0x15000, "ttd-fixture-output.txt");
        let (signature, words, arguments) = decoded("kernelbase!CreateFileW", &fake);
        assert_eq!(words.len(), 7, "every parameter has its word: {words:?}");
        assert_eq!(
            meaning(&arguments, "lpFileName"),
            "\"ttd-fixture-output.txt\""
        );
        assert_eq!(meaning(&arguments, "dwDesiredAccess"), "GENERIC_WRITE");
        assert_eq!(
            meaning(&arguments, "dwShareMode"),
            "FILE_SHARE_READ | FILE_SHARE_WRITE"
        );
        assert_eq!(meaning(&arguments, "lpSecurityAttributes"), "NULL");
        assert_eq!(
            meaning(&arguments, "dwCreationDisposition"),
            "CREATE_ALWAYS"
        );
        assert_eq!(
            meaning(&arguments, "dwFlagsAndAttributes"),
            "FILE_ATTRIBUTE_NORMAL"
        );
        assert_eq!(
            signature.returned(u64::MAX, 8, &fake).as_deref(),
            Some("INVALID_HANDLE_VALUE"),
            "a failed open, named"
        );
        assert_eq!(
            signature.returned(0x1a4, 8, &fake).as_deref(),
            Some("0x1a4")
        );
    }

    /// Past the registers the arguments are on the stack, and where depends on the platform.
    /// `NtCreateFile` takes eleven: three past ARM64's eight registers, seven past x64's four
    /// (above the return address and the 32-byte home space), and on x86 all of them, where an
    /// 8-byte one would take two slots.
    #[test]
    fn the_arguments_past_the_registers_come_from_the_stack() {
        let signature = signature("ntdll!NtCreateFile").unwrap();
        let stacked: Vec<u8> = [0x111u64, 0x222, 0x333]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let arm64 = Fake::arm64(&[1, 2, 3, 4, 5, 6, 7, 8])
            .reg("sp", 0x19000)
            .bytes(0x19000, stacked.clone());
        let words = signature.entry_words(InstructionSet::Arm64, &arm64);
        assert_eq!(
            words,
            [1, 2, 3, 4, 5, 6, 7, 8, 0x111, 0x222, 0x333].map(Some),
        );

        let mut x64_stack = vec![0u8; 0x28];
        x64_stack.extend(
            [5u64, 6, 7, 8, 0x111, 0x222, 0x333]
                .iter()
                .flat_map(|w| w.to_le_bytes()),
        );
        let x64 = Fake::default()
            .reg("rcx", 1)
            .reg("rdx", 2)
            .reg("r8", 3)
            .reg("r9", 4)
            .reg("rsp", 0x19000)
            .bytes(0x19000, x64_stack);
        let words = signature.entry_words(InstructionSet::Amd64, &x64);
        assert_eq!(
            words,
            [1, 2, 3, 4, 5, 6, 7, 8, 0x111, 0x222, 0x333].map(Some),
        );

        // `SetFilePointerEx(handle, LARGE_INTEGER distance, out, method)`: the distance is eight
        // bytes, so on x86 the method is at `esp+4+4+8+4`, not `esp+16`.
        let set = signature_for_x86();
        let mut x86_stack = vec![0u8; 4];
        x86_stack.extend(0x44u32.to_le_bytes());
        x86_stack.extend(0x1_0000_0002u64.to_le_bytes());
        x86_stack.extend(0x17000u32.to_le_bytes());
        x86_stack.extend(2u32.to_le_bytes());
        let x86 = Fake::default()
            .reg("esp", 0x19000)
            .bytes(0x19000, x86_stack);
        let words = set.entry_words(InstructionSet::X86, &x86);
        assert_eq!(
            words,
            [Some(0x44), Some(0x1_0000_0002), Some(0x17000), Some(2)]
        );
        let arguments = set.at_call(&words, 4, &x86);
        assert_eq!(meaning(&arguments, "dwMoveMethod"), "FILE_END");
    }

    fn signature_for_x86() -> Signature {
        signature("kernel32!SetFilePointerEx").unwrap()
    }

    /// The native call is where the path a program opened is spelled out in full, and it is two
    /// pointers deep: `OBJECT_ATTRIBUTES` to a `UNICODE_STRING` to the characters. Those are
    /// counted, not NUL-terminated, so the read stops at the length even with more characters
    /// after it in memory.
    #[test]
    fn a_native_path_is_read_through_its_counted_string() {
        let path = "\\??\\C:\\work\\out.txt";
        let length = (path.len() * 2) as u16;
        let mut unicode = Vec::new();
        unicode.extend(length.to_le_bytes());
        unicode.extend((length + 2).to_le_bytes());
        unicode.extend([0u8; 4]);
        unicode.extend(0x17000u64.to_le_bytes());
        let mut attributes = vec![0u8; 48];
        attributes[0..4].copy_from_slice(&48u32.to_le_bytes());
        attributes[16..24].copy_from_slice(&0x16000u64.to_le_bytes());
        attributes[24..28].copy_from_slice(&0x40u32.to_le_bytes());
        let fake = Fake::arm64(&[0x14000, 0x0012_0089, 0x15000, 0x14800, 0, 0x80, 1, 1])
            .reg("sp", 0x19000)
            .bytes(0x19000, [0u8; 24])
            .bytes(0x15000, attributes.clone())
            .bytes(0x16000, unicode.clone())
            .wide(0x17000, &format!("{path}TRAILING"))
            .bytes(0x14000, 0u64.to_le_bytes());
        let (_, _, arguments) = decoded("ntdll!NtCreateFile", &fake);
        assert_eq!(
            meaning(&arguments, "ObjectAttributes"),
            "&{Length=48, ObjectName=&\"\\\\??\\\\C:\\\\work\\\\out.txt\", Attributes=OBJ_CASE_INSENSITIVE}"
        );
        assert_eq!(meaning(&arguments, "DesiredAccess"), "FILE_GENERIC_READ");
        assert_eq!(meaning(&arguments, "CreateDisposition"), "FILE_OPEN");

        // The recording holds only the first two characters of the 21 the length declares.
        let partial = Fake::arm64(&[0x14000, 0x0012_0089, 0x15000, 0x14800, 0, 0x80, 1, 1])
            .reg("sp", 0x19000)
            .bytes(0x19000, [0u8; 24])
            .bytes(0x15000, attributes.clone())
            .bytes(0x16000, unicode.clone())
            .bytes(0x17000, *b"\\\0?\0");
        let (_, _, arguments) = decoded("ntdll!NtCreateFile", &partial);
        assert_eq!(
            meaning(&arguments, "ObjectAttributes"),
            "&{Length=48, ObjectName=&\"\\\\?\" (cut), Attributes=OBJ_CASE_INSENSITIVE}"
        );

        // A security descriptor is shown as its address. Its `Control` says whether the fields
        // after it are pointers or offsets, and this one is self-relative: `SE_SELF_RELATIVE` and
        // a DACL at offset 0x14, which a layout would have read as pointers.
        attributes[32..40].copy_from_slice(&0x18000u64.to_le_bytes());
        let mut descriptor = vec![1u8, 0];
        descriptor.extend(0x8004u16.to_le_bytes());
        descriptor.extend([0u32, 0, 0, 0x14].iter().flat_map(|w| w.to_le_bytes()));
        descriptor.extend([0x5au8; 28]);
        let described = Fake::arm64(&[0x14000, 0x0012_0089, 0x15000, 0x14800, 0, 0x80, 1, 1])
            .reg("sp", 0x19000)
            .bytes(0x19000, [0u8; 24])
            .bytes(0x15000, attributes)
            .bytes(0x16000, unicode)
            .wide(0x17000, path)
            .bytes(0x18000, descriptor);
        let (_, _, arguments) = decoded("ntdll!NtCreateFile", &described);
        assert_eq!(
            meaning(&arguments, "ObjectAttributes"),
            "&{Length=48, ObjectName=&\"\\\\??\\\\C:\\\\work\\\\out.txt\", Attributes=OBJ_CASE_INSENSITIVE, SecurityDescriptor=0x18000}"
        );
    }

    /// A predefined registry root is a sign-extended 32-bit constant, so it is named whichever
    /// width carries it.
    #[test]
    fn a_registry_root_is_named_at_either_pointer_width() {
        let signature = signature("advapi32!RegOpenKeyExW").unwrap();
        let fake = Fake::default().wide(0x15000, "SOFTWARE");
        let hklm64 = signature.at_call(&[Some(0xffff_ffff_8000_0002), Some(0x15000)], 8, &fake);
        assert_eq!(meaning(&hklm64, "hKey"), "HKEY_LOCAL_MACHINE");
        assert_eq!(meaning(&hklm64, "lpSubKey"), "\"SOFTWARE\"");
        let hklm32 = signature.at_call(&[Some(0x8000_0002)], 4, &fake);
        assert_eq!(meaning(&hklm32, "hKey"), "HKEY_LOCAL_MACHINE");
        // A `DWORD` is read as the four bytes it is: both 64-bit conventions leave the rest of the
        // register to the caller.
        let options = signature.at_call(&[None, None, Some(0xffff_ffff_0000_0000)], 8, &fake);
        assert_eq!(meaning(&options, "ulOptions"), "0");
    }

    /// An output is read when the call returns, and compared with what it held at the call.
    /// `RegOpenKeyExW` writes its key in user mode, so the handle is there at the return. A
    /// value the kernel writes is in the recording only once the program reads it, so an output
    /// reading back as it was is flagged rather than presented as the answer.
    #[test]
    fn an_output_is_read_at_the_return_and_flagged_when_unchanged() {
        let signature = signature("advapi32!RegOpenKeyExW").unwrap();
        let words = [
            Some(0xffff_ffff_8000_0001),
            Some(0),
            Some(0),
            Some(0x20019),
            Some(0x16000),
        ];
        let at_call = Fake::default().bytes(0x16000, 0u64.to_le_bytes());
        let mut arguments = signature.at_call(&words, 8, &at_call);
        assert_eq!(meaning(&arguments, "samDesired"), "KEY_READ");
        assert_eq!(
            arguments[4].meaning, None,
            "an output means nothing at the call"
        );
        let at_return = Fake::default().bytes(0x16000, 0x2cu64.to_le_bytes());
        signature.at_return(&words, 8, &at_return, &mut arguments, &mut |_, _| None);
        assert_eq!(arguments[4].at_return.as_deref(), Some("&0x2c"));
        assert!(!arguments[4].unchanged);
        assert_eq!(
            signature.returned(2, 8, &at_return).as_deref(),
            Some("ERROR_FILE_NOT_FOUND")
        );

        let nt = super::signature("ntdll!ZwCreateFile").expect("a Zw name finds its Nt signature");
        let words = [Some(0x16000)];
        let mut arguments = nt.at_call(&words, 8, &at_call);
        nt.at_return(&words, 8, &at_call, &mut arguments, &mut |_, _| None);
        assert_eq!(arguments[0].at_return.as_deref(), Some("&NULL"));
        assert!(arguments[0].unchanged, "{arguments:#?}");
        assert_eq!(
            nt.returned(0xc000_0034, 8, &at_call).as_deref(),
            Some("STATUS_OBJECT_NAME_NOT_FOUND")
        );
        assert_eq!(
            nt.returned(0, 8, &at_call).as_deref(),
            Some("STATUS_SUCCESS")
        );
    }

    /// Recorded beside other recordings, `NtCreateFile`'s handle read `NULL` at the return, as it
    /// had at the call, and the real one where the program next read it. An output of one value
    /// the return cannot settle is read there, and says where; one the return shows changed is
    /// the return's.
    #[test]
    fn an_output_of_one_value_the_return_cannot_settle_is_read_where_the_program_next_read_it() {
        let nt = signature("ntdll!NtCreateFile").unwrap();
        let words = [Some(0x16000)];
        let stale = Fake::default().bytes(0x16000, 0u64.to_le_bytes());
        let mut asked = Vec::new();
        let mut arguments = nt.at_call(&words, 8, &stale);
        nt.at_return(&words, 8, &stale, &mut arguments, &mut |address, width| {
            asked.push((address, width));
            Some((0xfc, "1C3:48".into()))
        });
        assert_eq!(asked, [(0x16000, 8)]);
        assert_eq!(arguments[0].at_return.as_deref(), Some("&0xfc"));
        assert!(!arguments[0].unchanged);
        assert_eq!(arguments[0].read_at.as_deref(), Some("1C3:48"));

        // The program read back what was there before the call: unchanged, and known to be.
        let mut arguments = nt.at_call(&words, 8, &stale);
        nt.at_return(&words, 8, &stale, &mut arguments, &mut |_, _| {
            Some((0, "1C3:48".into()))
        });
        assert_eq!(arguments[0].at_return.as_deref(), Some("&NULL"));
        assert!(arguments[0].unchanged);
        assert_eq!(arguments[0].read_at.as_deref(), Some("1C3:48"));

        // No read to settle it: as the return showed it, and flagged.
        let mut arguments = nt.at_call(&words, 8, &stale);
        nt.at_return(&words, 8, &stale, &mut arguments, &mut |_, _| None);
        assert_eq!(arguments[0].at_return.as_deref(), Some("&NULL"));
        assert!(arguments[0].unchanged);
        assert_eq!(arguments[0].read_at, None);

        // Unreadable at the call: the return alone cannot say it changed.
        let mut arguments = nt.at_call(&words, 8, &Fake::default());
        nt.at_return(&words, 8, &stale, &mut arguments, &mut |_, _| {
            Some((0xfc, "1C3:48".into()))
        });
        assert_eq!(arguments[0].at_return.as_deref(), Some("&0xfc"));
        assert_eq!(arguments[0].read_at.as_deref(), Some("1C3:48"));

        let written = Fake::default().bytes(0x16000, 0xd8u64.to_le_bytes());
        let mut arguments = nt.at_call(&words, 8, &stale);
        nt.at_return(&words, 8, &written, &mut arguments, &mut |_, _| {
            panic!("asked although the return shows the call's write")
        });
        assert_eq!(arguments[0].at_return.as_deref(), Some("&0xd8"));
        assert!(!arguments[0].unchanged);
        assert_eq!(arguments[0].read_at, None);
    }

    /// A buffer is read in pieces, so it is never asked about; a count beside it is one value,
    /// asked about at its own width.
    #[test]
    fn a_buffer_is_not_settled_by_one_read_and_a_count_is_at_its_width() {
        let read = signature("kernelbase!ReadFile").unwrap();
        let words = [Some(0x44), Some(0x15000), Some(7), Some(0x16000)];
        let before = Fake::default()
            .bytes(0x15000, [0u8; 16])
            .bytes(0x16000, 0u32.to_le_bytes());
        let mut asked = Vec::new();
        let mut arguments = read.at_call(&words, 8, &before);
        read.at_return(&words, 8, &before, &mut arguments, &mut |address, width| {
            asked.push((address, width));
            Some((0x1122_3344_0000_0007, "40:2".into()))
        });
        assert_eq!(asked, [(0x16000, 4)], "{arguments:#?}");
        assert_eq!(arguments[3].at_return.as_deref(), Some("&7"));
        assert_eq!(arguments[3].read_at.as_deref(), Some("40:2"));
        assert!(arguments[1].unchanged, "the buffer, still flagged");
        assert_eq!(arguments[1].read_at, None);
    }

    #[test]
    fn an_overlay_replaces_only_the_bytes_it_covers() {
        let fake = Fake::default().bytes(0x100, [1, 2, 3, 4, 5, 6, 7, 8]);
        let read = Overlay {
            machine: &fake,
            address: 0x102,
            bytes: vec![0xaa, 0xbb],
        };
        assert_eq!(
            read.read(0x100, 8),
            Some(vec![1, 2, 0xaa, 0xbb, 5, 6, 7, 8])
        );
        assert_eq!(read.read(0x103, 2), Some(vec![0xbb, 5]));
        assert_eq!(read.read(0x200, 2), None);
        let alone = Overlay {
            machine: &Fake::default(),
            address: 0x102,
            bytes: vec![0xaa, 0xbb],
        };
        assert_eq!(
            alone.read(0x102, 2),
            Some(vec![0xaa, 0xbb]),
            "what the program read needs nothing else to have read"
        );
    }

    /// A byte buffer is shown by the size the metadata ties it to, as text when it is: what
    /// `WriteFile` wrote, and what `ReadFile` filled — read at the return, and flagged when the
    /// recording holds the bytes as they were before the call.
    #[test]
    fn a_byte_buffer_is_shown_by_its_declared_size() {
        let write = signature("kernelbase!WriteFile").unwrap();
        let fake = Fake::default().bytes(0x15000, *b"payload and more");
        let arguments = write.at_call(&[Some(0x44), Some(0x15000), Some(7)], 8, &fake);
        assert_eq!(meaning(&arguments, "lpBuffer"), "\"payload\"");
        let long = write.at_call(&[Some(0x44), Some(0x15000), Some(4096)], 8, &fake);
        assert_eq!(
            meaning(&long, "lpBuffer"),
            "\"payload and more\" (first 16 of 4096 bytes)",
            "what reads of a buffer longer than the recording holds, and how much that is"
        );

        let read = signature("kernelbase!ReadFile").unwrap();
        let words = [Some(0x44), Some(0x15000), Some(7), Some(0)];
        let before = Fake::default().bytes(0x15000, [0u8; 16]);
        let mut arguments = read.at_call(&words, 8, &before);
        read.at_return(&words, 8, &before, &mut arguments, &mut |_, _| None);
        assert!(arguments[1].unchanged, "{arguments:#?}");
        assert_eq!(
            arguments[1].at_return.as_deref(),
            Some("\"\\0\\0\\0\\0\\0\\0\\0\""),
            "zeros are text too, escaped"
        );
        let filled = Fake::default().bytes(0x15000, *b"payload\0\0\0\0\0\0\0\0\0");
        let mut arguments = read.at_call(&words, 8, &before);
        read.at_return(&words, 8, &filled, &mut arguments, &mut |_, _| None);
        assert_eq!(arguments[1].at_return.as_deref(), Some("\"payload\""));
        assert!(!arguments[1].unchanged);
    }

    /// `GetProcAddress` takes an ordinal where it takes a name, and returns code that is named.
    #[test]
    fn a_procedure_name_below_64k_is_an_ordinal() {
        let get = signature("kernel32!GetProcAddress").unwrap();
        let mut fake = Fake::default().bytes(0x15000, *b"Sleep\0");
        fake.symbols.insert(0x7ff0_1000, "kernelbase!Sleep");
        let by_name = get.at_call(&[Some(0x1_8000_0000), Some(0x15000)], 8, &fake);
        assert_eq!(meaning(&by_name, "lpProcName"), "\"Sleep\"");
        let by_ordinal = get.at_call(&[Some(0x1_8000_0000), Some(5)], 8, &fake);
        assert_eq!(meaning(&by_ordinal, "lpProcName"), "#5");
        assert_eq!(
            get.returned(0x7ff0_1000, 8, &fake).as_deref(),
            Some("kernelbase!Sleep")
        );
    }

    /// The widest name first, so a composite right is named as itself; names in declaration
    /// order; bits no name covers left as a number.
    #[test]
    fn flags_are_named_widest_first() {
        let table = table();
        let names = |n: &str| &table.names[n].values;
        let access = names("FILE_ACCESS_RIGHTS+GENERIC_ACCESS_RIGHTS");
        assert_eq!(
            flags(0x0012_0089, access, u64::from(u32::MAX)),
            "FILE_GENERIC_READ"
        );
        assert_eq!(
            flags(0x0012_019f, access, u64::from(u32::MAX)),
            "FILE_GENERIC_READ | FILE_GENERIC_WRITE"
        );
        assert_eq!(
            flags(0xc000_0000, access, u64::from(u32::MAX)),
            "GENERIC_READ | GENERIC_WRITE"
        );
        let allocation = names("VIRTUAL_ALLOCATION_TYPE");
        assert_eq!(
            flags(0x3000, allocation, u64::from(u32::MAX)),
            "MEM_COMMIT | MEM_RESERVE"
        );
        assert_eq!(
            flags(0x3000 | 0x1, allocation, u64::from(u32::MAX)),
            "MEM_COMMIT | MEM_RESERVE | 0x1"
        );
        let protection = names("PAGE_PROTECTION_FLAGS");
        assert_eq!(
            flags(0x104, protection, u64::from(u32::MAX)),
            "PAGE_READWRITE | PAGE_GUARD"
        );
        assert!(
            protection.iter().all(|(_, v)| *v != 0),
            "the case below is a set with no member for none"
        );
        assert_eq!(flags(0, protection, u64::from(u32::MAX)), "0");
    }

    /// A function is the table's only in a module that exports it: the declaring one, or one
    /// exporting the same function under the same name. A program's own `CreateFileW` is not the
    /// API, and neither is a name with no module.
    #[test]
    fn a_call_is_decoded_only_in_a_module_that_exports_the_function() {
        for exported in [
            "kernel32!CreateFileW",
            "KERNELBASE!CreateFileW",
            "advapi32!RegOpenKeyExW",
            "KERNELBASE!RegOpenKeyExW",
            "sechost!OpenSCManagerW",
            "ntdll!NtCreateFile",
            "ntdll!ZwCreateFile",
            "ws2_32!send",
        ] {
            assert!(signature(exported).is_some(), "{exported}");
        }
        for foreign in [
            "fixture!CreateFileW",
            "CreateFileW",
            "fixture!ZwCreateFile",
            "kernelbase!NtCreateFile",
            "kernelbase!send",
        ] {
            assert!(signature(foreign).is_none(), "{foreign}");
        }
    }

    /// A declared size bounds what a buffer is read for, NUL or not, and a declared count what a
    /// string or an array is: a socket's payload is its length's bytes, a counted output stops at
    /// its count, and an array shows its elements, as many as were passed.
    #[test]
    fn a_declared_size_or_count_bounds_the_read() {
        let send = signature("ws2_32!send").unwrap();
        let fake = Fake::default().bytes(0x15000, *b"AB\0CD\0\0\0");
        let one = send.at_call(&[Some(0x80), Some(0x15000), Some(1), Some(0)], 8, &fake);
        assert_eq!(meaning(&one, "buf"), "\"A\"", "its length, not its NUL");
        let five = send.at_call(&[Some(0x80), Some(0x15000), Some(5), Some(0)], 8, &fake);
        assert_eq!(meaning(&five, "buf"), "\"AB\\0CD\"", "past an embedded NUL");

        let wait = signature("kernelbase!WaitForMultipleObjects").unwrap();
        let handles: Vec<u8> = (1..=20u64).flat_map(|h| (h * 4).to_le_bytes()).collect();
        let fake = Fake::default().bytes(0x15000, handles);
        let two = wait.at_call(&[Some(2), Some(0x15000), Some(1), Some(0)], 8, &fake);
        assert_eq!(meaning(&two, "lpHandles"), "[0x4, 0x8]");
        let one = wait.at_call(&[Some(1), Some(0x15000), Some(1), Some(0)], 8, &fake);
        assert_eq!(meaning(&one, "lpHandles"), "[0x4]");
        let many = wait.at_call(&[Some(20), Some(0x15000), Some(1), Some(0)], 8, &fake);
        assert!(
            meaning(&many, "lpHandles").ends_with("0x20] (first 8 of 20)"),
            "{}",
            meaning(&many, "lpHandles")
        );

        // A one-character buffer holding no NUL: the output is that character, not the text
        // after it in memory.
        let get = signature("kernelbase!GetEnvironmentVariableW").unwrap();
        let words = [Some(0x16000), Some(0x15000), Some(1)];
        let fake = Fake::default().wide(0x16000, "PATH").bytes(
            0x15000,
            "XYZ"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        );
        let mut arguments = get.at_call(&words, 8, &fake);
        get.at_return(&words, 8, &fake, &mut arguments, &mut |_, _| None);
        assert_eq!(arguments[1].at_return.as_deref(), Some("\"X\""));
        assert!(
            arguments[1].unchanged,
            "read to its count is all of it, so the same character compares whole"
        );

        // `WSASend`'s buffers: each a length and a pointer, read for the length.
        let wsa = signature("ws2_32!WSASend").unwrap();
        let mut wsabuf = 3u32.to_le_bytes().to_vec();
        wsabuf.extend([0; 4]);
        wsabuf.extend(0x17000u64.to_le_bytes());
        let fake = Fake::default()
            .bytes(0x15000, wsabuf)
            .bytes(0x17000, *b"abc\0zzz");
        let sent = wsa.at_call(&[Some(0x80), Some(0x15000), Some(1)], 8, &fake);
        assert_eq!(meaning(&sent, "lpBuffers"), "[\"abc\"]");
    }

    /// A length passed by address is the capacity at the call and what was written at the
    /// return, and the output is read for the lesser. An output is flagged `unchanged` only when
    /// the comparison covered all of it: a preview that matches says nothing about the bytes past
    /// it.
    #[test]
    fn an_output_is_compared_over_all_of_it_or_not_flagged() {
        let query = signature("advapi32!RegQueryValueExW").unwrap();
        // hKey, lpValueName, lpReserved, lpType, lpData, lpcbData
        let words = [
            Some(0x80),
            Some(0x16000),
            Some(0),
            Some(0),
            Some(0x15000),
            Some(0x18000),
        ];
        let before = Fake::default()
            .wide(0x16000, "Value")
            .bytes(0x15000, [0u8; 16])
            .bytes(0x18000, 16u32.to_le_bytes());
        let mut arguments = query.at_call(&words, 8, &before);
        let after = Fake::default()
            .wide(0x16000, "Value")
            .bytes(0x15000, [0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .bytes(0x18000, 4u32.to_le_bytes());
        query.at_return(&words, 8, &after, &mut arguments, &mut |_, _| None);
        assert_eq!(
            arguments[4].at_return.as_deref(),
            Some("00010203"),
            "four bytes written, of sixteen of room"
        );
        assert!(!arguments[4].unchanged, "the bytes after the first differ");
        let mut arguments = query.at_call(&words, 8, &before);
        let stale = Fake::default()
            .wide(0x16000, "Value")
            .bytes(0x15000, [0u8; 16])
            .bytes(0x18000, 4u32.to_le_bytes());
        query.at_return(&words, 8, &stale, &mut arguments, &mut |_, _| None);
        assert!(arguments[4].unchanged, "four bytes, all as they were");
        // Room for four, and the call answers with the sixteen it needed: the output is still
        // the four bytes the buffer has.
        let small = Fake::default()
            .wide(0x16000, "Value")
            .bytes(0x15000, [7u8; 16])
            .bytes(0x18000, 4u32.to_le_bytes());
        let mut arguments = query.at_call(&words, 8, &small);
        let needed = Fake::default()
            .wide(0x16000, "Value")
            .bytes(0x15000, [7u8; 16])
            .bytes(0x18000, 16u32.to_le_bytes());
        query.at_return(&words, 8, &needed, &mut arguments, &mut |_, _| None);
        assert_eq!(arguments[4].at_return.as_deref(), Some("07070707"));

        // No capacity read at the call: the sixteen the return holds is the size the call needed,
        // and the buffer is not read for it.
        let unknown = Fake::default()
            .wide(0x16000, "Value")
            .bytes(0x15000, [7u8; 16]);
        let mut arguments = query.at_call(&words, 8, &unknown);
        query.at_return(&words, 8, &needed, &mut arguments, &mut |_, _| None);
        let shown = arguments[4].at_return.as_deref().unwrap_or_default();
        assert!(!shown.contains("0707070707"), "{shown}");

        // A string is compared to its terminator: `A` written over `AB` changed it, and so did an
        // empty string written over either.
        let get = signature("kernelbase!GetEnvironmentVariableW").unwrap();
        let words = [Some(0x16000), Some(0x15000), Some(8)];
        let utf16 =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let env = |held: &str| {
            Fake::default()
                .wide(0x16000, "NAME")
                .bytes(0x15000, utf16(held))
        };
        for (before, after, unchanged) in [
            ("AB\0", "A\0B\0", false),
            ("AB\0", "\0B\0", false),
            ("AB\0", "AB\0", true),
            ("AB\0Z", "AB\0Y", true),
        ] {
            let mut arguments = get.at_call(&words, 8, &env(before));
            get.at_return(&words, 8, &env(after), &mut arguments, &mut |_, _| None);
            assert_eq!(
                arguments[1].unchanged, unchanged,
                "{before:?} -> {after:?}: {arguments:#?}"
            );
        }

        // A structure that shows data through a pointer is not compared by its own bytes:
        // `WSAConnect`'s callee data is a `WSABUF`, the same length and address before and after,
        // with the bytes at the address changed. One that holds no such pointer still is.
        let connect = signature("ws2_32!WSAConnect").unwrap();
        let words = [Some(0x80), None, None, None, Some(0x15000)];
        let mut wsabuf = 3u32.to_le_bytes().to_vec();
        wsabuf.extend([0; 4]);
        wsabuf.extend(0x17000u64.to_le_bytes());
        let before = Fake::default()
            .bytes(0x15000, wsabuf.clone())
            .bytes(0x17000, *b"abc");
        let after = Fake::default()
            .bytes(0x15000, wsabuf)
            .bytes(0x17000, *b"xyz");
        let mut arguments = connect.at_call(&words, 8, &before);
        connect.at_return(&words, 8, &after, &mut arguments, &mut |_, _| None);
        assert_eq!(arguments[4].at_return.as_deref(), Some("&\"xyz\""));
        assert!(!arguments[4].unchanged, "{arguments:#?}");
        let create = signature("ntdll!NtCreateFile").unwrap();
        let words = [None, None, None, Some(0x15000)];
        let status = Fake::default().bytes(0x15000, [0u8; 16]);
        let mut arguments = create.at_call(&words, 8, &status);
        create.at_return(&words, 8, &status, &mut arguments, &mut |_, _| None);
        assert!(
            arguments[3].unchanged,
            "an IO_STATUS_BLOCK shows only its own bytes"
        );

        // Past the preview's 64 bytes: equal previews of a 65-byte output are not the output.
        let read = signature("kernelbase!ReadFile").unwrap();
        let words = [Some(0x44), Some(0x15000), Some(65), Some(0)];
        let before = Fake::default().bytes(0x15000, [0u8; 65]);
        let mut changed = [0u8; 65];
        changed[64] = 1;
        let after = Fake::default().bytes(0x15000, changed);
        let mut arguments = read.at_call(&words, 8, &before);
        read.at_return(&words, 8, &after, &mut arguments, &mut |_, _| None);
        assert!(!arguments[1].unchanged, "{arguments:#?}");
        let words = [Some(0x44), Some(0x15000), Some(4), Some(0)];
        let mut arguments = read.at_call(&words, 8, &before);
        read.at_return(&words, 8, &before, &mut arguments, &mut |_, _| None);
        assert!(arguments[1].unchanged, "four bytes compared whole");
    }

    /// A structure is read by its layout only where the size passed for it holds the layout:
    /// `VirtualQuery` given sixteen bytes for a 48-byte `MEMORY_BASIC_INFORMATION` shows those
    /// sixteen, not fields read from past them. A structure inside a structure is laid out however
    /// deep it is inline, since only a pointer costs depth: `OVERLAPPED`'s offset is two unions in.
    #[test]
    fn a_structure_is_read_within_its_declared_size() {
        let query = signature("kernelbase!VirtualQuery").unwrap();
        let info: Vec<u8> = (1..=48u8).collect();
        let fake = Fake::default().bytes(0x15000, info);
        let words = [Some(0x7000), Some(0x15000), Some(16)];
        let mut arguments = query.at_call(&words, 8, &fake);
        query.at_return(&words, 8, &fake, &mut arguments, &mut |_, _| None);
        assert_eq!(
            arguments[1].at_return.as_deref(),
            Some("0102030405060708090a0b0c0d0e0f10")
        );
        let words = [Some(0x7000), Some(0x15000), Some(48)];
        let mut arguments = query.at_call(&words, 8, &fake);
        query.at_return(&words, 8, &fake, &mut arguments, &mut |_, _| None);
        let whole = arguments[1].at_return.as_deref().unwrap();
        assert!(whole.contains("RegionSize="), "{whole}");

        let inner = table().structs["OVERLAPPED/_Anonymous_e__Union/_Anonymous_e__Struct"]
            .iter()
            .map(|layout| {
                let layout = layout.as_ref().unwrap();
                layout
                    .fields
                    .iter()
                    .map(|f| (f.name.as_str(), f.at))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(inner, [[("Offset", 0), ("OffsetHigh", 4)]; 2]);
        let read = signature("kernelbase!ReadFile").unwrap();
        let mut overlapped = vec![0u8; 32];
        overlapped[16..20].copy_from_slice(&0x200u32.to_le_bytes());
        let fake = Fake::default().bytes(0x15000, overlapped);
        let arguments = read.at_call(&[None, None, None, None, Some(0x15000)], 8, &fake);
        let shown = meaning(&arguments, "lpOverlapped");
        assert!(shown.contains("Offset=512"), "{shown}");
    }

    /// A string runs to its NUL, and no further than [`STRING_CAP`] characters. One that runs
    /// into memory the recording cannot read keeps what it read, and one that cannot be read at
    /// all says so.
    #[test]
    fn a_string_is_read_to_its_end_and_no_further() {
        let long = "a".repeat(STRING_CAP as usize + 10);
        let fake = Fake::default()
            .wide(0x10000, &long)
            .bytes(0x20ff0, *b"page-crossing-ab")
            .wide(0x30000, "short");
        let decoder = Decoder {
            table: table(),
            pointer: 8,
            machine: &fake,
        };
        let cut = decoder.string_at(0x10000, true, None);
        assert!(cut.ends_with("\" (cut)"), "{}", &cut[cut.len() - 20..]);
        assert_eq!(cut.matches('a').count() as u64, STRING_CAP);
        assert_eq!(
            decoder.string_at(0x20ff0, false, None),
            "\"page-crossing-ab\" (cut)",
            "the page past it is unreadable, and the string has no end"
        );
        assert_eq!(decoder.string_at(0x30000, true, None), "\"short\"");
        assert_eq!(
            decoder.string_at(0x40000, true, None),
            "0x40000 (unreadable)"
        );
        assert_eq!(
            decoder.string_at(0x10000, true, Some(3)),
            "\"aaa\"",
            "a count ends a string with no NUL in it, and is not a cut"
        );
        assert_eq!(decoder.string_at(0x30000, true, Some(64)), "\"short\"");
    }
}
