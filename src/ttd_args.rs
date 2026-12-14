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
//! stale value as the answer.

use std::collections::HashMap;
use std::sync::LazyLock;

use dbgscope::dbgeng::InstructionSet;
use serde::Deserialize;

/// The longest string read, in characters.
const STRING_CAP: usize = 512;

/// The most bytes of a sized buffer shown.
const BUFFER_CAP: usize = 64;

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
    structs: HashMap<String, Struct>,
}

#[derive(Deserialize)]
struct Function {
    returns: String,
    params: Vec<Param>,
}

#[derive(Deserialize)]
struct Param {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    dir: Direction,
    #[serde(default)]
    bytes_param: Option<usize>,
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
    size: [u64; 2],
    fields: Vec<Field>,
}

#[derive(Deserialize)]
struct Field {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    at: [u64; 2],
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

/// A function's declared signature, found by the name TTD gives a call.
pub(crate) struct Signature {
    function: &'static Function,
    table: &'static Table,
}

/// The signature for `module!name`, or `None` for a function the table does not list.
///
/// The module is not part of the match: `kernel32!CreateFileW` forwards to
/// `kernelbase!CreateFileW` and both are recorded. A `Zw` name finds its `Nt` twin, since the two
/// are one routine in user mode.
pub(crate) fn signature(function: &str) -> Option<Signature> {
    let table = TABLE.as_ref()?;
    let name = function.rsplit_once('!').map_or(function, |(_, name)| name);
    let found = table.functions.get(name).or_else(|| {
        let rest = name.strip_prefix("Zw")?;
        table.functions.get(&format!("Nt{rest}"))
    })?;
    Some(Signature {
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
    /// The output held the same bytes at the return as at the call.
    pub unchanged: bool,
    /// What an output pointed at when the call was made, kept to compare with the return.
    before: Option<Vec<u8>>,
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
    /// 4-byte slots. Stack words are read only `at_entry`: on x86 and x64 where they sit depends on
    /// whether the return address has been pushed yet.
    ///
    /// A parameter wider than eight bytes ends the list, because where the ones after it are
    /// depends on rules this does not model; the table's functions pass none.
    pub(crate) fn entry_words(
        &self,
        set: InstructionSet,
        at_entry: bool,
        machine: &dyn Machine,
    ) -> Vec<Option<u64>> {
        let count = self.function.params.len();
        let (registers, stack_pointer, first, slot): (&[&str], &str, u64, u64) = match set {
            InstructionSet::Arm64 => (
                &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
                "sp",
                0,
                8,
            ),
            InstructionSet::Amd64 => (&["rcx", "rdx", "r8", "r9"], "rsp", 0x28, 8),
            InstructionSet::X86 => (&[], "esp", 4, 4),
            _ => return vec![None; count],
        };
        let stack = if at_entry {
            machine.register(stack_pointer)
        } else {
            None
        };
        let mut offset = first;
        let mut out = Vec::with_capacity(count);
        let mut lost = false;
        for (index, ty) in self.types(slot).iter().enumerate() {
            let size = self.table.size(ty, slot).filter(|size| *size <= 8);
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
                    before: None,
                };
                let Some(word) = word else {
                    return argument;
                };
                let buffer = self.buffer_size(param, ty, words, pointer);
                match (param.dir, ty) {
                    // What a string or buffer the callee fills held before it did, kept to compare.
                    (Direction::Out, _) => {
                        argument.before = decoder.pointee(ty, word, buffer);
                    }
                    (Direction::Inout, Ty::Ptr(_)) => {
                        argument.before = decoder.pointee(ty, word, buffer);
                        argument.meaning = Some(decoder.argument(ty, word, buffer));
                    }
                    _ => argument.meaning = Some(decoder.argument(ty, word, buffer)),
                }
                argument
            })
            .collect()
    }

    /// The outputs, read at the return and compared with what they held at the call.
    pub(crate) fn at_return(
        &self,
        words: &[Option<u64>],
        pointer: u64,
        machine: &dyn Machine,
        arguments: &mut [Argument],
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
            let buffer = self.buffer_size(param, ty, words, pointer);
            let after = decoder.pointee(ty, word, buffer);
            argument.at_return = Some(decoder.argument(ty, word, buffer));
            argument.unchanged = after.is_some() && after == argument.before;
        }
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

    /// The declared size of a byte buffer, from the parameter the metadata names for it.
    fn buffer_size(
        &self,
        param: &Param,
        ty: &Ty,
        words: &[Option<u64>],
        pointer: u64,
    ) -> Option<u64> {
        let Ty::Ptr(inner) = ty else {
            return None;
        };
        if !matches!(**inner, Ty::Void | Ty::Int { size: 1, .. }) {
            return None;
        }
        let index = param.bytes_param?;
        let sized = parse(&self.function.params.get(index)?.ty, pointer);
        let Ty::Int { size, .. } = sized else {
            return None;
        };
        Some(words.get(index).copied().flatten()? & mask(size))
    }
}

impl Table {
    fn size(&self, ty: &Ty, pointer: u64) -> Option<u64> {
        Some(match ty {
            Ty::Void => 0,
            Ty::Bool(size) | Ty::Float(size) | Ty::Int { size, .. } => *size,
            Ty::Status(_) => 4,
            Ty::Enum(name) => self.names.get(*name).and_then(|n| n.size).unwrap_or(4),
            Ty::Struct(name) => self.structs.get(*name)?.size[layout_index(pointer)],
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
    /// An argument by its type: a scalar from the word, a pointer followed.
    fn argument(&self, ty: &Ty, word: u64, buffer: Option<u64>) -> String {
        if let (Some(size), Ty::Ptr(_)) = (buffer, ty) {
            if word == 0 {
                return "NULL".into();
            }
            return self.bytes_at(word, size);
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

    /// The bytes an output points at, to compare across the call: a string's characters, a
    /// buffer's declared bytes, or the pointee by its type's size.
    fn pointee(&self, ty: &Ty, word: u64, buffer: Option<u64>) -> Option<Vec<u8>> {
        if word == 0 {
            return None;
        }
        match ty {
            Ty::WStr | Ty::AStr => {
                let (text, _) = self.string(word, matches!(ty, Ty::WStr))?;
                Some(text.into_bytes())
            }
            Ty::Ptr(inner) => {
                let size = buffer
                    .map(|size| size.min(BUFFER_CAP as u64))
                    .or_else(|| self.table.size(inner, self.pointer))?;
                self.machine.read(word, size as usize)
            }
            _ => None,
        }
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
            Ty::WStr | Ty::AStr => self.string_at(raw, matches!(ty, Ty::WStr)),
            Ty::Ptr(_) if raw == 0 => "NULL".into(),
            Ty::Ptr(inner) => self.pointed(inner, raw, depth),
            Ty::Struct(name) => self.structure(name, bytes, depth),
            Ty::Array(..) => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        }
    }

    fn pointed(&self, inner: &Ty, address: u64, depth: usize) -> String {
        let size = match inner {
            Ty::Void | Ty::Opaque | Ty::FnPtr => None,
            other => self
                .table
                .size(other, self.pointer)
                .filter(|size| *size > 0),
        };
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
        let Some(layout) = self.table.structs.get(name) else {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        };
        let at = layout_index(self.pointer);
        if let Some(text) = self.counted_string(layout, bytes) {
            return text;
        }
        let fields: Vec<String> = layout
            .fields
            .iter()
            .filter_map(|field| {
                let ty = parse(&field.ty, self.pointer);
                let size = self.table.size(&ty, self.pointer)?;
                let start = field.at[at] as usize;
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

    /// `UNICODE_STRING` and `STRING`, by their shape: a byte length, a capacity and a buffer that
    /// need not end in NUL, so it is read for the length and no further.
    fn counted_string(&self, layout: &Struct, bytes: &[u8]) -> Option<String> {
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
        let at = layout_index(self.pointer);
        let len = le(bytes.get(length.at[at] as usize..length.at[at] as usize + 2)?);
        let start = buffer.at[at] as usize;
        let address = le(bytes.get(start..start + self.pointer as usize)?);
        if address == 0 {
            return Some("NULL".into());
        }
        let cap = if wide { STRING_CAP * 2 } else { STRING_CAP } as u64;
        let read = self.read_chunked(address, len.min(cap), false, wide);
        Some(match read {
            Some((data, _)) => {
                let text = decode(&data, wide);
                format!("{text:?}{}", if len > cap { " (cut)" } else { "" })
            }
            None => format!("{address:#x} (unreadable)"),
        })
    }

    fn string_at(&self, address: u64, wide: bool) -> String {
        if address == 0 {
            return "NULL".into();
        }
        // The low 64 KiB are never mapped, which is what lets an API take an ordinal or an atom
        // where it takes a string (`GetProcAddress`, `MAKEINTRESOURCE`).
        if address < 0x1_0000 {
            return format!("#{address}");
        }
        match self.string(address, wide) {
            Some((text, cut)) => format!("{text:?}{}", if cut { " (cut)" } else { "" }),
            None => format!("{address:#x} (unreadable)"),
        }
    }

    /// A NUL-terminated string, and whether it was cut at [`STRING_CAP`].
    fn string(&self, address: u64, wide: bool) -> Option<(String, bool)> {
        let unit = if wide { 2 } else { 1 };
        let (data, ended) = self.read_chunked(address, (STRING_CAP * unit) as u64, true, wide)?;
        Some((decode(&data, wide), !ended))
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
        let wanted = size.min(BUFFER_CAP as u64);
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
        let words = signature.entry_words(InstructionSet::Arm64, true, fake);
        let arguments = signature.at_call(&words, 8, fake);
        (signature, words, arguments)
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
                if let Some(index) = param.bytes_param {
                    assert!(
                        index < function.params.len(),
                        "{at}: size parameter {index}"
                    );
                }
            }
            check(&parse(&function.returns, 8), name);
        }
        for (name, layout) in &table.structs {
            assert!(
                layout.size[0] >= layout.size[1],
                "{name}: {:?}",
                layout.size
            );
            for field in &layout.fields {
                assert!(field.at[0] < layout.size[0], "{name}.{}", field.name);
            }
        }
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
    /// 8-byte one would take two slots. Where the call's start is not the function's entry, the
    /// stack words are not read at all rather than read from a guessed place.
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
        let words = signature.entry_words(InstructionSet::Arm64, true, &arm64);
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
        let words = signature.entry_words(InstructionSet::Amd64, true, &x64);
        assert_eq!(
            words,
            [1, 2, 3, 4, 5, 6, 7, 8, 0x111, 0x222, 0x333].map(Some),
        );
        let words = signature.entry_words(InstructionSet::Amd64, false, &x64);
        assert_eq!(
            words[..5],
            [Some(1), Some(2), Some(3), Some(4), None],
            "off the entry the registers still hold, the stack is not guessed: {words:?}"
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
        let words = set.entry_words(InstructionSet::X86, true, &x86);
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
            .bytes(0x15000, attributes)
            .bytes(0x16000, unicode)
            .wide(0x17000, &format!("{path}TRAILING"))
            .bytes(0x14000, 0u64.to_le_bytes());
        let (_, _, arguments) = decoded("ntdll!NtCreateFile", &fake);
        assert_eq!(
            meaning(&arguments, "ObjectAttributes"),
            "&{Length=48, ObjectName=&\"\\\\??\\\\C:\\\\work\\\\out.txt\", Attributes=OBJ_CASE_INSENSITIVE}"
        );
        assert_eq!(meaning(&arguments, "DesiredAccess"), "FILE_GENERIC_READ");
        assert_eq!(meaning(&arguments, "CreateDisposition"), "FILE_OPEN");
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
        let signature = signature("RegOpenKeyExW").unwrap();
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
        signature.at_return(&words, 8, &at_return, &mut arguments);
        assert_eq!(arguments[4].at_return.as_deref(), Some("&0x2c"));
        assert!(!arguments[4].unchanged);
        assert_eq!(
            signature.returned(2, 8, &at_return).as_deref(),
            Some("ERROR_FILE_NOT_FOUND")
        );

        let nt = super::signature("ZwCreateFile").expect("a Zw name finds its Nt signature");
        let words = [Some(0x16000)];
        let mut arguments = nt.at_call(&words, 8, &at_call);
        nt.at_return(&words, 8, &at_call, &mut arguments);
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

    /// A byte buffer is shown by the size the metadata ties it to, as text when it is: what
    /// `WriteFile` wrote, and what `ReadFile` filled — read at the return, and flagged when the
    /// recording holds the bytes as they were before the call.
    #[test]
    fn a_byte_buffer_is_shown_by_its_declared_size() {
        let write = signature("WriteFile").unwrap();
        let fake = Fake::default().bytes(0x15000, *b"payload and more");
        let arguments = write.at_call(&[Some(0x44), Some(0x15000), Some(7)], 8, &fake);
        assert_eq!(meaning(&arguments, "lpBuffer"), "\"payload\"");
        let long = write.at_call(&[Some(0x44), Some(0x15000), Some(4096)], 8, &fake);
        assert_eq!(
            meaning(&long, "lpBuffer"),
            "\"payload and more\" (first 16 of 4096 bytes)",
            "what reads of a buffer longer than the recording holds, and how much that is"
        );

        let read = signature("ReadFile").unwrap();
        let words = [Some(0x44), Some(0x15000), Some(7), Some(0)];
        let before = Fake::default().bytes(0x15000, [0u8; 16]);
        let mut arguments = read.at_call(&words, 8, &before);
        read.at_return(&words, 8, &before, &mut arguments);
        assert!(arguments[1].unchanged, "{arguments:#?}");
        assert_eq!(
            arguments[1].at_return.as_deref(),
            Some("\"\\0\\0\\0\\0\\0\\0\\0\""),
            "zeros are text too, escaped"
        );
        let filled = Fake::default().bytes(0x15000, *b"payload\0\0\0\0\0\0\0\0\0");
        let mut arguments = read.at_call(&words, 8, &before);
        read.at_return(&words, 8, &filled, &mut arguments);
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

    /// A string runs to its NUL, and no further than [`STRING_CAP`] characters. One that runs
    /// into memory the recording cannot read keeps what it read, and one that cannot be read at
    /// all says so.
    #[test]
    fn a_string_is_read_to_its_end_and_no_further() {
        let long = "a".repeat(STRING_CAP + 10);
        let fake = Fake::default()
            .wide(0x10000, &long)
            .bytes(0x20ff0, *b"page-crossing-ab")
            .wide(0x30000, "short");
        let decoder = Decoder {
            table: table(),
            pointer: 8,
            machine: &fake,
        };
        let cut = decoder.string_at(0x10000, true);
        assert!(cut.ends_with("\" (cut)"), "{}", &cut[cut.len() - 20..]);
        assert_eq!(cut.matches('a').count(), STRING_CAP);
        assert_eq!(
            decoder.string_at(0x20ff0, false),
            "\"page-crossing-ab\" (cut)",
            "the page past it is unreadable, and the string has no end"
        );
        assert_eq!(decoder.string_at(0x30000, true), "\"short\"");
        assert_eq!(decoder.string_at(0x40000, true), "0x40000 (unreadable)");
    }
}
