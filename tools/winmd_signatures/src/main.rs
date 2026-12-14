//! Writes `src/ttd_signatures.json`, the table `ttd_calls` decodes call arguments from
//! (`FOLLOWUPS.md` item 143), out of Microsoft's Win32 and WDK metadata.
//!
//! ```text
//! cargo run --release -- <Windows.Win32.winmd> <Windows.Wdk.winmd> functions.txt <source line> \
//!     > ../../src/ttd_signatures.json
//! ```
//!
//! Only what a decoder needs is kept: each listed function's module, its parameters with their
//! direction and type, the byte-size and element-count relationships the metadata declares between
//! them, the named values of every enumeration and handle type they use, and the layout of every
//! structure they point at, at both pointer widths. The README beside this file says where the
//! metadata comes from.
//!
//! **A structure is laid out from the definition for each width**, not from one definition at
//! both: the metadata defines some twice, for 32-bit and for 64-bit targets, with different fields
//! (`MEMORY_BASIC_INFORMATION` has a `PartitionId` only on 64-bit) or in a different order
//! (`WSADATA`). A width with no definition, or with two that disagree, gets no layout, and the
//! decoder shows such a structure as its address.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use windows_metadata::reader::*;
use windows_metadata::{FieldAttributes, Type, TypeName, Value};

/// How far through pointers to structures the layouts follow: a parameter's structure, and one
/// structure that one points at (`OBJECT_ATTRIBUTES` to its `UNICODE_STRING`).
const STRUCT_DEPTH: usize = 2;

/// Structures kept opaque on purpose, so a pointer to one shows its address only: a field of their
/// own decides what their other fields are, which a layout cannot say. `SECURITY_DESCRIPTOR`'s
/// `Control` has `SE_SELF_RELATIVE` set when `Owner`, `Group`, `Sacl` and `Dacl` are offsets into
/// the descriptor rather than pointers, which is the form a descriptor is usually passed in.
const OPAQUE: &[&str] = &["SECURITY_DESCRIPTOR"];

/// `SupportedArchitectureAttribute`'s bits. A definition carrying none is for every architecture.
const X86: i32 = 1;
const X64: i32 = 2;
const ARM64: i32 = 4;

/// The most named values an enumeration or constant group keeps. `WIN32_ERROR` and the
/// `NTSTATUS` codes are past it on purpose: a failure code named is most of what a return value
/// is worth reading for.
const MAX_NAMES: usize = 4096;

struct Table<'a> {
    index: &'a Index,
    /// Enumerations and handle or status types whose values are named, by type name.
    names: BTreeMap<String, Names>,
    /// Structure layouts by type name, for 64-bit and 32-bit targets; `None` at a width with no
    /// definition, or none whose layout could be computed.
    structs: BTreeMap<String, [Option<Layout>; 2]>,
    /// Constants of the handle and status types, gathered once.
    constants: BTreeMap<String, Vec<(String, i64)>>,
    unsupported: BTreeSet<String>,
}

struct Names {
    flags: bool,
    /// The width in bytes of an enumeration's values; `None` for a group of constants, whose
    /// width is its type's.
    size: Option<u64>,
    values: Vec<(String, i64)>,
}

struct Layout {
    size: u64,
    fields: Vec<(String, String, u64)>,
}

fn value_i64(value: &Value) -> Option<i64> {
    Some(match value {
        Value::U8(v) => i64::from(*v),
        Value::I8(v) => i64::from(*v),
        Value::U16(v) => i64::from(*v),
        Value::I16(v) => i64::from(*v),
        Value::U32(v) => i64::from(*v),
        Value::I32(v) => i64::from(*v),
        Value::U64(v) | Value::USize(v) => *v as i64,
        Value::I64(v) | Value::ISize(v) => *v,
        Value::EnumValue(_, inner) => return value_i64(inner),
        _ => return None,
    })
}

impl<'a> Table<'a> {
    fn find(&self, name: &TypeName) -> Option<TypeDef<'a>> {
        let mut parts = name.name.split('/');
        let mut ty = self.index.get(&name.namespace, parts.next()?).next()?;
        for nested in parts {
            ty = self.index.nested(ty).find(|t| t.name() == nested)?;
        }
        Some(ty)
    }

    /// The definition of `name` for targets of one pointer width: the one whose architectures
    /// include that width's, or the one carrying none. `None` when there is no such definition, or
    /// more than one — a 64-bit structure defined apart for x64 and for ARM64 has no single
    /// layout to give both.
    fn find_for(&self, name: &TypeName, pointer: u64) -> Option<TypeDef<'a>> {
        let wanted = if pointer == 8 { X64 | ARM64 } else { X86 };
        let mut parts = name.name.split('/');
        let outer = parts.next()?;
        let nested: Vec<&str> = parts.collect();
        let mut found = self
            .index
            .get(&name.namespace, outer)
            .filter(|ty| ty.arches() == 0 || ty.arches() & wanted != 0)
            .filter_map(|mut ty| {
                for inner in &nested {
                    ty = self.index.nested(ty).find(|t| t.name() == *inner)?;
                }
                Some(ty)
            });
        let ty = found.next()?;
        found.next().is_none().then_some(ty)
    }

    fn is_typedef(ty: TypeDef) -> bool {
        ty.has_attribute("NativeTypedefAttribute")
    }

    /// The type string the decoder reads; see `src/ttd_args.rs` for the grammar.
    fn describe(&mut self, ty: &Type, depth: usize) -> String {
        match ty {
            Type::Void => "void".into(),
            Type::Bool => "bool8".into(),
            Type::Char => "u16".into(),
            Type::I8 => "i8".into(),
            Type::U8 => "u8".into(),
            Type::I16 => "i16".into(),
            Type::U16 => "u16".into(),
            Type::I32 => "i32".into(),
            Type::U32 => "u32".into(),
            Type::I64 => "i64".into(),
            Type::U64 => "u64".into(),
            Type::F32 => "f32".into(),
            Type::F64 => "f64".into(),
            Type::ISize => "isize".into(),
            Type::USize => "usize".into(),
            Type::PtrMut(inner, n) | Type::PtrConst(inner, n) => {
                let mut out = self.describe(inner, depth + 1);
                for _ in 0..*n {
                    out = format!("ptr:{out}");
                }
                out
            }
            Type::RefMut(inner) | Type::RefConst(inner) => {
                format!("ptr:{}", self.describe(inner, depth + 1))
            }
            Type::FnPtr(_) => "fnptr".into(),
            Type::ArrayFixed(inner, n) => format!("array:{n}:{}", self.describe(inner, depth)),
            Type::ValueName(name) | Type::ClassName(name) => self.named(name, depth),
            other => {
                self.unsupported.insert(format!("{other:?}"));
                "opaque".into()
            }
        }
    }

    fn named(&mut self, name: &TypeName, depth: usize) -> String {
        let simple = name.name.as_str();
        match simple {
            "PWSTR" | "PCWSTR" | "BSTR" => return "wstr".into(),
            "PSTR" | "PCSTR" => return "astr".into(),
            "BOOL" => return "bool".into(),
            "BOOLEAN" => return "bool8".into(),
            "NTSTATUS" => {
                self.constant_names(simple, false);
                return "status:NTSTATUS".into();
            }
            "HRESULT" => return "status:HRESULT".into(),
            _ if OPAQUE.contains(&simple) => return format!("opaque:{simple}"),
            _ => {}
        }
        let Some(ty) = self.find(name) else {
            self.unsupported
                .insert(format!("{}.{}", name.namespace, name.name));
            return format!("opaque:{simple}");
        };
        match ty.category() {
            TypeCategory::Enum => {
                self.enum_names(ty);
                format!("enum:{simple}")
            }
            TypeCategory::Struct if Self::is_typedef(ty) => {
                let underlying = ty.fields().next().map(|f| f.ty());
                match underlying {
                    Some(Type::PtrMut(..) | Type::PtrConst(..) | Type::ISize | Type::USize) => {
                        self.constant_names(simple, false);
                        format!("handle:{simple}")
                    }
                    Some(other) => self.describe(&other, depth),
                    None => format!("opaque:{simple}"),
                }
            }
            TypeCategory::Struct => {
                if depth <= STRUCT_DEPTH && !self.structs.contains_key(simple) {
                    self.structs.insert(simple.to_string(), [None, None]);
                    let layouts = [self.layout(name, 8, depth), self.layout(name, 4, depth)];
                    self.structs.insert(simple.to_string(), layouts);
                }
                format!("struct:{simple}")
            }
            TypeCategory::Delegate => "fnptr".into(),
            _ => format!("opaque:{simple}"),
        }
    }

    fn enum_names(&mut self, ty: TypeDef) {
        let name = ty.name().to_string();
        if self.names.contains_key(&name) {
            return;
        }
        let values: Vec<(String, i64)> = ty
            .fields()
            .filter_map(|f| Some((f.name().to_string(), value_i64(&f.constant()?.value())?)))
            .take(MAX_NAMES)
            .collect();
        let flags = ty.has_attribute("FlagsAttribute");
        let size = ty
            .fields()
            .next()
            .and_then(|underlying| self.size_align(&underlying.ty(), 8))
            .map(|(size, _)| size);
        self.names.insert(
            name,
            Names {
                flags,
                size,
                values,
            },
        );
    }

    /// `A+B`: the named values of several enumerations under one name, for a parameter whose
    /// values come from more than one (an access mask takes `GENERIC_WRITE` as well as
    /// `FILE_WRITE_DATA`, and the metadata keeps the two apart).
    fn merged_names(&mut self, index: &Index, function: &str, named: &str) {
        let mut merged = Names {
            flags: true,
            size: None,
            values: Vec::new(),
        };
        for part in named.split('+') {
            let found = index
                .types()
                .find(|t| t.name() == part && t.category() == TypeCategory::Enum)
                .unwrap_or_else(|| panic!("{function}: no enumeration {part}"));
            self.enum_names(found);
            let names = &self.names[part];
            merged.flags &= names.flags;
            merged.size = merged.size.or(names.size);
            merged.values.extend(names.values.iter().cloned());
        }
        if named.contains('+') {
            self.names.insert(named.to_string(), merged);
        }
    }

    fn constant_names(&mut self, ty: &str, flags: bool) {
        if self.names.contains_key(ty) {
            return;
        }
        if let Some(values) = self.constants.get(ty) {
            // Zero is `NULL` for every handle type, whatever else a constant calls it
            // (`WTS_CURRENT_SERVER` is a zero `HANDLE`).
            let values = values
                .iter()
                .filter(|(_, value)| *value != 0 || ty == "NTSTATUS")
                .take(MAX_NAMES)
                .cloned()
                .collect();
            self.names.insert(
                ty.to_string(),
                Names {
                    flags,
                    size: None,
                    values,
                },
            );
        }
    }

    /// Size and alignment at one pointer width, or `None` for a type whose layout is not known.
    fn size_align(&mut self, ty: &Type, pointer: u64) -> Option<(u64, u64)> {
        Some(match ty {
            Type::Bool | Type::I8 | Type::U8 => (1, 1),
            Type::Char | Type::I16 | Type::U16 => (2, 2),
            Type::I32 | Type::U32 | Type::F32 => (4, 4),
            Type::I64 | Type::U64 | Type::F64 => (8, 8),
            Type::ISize
            | Type::USize
            | Type::PtrMut(..)
            | Type::PtrConst(..)
            | Type::RefMut(..)
            | Type::RefConst(..)
            | Type::FnPtr(..) => (pointer, pointer),
            Type::ArrayFixed(inner, n) => {
                let (size, align) = self.size_align(inner, pointer)?;
                (size * *n as u64, align)
            }
            Type::ValueName(name) | Type::ClassName(name) => {
                let ty = self.find_for(name, pointer)?;
                match ty.category() {
                    TypeCategory::Enum => {
                        let underlying = ty.fields().next()?.ty();
                        self.size_align(&underlying, pointer)?
                    }
                    TypeCategory::Delegate => (pointer, pointer),
                    TypeCategory::Struct => {
                        let (size, align, _) = self.compute(ty, pointer)?;
                        (size, align)
                    }
                    _ => return None,
                }
            }
            _ => return None,
        })
    }

    /// A structure's size, alignment and field offsets at one pointer width.
    fn compute(&mut self, ty: TypeDef, pointer: u64) -> Option<(u64, u64, Vec<u64>)> {
        let explicit = ty.flags().0 & 0x18 == 0x10;
        let pack = ty
            .class_layout()
            .map(|l| u64::from(l.packing_size()))
            .filter(|p| *p > 0);
        let mut offset = 0u64;
        let mut size = 0u64;
        let mut align = 1u64;
        let mut offsets = Vec::new();
        for field in ty.fields() {
            if field.flags().contains(FieldAttributes::Literal)
                || field.flags().contains(FieldAttributes::Static)
            {
                continue;
            }
            let (field_size, natural) = self.size_align(&field.ty(), pointer)?;
            let field_align = pack.map_or(natural, |p| natural.min(p));
            align = align.max(field_align);
            let at = if explicit {
                u64::from(field.offset()?)
            } else {
                offset.next_multiple_of(field_align)
            };
            offsets.push(at);
            offset = at + field_size;
            size = size.max(offset);
        }
        Some((size.next_multiple_of(align), align, offsets))
    }

    /// A structure's layout for targets of one pointer width, from that width's definition.
    fn layout(&mut self, name: &TypeName, pointer: u64, depth: usize) -> Option<Layout> {
        let ty = self.find_for(name, pointer)?;
        let (size, _, offsets) = self.compute(ty, pointer)?;
        let fields: Vec<(String, Type)> = ty
            .fields()
            .filter(|f| {
                !f.flags().contains(FieldAttributes::Literal)
                    && !f.flags().contains(FieldAttributes::Static)
            })
            .map(|f| (f.name().to_string(), f.ty()))
            .collect();
        // A field is inside the structure, so it costs no depth: only a pointer does, as it does
        // in the decoder. `OVERLAPPED`'s `Offset` is two structures in and no pointer away.
        let fields = fields
            .into_iter()
            .zip(offsets)
            .map(|((name, ty), at)| (name, self.describe(&ty, depth), at))
            .collect();
        Some(Layout { size, fields })
    }
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).expect("a string serialises")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [win32, wdk, list, source] = args.as_slice() else {
        eprintln!(
            "usage: winmd_signatures <Windows.Win32.winmd> <Windows.Wdk.winmd> <functions.txt> \
             <source line>"
        );
        std::process::exit(2);
    };
    let read = |path: &String| File::read(path).unwrap_or_else(|| panic!("read {path}"));
    let index = Index::new(vec![read(win32), read(wdk)]);

    // `Name` or `Name param=ENUM ...`: the overrides name an enumeration for a parameter the
    // metadata leaves as a bare integer (`CreateFileW`'s access mask is a `u32` there).
    let wanted: Vec<(String, BTreeMap<String, String>)> = std::fs::read_to_string(list)
        .expect("read the function list")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|line| {
            let mut words = line.split_whitespace();
            let name = words.next().unwrap().to_string();
            let overrides = words
                .map(|w| {
                    let (param, ty) = w.split_once('=').expect("an override is param=TYPE");
                    (param.to_string(), ty.to_string())
                })
                .collect();
            (name, overrides)
        })
        .collect();

    let mut constants: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
    let mut functions: BTreeMap<String, Vec<MethodDef>> = BTreeMap::new();
    for item in index.items() {
        match item {
            Item::Const(field) => {
                let Type::ValueName(ty) = field.ty() else {
                    continue;
                };
                let value = field
                    .constant()
                    .and_then(|c| value_i64(&c.value()))
                    .or_else(|| {
                        // A handle constant is a typed value rather than a literal; the metadata
                        // carries it as a `ConstantAttribute` string (`-2147483646`).
                        let attr = field.find_attribute("ConstantAttribute")?;
                        match attr.value().first()?.1.clone() {
                            Value::Utf8(text) => text.trim().parse().ok(),
                            _ => None,
                        }
                    });
                if let Some(value) = value {
                    constants
                        .entry(ty.name.clone())
                        .or_default()
                        .push((field.name().to_string(), value));
                }
            }
            Item::Fn(method) => {
                if wanted.iter().any(|(n, _)| n == method.name()) {
                    functions
                        .entry(method.name().to_string())
                        .or_default()
                        .push(method);
                }
            }
            Item::Type(_) => {}
        }
    }

    // The index is hashed, so the order constants are met in changes from run to run; sorted,
    // the table is the same file every time, and of two names for one value the first
    // alphabetically is the one shown (`STATUS_SUCCESS` before `STATUS_WAIT_0`).
    for values in constants.values_mut() {
        values.sort();
    }

    let mut table = Table {
        index: &index,
        names: BTreeMap::new(),
        structs: BTreeMap::new(),
        constants,
        unsupported: BTreeSet::new(),
    };

    let mut missing = Vec::new();
    let mut out = String::new();
    writeln!(out, "{{").unwrap();
    writeln!(out, "  \"source\": {},", json_str(source)).unwrap();
    writeln!(out, "  \"functions\": {{").unwrap();
    let mut first = true;
    for (name, overrides) in &wanted {
        let Some(methods) = functions.get(name) else {
            missing.push(name.clone());
            continue;
        };
        if methods.len() > 1 {
            eprintln!(
                "note: {name} is declared {} times; the first is kept",
                methods.len()
            );
        }
        let method = methods[0];
        // The module the metadata imports it from, `kernel32` for `KERNEL32.dll`, which the decoder
        // matches a recorded call's module against.
        let dll = method
            .impl_map()
            .map(|map| map.import_scope().name().to_ascii_lowercase())
            .unwrap_or_else(|| panic!("{name} names no module"));
        let dll = dll.strip_suffix(".dll").unwrap_or(&dll).to_string();
        let signature = method.signature(&[]);
        let returns = table.describe(&signature.return_type, 0);
        let params: Vec<MethodParam> = method.params().filter(|p| p.sequence() > 0).collect();
        let mut rendered = Vec::new();
        for (param, ty) in params.iter().zip(signature.types.iter()) {
            let mut ty = table.describe(ty, 0);
            if let Some(named) = overrides.get(param.name()) {
                table.merged_names(&index, name, named);
                ty = format!("enum:{named}");
            }
            let dir = match param.direction() {
                ParamDirection::Output => "out",
                ParamDirection::InputOutput => "inout",
                _ => "in",
            };
            let mut entry = format!(
                "{{\"name\": {}, \"type\": {}, \"dir\": \"{dir}\"",
                json_str(param.name()),
                json_str(&ty)
            );
            if param.is_optional() {
                entry.push_str(", \"optional\": true");
            }
            for attr in param.attributes() {
                let key = match attr.name() {
                    "MemorySizeAttribute" => "bytes_param",
                    "NativeArrayInfoAttribute" => "count_param",
                    _ => continue,
                };
                for (field, value) in attr.value() {
                    if field.ends_with("ParamIndex")
                        && let Some(index) = value_i64(&value)
                    {
                        write!(entry, ", \"{key}\": {index}").unwrap();
                    }
                }
            }
            entry.push('}');
            rendered.push(entry);
        }
        for unused in overrides.keys() {
            assert!(
                params.iter().any(|p| p.name() == unused),
                "{name} has no parameter {unused}"
            );
        }
        if !first {
            writeln!(out, ",").unwrap();
        }
        first = false;
        write!(
            out,
            "    {}: {{\"dll\": {}, \"returns\": {}, \"params\": [{}]}}",
            json_str(name),
            json_str(&dll),
            json_str(&returns),
            rendered.join(", ")
        )
        .unwrap();
    }
    writeln!(out, "\n  }},").unwrap();

    writeln!(out, "  \"names\": {{").unwrap();
    let names: Vec<String> = table
        .names
        .iter()
        .map(|(name, n)| {
            let values: Vec<String> = n
                .values
                .iter()
                .map(|(k, v)| format!("[{}, {v}]", json_str(k)))
                .collect();
            let size = n
                .size
                .map(|size| format!("\"size\": {size}, "))
                .unwrap_or_default();
            format!(
                "    {}: {{\"flags\": {}, {size}\"values\": [{}]}}",
                json_str(name),
                n.flags,
                values.join(", ")
            )
        })
        .collect();
    writeln!(out, "{}\n  }},", names.join(",\n")).unwrap();

    writeln!(out, "  \"structs\": {{").unwrap();
    let structs: Vec<String> = table
        .structs
        .iter()
        .filter(|(_, layouts)| layouts.iter().any(Option::is_some))
        .map(|(name, layouts)| {
            let layouts: Vec<String> = layouts
                .iter()
                .map(|layout| match layout {
                    None => "null".into(),
                    Some(layout) => {
                        let fields: Vec<String> = layout
                            .fields
                            .iter()
                            .map(|(field, ty, at)| {
                                format!(
                                    "{{\"name\": {}, \"type\": {}, \"at\": {at}}}",
                                    json_str(field),
                                    json_str(ty)
                                )
                            })
                            .collect();
                        format!(
                            "{{\"size\": {}, \"fields\": [{}]}}",
                            layout.size,
                            fields.join(", ")
                        )
                    }
                })
                .collect();
            format!("    {}: [{}]", json_str(name), layouts.join(", "))
        })
        .collect();
    writeln!(out, "{}\n  }}\n}}", structs.join(",\n")).unwrap();

    if !table.unsupported.is_empty() {
        eprintln!("note: types left opaque: {:?}", table.unsupported);
    }
    for (width, slot) in [(64, 0), (32, 1)] {
        let unlaid: Vec<&String> = table
            .structs
            .iter()
            .filter(|(_, layouts)| layouts[slot].is_none())
            .map(|(n, _)| n)
            .collect();
        if !unlaid.is_empty() {
            eprintln!("note: structures with no {width}-bit layout: {unlaid:?}");
        }
    }
    // Before anything is written: a table missing a listed function must not reach the file the
    // README redirects into.
    if !missing.is_empty() {
        eprintln!("error: not in the metadata: {missing:?}");
        std::process::exit(1);
    }
    print!("{out}");
}
