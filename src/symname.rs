//! Every symbol a name stands for, where DbgEng answers with one of them.
//!
//! Two symbols of a module can have one name. In the x64 `kernelbase.dll` of Windows 11 build
//! 26300, 247 exported functions share theirs with another function, and a lookup finds the other:
//! for `RegOpenKeyExW`, a stub that only returns an error. DbgEng looks a name up among a module's
//! private records first, which in a public PDB are the functions local to one source file. When
//! those that match are all at one address, that is its answer: it does not mention the public
//! symbol of that name, and does not call the name ambiguous. A *pattern* is looked up among both,
//! so a name is asked about here as the pattern its own symbols match.
//!
//! Not every name can be. [`SYNTAX`] says which are left out, and a C++ template's instance that
//! takes a class has a public symbol no lookup of the whole name finds. The measurements are in
//! `DONE.md` item 149.

use dbgscope::dbgeng::{DbgEngError, DebugEngine, SymbolKind, SymbolMatch};

use crate::structured::{OtherSymbols, WalkHalt, addr};
use crate::ttd_analysis::halt_of;

/// The characters a DbgEng pattern gives a meaning to. Text with one in it is a pattern already,
/// or an operator's name such as `operator+`, and is left to be read as it always was.
const SYNTAX: [char; 7] = ['*', '?', '[', ']', '#', '+', '\\'];

/// The most symbols of one name that are read: a C++ function has one for each overload.
const MAX_SYMBOLS: usize = 64;

/// `E_NOINTERFACE`, DbgEng's answer to a pattern whose module is not loaded.
const NO_SUCH_MODULE: u32 = 0x8000_4002;

/// What is said of a name's other symbols when the lookup for them did not finish.
pub(crate) const NOT_KNOWN: OtherSymbols = OtherSymbols {
    addresses: Vec::new(),
    complete: false,
};

/// The symbols of one name in one module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    /// The pattern that matches them. It also matches a name that differs only in case.
    pub(crate) pattern: String,
    /// Where they are, lowest first, an address several of them share once.
    pub(crate) addresses: Vec<u64>,
    /// Whether that is all of them, and not the first [`MAX_SYMBOLS`].
    pub(crate) complete: bool,
}

impl Named {
    /// Whether the name can stand for more than one address. It can where the list was cut, though
    /// all that was read is at one: a linker folds functions with identical code together, so many
    /// symbols can share an address and the next be somewhere else.
    pub(crate) fn may_be_several(&self) -> bool {
        self.addresses.len() > 1 || !self.complete
    }
}

/// Why it is not known which symbols a name has.
#[derive(Debug)]
pub(crate) enum Unknown {
    Stopped(WalkHalt),
    Failed(DbgEngError),
}

/// The symbols of `name`, given as `module!symbol`, or as `symbol` for the module the debugger
/// finds it in. `at` is where the caller has already seen `name` resolve to, if it has.
///
/// `None` when it names none: it is an address, an expression or a pattern, or no loaded module
/// has it.
pub(crate) fn symbols_of(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    name: &str,
    at: Option<u64>,
) -> Result<Option<Named>, Unknown> {
    let Some((module, symbol)) = parts(name) else {
        return Ok(None);
    };
    let Some(symbol_pattern) = as_pattern(symbol) else {
        return Ok(None);
    };
    let module = match module {
        Some(module) => module.to_string(),
        None => match module_of(e, budget, symbol, at)? {
            Some(module) => module,
            None => return Ok(None),
        },
    };
    let pattern = format!("{module}!{symbol_pattern}");
    let budget_ms = budget().ok_or(Unknown::Stopped(WalkHalt::Deadline))?;
    let read = match e.symbol_matches_bounded(&pattern, MAX_SYMBOLS, budget_ms) {
        Ok(read) => read,
        Err(error) if no_such_module(&error) => return Ok(None),
        Err(error) => return Err(Unknown::Failed(error)),
    };
    if let Some(why) = read.cut_short {
        return Err(Unknown::Stopped(halt_of(why)));
    }
    let Some(found) = read.value else {
        return Ok(None);
    };
    let addresses = addresses_of(symbol, &found.matches);
    Ok((!addresses.is_empty()).then_some(Named {
        pattern,
        addresses,
        complete: !found.truncated,
    }))
}

/// Where the symbols of the name in `location` are, besides the one the debugger took.
///
/// `address` is where the debugger resolved the location to, or `None` when it did not, and so took
/// none of them. `None` when there is nothing to add: the location is no name, or its name has no
/// other symbol.
pub(crate) fn others_at(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    location: &str,
    address: Option<u64>,
) -> Result<Option<OtherSymbols>, Unknown> {
    let (name, offset) = name_and_offset(location);
    let named = symbols_of(e, budget, name, address)?;
    Ok(named.and_then(|named| others(&named, address.map(|at| at.wrapping_sub(offset)))))
}

/// A plain name's module, if it gives one, and its symbol. `None` for any other text.
///
/// Without a module, only an identifier is a name, and not one the debugger reads as a number:
/// ``fffff803`3e254750`` begins as a name does.
fn parts(text: &str) -> Option<(Option<&str>, &str)> {
    if text.contains(SYNTAX) {
        return None;
    }
    if let Some((module, symbol)) = text.split_once('!') {
        return (!module.is_empty()).then_some((Some(module), symbol));
    }
    let identifier = text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text.contains(|c: char| !c.is_ascii_hexdigit() && c != '`');
    identifier.then_some((None, text))
}

/// `symbol` as a pattern for that name alone: its first letter in brackets. `None` when it has
/// none.
///
/// The first letter and no later one, because the text before a bracket is tried as a symbol of
/// its own: `probe!pre[w]` was answered with the calls to `probe!pre`.
fn as_pattern(symbol: &str) -> Option<String> {
    let first = symbol.find(|c: char| c.is_ascii_alphanumeric() || c == '_')?;
    let (before, rest) = symbol.split_at(first);
    let (letter, after) = rest.split_at(1);
    Some(format!("{before}[{letter}]{after}"))
}

/// The module the debugger finds an unqualified `symbol` in, or the one `at` lies in where the
/// caller has already seen it resolve.
///
/// A name is found only in a module whose symbols are loaded. Where those of the one `at` lies in
/// are not, the text was an expression, such as `poi(@rsp)`, and they are left alone: reading them
/// may be a download.
fn module_of(
    e: &DebugEngine,
    budget: &dyn Fn() -> Option<u32>,
    symbol: &str,
    at: Option<u64>,
) -> Result<Option<String>, Unknown> {
    let at = match at {
        Some(at) => at,
        None => {
            let budget_ms = budget().ok_or(Unknown::Stopped(WalkHalt::Deadline))?;
            // `E_FAIL` for a name no module has, and for anything else that goes wrong. There is
            // nothing to look up then, and the caller's own use of the name says so.
            let Ok(read) = e.symbol_offset_bounded(symbol, budget_ms) else {
                return Ok(None);
            };
            if let Some(why) = read.cut_short {
                return Err(Unknown::Stopped(halt_of(why)));
            }
            match read.value {
                Some(found) => found.offset,
                None => return Ok(None),
            }
        }
    };
    let module = e.module_at(at).map_err(Unknown::Failed)?;
    Ok(module
        .filter(|module| module.symbols != SymbolKind::Deferred)
        .map(|module| module.name))
}

fn no_such_module(error: &DbgEngError) -> bool {
    matches!(error, DbgEngError::Context { source, .. } if source.code().0 as u32 == NO_SUCH_MODULE)
}

/// Where the rows of `matches` named `symbol` are, lowest first and each address once.
///
/// A pattern does not tell upper case from lower, and a name does when the module has both:
/// `casefn` and `CaseFn` each find their own function, and `CASEFN` finds the two. So the rows
/// spelled as asked are the answer where there are any, and every row where there are none.
fn addresses_of(symbol: &str, matches: &[SymbolMatch]) -> Vec<u64> {
    let spelled = |row: &&SymbolMatch| {
        let name = row
            .name
            .split_once('!')
            .map_or(&*row.name, |(_, name)| name);
        name == symbol
    };
    let mut addresses: Vec<u64> = matches
        .iter()
        .filter(spelled)
        .map(|row| row.offset)
        .collect();
    if addresses.is_empty() {
        addresses = matches.iter().map(|row| row.offset).collect();
    }
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// `module!symbol+0x10` as the name in it and the offset added to that. Anything else is all name.
fn name_and_offset(location: &str) -> (&str, u64) {
    let location = location.trim();
    location
        .rsplit_once('+')
        .and_then(|(name, offset)| {
            let digits = offset.trim().trim_start_matches("0x");
            let offset = u64::from_str_radix(digits, 16).ok()?;
            Some((name.trim_end(), offset))
        })
        .unwrap_or((location, 0))
}

/// Every address of `named` but `on`, the one the debugger took, or `None` when that is none.
fn others(named: &Named, on: Option<u64>) -> Option<OtherSymbols> {
    // A register, or a number, that a symbol elsewhere is also called: the location is not that
    // name. With the list cut, the one it is on may be past the end of it.
    if let Some(on) = on
        && named.complete
        && !named.addresses.contains(&on)
    {
        return None;
    }
    let addresses: Vec<String> = named
        .addresses
        .iter()
        .filter(|address| Some(**address) != on)
        .map(|address| addr(*address))
        .collect();
    (!addresses.is_empty() || !named.complete).then_some(OtherSymbols {
        addresses,
        complete: named.complete,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, offset: u64) -> SymbolMatch {
        SymbolMatch {
            name: name.to_string(),
            offset,
        }
    }

    fn named(addresses: &[u64], complete: bool) -> Named {
        Named {
            pattern: "m![f]n".into(),
            addresses: addresses.to_vec(),
            complete,
        }
    }

    fn pattern(text: &str) -> Option<String> {
        parts(text).and_then(|(_, symbol)| as_pattern(symbol))
    }

    /// 82 symbols of one name, the first 81 folded to one address and the last one called, had
    /// `ttd_calls` answer that the name was never called.
    #[test]
    fn a_list_that_was_cut_does_not_show_that_a_name_has_one_address() {
        assert!(!named(&[0x1000], true).may_be_several());
        assert!(named(&[0x1000, 0x2000], true).may_be_several());
        assert!(named(&[0x1000], false).may_be_several());
    }

    /// The first letter, wherever it is, and never a later one: what stands before the bracket is
    /// tried as a symbol of its own.
    #[test]
    fn a_name_becomes_a_pattern_by_its_first_letter() {
        for (name, expected) in [
            ("kernelbase!RegOpenKeyExW", "[R]egOpenKeyExW"),
            ("probe!prew", "[p]rew"),
            ("probe!_start", "[_]start"),
            ("exp!exp_Fn9", "[e]xp_Fn9"),
            ("probe!probe::S::~S", "[p]robe::S::~S"),
            (
                "probe!`anonymous namespace'::anon",
                "`[a]nonymous namespace'::anon",
            ),
            ("probe!<lambda_1>::operator()", "<[l]ambda_1>::operator()"),
            ("inlined!operator \"\" _km", "[o]perator \"\" _km"),
            ("RegOpenKeyExW", "[R]egOpenKeyExW"),
        ] {
            assert_eq!(pattern(name).as_deref(), Some(expected), "{name}");
        }
    }

    /// A caller's own pattern keeps its meaning, in the module's name as in the function's, and an
    /// operator's name is not taken for a pattern of it.
    #[test]
    fn text_with_a_patterns_syntax_is_left_as_it_is() {
        for text in [
            "ntdll!Nt*",
            "*!WriteFile",
            "ntdll!NtClos?",
            "kernelbase![R]egOpenKeyExW",
            "probe!fo#",
            "probe!operator+",
            "probe!operator[]",
            "probe!operator\\*",
            "kernelbase!RegOpenKeyExW+0x10",
            // Nothing to put in brackets.
            "probe!",
            "probe!()",
        ] {
            assert_eq!(pattern(text), None, "{text}");
        }
    }

    /// The measured cases: the exported function beside the stub, a name with two rows at one
    /// address, and two names that differ in case alone, asked for by each spelling and by neither.
    #[test]
    fn a_names_addresses_are_its_own_and_each_once() {
        let two = [
            row("KERNELBASE!RegOpenKeyExW", 0x7ff9_f65e_4420),
            row("KERNELBASE!RegOpenKeyExW", 0x7ff9_f64e_a6d0),
        ];
        let both = vec![0x7ff9_f64e_a6d0, 0x7ff9_f65e_4420];
        assert_eq!(addresses_of("RegOpenKeyExW", &two), both);
        assert_eq!(addresses_of("regopenkeyexw", &two), both);

        let folded = [
            row("k!SetEntriesInAclW", 0x4590),
            row("k!SetEntriesInAclW", 0x4590),
        ];
        assert_eq!(addresses_of("SetEntriesInAclW", &folded), vec![0x4590]);

        let cased = [row("casey!casefn", 0x1000), row("casey!CaseFn", 0x1020)];
        assert_eq!(addresses_of("casefn", &cased), vec![0x1000]);
        assert_eq!(addresses_of("CaseFn", &cased), vec![0x1020]);
        assert_eq!(addresses_of("CASEFN", &cased), vec![0x1000, 0x1020]);

        assert_eq!(addresses_of("nosuch", &[]), Vec::<u64>::new());
    }

    /// Which text is a name, and in which module. The rest would be a search for nothing.
    #[test]
    fn an_address_or_an_expression_is_not_looked_for_as_a_name() {
        for (text, expected) in [
            ("ntdll!NtClose", (Some("ntdll"), "NtClose")),
            // Only the first `!` ends a module's name.
            ("probe!operator!=", (Some("probe"), "operator!=")),
            ("RegOpenKeyExW", (None, "RegOpenKeyExW")),
            ("_start", (None, "_start")),
            (
                "analysis_fixture::decode",
                (None, "analysis_fixture::decode"),
            ),
        ] {
            assert_eq!(parts(text), Some(expected), "{text}");
        }
        for text in [
            "fffff803`3e254750",
            "0x7ff6ebe22550",
            "7ff6ebe22550",
            "add",
            "@rip",
            "@$exentry",
            "!NtClose",
            "",
        ] {
            assert_eq!(parts(text), None, "{text}");
        }
    }

    #[test]
    fn a_location_is_a_name_and_the_offset_added_to_it() {
        assert_eq!(name_and_offset("nt!NtCreateFile"), ("nt!NtCreateFile", 0));
        assert_eq!(name_and_offset("nt!Foo+0x10"), ("nt!Foo", 0x10));
        assert_eq!(name_and_offset(" nt!Foo + 1c "), ("nt!Foo", 0x1c));
        // No number follows: an operator's name, and a sum of two symbols.
        assert_eq!(name_and_offset("p!operator+"), ("p!operator+", 0));
        assert_eq!(name_and_offset("nt!Foo+nt!Bar"), ("nt!Foo+nt!Bar", 0));
    }

    /// What the caller of a breakpoint or a run is told of, and when that is nothing.
    #[test]
    fn every_symbol_of_a_name_is_told_of_but_the_one_taken() {
        let told = |on: Option<u64>, named: &Named| {
            others(named, on).map(|others| (others.addresses, others.complete))
        };
        let two = named(&[0x1000, 0x2000], true);
        assert_eq!(told(Some(0x2000), &two), Some((vec![addr(0x1000)], true)));
        // Not resolved, so neither was taken.
        assert_eq!(
            told(None, &two),
            Some((vec![addr(0x1000), addr(0x2000)], true))
        );
        // One symbol, and it was taken.
        assert_eq!(told(Some(0x1000), &named(&[0x1000], true)), None);
        // One symbol, and the debugger did not resolve the name to it.
        assert_eq!(
            told(None, &named(&[0x1000], true)),
            Some((vec![addr(0x1000)], true))
        );
        // `rip`, in a module that has a symbol called `rip` somewhere else.
        assert_eq!(told(Some(0x5000), &two), None);
        // A cut list says so, and the one that was taken may be past its end.
        assert_eq!(
            told(Some(0x5000), &named(&[0x1000, 0x2000], false)),
            Some((vec![addr(0x1000), addr(0x2000)], false))
        );
    }
}
