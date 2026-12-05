//! Which driver framework a driver was written against, recognised from facts the driver tools
//! already read.
//!
//! # Why this exists
//!
//! The driver tools that read `_DRIVER_OBJECT::MajorFunction` -- `driver_object` and
//! `driver_surface` -- expect its entries to name routines **in the driver whose object it is**, and
//! the two that are *handed* one of those entries as an address -- `ioctl_map` and
//! `reachable_from_dispatch` -- inherit the expectation from whoever read the table. (The other
//! driver tools do not come near it: `device_security` and `device_object` read a device,
//! `driver_hazards` an image, `decode_ioctl` one code.) For a WDM driver the entries are the
//! driver's. For an ordinary KMDF client they name the *framework* (a client opting out of dispatch
//! override keeps its own table), and nothing in the answer said so -- so `driver_surface` reported
//! a driver dispatching nothing of its own, `ioctl_map` started from code that is not the driver's
//! and found no control codes, and both readings were true about the table and about nothing a
//! caller had asked.
//!
//! This answers that recognition question first, then -- only for an exact `Wdf01000.sys` identity
//! whose internal layout was measured -- reads the registered callback candidates held in each
//! device's file-object and queue state. Those registrations are evidence, not a route table: a
//! class extension may own a callback, a manual queue may be consumed from unregistered code, and
//! nothing here claims which routine a particular request will reach.
//!
//! # The two tells, and why both
//!
//! They are available in different places and neither subsumes the other.
//!
//! * **The bind import.** A KMDF client imports `WdfVersionBind` from `WdfLdr.sys`. This is a fact
//!   about the **image**, so it answers with no driver object, no debuggee and no live kernel --
//!   which is the mode `driver_hazards` and `ioctl_map` run in.
//! * **The dispatch table's image.** Every `MajorFunction` entry read is in the framework's own
//!   image. This is a fact about the **driver object**, so it answers only where one was read --
//!   and it is the one a caller staring at 28 identical pointers actually needs.
//!
//! **The second does not follow from the first**, which is the measured reason they are two: a KMDF
//! client that asks the framework not to take its table over keeps one of its own, so a tool that
//! inferred the table's contents from the import would be wrong in the direction that matters.
//!
//! Measured on this bench (`Wdf01000.sys 1.35.26100.3323`, opened as a PE image target with its
//! public PDB) rather than recalled from the WDF headers, which is the whole of why it is written
//! out here:
//!
//! * the fill is `FxDriver::Initialize+0x200`, writing `[r9+r8]` from `r8 = 0x70` --
//!   `MajorFunction` on x64 -- with `cl` running `0` through `0x1B` inclusive, 28 entries, each
//!   `Wdf01000!FxDevice::Dispatch` or `FxDevice::DispatchWithLock` as
//!   `FxDevice::_RequiresRemLock(major, 0)` decides. **Per major function, not per device**, which
//!   is what the call in the loop body says;
//! * it is reached only by falling through `+0x1b8`'s `test cl,2` / `jne`, where `ecx` was loaded
//!   from `[rsi+0x18]` and `rsi` is the `_WDF_DRIVER_CONFIG *` this function's third argument;
//! * `dt Wdf01000!_WDF_DRIVER_CONFIG` puts `DriverInitFlags` at `+0x18` as a `Uint4B`, and the
//!   PDB's own `_WDF_DRIVER_INIT_FLAGS` gives `WdfDriverInitNoDispatchOverride = 2`.
//!
//! So that flag is the bit, read from the image that tests it rather than from a header.
//!
//! # Where a client's control codes are, which is **not** one place
//!
//! The notes below name `EvtIoDeviceControl` as the usual destination and not the required one, and
//! that correction is measured here rather than taken from the documentation link review cited.
//! `dt Wdf01000!_WDF_IO_QUEUE_CONFIG` on this bench's framework holds **eight** callback slots --
//! `EvtIoDefault` at `+0x10`, then `EvtIoRead`, `EvtIoWrite`, `EvtIoDeviceControl` at `+0x28`,
//! `EvtIoInternalDeviceControl` at `+0x30`, `EvtIoStop`, `EvtIoResume`, `EvtIoCanceledOnQueue` -- so
//! a device-control request reaches `EvtIoDefault` in a queue that configures no specific handler,
//! and an internal one reaches its own slot.
//!
//! A request can also reach the driver before any queue does. Registrations exported by this build,
//! as **names to look for** rather than a model of what each does:
//! `WdfDeviceInitSetIoInCallerContextCallback` and its class-extension twin (the framework invokes it
//! inside its own dispatch -- `FxPkgIo::DispatchStep1` and `DispatchStep2` reach
//! `GetIoInCallerContextCallback` then `FxIoInCallerContext::Invoke`),
//! `WdfDeviceInitAssignWdmIrpPreprocessCallback`, and
//! `WdfDeviceConfigureWdmIrpDispatchCallback`. What any of them *does* with a request -- complete it,
//! pend it, hand it to a queue through `WdfDeviceWdmDispatchPreprocessedIrp` or
//! `WdfDeviceWdmDispatchIrpToIoQueue`, or something else -- is the driver's choice, not a claim the
//! registered-candidate decoder added when `FOLLOWUPS.md` item 108 closed.
//!
//! **And the answer is not even necessarily in a callback.** `_WDF_IO_QUEUE_DISPATCH_TYPE` on this
//! build is `Invalid`, `Sequential`, `Parallel`, `Manual`, `Max`: a driver whose queue is **manual**
//! takes requests out of it with `WdfIoQueueRetrieveNextRequest` whenever it likes -- a worker thread,
//! a timer -- so the control-code comparison need be in no registered callback at all. Which is why
//! the notes this file builds assert nothing about where a client's comparison is, only that this
//! build cannot say.
//!
//! **That is the deliberate end of a run of five review findings, and the shape of this section is
//! the remedy rather than its wording.** Each round corrected a claim here and the correction was the
//! next round's finding: a closed list missing the WDM hooks, a closed list missing the
//! in-caller-context callback, then that callback called *the* `METHOD_NEITHER` route -- inferred from
//! two unsafe-buffer helpers requiring caller context, which says nothing about a driver reading
//! `Type3InputBuffer` straight off the IRP in a preprocess callback, having made no WDF request --
//! then "none of these replaces the queue" written as a headline above its own qualifier, and finally
//! "compared in a callback the framework holds", which manual queues falsify outright. Every one was
//! me characterising a framework this crate does not own, from partial evidence, in prose no code here
//! depends on. So the characterisation is gone: what stays is what was *measured on this build* -- the
//! queue slots, the dispatch types, the registration names, the call path -- as names to look for, and
//! the taxonomy belongs to WDF's own documentation. The decoder below consequently reports the slots
//! it actually reads and no route taxonomy on top of them.
//! Naming one slot as *the* place was the overclaim the rest of this file's history is about, in the
//! one sentence that looked like architecture rather than evidence -- and it is the one that would
//! send a reader to the wrong callback.
//!
//! # Engine-free
//!
//! Like [`crate::surface`], [`crate::device`] and [`crate::hazards`], nothing here takes a
//! `DebugEngine`: recognition takes an import table or module name, and callback recovery takes a
//! primitive image identity, device addresses, a memory-read closure and a stop poll. The worker
//! supplies those from its engine thread.

use dbgscope::pe;

/// A driver framework this build recognises.
///
/// KMDF and UMDF are different target families. Recognising the UMDF runtime labels code in that
/// user-mode framework; it does not license the KMDF per-device layout decoder below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Framework {
    /// Kernel-Mode Driver Framework: the client binds to `Wdf01000.sys`, which can own the
    /// dispatch table and call the driver's own code as callbacks.
    Kmdf,
    /// User-Mode Driver Framework 2: `WUDFx02000.dll` in a driver-host process.
    Umdf,
}

/// The import that says a driver bound to KMDF: **this name, from this library, and both.**
///
/// Neither half is sufficient and they fail in opposite directions, which is why the first version
/// of this took one of them and was wrong.
///
/// * **The library alone** reports the framework as its own client: `Wdf01000.sys` imports
///   `WdfRegisterLibrary` and `WdfLdrDiagnosticsValueByNameAsULONG` from `WdfLdr.sys` and neither
///   bind routine -- measured on this bench, and the one image a reader of this field is most likely
///   to be pointing a tool at.
/// * **The name alone** reports an image that imports something *called* `WdfVersionBind` from any
///   library at all, which an untrusted driver can arrange and which is not the evidence
///   [`crate::structured::FrameworkTell::BindImport`] says it carries.
///
/// Both are compared case-insensitively, because the case is the image's own: every one of the 132
/// KMDF clients in `System32\drivers` on this bench spells the library `WDFLDR.SYS`, which is the
/// only spelling observed and not a constant to rely on.
const KMDF_BIND: &str = "WdfVersionBind";
/// See [`KMDF_BIND`]: the library the bind routines have to come from.
const KMDF_BIND_LIBRARY: &str = "WdfLdr.sys";

/// The class-extension form, which a client importing [`KMDF_BIND`] also imports.
///
/// Listed because it is the same statement and costs one comparison, **not** because a client
/// carrying it alone was observed: across the 445 driver images in `System32\drivers` on this
/// bench, 132 import `WdfVersionBind` and none imports `WdfVersionBindClass` without it.
const KMDF_BIND_CLASS: &str = "WdfVersionBindClass";

/// The framework's own image, as the module inventory names it.
///
/// **A name, and a name is not an identity** -- the rule this repo states for anything it keys on.
/// Nothing is keyed on it: it decides whether an answer carries a *qualification*, and the
/// qualification names the module it matched so a reader can check it. A second image called
/// `Wdf01000` would be qualified as the framework and a reader would see which module that was.
///
/// **This repo already names this image once, and the two lists are deliberately not one.**
/// `triage::PASS_THROUGH_IMAGES` holds `wdf01000` beside `wdfldr`, `verifier` and `vrfcore`, and it
/// answers a different question: *is this frame on the stack on somebody else's behalf*, for picking
/// a bug check's culprit. `wdfldr` belongs there and must not be here -- it is the loader that binds
/// a client to the framework and owns no dispatch table, so qualifying an answer about it as "the
/// framework that owns this driver's dispatch" would be false. Merging the lists would make one of
/// the two questions wrong, so they cross-reference instead.
const KMDF_IMAGE: &str = "Wdf01000";
const UMDF_IMAGE: &str = "WUDFx02000";

impl Framework {
    /// The `snake_case` a structured result carries.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Kmdf => "kmdf",
            Self::Umdf => "umdf",
        }
    }

    /// What the framework means for the answer it is attached to, **assembled from the tells that
    /// fired** rather than chosen from fixed sentences.
    ///
    /// This was two fixed sentences picked by a `Subject`, and review on
    /// [#437](https://github.com/glslang/windbg-mcp/pull/437) found the shape wrong rather than the
    /// wording: the client sentence said the framework *"installs its own dispatcher in every
    /// `MajorFunction` slot"*, which only [`crate::structured::FrameworkTell::DispatchTable`]
    /// establishes. On the import tell alone -- which is every `driver_hazards` answer, since that
    /// end never reads a driver object -- it was a claim about a table nothing had read, and in a
    /// `driver_surface` answer carrying `bind_import` *without* `dispatch_table` it contradicted the
    /// answer it sat in, that tell having been tried and failed.
    ///
    /// Assembling it from what was read is what makes the half-version unexpressible: there is no way
    /// to say anything about the table without a [`Table`] value saying it was read.
    ///
    /// **The input is [`Table`] rather than the tells, which is review round 5's correction.** The
    /// tells have two states where the answer has three, so the import-only sentence -- "nothing here
    /// read this driver's `MajorFunction` entries ... read the table" -- was being served by
    /// `driver_surface` *after* it had read the table and printed it, because the tell list for that
    /// case and for `driver_hazards`' is the same list. [`Table::NotEstablished`] is the state that
    /// had nowhere to go.
    fn note(self, table: Table) -> String {
        if matches!(self, Self::Umdf) {
            return "this routine is in `WUDFx02000.dll`, the user-mode driver framework. It is a \
                    distinct target family from KMDF; recognising it does not apply the \
                    `Wdf01000.sys` per-device callback layout."
                .to_string();
        }
        // **The base says only what *binding* establishes, which is that this driver is a client of a
        // framework that can take a dispatch table over -- never that it took this one.** Every
        // consequence of that having happened is in the clause below, because reading the table is
        // what licenses it. The base carried them for three rounds and each round found one:
        // "installs its own dispatcher in every slot", and then "calls the driver's code as callbacks
        // rather than through dispatch routines of its own -- control codes are compared in an
        // `EvtIoDeviceControl`", which contradicted the clause under it and sent a reader *away* from
        // an override client's real IOCTL handler. Keeping consequences out of the base is what ends
        // that rather than wording them more carefully.
        let mut note = "this is a KMDF driver: it binds to `Wdf01000.sys`, the framework that can \
                        take a client's dispatch table over and call its code as callbacks instead."
            .to_string();
        // **What this answer read about the table, and only that.** Each clause is a statement about
        // its own answer's evidence, so none can outrun it -- and each tells the reader where to go
        // next *within what was read*, since a reader sent nowhere and a reader sent somewhere
        // unverified were rounds 3 and 4.
        note.push_str(match table {
            Table::Frameworks(_) => {
                " Every `MajorFunction` entry read here is in the framework's image, so a dispatch \
                 entry is the framework's code rather than this driver's and holds no IOCTL compare \
                 chain. Where this driver's own control-code comparison is, this build cannot say."
            }
            Table::NotEstablished => {
                " This driver's `MajorFunction` entries **were** read and are in this answer, and \
                 they were not established as wholly the framework's -- an entry in another image, \
                 or one that could not be attributed -- so part of its dispatch may be its own. Read \
                 the table below rather than assuming either; a client passing \
                 `WdfDriverInitNoDispatchOverride` keeps a dispatch table of its own."
            }
            Table::Unread => {
                " Nothing in this answer read this driver's `MajorFunction` entries, so whether the \
                 framework took its dispatch table over is not something it says -- a client passing \
                 `WdfDriverInitNoDispatchOverride` keeps one of its own. Read the table to find out \
                 which this is."
            }
        });
        note.push_str(
            " UMDF (`WUDFx02000.dll`, user mode) is a different recognised framework family and \
             is never read with this KMDF layout.",
        );
        note
    }

    /// The framework as a **clause** inside somebody else's sentence, for a dispatch table that was
    /// read and found to be the framework's **whole**.
    ///
    /// A second spelling for the same fact, which the repo already does once
    /// (`structured::SurveySection::in_prose`) and for the same reason: a note that reads "outside
    /// its own image -- `<this>`" wants a clause, a structured field wants a standalone paragraph,
    /// and keeping both here is what stops a correction landing in one of them.
    ///
    /// **Only where the whole table was read as the framework's**, which is the condition review
    /// added: this clause claims the driver dispatches its whole table through the framework and
    /// points at a `framework` field, and on one forwarded entry alone both are wrong -- the field
    /// may not be there at all. [`Self::one_entry_clause`] is that case.
    pub(crate) fn table_clause(self) -> &'static str {
        match self {
            Self::Kmdf => {
                "the KMDF framework image `Wdf01000.sys` this driver dispatches its whole table \
                 through -- the `framework` field says what that means for this answer"
            }
            Self::Umdf => {
                "the UMDF runtime `WUDFx02000.dll` -- a user-mode framework image, not a KMDF \
                 dispatch table"
            }
        }
    }

    /// The same clause for a table where **this entry** is the framework's and the table as a whole
    /// was not read as one.
    ///
    /// The case a WDM filter forwarding one major function into a KMDF driver below it produces, and
    /// the one [`Self::table_clause`] must not be used for.
    ///
    /// **It says the table was not *read* as the framework's, not that it is not**, which is the same
    /// correction as the round that produced this clause, one level down. `dispatch_framework`
    /// refuses a table for two reasons -- an entry in another image, and an entry in **no** image it
    /// could name -- and only the first licenses "another entry is not the framework's". An
    /// unattributed entry may well be.
    pub(crate) fn one_entry_clause(self) -> &'static str {
        match self {
            Self::Kmdf => {
                "the KMDF framework image `Wdf01000.sys` -- this entry dispatches into it, while \
                 this driver's table as a whole was not read as the framework's, so nothing here \
                 says that it is"
            }
            Self::Umdf => {
                "the UMDF runtime `WUDFx02000.dll` -- user-mode framework code rather than a \
                 KMDF entry in this driver's table"
            }
        }
    }
}

/// Whether an image is a **client** of a framework, from its import table.
///
/// **Absence is not a negative and is never reported as one.** A caller adds a qualification when
/// this answers `Some` and adds nothing when it answers `None`, so there is no "this is not a
/// framework driver" claim anywhere to be wrong: an image whose import names could not be read at
/// all -- `dbgscope`'s `ImportTable::unnamed_libraries`, a bound import table whose names live
/// only in the IAT -- answers `None` here and is reported as a driver nothing said anything about.
/// (No driver image on this bench is bound: 444 of 445 carry an import directory and every one of
/// them has a lookup table.)
pub(crate) fn client_of(imports: &[pe::Import]) -> Option<Framework> {
    imports
        .iter()
        .any(|import| {
            import.library.eq_ignore_ascii_case(KMDF_BIND_LIBRARY)
                && match &import.name {
                    pe::ImportName::Named(name) => {
                        name.eq_ignore_ascii_case(KMDF_BIND)
                            || name.eq_ignore_ascii_case(KMDF_BIND_CLASS)
                    }
                    pe::ImportName::Ordinal(_) => false,
                }
        })
        .then_some(Framework::Kmdf)
}

/// What an answer established about a driver's `MajorFunction` table.
///
/// **Three states, because the answer has three and the tells have two.** A report carrying
/// `bind_import` alone is `driver_hazards`, which read no table, *or* `driver_surface` having read
/// one and not recognised it as wholly the framework's -- and until review round 5 those two were
/// served the same sentence, so a survey that had printed the table directly below was told nothing
/// had read it and instructed to go and read it. The tells stay as they are, being evidence *for the
/// framework*; this is evidence about the **table**, which is a different axis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Table {
    /// Nothing in this answer read it.
    Unread,
    /// Read, and every entry is in the framework's image, named here.
    Frameworks(String),
    /// Read, and **not** established as wholly the framework's: an entry in another image, or one
    /// this answer could not attribute. The two are not told apart, because
    /// `surface::dispatch_framework` cannot and a fourth state would be the same overclaim one
    /// level down.
    NotEstablished,
}

/// The structured answer about a **driver** that binds to a framework.
///
/// Three tools report one and the wording is the whole of what step 1 of `FOLLOWUPS.md` item 108
/// buys, so it is built here rather than at each of them: a helper the callers route through, with
/// nothing left for a caller to word differently.
///
/// **Both the note and the tells are derived from the same two inputs**, so a caller cannot hand in
/// a sentence its evidence does not support, nor a tell list the sentence disagrees with. Review
/// found both halves of that: the note was two fixed sentences picked by a subject argument, and
/// then a note built for one tool was cloned into another whose evidence differed.
pub(crate) fn client_report(
    framework: Framework,
    bind_import: bool,
    table: Table,
) -> crate::structured::DriverFramework {
    use crate::structured::FrameworkTell as Tell;
    debug_assert!(
        bind_import || matches!(table, Table::Frameworks(_)),
        "a framework is reported because something said so, and these are what can say so"
    );
    let mut tells = Vec::new();
    if bind_import {
        tells.push(Tell::BindImport);
    }
    if matches!(table, Table::Frameworks(_)) {
        tells.push(Tell::DispatchTable);
    }
    crate::structured::DriverFramework {
        note: framework.note(table.clone()),
        framework: framework.name().to_string(),
        tells,
        dispatch_image: match table {
            Table::Frameworks(image) => Some(image),
            _ => None,
        },
    }
}

/// The structured answer about **code inside the framework's own image**.
///
/// Its own constructor rather than a variant of [`client_report`], because the two subjects must
/// never be mixed and a shared one made that a list a caller could get wrong: this is about an
/// *address*, nothing here has read a driver object, and the sentence is not a clause of the
/// others. A `debug_assert` kept them apart for one round; two functions make it unexpressible.
pub(crate) fn code_report(framework: Framework) -> crate::structured::DriverFramework {
    let note = match framework {
        Framework::Kmdf => {
            "this routine is in `Wdf01000.sys`, the KMDF framework, rather than in a driver that \
             binds to it -- so this answers about code every KMDF driver on the target shares, and \
             about none of them in particular. Where a client driver's own control-code comparison \
             is, this build cannot say."
        }
        Framework::Umdf => {
            "this routine is in `WUDFx02000.dll`, the UMDF runtime, rather than in one user-mode \
             driver. UMDF is a distinct framework family and no KMDF per-device layout is applied."
        }
    };
    crate::structured::DriverFramework {
        note: note.to_string(),
        framework: framework.name().to_string(),
        tells: vec![crate::structured::FrameworkTell::FrameworkImage],
        dispatch_image: None,
    }
}

/// Whether a module **is** a framework's own image, by the name the inventory gave it.
///
/// Compared case-insensitively against the inventory stem or that framework's own file extension.
/// The extension is part of the identity: KMDF is `Wdf01000.sys`, and UMDF is
/// `WUDFx02000.dll`. Accepting either extension for either stem would let a bogus inventory row
/// take part in exact-runtime selection.
pub(crate) fn image_is(module: &str) -> Option<Framework> {
    let name = module.rsplit(['\\', '/']).next().unwrap_or(module);
    if framework_filename_is(name, KMDF_IMAGE, ".sys") {
        Some(Framework::Kmdf)
    } else if framework_filename_is(name, UMDF_IMAGE, ".dll") {
        Some(Framework::Umdf)
    } else {
        None
    }
}

fn framework_filename_is(name: &str, stem: &str, extension: &str) -> bool {
    if name.eq_ignore_ascii_case(stem) {
        return true;
    }
    // **Indexed through `get`, not `[]`.** A module name is the target's own string, so the stem
    // boundary can land inside a multi-byte character. Such a name is not a framework image; it
    // must not panic the worker while establishing that.
    name.get(..stem.len())
        .zip(name.get(stem.len()..))
        .is_some_and(|(base, suffix)| {
            base.eq_ignore_ascii_case(stem) && suffix.eq_ignore_ascii_case(extension)
        })
}

/// The PE identity used to select a measured KMDF layout.
///
/// A file name and an OS build are deliberately absent. `Wdf01000.sys` has its own servicing
/// version, and `/Brepro` images use the timestamp field as a reproducible-build hash; the whole
/// tuple is the exact image measured below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ImageBuild {
    pub(crate) machine: u32,
    pub(crate) timestamp: u32,
    pub(crate) size: u32,
    pub(crate) checksum: u32,
}

/// A callback method before the worker attributes it to a module+RVA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawCallback {
    pub(crate) role: crate::structured::FrameworkCallbackRole,
    pub(crate) address: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawFileObjectCallbacks {
    pub(crate) address: u64,
    pub(crate) callbacks: Vec<RawCallback>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawQueueCallbacks {
    pub(crate) address: u64,
    pub(crate) dispatch: u32,
    pub(crate) callbacks: Vec<RawCallback>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawDeviceCallbacks {
    pub(crate) device: u64,
    pub(crate) framework_device: Option<u64>,
    pub(crate) callbacks: Vec<RawCallback>,
    pub(crate) file_objects: Vec<RawFileObjectCallbacks>,
    pub(crate) queues: Vec<RawQueueCallbacks>,
    pub(crate) issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawCallbackSurvey {
    pub(crate) version: &'static str,
    pub(crate) devices: Vec<RawDeviceCallbacks>,
    pub(crate) cap_hit: bool,
    pub(crate) stopped: Option<crate::walk::Halt>,
}

/// An image which did identify as KMDF, but whose internal layout was not measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnsupportedLayout(pub(crate) ImageBuild);

impl std::fmt::Display for UnsupportedLayout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Wdf01000.sys identity machine={:#06x}, timestamp={:#010x}, size={:#x}, \
             checksum={:#010x} has no measured callback layout",
            self.0.machine, self.0.timestamp, self.0.size, self.0.checksum
        )
    }
}

/// The one callback layout accepted by this build.
///
/// Measured live on 2026-12-05 against ARM64 `Wdf01000.sys 1.35.26100.3323`: PE timestamp
/// `0x13a4411b`, size `0xd7000`, checksum `0x000dd168`, PDB
/// `BE2182AEE4BF10214FB829CC4DA0FBDF1`. The capture in
/// `tools/capture_wdf_callbacks.ps1` established the WDM-device mapping, both package list heads,
/// the queue node offset and every method slot below. `vdrvroot.sys` supplied an in-client
/// `io_device_control` control and USBXHCI supplied a class-extension-owned one.
#[derive(Debug, Clone, Copy)]
struct KmdfLayout {
    version: &'static str,
    device_extension: u32,
    extension_backpointer: u32,
    fx_device_size: usize,
    fx_device_object: u32,
    fx_device_pkg_io: u32,
    fx_device_pkg_general: u32,
    pkg_io_size: usize,
    pkg_io_queue_head: u32,
    pkg_io_in_caller_context: u32,
    pkg_general_size: usize,
    pkg_general_file_head: u32,
    file_info_size: usize,
    queue_size: usize,
    queue_pkg_io: u32,
    queue_dispatch: u32,
    queue_node: u32,
}

const KMDF_1_35_ARM64: ImageBuild = ImageBuild {
    machine: 0xaa64,
    timestamp: 0x13a4_411b,
    size: 0x0d_7000,
    checksum: 0x000d_d168,
};

const KMDF_1_35_LAYOUT: KmdfLayout = KmdfLayout {
    version: "1.35.26100.3323",
    device_extension: 0x40,
    extension_backpointer: 0x30,
    fx_device_size: 0x300,
    fx_device_object: 0x90,
    fx_device_pkg_io: 0x2c0,
    fx_device_pkg_general: 0x2d0,
    pkg_io_size: 0x190,
    pkg_io_queue_head: 0x80,
    pkg_io_in_caller_context: 0x188,
    pkg_general_size: 0xd0,
    pkg_general_file_head: 0x80,
    file_info_size: 0xa0,
    queue_size: 0x3b0,
    queue_pkg_io: 0x160,
    queue_dispatch: 0xb4,
    queue_node: 0x388,
};

const FX_DEVICE_TYPE: u16 = 0x1002;
const FX_QUEUE_TYPE: u16 = 0x1003;
const FX_PKG_IO_TYPE: u16 = 0x1100;
const FX_PKG_GENERAL_TYPE: u16 = 0x1104;
const FX_QUEUE_NODE_TYPE: u32 = 1;
const MAX_FILE_OBJECT_CONFIGS: usize = 64;
const MAX_IO_QUEUES: usize = 256;

fn layout_for(image: ImageBuild) -> Result<KmdfLayout, UnsupportedLayout> {
    (image == KMDF_1_35_ARM64)
        .then_some(KMDF_1_35_LAYOUT)
        .ok_or(UnsupportedLayout(image))
}

/// Recover the registered methods held in KMDF's measured per-device state.
///
/// Engine-free like the rest of this module: the worker supplies bounded memory reads and a halt
/// poll. A corrupt device or list is an issue on that device, never a reason to discard callbacks
/// already read from another one. An unmeasured image is refused before the first target read.
pub(crate) fn recover_kmdf_callbacks(
    image: ImageBuild,
    devices: &[u64],
    mut read: impl FnMut(u64, usize) -> Option<Vec<u8>>,
    mut halt: impl FnMut() -> Option<crate::walk::Halt>,
) -> Result<RawCallbackSurvey, UnsupportedLayout> {
    let layout = layout_for(image)?;
    let mut survey = RawCallbackSurvey {
        version: layout.version,
        devices: Vec::new(),
        cap_hit: false,
        stopped: None,
    };
    for &device in devices {
        if let Some(stopped) = halt() {
            survey.stopped = Some(stopped);
            break;
        }
        survey.devices.push(recover_device(
            layout,
            device,
            &mut read,
            &mut halt,
            &mut survey.cap_hit,
            &mut survey.stopped,
        ));
        if survey.stopped.is_some() {
            break;
        }
    }
    Ok(survey)
}

fn recover_device(
    layout: KmdfLayout,
    device: u64,
    read: &mut impl FnMut(u64, usize) -> Option<Vec<u8>>,
    halt: &mut impl FnMut() -> Option<crate::walk::Halt>,
    cap_hit: &mut bool,
    stopped: &mut Option<crate::walk::Halt>,
) -> RawDeviceCallbacks {
    use crate::structured::FrameworkCallbackRole as Role;
    let mut out = RawDeviceCallbacks {
        device,
        framework_device: None,
        callbacks: Vec::new(),
        file_objects: Vec::new(),
        queues: Vec::new(),
        issues: Vec::new(),
    };

    let extension = match pointer(
        read,
        device.saturating_add(u64::from(layout.device_extension)),
    ) {
        Ok(0) => {
            out.issues
                .push("the WDM device has no DeviceExtension".into());
            return out;
        }
        Ok(extension) => extension,
        Err(why) => {
            out.issues.push(why);
            return out;
        }
    };
    let Some(backpointer) = extension.checked_sub(u64::from(layout.extension_backpointer)) else {
        out.issues
            .push("the DeviceExtension is smaller than the measured KMDF backpointer".into());
        return out;
    };
    let fx_device = match pointer(read, backpointer) {
        Ok(0) => {
            out.issues.push(format!(
                "the measured KMDF backpointer at {backpointer:#018x} is null"
            ));
            return out;
        }
        Ok(fx_device) => fx_device,
        Err(why) => {
            out.issues.push(why);
            return out;
        }
    };
    let fx = match exact(read, fx_device, layout.fx_device_size) {
        Ok(fx) => fx,
        Err(why) => {
            out.issues.push(why);
            return out;
        }
    };
    if half(&fx, 0x8) != Some(FX_DEVICE_TYPE)
        || half(&fx, 0xa) != Some(layout.fx_device_size as u16)
        || word64(&fx, layout.fx_device_object) != Some(device)
    {
        out.issues.push(format!(
            "{fx_device:#018x} did not validate as this device's measured FxDevice"
        ));
        return out;
    }
    out.framework_device = Some(fx_device);

    let pkg_general = word64(&fx, layout.fx_device_pkg_general).unwrap_or(0);
    if pkg_general != 0 {
        match exact(read, pkg_general, layout.pkg_general_size) {
            Ok(pkg) if half(&pkg, 0x8) == Some(FX_PKG_GENERAL_TYPE) => {
                recover_file_objects(layout, pkg_general, read, halt, cap_hit, stopped, &mut out)
            }
            Ok(_) => out.issues.push(format!(
                "{pkg_general:#018x} did not validate as the measured FxPkgGeneral"
            )),
            Err(why) => out.issues.push(why),
        }
    }
    // A halt is the end of this survey, not merely of the list that happened to observe it. In
    // particular, do not read the I/O package after the file-object walk consumed an interrupt.
    if stopped.is_some() {
        return out;
    }

    let pkg_io = word64(&fx, layout.fx_device_pkg_io).unwrap_or(0);
    if pkg_io != 0 {
        match exact(read, pkg_io, layout.pkg_io_size) {
            Ok(pkg) if half(&pkg, 0x8) == Some(FX_PKG_IO_TYPE) => {
                push_callback(
                    &mut out.callbacks,
                    Role::IoInCallerContext,
                    word64(&pkg, layout.pkg_io_in_caller_context).unwrap_or(0),
                );
                recover_queues(layout, pkg_io, read, halt, cap_hit, stopped, &mut out);
            }
            Ok(_) => out.issues.push(format!(
                "{pkg_io:#018x} did not validate as the measured FxPkgIo"
            )),
            Err(why) => out.issues.push(why),
        }
    }
    out
}

fn recover_file_objects(
    layout: KmdfLayout,
    pkg: u64,
    read: &mut impl FnMut(u64, usize) -> Option<Vec<u8>>,
    halt: &mut impl FnMut() -> Option<crate::walk::Halt>,
    cap_hit: &mut bool,
    stopped: &mut Option<crate::walk::Halt>,
    device: &mut RawDeviceCallbacks,
) {
    use crate::structured::FrameworkCallbackRole as Role;
    let head = pkg.saturating_add(u64::from(layout.pkg_general_file_head));
    let head_link = match exact(read, head, 0x10) {
        Ok(link) => link,
        Err(why) => {
            device.issues.push(why);
            return;
        }
    };
    let mut next = word64(&head_link, 0).unwrap_or(0);
    let head_backward = word64(&head_link, 8).unwrap_or(0);
    let mut seen = std::collections::HashSet::new();
    let mut previous = head;
    let mut examined = 0;
    while next != head {
        if let Some(why) = halt() {
            *stopped = Some(why);
            return;
        }
        if examined == MAX_FILE_OBJECT_CONFIGS {
            *cap_hit = true;
            device.issues.push(format!(
                "the file-object configuration list continues past {MAX_FILE_OBJECT_CONFIGS} records"
            ));
            return;
        }
        if next == 0 || !seen.insert(next) {
            device.issues.push(format!(
                "the file-object configuration list is malformed at {next:#018x}"
            ));
            return;
        }
        examined += 1;
        let record = match exact(read, next, layout.file_info_size) {
            Ok(record) => record,
            Err(why) => {
                device.issues.push(why);
                return;
            }
        };
        if word64(&record, 8) != Some(previous) {
            device.issues.push(format!(
                "the file-object configuration at {next:#018x} does not link back to \
                 {previous:#018x}"
            ));
            return;
        }
        let mut callbacks = Vec::new();
        for (role, offset) in [
            (Role::FileCreate, 0x18),
            (Role::CxFileCreate, 0x28),
            (Role::FileCleanup, 0x38),
            (Role::FileClose, 0x48),
        ] {
            push_callback(&mut callbacks, role, word64(&record, offset).unwrap_or(0));
        }
        device.file_objects.push(RawFileObjectCallbacks {
            address: next,
            callbacks,
        });
        previous = next;
        next = word64(&record, 0).unwrap_or(0);
    }
    if head_backward != previous {
        device.issues.push(format!(
            "the file-object list head at {head:#018x} links backward to \
             {head_backward:#018x}, not the final record {previous:#018x}"
        ));
    }
}

fn recover_queues(
    layout: KmdfLayout,
    pkg: u64,
    read: &mut impl FnMut(u64, usize) -> Option<Vec<u8>>,
    halt: &mut impl FnMut() -> Option<crate::walk::Halt>,
    cap_hit: &mut bool,
    stopped: &mut Option<crate::walk::Halt>,
    device: &mut RawDeviceCallbacks,
) {
    use crate::structured::FrameworkCallbackRole as Role;
    let head = pkg.saturating_add(u64::from(layout.pkg_io_queue_head));
    let head_link = match exact(read, head, 0x10) {
        Ok(link) => link,
        Err(why) => {
            device.issues.push(why);
            return;
        }
    };
    let mut next = word64(&head_link, 0).unwrap_or(0);
    let head_backward = word64(&head_link, 8).unwrap_or(0);
    let mut seen = std::collections::HashSet::new();
    let mut previous = head;
    let mut examined = 0;
    while next != head {
        if let Some(why) = halt() {
            *stopped = Some(why);
            return;
        }
        if examined == MAX_IO_QUEUES {
            *cap_hit = true;
            device.issues.push(format!(
                "the I/O queue list continues past {MAX_IO_QUEUES} records"
            ));
            return;
        }
        if next == 0 || !seen.insert(next) {
            device
                .issues
                .push(format!("the I/O queue list is malformed at {next:#018x}"));
            return;
        }
        examined += 1;
        let link = match exact(read, next, 0x18) {
            Ok(link) => link,
            Err(why) => {
                device.issues.push(why);
                return;
            }
        };
        let following = word64(&link, 0).unwrap_or(0);
        if word64(&link, 8) != Some(previous) {
            device.issues.push(format!(
                "the I/O queue link at {next:#018x} does not link back to {previous:#018x}"
            ));
            return;
        }
        let Some(queue_at) = next.checked_sub(u64::from(layout.queue_node)) else {
            device.issues.push(format!(
                "the I/O queue link {next:#018x} precedes the measured node offset"
            ));
            return;
        };
        let queue = match exact(read, queue_at, layout.queue_size) {
            Ok(queue) => queue,
            Err(why) => {
                device.issues.push(why);
                return;
            }
        };
        if half(&queue, 0x8) != Some(FX_QUEUE_TYPE)
            || half(&queue, 0xa) != Some(layout.queue_size as u16)
            || word64(&queue, layout.queue_pkg_io) != Some(pkg)
            || word32(&queue, layout.queue_node + 0x10) != Some(FX_QUEUE_NODE_TYPE)
        {
            device.issues.push(format!(
                "{queue_at:#018x} did not validate as a measured FxIoQueue on this device"
            ));
            previous = next;
            next = following;
            continue;
        }
        let mut callbacks = Vec::new();
        for (role, offset) in [
            (Role::IoDefault, 0x188),
            (Role::IoStop, 0x198),
            (Role::IoResume, 0x1a8),
            (Role::IoRead, 0x1b8),
            (Role::IoWrite, 0x1c8),
            (Role::IoDeviceControl, 0x1d8),
            (Role::IoInternalDeviceControl, 0x1e8),
            (Role::IoCanceledOnQueue, 0x1f8),
        ] {
            push_callback(&mut callbacks, role, word64(&queue, offset).unwrap_or(0));
        }
        device.queues.push(RawQueueCallbacks {
            address: queue_at,
            dispatch: word32(&queue, layout.queue_dispatch).unwrap_or(0),
            callbacks,
        });
        previous = next;
        next = following;
    }
    if head_backward != previous {
        device.issues.push(format!(
            "the I/O queue list head at {head:#018x} links backward to \
             {head_backward:#018x}, not the final link {previous:#018x}"
        ));
    }
}

fn push_callback(
    callbacks: &mut Vec<RawCallback>,
    role: crate::structured::FrameworkCallbackRole,
    address: u64,
) {
    if address != 0 {
        callbacks.push(RawCallback { role, address });
    }
}

fn exact(
    read: &mut impl FnMut(u64, usize) -> Option<Vec<u8>>,
    address: u64,
    size: usize,
) -> Result<Vec<u8>, String> {
    match read(address, size) {
        Some(bytes) if bytes.len() >= size => Ok(bytes),
        Some(bytes) => Err(format!(
            "only {} of {size} bytes read at {address:#018x}",
            bytes.len()
        )),
        None => Err(format!("{size} bytes would not read at {address:#018x}")),
    }
}

fn pointer(
    read: &mut impl FnMut(u64, usize) -> Option<Vec<u8>>,
    address: u64,
) -> Result<u64, String> {
    exact(read, address, 8).and_then(|bytes| {
        word64(&bytes, 0).ok_or_else(|| format!("pointer would not decode at {address:#018x}"))
    })
}

fn half(bytes: &[u8], offset: u32) -> Option<u16> {
    let at = offset as usize;
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn word32(bytes: &[u8], offset: u32) -> Option<u32> {
    let at = offset as usize;
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn word64(bytes: &[u8], offset: u32) -> Option<u64> {
    let at = offset as usize;
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    fn named(library: &str, name: &str) -> pe::Import {
        pe::Import {
            library: library.to_string(),
            name: pe::ImportName::Named(name.to_string()),
            slot: 0x1000,
        }
    }

    /// The tell itself, in the spelling an image actually carries: `WDFLDR.SYS` uppercase, which is
    /// how every one of the 132 KMDF clients on this bench spells the library.
    #[test]
    fn a_driver_importing_the_bind_routine_is_a_kmdf_client() {
        let imports = vec![
            named("ntoskrnl.exe", "ExAllocatePool2"),
            named("WDFLDR.SYS", "WdfVersionBind"),
        ];
        assert_eq!(client_of(&imports), Some(Framework::Kmdf));
    }

    /// **The framework is not its own client**, which a library-only rule would get wrong and is
    /// the case a reader is most likely to be pointing a tool at. These are `Wdf01000.sys`'s own
    /// two imports from `WdfLdr.sys`, read off this bench's copy.
    #[test]
    fn the_framework_image_importing_from_wdfldr_is_not_a_client() {
        let imports = vec![
            named("ntoskrnl.exe", "ExAllocatePool2"),
            named("WDFLDR.SYS", "WdfRegisterLibrary"),
            named("WDFLDR.SYS", "WdfLdrDiagnosticsValueByNameAsULONG"),
        ];
        assert_eq!(client_of(&imports), None);
        // And it *is* recognised -- as the framework, by the other tell.
        assert_eq!(image_is("Wdf01000"), Some(Framework::Kmdf));
    }

    /// A WDM driver answers nothing, which the caller reports as nothing rather than as a negative.
    #[test]
    fn a_wdm_driver_matches_no_framework() {
        let imports = vec![named("ntoskrnl.exe", "IoCreateDevice")];
        assert_eq!(client_of(&imports), None);
    }

    /// **The name alone is not the tell either**, which is the other half of [`KMDF_BIND`]'s rule and
    /// the one review found missing: an untrusted image can import a routine *called* `WdfVersionBind`
    /// from anywhere, and `bind_import` says it came from the framework's loader.
    #[test]
    fn the_bind_routine_from_another_library_is_not_the_tell() {
        for library in ["evil.sys", "ntoskrnl.exe", "WdfLdrr.sys", "Wdf01000.sys"] {
            assert_eq!(
                client_of(&[named(library, "WdfVersionBind")]),
                None,
                "{library}"
            );
        }
        // And the library is still the image's own spelling, so the match is case-insensitive.
        for library in ["WDFLDR.SYS", "wdfldr.sys", "WdfLdr.sys"] {
            assert_eq!(
                client_of(&[named(library, "WdfVersionBind")]),
                Some(Framework::Kmdf),
                "{library}"
            );
        }
    }

    /// **A note says only what its answer read about the table, and the three readings are three
    /// sentences.** Two of them were one sentence until review round 5: a survey that had read the
    /// table and not recognised it was served `driver_hazards`' wording, which says nothing read it
    /// and tells the reader to go and read it -- printed directly above the table it says nobody read.
    #[test]
    fn a_note_claims_the_dispatch_table_only_as_far_as_the_answer_read_it() {
        let unread = Framework::Kmdf.note(Table::Unread);
        assert!(
            unread.contains("Nothing in this answer read")
                && unread.contains("WdfDriverInitNoDispatchOverride"),
            "says what it did not read, and the case that makes it matter: {unread}"
        );
        assert!(
            unread.contains("Read the table"),
            "and gives the reader a direction, rather than leaving them nowhere: {unread}"
        );
        assert!(
            !unread.contains("in this image"),
            "without naming a destination nothing read -- an override client may leave the kernel's              stub in the slot, or handle no IOCTL at all: {unread}"
        );

        let read_but_not = Framework::Kmdf.note(Table::NotEstablished);
        let whole = Framework::Kmdf.note(Table::Frameworks("Wdf01000".to_string()));
        assert!(
            whole.contains("Every `MajorFunction` entry read here")
                && whole.contains("holds no IOCTL compare chain"),
            "a table read as the framework's licenses the claim about the entry: {whole}"
        );
        assert!(
            whole.contains("this build cannot say"),
            "and declines to locate the driver's own comparison rather than guessing: {whole}"
        );
        // **A claim about the table's contents belongs only to the reading that read them**, which the
        // base sentence carried for three rounds -- the last of those contradicting the clause printed
        // underneath it. Asserted across the note as a whole, since that is the only form that catches
        // one moving back up into the base.
        for forbidden in ["no IOCTL compare chain", "callbacks it holds"] {
            for (reading, note) in [("an unread", &unread), ("an unrecognised", &read_but_not)] {
                assert!(
                    !note.contains(forbidden),
                    "{reading} table licenses no claim about the entries ({forbidden}): {note}"
                );
            }
        }
        // **And no reading names a callback at all**, which is where five consecutive review findings
        // landed: every attempt to say where a client's control codes *are* was wrong, the last of
        // them because a manual queue's consumer need be no registered callback. The rule now is that
        // these notes locate nothing, so the assertion is the absence of every name they used to
        // offer -- non-vacuous because each string was in one of them one commit ago.
        for named in [
            "EvtIoDeviceControl",
            "EvtIoDefault",
            "EvtIoInternalDeviceControl",
            "in-caller-context",
            "preprocess",
        ] {
            for note in [&unread, &read_but_not, &whole] {
                assert!(
                    !note.contains(named),
                    "a note locates no callback ({named}): {note}"
                );
            }
        }

        // **The state that had nowhere to go.** It has to say the entries *were* read -- the opposite
        // of the `Unread` sentence it used to borrow -- and must claim neither that the framework
        // owns them nor that nobody looked.
        assert!(
            read_but_not.contains("**were** read and are in this answer")
                && read_but_not.contains("Read the table below"),
            "says the table is here and points at it: {read_but_not}"
        );
        assert!(
            !read_but_not.contains("Nothing in this answer read"),
            "and does not borrow the sentence for a table nobody read: {read_but_not}"
        );

        // All three are distinct, which is the property the two-state version could not have.
        assert_eq!(
            [&unread, &whole, &read_but_not]
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3,
            "three readings, three sentences"
        );

        // The framework's own code is a different subject with its own constructor -- it must not
        // tell a reader their *driver* is KMDF.
        let in_framework = code_report(Framework::Kmdf).note;
        assert!(
            in_framework.contains("rather than in a driver that binds to it")
                && !in_framework.contains("this is a KMDF driver"),
            "{in_framework}"
        );

        let in_umdf = code_report(Framework::Umdf);
        assert_eq!(in_umdf.framework, "umdf");
        assert_eq!(
            in_umdf.tells,
            vec![crate::structured::FrameworkTell::FrameworkImage]
        );
        assert!(
            in_umdf.note.contains("distinct framework family")
                && in_umdf.note.contains("no KMDF per-device layout"),
            "{}",
            in_umdf.note
        );
    }

    /// An ordinal import cannot be the tell, and must not panic the match either.
    #[test]
    fn an_ordinal_import_is_not_the_tell() {
        let imports = vec![pe::Import {
            library: "WDFLDR.SYS".to_string(),
            name: pe::ImportName::Ordinal(3),
            slot: 0x1000,
        }];
        assert_eq!(client_of(&imports), None);
    }

    /// Both spellings a caller may hold, and nothing that merely starts the same way. `WdfLdr`
    /// is the loader, not the framework, and reporting it as the framework would put a
    /// qualification on the wrong module.
    #[test]
    fn the_framework_image_is_recognised_in_either_spelling_and_not_by_prefix() {
        for spelling in ["Wdf01000", "wdf01000", "WDF01000.SYS", "Wdf01000.sys"] {
            assert_eq!(image_is(spelling), Some(Framework::Kmdf), "{spelling}");
        }
        for spelling in [
            "WUDFx02000",
            "wudfx02000.dll",
            "C:\\Windows\\System32\\WUDFx02000.DLL",
        ] {
            assert_eq!(image_is(spelling), Some(Framework::Umdf), "{spelling}");
        }
        for other in [
            "WdfLdr",
            "Wdf01000x",
            "Wdf01000.dll",
            "wdf",
            "mountmgr",
            "WUDFx02000x",
            "WUDFx02000.sys",
            "éWdf01000.sys",
        ] {
            assert_eq!(image_is(other), None, "{other}");
        }
    }

    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    struct KmdfFixture {
        memory: BTreeMap<u64, Vec<u8>>,
        device: u64,
    }

    impl KmdfFixture {
        fn measured() -> Self {
            let device: u64 = 0x100000;
            let extension: u64 = 0x200030;
            let fx_device: u64 = 0x300000;
            let pkg_io: u64 = 0x400000;
            let pkg_general: u64 = 0x500000;
            let file: u64 = 0x600000;
            let queue: u64 = 0x700000;
            let file_head = pkg_general + 0x80;
            let queue_head = pkg_io + 0x80;

            let mut memory = BTreeMap::new();
            memory.insert(device + 0x40, extension.to_le_bytes().to_vec());
            memory.insert(extension - 0x30, fx_device.to_le_bytes().to_vec());

            let mut fx = vec![0; 0x300];
            put16(&mut fx, 0x8, FX_DEVICE_TYPE);
            put16(&mut fx, 0xa, 0x300);
            put64(&mut fx, 0x90, device);
            put64(&mut fx, 0x2c0, pkg_io);
            put64(&mut fx, 0x2d0, pkg_general);
            memory.insert(fx_device, fx);

            let mut general = vec![0; 0xd0];
            put16(&mut general, 0x8, FX_PKG_GENERAL_TYPE);
            put64(&mut general, 0x80, file);
            put64(&mut general, 0x88, file);
            memory.insert(pkg_general, general);

            let mut file_info = vec![0; 0xa0];
            put64(&mut file_info, 0, file_head);
            put64(&mut file_info, 8, file_head);
            put64(&mut file_info, 0x18, 0x810010);
            put64(&mut file_info, 0x38, 0x810030);
            put64(&mut file_info, 0x48, 0x810040);
            memory.insert(file, file_info);

            let mut io = vec![0; 0x190];
            put16(&mut io, 0x8, FX_PKG_IO_TYPE);
            put64(&mut io, 0x80, queue + 0x388);
            put64(&mut io, 0x88, queue + 0x388);
            put64(&mut io, 0x188, 0x820000);
            memory.insert(pkg_io, io);

            let mut queue_bytes = vec![0; 0x3b0];
            put16(&mut queue_bytes, 0x8, FX_QUEUE_TYPE);
            put16(&mut queue_bytes, 0xa, 0x3b0);
            put32(&mut queue_bytes, 0xb4, 2);
            put64(&mut queue_bytes, 0x160, pkg_io);
            put64(&mut queue_bytes, 0x188, 0x830000);
            put64(&mut queue_bytes, 0x1d8, 0x830050);
            put64(&mut queue_bytes, 0x388, queue_head);
            put64(&mut queue_bytes, 0x390, queue_head);
            put32(&mut queue_bytes, 0x398, FX_QUEUE_NODE_TYPE);
            memory.insert(queue, queue_bytes);

            Self { memory, device }
        }

        fn read(&self, address: u64, size: usize) -> Option<Vec<u8>> {
            let (base, bytes) = self.memory.range(..=address).next_back()?;
            let offset = usize::try_from(address.checked_sub(*base)?).ok()?;
            Some(bytes.get(offset..offset.checked_add(size)?)?.to_vec())
        }
    }

    #[test]
    fn the_measured_layout_recovers_file_device_and_queue_callbacks() {
        use crate::structured::FrameworkCallbackRole as Role;

        let fixture = KmdfFixture::measured();
        let survey = recover_kmdf_callbacks(
            KMDF_1_35_ARM64,
            &[fixture.device],
            |address, size| fixture.read(address, size),
            || None,
        )
        .expect("the exact measured image is admitted");

        assert_eq!(survey.version, "1.35.26100.3323");
        assert!(!survey.cap_hit);
        assert_eq!(survey.stopped, None);
        let device = &survey.devices[0];
        assert_eq!(device.framework_device, Some(0x300000));
        assert!(device.issues.is_empty(), "{:?}", device.issues);
        assert_eq!(
            device.callbacks,
            [RawCallback {
                role: Role::IoInCallerContext,
                address: 0x820000,
            }]
        );
        assert_eq!(
            device.file_objects[0].callbacks,
            [
                RawCallback {
                    role: Role::FileCreate,
                    address: 0x810010,
                },
                RawCallback {
                    role: Role::FileCleanup,
                    address: 0x810030,
                },
                RawCallback {
                    role: Role::FileClose,
                    address: 0x810040,
                },
            ]
        );
        assert_eq!(device.queues[0].dispatch, 2);
        assert_eq!(
            device.queues[0].callbacks,
            [
                RawCallback {
                    role: Role::IoDefault,
                    address: 0x830000,
                },
                RawCallback {
                    role: Role::IoDeviceControl,
                    address: 0x830050,
                },
            ]
        );
    }

    #[test]
    fn an_unmeasured_identity_is_refused_before_target_memory_is_read() {
        for image in [
            ImageBuild {
                machine: 0x8664,
                ..KMDF_1_35_ARM64
            },
            ImageBuild {
                timestamp: KMDF_1_35_ARM64.timestamp ^ 1,
                ..KMDF_1_35_ARM64
            },
            ImageBuild {
                size: KMDF_1_35_ARM64.size + 1,
                ..KMDF_1_35_ARM64
            },
            ImageBuild {
                checksum: KMDF_1_35_ARM64.checksum ^ 1,
                ..KMDF_1_35_ARM64
            },
        ] {
            let reads = std::cell::Cell::new(0);
            let refused = recover_kmdf_callbacks(
                image,
                &[0x100000],
                |_, _| {
                    reads.set(reads.get() + 1);
                    None
                },
                || None,
            )
            .expect_err("a near identity must not select the closest layout");
            assert_eq!(refused.0, image);
            assert_eq!(reads.get(), 0);
        }
    }

    #[test]
    fn a_bad_device_does_not_discard_callbacks_from_another_device() {
        let fixture = KmdfFixture::measured();
        let survey = recover_kmdf_callbacks(
            KMDF_1_35_ARM64,
            &[fixture.device, 0xdead0000],
            |address, size| fixture.read(address, size),
            || None,
        )
        .unwrap();
        assert_eq!(survey.devices.len(), 2);
        assert!(!survey.devices[0].queues[0].callbacks.is_empty());
        assert!(!survey.devices[1].issues.is_empty());
    }

    #[test]
    fn a_halt_in_the_file_walk_stops_before_the_io_package_is_read() {
        let fixture = KmdfFixture::measured();
        let reads = std::cell::RefCell::new(Vec::new());
        let polls = std::cell::Cell::new(0usize);
        let survey = recover_kmdf_callbacks(
            KMDF_1_35_ARM64,
            &[fixture.device],
            |address, size| {
                reads.borrow_mut().push(address);
                fixture.read(address, size)
            },
            || {
                let poll = polls.get();
                polls.set(poll + 1);
                (poll == 1).then_some(crate::walk::Halt::Interrupted)
            },
        )
        .unwrap();

        assert_eq!(survey.stopped, Some(crate::walk::Halt::Interrupted));
        assert_eq!(survey.devices.len(), 1);
        assert!(survey.devices[0].file_objects.is_empty());
        assert!(survey.devices[0].queues.is_empty());
        assert!(survey.devices[0].callbacks.is_empty());
        assert!(reads.borrow().contains(&0x500000));
        assert!(
            !reads.borrow().contains(&0x400000),
            "the I/O package was read after the file walk stopped: {:?}",
            reads.borrow()
        );
    }

    #[test]
    fn list_heads_must_link_backward_to_the_last_node_even_when_forward_ends() {
        let mut fixture = KmdfFixture::measured();
        let file_head = 0x500000 + 0x80;
        let queue_head = 0x400000 + 0x80;

        // An apparently empty file list whose Blink still names a record is not empty.
        put64(fixture.memory.get_mut(&0x500000).unwrap(), 0x80, file_head);
        // The queue's forward walk reaches its head, but the head does not point back to the node.
        put64(fixture.memory.get_mut(&0x400000).unwrap(), 0x88, queue_head);

        let survey = recover_kmdf_callbacks(
            KMDF_1_35_ARM64,
            &[fixture.device],
            |address, size| fixture.read(address, size),
            || None,
        )
        .unwrap();
        let issues = &survey.devices[0].issues;
        assert!(
            issues
                .iter()
                .any(|why| why.contains("file-object list head")),
            "{issues:?}"
        );
        assert!(
            issues.iter().any(|why| why.contains("I/O queue list head")),
            "{issues:?}"
        );
    }

    #[test]
    fn rejected_queue_nodes_still_consume_the_traversal_cap() {
        let mut fixture = KmdfFixture::measured();
        let head = 0x400000 + 0x80;
        let base = 0x700000u64;
        let stride = 0x1000u64;
        for index in 0..=MAX_IO_QUEUES {
            let queue = base + index as u64 * stride;
            let previous = if index == 0 {
                head
            } else {
                base + (index as u64 - 1) * stride + 0x388
            };
            let following = if index == MAX_IO_QUEUES {
                head
            } else {
                base + (index as u64 + 1) * stride + 0x388
            };
            let mut bytes = vec![0; 0x3b0];
            // The link is well formed, but the zero object header is not an FxIoQueue.
            put64(&mut bytes, 0x388, following);
            put64(&mut bytes, 0x390, previous);
            fixture.memory.insert(queue, bytes);
        }
        let final_link = base + MAX_IO_QUEUES as u64 * stride + 0x388;
        let io = fixture.memory.get_mut(&0x400000).unwrap();
        put64(io, 0x80, base + 0x388);
        put64(io, 0x88, final_link);

        let reads = std::cell::Cell::new(0usize);
        let survey = recover_kmdf_callbacks(
            KMDF_1_35_ARM64,
            &[fixture.device],
            |address, size| {
                reads.set(reads.get() + 1);
                fixture.read(address, size)
            },
            || None,
        )
        .unwrap();
        assert!(survey.cap_hit);
        assert!(survey.devices[0].queues.is_empty());
        assert!(
            survey.devices[0]
                .issues
                .iter()
                .any(|why| why.contains("continues past 256 records"))
        );
        assert!(
            reads.get() <= MAX_IO_QUEUES * 2 + 16,
            "the cap allowed {} target reads",
            reads.get()
        );
    }
}
