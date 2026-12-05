//! What a driver presents to the rest of the system, read off its `_DRIVER_OBJECT`.
//!
//! `driver_object` prints `!drvobj <name> 7`, which is the debugger's own rendering of these. This
//! reads them as values, for the reason [`crate::device`] reads a device object as fields: the
//! answer to "what can reach this driver" is assembled out of several of them, and a renderer's
//! column widths are a bad place to assemble it from.
//!
//! # What a driver object is the root of
//!
//! Three things hang off it, and every one is a question one of this server's other driver tools
//! already answers about a *part*:
//!
//! * **`MajorFunction[28]`** -- the dispatch table. Index `0x0e` is the IOCTL handler, which is
//!   what `ioctl_map` takes, and until now a caller had to read it out of `!drvobj`'s rendering by
//!   eye.
//! * **`DeviceObject` -> `NextDevice` -> ...** -- every device this driver created, named or not.
//!   Each one's gate is what `device_security` answers about, one device at a time.
//! * **`DriverStart`/`DriverSize`** -- the image, which is what `driver_hazards` scans.
//!
//! So the composite is not a new analysis. It is the three that exist, joined at the one structure
//! that says they are about the same driver, with the joins made from the target's own fields
//! rather than from a caller matching a module name to a device path by hand.
//!
//! # Engine-free
//!
//! Like [`crate::device`], [`crate::sd`], [`dbgscope::pe`] and [`crate::hazards`], everything here
//! takes a `read(addr, len)` closure rather than a `DebugEngine`, so a driver object is tested
//! against literal bytes with no debugger anywhere near it. The worker supplies the one closure
//! that touches DbgEng, and resolves the layout from the target's own type information.
//!
//! # Where the numbers come from
//!
//! Every offset is the **target's own**, handed in as a [`Layout`] -- nothing here is a constant a
//! build could move. The two numbers that are *not* offsets were settled differently, and the
//! difference is worth stating because it is the same split [`crate::device`] makes:
//!
//! * [`IRP_MJ_DEVICE_CONTROL`] is a **published** `wdm.h` constant, used as published. The index
//!   of a major function is part of the driver ABI; a build cannot move it without breaking every
//!   driver ever compiled.
//! * **How many major functions there are** is *not* taken as published, even though `wdm.h` says
//!   `IRP_MJ_MAXIMUM_FUNCTION + 1` and has said 28 for decades. It is derived from the target --
//!   the array runs from its own offset to the end of the structure -- because the cost of being
//!   wrong is reading past the object and reporting whatever follows it as a dispatch routine,
//!   and the target is already telling us. See [`Layout::majors`].

use crate::walk::Halt;

/// Why a driver object could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DriverError {
    /// The target would not serve these bytes. Names what could not be read rather than parsing a
    /// zero as a field -- which on a kernel minidump is the ordinary answer for anything in pool.
    Unreadable { at: u64, len: usize },
    /// The [`Layout`] does not describe a driver object.
    Malformed { reason: &'static str },
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable { at, len } => {
                write!(f, "{len} bytes at {at:#018x} could not be read")
            }
            Self::Malformed { reason } => write!(f, "{reason}"),
        }
    }
}

/// `IRP_MJ_DEVICE_CONTROL` -- the major function an IOCTL arrives on, and the one `ioctl_map`
/// takes the dispatch routine of.
///
/// Published in `wdm.h` and used as published, for the reason the module docs give: a major
/// function's index is driver ABI. This is the same judgement [`crate::device::FILE_DEVICE_SECURE_OPEN`]
/// records, and the opposite of the one [`crate::device::DO_EXCLUSIVE`] needed.
pub(crate) const IRP_MJ_DEVICE_CONTROL: usize = 0x0e;

/// The largest structure this will ask the target for, so a wrong [`Layout::size`] cannot turn
/// into a read in the gigabytes.
const MAX_DRIVER: usize = 0x1000;

/// The most major functions a dispatch table can hold. `wdm.h` says 28 and has for decades; this
/// is a bound on a number derived from the target, not a second opinion about the ABI.
const MAX_MAJORS: usize = 64;

/// The most bytes an object name is read as. `_UNICODE_STRING::Length` is the driver's own and a
/// malformed one would otherwise be a read of up to 64 KiB.
const MAX_NAME_BYTES: usize = 512;

/// The most devices a chain is followed for.
///
/// A bound rather than a budget: the chain is a linked list in memory the driver writes, so a
/// corrupted or hostile `NextDevice` makes it circular, and a circular list is walked until
/// something stops it. This is that something, beside the visited-set below -- **both**, because
/// they fail on different shapes. The set catches a cycle that closes; the cap catches a chain
/// that never repeats an address because each link points one byte on from the last.
pub(crate) const MAX_DEVICES: usize = 256;

/// Where a `_DRIVER_OBJECT`'s fields live, from the target's own type information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    /// A pointer's width on this target.
    pub(crate) pointer: usize,
    /// `sizeof(_DRIVER_OBJECT)`, which is how much of it is read in one go.
    pub(crate) size: u32,
    /// `_DRIVER_OBJECT::DeviceObject` -- the head of the device chain.
    pub(crate) device_object: u32,
    /// `::Flags`.
    pub(crate) flags: u32,
    /// `::DriverStart` and `::DriverSize` -- the image this driver object was built for.
    pub(crate) driver_start: u32,
    pub(crate) driver_size: u32,
    /// `::DriverName`, a `_UNICODE_STRING`.
    pub(crate) driver_name: u32,
    /// `::DriverInit`, `::DriverStartIo`, `::DriverUnload` and `::FastIoDispatch`.
    pub(crate) driver_init: u32,
    pub(crate) driver_start_io: u32,
    pub(crate) driver_unload: u32,
    pub(crate) fast_io: u32,
    /// `::MajorFunction`, the dispatch table's first entry.
    pub(crate) major_function: u32,
    /// `_UNICODE_STRING::Length` and `::Buffer`, for [`Self::driver_name`].
    pub(crate) unicode_length: u32,
    pub(crate) unicode_buffer: u32,
}

impl Layout {
    /// How many major functions the dispatch table holds on **this** target.
    ///
    /// Derived rather than published, which the module docs give the reason for: the array is the
    /// last member of the structure, so it runs from its own offset to the end. A build that grew
    /// the table would be read correctly here and would be read past the end of by a constant.
    fn majors(&self) -> usize {
        (self.size as usize)
            .saturating_sub(self.major_function as usize)
            .checked_div(self.pointer)
            .unwrap_or_default()
    }

    /// Whether this describes a driver object, or merely has the right field names.
    ///
    /// **Checked once, here, rather than defended at each read** -- the rule
    /// [`crate::device::Layout::check`] states and borrows from dbgscope's namespace walk, which
    /// took five review rounds learning it one field at a time. Every offset below is an index
    /// into the bytes this reads, and `Layout` is the caller's to fill in.
    fn check(&self) -> Result<(), DriverError> {
        let bad = |reason| Err(DriverError::Malformed { reason });
        if !matches!(self.pointer, 4 | 8) {
            return bad("a pointer on this target is neither four bytes nor eight");
        }
        if self.size as usize > MAX_DRIVER {
            return bad("a driver object is not as large as this says");
        }
        let size = self.size as usize;
        let dwords = [self.flags, self.driver_size];
        if dwords
            .iter()
            .any(|offset| (*offset as usize).saturating_add(4) > size)
        {
            return bad("a field sits outside the driver object");
        }
        let pointers = [
            self.device_object,
            self.driver_start,
            self.driver_init,
            self.driver_start_io,
            self.driver_unload,
            self.fast_io,
        ];
        if pointers
            .iter()
            .any(|offset| (*offset as usize).saturating_add(self.pointer) > size)
        {
            return bad("a pointer field sits outside the driver object");
        }
        // A `_UNICODE_STRING` is read out of the same bytes: its length, then its buffer pointer.
        let name = self.driver_name as usize;
        let length = name.saturating_add(self.unicode_length as usize);
        let buffer = name.saturating_add(self.unicode_buffer as usize);
        if length.saturating_add(2) > size || buffer.saturating_add(self.pointer) > size {
            return bad("the driver name sits outside the driver object");
        }
        // **The dispatch table has to be inside the object and has to have entries.** A zero here
        // is the shape that matters: `majors()` divides the space left by a pointer, so an offset
        // at or past the end gives an empty table, and an empty table reports a driver that
        // handles no IRP at all -- which is a fact-shaped answer to a question that was not asked.
        let majors = self.majors();
        if majors == 0 {
            return bad("the dispatch table sits at or past the end of the driver object");
        }
        if majors > MAX_MAJORS {
            return bad("a dispatch table does not hold as many major functions as this says");
        }
        Ok(())
    }
}

/// What one driver object says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Driver {
    /// `DriverName` -- `\Driver\mountmgr`. `None` where the field is empty or its buffer would not
    /// read, which is **not** the same as a driver with no name and is reported as neither.
    pub(crate) name: Option<String>,
    /// `DriverStart` and `DriverSize`: the image this driver object was built for.
    ///
    /// The join to [`crate::hazards`] and to the module inventory. It is the driver object's own
    /// answer about which image is its, rather than a name matched by hand.
    pub(crate) image_base: u64,
    pub(crate) image_size: u32,
    /// `Flags`, whole.
    pub(crate) flags: u32,
    /// `DriverInit`, `DriverStartIo`, `DriverUnload` and `FastIoDispatch`. Zero where absent,
    /// which for `DriverUnload` is the ordinary state of a driver that cannot be unloaded.
    pub(crate) init: u64,
    pub(crate) start_io: u64,
    pub(crate) unload: u64,
    pub(crate) fast_io: u64,
    /// The head of the device chain, or zero for a driver that created none.
    pub(crate) device_object: u64,
    /// `MajorFunction`, whole and in order, so index `0x0e` is the IOCTL handler.
    pub(crate) major_function: Vec<u64>,
}

impl Driver {
    /// The IOCTL dispatch routine, which is what `ioctl_map` takes.
    ///
    /// `None` for a table too short to hold the index, which [`Layout::check`] makes unreachable
    /// on a real target and which is still answered rather than indexed blindly: the bound and the
    /// read are in different functions, and a panic here would be a whole session.
    pub(crate) fn device_control(&self) -> Option<u64> {
        self.major_function.get(IRP_MJ_DEVICE_CONTROL).copied()
    }

    /// Whether an address is inside this driver's own image.
    ///
    /// What it is for is telling a driver's own dispatch routine from the kernel's stub and from
    /// another driver's: a `MajorFunction` entry pointing outside the image is either
    /// `nt!IopInvalidDeviceRequest` or a filter forwarding into the driver below it, and neither
    /// is code this driver's image can be scanned for.
    ///
    /// **Answers `false` for a driver object whose image extent did not read**, rather than
    /// treating a zero base as an image starting at zero -- which would put every kernel address
    /// outside it and every null pointer inside.
    pub(crate) fn owns(&self, address: u64) -> bool {
        self.image_base != 0
            && self.image_size != 0
            && address >= self.image_base
            && address < self.image_base.saturating_add(u64::from(self.image_size))
    }
}

/// Reads a driver object's fields.
///
/// `read` serves target memory and answers `None` for an address that will not read, which becomes
/// [`DriverError::Unreadable`] naming what could not be read.
///
/// **The name's buffer is the one read allowed to fail quietly.** It is in pool, at an address the
/// object itself supplies, and a driver object whose every other field read is worth reporting
/// with its name missing -- the alternative is refusing to describe a driver because its name is
/// paged out.
pub(crate) fn read_driver(
    at: u64,
    layout: Layout,
    mut read: impl FnMut(u64, usize) -> Option<Vec<u8>>,
) -> Result<Driver, DriverError> {
    layout.check()?;
    let len = layout.size as usize;
    let bytes = match read(at, len) {
        Some(bytes) if bytes.len() >= len => bytes,
        _ => return Err(DriverError::Unreadable { at, len }),
    };
    let word = |offset: u32| -> u16 {
        let at = offset as usize;
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap_or_default())
    };
    let dword = |offset: u32| -> u32 {
        let at = offset as usize;
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or_default())
    };
    let pointer = |offset: u32| -> u64 {
        let at = offset as usize;
        match layout.pointer {
            4 => u64::from(u32::from_le_bytes(
                bytes[at..at + 4].try_into().unwrap_or_default(),
            )),
            _ => u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or_default()),
        }
    };

    // The dispatch table, whole. Bounded by `check`, which put `majors()` inside the object and
    // under `MAX_MAJORS` before any of this indexed anything.
    let majors = layout.majors();
    let major_function = (0..majors)
        .map(|index| {
            let offset = layout.major_function as usize + index * layout.pointer;
            match layout.pointer {
                4 => u64::from(u32::from_le_bytes(
                    bytes[offset..offset + 4].try_into().unwrap_or_default(),
                )),
                _ => u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap_or_default()),
            }
        })
        .collect();

    // The name, out of the `_UNICODE_STRING` already read, with its buffer fetched from pool.
    let length = usize::from(word(layout.driver_name + layout.unicode_length));
    let buffer = pointer(layout.driver_name + layout.unicode_buffer);
    let name = match (length, buffer) {
        (0, _) | (_, 0) => None,
        (length, buffer) => {
            // **Clamped rather than refused.** `Length` is the driver object's own number, so a
            // corrupted one asks for a read of up to 64 KiB; taking the first `MAX_NAME_BYTES` of
            // a name that claims to be longer is the same answer a shorter name would give, and
            // refusing would lose every other field of a driver over its name.
            let length = length.min(MAX_NAME_BYTES);
            read(buffer, length)
                .filter(|raw| raw.len() >= length)
                .map(|raw| utf16(&raw[..length]))
        }
    };

    Ok(Driver {
        name,
        image_base: pointer(layout.driver_start),
        image_size: dword(layout.driver_size),
        flags: dword(layout.flags),
        init: pointer(layout.driver_init),
        start_io: pointer(layout.driver_start_io),
        unload: pointer(layout.driver_unload),
        fast_io: pointer(layout.fast_io),
        device_object: pointer(layout.device_object),
        major_function,
    })
}

/// UTF-16LE as the target holds it, rendered with replacements rather than refused.
///
/// A kernel object name is a counted run of UTF-16 units, so an unpaired surrogate is a legal name
/// and illegal text. dbgscope's namespace makes the same choice and says why: a name that cannot
/// be reproduced exactly is still worth showing, as long as nothing treats the rendering as an
/// identity. Nothing here does -- a driver is addressed by its object address, never by this.
fn utf16(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Every device on a driver's chain, in the order the driver object holds them.
///
/// The walk is `DeviceObject` then `NextDevice` until the chain ends, and **an unreadable device
/// ends it** -- which is the one thing here that is a judgement rather than a mechanism. A device
/// that will not read has no `NextDevice` to follow, so there is nothing to carry on from; what
/// this does is report how far it got rather than how far it claimed to get. The caller learns the
/// chain was cut short from [`Chain::stopped`], never from a count that silently got smaller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chain {
    /// The device object addresses, head first.
    pub(crate) devices: Vec<u64>,
    /// Why the walk stopped before the chain ended, when it did.
    pub(crate) stopped: Option<ChainHalt>,
}

/// Why a device chain was not followed to its end.
///
/// **Four reasons rather than a flag**, because they send a reader somewhere different: two are
/// about this call, one is about the target's memory, and one says the chain is not a chain. A
/// single "incomplete" would put a corrupted list and a busy debugger in the same bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainHalt {
    /// The caller's clock ran out, or the call was interrupted.
    Walk(Halt),
    /// A device on the chain would not read, so nothing could be followed from it.
    Unreadable,
    /// The chain came back to a device already visited: it is a ring, not a list.
    Cycle,
    /// [`MAX_DEVICES`] links were followed and the chain had not ended.
    Capped,
    /// A device on the chain says a **different** driver owns it.
    ///
    /// `_DEVICE_OBJECT::DriverObject` is the authoritative answer to who owns a device, and the
    /// chain walk reads it on every device anyway. A `NextDevice` that leaves this driver's chain
    /// -- corruption, or a driver object written to on purpose -- would otherwise have another
    /// driver's device, its security descriptor, and the rest of *its* chain reported as this
    /// driver's. For a tool whose output is a statement about who may open what, that is the worst
    /// direction to be wrong in, so the walk stops rather than reporting it.
    Foreign { at: u64, owner: u64 },
}

/// One device's link and the driver that claims it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owned {
    /// `_DEVICE_OBJECT::NextDevice`.
    pub(crate) next: u64,
    pub(crate) owner: Owner,
}

/// What a device's `DriverObject` backpointer says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owner {
    /// The backpointer itself, so a halt can name it.
    pub(crate) driver: u64,
    /// Whether it is the driver object this survey resolved.
    pub(crate) is_this_driver: bool,
}

/// Follows a driver's device chain.
///
/// `next_of` reads one device and answers its `NextDevice`, or `None` where the device would not
/// read. `halt` is polled **per device**, not once before the walk: a chain of two hundred devices
/// over a kernel debugging wire is hundreds of reads, and a bounded loop still needs a check
/// inside it.
pub(crate) fn device_chain(
    head: u64,
    mut next_of: impl FnMut(u64) -> Option<Owned>,
    halt: impl Fn() -> Option<Halt>,
) -> Chain {
    let mut devices = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut at = head;
    let mut stopped = None;
    while at != 0 {
        if let Some(why) = halt() {
            stopped = Some(ChainHalt::Walk(why));
            break;
        }
        if devices.len() >= MAX_DEVICES {
            stopped = Some(ChainHalt::Capped);
            break;
        }
        if !seen.insert(at) {
            stopped = Some(ChainHalt::Cycle);
            break;
        }
        // **Read first, then decide whether it is this driver's to record.** `next_of` answers
        // with the device's own `DriverObject` backpointer, so what it says about ownership is
        // about *this* device -- and recording it before asking put a foreign device on the list,
        // where the gate pass went on to read its security descriptor and report it as this
        // driver's. That is the failure this check exists to prevent, and it was one statement
        // too late.
        match next_of(at) {
            None => {
                // Unreadable, and **still recorded**: it is a device this driver created, and
                // what is missing is only what it says about itself. Dropping it would report a
                // shorter chain rather than a hole in one.
                devices.push(at);
                stopped = Some(ChainHalt::Unreadable);
                break;
            }
            // **Not recorded**, which is where this halt differs from every other one here. The
            // others report the device and then stop, because it belongs to this driver and
            // something about it is missing. This device is real and belongs to somebody else, so
            // the only false thing would be listing it: it is named in the halt instead.
            Some(Owned { owner, .. }) if !owner.is_this_driver => {
                stopped = Some(ChainHalt::Foreign {
                    at,
                    owner: owner.driver,
                });
                break;
            }
            Some(Owned { next, .. }) => {
                devices.push(at);
                at = next;
            }
        }
    }
    Chain { devices, stopped }
}

/// Every device on a chain, with the gate on each, and what went unread.
#[derive(Debug, Clone)]
pub(crate) struct Gates {
    pub(crate) devices: Vec<crate::structured::SurfaceDevice>,
    /// Devices carrying a descriptor whose bytes would not read.
    ///
    /// **Only that one of the three outcomes.** A device carrying *none* is an answer rather than
    /// a failure -- and a branch no measured device has reached, 231 of them on a 26100 guest each
    /// carrying one -- so counting it would report a complete section as partial on the strength
    /// of something that did not happen.
    pub(crate) unread_gates: usize,
    /// Devices whose **object** could not be read at all. Each says so in its own `unread`.
    ///
    /// Not devices whose *gate* went unread: the chain walk read every object it reached, so a
    /// halt costs the descriptor and leaves the fields, and those devices are ordinary entries
    /// whose `security_absent` says the call stopped. [`Self::stopped`] is what says that
    /// happened.
    pub(crate) unread_devices: usize,
    /// Why the pass stopped reading, when it did. The devices after that point are still listed.
    pub(crate) stopped: Option<Halt>,
}

/// Reads the gate on every device of a chain.
///
/// **Polled per device, which is the whole reason this is a function rather than a loop at the
/// call site.** Discovering the chain is one read per device and [`device_chain`] polls it;
/// reading the gates is several target reads per device *on top of that*, up to [`MAX_DEVICES`]
/// times -- so an unpolled second pass is where a survey whose caller has already timed out goes
/// on occupying the session. Review found that missing, on a loop sitting directly beneath the
/// comment saying a bounded loop still needs a check inside it.
///
/// A device reached after the halt is **still listed, with its fields**. The chain walk read every
/// device object whole -- that is how it found the next one -- so those are in hand and only the
/// descriptor is missing: it comes back [`crate::device::Security::Unattempted`], and the device's
/// `security_absent` says this call stopped rather than that the device carries nothing. An
/// earlier version replaced each of them with an `unread` device and threw the cached fields away.
pub(crate) fn device_gates(
    devices: &[u64],
    path_of: impl Fn(u64) -> Option<String>,
    fields_of: impl Fn(u64) -> Option<crate::device::Device>,
    mut gate_of: impl FnMut(&crate::device::Device) -> crate::device::Security,
    halt: impl Fn() -> Option<Halt>,
) -> Gates {
    let mut out = Vec::with_capacity(devices.len());
    let mut unread_gates = 0usize;
    let mut stopped = None;
    for &at in devices {
        let path = path_of(at);
        // **The fields come from what the chain walk already read**, so a halt costs the gate and
        // nothing else. The first version replaced every device after the halt with an `unread`
        // one, discarding a `device_type`, a `Characteristics` and a `secure_open` sitting in the
        // cache -- and telling a caller they had never been read, which was false.
        let Some(fields) = fields_of(at) else {
            out.push(crate::device::unread_device(
                crate::structured::addr(at),
                path,
                format!(
                    "the device object at {at:#018x} could not be read, so nothing this device \
                     says about itself was read"
                ),
            ));
            continue;
        };
        if stopped.is_none() {
            stopped = halt();
        }
        // Polled per device, which is the whole reason this is a function rather than a loop at
        // the call site: the gate read below is several target reads, `MAX_DEVICES` times over.
        //
        // **A device with no descriptor field is answered even after the halt.** The chain pass
        // read that field, so `Absent` is something already known rather than something this
        // would have to go and look at -- reporting it as unattempted would say the survey does
        // not know whether the device carries one when it does know, and would make the section
        // partial over a read that was never owed. Matching on the field here rather than leaving
        // it to `gate_of` is what makes "no target read after the halt" structural: `gate_of` is
        // now called only when there is a descriptor to fetch.
        let security = match (stopped, fields.security_descriptor) {
            (_, None) => crate::device::Security::Absent,
            (Some(why), Some(at)) => crate::device::Security::Unattempted { at, why },
            (None, Some(_)) => gate_of(&fields),
        };
        if matches!(security, crate::device::Security::Failed { .. }) {
            unread_gates += 1;
        }
        out.push(crate::device::surface_device(
            crate::structured::addr(at),
            path,
            &fields,
            &security,
        ));
    }
    let unread_devices = out.iter().filter(|one| one.unread.is_some()).count();
    Gates {
        devices: out,
        unread_gates,
        unread_devices,
        stopped,
    }
}

/// The major functions, as `wdm.h` names them, index `0x00` through `IRP_MJ_MAXIMUM_FUNCTION`.
///
/// **Published and used as published**, the judgement [`IRP_MJ_DEVICE_CONTROL`] records. These are
/// labels for a reader, never something this indexes *by*: how many entries a table has is read
/// off the target, and a table longer than this list is reported with the extra entries numbered
/// rather than dropped. The two cannot fall out of step and hide it, because the length that
/// matters comes from somewhere else entirely.
const MAJOR_NAMES: [&str; 28] = [
    "IRP_MJ_CREATE",
    "IRP_MJ_CREATE_NAMED_PIPE",
    "IRP_MJ_CLOSE",
    "IRP_MJ_READ",
    "IRP_MJ_WRITE",
    "IRP_MJ_QUERY_INFORMATION",
    "IRP_MJ_SET_INFORMATION",
    "IRP_MJ_QUERY_EA",
    "IRP_MJ_SET_EA",
    "IRP_MJ_FLUSH_BUFFERS",
    "IRP_MJ_QUERY_VOLUME_INFORMATION",
    "IRP_MJ_SET_VOLUME_INFORMATION",
    "IRP_MJ_DIRECTORY_CONTROL",
    "IRP_MJ_FILE_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CONTROL",
    "IRP_MJ_INTERNAL_DEVICE_CONTROL",
    "IRP_MJ_SHUTDOWN",
    "IRP_MJ_LOCK_CONTROL",
    "IRP_MJ_CLEANUP",
    "IRP_MJ_CREATE_MAILSLOT",
    "IRP_MJ_QUERY_SECURITY",
    "IRP_MJ_SET_SECURITY",
    "IRP_MJ_POWER",
    "IRP_MJ_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CHANGE",
    "IRP_MJ_QUERY_QUOTA",
    "IRP_MJ_SET_QUOTA",
    "IRP_MJ_PNP",
];

/// One major function as `0x0e IRP_MJ_DEVICE_CONTROL`.
///
/// An index past [`MAJOR_NAMES`] is numbered and **not** named, rather than being dropped or
/// given a neighbour's name: a build with a longer table is a thing to notice, and a made-up label
/// on the entry that would say so is the one answer worse than no label.
fn major_label(index: usize) -> String {
    match MAJOR_NAMES.get(index) {
        Some(name) => format!("{index:#04x} {name}"),
        None => format!("{index:#04x}"),
    }
}

/// The dispatch table as a report, grouped by the routine each major function reaches.
///
/// `locate` turns an address into a coordinate; in the worker it is the module attributor, and in
/// a test it is whatever the test wants, which is what keeps this engine-free.
///
/// **Every entry is accounted for, including the null ones.** The I/O manager fills an unhandled
/// major with its own stub rather than leaving it empty, so a null entry is a driver object that
/// has been written to -- exactly the thing not to quietly drop.
pub(crate) fn dispatch_section(
    driver: &Driver,
    mut locate: impl FnMut(u64) -> crate::structured::CodeLocation,
) -> crate::structured::DispatchSection {
    // Grouped in the order each handler is **first** reached, so the table reads top-down the way
    // the driver object holds it. A map keyed by address would order by hash, which for a report
    // whose whole value is its shape is no order at all.
    let mut groups: Vec<(u64, Vec<usize>)> = Vec::new();
    for (index, &handler) in driver.major_function.iter().enumerate() {
        match groups.iter_mut().find(|(at, _)| *at == handler) {
            Some((_, majors)) => majors.push(index),
            None => groups.push((handler, vec![index])),
        }
    }
    let handlers = groups
        .into_iter()
        .map(|(at, majors)| crate::structured::DispatchHandler {
            location: locate(at),
            majors: majors.into_iter().map(major_label).collect(),
            owned: driver.owns(at),
        })
        .collect();
    crate::structured::DispatchSection {
        // The table is read as part of the driver object, so having one at all means it read.
        status: crate::structured::SectionStatus::Ok,
        note: None,
        handlers,
        major_count: driver.major_function.len(),
        // **Absent for a null entry rather than a coordinate at zero.** `device_control` is what a
        // caller feeds to `ioctl_map`, and an address of zero is not something to feed anything.
        device_control: driver
            .device_control()
            .filter(|at| *at != 0)
            .map(&mut locate),
    }
}

/// Whether a dispatch table that has already been read belongs to a **framework**.
///
/// Derived from the section rather than from the driver object, because the question is about the
/// *module* each entry is in and that is what `locate` already answered. Answers the framework and
/// the module that matched, for [`crate::framework::report`] to carry.
///
/// **Every entry, not any.** The measured shape is a framework that fills the whole table
/// ([`crate::framework`] has the loop), and the loose rule would fire on a WDM driver forwarding one
/// major function into a framework image -- turning a filter into a framework driver. A table that
/// is only partly the framework's therefore says nothing here, and the import tell is what still
/// answers for it.
///
/// **An empty table answers `None`**, which `all` on its own would not: `Layout::check` makes one
/// unreachable from a real target, and a vacuous truth reported as a framework would be the one
/// answer no caller could check.
pub(crate) fn dispatch_framework(
    section: &crate::structured::DispatchSection,
) -> Option<(crate::framework::Framework, String)> {
    let mut answer = None;
    for handler in &section.handlers {
        // `owned` is not consulted: it answers about *this* driver's image, and a module that is a
        // framework image is by construction not it. Reading both would be two ways to ask one
        // question, which is how they come to disagree.
        let module = handler.location.module.as_deref()?;
        let framework = crate::framework::image_is(module)?;
        // A kernel driver object's dispatch table can establish KMDF, not UMDF. Keep UMDF image
        // recognition for answers rooted in user-mode code, but do not let a damaged table whose
        // entries alternate between the two framework images depend on iteration order.
        if framework != crate::framework::Framework::Kmdf {
            return None;
        }
        answer.get_or_insert_with(|| (framework, module.to_string()));
    }
    answer
}

/// Why a driver's `MajorFunction[0x0e]` is not in its own image, as the IOCTL section says it.
///
/// **Here rather than in the worker because it is a rule, and a rule in the worker has no test** --
/// the judgement [`crate::device::link_search`] is a named function for. It enumerated two causes
/// and a framework driver is a third; naming the third is most of what step 1 of `FOLLOWUPS.md`
/// item 108 buys, and the one that would have stopped that item's own write-up shipping a wrong
/// sentence.
///
/// `module` is the handler's own, from the attribution the dispatch section already did, and
/// `whole_table` is [`dispatch_framework`]'s answer. The framework clause **points at the
/// `framework` field** rather than restating it, for the reason
/// [`crate::framework::Framework::table_clause`] gives.
///
/// **Both are needed and the handler's module alone was the defect review found.** A WDM filter
/// forwarding only `IRP_MJ_DEVICE_CONTROL` into a KMDF driver below it has one framework entry and
/// 27 of its own, so `dispatch_framework` refuses it -- correctly -- and this note, reading the
/// module alone, claimed the driver dispatched its whole table through the framework and pointed at
/// a `framework` field that the refusal had left absent. The two clauses are the two readings, and
/// each says only what its own evidence covers.
pub(crate) fn foreign_dispatch_note(
    address: &str,
    module: Option<&str>,
    whole_table: Option<&(crate::framework::Framework, String)>,
) -> String {
    let cause = match module.and_then(crate::framework::image_is) {
        // The whole table, and the *same* framework: a table recognised as one framework's with the
        // IOCTL entry in another is not a reading either clause describes.
        Some(framework) if whole_table.is_some_and(|(whole, _)| *whole == framework) => {
            framework.table_clause()
        }
        Some(framework) => framework.one_entry_clause(),
        None => {
            "the kernel's stub for a major function it does not handle, or a filter forwarding to \
             the driver below it"
        }
    };
    format!(
        "this driver's IOCTL handler is at {address}, which is outside its own image -- {cause}. \
         Mapping it would report another image's control codes as this driver's. `ioctl_map` takes \
         that address directly if it is wanted anyway."
    )
}

/// The framework a driver survey reports, from the two tells that arrive in different sections.
///
/// `dispatched` is [`dispatch_framework`]'s answer, read from the driver object. `imported` is the
/// hazard scan's, read from the image's import table -- **already a finished report**, because that
/// section built one, so it is carried up rather than rebuilt from a framework this end does not
/// hold.
///
/// **Either can be the only one present**, which is the whole reason this is a function with a test
/// rather than three lines at the one call site: the scan runs last and may not run at all, and a
/// framework client can keep its own dispatch table (`WdfDriverInitNoDispatchOverride` --
/// [`crate::framework`] has the measurement), so neither tell implies the other.
///
/// **It builds a survey's own report rather than cloning the scan's**, which is review round 5's
/// correction. A clone carried the scan's note, and that note's business is a `driver_hazards`
/// answer, which reads no dispatch table: served here it told a caller nothing had read the entries
/// printed directly below it and instructed them to go and read the table. A survey always read the
/// table -- it comes with the driver object -- so it passes
/// [`crate::framework::Table::NotEstablished`] where the scan passes `Unread`, and the two get
/// different sentences because they are different facts.
pub(crate) fn compose_framework(
    dispatched: Option<(crate::framework::Framework, String)>,
    imported: Option<&crate::structured::DriverFramework>,
) -> Option<crate::structured::DriverFramework> {
    use crate::framework::Table;
    let framework = match (&dispatched, imported) {
        (Some((framework, _)), _) => *framework,
        // Taken from the scan's own answer rather than assumed, so a second recognised framework
        // could not have this end reporting the wrong one.
        (None, Some(reported)) => match reported.framework.as_str() {
            name if name == crate::framework::Framework::Kmdf.name() => {
                crate::framework::Framework::Kmdf
            }
            // A framework this build does not know how to word a survey's note for is carried as the
            // scan reported it rather than renamed into one it is not.
            _ => return imported.cloned(),
        },
        (None, None) => return None,
    };
    Some(crate::framework::client_report(
        framework,
        imported.is_some(),
        match dispatched {
            Some((_, image)) => Table::Frameworks(image),
            None => Table::NotEstablished,
        },
    ))
}

/// A section's status as a word a reader can act on, or nothing where it is simply fine.
///
/// **`ok` prints nothing**, deliberately: a composite is four sections, and marking the ordinary
/// ones draws the eye away from the one that is short. What is worth a marker is what is missing.
fn section_marker(status: crate::structured::SectionStatus) -> &'static str {
    use crate::structured::SectionStatus as S;
    match status {
        S::Ok => "",
        S::Partial => "  [partial]",
        S::Unavailable => "  [unavailable]",
        S::Error => "  [error]",
    }
}

/// The composite, for a person to read.
///
/// **The two embedded analyses are rendered by their own renderers**, not by a second one here.
/// `ioctl::render` and `hazards::render` are what `ioctl_map` and `driver_hazards` print, so a
/// reader who knows one of those tools reads the same table here -- and there is one renderer per
/// answer rather than two that drift.
pub(crate) fn render(report: &crate::structured::DriverSurface) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    // Every string below that the **target** chose goes through `renderable`: a path, a
    // `DriverName`, a module name. An address and a flag word are this crate's own
    // formatting and need nothing. See `structured::renderable` for what it escapes and
    // why a name is escaped rather than refused.
    let _ = writeln!(
        out,
        "{} at {}",
        crate::structured::renderable(&report.driver),
        report.address
    );
    // Printed only when it differs from the path, which is the case worth looking at: the name is
    // what the driver told the I/O manager, the path is where the object manager filed it.
    if let Some(name) = &report.name
        && *name != report.driver
    {
        let _ = writeln!(
            out,
            "  DriverName      {}",
            crate::structured::renderable(name)
        );
    }
    let _ = writeln!(
        out,
        "  Image           {} at {} ({} bytes)",
        crate::structured::renderable(report.module.as_deref().unwrap_or("(in no loaded module)")),
        report.image_base,
        report.image_size,
    );
    if let Some(unload) = &report.unload {
        let _ = writeln!(out, "  DriverUnload    {}", location(unload));
    }
    // **Above the dispatch table, not below it.** It is what the table under it has to be read in
    // the light of, and a qualification printed after the thing it qualifies is one a reader reaches
    // having already drawn the conclusion.
    if let Some(framework) = &report.framework {
        let _ = writeln!(out, "  Framework       {}", framework.recognition.framework);
        if let Some(runtime) = &framework.runtime {
            let _ = writeln!(
                out,
                "  Runtime         {} {} (machine {:#06x}, timestamp {:#010x}, size {:#x}, \
                 checksum {:#010x})",
                crate::structured::renderable(&runtime.image),
                runtime.version,
                runtime.machine,
                runtime.identity.timestamp,
                runtime.identity.size,
                runtime.checksum,
            );
        }
        let _ = writeln!(out, "  [!] {}", framework.recognition.note);
    }

    // ---- dispatch --------------------------------------------------------
    let _ = writeln!(
        out,
        "\nDispatch table ({} major functions){}",
        report.dispatch.major_count,
        section_marker(report.dispatch.status)
    );
    if let Some(note) = &report.dispatch.note {
        let _ = writeln!(out, "  [!] {note}");
    }
    for handler in &report.dispatch.handlers {
        let _ = writeln!(
            out,
            "  {}{}",
            location(&handler.location),
            match handler.owned {
                true => "",
                // The half a reader acts on, said rather than left to be worked out by comparing
                // the address with the image base two screens up.
                false => "   (outside this driver's image)",
            }
        );
        for major in &handler.majors {
            let _ = writeln!(out, "      {major}");
        }
    }

    // ---- devices ---------------------------------------------------------
    let _ = writeln!(
        out,
        "\nDevices ({}){}",
        report.devices.device_count,
        section_marker(report.devices.status)
    );
    if let Some(note) = &report.devices.note {
        let _ = writeln!(out, "  [!] {note}");
    }
    // **The absolute claim belongs to the complete section alone**, which is the rule
    // `device_security`'s own renderer states for its link search and this did not borrow. A
    // layout that would not read comes back as an `error` section with an empty list, and "this
    // driver created no devices" is then a statement about the target derived from a failure of
    // this call -- the one reading to never print by accident.
    if report.devices.devices.is_empty() {
        let _ = match report.devices.status {
            crate::structured::SectionStatus::Ok => {
                writeln!(out, "  This driver created no devices.")
            }
            _ => writeln!(
                out,
                "  No devices were read, which is not the same as this driver having none."
            ),
        };
    }
    for device in &report.devices.devices {
        let _ = writeln!(
            out,
            "  {} {}",
            device.address,
            crate::structured::renderable(device.path.as_deref().unwrap_or(
                // **Not "unnamed", and not "not there" unless the directory was fully read.** A
                // device with no path is one *this directory* does not hold -- which already
                // covers a device filed under no name and one filed somewhere else, neither
                // distinguishable from a listing. And where the listing itself fell short it
                // covers a third: an entry nobody reached. The absolute form belongs to the
                // complete search alone, which is the rule this renderer applies to "created no
                // devices" two screens up and `device_security` applies to its link search.
                // `None` cannot reach here: a device with no path means devices exist, and
                // devices mean a listing was attempted.
                match report.devices.named_completely {
                    Some(true) | None => "(not in this directory)",
                    Some(false) => "(no path found)",
                },
            ))
        );
        // A device whose object would not read says so and stops there. **Not followed by the
        // gate**, which would print "nothing was read about this device's security" beneath a
        // line already saying nothing was read about the device at all -- two sentences for one
        // fact, the second of which sounds like a finding about a descriptor.
        if let Some(why) = &device.unread {
            let _ = writeln!(out, "    [!] {why}");
            continue;
        }
        if let (Some(device_type), Some(characteristics), Some(flags)) =
            (&device.device_type, &device.characteristics, &device.flags)
        {
            let _ = writeln!(
                out,
                "    DeviceType {device_type}  Characteristics {characteristics}{}  Flags \
                 {flags}{}",
                match device.secure_open {
                    Some(true) => " FILE_DEVICE_SECURE_OPEN",
                    _ => "",
                },
                match device.exclusive {
                    Some(true) => " DO_EXCLUSIVE",
                    _ => "",
                }
            );
        }
        // The same gate `device_security` prints, by the same code -- see `device::render_gate`.
        crate::device::render_gate(
            &mut out,
            "    ",
            device.secure_open.unwrap_or(false),
            &device.security,
            &device.security_absent,
        );
    }
    if report.devices.unnamed > 0 {
        let _ = match report.devices.named_completely {
            Some(true) | None => writeln!(
                out,
                "  {} of these are not in {}. `device_security` takes a path, so those are \
                 reachable here and not there.",
                report.devices.unnamed, report.devices.named_in
            ),
            // The listing fell short, so this count is "no path was found", not "no path
            // exists". Branching on the **directory's** own completeness rather than the section's
            // status, which is `partial` for four other reasons and would say the directory fell
            // short whenever a descriptor did.
            Some(false) => writeln!(
                out,
                "  {} of these have no path. {} was not read in full, so that is a search this \
                 call did not finish rather than a fact about those devices -- the note above \
                 says which.",
                report.devices.unnamed, report.devices.named_in
            ),
        };
    }

    // ---- framework-held callback registrations --------------------------
    if let Some(callbacks) = report
        .framework
        .as_ref()
        .and_then(|framework| framework.callbacks.as_ref())
    {
        let _ = writeln!(
            out,
            "\nFramework callbacks ({}){}",
            callbacks.callback_count,
            section_marker(callbacks.status)
        );
        let _ = writeln!(out, "  [!] {}", callbacks.note);
        if let Some(stopped) = callbacks.stopped {
            let _ = writeln!(out, "  [!] Callback recovery {}.", stopped.phrase());
        }
        for device in &callbacks.devices {
            let _ = writeln!(
                out,
                "  Device {}{}",
                device.device,
                device
                    .framework_device
                    .as_deref()
                    .map(|address| format!("  FxDevice {address}"))
                    .unwrap_or_default()
            );
            render_framework_callbacks(&mut out, "    ", &device.callbacks);
            for file in &device.file_objects {
                let _ = writeln!(out, "    File-object config {}", file.address);
                render_framework_callbacks(&mut out, "      ", &file.callbacks);
            }
            for queue in &device.queues {
                let _ = writeln!(
                    out,
                    "    Queue {}  dispatch {}",
                    queue.address, queue.dispatch
                );
                render_framework_callbacks(&mut out, "      ", &queue.callbacks);
            }
            for issue in &device.issues {
                let _ = writeln!(out, "    [!] {issue}");
            }
        }
    }

    // ---- the control codes -----------------------------------------------
    let _ = writeln!(out, "\nIOCTL map{}", section_marker(report.ioctl.status));
    if let Some(note) = &report.ioctl.note {
        let _ = writeln!(out, "  [!] {note}");
    }
    if let Some(map) = &report.ioctl.map {
        indented(&mut out, "  ", &crate::ioctl::render(map));
    }

    // ---- and the image ---------------------------------------------------
    let _ = writeln!(out, "\nHazards{}", section_marker(report.hazards.status));
    if let Some(note) = &report.hazards.note {
        let _ = writeln!(out, "  [!] {note}");
    }
    if let Some(scan) = &report.hazards.hazards {
        indented(&mut out, "  ", &crate::hazards::render(scan));
    }
    out
}

fn render_framework_callbacks(
    out: &mut String,
    indent: &str,
    callbacks: &[crate::structured::FrameworkCallback],
) {
    use std::fmt::Write as _;
    for callback in callbacks {
        let _ = writeln!(
            out,
            "{indent}{}  {}",
            framework_callback_role(callback.role),
            location(&callback.location)
        );
    }
}

fn framework_callback_role(role: crate::structured::FrameworkCallbackRole) -> &'static str {
    use crate::structured::FrameworkCallbackRole as Role;
    match role {
        Role::IoInCallerContext => "io_in_caller_context",
        Role::FileCreate => "file_create",
        Role::CxFileCreate => "cx_file_create",
        Role::FileCleanup => "file_cleanup",
        Role::FileClose => "file_close",
        Role::IoDefault => "io_default",
        Role::IoStop => "io_stop",
        Role::IoResume => "io_resume",
        Role::IoRead => "io_read",
        Role::IoWrite => "io_write",
        Role::IoDeviceControl => "io_device_control",
        Role::IoInternalDeviceControl => "io_internal_device_control",
        Role::IoCanceledOnQueue => "io_canceled_on_queue",
    }
}

/// An address with its coordinate, where there is one.
fn location(at: &crate::structured::CodeLocation) -> String {
    match (&at.module, &at.rva) {
        (Some(module), Some(rva)) => {
            format!(
                "{} {}+{rva}",
                at.address,
                crate::structured::renderable(module)
            )
        }
        // **Says which of the two it is.** An address in no loaded image and an address the
        // lookup did not answer for are different facts, and the second is about this call rather
        // than about the target -- see `CodeLocation::attribution_failed`.
        _ => match at.attribution_failed {
            true => format!("{} (not attributed)", at.address),
            false => format!("{} (in no loaded image)", at.address),
        },
    }
}

/// Another renderer's output, indented under this one's heading.
///
/// **A trailing newline is not a line**, which is the one thing to get right here: every renderer
/// in this crate ends with one, so splitting naively appends an indent to an empty last line and
/// every embedded section gains a line of trailing whitespace.
fn indented(out: &mut String, indent: &str, body: &str) {
    use std::fmt::Write as _;
    for line in body.trim_end_matches('\n').split('\n') {
        match line.is_empty() {
            true => out.push('\n'),
            false => {
                let _ = writeln!(out, "{indent}{line}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 26100 x64 layout, measured 2026-09-13 from the target's own type information on
    /// `docs/samples/081226-2187-01.dmp` (`dt nt!_DRIVER_OBJECT`).
    ///
    /// **Literal offsets here and derived offsets in production**, which is the split
    /// `a-fixture-cannot-pin-its-own-table` exists for: a fixture that computed its offsets the
    /// way the reader does would agree with the reader about a layout neither had right.
    fn layout() -> Layout {
        Layout {
            pointer: 8,
            size: 0x150,
            device_object: 0x08,
            flags: 0x10,
            driver_start: 0x18,
            driver_size: 0x20,
            driver_name: 0x38,
            driver_init: 0x58,
            driver_start_io: 0x60,
            driver_unload: 0x68,
            fast_io: 0x50,
            major_function: 0x70,
            unicode_length: 0x00,
            unicode_buffer: 0x08,
        }
    }

    /// A driver object as bytes, built the way the kernel lays one out rather than the way the
    /// reader takes one apart.
    fn driver_object(device_object: u64, image_base: u64, image_size: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x150];
        let mut put = |at: usize, value: &[u8]| bytes[at..at + value.len()].copy_from_slice(value);
        put(0x00, &4i16.to_le_bytes()); // Type: IO_TYPE_DRIVER
        put(0x02, &0x150i16.to_le_bytes()); // Size
        put(0x08, &device_object.to_le_bytes());
        put(0x18, &image_base.to_le_bytes());
        put(0x20, &image_size.to_le_bytes());
        bytes
    }

    #[test]
    fn a_driver_objects_fields_are_read_where_the_target_says_they_are() {
        let bytes = driver_object(0xffff_8000_0011_0000, 0xffff_f805_5ebf_0000, 0x1_0000);
        let driver = read_driver(0x1000, layout(), |at, len| {
            (at == 0x1000).then(|| bytes[..len].to_vec())
        })
        .expect("a driver object");

        assert_eq!(driver.device_object, 0xffff_8000_0011_0000);
        assert_eq!(driver.image_base, 0xffff_f805_5ebf_0000);
        assert_eq!(driver.image_size, 0x1_0000);
        // 0x150 - 0x70 = 0xe0, over eight: the ABI's 28, derived rather than asserted.
        assert_eq!(driver.major_function.len(), 28);
    }

    /// The dispatch table is read at the index the ABI fixes, and the index is **not** the one the
    /// reader happens to use.
    #[test]
    fn the_ioctl_handler_is_the_twenty_eighth_tables_fourteenth_entry() {
        let mut bytes = driver_object(0, 0xffff_f805_5ebf_0000, 0x1_0000);
        // Every entry distinct, so an off-by-one reads as a wrong value rather than as a pass.
        for index in 0..28usize {
            let at = 0x70 + index * 8;
            let value = 0xffff_f805_5ebf_1000 + index as u64 * 0x10;
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        let driver = read_driver(0x1000, layout(), |at, len| {
            (at == 0x1000).then(|| bytes[..len].to_vec())
        })
        .expect("a driver object");

        assert_eq!(
            driver.device_control(),
            Some(0xffff_f805_5ebf_1000 + 0x0e * 0x10),
            "IRP_MJ_DEVICE_CONTROL is index 0x0e of the table"
        );
        assert!(driver.owns(driver.device_control().unwrap()));
    }

    /// A driver whose image extent did not read owns nothing, rather than owning everything below
    /// its size.
    ///
    /// **The half-read case is the one that matters, and the first version of this test missed
    /// it.** That version used a base *and* a size of zero, where the empty range excludes every
    /// address on its own -- so it passed with the `image_base != 0` guard deleted, which is
    /// `a-test-can-pass-on-a-neighbouring-rule` exactly. What the guard is for is a driver object
    /// whose `DriverStart` would not read and whose `DriverSize` would: an image based at zero
    /// then claims every address below its size, and a kernel address is not what that catches --
    /// a *low* one is.
    ///
    /// The `image_size != 0` guard beside it is **redundant** with the strict upper bound, since
    /// an empty range contains nothing. It is kept because the pair states the intent in one
    /// place, and noted here so that nobody deleting the duplication takes the base guard with it.
    #[test]
    fn a_driver_with_no_image_extent_claims_no_address() {
        let read = |bytes: Vec<u8>| {
            move |at: u64, len: usize| (at == 0x1000).then(|| bytes[..len].to_vec())
        };
        let extentless = |base: u64, size: u32| {
            read_driver(0x1000, layout(), read(driver_object(0, base, size)))
                .expect("a driver object")
        };

        // The base did not read and the size did: the case the guard exists for.
        let half = extentless(0, 0x1_0000);
        assert!(
            !half.owns(0x100),
            "an image based at zero must not claim the addresses below its size"
        );

        // Neither read: an empty range, which the bound excludes on its own.
        assert!(!extentless(0, 0).owns(0));

        // And a real extent still answers both ways, so the guards did not simply refuse
        // everything -- without this the three assertions above are satisfied by `owns` returning
        // false unconditionally.
        let real = extentless(0xffff_f805_5ebf_0000, 0x1_0000);
        assert!(real.owns(0xffff_f805_5ebf_0000), "the base is inside");
        assert!(real.owns(0xffff_f805_5ebf_ffff), "the last byte is inside");
        assert!(
            !real.owns(0xffff_f805_5ec0_0000),
            "one past the end is outside"
        );
    }

    #[test]
    fn a_name_is_read_from_the_pool_buffer_the_object_points_at() {
        let mut bytes = driver_object(0, 0, 0);
        let name: Vec<u16> = "\\Driver\\mountmgr".encode_utf16().collect();
        let raw: Vec<u8> = name.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        bytes[0x38..0x3a].copy_from_slice(&(raw.len() as u16).to_le_bytes());
        bytes[0x40..0x48].copy_from_slice(&0x2000u64.to_le_bytes());

        let driver = read_driver(0x1000, layout(), |at, len| match at {
            0x1000 => Some(bytes[..len].to_vec()),
            0x2000 => Some(raw[..len.min(raw.len())].to_vec()),
            _ => None,
        })
        .expect("a driver object");

        assert_eq!(driver.name.as_deref(), Some("\\Driver\\mountmgr"));
    }

    /// **A name that will not read loses the name and nothing else.** The buffer is in pool, which
    /// on a dump is the ordinary thing to be missing, and refusing the whole driver over it would
    /// throw away a dispatch table that read perfectly.
    #[test]
    fn a_driver_whose_name_is_paged_out_is_still_a_driver() {
        let mut bytes = driver_object(0, 0xffff_f805_5ebf_0000, 0x1_0000);
        bytes[0x38..0x3a].copy_from_slice(&32u16.to_le_bytes());
        bytes[0x40..0x48].copy_from_slice(&0x2000u64.to_le_bytes());

        let driver = read_driver(0x1000, layout(), |at, len| {
            (at == 0x1000).then(|| bytes[..len].to_vec())
        })
        .expect("a driver object whose name would not read");

        assert_eq!(driver.name, None);
        assert_eq!(driver.image_base, 0xffff_f805_5ebf_0000);
    }

    /// A `Length` larger than any real name is clamped, not refused and not read in full.
    #[test]
    fn an_absurd_name_length_is_clamped_to_what_a_name_can_be() {
        let mut bytes = driver_object(0, 0, 0);
        bytes[0x38..0x3a].copy_from_slice(&u16::MAX.to_le_bytes());
        bytes[0x40..0x48].copy_from_slice(&0x2000u64.to_le_bytes());
        let mut asked = 0usize;

        let driver = read_driver(0x1000, layout(), |at, len| match at {
            0x1000 => Some(bytes[..len].to_vec()),
            0x2000 => {
                asked = len;
                Some([0x41, 0x00].repeat(len / 2))
            }
            _ => None,
        })
        .expect("a driver object");

        assert_eq!(asked, MAX_NAME_BYTES, "the read is bounded, not the name");
        assert_eq!(driver.name.map(|name| name.len()), Some(MAX_NAME_BYTES / 2));
    }

    /// The whole of [`Layout::check`]'s job: a layout that does not describe a driver object is
    /// refused **before** any of its offsets indexes anything.
    #[test]
    fn a_layout_that_is_not_a_driver_object_is_refused_before_it_is_used() {
        /// A named layout fault and the edit that introduces it.
        type Fault = (&'static str, fn(&mut Layout));
        let cases: &[Fault] = &[
            ("a pointer width nothing has", |l| l.pointer = 3),
            ("a size no object has", |l| l.size = 0x9000),
            ("a field past the end", |l| l.flags = 0x14e),
            ("a pointer past the end", |l| l.device_object = 0x14c),
            ("a name past the end", |l| l.driver_name = 0x14c),
            ("a table at the end", |l| l.major_function = 0x150),
            ("a table past the end", |l| l.major_function = 0x200),
        ];
        for (what, break_it) in cases {
            let mut broken = layout();
            break_it(&mut broken);
            let mut touched = false;
            let result = read_driver(0x1000, broken, |_, _| {
                touched = true;
                None
            });
            assert!(
                matches!(result, Err(DriverError::Malformed { .. })),
                "{what} should be refused: {result:?}"
            );
            assert!(!touched, "{what} was refused only after a read was issued");
        }
    }

    /// A dispatch table that would be **empty** is refused rather than reported.
    ///
    /// Its own case rather than one of the row above, because it is the one bad layout that reads
    /// successfully: `majors()` is a saturating subtraction, so an offset at the end of the object
    /// yields zero entries and a driver that handles no IRP at all -- an answer, shaped exactly
    /// like a real finding about a driver with no dispatch routines.
    #[test]
    fn a_dispatch_table_with_no_entries_is_not_a_driver_that_handles_nothing() {
        let mut empty = layout();
        empty.major_function = 0x150;
        let result = read_driver(0x1000, empty, |_, _| Some(vec![0u8; 0x150]));
        assert!(
            matches!(result, Err(DriverError::Malformed { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn an_unreadable_driver_object_names_what_could_not_be_read() {
        let result = read_driver(0xdead_0000, layout(), |_, _| None);
        assert_eq!(
            result,
            Err(DriverError::Unreadable {
                at: 0xdead_0000,
                len: 0x150
            })
        );
    }

    /// A short read is an unreadable object, not a structure padded with zeros.
    #[test]
    fn a_short_read_is_not_a_driver_object_with_zeros_on_the_end() {
        let result = read_driver(0x1000, layout(), |_, _| Some(vec![0u8; 0x100]));
        assert!(matches!(result, Err(DriverError::Unreadable { .. })));
    }

    // ---- the device chain -------------------------------------------------

    /// Every device on these links belongs to the driver under test; the foreign case has a
    /// helper of its own below, so no test gets that property by accident.
    const OURS: u64 = 0x9000;

    fn owned(next: u64) -> Owned {
        Owned {
            next,
            owner: Owner {
                driver: OURS,
                is_this_driver: true,
            },
        }
    }

    fn chain_of(links: &[(u64, Option<u64>)]) -> impl FnMut(u64) -> Option<Owned> + '_ {
        move |at| {
            links
                .iter()
                .find(|(device, _)| *device == at)
                .and_then(|(_, next)| next.map(owned))
        }
    }

    #[test]
    fn a_device_chain_is_followed_to_its_end() {
        let links = [(0x100, Some(0x200)), (0x200, Some(0x300)), (0x300, Some(0))];
        let chain = device_chain(0x100, chain_of(&links), || None);
        assert_eq!(chain.devices, vec![0x100, 0x200, 0x300]);
        assert_eq!(chain.stopped, None);
    }

    #[test]
    fn a_driver_with_no_devices_has_an_empty_chain_rather_than_a_halt() {
        let chain = device_chain(0, |_| None, || None);
        assert!(chain.devices.is_empty());
        assert_eq!(chain.stopped, None, "no devices is an answer, not a stop");
    }

    /// **A chain that leaves its driver stops there.**
    ///
    /// `_DEVICE_OBJECT::DriverObject` is the authoritative answer to who owns a device, and this
    /// walk reads it on every device anyway -- so a `NextDevice` pointing at a readable device
    /// owned by somebody else was followed, and that device's fields, its security descriptor and
    /// the rest of *its* chain came back reported as this driver's. For a tool whose output is a
    /// statement about who may open what, that is the worst direction to be wrong in.
    ///
    /// **The foreign device is not listed.** The three halts beside this one report a device and
    /// then stop; this one stops *before* the device, because the device is real and the claim
    /// that it belongs here is what is false.
    #[test]
    fn a_chain_that_leaves_its_driver_stops_at_the_boundary() {
        const THEIRS: u64 = 0xdead_0000;
        let foreign = |next: u64| Owned {
            next,
            owner: Owner {
                driver: THEIRS,
                is_this_driver: false,
            },
        };

        // One of ours, then one that says another driver owns it. **`owner` describes the device
        // the closure was handed**, not the one it points at -- which is the thing the first
        // version of this test got wrong in the same direction as the code, so it asserted the
        // defect as the expected answer.
        let chain = device_chain(
            0x100,
            |at| match at {
                0x100 => Some(owned(0x200)),
                0x200 => Some(foreign(0x300)),
                _ => Some(owned(0)),
            },
            || None,
        );

        assert_eq!(
            chain.devices,
            vec![0x100],
            "the foreign device is **not** on this driver's list -- it is real, and the only false \
             thing available is listing it here. Anything in `devices` is read by the gate pass, \
             so leaving it in publishes another driver's security descriptor as this driver's"
        );
        assert_eq!(
            chain.stopped,
            Some(ChainHalt::Foreign {
                at: 0x200,
                owner: THEIRS
            }),
            "and the halt names it, and which driver claimed it, so nothing is silently dropped"
        );

        // **A foreign head yields nothing at all**, which the case above cannot show: with one of
        // ours in front, an off-by-one still produces a plausible list.
        let all_theirs = device_chain(0x100, |_| Some(foreign(0x200)), || None);
        assert!(
            all_theirs.devices.is_empty(),
            "a chain whose first device belongs to someone else lists none of it: {:?}",
            all_theirs.devices
        );

        // And the unreadable case is unchanged: that device **is** recorded, because it is this
        // driver's and only what it says about itself is missing. Asserted here because the fix
        // moved the `push` into the match, where it would have been easy to move both.
        let unreadable = device_chain(0x100, |_| None, || None);
        assert_eq!(unreadable.devices, vec![0x100]);
        assert_eq!(unreadable.stopped, Some(ChainHalt::Unreadable));
    }

    /// **A ring is reported as a ring**, and the device that closes it is not listed twice.
    #[test]
    fn a_circular_chain_stops_rather_than_running_for_ever() {
        let links = [(0x100, Some(0x200)), (0x200, Some(0x100))];
        let chain = device_chain(0x100, chain_of(&links), || None);
        assert_eq!(chain.devices, vec![0x100, 0x200]);
        assert_eq!(chain.stopped, Some(ChainHalt::Cycle));
    }

    /// The cap and the visited-set catch **different** shapes, which is why there are two.
    ///
    /// A chain whose every link is a fresh address never repeats, so the set never fires; without
    /// the cap this walk would follow it until the target ran out of addresses.
    #[test]
    fn a_chain_that_never_repeats_an_address_is_still_bounded() {
        let chain = device_chain(0x1000, |at| Some(owned(at + 0x100)), || None);
        assert_eq!(chain.devices.len(), MAX_DEVICES);
        assert_eq!(chain.stopped, Some(ChainHalt::Capped));
    }

    /// An unreadable device is **on** the chain and ends it: the device exists, and what it says
    /// about itself is what is missing.
    #[test]
    fn an_unreadable_device_is_a_link_that_was_seen_and_not_followed() {
        let links = [(0x100, Some(0x200))];
        let chain = device_chain(0x100, chain_of(&links), || None);
        assert_eq!(chain.devices, vec![0x100, 0x200]);
        assert_eq!(chain.stopped, Some(ChainHalt::Unreadable));
    }

    // ---- the dispatch report ----------------------------------------------

    /// A coordinate with no engine behind it, so the grouping is what is under test.
    fn at(address: u64) -> crate::structured::CodeLocation {
        crate::structured::CodeLocation {
            address: crate::structured::addr(address),
            module: Some("mydriver".to_string()),
            rva: Some(format!("{address:#x}")),
            attribution_failed: false,
        }
    }

    /// A driver whose dispatch table is `handlers`, with a real image extent behind it.
    fn with_table(handlers: &[u64]) -> Driver {
        Driver {
            name: None,
            image_base: 0x1000,
            image_size: 0x1_0000,
            flags: 0,
            init: 0,
            start_io: 0,
            unload: 0,
            fast_io: 0,
            device_object: 0,
            major_function: handlers.to_vec(),
        }
    }

    /// A `locate` that puts every address in `module`, for the framework tells below.
    fn located_in(module: &'static str) -> impl FnMut(u64) -> crate::structured::CodeLocation {
        move |address| crate::structured::CodeLocation {
            address: crate::structured::addr(address),
            module: Some(module.to_string()),
            rva: Some(format!("{address:#x}")),
            attribution_failed: false,
        }
    }

    /// **The measured shape of a KMDF driver's table**: every one of the 28 entries in the
    /// framework's image, because `Wdf01000!FxDriver::Initialize` writes all of them.
    #[test]
    fn a_dispatch_table_entirely_in_the_framework_says_so() {
        let section = dispatch_section(
            &with_table(&[0xffff_f805_1234_0000; 28]),
            located_in("Wdf01000"),
        );
        let (framework, image) = dispatch_framework(&section)
            .expect("a table wholly inside Wdf01000 is the framework's");
        assert_eq!(framework.name(), "kmdf");
        assert_eq!(
            image, "Wdf01000",
            "the module that matched is named, because the match was by name"
        );
    }

    #[test]
    fn a_kernel_dispatch_table_mixing_kmdf_and_umdf_says_nothing_in_either_order() {
        for table in [[0x1000, 0x2000].repeat(14), [0x2000, 0x1000].repeat(14)] {
            let section = dispatch_section(&with_table(&table), |address| {
                let module = if address == 0x1000 {
                    "Wdf01000"
                } else {
                    "WUDFx02000"
                };
                located_in(module)(address)
            });
            assert_eq!(dispatch_framework(&section), None);
        }
    }

    /// **One entry of its own is enough to not be it**, which is the strictness the loose rule would
    /// lose: a WDM filter forwarding a single major function into a framework image is a filter, and
    /// reporting it as a framework driver would put the framework's note on a driver whose other 27
    /// entries are its own.
    #[test]
    fn a_table_with_one_entry_of_its_own_is_not_the_frameworks() {
        let mut table = [0xffff_f805_1234_0000u64; 28];
        table[0x0e] = 0x2000;
        // The driver's own entry has to locate to the driver, or this test would pass on the wrong
        // half of the rule -- every entry being in *one* image rather than in the framework's.
        let mut n = 0;
        let section = dispatch_section(&with_table(&table), |address| {
            n += 1;
            let _ = n;
            match address {
                0x2000 => at(address),
                _ => located_in("Wdf01000")(address),
            }
        });
        assert_eq!(dispatch_framework(&section), None);
    }

    /// An unattributed entry is not a framework entry, and must not be read as one by an `all` that
    /// never saw a module.
    #[test]
    fn a_table_whose_entries_name_no_module_says_nothing() {
        let section = dispatch_section(&with_table(&[0xffff_f805_1234_0000; 28]), |address| {
            crate::structured::CodeLocation {
                address: crate::structured::addr(address),
                module: None,
                rva: None,
                attribution_failed: true,
            }
        });
        assert_eq!(dispatch_framework(&section), None);
    }

    /// The third cause, in the sentence a caller reads. **All three arms**, because the two-cause
    /// version was not wrong about its two -- it was wrong about the one it did not have, and a test
    /// for the new arm alone would not notice the old ones being lost.
    #[test]
    fn a_handler_in_the_framework_is_explained_as_one() {
        let whole = (crate::framework::Framework::Kmdf, "Wdf01000".to_string());
        let kmdf = foreign_dispatch_note("0xfffff8051234abcd", Some("Wdf01000"), Some(&whole));
        assert!(
            kmdf.contains("KMDF") && kmdf.contains("`framework`"),
            "names the framework and points at the field that explains it: {kmdf}"
        );
        assert!(
            !kmdf.contains("filter forwarding"),
            "and does not also offer the two causes it is not: {kmdf}"
        );
        let wdm = foreign_dispatch_note("0xfffff8051234abcd", Some("someotherdriver"), None);
        assert!(
            wdm.contains("kernel's stub") && wdm.contains("filter forwarding"),
            "a handler in a driver still gets the two causes it may be: {wdm}"
        );
        // An entry nothing could attribute gets the same two: they are what is left, and the
        // framework arm is the one that needs evidence.
        assert_eq!(wdm, foreign_dispatch_note("0xfffff8051234abcd", None, None));
    }

    /// **One forwarded entry is not a framework driver's table**, which is the reading the first
    /// version of this note got wrong: a WDM filter sending only `IRP_MJ_DEVICE_CONTROL` into a KMDF
    /// driver below it has one framework entry and 27 of its own, `dispatch_framework` refuses it,
    /// and the note claimed the whole table *and* pointed at a `framework` field the refusal had
    /// left absent.
    #[test]
    fn one_forwarded_entry_claims_nothing_about_the_rest_of_the_table() {
        let note = foreign_dispatch_note("0xfffff8051234abcd", Some("Wdf01000"), None);
        assert!(
            note.contains("Wdf01000") && note.contains("was not read as the framework's"),
            "names the framework this entry reaches and says what it does not cover: {note}"
        );
        // **Not read as, rather than is not.** `dispatch_framework` also refuses a table holding an
        // entry it could attribute to no image at all, and that entry may well be the framework's --
        // so the clause claims nothing about the other entries' contents.
        assert!(
            !note.contains("does not") && !note.contains("is not"),
            "and makes no claim about what the other entries are: {note}"
        );
        assert!(
            !note.contains("whole table") && !note.contains("`framework`"),
            "and claims neither the table nor a field that may not be there: {note}"
        );
        // And the same guard the other way round: a table recognised as one framework's with the
        // IOCTL entry in a module that is not it is neither reading.
        let elsewhere = (crate::framework::Framework::Kmdf, "Wdf01000".to_string());
        let other = foreign_dispatch_note("0x1000", Some("someotherdriver"), Some(&elsewhere));
        assert!(other.contains("kernel's stub"), "{other}");
    }

    /// **The rendered half carries the note too**, which is the half that is easy to leave out:
    /// a structured-aware client is served `structuredContent` instead of the text, so a
    /// qualification in one and not the other is one half the clients never see. And it is printed
    /// **above** the dispatch table it qualifies.
    #[test]
    fn a_rendered_survey_qualifies_the_table_before_printing_it() {
        use crate::structured as s;
        let plain = || surveyed(Vec::new(), s::SectionStatus::Ok, Some(true));
        let mut report = plain();
        report.framework = compose_framework(
            Some((crate::framework::Framework::Kmdf, "Wdf01000".to_string())),
            None,
        )
        .map(Into::into);
        let text = render(&report);
        let framework = text
            .find("Framework")
            .expect("the framework is named in the rendering");
        let note = text.find("KMDF driver").expect("and so is what it means");
        let table = text
            .find("Dispatch table")
            .expect("the table it qualifies is still there");
        assert!(
            framework < note && note < table,
            "the qualification arrives before the table it is about:\n{text}"
        );
        // And a WDM driver's rendering gains nothing at all.
        assert!(!render(&plain()).contains("Framework"));
    }

    #[test]
    fn a_rendered_callback_recovery_carries_its_stop_reason() {
        use crate::structured as s;
        let mut report = surveyed(Vec::new(), s::SectionStatus::Ok, Some(true));
        let mut framework: s::DriverSurfaceFramework = compose_framework(
            Some((crate::framework::Framework::Kmdf, "Wdf01000".to_string())),
            None,
        )
        .expect("the dispatch tell fired")
        .into();
        framework.callbacks = Some(s::FrameworkCallbackRecovery {
            status: s::SectionStatus::Partial,
            note: "registered candidates recovered before attribution stopped".to_string(),
            devices: Vec::new(),
            callback_count: 0,
            cap_hit: false,
            stopped: Some(s::WalkHalt::Interrupted),
        });
        report.framework = Some(framework);

        let text = render(&report);
        assert!(
            text.contains("Callback recovery was interrupted."),
            "{text}"
        );
    }

    /// Either tell alone, and both together. The case this is for is the hazard scan not running:
    /// the import tell is then absent and the table's is the whole answer.
    #[test]
    fn a_survey_reports_whichever_tell_fired() {
        use crate::structured::FrameworkTell as Tell;
        // The scan's own answer, as `driver_hazards` builds it: the import tell and a table
        // nothing read.
        let imported = crate::framework::client_report(
            crate::framework::Framework::Kmdf,
            true,
            crate::framework::Table::Unread,
        );
        let dispatched = || Some((crate::framework::Framework::Kmdf, "Wdf01000".to_string()));

        let both = compose_framework(dispatched(), Some(&imported)).expect("both tells fired");
        assert_eq!(both.tells, vec![Tell::BindImport, Tell::DispatchTable]);
        assert_eq!(both.dispatch_image.as_deref(), Some("Wdf01000"));

        let table_only = compose_framework(dispatched(), None).expect("the table alone");
        assert_eq!(table_only.tells, vec![Tell::DispatchTable]);
        assert_eq!(table_only.dispatch_image.as_deref(), Some("Wdf01000"));

        let import_only = compose_framework(None, Some(&imported)).expect("the import alone");
        assert_eq!(import_only.tells, vec![Tell::BindImport]);
        assert_eq!(
            import_only.dispatch_image, None,
            "nothing recognised a table, so nothing names the image one dispatches through"
        );
        // **And the survey's own sentence, not the scan's.** This arm used to clone the scan's whole
        // report, note included -- and that note's business is an answer that read no dispatch table,
        // which a survey always does: a caller was told nothing had read the entries printed
        // immediately below and sent off to go and read them. The tells agree because the *evidence*
        // agrees; what differs is what each answer read about the table.
        assert_ne!(
            import_only.note, imported.note,
            "a survey that read the table must not be served the scan's no-table sentence"
        );
        assert!(
            import_only
                .note
                .contains("were** read and are in this answer"),
            "{}",
            import_only.note
        );
        assert!(
            imported.note.contains("Nothing in this answer read"),
            "and the scan's own answer keeps saying so: {}",
            imported.note
        );

        assert_eq!(compose_framework(None, None), None);
    }

    /// **The shape of a real dispatch table**: three of the driver's own routines and a kernel
    /// stub on everything else, grouped so the three are what you read.
    #[test]
    fn a_dispatch_table_is_grouped_by_the_routine_each_major_reaches() {
        const STUB: u64 = 0xffff_f805_0000_0000;
        let mut table = [STUB; 28];
        table[0x00] = 0x2000; // IRP_MJ_CREATE
        table[0x02] = 0x2000; // IRP_MJ_CLOSE, same routine
        table[0x0e] = 0x3000; // IRP_MJ_DEVICE_CONTROL
        let driver = with_table(&table);

        let section = dispatch_section(&driver, at);

        assert_eq!(section.major_count, 28);
        assert_eq!(
            section.handlers.len(),
            3,
            "two of the driver's routines and the stub, not 28 rows: {:#?}",
            section.handlers
        );
        // Order is the order each handler is **first** reached, which is the order the table holds.
        assert_eq!(
            section.handlers[0].majors,
            vec!["0x00 IRP_MJ_CREATE", "0x02 IRP_MJ_CLOSE"]
        );
        assert!(section.handlers[0].owned);
        assert_eq!(
            section.handlers[1].majors.len(),
            25,
            "every major that reaches the stub is on the stub's row"
        );
        assert!(
            !section.handlers[1].owned,
            "the kernel's stub is outside this driver's image, which is the half a reader acts on"
        );
        assert_eq!(
            section.handlers[2].majors,
            vec!["0x0e IRP_MJ_DEVICE_CONTROL"]
        );

        // And the one entry a caller feeds to `ioctl_map`.
        assert_eq!(
            section.device_control.map(|at| at.address),
            Some(crate::structured::addr(0x3000))
        );
    }

    /// **No entry is dropped, the null ones included.** The I/O manager fills an unhandled major
    /// with its own stub rather than leaving it empty, so a null entry is a driver object that has
    /// been written to -- which is the thing not to quietly omit.
    #[test]
    fn a_null_dispatch_entry_is_a_row_rather_than_a_gap() {
        let mut table = [0x2000u64; 28];
        table[0x03] = 0;
        let section = dispatch_section(&with_table(&table), at);

        let majors: Vec<&String> = section
            .handlers
            .iter()
            .flat_map(|one| &one.majors)
            .collect();
        assert_eq!(majors.len(), 28, "every major is accounted for: {majors:?}");
        assert!(
            section
                .handlers
                .iter()
                .any(|one| one.majors == vec!["0x03 IRP_MJ_READ"]),
            "the null entry is its own row: {:#?}",
            section.handlers
        );
    }

    /// A null IOCTL entry yields **no** `device_control`, rather than a coordinate at zero.
    #[test]
    fn a_null_ioctl_entry_is_not_an_address_to_map() {
        let mut table = [0x2000u64; 28];
        table[IRP_MJ_DEVICE_CONTROL] = 0;
        let section = dispatch_section(&with_table(&table), at);
        assert!(
            section.device_control.is_none(),
            "zero is not something to feed `ioctl_map`: {:?}",
            section.device_control
        );
    }

    /// A table longer than the published name list numbers the extra entries rather than naming
    /// them, and **never** borrows a neighbour's name.
    #[test]
    fn a_major_past_the_published_names_is_numbered_and_not_named() {
        assert_eq!(major_label(0x0e), "0x0e IRP_MJ_DEVICE_CONTROL");
        assert_eq!(
            major_label(0x1b),
            "0x1b IRP_MJ_PNP",
            "the last published one"
        );
        assert_eq!(
            major_label(0x1c),
            "0x1c",
            "a build with a longer table is a thing to notice, and a made-up label on the entry \
             that would say so is the one answer worse than no label"
        );
    }

    // ---- the rendering ----------------------------------------------------

    fn rendered(devices: Vec<crate::structured::SurfaceDevice>) -> String {
        rendered_with(devices, crate::structured::SectionStatus::Ok, Some(true))
    }

    /// **The status and the directory's completeness are separate arguments**, because they are
    /// separate facts: a section is `partial` for five reasons and only one of them is the
    /// listing. Passing one and inferring the other is what the test below exists to stop.
    fn rendered_with(
        devices: Vec<crate::structured::SurfaceDevice>,
        devices_status: crate::structured::SectionStatus,
        named_completely: Option<bool>,
    ) -> String {
        render(&surveyed(devices, devices_status, named_completely))
    }

    /// The same fixture as a **value**, for the one test that varies a field after building it.
    fn surveyed(
        devices: Vec<crate::structured::SurfaceDevice>,
        devices_status: crate::structured::SectionStatus,
        named_completely: Option<bool>,
    ) -> crate::structured::DriverSurface {
        use crate::structured as s;
        s::DriverSurface {
            images: Vec::new(),
            // Nothing was stopped, which is what every fixture here is about.
            not_started: None,
            driver: "\\Driver\\mydriver".to_string(),
            address: s::addr(0x9000),
            name: Some("\\Driver\\mydriver".to_string()),
            module: Some("mydriver".to_string()),
            image_base: s::addr(0x1000),
            image_size: "0x10000".to_string(),
            unload: None,
            framework: None,
            dispatch: dispatch_section(&with_table(&[0x2000; 28]), at),
            devices: s::DevicesSection {
                status: devices_status,
                note: None,
                device_count: devices.len(),
                unnamed: devices.iter().filter(|one| one.path.is_none()).count(),
                devices,
                named_in: "\\Device".to_string(),
                named_completely,
            },
            ioctl: s::IoctlSection {
                status: s::SectionStatus::Unavailable,
                note: Some("no IOCTL handler".to_string()),
                map: None,
            },
            hazards: s::HazardsSection {
                status: s::SectionStatus::Ok,
                note: None,
                hazards: None,
            },
        }
    }

    fn a_device(path: Option<&str>) -> crate::structured::SurfaceDevice {
        crate::structured::SurfaceDevice {
            address: crate::structured::addr(0x5000),
            path: path.map(str::to_string),
            unread: None,
            device_type: Some("0x0022".to_string()),
            characteristics: Some("0x00000100".to_string()),
            secure_open: Some(true),
            flags: Some("0x00000040".to_string()),
            exclusive: Some(false),
            security: None,
            security_absent: Some("nothing was read".to_string()),
        }
    }

    /// **A device with no path is not called unnamed.**
    ///
    /// The rule this pins is the one the field's own doc comment states: an absent path covers a
    /// device the object manager filed under no name *and* one filed in a different directory, and
    /// a listing of one directory cannot tell them apart. Calling it "unnamed" picks the first,
    /// which on a measured 26100 guest would be wrong for some unknown share of the 66 devices
    /// that carry no name -- because that measurement counted object headers, and this counts a
    /// directory.
    #[test]
    fn a_device_with_no_path_is_not_reported_as_one_with_no_name() {
        let out = rendered(vec![a_device(None)]);
        assert!(
            !out.contains("unnamed") && !out.contains("no name"),
            "a directory listing cannot say a device is unnamed: {out}"
        );
        assert!(
            out.contains("(not in this directory)"),
            "it says what was searched instead: {out}"
        );
    }

    // ---- the descriptor pass ----------------------------------------------

    /// A device with the fields a gate is read from, and nothing else that matters here.
    fn gate_device(security_descriptor: Option<u64>) -> crate::device::Device {
        crate::device::Device {
            device_type: 0x22,
            characteristics: 0,
            secure_open: false,
            exclusive: false,
            flags: 0,
            driver: 0x9000,
            next: 0,
            security_descriptor,
        }
    }

    /// **The clock is polled between devices, not once before the pass.**
    ///
    /// The rule review added, and the one this whole function was moved out of `worker.rs` to make
    /// testable: reading the gates is several target reads per device, up to `MAX_DEVICES` times,
    /// so an unpolled pass keeps a session busy long after its caller stopped waiting. Before the
    /// move it lived where nothing without a `DebugEngine` could reach it.
    #[test]
    fn the_descriptor_pass_stops_reading_when_the_clock_runs_out() {
        let chain = [0x100, 0x200, 0x300, 0x400];
        let reads = std::cell::Cell::new(0usize);
        let polls = std::cell::Cell::new(0usize);

        let gates = device_gates(
            &chain,
            |_| None,
            // **Carrying a descriptor**, or there would be nothing for the halt to prevent: a
            // device with a null field is answered from what the chain walk already read, halt or
            // no halt, which is the rule the test below this one pins.
            |_| Some(gate_device(Some(0xdead))),
            |_| {
                reads.set(reads.get() + 1);
                crate::device::Security::Absent
            },
            || {
                polls.set(polls.get() + 1);
                (polls.get() > 2).then_some(Halt::Deadline)
            },
        );

        assert_eq!(reads.get(), 2, "it stopped reading rather than reading on");
        assert_eq!(gates.stopped, Some(Halt::Deadline));
        // **Every device is still listed**, which is the other half of the rule: they are on the
        // chain, and dropping the ones after the halt would report a driver with fewer devices
        // than it has.
        assert_eq!(gates.devices.len(), 4, "the chain's length is unchanged");

        // **And each keeps the fields the chain walk already read.** The halt costs the gate and
        // nothing else -- an earlier version replaced these with `unread` devices and threw away a
        // `device_type`, a `Characteristics` and a `secure_open` that were in hand, telling a
        // caller they had never been read.
        assert_eq!(
            gates.unread_devices, 0,
            "none of these objects failed to read; only their gates went unasked"
        );
        for late in &gates.devices[2..] {
            assert!(late.unread.is_none(), "its object read perfectly: {late:?}");
            assert_eq!(
                late.device_type.as_deref(),
                Some("0x0022"),
                "the cached fields survive the halt: {late:?}"
            );
            let why = late.security_absent.as_deref().unwrap_or_default();
            assert!(
                why.contains("ran out of time"),
                "and the gate says this call stopped: {why}"
            );
            assert!(
                !why.contains("carries no security descriptor"),
                "never that the device carries none, which is the opposite claim and the \
                 permissive one: {why}"
            );
        }
    }

    /// **A break and a deadline are two answers, and the message says which.**
    ///
    /// They send a reader to different places: a deadline is the call timeout, an interrupt is
    /// their own request. The first version of this message offered both -- "ran out of time or
    /// was interrupted" -- which commits to neither, and the field carrying the reason was
    /// unread in production, which is what `cargo clippy` noticed. It is the same distinction
    /// `worker::attribution_stop` states in as many words for its own poll.
    #[test]
    fn a_break_and_a_deadline_do_not_read_alike() {
        let cut_off_by = |why: Halt| {
            let gates = device_gates(
                &[0x100],
                |_| None,
                // **Carrying a descriptor**, or the halt never applies: a device with a null field
                // is answered from what the chain walk already read, which is the neighbouring
                // rule and is pinned by its own test.
                |_| Some(gate_device(Some(0xdead))),
                |_| crate::device::Security::Absent,
                || Some(why),
            );
            gates.devices[0]
                .security_absent
                .clone()
                .expect("a gate the halt cut off")
        };

        let deadline = cut_off_by(Halt::Deadline);
        let interrupted = cut_off_by(Halt::Interrupted);
        assert!(deadline.contains("ran out of time"), "{deadline}");
        assert!(interrupted.contains("was interrupted"), "{interrupted}");
        assert_ne!(
            deadline, interrupted,
            "one message for both halts is a message that commits to neither remedy"
        );
        for message in [&deadline, &interrupted] {
            assert!(
                !message.contains(" or "),
                "and neither offers the reader both: {message}"
            );
        }
    }

    /// **A descriptor the halt stopped short of is a descriptor the device *has*.**
    ///
    /// The chain pass reads the whole `_DEVICE_OBJECT`, so a non-null `SecurityDescriptor` field
    /// establishes two things before the gate pass starts: that the device carries one, and where.
    /// Only its contents are unknown. The first version of this outcome carried neither -- it held
    /// the halt alone and its sentence said "whether it carries one is not something this
    /// answered", giving away both, and reading as the *permissive* case (an object with no
    /// descriptor) rather than as a guarded one this call ran out of time to decode.
    ///
    /// That was the fourth consecutive round of review on this seam, each one a different fact the
    /// gate pass still had and the report gave away. `Unattempted` carrying `at` is what closes it:
    /// every variant of `Security` now holds everything known where it is built, so there is no
    /// known fact left for one to drop.
    #[test]
    fn a_descriptor_not_read_says_the_device_carries_one() {
        const AT: u64 = 0xffff_8680_fc69_12a0;
        let gates = device_gates(
            &[0x100],
            |_| None,
            |_| Some(gate_device(Some(AT))),
            |_| panic!("the halt fired, so nothing should be fetched"),
            || Some(Halt::Deadline),
        );

        let why = gates.devices[0]
            .security_absent
            .as_deref()
            .unwrap_or_default();
        assert!(
            why.contains(&format!("{AT:#018x}")),
            "the address the chain pass read is kept, so a reader can go and look: {why}"
        );
        assert!(
            why.contains("does carry one"),
            "and presence is stated, that being known too: {why}"
        );
        assert!(
            !why.contains("whether it carries"),
            "never as an open question -- that reads as the permissive case, which is the \
             opposite of what was established: {why}"
        );
        assert!(
            why.contains("ran out of time"),
            "with the reason it went unread, which is this call rather than the device: {why}"
        );
        // It is not a gate that *failed*: nothing tried. The section says so through `stopped`.
        assert_eq!(gates.unread_gates, 0);
        assert_eq!(gates.stopped, Some(Halt::Deadline));
    }

    /// **A descriptor already known absent stays known, halt or no halt.**
    ///
    /// The chain pass reads the whole `_DEVICE_OBJECT`, `SecurityDescriptor` field included, so a
    /// null one is a fact in hand rather than a read still owed. Reporting it as unattempted after
    /// a halt would say the survey does not know whether the device carries a descriptor when it
    /// does know -- and would make the section partial over a read that was never owed.
    ///
    /// Matching on the field in `device_gates` rather than leaving it to `gate_of` is also what
    /// makes "no target read after the halt" structural: the closure is called only when there is
    /// something to fetch, so the property does not rest on the closure promising not to read.
    #[test]
    fn a_descriptor_already_known_absent_is_not_made_unknown_by_a_halt() {
        let asked = std::cell::Cell::new(0usize);
        let gates = device_gates(
            &[0x100],
            |_| None,
            |_| Some(gate_device(None)),
            |_| {
                asked.set(asked.get() + 1);
                crate::device::Security::Absent
            },
            || Some(Halt::Deadline),
        );

        assert_eq!(asked.get(), 0, "there was nothing to fetch, so nothing was");
        let why = gates.devices[0]
            .security_absent
            .as_deref()
            .unwrap_or_default();
        assert!(
            why.contains("carries no security descriptor"),
            "the field was read and was null, which is an answer: {why}"
        );
        assert!(
            !why.contains("ran out of time"),
            "and not a question this call failed to ask: {why}"
        );
        assert_eq!(
            gates.unread_gates, 0,
            "so it counts against nothing, and the section stays whole on its account"
        );
    }

    /// **Only a descriptor that would not read counts against the section.**
    ///
    /// The three outcomes are not interchangeable. A device carrying none is an *answer* -- and a
    /// branch no measured device has reached -- so counting it would report a complete section as
    /// partial on the strength of something that did not happen. This is the same distinction
    /// `security_absent` carries, applied to a count instead of a sentence.
    #[test]
    fn a_device_carrying_no_descriptor_is_not_a_gate_that_failed_to_read() {
        let chain = [0x100, 0x200, 0x300];
        let seen = std::cell::Cell::new(0usize);
        let gates = device_gates(
            &chain,
            |_| None,
            |_| Some(gate_device(Some(0xdead))),
            |_| {
                seen.set(seen.get() + 1);
                match seen.get() {
                    1 => crate::device::Security::Absent,
                    2 => crate::device::Security::Failed {
                        at: 0xdead,
                        why: crate::sd::SdError::Unreadable {
                            at: 0xdead,
                            len: 20,
                        },
                    },
                    _ => crate::device::Security::Read {
                        at: 0xbeef,
                        descriptor: crate::sd::Descriptor {
                            revision: 1,
                            control: 0,
                            owner: None,
                            group: None,
                            dacl: None,
                            sacl: None,
                        },
                    },
                }
            },
            || None,
        );

        assert_eq!(
            gates.unread_gates, 1,
            "the one whose bytes would not read, and not the one carrying none"
        );
        assert_eq!(gates.unread_devices, 0, "every device object itself read");
        assert_eq!(gates.stopped, None);
    }

    /// A device whose object would not read is listed, counted, and **not** a failed gate.
    #[test]
    fn a_device_object_that_would_not_read_is_not_counted_as_an_unread_gate() {
        let gates = device_gates(
            &[0x100],
            |_| None,
            |_| None,
            |_| crate::device::Security::Absent,
            || None,
        );
        assert_eq!(gates.devices.len(), 1, "it is still on the chain");
        assert_eq!(gates.unread_devices, 1);
        assert_eq!(
            gates.unread_gates, 0,
            "there was no descriptor field to find unreadable -- the object itself did not read"
        );
    }

    /// **"This driver created no devices" is the complete section's sentence alone.**
    ///
    /// `driver_devices` answers `error` with an empty list when the device layout will not read,
    /// and the renderer printed the absolute claim for it -- a statement about the target derived
    /// from a failure of this call, which is the one reading never to print by accident. The rule
    /// is not new here: `device_security`'s own renderer reserves its absolute sentence for a
    /// `LinkSearch::Complete` search and says why, and this did not borrow it.
    #[test]
    fn only_a_complete_device_section_may_say_the_driver_created_none() {
        use crate::structured::SectionStatus as S;

        let complete = rendered_with(Vec::new(), S::Ok, Some(true));
        assert!(
            complete.contains("This driver created no devices."),
            "a section that read everything and found nothing says so: {complete}"
        );

        for short in [S::Partial, S::Unavailable, S::Error] {
            let out = rendered_with(Vec::new(), short, Some(true));
            assert!(
                !out.contains("created no devices"),
                "{short:?} with an empty list is a section that did not read, not a driver with \
                 no devices: {out}"
            );
            assert!(
                out.contains("No devices were read"),
                "and it says which it is rather than saying nothing: {out}"
            );
        }
    }

    /// **A device whose object would not read says so in its own field, and leaves
    /// `security_absent` alone.**
    ///
    /// That field carries two outcomes about the *descriptor* -- carries none, or carries one
    /// whose bytes would not read -- told apart by their reason string, and a caller is documented
    /// as branching on that string. A third outcome put in there would be branched on by the same
    /// caller and mean something else entirely, which is the shape `device_security` spent six
    /// review rounds taking back out of one sentence. The first version of this walk did exactly
    /// that.
    ///
    /// The numeric fields go **absent** rather than empty for the same reason in miniature: a
    /// caller parsing `device_type` as hex can act on a missing field and cannot act on `""`.
    #[test]
    fn a_device_that_would_not_read_does_not_borrow_the_descriptors_field_to_say_so() {
        let device = crate::device::unread_device(
            crate::structured::addr(0x5000),
            Some("\\Device\\mydevice".to_string()),
            "the device object could not be read".to_string(),
        );

        assert!(device.unread.is_some(), "it says so in its own field");
        assert!(
            device.security_absent.is_none(),
            "and not in the descriptor's, which carries two other outcomes a caller branches on \
             by reading the string: {:?}",
            device.security_absent
        );
        for absent in [
            device.device_type.is_none(),
            device.characteristics.is_none(),
            device.flags.is_none(),
        ] {
            assert!(
                absent,
                "an unread field is absent rather than an empty string"
            );
        }
        // The address and the path survive, which is the whole reason such a device is reported at
        // all rather than dropped from the chain.
        assert_eq!(device.address, crate::structured::addr(0x5000));
        assert_eq!(device.path.as_deref(), Some("\\Device\\mydevice"));

        // And it renders as **one** sentence. Falling through to the gate would print "nothing was
        // read about this device's security" under a line already saying nothing was read about
        // the device -- two sentences for one fact, the second sounding like a finding about a
        // descriptor that was never reached.
        let out = rendered(vec![device]);
        assert!(out.contains("the device object could not be read"), "{out}");
        assert!(
            !out.contains("nothing was read about this device's security"),
            "a device that did not read has no descriptor to report on: {out}"
        );
    }

    /// **A name the target chose cannot forge a line of this report.**
    ///
    /// This tool is pointed at hostile drivers on purpose, and `DriverName` is a string the driver
    /// gave the I/O manager. Printed raw into a line-oriented result, a name holding a newline
    /// writes whatever follows it as a line of the report -- a section heading, an "IOCTL map" with
    /// no findings under it, a "Sensitive imports: none". `structuredContent` stays correct, and a
    /// client showing the text does not.
    ///
    /// The escaping is `structured::renderable`, which this crate already applied at nine sites in
    /// `worker.rs` and at none in the four renderers it had extracted to be engine-free -- this one
    /// among them.
    #[test]
    fn a_driver_name_cannot_write_a_line_of_its_own_report() {
        use crate::structured as s;
        let report = |name: &str, module: &str| {
            render(&s::DriverSurface {
                images: Vec::new(),
                not_started: None,
                driver: name.to_string(),
                address: s::addr(0x9000),
                name: Some(name.to_string()),
                module: Some(module.to_string()),
                image_base: s::addr(0x1000),
                image_size: "0x10000".to_string(),
                unload: None,
                framework: None,
                dispatch: dispatch_section(&with_table(&[0x2000; 28]), at),
                devices: s::DevicesSection {
                    status: s::SectionStatus::Ok,
                    note: None,
                    devices: Vec::new(),
                    device_count: 0,
                    named_in: "\\Device".to_string(),
                    named_completely: Some(true),
                    unnamed: 0,
                },
                ioctl: s::IoctlSection {
                    status: s::SectionStatus::Unavailable,
                    note: None,
                    map: None,
                },
                hazards: s::HazardsSection {
                    status: s::SectionStatus::Ok,
                    note: None,
                    hazards: None,
                },
            })
        };

        // **The rule stated directly: target text does not change the report's shape.** Asserting
        // that no line reads `Hazards` was the first attempt and was wrong -- the report has a
        // `Hazards` heading of its own, so the test failed on real output rather than on a forgery.
        // A line count cannot be confused that way.
        let benign = report("\\Driver\\ok", "mydriver");
        let hostile = report(
            "\\Driver\\evil\nHazards\n  Sensitive imports: none on the list",
            "evil\u{2028}injected",
        );
        assert_eq!(
            hostile.lines().count(),
            benign.lines().count(),
            "a name the target chose added lines to the report:\n{hostile}"
        );

        // Escaped rather than stripped: the name is still legible, and still one line.
        assert!(
            hostile.contains("\\n"),
            "the newline is escaped rather than dropped: {hostile:?}"
        );
        // `U+2028` breaks a line in renderers `str::lines` does not, which is why `is_control`
        // alone is not the test `renderable` uses -- and why the line count above is checked
        // against a renderer that would not have seen it.
        assert!(
            !hostile.contains('\u{2028}'),
            "a Unicode line separator reached the output: {hostile:?}"
        );
    }

    /// **A path nobody looked for is not a path that is not there.**
    ///
    /// The same rule this renderer applies to "This driver created no devices" two screens up, and
    /// `device_security` applies to its link search: the absolute claim belongs to the completed
    /// search alone. It was applied in one place here and not the other.
    #[test]
    fn a_device_has_no_path_rather_than_no_entry_when_the_listing_fell_short() {
        use crate::structured::SectionStatus as S;

        let complete = rendered_with(vec![a_device(None)], S::Ok, Some(true));
        assert!(
            complete.contains("(not in this directory)"),
            "a directory read in full can say the device is not in it: {complete}"
        );

        let short = rendered_with(vec![a_device(None)], S::Partial, Some(false));
        assert!(
            short.contains("(no path found)"),
            "a listing that did not finish reports what it found: {short}"
        );
        assert!(
            !short.contains("(not in this directory)"),
            "and does not state an absence it did not establish: {short}"
        );

        // **The crossed case, which is the whole of the finding.** A section is `partial` for five
        // reasons and only one of them is the listing -- so a descriptor that would not read must
        // not make the report say the *directory* fell short. Branching on the status said exactly
        // that, about a search that in fact completed.
        for status in [S::Partial, S::Unavailable, S::Error] {
            let out = rendered_with(vec![a_device(None)], status, Some(true));
            assert!(
                out.contains("(not in this directory)"),
                "{status:?} for some other reason leaves the directory's own answer intact: {out}"
            );
            assert!(
                !out.contains("was not read in full"),
                "and must not claim a completed listing fell short: {out}"
            );
        }
    }

    /// A section that is `ok` is not marked; one that is short of something is.
    #[test]
    fn only_a_section_that_is_short_of_something_carries_a_marker() {
        let out = rendered(vec![a_device(Some("\\Device\\mydevice"))]);
        assert!(
            out.contains("IOCTL map  [unavailable]"),
            "the section that has nothing says so: {out}"
        );
        assert!(
            !out.contains("Devices (1)  [ok]") && !out.contains("[ok]"),
            "and the ordinary ones are not marked, or the marker stops meaning anything: {out}"
        );
    }

    /// An embedded renderer's output is indented under its heading **without** gaining a line of
    /// trailing whitespace, which is what a naive split on a body ending in a newline produces.
    #[test]
    fn an_embedded_section_is_indented_and_gains_no_trailing_whitespace() {
        let mut out = String::new();
        indented(&mut out, "  ", "one\n\ntwo\n");
        assert_eq!(out, "  one\n\n  two\n");
        assert!(
            !out.lines()
                .any(|line| !line.is_empty() && line.trim().is_empty()),
            "no line is whitespace alone: {out:?}"
        );
    }

    /// The clock is polled **per device**, so a long chain is interruptible partway rather than
    /// only before it starts.
    #[test]
    fn a_chain_is_halted_between_devices_and_not_only_before_the_first() {
        let seen = std::cell::Cell::new(0usize);
        let chain = device_chain(
            0x1000,
            |at| Some(owned(at + 0x100)),
            || {
                seen.set(seen.get() + 1);
                (seen.get() > 3).then_some(Halt::Deadline)
            },
        );
        assert_eq!(chain.devices, vec![0x1000, 0x1100, 0x1200]);
        assert_eq!(chain.stopped, Some(ChainHalt::Walk(Halt::Deadline)));
    }
}
