# Framework-driver workflows

`driver_surface` recognises KMDF clients and, on an admitted runtime build, reads the
registered callback candidates associated with each device. It deliberately does not turn those
registrations into a request route: class extensions may own callbacks, and a manual queue may be
consumed by code that is registered in none of the reported slots.

## Structured result

The ordinary `framework` recognition remains available to `driver_hazards`, `ioctl_map`,
`reachable_from_dispatch`, and `driver_surface`. Only `driver_surface` adds live per-device fields:

- `runtime` identifies the exact framework image admitted by the layout guard: module, measured
  version, PE machine and checksum, and the ordinary image identity;
- `callbacks.status` is `ok`, `partial`, `unavailable`, or `error` independently of framework
  recognition;
- `callbacks.devices[]` joins a WDM device object to the validated internal `FxDevice`, then lists
  device-level, file-object, and I/O-queue registrations;
- every callback carries its role, live address, and module+RVA; every queue carries its internal
  address and dispatch mode; and
- `issues`, `cap_hit`, and `stopped` prevent a short or malformed walk from reading as an empty
  registration set.

An unmeasured machine, timestamp, image size, or checksum returns
`callbacks.status: unavailable` before callback target memory is read. Framework recognition is
preserved, and no nearest-build layout is substituted. UMDF code in `WUDFx02000.dll` is labelled
`umdf` with tell `framework_image`; the KMDF decoder is never applied to it.

## Admitted KMDF build

The first layout is intentionally narrow:

| Field | Accepted value |
| --- | --- |
| Runtime | `Wdf01000.sys 1.35.26100.3323` |
| Machine | ARM64, `0xaa64` |
| PE timestamp | `0x13a4411b` |
| Image size | `0xd7000` |
| PE checksum | `0x000dd168` |
| Measured PDB identity | `BE2182AEE4BF10214FB829CC4DA0FBDF1` |

The PDB identity is provenance, not part of the selector: the four PE fields above are available
even when symbols are not. Internal object type, size, back-pointer, and forward/backward list-link
invariants are checked before a record is accepted. The engine-free decoder is unit-tested with an
exact synthetic layout, four one-field identity mismatches that perform zero reads, malformed
lists, and independent failure of one device while another remains useful.

## Live acceptance, 2026-12-05

The acceptance target was the ARM64 `Windows 11 Debuggee` Parallels VM over serial KD. The
maintainer probe in [`tools/capture_wdf_callbacks.ps1`](../tools/capture_wdf_callbacks.ps1)
refreshes the module inventory, applies an explicit symbol path, records the WDF identity and raw
extension/type evidence, calls `driver_surface`, and ends the session in `finally`. It refuses
non-COM transports so a KDNET key cannot enter a command line or capture.

- **KMDF:** `\\Driver\\vdrvroot` reported the exact runtime above, one parallel queue at
  `0xffffe30b7701e020`, and `io_device_control` at
  `0xfffff80116d9a2b0` / `vdrvroot+0xa2b0`. The callback resolved to the client image rather than
  the shared framework dispatcher.
- **WDM control:** `\\Driver\\mountmgr` carried no framework section; its own
  `IRP_MJ_DEVICE_CONTROL` remained `mountmgr+0x19f10`, and the existing IOCTL map was unchanged.
- **Unknown layout:** each field of the admitted identity is varied independently in unit tests;
  every mismatch returns `UnsupportedLayout` before the read closure is called.
- **UMDF control:** opening `C:\\Windows\\System32\\WUDFx02000.dll` as an image target and mapping
  `WUDFx02000!FxFrameworkEntryUm` reported `framework: umdf`, tell `framework_image`, and the
  explicit note that no KMDF per-device layout was applied.

## Why W8 adds no other driver composite

PnP/power state, a device stack, outstanding IRPs, and Driver Verifier are useful workflows, but
the measured stable joins already belong to existing tools: `driver_surface` supplies the selected
driver/devices and independent sections, `device_object` supplies one device, and `hang_triage`
keeps thread/stack evidence when a lock provider is unavailable. The remaining facts come from
extension-owned, build-sensitive views (`!wdfkd`, `!devstack`, `!irp`/`!irpfind`, and
`!verifier`/`!deadlock`). They remain available through `execute`.

A typed wrapper around those commands would add no new stable join. It would either publish raw
text under a structured name or parse a subset whose extension/build provenance and incomplete
rows must be carried—the explicit W3 v2 rule for lock adapters. Accordingly W8 adds only the
measured framework callback gap. A future composite needs a workflow that cannot be expressed by
the existing typed evidence plus one bounded raw extension call, and a measured stable subset to
parse; full WDF or Driver Verifier command parity is not a goal.
