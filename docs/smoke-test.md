# Smoke test

`tests/mcp_smoke.rs` drives the **built binary** over stdio with hand-written JSON-RPC. It exists
for the two moments the in-process unit tests in `src/server.rs` cannot cover: **a dependency
moved**, and **the MCP spec revved**. Both change the bytes on the wire while the Rust API this
crate compiles against stays identical — so the unit tests keep passing and clients break.

## Running it

```pwsh
cargo test --test mcp_smoke              # protocol tier (default)
cargo test --test mcp_smoke recorded_moonwalk_captures_freeze_detector_and_platform_outcomes -- --exact
$env:WINDBG_MCP_SMOKE_DUMP = "1"; cargo test --test mcp_smoke   # + the debugger tier
$env:WINDBG_MCP_STACK_LINEAGE_FIXTURE = "1"; cargo test --test mcp_smoke stack_lineage_detects_the_active_synthetic_fixture_without_false_positive_controls -- --exact --nocapture
$env:WINDBG_MCP_SMOKE_TTD  = "1"; cargo test --test mcp_smoke   # + the TTD tier (elevated)
$env:WINDBG_MCP_MANAGED_DOTNET = "C:\path\to\x64\dotnet.exe"; $env:WINDBG_MCP_SOS_PATH = "C:\path\to\sos.dll"; cargo test --target x86_64-pc-windows-msvc --test mcp_smoke a_current_dotnet_x64_dump_answers_managed_triage_and_marks_missing_heap_pages -- --nocapture
$env:WINDBG_MCP_SMOKE_SK_CAPTURE = "<a .vmrs>"; cargo test --test mcp_smoke   # + the capture tier
$env:WINDBG_MCP_SMOKE_SK_LIVE = "<private config.json>"; cargo test --test mcp_smoke -- --ignored --exact a_live_secure_kernel_session_stops_steps_inspects_resumes_and_closes
$env:WINDBG_MCP_SMOKE_H3PROBE = "<private driver config.json>"; cargo test --test h3probe_live -- --ignored --exact h3probe_driver_qualifies_on_a_disposable_vm --nocapture
```

It builds and runs against `target/debug`, so it never touches the `target/release` exe a
connected MCP client holds a lock on (see [`CLAUDE.md`](../.claude/CLAUDE.md)). The protocol tier is ~2s;
adding the debugger tier takes it to ~60s, most of it two tests waiting out real timers — a lease
grace, and a call staying silent long enough to have to report that it is still running.

**What a run downloads from Microsoft's symbol server it keeps in `target\release\sym`**, where a
release build with no symbol path keeps its own. In a shell that has an `_NT_SYMBOL_PATH` the servers use
that instead. `WINDBG_MCP_SMOKE_SYMBOLS` replaces the path the tests have of their own.

**The pass count is the same either way**, because each gate is inside its own test: `cargo test
--test mcp_smoke` reports the same number passed with the tier off as with it on — 159 on
2026-10-25 (150 on 2026-10-13, 114 on 2026-09-17), against ~7s and ~66s respectively, but it moves whenever a test is
added, so re-derive it rather than reading it here. (A plain `cargo test` runs the unit tests beside it and prints a
result line per binary, so it is this harness's own line to read.) The runtime is what tells the two
runs apart, and `--nocapture` is what prints the `SKIPPED` reason — a run that reports every test
green having taken a second covered no debugger claim at all.

**A slow run is not by itself the debugger tier**, which is the other half of reading the clock.
`ensure_x86_worker` rebuilds the 32-bit worker whenever the one beside the test binary is absent
*or from another build*, and staleness is decided by comparing its `ProductVersion` against the
supervisor's — which `build.rs` re-stamps from `.git\HEAD` and the branch ref, so **any** commit
makes the existing worker stale. Measured on the x64 bench 2026-09-17, immediately after the 0.18.0
version bump: a tier-**off** run took **26.1s**, against 2.2s once the worker was current. So the
clock says *some* tier had work to do; which one is a `RAN:`/`SKIPPED` line, not an inference.

### Tiers

| Tier | Gate | Needs | Catches |
| --- | --- | --- | --- |
| **Protocol** | always | no debugger, no target, and no network off this machine — it does bind a loopback port for the listener | transport, revision negotiation, tool-surface drift, and the listener's lease up to the point a session is opened |
| **Recorded genuine Moonwalk** | always | the two checked-in path-scrubbed JSON captures; no debugger or target | freezes the independently established active stack, every public signal, state neutrality, CET-off continuation, and the CET-on OS prevention event |
| **Debugger** | `WINDBG_MCP_SMOKE_DUMP=1` | `dbgeng.dll`, the checked-in sample dumps, and live user-mode fixtures — stock commands plus native C programs the harness compiles with the host MSVC toolchains; an architecture-specific fixture stands down when its compiler is absent | `dbgscope` / DbgEng regressions, typed context and symbolic inspection, generic virtual memory/search/handle inspection, live hang/deadlock evidence, a lease expiry releasing a real engine worker, execution synchronously and asynchronously, teardown behavior, and — over a seeded randomised sequence — that a session is always in one of its three states and never half-answering |
| **Stack-lineage adversarial fixture** | `WINDBG_MCP_STACK_LINEAGE_FIXTURE=1` | `dbgeng.dll`, x64 Visual C++ Build Tools including `ml64.exe`, and a host that enables user-mode hardware shadow stacks for a CET-compatible image | the active planted ordinary/shadow return mismatch is anomalous while normal, tail, SEH, thread-pool and fiber controls are not; every call restores the original debugger selection |
| **Bounded command** | `--ignored` | `dbgeng.dll`, the sample dump, ~1 minute | the watchdog wiring, which now spans two processes |
| **Live kernel** | `--ignored` + `WINDBG_MCP_SMOKE_KERNEL` | a live kernel target you can freeze — KDNET, or serial | that a kernel attach *lands*, coexists, and is let go — by `end_session` and by a disconnect; and that a `debug_batch` which patches a byte of the running kernel puts it back |
| **Live hypervisor** | `--ignored` + `WINDBG_MCP_SMOKE_HYPERVISOR_PROFILE`; two more variables below | a disposable Microsoft hypervisor target, reached by its own configured profile | separate detach-only tests for default and experimental announcement attach; broader identity, inspection, step, and breakpoint-management test; [runbook, independent health checks, and limits](hypervisor-debugging.md#validation) |
| **Live Secure Kernel** | `--ignored` + `WINDBG_MCP_SMOKE_SK_LIVE` | one exact disposable VBS VM, private provider commands and an exact-build `vmwp` profile | the typed MCP bind/arm/wait/inspect/step/continue/close lifecycle, optional multi-provider selection and worker isolation |
| **h3probe driver** | `--ignored` + `WINDBG_MCP_SMOKE_H3PROBE` | the same disposable VM, operator-built service, typed GPA corpus and reserved write byte | ABI/refusal/range-map/concurrency/write restoration, killed provider, stop/start under load and stale identity after restart |
| **M8 Secure Kernel debugger** | `--ignored` + `WINDBG_MCP_SMOKE_SK_KD` (composite) or `WINDBG_MCP_SMOKE_SK_KD_M8` (external) | the same disposable VM, matching Secure Kernel PDB, exact profile/providers, guest enclave trigger, and post-release audit | generic DbgEng tools, bounded free run and break-in through `open_sk_debugger`; Classic/WinDbgX hardware and guarded-INT3 packet compatibility |
| **MessageManager CTF** | `--ignored` + live-kernel gate + `WINDBG_MCP_SMOKE_CTF=1` | the challenge VM, WinRM, full `nt` symbols | the real driver and retained `Tgsm` pool objects through the shipped MCP transport |
| **TTD** | `WINDBG_MCP_SMOKE_TTD=1` | `TTD.exe`, **elevation**, and a WinDbg engine payload beside the binary to replay what it records — both benches' came from `setup.md`'s unpacked `.msixbundle` rather than from an installed package, the ARM64 one as of 2026-08-29 | that `record_trace` records the program it was given and reports a finished recording as one, and that a TTD query returns records rather than bare indices |
| **32-bit managed target** | a 32-bit `dbgeng.dll` in an `x86` directory beside the binary under test | that engine, `x86\windbg-mcp.exe` beside it, and the `csc.exe` every stock Windows ships — it compiles and dumps its own fixture | that a 32-bit dump **and** a 32-bit live process are each opened by a worker of *their* architecture, so 32-bit SOS loads — which this server's own engine cannot do at all |
| **Current .NET managed workflow** | `WINDBG_MCP_MANAGED_DOTNET=<x64 dotnet.exe>` | an x64 current-.NET SDK/runtime and a compatible SOS, optionally selected by `WINDBG_MCP_SOS_PATH` | the W7 full-dump runtime/exception/managed+mixed-stack/module and heap→object→root path, plus a deliberately small dump whose missing heap pages must be `unavailable` |
| **Live (other)** | manual | a test driver on a kernel target | see [Manual checklist](#manual-checklist) |

### Genuine SilentMoonwalk capture

This is an operator-driven qualification, not a CI program that ships or builds
a reusable spoofer. Start from SilentMoonwalk commit
`c9ad49f9d0a0e84c6345a991b82e011b03f6f8a6`, leave its source and default
`CALL_STACK_TYPE 0` unchanged, and build Release x64 twice: once without
`/cetcompat`, once with it. The measured build used Visual Studio 2026 toolset
`v145`; its project-only retarget also named `ucrt.lib` for the Release x64
link. Copy the resulting executables to a disposable guest and build this
server with `cargo build`.

Run each command separately from the repository root:

```powershell
.\tools\run_mcp_script.ps1 `
  -Script .\tools\mcp_scripts\moonwalk_capture.txt `
  -Vars @{
    exe = 'C:\capture\cet-off\SilentMoonwalk.exe'
    source_commit = 'c9ad49f9d0a0e84c6345a991b82e011b03f6f8a6'
  } `
  -Out .\capture-cet-off.json -TimeoutSeconds 900 -ContinueOnError

.\tools\run_mcp_script.ps1 `
  -Script .\tools\mcp_scripts\moonwalk_capture.txt `
  -Vars @{
    exe = 'C:\capture\cet-on\SilentMoonwalk.exe'
    source_commit = 'c9ad49f9d0a0e84c6345a991b82e011b03f6f8a6'
  } `
  -Out .\capture-cet-on.json -TimeoutSeconds 900 -ContinueOnError
```

Dismiss the first MessageBox in each run. CET-off must hit the same
`USER32!MessageBoxA` breakpoint again; CET-on must stop before a second call
with subcode `0x39 FAST_FAIL_CONTROL_INVALID_RETURN_ADDRESS` and the debugger's
`Shadow stack violation` description. The script records the active stop before
resuming: module identities, registers, upstream `SPOOFER` state, original
return slot, 0x1000 bytes from RSP, `backtrace`, `stack_lineage`, a second
`backtrace`, and then the continuation event. The runner hashes every
file-valued input before launch and ends every opened session in `finally`.

The 2026-12-05 records used server `0.24.0+g3d236d24`, DbgEng
`10.0.29661.1004`, host OS `10.0.26300`, and target build layers
`26100.9974`. Their exact image hashes are:

- CET off: `b971b878fb48a72acf2d67a2c828ec35b620914fe7347446d18ef29246109843`;
- CET on: `048c11cffcca88f412643b574f475b4b849f773b375188f35047d2dfeed5ba42`.

The checked-in records are
[`stack-lineage-moonwalk-cet-off-20261205.json`](samples/stack-lineage-moonwalk-cet-off-20261205.json)
and
[`stack-lineage-moonwalk-cet-on-20261205.json`](samples/stack-lineage-moonwalk-cet-on-20261205.json).
Only machine-specific path prefixes were replaced; their
`capture_redactions.raw_capture_sha256` fields identify the raw files, and the
addresses, debugger text, hashes, and structured results are unchanged.

The protocol tier rides `cargo test`, so CI already runs it. The debugger tier is opt-in
*locally* but runs on every push and PR in CI, as the **Smoke test (debugger tier)** job — it is
the only automated check of the properties process-per-session exists for, and it needs no symbols
and no network. It runs **twice, on x64 and on ARM64**, because the thing it
exercises that nothing else does is a real `dbgeng.dll`, and there is a different one on each
([#134](https://github.com/glslang/windbg-mcp/issues/134)). No two entries share a cargo
cache — the key is the runner label, not the architecture — and no entry's failure cancels
another's.

W3's `hang_triage_distinguishes_deadlock_spin_sleep_and_a_recorded_target` fixture builds one
native program with deadlock, spin and sleep modes. The deadlock is two mutex owners waiting on
each other, so WCT evidence remains observable while DbgEng has stopped the process; the test
requires two concrete edges and one closed cycle. The spinner must lead cumulative CPU accounting
without acquiring a deadlock verdict, and the sleeper must produce neither cycle nor sampled-hot
claim. The deadlocked process is also dumped and reopened: stacks remain useful while the wait
section is explicitly unavailable because recorded TIDs are never joined to this host.
`kernel_hang_triage_keeps_stacks_and_declines_host_wait_chains` repeats the independent-section
contract against the checked-in kernel dump. Both are in the ordinary debugger tier.

W4's `virtual_memory_search_and_handles_keep_holes_and_name_states` fixture builds ARM64 and x64
programs on an ARM64 host (native and emulated respectively). Each publishes one three-page
read/write–no-access–read/write allocation and the raw `VirtualQuery` facts for every page. The
typed listing and single-address query must agree with that independent snapshot; when WinDbg's
extension pack is present, raw `!address` must agree too. The guest used for local acceptance has
only inbox `dbgeng.dll`, so the test records the expected `ext.dll` absence rather than pretending
the raw check ran. The search must find the same sentinel on both readable sides and retain the
middle page as an unreadable hole. Known file/event/pipe handles exercise type resolution, a named
event and an unnamed event, while an explicit closed value exercises invalid-handle evidence. A
deterministic worker unit test separately proves that a host-verified handle DbgEng refuses carries
`unreadable` names and object evidence while an unverified invalid value does not. The live test
passes for both fixture architectures in one debugger-tier run.

W6 adds four live acceptance tests, each run against native ARM64 and emulated x64 fixtures where
the host toolchain is available. `attach_by_name_refuses_ambiguity_and_attaches_once_unique`
starts two identical images, requires both candidate PIDs without an attach, then attaches once the
name is unique and proves teardown leaves that process running.
`launch_sets_a_direct_working_directory_and_complete_environment` has the fixture record its own
view and requires the requested directory plus the exact replacement environment.
`launch_child_policy_is_separate_from_the_primary_process` proves an ignored child survives the
primary session and a debugged child remains in DbgEng's process inventory and is terminated with
it. `created_user_dumps_reopen_with_measured_memory_and_handle_coverage` writes a minimal and a
richer user dump, refuses an existing path without overwrite, reopens both, matches the primary
module, and proves the selected private-memory and handle evidence exists only in the richer one.
Every capture also asserts that the stopped target's execution status is unchanged.

**The ARM64 entry names an image, not the moving label**, and that is what `FOLLOWUPS.md` item 32
was about. `windows-11-arm` names whatever ARM64 image GitHub currently ships, and between
2026-08-20 and 2026-09-23 that meaning moved: the Visual Studio 2026 ARM64 image went generally
available under `windows-11-vs2026-arm`, and the older label was migrated onto it inside the
21–30 September window announced for it. A third entry ran the new label beside the old one
through that window, so that a break arriving with the new image would be attributable to the
image rather than to the change under review; nothing broke, the two converged, and the
transitional entry is gone. What the job runs on now is `windows-11-vs2026-arm` by name.

Measured here rather than taken on announcement, because the whole point is that an OS build
decides which inbox `dbgeng.dll` loads: this workflow's own runs report `Image: windows-11-arm64`
at 2026-09-23T06:22Z and `windows-11-vs2026-arm64` at 12:57Z the same day, then the new image on
every run since — eleven sampled across the following 47 hours, so it is a migration rather than a
sample. **When the next image lands, add it as a second entry with the image in its suffix**, as
`, arm64 vs2026` was, keep both while they report different images, and drop the older one when
they do not. The stable entry is always `, arm64`; a transitional one always says which image it
is. The x64 entry needs no such pairing: `windows-latest` has been the Visual Studio 2026 Windows
Server 2025 image since its own migration.

**Four of its assertions read the target's memory rather than the dump's structure, and they stand
down on a host whose engine cannot.** A kernel dump's virtual addresses are translated through
structures the engine locates with `nt`'s **symbols**: a host that resolves none still reads the bug
check, the module list and the stack — all of which come out of the dump's own headers — and fails
every read behind them with `0x8007001E`. So `walk_memory`, `disassemble` and the `EPROCESS` read
behind `crash_triage`'s `process_name` have nothing to assert there.

That is what [#142](https://github.com/glslang/windbg-mcp/issues/142) turned out to be. It was read
as an *architecture* limitation — an ARM64 engine unable to follow a pointer into an x64 dump — and
it is not one. Measured on one ARM64 host:

- with the SDK's `dbghelp.dll` and `symsrv.dll` beside the binary, one engine reads **both** x64
  samples and the ARM64 one completely — private symbols, the `EPROCESS`, the driver frame at its
  literal RVA. The whole tier passes there, 60 of 60;
- with nothing beside the binary — that host's System32 ships `dbghelp.dll` and **no**
  `symsrv.dll`, so a `srv*` path downloads nothing — it reproduces the CI failure exactly, down to
  the address and `0x8007001E`;
- and with the full bundle but `_NT_SYMBOL_PATH` pointed at an empty directory it fails again, and
  fails *differently per dump*: the ARM64 sample reads nothing at all, while the x64 sample gives
  up a module base and then walks a stack of the bug check's own parameters. Neither is an answer,
  and only one of them looks like a failure.

Same engine, same dumps: symbols are the variable, and the engine's architecture is not.

**Whether System32 has a `symsrv.dll` is not a constant, which is what
[#153](https://github.com/glslang/windbg-mcp/issues/153) turned on.** Probing both CI runners
directly: `windows-latest` has one at `C:\Windows\System32\symsrv.dll`, servicing-versioned like
an inbox component, which is why its stock engine resolves symbols with `_NT_SYMBOL_PATH` unset.
the ARM64 image that `windows-11-arm` named at the time had none anywhere in System32, matching
this project's own ARM64 bench. Both images do carry the Debugging Tools, `symsrv.dll` included,
so on the ARM64 entry the missing half was already on disk — the job copies the kit's
`dbghelp.dll` and `symsrv.dll` beside the binary under test and leaves `dbgeng.dll` stock, so what
that entry exercises is still the image's own engine. **The image it runs on today was never
probed**, the 2026-09-23 migration having moved that label onto a different one: copying
unconditionally is what makes the entry independent of the answer, which is worth more across an
image migration than a measurement a migration can invalidate — and this one did invalidate it.
Read any blanket statement about what "Windows ships" in this repo with that measurement in mind,
and note which image a measurement was taken on before carrying it forward.

So they **ask the host** instead of guessing from `cfg!(target_arch)`, and each asks for the
premise it actually has. `walk_memory` and the batch work on numeric addresses, so they need only
that `nt`'s base reads — asked with a `dq` through `execute` rather than through the tools under
test, since a regression in `walk_memory` must not be able to silence the test that catches it.
`crash_triage` and the driver attribution walk `nt`'s *types* — the `_EPROCESS` behind
`process_name`, and a stack walk that gets past the bug check's own parameters — so those two also
require `nt` to have resolved to a **PDB**. Either way the test prints `SKIPPED` with the reason
and what still holds, which is what an `ignore` keyed to an architecture could never say.

**The symbols are fetched up to three times before either condition is asked at all**
([#457](https://github.com/glslang/windbg-mcp/issues/457)). A stand-down is what
`ci.yml`'s guard step reads, and that step has no `if:` — so one failed fetch turns a *required*
check red. That is not hypothetical: on 2026-10-05 the **x64** entry, the one documented above as
having the symbol half, printed exactly one stand-down. `nt` resolved no PDB for one checked-in dump
while another resolved its own in the same run, and no read-gate stood down at all, so `symsrv.dll`
was being read the whole time; re-running the job unchanged passed. It blocked a `rmcp` bump. Between
asks `ensure_kernel_symbols` appends `symbol_path()` and forces `.reload /f nt`. The reload is what
asks the store again; the path is for a shell that has an `_NT_SYMBOL_PATH` of its own, since without
one the server was started with it. The last ask waits `SYMBOL_FETCH_BACKOFF` first, and the first
refetch does not, one failed request being no sign that the store is down.

**It runs once per session, straight after the open, and the gates stay pure reads** — which is a
correction to the first version of this, where the retry lived *inside* the gates. A predicate with a
side effect moves the target's symbol state at whatever point the predicate is called, and
`a_dump_session_opens_reads_and_closes` captures `backtrace` a hundred lines before its gates and then
asserts that walk frame-for-frame against a `crash_triage` taken after them. A refetch landing in
between makes an unsymbolised walk disagree with a symbolised one about `symbol`, `module` and `rva`:
a red required check blaming two tools for disagreeing, in exactly the transient the retry exists to
recover. Four of the five callers ask their gate on the line after opening, where the two placements
are equivalent, so the one that mattered was the only one that showed it — and a sixth test written
later would not have known. Raised by Codex on #460 as a P1. **The ordering is prevented by
construction rather than asserted**, there being no way to stage a failed first fetch on a runner that
can reach the symbol store.

**A green run of this tier proves nothing about any of that, which is why the schedule is asserted
somewhere else.** Symbols resolve on the first ask on both CI entries, so the retry path is never
entered by the run that matters — the same vacuity the `!analyze` assertions were found in. So
`before_ask` returns the schedule as a *value*, `mcp_smoke`'s own
`the_symbol_retry_schedule_refetches_before_every_ask_but_the_first` asserts it with no engine, dump
or network, and that test runs in plain `cargo test` on every PR. It is mutation-verified in four
directions, and what it deliberately cannot see is the refetch moving to *after* the ask that failed
— a shape that spends two fetches and asks nothing again — which is prevented structurally instead:
the ask is the last statement of the loop body, so there is nowhere later for a fetch to go.

What that does **not** soften is the regression the guard was written for. An image with no
`symsrv.dll` has nothing to retry with, so every attempt fails, the skip is printed and the check is
red exactly as #153 was. What is retried away is the blip — the only cause of a stand-down that
re-running the job ever cured. The skip messages lost their `(issue #142)` in the same change: they
are printed into a CI log, where a closed issue about a stack walk read as a live tracker for the
symbol failure in front of you.

**The two conditions are separate because they fail apart, which the ARM64 CI entry demonstrated
the hour this was written.** A first version asked only for the read. The three tests on the ARM64
sample stood down correctly there — nothing in that dump reads on a runner with no `symsrv.dll` —
while the driver-crash test, which keeps its x64 dump on every architecture, found that dump's
module base perfectly readable, walked a stack made of the bug check's own parameters, and failed
an attribution assertion for a reason that had nothing to do with attribution. Asking *both*
questions of all four would have been the other easy mistake: it stands `walk_memory` and the batch
down on a host where they are perfectly testable.

The worry that a symbol condition silences assertions passing today is settled rather than assumed:
the x64 entry reads `mm_exploit_v5.exe` out of `SeAuditProcessCreationInfo`, a walk through `nt`'s
types that cannot happen without its PDB, and its run shows all four *running* rather than skipping.

**The Secure Kernel capture tier's gate is a file, not a machine.** `WINDBG_MCP_SMOKE_SK_CAPTURE`
names a Hyper-V standard checkpoint (`.vmrs`) and `WINDBG_MCP_SMOKE_SK_IMAGE` optionally names the
`securekernel.exe` the guest was running; the tier then drives the four `securekernel` tools against
it. It needs the Windows SDK's `vmsavedstatedumpprovider.dll` on the host and **the Hyper-V role on
nothing** — a checkpoint reads the same copied off the host as on it, which is what gate S0 of
`FOLLOWUPS.md` item 103 measured. What it asserts is the *shape* of the answer — a decode, or the
reason there is none, never neither — because whether the capture has VTL1 in it is a property of
somebody's guest rather than of this server. `WINDBG_MCP_SK_LIVE_POLICY` must admit the canonical
Windows SDK root in `kit_roots`; a request cannot select an unadmitted provider. The figures are in
that item.

**The live Secure Kernel tier is a different, explicitly disposable gate.**
`WINDBG_MCP_SMOKE_SK_LIVE` names a private JSON file containing `profile`, `control_transport`,
`live_transport`, `dispatcher_vnd`, `vm_id`, `partition_id`, `expected_cr3`,
`instruction_address` and `instruction_bytes`; `vp`, `additional_vps`, `read_size`,
`allow_transition_cr3`, `steps` and `vtl0_profile` are optional. Each `steps` entry may carry the
`address`, `bytes` and `expected_rips` sent to `sk_live_step`. Its optional harness-only `reason`
defaults to `single_step`; use `step_over` for a decoded CR3 write. That arm requires the linear
successor, verifies the source bytes through the old root, and requires the returned reason's
`new_cr3` to match the retained register snapshot and differ from the preceding stop.
When `vtl0_profile` is supplied, `vtl0_guest` must name the expected profile `guest` claim for the
VTL1 VM. The file must also
carry `"disposable": true`. `vmwp_pid` is an optional mismatch assertion; the server resolves the
current PID from `vm_id` before it reserves and starts the worker. Startup policy also fixes the
absolute `max_pause_ms`; calls cannot extend or replace it. The ignored test opens a separate
live-control session, observes an
exact DR0 VTL1 CPL0 stop, checks the retained registers and a stopped virtual-memory read, consumes
the epoch to single-step, consumes the next epoch to restore and continue, then requires teardown
to report both release and a running target. Run it alone through the bench's independent VM
heartbeat/crash/unchanged-text wrapper. The repository stores none of the config or evidence.

**Whether the memory it read is protected is asserted only with `vtl0_profile` configured.**
Without it, the stopped read is checked for the stop's epoch, for bytes that begin with the guarded
instruction, and for the `gpa` its VTL1 walk resolved — which
shows the Secure Kernel *can* be read while a stop is held and nothing about whether the normal
kernel could make the same read; the run prints `NOT ASSERTED`, and a pass supports "the Secure
Kernel was read" rather than "this memory is protected". With it, after the VTL1 session is
released (a guest held in the VTL1 stop cannot answer KDNET), the tier opens the guest's ordinary
NT kernel session through that profile and requires its reported `guest` claim to equal
`vtl0_guest` before reading memory — the operator's pairing with the VTL1 VM, not a discovered
machine identity. It takes the readings `FOLLOWUPS.md` item 124 is made of, on the coordinate the
stopped read reported. The attach must also identify `kernel_target: "windows"`, derived from the
target rather than the profile's declared role. The control: a physical read of the NT image
base's page must return its PE
header, so a later failure measures the page and not the command. The attempt: the same command on
the GPA VTL1 just read from, which must fail — and measured 2026-10-11 it fails in exactly the
form of a read with no RAM behind it, so the pair is the evidence and neither half is on its own.
VTL0's virtual walk of the address is printed and not asserted, since each of its three outcomes
is admissible. Both physical reads use `!db <gpa> L10`; a successful attempt fails the test and
prints the returned bytes. The server for this tier starts with `--tools securekernel,inspect`,
because `execute` is in `inspect`.
The parser requires each answer to name the requested physical address. The tier asserts these
paired observations, not boot continuity: interpreting them as protection also requires the
independent audit to exclude a reboot between sessions, which would invalidate the saved GPA.

**The h3probe tier qualifies the driver source carried here.**
`WINDBG_MCP_SMOKE_H3PROBE` names a private JSON object with `disposable: true`, `vm_id`, `profile`,
`service`, `vp`, a nonempty `corpus`, one reserved `write` byte, and exact `restart_command` and
`health_command` arrays. Each corpus row has a hexadecimal `gpa`, the expected typed memory
`result`, and expected VID `range` (`memory-block`, `other`, `none`, or `unknown`). The write object
has a page `gpa` and in-page `offset` whose one-bit change is safe under the operator's disposable
VM procedure.

The test discovers the current vmwp/partition identity, runs `--sk-h3-qualify` to check the typed
corpus, VID range map, unknown-IOCTL refusal, concurrent readers and exact write restoration,
kills a ready memory-provider child and repeats qualification, then requests a service stop under
load. It proves unload after killing the handle holder, restarts the service, runs the configured
VM restart, requires the old vmwp handle identity to fail, rediscovers and qualifies the new boot.
The server itself never starts or stops the service and never runs the configured commands.

**The managed Secure Kernel KD tier uses the same disposable-machine boundary.**
The complete setup and direct cargo contract are in
[`secure-kernel/m8-debugger.md`](secure-kernel/m8-debugger.md). The sibling
`secure-kernel-lab` repository's `docs/m8-runbook.md` is the preferred live entry point: its
`validate.m8` module derives the policies, configs, trigger, boot probe, debugger-control commands,
artifact directory and 60-second audit from one pinned target instead of depending on the former
private scripts.
WINDBG_MCP_SMOKE_SK_KD names a private JSON config with kd, profile, control_transport,
live_transport, vm_id, a post_release_audit command array and optional vp/arm_mode/symbol_path. The exact
initial instruction is a build-relative RVA and byte guard in the profile. That profile section
also carries the exact-build debugger-data head, block and loaded-module-list RVAs; the worker
combines all four with the base reported by the live-memory provider and validates the live links,
plus the live PE header and version resource's build, so the config carries no boot address.
It must carry disposable true, and it must omit vmwp_pid, dispatcher_vnd, partition_id,
expected_cr3 and kernel_base: discovering those is part of the gate. Set the server-side
WINDBG_MCP_SK_LIVE_POLICY as well. The ignored test opens the managed KD tool, waits for the
generated pipe, launches installed kd with a one-command-per-line `lm m securekernel`, `t`, `r`
file, verifies module enumeration, the returned RIP and registers, then closes that test-owned
pipe client by the PID authenticated and reported by the server (then reaps its launcher tree) and
requires the managed session to enter reconnecting. A fresh peer runs `q` after a marker on the same
parsed command line. Some installed kd builds retain their pipe after `q`, and one does not publish
`quit:` until the server closes it, so the harness releases the controller through MCP and requires
that untouched peer to publish its exact `quit:` record and exit successfully once teardown closes
the server side. Kernel process state supplies the exit observation because `Child::try_wait` can
lag a Windows process exit. The harness then runs the bounded external audit and requires three
healthy same-PID samples, no enabled debug-register breakpoint and unchanged Secure Kernel text.
A third ignored test on the same config,
`a_managed_secure_kernel_kd_session_is_driven_by_this_servers_own_kernel_attach`, launches no
kd. It calls `open_sk_debugger`, which owns the managed facade and this server's kernel attach as
one composite session under `--tools all`, and drives the Secure Kernel through the generic tools: `set_breakpoint` on
the config's `breakpoint` expression (default `securekernel!IumInvokeSecureService`, after
`set_symbol_path` when `symbol_path` is given), `continue_async`, the optional `trigger` command
array (host-side, run after `continue_async` reports `running`; an idle guest reaches that entry rarely),
`wait_for_stop`, `registers`, `backtrace`, `disassemble`, `step_into`, then `clear_breakpoints`,
a second `continue_async` with nothing armed, `break_in` and `wait_for_stop`. It requires the
facade log to show the three routes taken, ends the one public session through MCP (which detaches
DbgEng before releasing the hidden controller), and runs the
`post_release_audit` with the same DR7 check. The free-run/break-in row is repeated 25 times in one
composite session. It first passed as a single-route proof on 2026-10-26. After the repeated gate
found and fixed the pre-wait transition race and a queued native-return event, the final code passed
on three clean K3 boots on 2026-10-28 against Secure Kernel 26100.9457: 75/75 break-ins, three
distinct `vmwp` PIDs, partition IDs and SK relocations. The composite binary reported
`windbg-mcp 0.23.0+ge31b232e-dirty.b48fcacf`; that exact source tree was then committed as
`a9f194d0`. Every ordered release and 60-second audit kept its boot's `vmwp` PID and SK text stable,
reported DR0–DR3 zero, DR7 `0x400`, TF/RF clear, no recent `vmwp` errors and heartbeat OK. This is
the server-owned composite M8.2 gate; the external Classic/WinDbgX compatibility matrix remains
separate. The final controller's external breakpoint slice also passed on the third boot with
`windbg-mcp 0.23.0+ga9f194d0-dirty.4b655566`; its breakpoint-only harness change was then committed
as `187c7c2c`. Classic and WinDbgX each completed 100 hardware-breakpoint and 100 guarded-INT3
hits, then released and passed the 60-second audit without changing boot or `vmwp`. The external
free-run and race rows remain separate and the unsafe GUI/remote Ctrl+Break experiments are not
repeated.
The ordinary (non-live) smoke tier also runs `tools/test_launch_sk_kd.ps1`. Its fake MCP client
proves that the M8 launcher consumes the typed generated connection, accepts an executable path
containing spaces, refuses a missing debugger before opening, ends the managed session after an
early debugger exit, and also ends a post-commit failed open that returned a recovery handle.

M8.2a has a separate, still read-only preflight gate. Set `WINDBG_MCP_SMOKE_SK_KD_M8` to its
private JSON config and run:

```powershell
cargo test --test mcp_smoke `
  sk_m8::qualification_preflight_reads_one_healthy_static_boot `
  -- --ignored --exact --nocapture
```

The schema is `windbg-mcp.sk-kd-m8.2a-config/v1`. It carries `disposable: true`; one static
`open` object; distinct `frontends.classic` and `frontends.windbgx` executables; read-only
`policies.hardware` and write-authorized `policies.int3`; per-frontend `interrupts.classic` and
`interrupts.windbgx` Ctrl+Break command arrays and `resets.classic` and `resets.windbgx` debugger
reset command arrays, each with exactly one `{pid}` substitution; `breakpoint`,
`symbol_path`, one counted `trigger` command with exactly one `{count}` element, `boot_probe`,
`post_release_audit` and `artifact_dir`. The interrupt command must deliver a real Ctrl+Break to
the authenticated debugger PID, the reset command must deliver the debugger's reset control, and
both must return nonzero if they cannot. The open object must omit per-boot
`vmwp_pid`, dispatcher VND, partition ID, CR3 and kernel-base values: discovery still owns those.
It must select VP 0 and fixes both connect and
running-idle bounds at 60 seconds; shortening a timeout does not shrink the qualification gate.
It also fixes `arm_mode` at `redirect`: that creates the first held stop immediately on an idle
guest. After WinDbg steps that guarded NOP, every counted breakpoint and race stop is reached by
natural guest execution. The counted trigger starts only after WinDbg has armed cycle zero, so
neither the generated pipe nor the initial stop depends on an idle guest reaching the profile guard.
The boot probe prints one JSON object naming the configured VM, boot identity, `vmwp` PID, VP count
and heartbeat state. Preflight verifies the files, the policy delta and one healthy single-VP boot;
it also resolves every configured host-command program before it starts the server, arms a
breakpoint or counts a qualification boot.

The destructive runner uses the same config and executes the four fixed breakpoint arms, one
25-cycle free-run/Ctrl+Break arm for each frontend, then all eight race rows through each frontend
on the current boot. It stops after the first failed artifact:

```powershell
cargo test --test mcp_smoke `
  sk_m8::qualification_runner_executes_full_m8_2a_matrix_on_one_boot `
  -- --ignored --exact --nocapture
```

The breakpoint-only entry point runs the first four arms without invoking any configured external
interrupt or reset command. Use it when qualifying packet and launcher compatibility independently
of the free-run and race controls:

```powershell
cargo test --test mcp_smoke `
  sk_m8::qualification_runner_executes_breakpoint_matrix_on_one_boot `
  -- --ignored --exact --nocapture
```

For each arm it creates a unique command file and debugger log beneath `artifact_dir`, starts the
server with that arm's policy, and launches the configured classic WinDbg or WinDbgX directly on
the generated facade pipe. The 100-call counted trigger does not start until the debugger log
contains the first arm marker. On success or failure, the runner asks MCP to release the session before it
terminates the debugger, runs `post_release_audit`, probes the boot again and atomically publishes
the JSON result. A passing artifact requires all 100 ordered stops, the same healthy boot identity
and a passing audit. Each free-run arm likewise requires all 25 `g`/Ctrl+Break cycles, 25 successful
interrupt helper calls and facade-side proof that each request woke the running wait. The runner
then gives every race a separate immutable artifact and accepts only its assigned outcome:
natural-stop-wins, Ctrl+Break-wins, already-stopped resend, no-hit timeout and release, reset resend,
disconnect-to-reconnect, completed reconnect, and MCP teardown while running. Every row releases,
audits and rechecks the boot independently. An offline green test is not a live qualification
result.

The separate ignored test
`a_managed_secure_kernel_kd_session_resolves_symbols_and_unwinds_a_natural_stop`
requires `symbol_path` naming a prepared local symbol cache and `arm_mode: "natural"`. It forces a
Secure Kernel reload, resolves `securekernel!KiTimerInterrupt` inside the enumerated image range,
and issues `k 4`. It requires at least two symbolized Secure Kernel frames, not merely a displayed
current RIP. Use a guarded fall-through instruction for this arm: a redirected
stop borrows a stack from different code and cannot establish an unwind. The command transcript
and the server's provenance audit are printed under `--nocapture`. It issues `q`, releases through
MCP, requires the exact `quit:` record and successful debugger exit, and runs the same external
audit. It does not force the first client to disconnect: the 2026-10-11 lifecycle attempt retained
the pipe after debugger termination until idle expiry and failed its reconnect assertion. That
failure remains separate from the symbol/stack claim. `SetContext failed` during `t` and the
program-counter diagnostic after `r` are recorded limits, despite the real returned RIP and unwind.
The audit's `target_after.target_rva` must match the profile's initial guarded RVA, so an audit of
an older fixture's instruction cannot establish this run's unchanged text.
A controller that releases
before publishing its pipe fails the gate immediately, including an initial wait's idle expiry.

**The sample they open follows the host.** Four dumps are checked in (below), and the two crashes
a *memory* read is asserted against are paired with the architecture the tests are running on — so
an ARM64 run reads an ARM64 target, which is coverage this suite has nowhere else
([#143](https://github.com/glslang/windbg-mcp/issues/143)). That pairing is a choice about what to
cover rather than a workaround: with symbols, either engine reads either dump, and the driver-crash
assertion below deliberately opens the x64 dump on every architecture because what it asserts is a
property of *that* crash. The bounded-command and live-kernel tiers are `#[ignore]`d — one is measured in
minutes, the other touches another machine; see below. Neither is automated, and the rest of the
live checklist is not either: no runner has a kernel target, a TTD engine, or elevation.

## What it asserts, and why each one is a dependency tripwire

**The artefact, before it runs.** The exe carries a PE version resource, with `CompanyName`,
`ProductName`, `OriginalFilename`, `InternalName` and `FileVersion` pinned to their values and
`ProductVersion` pinned to the identity `build.rs` stamped — the same string `serverInfo.version`
reports. It is read back through `GetFileVersionInfoW`, the API Explorer and the reputation systems
read it through, rather than by scanning the file for the string, which would pass on a resource
Windows itself refuses to parse. This is a test rather than a hard failure in `build.rs` because the
resource needs `rc.exe` and the `cargo check --target x86_64-pc-windows-msvc` this repo runs from a
Mac has none: the build script warns and carries on, so the only thing standing between a missing
resource and a release is this assertion, on the one host that can build one. To check that it still
catches the case it is for, point `RC_PATH` at nothing, touch `build.rs`, and re-run it.

**And the same claim for the 32-bit worker**, which the assertion above does not reach: it reads the
binary `cargo` built for the *host*, so `x86\windbg-mcp.exe` — shipped in both release artefacts —
went unchecked on every host and in CI until this. Its fields are asserted **equal to this build's**
rather than against literals of their own, because the two are one product from one build; pinning
the strings twice would let the copies drift apart with both tests green. It stands down where there
is no worker beside the server, and gates on that worker rather than on the 32-bit *engine* the rest
of the x86 tier gates on — no engine is needed to read a file's resource, and CI builds the worker on
runners that may carry no x86 engine payload. To check it still catches its case, put any other
signed binary at that path and re-run: it fails on `CompanyName`.

**Transport.** Every line the server writes to stdout parses as JSON-RPC, and the startup log
appears on **stderr**. A dependency that prints a banner or a warning to stdout desynchronizes
every client, and the client-side symptom is an unreadable parse error. Also: closing stdin exits
the process within 20s (otherwise each client disconnect leaks a process and a DbgEng session),
and a malformed input line does not kill the session. Under process-per-session that last one has
teeth: a disconnect must also take every **engine worker** process with it, which the debugger tier
checks by pid.

**Protocol revisions.** Every revision the README promises — `2026-07-28`, `2025-11-25`,
`2025-06-18`, `2025-03-26`, `2024-11-05` — is offered a handshake and can reach `tools/list`. What
it is *served* splits at `2026-07-28`: the legacy revisions are echoed back, while a handshake
naming `2026-07-28` settles on `2025-11-25`, since SEP-2567 abolished the handshake and it cannot
negotiate a revision that has none (`rmcp` 3.2.0, upstream #1228). That revision is served over
`server/discover` instead, which is the opener a client on it actually sends.

The `tools/list` reply carries SEP-2549's `ttlMs`/`cacheScope` on `2026-07-28` and omits them on the
revisions that predate the fields. Those come from the SDK, so the assertion guards the
`rmcp` floor: earlier 3.x omitted them everywhere, and a client validating against the
spec schema then rejects the *whole* list, leaving a server that connects and appears to have no
tools. The reply is a valid JSON-RPC result either way, so no error-shaped assertion can see it.
**The fields follow the revision in force, so that guard now lives on the stateless path alone** —
key it on an *offered* revision and it inverts into a check that the fields are absent, which every
broken SDK also passes. An unknown revision negotiates down to `2025-11-25`. `server/discover` opens a
session with no handshake at all, and — the rule that is easy to get wrong — in that stateless mode
**every** request must carry the `_meta` protocol keys, not just the opener; a request without them
is refused with `-32602`. A discover answered and then an `initialize` on the **same** connection
opens the handshake era instead, and its bare requests are served: that is the sequence Claude Code
falls back to when its probe goes three seconds unanswered (measured 2026-10-12), and every `rmcp`
before 3.5.1 let the probe commit the connection for good and refused everything after the
handshake (upstream #1248) — the fourth reason the floor sits there, and it fails against 3.5.0,
checked by pinning it.

**Capability honesty.** What is advertised is asserted to be the **whole** key set of
`capabilities` on the wire: `tools`, plus `resources` and exactly one extension, the skills one
(SEP-2640, no `directoryRead`), for a client served a built-in skill — and `tools` alone under
`--no-skills`, which the plugin passes. A whole set rather than a list of the keys that must be
absent — because a list can
only catch a capability it already names, and the next one arrives under a key nobody here has
heard of: rmcp's `ServerCapabilities` is `#[non_exhaustive]`, and tasks would appear as
`extensions` under the SEP rmcp implements but as a first-class `tasks` field if rmcp follows the
reference TypeScript SDK, which still spells it that way. Beside it, `tasks/get` answering
`method_not_found` (deliberate — [`FOLLOWUPS.md`](../FOLLOWUPS.md) item 8), as a second assertion
rather than a consequence of the first: rmcp ships the whole server-side task runtime, so the
method is one `enable_tasks()` from answering and would not need a capability key to be wrong
about. If an SDK bump starts advertising something on this server's behalf, this test is where you
find out, and the choice is implement it or suppress it — not ship an advertisement clients will
call into a dead end.

**Both assertions run on both lifecycles**, on a connection each. The *advertisement* cannot
currently differ between them — `DiscoverResult::from_server_info` moves `get_info`'s
`capabilities` across verbatim, so `initialize` and `server/discover` return one value — but the
refusal is decided from the **client's** capabilities as well as this server's, and
`RequestContext::client_capabilities` resolves those per lifecycle: from the handshake for a legacy
peer, from each request's `_meta` where `request_metadata_required()`. Two paths to one refusal, so
one probe covers one of them — and the stateless one is the path that matters, item 8's measurement
being that it is the only lifecycle where a task could be materialised at all, since every
`initialize` settles on a legacy revision and SEP-2663 forbids tasks there. Neither probe is
vacuous: `tasks/get` is a method rmcp parses, so the `-32601` comes from the capability gate
rather than from an unknown method, and a server that advertised tasks to a client that did not ask
for them answers `-32021` instead.

**Tool surface golden.** `tests/golden/tools_list.json` records the *structural* `tools/list`
surface as it appears on the wire: JSON Schema dialect, `$defs` usage (`true` since `debug_batch`
introduced the first nested schema), tool count, and per tool its
name, title, four behaviour hints, required arguments, each parameter's type/format/enum, and — for
the tools that declare one — the shape of its `outputSchema`: the dialect, the root `type`, and for
each branch of the result union its `status` const, the payload type it references, and what that
branch requires.
It deliberately excludes descriptions, so prose edits do not churn it while a `schemars` dialect
switch, an `rmcp` annotation-casing change, a discriminator that stops being emitted, or an
accidental tool rename all land as a readable line diff.

Beside it, `output_schemas_carry_constraints_not_prose` asserts that an output schema carries no
descriptions **at all** — 68% of every `outputSchema` byte used to be rustdoc that no model is given
and no validator reads, which is `FOLLOWUPS.md` item 24's first finding. It reads `tools/list` off
the wire because the way that comes undone is one tool declaring its schema with rmcp's
`schema_for_output` instead of `schema::constraints_of`, and nothing else would report it.

And beside *that*, `output_schemas_are_object_rooted` asserts every declared `outputSchema` is
rooted at `type: "object"` — the keyword whose absence costs a strict client not the one tool that
lacks it but **every tool on the list**. The structured results are internally-tagged enums, which
`schemars` renders as `{ $schema, oneOf, $defs }` with the object-ness on each branch and none at
the root, and rmcp passes that through: `schema_for_input` requires a root `object` and refuses
anything else, while `schema_for_output` deliberately does not, SEP-2106 (`2026-07-28`) having
relaxed the requirement. That relaxation is what a server may emit, not what clients accept — every
released `@modelcontextprotocol/sdk` 1.x through 1.30.0 parses `Tool.outputSchema` as
`z.object({ type: z.literal("object"), … })` and `tools/list` as `z.array(ToolSchema)`, so the array
fails on the first non-conforming tool. Measured against 1.30.0 on this server's own captured
`tools/list`: **0 of 51 tools before the fix, 51 of 51 after**, and all 33 schemas compile under
`ajv`. That is issue #223, which reached a real client as zero tools registered and the server
deregistered after its reconnect loop. `src/schema.rs` supplies the keyword; this is the assertion
that it reaches the wire, since the failure is a tool declaring its schema the other way round.

The reason no tier caught it is worth keeping: this harness is a hand-rolled JSON-RPC client, and
it never validated a tool *definition* — only the results of calling one. The assertion encodes the
SDK's rule rather than adding a Node client to CI.

Re-record after an *intended* change, and read the diff before committing:

```pwsh
$env:UPDATE_GOLDEN = "1"; cargo test --test mcp_smoke tools_list_matches
```

**Schema resolvability.** Every tool's input schema is an object schema whose `$ref`s all resolve
inside the same document. External or dangling refs break strict client-side validators, and a
codegen dependency can introduce them with no change here.

**Unknown arguments.** `every_tool_refuses_an_unknown_argument` walks the served surface and asserts
both halves of one rule per tool: the published `inputSchema` says `additionalProperties: false`, and
a call carrying a key the tool does not have is refused with that key named. It is a tripwire as well
as a guard — the keyword comes from `schemars` and the refusal from serde, so a dependency that
stopped emitting one or stopped enforcing the other would land here rather than as a tool quietly
disassembling somewhere else and reporting `"status": "ok"`, which is what `FOLLOWUPS.md` item 107
was filed for. The schema pass runs over **every** tool before any tool is called, deliberately:
`attach_kernel_local` takes no arguments of its own, and a regression that took its refusal away
would otherwise have this test attach to the local kernel on its way past. Its nested defs are held
to the rule too, with `BatchStep` the one exception — it flattens its action, which serde makes
mutually exclusive with the attribute, so `src/batch.rs` checks its leftover keys by hand. One
consequence shows up in the golden beside it: every tool now declares the `2020-12` dialect, where
`attach_kernel_local` used to carry rmcp's bare empty-object schema and no dialect at all.

**A value outside the contract** is a different check with its own test.
`a_qualified_name_is_refused_where_the_tool_supplies_the_module` drives `sk_symbol` with
`securekernel!…` and with `skci!…`, both refused before a session is looked for, because the module
there is the engine's spelling of the captured image and the tool applies it: a lenient engine
resolves the doubled form and answers the right address under the name
`securekernel!securekernel!SkdInitDebuggerDataBlock`, which is the one field a caller would quote
back. The unqualified form still reaches the ordinary session refusal, which is what says the rule is
about the qualifier rather than about the parameter.

**A second command in an operand.**
`an_operand_that_would_start_a_second_command_is_refused_by_its_own_tool` puts a `;`, a line feed and a
carriage return into an operand of fourteen tools that write it into a debugger command, with no
session open. Each has to refuse by naming the operand, which an answer about the missing session does
not do. The function that checks for one has unit tests, and they do not say which tools call it:
`ttd_calls` lost its call when item 141 made its query typed, and TTD still runs the debugger's `x` with
a pattern it cannot evaluate, so what came after a `;` ran. A wildcard has to get through, and so do
the quotes in the name of a C++ literal operator.

**Kernel connection secrecy.** `attach_kernel` takes exactly one of `connection` and `profile`, and
the schema cannot say so — both are optional there, deliberately (an untagged `oneOf` renders as a
schema composition clients handle unevenly). So the exclusivity is this server's own check, and
these tests are what hold it: both selectors and neither are each refused as a **tool** error naming
the alternative, and neither refusal spawns a worker. A profile that does not exist is answered with
the names that do, and a connection string typed into `profile` — the mistake that would defeat the
whole feature — is refused *without being echoed back*. Every one of these runs a fake profile
(`WINDBG_MCP_PROFILE_SMOKE_KDNET`, pointed at a documentation-range address) and asserts that key
appears on neither the JSON-RPC transport nor the log, checked against every line the server ever
wrote rather than against one result. `WINDBG_MCP_PROFILES` is pointed at a path that does not
exist, so a developer's real profiles can never be read into a failure message.

**Session transcripts.** A server is started with `WINDBG_MCP_TRANSCRIPT` pointed at a temporary
file, driven through a few calls, and shut down; the file is then read back as JSONL and asserted
on — every line a complete object, the calls in the order they were made, a `start` first and a
`shutdown` last, and sequence numbers that only increase. One of those calls passes a raw KDNET
connection (refused for its shape, so nothing dials and no test waits on a network), and the key
must appear nowhere in the file's **bytes** — checked against the whole file rather than a parsed
field, because a key that leaked into a corner nobody thought to look at is still a leak. Every
line the server wrote to stdout is then re-parsed as JSON-RPC, which is the claim that a transcript
being written cannot corrupt a client's connection.

A second test covers the other selector: a server recording, three `attach_kernel` calls that route
through a configured **profile** (an unknown name, the empty listing, and the connection string
typed into `profile`), and the profile's key absent from the file — while its *name* is still
readable, because a transcript has to say which target a session was pointed at. It also counts the
calls it recorded, so the absence assertion cannot pass on an empty file.

A third pins that recording is opt-in, and it uses **the same path twice** — which is the only way
that claim can be tested. A path the server was never told about could not be written whatever the
default was, so asserting it stays absent asserts nothing; here the first run proves the server
does write that exact file when asked, and the second, with the variable unset, proves it does not
when it is not.

The same executable is then run as `--render-cast` over that transcript, and the result is
validated as asciicast v2: a version-2 header with a shape, then events that are `[time, "o", data]`
triples whose times never go backwards. In the **protocol** tier deliberately — every property here
is about the shipped binary reading an environment variable, opening a file beside a live transport,
and reaching its own renderer, and none of that is provable in-process. `src/record.rs` and
`src/cast.rs` cover the shapes. A companion test asserts the opposite case: a server nobody asked to
record writes no file at all.

**Debugger tier.** Opens the checked-in kernel crash dump, confirms it mints a `session_id` that
`session_status` reports, reads it through `modules` / `registers` / `backtrace`, then checks the
session-handle contract on the wire (a stale handle is refused; the handle stops working once
`end_session` runs). It also pins the `isError` contract against a real engine: `threads` is `~`,
which DbgEng implements only in user mode, so on a kernel dump it must come back as a **tool error
carrying the engine's message** — not a JSON-RPC error, and not a dead session. Read-only
throughout, and it needs no symbols, so it runs offline.

It checks what an **open** hands back, which is a summary rather than the module table: the count
and the kernel's base against `modules`, the bug check against `crash_triage`, and the report
itself against the table it replaced — it has to be the shorter of the two. And it checks
`modules { "filter": … }` from both ends at once: the listing's rows are **parsed back as records**
and compared to the values for equality — same rows, same order, no others — filtered and
unfiltered alike. That is a stronger claim than the one this tier used to make ("every module the
values report appears somewhere in the text"), and it is the claim that
[#120](https://github.com/glslang/windbg-mcp/issues/120) made checkable: both halves are rendered
from one set of `IDebugSymbols3` records, where the text used to come from `lm m <pattern>` and the
values from a second implementation of its pattern grammar. It is also what proves no `lm` runs
here — that listing's backtick addresses, `Browse full module list` line and `Unloaded modules:`
tail do not parse as rows. A filter can match only *unloaded* images — `nvhda` on this sample,
twenty-six `nvhda64v.sys` and no loaded module — so those are checked in their own `unloaded` list,
matched by image name (the only name they have), each carrying the engine's `unloaded` flag, and
row-for-row against the text above. What used to be refused is checked as being *matched
literally* now: `nt[fd]*`, `n\t*`, `nt v`, `nté` and `nt; .detach` each come back as an empty
listing in both channels rather than as an error, and the session is still the dump it was
afterwards — there is no command for a `;` to end. The one refusal left is a filter that narrows by
nothing.

**And it checks that a listing is a *page* of the table** rather than all of it, which is the one
claim about this tool that only a real target with a real module count can support. A call naming
no `limit` comes back with 64 rows counted **across both halves**, with the unloaded rows still
among them — the share that stops two hundred loaded modules crowding out the images that have
gone — while `loaded`, `matched` and `unloaded_matched` go on reporting the target rather than the
page, and the text says which half was cut and names `limit` as the way to see the rest. Then the
same call with `limit: 2000` returns the whole table, so the page is a default and not a ceiling.
The saving is asserted as a ratio, since the bytes belong to the host: the tier prints both
figures under `--nocapture`, which on this sample reads `12268 B model / 16871 B wire for the
default page, against 53933 B / 74052 B for all 227 modules` — the same dump
[`token-budget.md`](./token-budget.md) records its baseline against, so the two can be read
together.

**A target that is open is a target that reads, and an image target was not.** The tier also
opens a PE with no debuggee behind it — `C:\Windows\System32\kernel32.dll`, no checked-in
fixture — and asserts that the session's **first** memory call answers the image's own `MZ`. Until
`FOLLOWUPS.md` item 111 (in [`DONE.md`](../DONE.md)) it answered `0x8007001E` instead, on every
read, until some other call happened to make the engine load the module; the open does that now.
The fixture is named rather than taken as *any System32 binary*, because the first one chosen was
`ntdll.dll` and the test passed with the fix backed out: of six images surveyed, `ntdll` is the
only one that answers a cold read anyway. Mutation-verify this one by removing
`worker::load_an_image_targets_module`, not by reading it.

**A refresh is asked for as the first call on a freshly opened session**
(`a_module_listing_can_resynchronise_the_inventory_before_it_lists_it`), which is the ordering
[#85](https://github.com/glslang/windbg-mcp/issues/85) is about: DbgEng's inventory holds the
module loads the debugger *saw*, so on a live kernel attach a driver loaded beforehand is in the
target and absent from the list. A dump cannot reproduce that gap — it carries its own complete
module list — so what this tier claims is the half that would otherwise break silently: the reload
**runs against a real engine, succeeds, and costs the listing nothing**, reported as a
resynchronisation that found the inventory already current (`refresh.before` equal to `loaded`, all
227 of them), with the rows still equal to the values row for row. The default call is asserted in
the same breath, because "cheap and backward compatible" is a claim about an *absent* field: an
answer that carried `refresh` unasked would tell every caller a resynchronisation had happened. The
gap itself is the live tiers' to claim — the generic one checks the reload runs over the KD wire
and loses no modules, and the CTF one asks *before* any symbol work and requires the challenge
driver in the answer.

**`registers` gets the same treatment, and its test runs against this host's own architecture.** A
default answer is documented as the integer registers, excluding the x87 and vector ones — and it
carried 64 of them, because DbgEng exposes `xmm0` twice and leaves the subregister flag clear on the
four 32-bit lanes it calls `xmm0/0` … `xmm0/3`. The tier asserts no default row's name carries the
`/` that names a lane, that no row spends bytes on `"subregister":false`, and that the default is a
**subset of `all`** — the last catching the two answers being computed by rules that have drifted
apart, a row the default has and `all` does not. It does **not** catch a register dropped from
both, which leaves the subset relation intact; that needs an oracle from outside the pair, and it
is a separate assertion that the instruction and stack pointers are still there under whichever
names this architecture gives them.

It opens the crash paired with this host's architecture — *The sample they open follows the host*,
above — rather than the shared x64 dump, on purpose: the rule is a naming
convention, and a convention that held on one architecture and not the other would cost the saving
silently on half the runners. That is not hypothetical — running it that way is what found ARM64
carrying `w0`–`w30` for the same reason and under a different name, which is
[`FOLLOWUPS.md`](../FOLLOWUPS.md) item 35, measured and declined. The test deliberately asserts
nothing about the ARM64 shape: it is a measured cost, not a settled contract.

It also triages the dump's bug check (`crash_triage`), which is the one place the tier depends on
the sample being a *crash* dump rather than any dump: the `0x9F` code and its four parameters read
through `ReadBugCheckData`, the stack walked and attributed to `nt` by load base, and the crashing
process read out of the current `_EPROCESS` — asserted as `System`, because the engine's own
`GetCurrentProcessExecutableName` answers `ntkrnlmp.exe` there for every process that has ever run
and that regression is invisible in any other check. `!analyze`'s half is checked for coherence
rather than for having run: a host with no `winext\ext.dll` has to say *why* the analysis is
missing rather than silently omit it, and a run that *did* happen is checked for shape — that its
parameter notes stay positional, and that the bucket is derived from the bug check code — rather
than for exact strings, which belong to whichever `ext.dll` the host has and would fail this tier
on a different WinDbg instead of on a change here.

**The coordinate, checked across the three tools that compute one.** `crash_triage`, `backtrace`
and `disassemble` each answer with `module` + `rva` — the offset into an image, which is what
survives a reboot and joins against a disassembler ([`coordinates.md`](./coordinates.md)). Nothing
in the code makes them *disagree*, because they share one walk and one renderer; this is the check
that says so from outside, where a future refactor can see it. `crash_triage` is run with
`analyze: false` and its frames compared field-for-field against `backtrace`'s — `!analyze -v` ends
with the scope at the target's default, so with it off neither call moves anything and the two
stacks are the same stack rather than two that ought to match. Then `disassemble` with no address,
which starts at the program counter, is checked to report the same `address`, `rva` and `module` as
frame 0.

The shape assertions around them hold on a host that resolves nothing: frames are in walk order,
`module` and `rva` are one coordinate and travel together (an `rva` with no `module` is an offset
from nothing), an RVA is unpadded because it is pasted after `module+` rather than sorted, and an
instruction's operands carry no ``fffff801`3c677ef0`` address form — the eight-hex/backtick/eight-hex
pattern specifically, not every backtick, since MSVC decorates real symbols with them and those are
deliberately kept.

**What somebody chose by hand is still chosen after a tool has looked elsewhere.**
`a_thread_chosen_in_a_kernel_session_outlives_the_tools_that_select_another` (`FOLLOWUPS.md` item 167)
chooses a thread, a process and a frame in the second dump below, and calls each tool that selects
something of its own. The registers and frames that come back with a scope are the chosen thread's even
where the debugger has dropped it, so the test also reads what the debugger takes for `@$thread` and
`@$proc`. At the end it asks for the processor that is current anyway, whose stack used to be the chosen
thread's. It needs no symbols but for the frame, since a stack is one frame long there without them. The
[live-kernel tier](#the-live-kernel-tier) asks the same of a live kernel, where more can go wrong.

**The other half of the coordinate is the identity**, and it has its own premise. `modules` reports
`timestamp` + `size` — the pair a symbol server is keyed by — and, for a module whose symbols the
engine has actually resolved, the `pdb` identity: `guid`, `age`, and the `key` those make. The
assertion checks the GUID's spelling (32 uppercase hex digits, no braces, no dashes) and that `key`
is the GUID with the age **in hex**, which is the composition whose failure mode is a URL that
404s. It is gated on `engine_resolves_kernel_symbols` and on nothing else — not on the target read that
guards the frame assertions, because it needs none: `modules` and the engine's own symbol
bookkeeping answer this without touching a page. The two premises fail apart in both directions, so
nesting it under the read gate would skip a check on a host perfectly able to run it. The hex/decimal confusion itself cannot
be caught here at all: a real `nt` reports age 1, where the two are identical, so that is pinned by
an offline unit test beside `PdbInfo` using age 26.

**A second dump, because the first one could not fail the right way.** The `0x9F` sample is a
watchdog bug check: it fires on an idle CPU's timer DPC, so there is no driver frame on its stack
at all, and it exercises the *absent* `faulting_frame` branch and never the one the tool exists
for. Its process is `System`, short enough to fit the 15-byte `_EPROCESS::ImageFileName` field the
process read originally used — so the truncation that field causes was invisible here too, and
turned up only against a real driver crash whose process was `mm_exploit_v5.exe` (reported as
`mm_exploit_v5.`). Two bugs hiding behind a green tier, both because a convenient fixture is not a
representative one.

So [`docs/samples/081226-2187-01.dmp`](samples/081226-2187-01.dmp) is checked in beside it: a
`0x13A` raised out of `nt!ExFreePoolWithTag` by a **PDB-less** third-party driver. It pins the
claims the other dump structurally cannot — a `faulting_frame` that exists, six frames below the
top and under a stack of allocator internals that a "blame frame 0" rule would name instead; that
frame as `MessageManager+0x1654`, an RVA asserted as a literal because it is a fixed offset into a
fixed image and was identical across five dumps that loaded the driver at five different
addresses; `symbol` absent rather than filled in with the module's own name; a `pool_tag`, which
only `!analyze` produces; and a process name longer than fifteen characters.

**A third dump, because neither of those is an ARM64 target.** The tier runs on ARM64 and, until
[#143](https://github.com/glslang/windbg-mcp/issues/143), read nothing there: the assertions that
touch a target's memory were gated off, so what the ARM64 entry proved was the protocol, the
session machinery and a module list. [`docs/samples/121524-4703-01.dmp`](samples/121524-4703-01.dmp)
is a `0xFC ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY` off this project's own ARM64 debuggee — a
user-mode process jumped into memory that is not executable, and the kernel bug-checked out of
`nt!MiCheckSystemNxFault`. It is 440 KB, the smallest of the five real crashes that machine had,
because every clone carries it for ever.

What it adds is an **ARM64 `_EPROCESS`, an ARM64 image's headers and an ARM64 stack's frames**,
read through the same three claims the x64 samples make. It also pins the one branch of the process
read that nothing else reaches: this dump does not capture the pool page `SeAuditProcessCreationInfo`
points at, so the engine falls back to the 15-byte `_EPROCESS::ImageFileName` and the answer is the
truncated `stack_buffer_o` — the fallback that the driver crash above, with its full
`mm_exploit_v5.exe`, exists to prefer.

**A fourth dump, because the fourth claim had never run on an ARM64 stack.** Attributing a frame
to a third-party driver — turning a captured frame into `module+RVA` off the load base — was
asserted only against x64 frames until
[#154](https://github.com/glslang/windbg-mcp/issues/154). The ARM64 sample above cannot stand in:
its `0xFC` is a fault at the *user-mode* payload, so its faulting frame is in no module at all,
which is the opposite shape. That needed a crash produced rather than a sample found, and the
producing turned out to be the hard part.

[`docs/samples/082126-7015-01.dmp`](samples/082126-7015-01.dmp) is a
`0x139 KERNEL_SECURITY_CHECK_FAILURE` off the same ARM64 debuggee, with HEVD loaded.
**Every obvious trigger fails to crash it**, and the reason is worth recording because it costs an
afternoon otherwise: HEVD wraps its triggers in `__try/__except`, so a kernel-mode access violation
is caught and returned as a status. Its null dereference returns `STATUS_ACCESS_VIOLATION` and the
machine runs on; its non-paged pool overflow returns success; its use-after-free double free
returns success twice and is detected minutes later on a heap-maintenance worker thread, as a
`0x13A` whose stack is `nt`-only — no driver frame anywhere, which is exactly the fixture this one
is not.

What SEH cannot catch is a **fail fast**. `HEVD_IOCTL_BUFFER_OVERFLOW_STACK_GS` compiles its
trigger with `/GS`, so overrunning the stack buffer corrupts the cookie and the driver's own
`__report_gsfailure` runs `mov w0, #2; brk #0xf003` — the ARM64 spelling of
`__fastfail(FAST_FAIL_STACK_COOKIE_CHECK_FAILURE)`. The bug check is raised **inside the driver**,
and the faulting frame is `HEVD+0x10dc`, that instruction's fixed offset in a fixed image.

Reproducing it takes one call, through this repo's own harness, on the debuggee:

```pwsh
$hex = '41' * 1024   # the buffer is far shorter; the cookie is what matters
.\tools\ioctl_harness.ps1 -Device \\.\HackSysExtremeVulnerableDriver -Code 0x222007 -InputHex $hex
```

`0x222007` was read out of the driver's own dispatch rather than taken from HEVD's headers, and
that check earned its keep: this build's IOCTL codes are not the ones the widely-quoted list gives,
and the code that list calls the null dereference is `FREE_UAF_OBJECT` here. `decode_ioctl` and the
dispatch walk in `.claude/skills/live-kernel/SKILL.md` are how to redo it against another build.

**The two driver crashes are asserted on every host, not paired by architecture** — the one place
this suite deliberately does not pair. An engine that resolves symbols reads either dump either way
round, so pairing them would mean an ARM64 runner stopped reading the x64 crash it reads today:
trading one architecture's coverage for the other's rather than adding it. What the pair covers
that neither does alone is the attribution arithmetic against a second architecture's stack.

**`!analyze`'s own attribution beside it is a fact about the host, not about either dump**, and
this file said otherwise until 2026-08-30 — that `MessageManager` has no PDB so `!analyze` calls
it `Unknown_Module`, and that `HEVD` ships one so `!analyze` blames it by name. Measured on one
engine against both dumps, they behave identically, and what decides it is whether
`triage\triage.ini` is beside the engine:

| beside the server | `analysis.ran` | `analysis.module_name` |
| --- | --- | --- |
| `winext\` and `triage\` | `true` | the driver's name |
| `winext\`, no `triage\` | `true` | `Unknown_Module` |
| neither | `false` | absent |

The last row is **what CI has** — `ci.yml` copies `dbghelp.dll` and `symsrv.dll` and no extension
directory at all — so every `!analyze` assertion in this tier is skipped there, and a green CI run
says nothing about any of them. Run the tier on a host with a bundled engine before believing an
`analysis` claim is covered. The missing PDB does cost something, but not the module: both
buckets end `!unknown_function` whichever way the table above falls.

**`driver_surface` against a dump, where the failure to look for is a successful call.** The
composite's selling point is that a section which cannot answer does not take the others down with
it, and the tempting mistake is to apply that to the whole tool and answer with four `unavailable`
sections instead of a refusal -- a successful call reporting a driver with no devices, no control
codes and no sensitive imports, which is exactly what a clean driver looks like. The fourth, an
empty dispatch table, is not something any driver has, so it is the one tell -- and a tell a reader
should not have to notice is not a safeguard. So the per-section rule stops at the driver object, every section being read from something
it points at, and the test asserts a refusal, its `debugger` category, and that no partial survey
came back beside it. Not the message text: which refusal arrives depends on whether this bench's
`nt` symbols resolved, and the advice inside it is pinned by a **unit** test instead, where it is
deterministic.

**A fresh kernel attach has one module in it, and that is not a detail.** Measured on this bench
2026-09-13: `attach_kernel` reports **1 module** loaded (`nt`), and `modules { "filter":
"mountmgr" }` matches nothing — the debugger's inventory holds the loads it *saw*, so every driver
loaded before the attach is absent from it rather than from the target. `refresh: true` then finds
156, mountmgr among them, at exactly the base its driver object had been reporting all along.

What that costs is not cosmetic. In the unrefreshed state `driver_surface` recovered **19** control
codes instead of **45**, with both of mountmgr's 81-entry jump tables unresolved, every address
unattributed and the hazard section `unavailable` — because following a table needs the image's
executable ranges, which need the module extent, which need the inventory. The tool is honest about
it (the map lists both tables under `unresolved`, so it reads as the lower bound it is), and
`unattributed_image` now names `refresh` as the remedy rather than plain `modules`, which in that
state lists nothing. **So the live-kernel driver tests refresh first**, and that line is a finding
rather than setup.

**`driver_surface` on a live kernel, where what is checked is that it composes.** Its three
constituents each have an oracle already, so restating those here would test `ioctl_map` a second
time rather than test that the composite *returns* `ioctl_map`'s answer -- and a section quietly
built from a second, drifted copy of the analysis is the failure a composite is most likely to
have. The test is therefore a differential: `driver_surface` on `\Driver\mountmgr`, then
`ioctl_map`, `driver_hazards` and `device_security` called separately on what the survey says the
dispatch routine, the image and the device are, with the embedded answers compared as values.
Because those arguments come from the survey's own report, the driver object is first checked
against `!drvobj` -- somebody else's extension -- so a survey of the wrong driver cannot compare a
wrong answer against a wrong oracle and pass. What it asserts about the hazard section is in three parts, and **only the third compares the two calls** -- because they are two calls with two clocks. A section carrying no scan must say why (never `ok`, never silent), a section carrying one must be complete exactly when that scan covered its subject, and the payloads are compared when there is one on each side and no deadline stopped either. Four review rounds went on trying to compare more than that: mountmgr's import directory is in a pageable section and is often not resident on a live kernel, so `driver_hazards` there cannot succeed however healthy it is — measured, 512 bytes at `0xfffff80237249fae` unreadable — and requiring `ok` tested the target's paging state rather than the composition. But the failure side cannot be compared either: the survey can spend its shared clock inside the scan and fail with a timeout while the standalone call, on a fresh deadline, reaches that unreadable page, and both are right. That the section carries the failure's **own** message rather than a second account of it is therefore pinned at the arm that builds it, by `worker::tests::a_refused_section_carries_the_failures_own_message`, where no clock can reach it. The branch that does not compare **prints why**, so a run where the payloads were never compared says so rather than passing quietly. It also asserts the link search is **absent** from
the composite's devices, so that adding it later is a visible change rather than a silent one that
would make the `TOOL_NOTES` pointer at `device_security` wrong.

**`device_security` against a dump, which is the one target it cannot answer about.** A kernel
minidump captures no object namespace: `nt!ObpRootDirectoryObject`, `nt!ObpInfoMaskToOffset` and
`nt!ObHeaderCookie` all read `????????`, none of them being in the small set of pages a bug check
writes. The failure this asserts is the quiet one -- a walk treating an unreadable root as an empty
directory reports every device as **not found**, which is a sentence about the caller's device name
and says nothing about the dump.

So what it checks is the refusal's **category**, and the wording deliberately not. Measured
2026-09-12, where `nt` had loaded with **no symbols**: the walk is turned away before the globals are
ever reached -- it cannot locate `_OBJECT_DIRECTORY_ENTRY`. A bench whose symbols resolve gets past
that and is refused at the unreadable globals instead, with different and equally correct prose. Both
are `debugger`, which is the half that matters: `invalid_argument` is what "that device is not in that
directory" would carry, and it sends a reader to check a name that was correct.

That split is *also* pinned as a unit test (`a_namespace_refusal_says_whose_fault_it_is`), because
this tier cannot reach it -- the walk fails earlier here, and a live kernel answers rather than
failing, so nothing that runs anywhere exercises the mapping. It was green under a mutation making
every variant `invalid_argument` until that test existed. The positive half is the live-kernel tier
below; there is no dump-tier answer to this tool, and that is a property of dumps rather than a gap
here.

**`ioctl_map` against a real driver, and against one this build cannot decode.** The x64 driver
crash carries `mountmgr`, whose control codes
[`driver-ioctl-walkthrough.md`](driver-ioctl-walkthrough.md) recovered by hand before there was a
tool — so the map has a published oracle: 48 case records over 24 codes, every one
`METHOD_BUFFERED` and device type `0x6d`, two 81-entry switch tables followed to 13 codes each, and
nothing left unresolved. A code compared in two places is two records, which is why there are more
of the first figure than the second. **That oracle was 45 over 23 and was wrong**, because the
walkthrough it comes from is my own hand recovery of the same driver: both missed `0x6dc000`
and agreed with each other about it. What found it was Ghidra and Driver Buddy Revolutions,
run over the same cached image — a second opinion from an implementation that is not this one,
which is the thing a fixture derived from my own reading cannot be. Each of those numbers moves in a direction a reader would
believe if the recovery breaks — a table read at a guessed length gives *more* codes, a chain that
loses its `sub` rebase gives different ones, a graph missing an edge gives fewer — which is what
makes this the oracle for any change to the walk rather than a demonstration of it. **A kernel
minidump carries no driver pages**, so the bytes come from the image file the symbol server
supplies and the engine caches; a host that cannot disassemble the routine stands the test down
rather than asserting an empty map, and the probe for that is `disassemble` — a different tool
reading the same bytes, so a regression in the one under test cannot be what silences it.

The ARM64 driver crash is the negative, and it is asserted rather than skipped: an x64 engine reads
that dump perfectly well, so the map has to be **refused**, naming the machine it found, rather
than answered. A routine whose compares this build cannot read yields no code and no switch, and
"this driver accepts no control codes" is a real driver's answer — a reader has no way to tell the
two apart.

**It is a negative about the operands, not about the architecture, and since
[#297](https://github.com/glslang/windbg-mcp/issues/297) those are different things.** A64's
control *flow* is decoded and its operands are not, so `reachable_from_dispatch` answers on the
same dump that `ioctl_map` declines — and the pair on one fixture is what says the two gates came
apart rather than one of them being forgotten. The walk's assertion is `blind_stops: 0` beside a
`reachable` verdict, which is the thing a refusal could not have reported: before #297 every
instruction there was unread, so the walk would have explored exactly one and said NOT REACHABLE.
Its recipe is left at the default rather than switched off, because the recipe pass is the one part
of that tool reading more than the flow; on A64 it gets exactly the flow, and the two `cbz`
directions it reports are checkable against `uf`. It uses `nt` rather than the dump's own `HEVD`,
and not for convenience — a kernel minidump carries no driver pages and no image is served for a
third-party driver here, so `HEVD`'s code is not there to walk.

Those checks are made against **typed fields** wherever a tool has them (issue #84): the handle is
read from `structuredContent`, not from a `session_id:` line; `nt` and `hal` are matched as module
records rather than as the third token of a rendered row, which is what used to break on a column
shift and name the wrong cause; the stale-handle refusal is checked by its `stale_session` category
rather than by its wording. A field is a contract; the text beside it is a rendering, and rewording
it must not fail a test. The one exception is deliberate: `tool_text` still exists and is still used
where the *rendering* is the thing under test (a batch report, an interrupted call's note).

It also covers process-per-session, which cannot be checked any other way — the claims are about
processes, so they need real ones:

- *Two sessions coexist.* Two dumps open at once, and the first handle still works after the second
  open landed. Under the single-engine design this was impossible by construction.
- *A symbol path can seed later sessions without becoming shared worker state.* Two workers are
  open before `set_symbol_path` remembers a unique local directory: the other existing worker must
  stay unchanged, the next open must inherit it, and a session-only override must not replace it.
  Clearing the remembered setting then sends a final open back to its ambient DbgEng path. Empty
  temporary directories prove the routing with no symbol server, matching PDB, or network.
- *A program that a test builds leaves no copy of its symbols.* `FOLLOWUPS.md` item 160. The debugger
  has to read the PDB in the folder the test built it in and later deletes. A copy in a symbol store
  would stay, one more with every run. It prints `SKIPPED` in a shell that has a symbol path of its
  own, which may ask for copies.
- *A kernel attach that never connects costs one session.* An `attach_kernel` at a dead port parks
  exactly as a guest that is not in debug mode would; the test then opens a dump **while it is
  parked** (the regression test for [#61](https://github.com/glslang/windbg-mcp/issues/61)) and
  checks that ordinary `end_session` preserves it, then explicitly hands it off with its session
  ID and exact worker PID. Only that handoff may terminate it; the result must not claim detach.
  It skips itself if the attach fails outright instead of parking (a busy UDP port), because there
  is nothing to assert about a park that did not happen.
- *A profile-named attach opens a session and discloses no key.* The same dead-port park, opened by
  `profile` instead of `connection`: `session_status` names the profile and reports the connection
  as `key=<redacted>`, and the key is absent from the transport and the log for the whole life of
  the session. The unit tests prove the resolution and the redaction; only this proves they hold
  over the wire, which is where [#81](https://github.com/glslang/windbg-mcp/issues/81) was.
- *Ordinary dump workers do not outlive the connection.* Reads the engine pid out of `session_status`, disconnects,
  and checks the process is gone — otherwise every disconnect leaks a debugger process, and for a
  launch or an attach, a debuggee with it.
- *Unresolved kernel workers survive supervisor loss.* Synthetic dead-port attaches must survive
  both orderly shutdown and forced supervisor exit beyond the ordinary EOF grace. Tests pin the
  exact synthetic child process handle for panic-safe cleanup; they do not touch a live guest.
- *No worker opens a console window of its own.* Reads the same engine pid and checks it is in
  **this harness's** console process list. A console child of a console-*less* parent is given a
  brand-new visible console, which is what a GUI MCP client's server spawns for every session
  ([#273](https://github.com/glslang/windbg-mcp/issues/273)) — so the fix is a creation flag
  applied only where there is no console to inherit, and this is the assertion that refuses the
  simpler unconditional version: that one opens no window either, and silently moves a worker's
  stderr to a console nobody reads. It stands down on a harness with no console, where the flag is
  applied and there is no sharing to observe; `engine.rs` covers that branch.
- *A batch commits or fails, and its rollback runs either way.* `src/batch.rs` proves the executor
  over a scripted debuggee; this proves the wiring — argument schema, the op crossing the pipe, the
  engine seam, the report coming back — by running one batch to `COMMITTED` (with a capture bound
  from one step and interpolated into the next) and one to `FAILED at step 2 of 3`, with the same
  `always` block on both. The claim only a real engine can settle is the second one: the rollback
  ran **inside the worker process**, on the failing path, before the tool call returned. Both
  outcomes are read from the **typed** half as well as the prose — `outcome`, `at`, `committed`,
  `rollback_complete`, each step's `result`, the interpolated `action` — because that half is what
  a transcript records and what a client branches on, and the two agreeing is what keeps the report
  honest. It also pins the pairing only this tool has: a batch that ran answers `status: "ok"` on a
  result flagged `isError`.
- *A transcript records both teardowns and invents neither.* Two sessions, one ended by hand and
  one left to the disconnect, and the file has to account for both — a disconnect has no caller to
  answer, so the transcript is the only record of whether each target was released or a worker was
  killed still holding one. The other half is the absence: an `end_session` terminates its worker
  on purpose, so the pipe reaching EOF is the teardown finishing, and a "lost its engine" record
  after it would report a failure that did not happen.
- *A call that names no session records the one it reached.* Two sessions open and a `modules` call
  with no `session_id`, which routes to the newest. With one session open this proves nothing —
  any answer would be right — which is why there are two.
- *A session reclaimed at the limit records what became of it.* The third way a target is let go,
  after `end_session` and a disconnect: opening past `MAX_SESSIONS` reclaims the oldest idle
  session in a background task, with no caller to answer and nothing in the tool result to say it
  happened. The test opens one past the limit and waits for the record rather than assuming it has
  landed, so a reclamation that never reports is this assertion failing and not a puzzle later.
- *A walk marks what it cannot read and keeps going.* The claim
  [#103](https://github.com/glslang/windbg-mcp/issues/103) is about, and the one that needs a real
  engine: `src/walk.rs` proves the traversal against a fake address space, and this proves the
  holes behave the same when they are DbgEng's. It asserts the **contrast** rather than describing
  it — `execute { "? poi(0x1000)" }` fails outright (the low 64 KB is reserved on every Windows
  target, so it needs no knowledge of this dump), while `walk_memory` returns the same address as a
  row between two module bases whose `MZ` it really read. Then array mode over the `nt` DOS header
  at its own field widths, and a chain from that unmapped address, which must stop with
  `unreadable_link` **naming the node** and carry the engine's reason for reading nothing at all.
- *A refused command answers with what the engine printed.* `FOLLOWUPS.md` item 126, on the three
  roads a caller's own text takes to the engine. A `.for` loop through `execute` whose third pass
  reads the same unmapped address has to fail **and** carry `row 0` to `row 2` and the engine's
  `Memory access error` — in the text, and in the typed half as `error.engine_output`, with
  `error.message` left as this server's account alone. A `debug_batch` step of `? nowhere!Nope`
  has to fail with `Couldn't resolve error at 'nowhere!Nope'` as its output and as the typed step's
  `engine_output`, and `go` on the dump
  has to say `No runnable debuggees`. All three answered `0x80040205` and nothing else before,
  which is the code for each of them, so the engine's line is the only thing that tells them apart.
- *A pool walk takes this server's deadline, not the walker's default.* Asserted against the
  worker's log (`RUST_LOG=windbg_mcp=debug`) rather than against the answer, because on a dump the
  number has no visible consequence — the pool is local memory, so every budget from 15s to 120s
  produces the identical result. That is exactly why it shipped wrong
  ([#75](https://github.com/glslang/windbg-mcp/issues/75)): the query carried no deadline at all and
  quietly took dbgscope's 120s however long its caller was willing to wait, and nothing that looked
  at results could see it. The test sets the call budget to 90s and checks the worker derived ~75s
  — a range, since the milliseconds already spent come off the patience, and one that contains
  neither the 15s floor nor the 120s default. 90s rather than something tighter because the budget
  is the **server's** and so governs the `open_dump` the test needs first: at 60s that open timed
  out on a contended CI runner and the test failed having measured nothing about the budget it
  exists to pin (`FOLLOWUPS.md` item 86). The query itself is allowed to fail: the sample dump has
  no pool-layout symbols on a bare machine (that is the live tier's business), and the budget is
  derived before the first page is read.
- *A running command is interrupted on request.* A `.for` sized to run for hours is stopped by
  `interrupt` while its `execute` call is still outstanding, comes back **as a result** carrying
  what it reached, and the session serves the next call. It belongs in this tier rather than the
  bounded one below because nothing waits out a deadline: the break lands in milliseconds
  (measured: 203ms), and the test bounds the session's call budget so a *failure* fails fast —
  anything at the watchdog's bound means the deadline did the work and the run proves nothing about
  the request path, which the assertions say. That budget is 90s and was 30s, for the same reason
  as the test above: 30s did not outlast the open it also caps. The claim only the shipped binary can settle is
  that the interrupt is answered by the worker's **request reader** rather than queued for its
  engine thread: queued, it would be read only once the command had ended, and every other
  assertion here would still pass. The test retries the interrupt until it reports it reached
  something, because the worker claims the job a moment after the request is written and an
  interrupt landing in that gap correctly binds to nothing — racing it is the test's problem, not
  the server's. Proof it was cut short is the loop counter in `$t0`, as in the bounded tier.
- *A teardown mid-batch rolls it back first.* Two tests, one per teardown, both with a batch parked
  in twenty seconds of `.sleep` steps. `end_session` gets the version with a client still attached:
  it returns in seconds rather than waiting the batch out, and the batch's own call comes back
  `BATCH: ABANDONED` with the rollback complete. The **disconnect** version has nobody left to
  report to — client, supervisor and worker are all gone by the time it is checked — so the rollback
  writes a file (`.logopen`/`.echo`/`.logclose`) and the assertion is made against the filesystem
  afterwards, which is as close as a dump gets to the byte a live target would have restored. Both
  wait for a marker the batch's *first* step writes before tearing anything down: timed with a sleep
  instead, a slow machine would test the refuse-to-start path and pass just as green.
- *Interrupting a batch stops it and rolls it back, keeping the session.* The same twenty-second
  batch, stopped with `interrupt` instead: `BATCH: INTERRUPTED`, rollback complete, and the session
  still usable afterwards — which is the whole difference from the `end_session` version above.
  The assertion that carries it is a **second marker file** written by a step *after* the sleeps: a
  batch that ignored the interrupt reaches it, and the file says so independently of what the report
  claims about itself. That is the bug the interrupt itself created, and it needs a real engine to
  reproduce: an on-request interrupt returns the output the command reached rather than the error the
  break provoked, so the interrupted step comes back `Ok` with its assertions intact and the executor
  saw a step that simply ran. `src/batch.rs` pins the executor's half against a scripted debuggee,
  which answers `Ok` to the interrupted step for exactly this reason.
  It records a transcript too, because this is the only place the *interrupted*-transaction half of
  the [#87](https://github.com/glslang/windbg-mcp/issues/87) contract is real: an `interrupt` that
  genuinely reached a running batch, recorded as its own cause, followed by a verdict whose
  `outcome` is `interrupted` and whose `rollback_complete` is true — as fields, which is what an
  unattended run has to be able to act on rather than a paragraph it would have to match on.
- *Interrupting a batch during its **rollback** is refused.* The severe half of the same problem,
  and it needs no earlier interrupt to set up: cleanup is reached on every path, so a *first* break
  landing there hits a restore command — recorded as a step that worked, reported as `rollback:
  COMPLETE`, with the target still changed. The batch's `always` block writes a marker when it
  starts and another when it finishes, so the interrupt is staged on the first and the second is the
  proof the rollback ran whole; the refusal has to say it is a rollback, or it reads as a bug.

- *A raw execution-control command moves the target instead of wedging the session.*
  [#226](https://github.com/glslang/windbg-mcp/issues/226), end to end through the shipped
  transport. `execute` with `t`, `p` and then `g` against a launched `cmd.exe`: each has to say the
  target moved, the `g` has to report the breakpoint it reached, and a `go` afterwards has to work
  — the last being the property the issue is actually about, since before the fix every
  execution-control call on that session failed with `0x80040205` for good while `bl` and `r` kept
  answering. All three commands rather than one, because all three are doors to the same state and
  a fix that closed one would look identical from the outside. What is asserted about `t` and `p`
  is the appended *position* rather than debugger output, and that is measured rather than a
  stylistic choice: the pump captures module loads and a stop banner for a `g` and an **empty
  string** for a step, because DbgEng prints a step's new location from the command's own
  completion and not from the wait.
- *A resume that reaches no stop says so and leaves the session usable.* The bug underneath #226,
  and the more serious of the two — reachable with no `execute` anywhere near it. A `debug_batch`
  `resume` step given three seconds against a target that will not stop in three seconds: the text
  has to say the target was broken in at the bound, `registers` afterwards has to work, and the
  report has to call the session stopped. Before the fix the finite `WaitForEvent` underneath left
  the target running with no current process/thread, so every one of those failed and the call
  still reported success. Driven through a batch rather than `go` for the three-second bound; the
  `timed_out` field `go` itself answers with is asserted false on the test above, and its true case
  belongs to dbgscope's own engine tests, where a two-second bound costs nothing.
- *A breakpoint says where the other symbols of its name are.* `FOLLOWUPS.md` item 149. The TTD tier's
  fixture is launched and never resumed. The debugger takes the name `named_twice` for one of the two
  functions that have it, and `other_symbols` has to give the other's address, which the test knows
  from a second name that only that one has. `named_twice+0x4` is answered the same. A name the
  debugger finds ambiguous leaves the breakpoint deferred, with both addresses listed. A name with one
  symbol, and an address, add nothing. Neither does `poi(@$csp-0x100)`, which the test points into a
  module whose symbols are still deferred, and they have to stay so.
- *A tool given a name says where every symbol of it is.* `FOLLOWUPS.md` item 157. The same fixture, run
  to its end. Asked for the exact name, `symbols` has to list both functions called `named_twice`, the one
  the debugger takes first, with the module's name and without. `disassemble` and `evaluate` answer for
  the first and give the other's address in `other_symbols`, and the same for `named_twice+0x4`. An
  address, and a name with one symbol, add nothing. Of the name the debugger finds ambiguous, `symbols`
  lists both, `evaluate` has no value and both in `other_symbols`, and `run_to_address` and `disassemble`
  fail with both addresses in the message. A batch's `run_to` step reaches the first `named_twice` and
  gives the other's address in its text. From there `run_to_address` is asked for it again, and the
  program calls only the other and exits: the verdict is `target_gone`, and `other_symbols` is still there.
- *A run that waits for symbols where it stops can be ended.* `FOLLOWUPS.md` item 164. The same fixture,
  launched with its PDB taken away, and a local symbol server that has the file and sends it so slowly that
  the debugger would wait for four minutes. `run_to_address` comes to its address and waits there. An
  `interrupt` the first time, and its own limit of five seconds the second, have to end that within 20
  seconds, with the verdict `hit`. Then a `read_memory` has to work, which fails where the break is still
  pending, and a `step_into`. It needs an engine that hears a break while it downloads, and stands down on
  one before 10.0.29617. Windows' own is older, and the CI runners use that, so run it where WinDbg's engine
  is beside the exe.

- *A run started asynchronously is waited for, broken in, and read twice.*
  [#83](https://github.com/glslang/windbg-mcp/issues/83), the whole lifecycle in one test against a
  launched `cmd.exe /c ping -n 30` — chosen because it runs for half a minute with nothing to stop
  it, so "the target is moving" is a state the test can *be in* rather than a race it has to win.
  Six assertions, each about a different half of the feature: `continue_async` answers
  `running: true` (the claim `go` cannot make, since it answers only once the target has stopped); a
  second `continue_async` is refused as `target_running` **naming the run already there**, since a
  refusal with nothing to wait for leaves a caller stuck; `registers` is refused with the same
  category rather than queued; `session_status` reports the run while everything else is refused, it
  being the one tool that answers there; a 1.5s `wait_for_stop` runs out with no stop and leaves the
  run untouched, which is what makes a short wait a poll; and after `break_in` the stop reports
  `interrupted` — not a place the target chose to stop — with `stopped_at` and `thread` present and
  `processor` **absent**, a user-mode target having no processor number rather than processor 0. Then
  it reads the stop a second time and gets the same answer, and `registers` works again, which are
  the two halves of "a stop is read rather than taken".
- *A session can be ended while its target is running.* The teardown that cannot queue: every other
  operation on a worker's engine thread ends on a clock that process owns, while a run ends when the
  *target* stops — thirty seconds here, potentially an hour on a live kernel — so an `end_session`
  queued behind one would have its grace expire against a worker doing exactly what it was told, and
  the worker would be killed still holding the target. Asserted on `released: true` rather than on
  the call succeeding, because a teardown that killed its worker also "succeeds" and the difference
  between the two is the entire subject. It is the same release a **client disconnect** runs, which
  is why this covers the disconnect policy without staging a disconnect.

- *A target that ends during a resume is an ending, and the session says so.*
  [#242](https://github.com/glslang/windbg-mcp/issues/242) and `FOLLOWUPS.md` item 48, through the
  typed surface: `go` on a `cmd.exe /c exit` has to come back **not** a tool error, with
  `target_gone` on the stop report, no `stopped_at` (a target that is gone has no position, and
  naming one invents a stop), and the ending in the text as well — a structured-aware client
  forwards `structuredContent` and drops the text, so a fact on one half is a fact half the clients
  never see. Then the chain: `backtrace`, `registers` and `execute 'k 3'` each have to be refused
  with the same sentence and the category `stale_session`, and `end_session` has to work, since it
  is what every one of those refusals points at. Both halves are asserted because either alone is
  satisfiable by something wrong — reporting the ending while leaving the half-dead chain in place
  fixes a message, and refusing everything afterwards without reporting it turns a program
  finishing into a call that failed. The category rather than the message, which is what caught
  `engine_error` folding it into `debugger`.
- *A target that ends during the raw hatch's pump reports it with what the pump captured.* The
  minimal repro from the issue, and the corner #226's fix left open: `execute 'g'` sets the run
  state and returns its echo, so it is `settle`'s pump that the exit races. What is asserted about
  the output is only that it **survived** — which lines a `cmd.exe` prints on its way out belongs
  to the host, and the buffer being discarded with the wait's error was the bug. Plus the absence
  of "now stopped", since the sentence the *other* endings get would name a position that does not
  exist.

  These four are the only tests in the suite that drive **execution** on anything but a live
  kernel, which is exactly why both bugs survived: the live-kernel tier was already on the bounded
  wait, and no other tier can `go` at all. The two above use a target that never stops; these two
  use one that is over on the first resume, and that difference is the whole of what they add.

- *Ending a session leaves a process this server only attached to running.* `FOLLOWUPS.md` item 51,
  and the only test here whose live target the debugger did **not** create: a `ping` started by the
  test, attached to with `attach_process`, and still running after `end_session` — where it used to
  be terminated, because the engine ended the session passively and a debuggee whose debug port is
  destroyed is killed by the kernel. What this adds over the dbgscope test that covers the same
  fix is the step the original report blamed and no engine-level test contains: the **supervisor
  terminating the worker** afterwards. The result's own sentence is asserted beside the process,
  because the two endings are opposite, neither is visible from the caller's side, and a wording
  that stopped saying which one happened would leave the caller no way to tell.

  **Asked of the kernel, not of `Child::try_wait`**, and that is the trap rather than a preference:
  a debuggee the kernel kills has its exit status set before the call that killed it returns while
  its process object is not yet signalled, so `try_wait` answers "still running" for a process that
  is already dead. dbgscope's first version of this assertion passed with the fix backed out for
  exactly that reason, and `CheckRemoteDebuggerPresent` is no better — it reads `false` after either
  ending, since the passive end really does tear the debug port down, which is *why* the process
  dies. The exit code is the only probe that separates them, and it separates them completely.

**The listener's lease.** `--listen` gives up the one property stdio has for free: a closed stdin
means the client is definitively gone, and every target is released. Over HTTP a silent client is
indistinguishable from one that is thinking, so a **lease** stands in for that moment — and it is
the only part of this server whose failures cost a *target* rather than a call. Every rule of it has
unit tests in [`listen.rs`](../src/listen.rs) against the state machine directly; what those cannot
reach is the wiring, which is what these assert against a real listener on a loopback port, with a
hand-written HTTP client (a library that normalised a `409` into an exception, or hid the session
header, would be asserting on this server's behalf).

**Eleven of them need no debugger**, because none of them needs a session to be open: the seven
below, the three after them, and *Two clients are served two surfaces* from the section after that —
whose third test, the token file, is already one of the three. Counting them by grepping for
`Listener::start` gives ten and is wrong: *It will not start without a token* spawns the exe
itself, because a listener that will not start cannot be started by the helper.

Six are the lease's own, and not one of them presents a **second credential** — so what they prove,
they prove for the `local` client alone. That was once the whole listener tier, and the gap it left
was [`FOLLOWUPS.md`](../FOLLOWUPS.md) item 29; the three tests under [Two clients, two of
everything](#two-clients-two-of-everything) below are what closed it:

- *It will not start without a token*, and says which variable is missing. The listener exposes
  every tool on its configured surface, including ones that write to a live kernel; a quiet default would be a
  server nobody knows is open.
- *An unauthenticated request is refused, told nothing about what is here, and **costs the server
  nothing***. The last clause is the one worth a test: the bearer check runs before the lease is
  touched, so a wrong token must not renew one or reach the state behind it. It mattered more
  sharply while the gate existed — a request that reserved kept every other request of that
  credential out, so anything that could reach the port could lock the real client out without ever
  authenticating.
- *A credential's second **MCP session** is served alongside its first.* This was a `409` until the
  tenancy gate was retired (2026-08-20, [`FOLLOWUPS.md`](../FOLLOWUPS.md) item 28): with sessions
  owned per client, a credential opening a second MCP session contests nothing — both reach the same
  debug sessions, because they are the same client. Both are exercised, and the assertion underneath
  is that an id **this server never issued** is still not served. An id *another client* holds is
  refused too; that needs two tokens, so it is asserted below rather than here.
- *Going quiet is not leaving; saying goodbye is.* Every request is its own connection — which is
  what a client behind a tunnel looks like — so silence is the resting state, and a server that read
  it as departure would release a working client's targets between two of its calls. Returning with
  the id it left with is served; after a `DELETE` that id is not. The second half used to be read off
  the `409` a second `initialize` got while the first was held, which is exactly what no longer
  happens.
- *`2026-07-28` is served — the opening **and** everything after it.* The revision current clients
  negotiate has no session id
  ([SEP-2567](https://modelcontextprotocol.io/seps/2567-sessionless-mcp)), so it exercises the
  listener as a client that never presents one: a `tools/list` and a `tools/call` carrying only
  per-request `_meta` are answered. The opening is the other half and is deliberately *not* like
  them — an `initialize` is a legacy request whatever revision it names, so it negotiates down to
  `2025-11-25` and mints a session id the requests after it then ignore. #168's failure lived in
  exactly that seam, so making both halves agree would stop the test driving the shape that broke.
  It exists because
  [#168](https://github.com/glslang/windbg-mcp/issues/168) reported the opposite from a hand-rolled
  probe, so it spells the revision the way it has to be spelled — the `MCP-Protocol-Version`
  header, `params._meta` carrying the protocol version and the client's capabilities, and
  SEP-2243's `Mcp-Method` (plus `Mcp-Name`, which SEP-2243 maps per method: `params.name` for
  `tools/call` and `prompts/get`, `params.uri` for `resources/read`, and nothing for the rest).
- *An under-specified stateless request is told which part it is missing*, rather than merely
  refused. Both shapes the probe sent are pinned here, so the same `400` cannot be read as a broken
  listener a second time.
- *A refusal on the stateless route is in band, and a malformed request is not.* A `--tools crash`
  listener refusing `debug_batch` on `2026-07-28` answers `200` with the `-32602` in the body, and
  the same call one `_meta` key short answers `400` naming the key. The split is `rmcp` 3.5.1's
  (upstream #1322; every 3.x before it sent a handler's `-32602` as `400`, which a client on that
  route reads as a server that predates the revision), so this is one of the two assertions that
  make `3.5.1` a floor, the other being the stdio probe-then-handshake under *Protocol revisions*
  above: it fails against 3.5.0, checked by pinning it.

Three more need no debugger either, and none of them is about the lease:

- *A **token file** names its own clients, and shuts the environment out.* Both halves pull against
  each other, so both are asserted on one listener: a file naming `local` and `ci` serves both, and
  the unnamed `WINDBG_MCP_LISTEN_TOKEN` the harness always sets — which is the environment half,
  needing no arranging — authenticates nobody. The precedence is
  load-bearing — the installer ACLs that file precisely because the machine environment is readable
  by unprivileged processes — while a file that could name only one client made the per-client
  boundary unreachable in the deployment `docs/remote-listener.md` recommends (item 31). The parse
  and precedence rules are unit-tested in [`client.rs`](../src/client.rs); what this reaches is the
  call site, a real listener reading a real file.
- *A handshake naming `2026-07-28` may **omit** `MCP-Protocol-Version`, and the client is ordinary
  afterwards.* It is the one request the listener exempts — `initialize` *establishes* the
  revision — and it was the likeliest opening a real client sends and the only one nothing drove:
  stdio has no headers to omit, and the harness's own stateless opener sends one. The hazard it
  used to carry is deleted rather than covered (a headerless handshake was classified as an opener
  and armed a deadline that would release the client's own targets one grace later), so what this
  pins is that the shape is served at all (item 30).
- *A run started with `--tools` advertises the narrowed surface **over HTTP**.* stdio builds one
  `WindbgServer` in `main` and the listener builds one per MCP session in its service factory, so
  the narrowing is applied on two different lines and only one of them is the one that has been
  wrong before. `--tools crash` is asserted as the fourteen tools it is — `crash_triage` and the
  openers present, `debug_batch` absent — and the startup line as the surface it ended up with,
  which is not the spec that was typed.
- *Every documented surface figure is the served one.* The tables in `src/toolset.rs`,
  [`tool-surface.md`](tool-surface.md) and [`token-budget.md`](token-budget.md) are read back and
  compared — 24 figures, being each group's share of the whole surface and what each documented
  `--tools` spec actually serves, plus the percentage column where a table carries one. Group
  membership is derived from the server (`--tools <group>` less `--tools session`), and so are the
  group **names** — an invalid `--tools` spec lists them — rather than either being read out of
  `GROUPS`, so a table cannot pass by sharing the code's mistake and a ninth group arrives here
  with nothing added. Each file **declares which tables it carries**, each declared table has to
  state its whole set of labels, no label may appear twice, a row whose label is neither a group
  nor a measured spec is a failure rather than a skip, and a table whose **header** declares a
  share column must carry a percentage on every row — the header, because a row that lost its `%`
  would otherwise be asked whether it had one and believed. Every one of those was a review finding
  rather than a design, and each was a way to pass while checking less: the first version counted
  observed group rows only, so deleting `tool-surface.md`'s spec rows (23 of 24 still checked) and
  deleting `toolset.rs`'s group table outright (16 of 24) both passed; the second skipped
  unrecognised rows, so an invented `network` row with wrong figures passed; the third ignored
  `BTreeSet::insert`'s answer and read the share off the row, so a duplicated row passed (25 of 24)
  and a stripped `%` took a figure out of the check. **The pattern is worth more than any of the
  fixes**: a row that is missing, duplicated, unrecognised or malformed disagrees with nothing, so
  the comparison can only ever reach figures still written down — every guard that matters is on
  the *set and shape* of the rows rather than on their contents. When it fails, the server is
  right: paste the numbers it prints. It exists because these figures went stale in seven
  files at once and three review rounds on #293 each found more of them; the test's own doc comment
  records why the prose around the tables is deliberately not swept.

Two more of the lease's own assertions are in the debugger tier, because each needs a real engine
worker.

The first is the contention half of #168 at its sharpest: *a stateless client can work while one of
its own calls is parked*. The park is a **kernel attach nothing will answer**, and what
runs alongside it is the recovery path itself — `tools/list`, `session_status`, `end_session`, the
last checked for a tool error as well as an HTTP status, since a refusal inside the call also
arrives on a `200`. It polls the attach to the `attaching` state rather than sleeping towards it: an
attach that failed fast leaves a kernel record a laxer check would accept, and there would be
nothing parked to contend with. The mechanism that made it contend is gone with the gate; the
property is the client's, so the test stays. It lives here rather than above because without `dbgeng.dll` the
attach fails during initialisation instead of parking, which would quietly turn a test about a call
that does not return into one about a call that failed. Budget ~21s, most of it the worker coming
up. Ordinary `end_session` preserves the worker; explicit PID-confirmed handoff cleans it up.

The second is the sweep meeting a real engine worker: *a lease
that runs out preserves an unresolved kernel controller*. The target is **a kernel attach nothing
will answer**, deliberately. It must retain its worker rather than treating a release deadline as
permission to kill. The test then goes silent for a real grace period (32s, nearly the floor the
listener enforces: the grace must outlast the call budget plus the 30s an engine worker may take to
come up, so the budget is shrunk to a second) and watches **stderr**, not HTTP — every admitted
request renews the lease, so a test that polled would hold open the very thing it is waiting to
expire. It asserts the worker survives and the old MCP session is no longer served. A fresh MCP
session using the same credential can see its retained controller and explicitly hand it off.
An owned process-handle guard cleans up only this synthetic worker if an assertion fails.

### Two clients, two of everything

Three tests put **two credentials on one listener**, which is the only way to state a per-client
rule at all: with one credential, "this client's" and "the run's" are the same answer, so every
assertion passes whether or not the identity ever reached the call. That is not hypothetical — the
first of these failed for real when it was written (item 29). `listen::gate` scopes the caller
around the HTTP task, rmcp serves a legacy MCP session from a task it spawns at `initialize`, and a
task-local does not cross a spawn, so **every tool call ran as the default `local`**: both clients'
sessions were owned by `local`, each could see, route to and end the other's, and every unit test
passed, because each supplies the identity itself.

- *Two clients keep their sessions to themselves.* **Debugger tier**, and not by preference: a
  handle another client cannot use has to be a handle, and an adoption counts debug sessions rather
  than the MCP ones the protocol tier can mint on its own. Two clients open a dump each and are
  shown their own and no other's; another client's handle is reported **unknown** rather than
  refused, so the answer cannot confirm a session the caller may not touch. Asserted on the
  session-bearing route *and* the stateless one, because the bug was one of them losing the
  identity, and a fix that held for only one would make the boundary depend on the revision a
  client negotiated.
- *Two clients are served two **surfaces**.* Protocol tier — a tool list needs no target, and
  neither does a refusal for a tool that is off the surface, which is answered before anything is
  routed. The listener runs `--tools session,inspect` with `WINDBG_MCP_TOOLS_BENCH=crash` beside a
  second token, so the two answers are 19 tools and 11 and neither is a subset of the other: the
  run's flag is a **default**, not a ceiling (item 36). It also pins both halves of the refusal —
  `local` is told to widen the run's `--tools`, `bench` is told about its own entry — since naming
  the wrong one sends an operator to a spec that is not in force. Both routes again, for the reason
  above.

  **And the prose narrows with the list**, which is two more claims here because a golden records
  one surface and can see neither. The `instructions` at `initialize` are assembled per client
  (item 40), so `bench` reads 927 characters naming only tools it has where `local` reads its own;
  and no description `bench` is served names `modules`, `debug_batch`, `go` or `backtrace` (item
  41), while `local`'s `open_dump` still says which tool lists the module table. Both directions
  are asserted, because deleting the cross-references outright would satisfy the first and lose the
  pointer the full-surface client is the one that can use. Backticked names, not bare ones: this
  surface says frames are "attributed to modules" and that a stuck session "does not let go", and
  neither sentence points anywhere.
- *A **token file** naming two clients serves both* — the item-31 test in the list further up,
  counted here as well because it is the third of the three: under a service that file is the whole
  of what is read, so it is the only place a second client can come from at all.

### The commands that install a service and edit its clients

Three tests drive the exe as an **administrative command line** rather than as a server, so none of
them starts a listener. They run in the protocol tier because every claim below is settled before
the SCM is opened or the credential file is touched, which is also what makes them safe on a
developer's own host: none can disturb the clients a service is serving, and each captures whether
`windbg-mcp` is registered either side and asserts it did not move.

- *An install with no address is refused **before anything is registered**.* The SCM stores the
  command line once and nothing re-derives it, so a service registered without `--listen` is one
  that installs cleanly and then fails at every start.
- *A client command says what is missing before it touches anything.* A missing name, a name that
  is not one, and a flag standing where a name belongs — the last because a name may contain `-`,
  so `--add-listen-client --force` would otherwise mint a credential for a client nobody asked for.
  It also asserts the refusal does **not** mention the service, since consulting the SCM first
  would make a usage error depend on whether one happens to be installed.
- *Listing the clients names its source and prints no token.* The one command that only reads
  (item 37), and the only one of the three whose outcome depends on the host — a service host with
  an elevated shell answers with the file's roster, one without answers with the ACL refusal, and a
  host with no service answers for this shell's own credentials. So it asserts what holds in all
  three: it names the source it answered for, and the token handed to it in the environment appears
  nowhere in what it wrote. That second half is the trap the command was built around — a roster may
  carry a fingerprint and nothing else, which is what makes this the one client command that is safe
  to run in an agent's transcript.

**Progress notifications.** The policy — what is reported, when a silence becomes a heartbeat, that
a send never delays the call — has unit tests in [`progress.rs`](../src/progress.rs) against a
collector. What those cannot reach is whether any of it leaves the process, so three assertions do:

- *A call that asked for no progress is sent none*, checked against **stdout as a whole**, since
  that is the transport a stray notification would corrupt. The call is an open that fails, so it
  exercises the path that would report rather than a tool with nothing to say. Protocol tier.
- *An open reports its milestones before it answers.* The debugger tier, because the sequence is the
  point: worker up, target claimed, target open, in that order, one notification each, on the token
  the call supplied, with `progress` increasing and no `total`. They are read out of the queue of
  messages that arrived *while the call was outstanding*, which is what makes "before" an assertion.
- *A remote client is told how a call is going.* The same thing over HTTP, where it is the only
  channel that exists while a call runs: rmcp routes the notification onto the SSE stream the call
  is answered on, keyed by the token, so the milestone and the result come back together. A failing
  open on purpose — one milestone proves the route, and it costs a worker coming up rather than a
  dump load that may go to a symbol server.
- *A call with nothing to report still reports that it is running.* The half of this that is not a
  mapping, and the one that covers a call with **no milestones at all** — a pool walk, a
  `crash_triage`, a batch. A twelve-second batch of `.sleep`s, asserted to produce a beat and
  nothing else. The beat is ten seconds and deliberately not tunable, so this costs wall clock;
  it runs beside the lease grace rather than after it. A parked kernel attach is the other silence
  and would prove the same thing, at the price of a worker holding a UDP port through a
  twenty-second teardown.

The third milestone rides an existing test rather than one of its own: *ending a session stops a
running batch and rolls it back* now watches its own `end_session`, and asserts the teardown said
it had found a transaction to unwind. That is the only milestone with a *number* a caller can act
on, and it is only produced when a teardown really does land mid-transaction — which that test is
already at pains to arrange.

This tier is also the only end-to-end check of the **protocol channel** — the inherited pipe pair a
worker speaks on ([`proto.rs`](../src/proto.rs)). Handles are passed on the worker's command line
and inherited across the spawn, so a mistake there is not a compile error: the worker exits without
a usable channel, or comes up and is never heard from, and either way every test here that opens a
target fails on the open. Run it after touching `engine::spawn_worker` or `worker::run`.

## What it costs the caller

Two tests measure size rather than behaviour: `tool_surface_stays_within_its_token_budget`
(protocol tier) and `tool_results_stay_within_their_budget` (debugger tier). They exist because a
dependency bump or a widened schema can move what this server spends of the *model's* context
without breaking a single assertion — `schemars` inlining one more shared type across 31 output
schemas is tens of kilobytes and no test failure.

Both print their numbers **under `--nocapture`** — libtest shows a passing test's output nowhere,
so without the flag they pass in silence. The debugger tier's CI job passes it and the result table
is in its log; the `build` job does not.

Only the **surface** is goldened, in `tests/golden/tool_budget.json`, re-recorded by the same
`UPDATE_GOLDEN=1` as the shape golden beside it and diffed per tool rather than per line
(`modules: modelVisible 2112 -> 4200`), so a tool added or removed does not blame the tools after
it. Read that diff — it is the only place the price of a reworded description shows up.

**Result budgets are not goldened**, because their sizes move with what symbols a runner resolves.
They are per-tool ceilings in the `budgets` slice of `tool_results_stay_within_their_budget`, so a
result that grows within its ceiling leaves no diff anywhere and is only visible in the printed
table. Adjusting one is an edit to that slice, not a re-record. See
[`token-budget.md`](./token-budget.md) for the baseline, the ceilings and how to raise one.

Each row carries two numbers and the first is charged **per channel**: the model ceiling holds for
`content[].text` and for `structuredContent` separately, not only for the half this client
forwards, so a typed tool is asserted against it twice and the failure names which channel moved.
The `wire` ceiling then covers the result taken together. Raising the model number is therefore a
decision about every client rather than about ours — the tool's own doc comment and
[`token-budget.md`](./token-budget.md) carry why
([#150](https://github.com/glslang/windbg-mcp/issues/150)).

## When to run it

### A dependency moved

`rmcp`, `schemars`, `tokio`, or a `dbgscope` pin bump (`cargo update -p dbgscope`). Dependabot
watches the cargo ecosystem too, so most of these arrive as a PR — including the `dbgscope` locked
revision — and the run below is what you do on that PR, not only on a bump you made yourself.

1. `cargo test` — the protocol tier plus the existing unit tests.
2. For a `dbgscope` bump, add the debugger tier locally too — CI runs it on the PR, but a local
   run tells you sooner:

   ```pwsh
   $env:WINDBG_MCP_SMOKE_DUMP = "1"; cargo test --test mcp_smoke
   ```

3. If the golden diff fires, read it before re-recording. A changed dialect or nullable encoding is
   a **client-visible** change and belongs in `CHANGELOG.md`, not in a silent re-record.

### The MCP spec revved

1. Add the new revision to the front of `SUPPORTED_REVISIONS` in `tests/mcp_smoke.rs` and run it.
   A failure means the SDK does not speak it yet — that is the answer to "do we need an `rmcp`
   bump", and until then the README's revision list must not claim it.
2. Check `capabilities_advertise_only_what_is_implemented`. New spec revisions add capabilities and
   extensions; this test fails the moment the SDK advertises one this server does not implement.
3. Re-read the stateless assertions in `discover_opens_a_session_without_initialize` against the new
   revision's `_meta` requirements — that is where per-request metadata rules land.
4. Update the revision list in `README.md` and this file's list above to match what actually passes.

## The session fuzz

`a_randomised_command_sequence_leaves_the_session_in_one_state_and_the_server_serving`, inside the
debugger tier rather than beside it — it needs an engine and a live user-mode target, which is that
gate exactly. It is **dbgscope's `examples/session_fuzz.rs` at this server's surface**: that example
drives randomised sequences straight at a `DebugEngine` and checks, after every one, that the
session either still holds a target and answers or says it holds none. It exists because the three
defects behind [#242](https://github.com/glslang/windbg-mcp/issues/242) were each found by hand, one
sequence at a time, and none of them is about a *command* — they are about the state the previous
command left behind, and there are more ways to reach a given state than anyone enumerates.

What the port adds is everything between that engine and a caller:

- **A third state.** `continue_async` leaves a target moving with nobody waiting, and reads are then
  refused `target_running`. That state machine is the supervisor's
  ([#83](https://github.com/glslang/windbg-mcp/issues/83)) and the example cannot reach it.
- **The category a refusal carries**, not merely that it refused — `engine::engine_error`'s `_` arm
  folded "no target left" into `debugger` once, which tells a caller to change what it asked instead
  of to release the session.
- **A bystander session** on the same server, never named by a step and asked after every round:
  one worker driven into any state at all must leave the supervisor serving and the *other* worker
  holding its own target. No in-process test can state that.
- **Reclamation** of whatever the sequence left.

**The oracle is a scale, not an agreement.** The example calls any disagreement between two roads a
violation; here a run bounded at 1.5s can stop *between* one road and the next, and a target can go
away while it does. So the rule is that a probe's roads never move **back** down
`Moving → Holding → Gone`: `stale_session` and then an answer is the half-dead session, while an
answer and then `stale_session` is a program that finished a millisecond ago.

**A tool error is data; a protocol error is a failure.** A step's tool result is discarded on
purpose — `bp` on an unresolvable symbol and a `break_in` for a run that has finished are ordinary,
and what is checked is the state left behind. A top-level JSON-RPC error is not that: it means the
request never reached a debugger, which is a schema or transport regression and is what this
harness exists for. So every call the fuzz makes goes through one `fuzz_call`, which refuses one.
Discarded, it would leave the session readable, every probe passing, the run green, and a whole
corpus entry silently doing nothing — the same vacuity the `Gone` assertion stops, arriving through
the wire rather than through the walk. It matters here more than in the tests above because this is
the widest set of tools the harness drives from one place: nine, with argument shapes nothing else
exercises.

**The seed is fixed, so CI runs one deterministic walk.** Drawing from the clock would fail on a
sequence nobody could reproduce. The default (seed 3, 3 rounds of 6 steps, ~1s) is chosen because
its walk reaches all three states; how long a round lasts depends on whether it draws an unbounded
`g`, which runs the target to its own ending, so anything that reshuffles the walk — a corpus edit,
or a change to `Rng::new` — reshuffles both the coverage and the runtime, and the number is
re-derived by scanning rather than kept. The run prints the states it reached, and **asserts it
reached `Gone` at least once** —
every check is of the form "if the session is in state X it must say so", so a walk that never left
`Holding` would pass without asking the question. `Moving` is reported and not asserted: it needs a
run still going one probe later, which is a race on a loaded runner.

The fuzz proper is the soak, and it is the same test:

```pwsh
$env:WINDBG_MCP_SMOKE_DUMP = "1"
$env:WINDBG_MCP_SMOKE_FUZZ_SEED = "7"
$env:WINDBG_MCP_SMOKE_FUZZ_ROUNDS = "50"; $env:WINDBG_MCP_SMOKE_FUZZ_STEPS = "10"
cargo test --test mcp_smoke -- --nocapture randomised
```

Run it after touching anything in the wait/settle/guard seam, or in the execution slot. A failing
seed replays exactly and the panic names it, with the sequence that got there.

**It has already found one thing**, on the second seed it was run under: a handle the raw hatch had
retired could not release its own session, while the `execute` that retires it says otherwise in the
same breath. Fixed the same day (`FOLLOWUPS.md` item 55), so `fuzz_reclaim` no longer has a
fallback — however a round leaves its session, the handle that opened it ends it, and a round that
cannot is a regression rather than a documented detour.
`a_handle_a_raw_command_retired_can_still_end_its_own_session` is the targeted test that came out
of it, and the second launch in it is the test rather than scenery: with one session open the
retired one is still current, so an un-handled `end_session` reaches it and the defect is
invisible. That is why the fuzz found this on its round teardown and no single-session test did.

## Which VS shape a target is decoded with

Windows has shipped three layouts for the Segment Heap's variable-size allocator, and all three are
live at once: the free tree inside `_HEAP_VS_CONTEXT`, the tree in per-affinity slots that name
their context by **address**, and the same slots naming it by **displacement**
(`_HEAP_VS_AFFINITY_SLOT::VsContextOffset`, 26100.33438 and 26200 onwards). `dbgscope` picks by the
fields the target's own PDB carries and never by a build number — `10.0.26100.1742` is still the
inline shape while later 26100s are not — so the tier's job is to prove that selection works on
more than one build.

Two tests, because one bench is one Windows:

- **`a_user_mode_heap_query_names_the_vs_shape_it_decoded_with`** rides the debugger tier, on the
  `cmd.exe` it already launches. `heap::list` resolves the schema *before* it enumerates heaps, so
  a target with no Segment Heap at all still exercises the whole of what the rename broke. It
  asserts that *a* shape was named, never which one — pinning this host's answer would fail on a
  machine that is merely older. It stands down, loudly, when `ntdll` has no private PDB. It used to
  stand down on ARM64 as well, when the walker took x64 only, so the ARM64 runners never walked a
  heap; it runs there now, and the ARM64 bench's 26100.1 answers `inline_vs`.
- **`an_older_builds_allocator_schema_still_resolves`** is `#[ignore]`d, because it needs `nt`
  PDBs from a symbol server that CI is not asked for. It opens the two checked-in **x64** dumps,
  whose `nt` carries the address-bearing shape that predates the rename, and asserts the walk gets
  *past* the schema — positively, by the failure it then reaches. A kernel minidump carries no pool
  pages, so the walk cannot succeed and is not meant to; what is being measured is where it stops.
  Asserting the absence of the layout refusal instead would pass on a host with no symbols at all.

The other two dumps are ARM64, and the pool walker decodes x64 only — but they are worth knowing
about, because between them the four span every shape: `121524-4703-01` has no
`_HEAP_VS_AFFINITY_SLOT` at all (inline), and `082126-7015-01` already carries `VsContextOffset`.
Read them with `dt nt!_HEAP_VS_AFFINITY_SLOT` rather than through the pool tools.

## A WoW64 process and the heap tools

**`a_wow64_process_is_refused_by_the_heap_tools_rather_than_walked`** rides the debugger tier on
`SysWOW64\cmd.exe`, and asserts a refusal. The trap it guards is that a walk would *work*: under a
64-bit engine the PEB and `ntdll` it reads are the emulation layer's, whose heaps are real, so it
would list them and call itself complete while the program's own heaps are 32-bit and absent.
Either refusal passes, because which one arrives is the routing's business — a 32-bit worker sees
an x86 machine (`machine 0x14c`), a 64-bit one reads `_TEB.WowTebOffset` (`+0x2000` at the first
break on ARM64 26100.1, where the effective machine still reads ARM64). It stands down on a host
with no private `ntdll` PDB, like the test above, since the TEB field comes from that PDB.

## The x86 calling convention, measured at a call

**`an_x86_stdcall_call_holds_its_arguments_at_esp_and_its_result_in_eax`** rides the debugger tier
on a 32-bit C program it compiles itself, and is what the pool trace's x86 reader rests on
(`FOLLOWUPS.md` item 121): at a `__stdcall` call `esp` names the first argument and the arguments
follow it each its own width, and the result is in `eax` at the instruction after the call. It is
a measurement of the **convention** on a 32-bit *user-mode* process, because this project's bench
has no x86 kernel — the convention is the compiler's and is the same in both modes, which is all
the test can say, and why item 121 stays open for the live trace itself.

It pins three things the trace relies on. The hazard scan on a PE32 image with x86 code lists
`RtlMoveMemory` — a kernel32 import called through the import address table, declared by hand
because the header's `RtlMoveMemory` is a macro over `memmove` — with a call site in `main`, and
the six bytes there are `ff 15` followed by the very slot the scan listed, so `called_slot` read
the absolute displacement x86 encodes where x64 encodes a RIP-relative one. Three four-byte
arguments at `[esp]`, `[esp+4]` and `[esp+8]`, the pointers checked by what they point at, and a
breakpoint six bytes past the call, armed the way the trace arms its return breakpoint, being
where the target stops next. **At a jump through the slot, the same arguments one slot up**: the
fixture's second source declares `RtlMoveMemory` without `dllimport`, so the linker reaches it
through its import thunk — `jmp dword ptr [slot]`, which the scan lists as a second site — and at
that jump `[esp]` holds the return address of the `call rel32` that entered the thunk, from a
function whose frame is still up, with the three arguments at `[esp+4]` on. That is the `+4` the
trace adds at a site that does not return, measured rather than derived (it was derived until
2026-10-13), and it holds wherever such a jump sits: a jump into a callee that pops its own
arguments has a return address at `[esp]` or the callee's `ret` has nowhere to go. And a 64-bit
first argument taking two slots, low first, with the two after it at `+8` and `+12` —
`ExAllocatePool2`'s `POOL_FLAGS` — read at `[esp+4]` on entry to the callee and at `[esp]` at the
call, with `eax` holding the computed result at the return breakpoint. The sixteen bytes read at
the call are the fixture
`pooltrace::tests::x86_stack_bytes_parse_to_the_arguments_an_allocation_is_read_by` parses.

**Nothing in it steps, or resumes from a breakpoint it stands on.** On CI's ARM64 runner the
fixture runs under x86 emulation, and there a `step_over` from the import call reported the call
site itself (measured 2026-10-13, `0xb871e4` against the `0xb871ea` it lands on under the x64
engine), and so did a `go` from the breakpoint on that call with the next one armed, while the
resume from `main`'s breakpoint reached the call. The test arms breakpoints — the trace's own
mechanism — clears the one it stands on before each resume, and reads what a step would have
shown.

**It runs through the x64 engine's WoW64 view with the effective machine switched to x86**, which
is the engine an x86 kernel is debugged by too, and not through the 32-bit worker: a `launch` has no
process to ask the architecture of before it spawns, so it takes this build's own image. Two
orderings follow, both measured on 2026-10-13. A WoW64 process has **two** initial breaks under
that engine — the 64-bit loader's, where the launch stops, then the 32-bit loader's in `ntdll` —
so the first `go` lands in `ntdll` and `main` is the first stop inside the image. And at the
64-bit break the effective machine is x64, so `driver_hazards` decoded the 32-bit image as x64
code and listed the import with **no call site** (`ff 15` is RIP-relative there); the scan is
taken after the stop in 32-bit code, and the register names assert the switch. The gate is the C
toolchain: `vswhere` names the installation and `vcvars32.bat` sets it up, so a host with no VC
tools stands down with a `SKIPPED` line rather than failing.

## A WoW64 throw's width, on either side of the engine

**`a_wow64_throw_is_decoded_at_its_own_width_on_either_side_of_the_engine`** rides the debugger
tier on `docs/samples/cppthrow.cpp` built 32-bit — the checked-in fault fixtures' own program, run
as a WoW64 process — and is what closed `FOLLOWUPS.md` item 58: `worker::target_bitness` asks the
engine's effective machine (`GetEffectiveProcessorType`) first, and believes a 32-bit answer from
it alone. It pins the two readings taken on 2026-10-14 that decided the shape of that rule, and the
one answer it changed.

**Under the x64 engine, an uncaught 32-bit throw stops it in 64-bit code.** The second-chance stop
a `go` hands back is in `wow64!Wow64pNotifyDebugger`, where the effective machine is x64 and the
record is the 32-bit throw's: three parameters, with `0x80670015` recovered as a reported throw.
The item had recorded the initial break as the only stop where the effective machine and the
process disagree, and that break as carrying no throw to decode; this stop carries one, and the
process's own width — from the OS — is what reads it right. So a 64-bit answer from the effective
machine decides nothing, and on that side the test asserts that the decision was `Bits32` with the
OS answering and the engine *not* decoding for a 32-bit machine. **Which side the stop is reported
from is the host's**: CI's ARM64 runner, emulating x86, reports the same stop from the 32-bit
`KERNELBASE!RaiseException` with an all-32-bit stack — measured 2026-10-14 on this test's first
run there, which had pinned `wow64` and failed — and on that side the engine already decodes for
x86 and the OS is not asked. The test reads frame 0's module, says which side it got, refuses a
third answer, and asserts that side's shape.

**A dump of that stop, written by the x64 engine with `.dump /ma`, is decoded right only on the
32-bit side.** Reopened, its header says x64 — the test reads that off `.effmach` before trusting
the control — and its process is gone, so neither older source can say 32 and the throw reads as
`other` with nothing recovered — which is the control, and what the build before this change
answered on this dump. After `.effmach x86` the same triage reads `cpp_throw` with the same
HRESULT, from the effective machine alone and with the OS not asked. The dump is made and deleted
by the test, because what it pins is the writer's width against the process's rather than a file.
**This half runs where the stop was reported from the 64-bit side, and stands down otherwise with
a `SKIPPED` line.** On CI's ARM64 runner the one attempt to arrange a 64-bit writer's dump from the
32-bit side — `.effmach .` before `.dump /ma`, 2026-10-14 — was accepted live and then reopened as
a file on which `.effmach` printed nothing at all, which is not a 64-bit writer's dump either and
not a reading this item needed to chase; what that engine writes there is its own question. The
x64 tier pins the half.

**The decisions are read off the server's stderr**, under `RUST_LOG=windbg_mcp=debug`: which
source answered is a worker log line, nothing in the result carries the width, and `server_log`'s
ring is bounded and busy at that level. There are four, not three, because the first `go` lands on
the 32-bit loader's initial break and the test triages there too: that one reads `Bits32` with the
engine already decoding for x86 and the OS **not asked** — `may_ask_the_os`'s skip, seen from
outside — and the last three are the readings above. The gate is the C++ toolchain, found the way
the test above finds it; a host with no VC tools stands down with a `SKIPPED` line. The fixture is
built in a subdirectory of its own, because two `cl /Zi` runs sharing a directory share the
compiler's `vc140.pdb`, and the two tests that build one run concurrently: measured on the first
such run, the C fixture failed with `C1041`. A third `cl` fixture gets a third directory.

## The bounded-command tier

A third tier in the same file, `#[ignore]`d rather than env-gated because it deliberately runs
commands out to a watchdog deadline — minutes, not seconds. It needs the debugger tier's gate too.

```pwsh
$env:WINDBG_MCP_SMOKE_DUMP = "1"
cargo test --test mcp_smoke -- --ignored --nocapture --test-threads=1 bounded
```

`--test-threads=1` is required: each test spawns a server that opens the checked-in sample dump, and
these are timing tests that must not compete for the machine. Total runtime is a bit over a minute,
most of it deliberate waiting. They shrink the per-call budget with
`WINDBG_MCP_CALL_TIMEOUT_SECS`, so the arithmetic under test is the real one rather than a special
case.

- `a_bounded_runaway_command_aborts_and_leaves_its_session_usable` — a `.for` loop sized to run for
  hours is cut short by the watchdog, and the session executes the *next* command normally. This is
  the wedge that used to need a server restart. Proof of interruption is the loop counter left in
  `$t0`, not the clock and not the "interrupted after" note (which the worker renders whenever the
  watchdog *attempted* an interrupt, even one the engine ignored — dbgscope reports the reason as a
  field, and prose for a human is this server's to add).
- `a_bounded_command_queued_behind_another_job_still_beats_its_caller` — the same, from behind a
  `.sleep` that occupies the session for half the call budget. This is the half dbgscope cannot
  cover, because the queue belongs to this crate: budgeting from the patience as sent, instead of
  from what remains after the queue wait, passes every other assertion and fails here. Two details
  the test documents because both silently void it — `.sleep` needs a `0n` prefix (the MASM
  evaluator's default base is hex, so a bare `30000` is 0x30000 ms), and the blocker needs a head
  start, since two tool calls in flight at once reach the session's queue in whichever order wins
  the race.
- `measure_what_the_bounded_path_costs_a_quick_command` — prints what arming the watchdog costs, as
  a distribution. It asserts nothing; it is the evidence behind which tools take the bounded path
  ([`DECISIONS.md`](../DECISIONS.md), 2026-08-02). **That cost has since gone away, and so has the
  split**: the watchdog used to round a command up to a multiple of 200ms, and now parks on a
  condvar, so every raw command but `index_trace` is bounded. Re-run it after a dbgscope watchdog
  change; its comment carries the 2026-08-31 numbers to compare against.
- `arming_the_watchdog_does_not_round_a_quick_command_up` — the assertion the measurement above is
  not. It exists because that measurement is `#[ignore]`d and so went on passing across exactly
  the change it was written to catch. **It is in the debugger tier, not in a plain `cargo test`**:
  it opens the sample dump through `target_tier()`, so without `WINDBG_MCP_SMOKE_DUMP=1` it stands
  down like everything else here. What it is *not* is `#[ignore]`d, which is the difference from
  the measurement — CI runs it on all three runners.

  The oracle is a **ratio between two bounded commands of very different natural cost** — an
  `execute` of `lm` (milliseconds) against an `execute` of a ~20,000-iteration `.for` loop
  (~170ms) — and it fails if they come within 5x of each other. That is what a fixed quantum does:
  rounding both up to a multiple of the nap makes a 3ms command and a 170ms one *equal*, where
  without one they stay ~50x apart. Deliberately not a bounded command against an unbounded
  baseline plus a margin, which was the first version: the baseline grows into the margin on a
  slow host, so `200 < 120 + 100` passes on precisely the host the guard claimed to survive. A
  ratio scales with the host and the absolute numbers do not matter.

These live with the wire tests rather than beside the arithmetic because the wiring they prove now
spans two processes: the supervisor sends the caller's remaining patience, the worker derives the
watchdog deadline from it, and only the shipped binary contains both halves.

Each half is unit-tested where it lives, and both ride `cargo test` everywhere — so a regression in
the common case fails in CI rather than waiting for a manual run. What is sent is
`remaining_patience_ms` in [`src/engine.rs`](../src/engine.rs); what is derived from it is
`watchdog_budget_ms` in [`src/worker.rs`](../src/worker.rs). The tests above are what checks that
the two agree across the pipe, which is the part neither module can prove alone.

## The live-kernel tier

The only tier that touches another machine, and the last thing to run. It needs a live kernel target
you are willing to freeze for the duration, booted with debugging enabled — see the KDNET gotchas in
[`.claude/skills/live-kernel/SKILL.md`](../.claude/skills/live-kernel/SKILL.md) before diagnosing a failure.

```pwsh
$env:WINDBG_MCP_SMOKE_KERNEL = "net:port=50000,key=<w.x.y.z>"
cargo test --test mcp_smoke -- --ignored --nocapture --test-threads=1 live_kernel
```

**The transport does not have to be KDNET.** The variable is a DbgEng connection string and is
passed through untouched, so `com:port=COM1,baud=115200` is as valid as a `net:` one — which is the
only option on a hypervisor whose guests have no KDNET-capable NIC (Parallels on Apple Silicon
presents VirtIO, and `1AF4` is not in the Debugging Tools' `VerifiedNICList.xml`). Two assertions
are **transport-specific and skip themselves** rather than failing: the KD endpoint being owned by
the worker process is a UDP claim, and the key-redaction claim needs a key to look for.

**Nor does the target have to be x64.** It did until dbgscope#179 — the walker refused anything
else, so `a_live_kernel_pool_walk_is_bounded_and_leaves_its_session_usable` and
`a_live_kernel_batch_step_can_ask_the_pool_about_a_captured_pointer` stood down against an ARM64
kernel, reading the architecture from the target's own `vertarget`. Both take ARM64 now.

**What gates those two instead is the wire, and it is the caveat this section used to carry as a
non-gate.** A pool walk reads every committed pool page, and over a 115200-baud serial link it
does not finish: measured 2026-09-23 against a live ARM64 kernel, a single `pool_find_tag` took
285.0, 285.1, 285.2 and 285.4s across four runs and every one returned
`coverage: deadline_truncated`. A spread that tight is a bound being hit rather than work
finishing, and it sits within 15s of the 300s default `WINDBG_MCP_CALL_TIMEOUT_SECS`. Since
`compare_pool_decoding_against_the_engine` asks ~18 such queries (see below for why it cannot
share one walk), the same comparison over serial is about **85 minutes**.

So `pool_walk_is_affordable` reads the transport out of the connection string — `com:` is the
slow case, measured; KDNET is the 20–46s-a-walk case the figure below came from — and the two
tests skip a serial link by cost rather than fail by timeout. That skip is not a deletion:
**`WINDBG_MCP_SMOKE_POOL_SLOW_LINK=1` runs them anyway**, which is how the ARM64 half of
`FOLLOWUPS.md` item 96 was measured in the first place. Budget the wall clock before setting it.

Two things about that forced run, because the override shipped once without them and was worth
nothing on the bench it was written for. **The 170s wall-clock ceiling on the walk does not apply
over serial**, and is not replaced by a larger one: 285s of a 285s call is the wire, not the
budget, and the walk demonstrably stopped at its 120s budget all four times. What still catches a
walk that ignores its deadline there is the `WINDBG_MCP_CALL_TIMEOUT_SECS` the test pins at 300s,
which turns it into a tool error the run already fails on. And **the batch test's pool step is
unmeasured over serial**: it arms the walk with the batch's own budget, clamped to about 255s, and
whether a walk armed that long drains inside the 330s the harness waits has not been run. The 285s
figure above is for a 120s-budget walk, so it does not answer it either way.
A transport nobody has measured counts as affordable, deliberately: the safe default is running
a test that may be slow, not skipping one silently.

Everything skipped here says so in the output rather than passing quietly.

`--test-threads=1` is required, not tidiness: the filter matches **twelve** tests, and the KD
transport is single-owner. Run them in parallel and the later attaches fail, which can leave the
target halted.

The connection string is the one from `bcdedit /dbgsettings` on the target (or the `kd -k` command
you would otherwise use). It is **never** guessable, so the tier is gated on it rather than on a
boolean — and gated on `#[ignore]` as well, so a variable left set from an earlier session cannot
freeze a VM during an ordinary `cargo test`.

Everything else about kernel attaches is proved against a *dead* port, which is the failure #61 was
about. This is the other half — an attach that lands:

- **It still lands through a worker process.** The `Committed`/`Opened` milestones cross the pipe
  and leave the session reporting *open*, not stuck mid-attach.
- **The KD transport endpoint belongs to the worker**, checked against `netstat -ano`. That is the
  premise of process-per-session: a thread-based design leaves that endpoint claimed for the life
  of the server, and every retry claims another. If this assertion ever fails, a parked session is
  no longer reclaimable and the fix is undone.
- **A second session works alongside it** — a dump opened and used while the kernel attach is held,
  with the kernel session unaffected. Impossible by construction before.
- **`modules { "refresh": true }` resynchronises over the KD wire.** This is the only tier where
  that call reaches a target whose module list the debugger did not watch being built. A generic
  KDNET target carries no fixture, so what is claimed here is the mechanism rather than a find: the
  reload runs, reports `synchronized`, and leaves a listing at least as complete as the one before
  it — a refresh that *lost* modules would be worse than no refresh at all, which is exactly what a
  refresh stopped part-way does (the engine rebuilds its list), so this asserts one that finished
  inside the call's clock rather than one that was cut short. The `before`/`after`
  counts are printed under `--nocapture`, and on the bench this was written against they read
  `1 module(s) before the refresh, 158 after` — which is the size of the gap on a fresh attach,
  measured rather than argued. Finding a *named* module that was missing is the CTF tier's claim,
  below.
- **`crash_triage` refuses a kernel that has not crashed, and refuses it correctly.** This is the
  state the debugger-free exploitation loop sits in *between* fires — attached, working, nothing
  bug-checked yet — and a dump can never be in it: a dump either is a crash dump or is not, while a
  live kernel moves between the two. So this is the only place both arms of the refusal are
  reachable, and the only place it can be checked that a kernel target does not take the *user-mode*
  arm. It also checks that the refusal costs the session nothing: the loop attaches once and fires
  many times, so a triage that came too early has to leave the session exactly as usable as it
  found it.
- **`end_session` detaches gracefully rather than killing the worker.** This one has teeth: DbgEng
  leaves a detached-but-halted kernel *frozen*, so dbgscope resumes and actively detaches. A run
  that took the kill path instead would leave the guest halted with a wedged KD stub, needing a
  reboot. For the same reason the test body runs under `catch_unwind` — a failed assertion must
  still detach, or a test failure costs you the VM.
- **A disconnect releases a live kernel session rather than killing its worker.** Same hazard by
  the path nobody watches: closing the connection is an ordinary event, and whatever sessions are
  open at the time are whatever happened to be open. Checked against the **target's own uptime**
  read either side of the disconnect — a halted kernel takes no clock interrupt, so its uptime
  stands still while a released one keeps counting. Re-attaching alone proves nothing here: a
  frozen target still answers its KD stub.
- **What was chosen by hand outlives a visit to the other processors**
  (`what_is_chosen_on_a_live_kernel_outlives_a_visit_to_its_processors`, `FOLLOWUPS.md` item 167). The test
  chooses a process, a thread and the x86 machine type, calls the tools that go to other processors, and
  compares what is in force before and after. Each row and each stack also has to be what that processor shows
  when it is moved to by hand. At the end one address is read for two programs in turn, because the debugger
  keeps what it has read by address alone. It needs `nt`'s PDB and two processors, and says so where one is
  missing.
- **The target runs on after such a visit**, and after one that was interrupted
  (`a_live_kernel_runs_on_after_a_visit_to_its_processors`). Nothing but its own bound may end a run, in 24
  rounds. An interrupt that reached the engine while it moved would stay with the stopped target and end the
  next run at once. Without the part of dbgscope that holds it back, 5 of 16 did. This one needs two
  processors too.
- **A pool walk is bounded and gives the session back.** Needs **full `nt` symbols on this host**,
  which is a real precondition rather than a formality: the walker decodes segment-heap internals
  (`_EX_POOL_HEAP_MANAGER_STATE`, the page-range descriptors, the VS and LFH headers) and none of
  that is in the export table, so without them every pool query fails before reading a byte.
  Symbols are never fetched over the KD wire. The tier sets a path with `set_symbol_path` — the
  typed tool, so `.sympath`'s line-swallowing cannot bite — pointed at a store under
  `target\release\sym` that dev and release builds share, then reloads under `!sym noisy` and
  prints `!lmi nt`, `lm m nt` and `x nt!ExPoolState` when it cannot get them.
  **The trap that actually bit: the harness spawns the *dev* binary, and the engine DLLs live
  beside the release one** — `setup.md` has you copy them there, because that is what the plugin
  runs. `dbgeng.dll` is in System32, so the dev binary opens targets and runs commands perfectly;
  it just has no `symsrv.dll` to read a symbol store and no `msdia140.dll` to parse a PDB, so a
  PDB already sitting in the cache comes back as `file not found` with the error summary blaming
  the store. The tier copies the engine across before starting the server, and says so. It also
  reloads with a bare `.reload /f`, which is slower than `.reload /f nt` but is the form measured
  working end to end here and takes the module name out of the set of things a failure could be.
  Where you already have a symbol path that works for the target, set
  `WINDBG_MCP_SMOKE_SYMBOLS` to it and that is used instead. `pool_find_tag` with `refresh` then
  walks every
  committed pool page, which over KDNET is the query that used to run for minutes past its caller's
  timeout and leave everything behind it queued. Only this tier can show it: against the sample dump
  the same walk is local memory and finishes in well under a second, so the assertions would pass
  for the wrong reason. The claims are that the call **returns** inside its budget, that the very
  next call is served **immediately** rather than waiting out the rest of a walk, and that whatever
  came back **states its own coverage**. A truncated walk is a perfectly good outcome here, and the
  expected one on a busy kernel — so the test never asserts the walk was complete, only that it said
  which it was, and it prints the walk's own diagnostic categories when it fell short, which is the
  part worth reading. **Measured against Server 26100 over KDNET: a forced walk returned in ~52s,
  indexed 530,680 chunks (306,227 allocated), and reported INCOMPLETE.** That was inside the 120s
  the walker used to default to, and is inside the caller-derived budget it takes now
  ([#75](https://github.com/glslang/windbg-mcp/issues/75) — 285s under the default call timeout, and
  the figure to re-read if you shrink `WINDBG_MCP_CALL_TIMEOUT_SECS`), so on that target the
  coverage gap is not the deadline — which is why scoping the
  walk to one side of the pool was closed unbuilt (glslang/dbgscope#89): it would have bought a
  faster query at the cost of a cache that keys on scope, against better than two-fold headroom
  that already exists. That margin is worth re-reading rather than assuming: the same walk cost
  ~24s and reached 437k chunks before glslang/dbgscope#92, so a walk gets *slower* as it gets more
  correct, and the next such fix spends the remaining headroom too.
  Expect INCOMPLETE on any live kernel: paged pool is
  partly on disk, so `sparse virtual range` diagnostics are physics rather than a defect, and the
  coverage caveat is doing its job. The categories that are *not* explained that way are worth
  reading, and this tier is where that paid: a run showing ~5.6k LFH subsegments rejected as
  implausible (glslang/dbgscope#90) was not the walker being careful but the walker misreading
  `_HEAP_PAGE_RANGE_DESCRIPTOR.RangeFlags` bit `0x01` as "LFH subsegment" when it means ALLOCATED,
  which sent VS, large and special-pool ranges through the LFH decoder to be refused and dropped.
  glslang/dbgscope#92 fixed the reading; that category should now be **absent**, and its return
  would mean a regression rather than a busy kernel. Read the per-category counts as the volume:
  the walk keeps only a handful of messages per category verbatim, so the list of examples is a
  sample and its length
  says nothing about how much the walk complained. The header total is the walk's own count
  (#77) — before that fix it was the length of the sample, which understated a real run by two
  orders of magnitude.
  Where the forced walk was not cut short by its budget — which on a live kernel is a `partial`
  walk, kept since dbgscope#191, so this now runs on every healthy live run rather than never —
  it also checks the snapshot was cached rather than re-walked, and that `pool_census` and
  `pool_find_tag` agree about the heaviest tag in it. That
  last comparison additionally needs the census to expose a tag that renders unambiguously: pool
  tags are four raw bytes, unprintable ones render as `.` — and so does a literal `.` — so a tag
  containing one cannot be turned back into the bytes it came from. That is a fact about rendering
  and says nothing about the walk, so it skips the comparison with a note rather than failing.

  **And the decoding is put to an oracle that is not the decoder.** Every comparison above reads
  one walk twice — the census against `pool_find_tag`, as that paragraph says — so they share
  every decoder and cannot see one be wrong, which is how both of `FOLLOWUPS.md` item 96's
  defects lasted. `compare_pool_decoding_against_the_engine` dumps a pool page with `!pool`,
  `kdexts`' own reading, and asks `pool_chunk` about every block **the engine** calls allocated.
  That direction is the point: the failure it was written for reports allocated blocks as freed,
  and `pool_find_tag` lists only what the walk already calls allocated — so sampling *it* cannot
  show a false free, and the first version of this did exactly that and agreed four times out of
  four against a decoder that was wrong about tens of thousands of blocks. The anchor has to be
  LFH-backed and the pages are stepped `[0, 4, 9, 14, 19]` from it, because the bitmap was read
  correctly for low slots and wrongly for high ones, and a subsegment of 171 blocks spans twenty
  pages. `POOL_ORACLE_MINIMUM` fails a run that compared too few rather than passing it: a text
  parse that matches nothing looks exactly like a target on which everything agreed. Verified
  both ways against one guest (Server 26100.33438, 2026-09-23) — four of twenty blocks
  disagreeing before the fix, twelve compared and none disagreeing after.

  **The end of a subsegment is asked about by address, because the page steps rarely land there.**
  `nt` leaves the slots it withholds out of `BlockCount`, so a walk that takes that for the number
  of slots loses a subsegment's last blocks (dbgscope#214). In a dump of a running ARM64
  26100.10248 kernel it had lost 21,275 of them, and the pass above agreed on all fifteen blocks it
  compared. `compare_lfh_subsegment_ends` reads where a subsegment ends out of its page segment's
  descriptors with `dx`, and puts the last committed page of up to eight subsegments to `!pool`.
  Committed, because a page range over 64 KB ends in one page that is not and holds no block.
  Verified both ways on a second dump of that guest (2026-12-29): 18 of 127 blocks not covered before
  the fix, 117 compared and none missing after.

  A block the walk does not cover is a failure there, and in the pass above when it lies in the
  anchor's own subsegment, once the same walk is shown to cover the anchor: each raw command drops
  the cached walk, so the one that found the anchor is not the one answering. Anywhere else, not
  covered still means only that a live walk did not reach it. A walk its deadline cut short can show
  neither and is not cached, so where walks are cut short the end pass prints a `NOTE` and stands
  down. The pass above also leaves out a VS chunk the walk calls `cached_free`, since `!pool` still
  calls some of those allocated: five of the 77 it was asked about in that dump.

  **The same pages answer a second question, about the one allocation with no tag to read.**
  `ExAllocatePoolWithTag` sends anything that will not fit inside a page to `ExpAllocateBigPool`,
  which records the tag in `nt!PoolBigPageTable` rather than in a `_POOL_HEADER`, so `!pool`
  prints `large page allocation, tag is …` and reads that tag from the table. `BigPageOracle`
  reads `nt!PoolBigPageTable` with `dq` and puts the first few live entries back to `!pool`, then
  asks `pool_chunk` about each allocation's **start**, since this is the one shape carrying no
  header. It also scans the answers already fetched for the same line shape, which costs nothing.
  **The table is the source because the page steps are not enough**: the anchor is chosen for the
  LFH half, and the first live run of this found not one `large page allocation` line among its
  five pages — the guard fired and the tier went red having compared nothing, which is the guard
  working and the sampling being a property of the run. `dq` is the engine's own memory read and
  shares no decoder with the walk, so only the addresses moved. Two guards rather than one, since
  a count of zero cannot tell "no such table on this target" from "the walk reached none of them".
  Sampled from the engine for the same reason as the rest: a walk that loses a tag loses
  the allocation from every query made under that tag, so its own output cannot show the loss, and
  before `FOLLOWUPS.md` item 99 this walk reported whatever the caller's first sixteen bytes
  spelled — `..N.`, from a registry hive bin's `hbin`. A tag `!pool` did not render as four
  printable bytes is skipped, because comparing it would compare two renderings rather than two
  readings. **There is no exempt class.** There was one for a day, for a big-pool allocation
  served out of a VS subsegment, which item 99 had filed as probably a different fault; it was the
  same fault, and the exemption would have been how this tier went on passing over the thing it
  was written for.

  **And a third, sampled from the walk on purpose.** `compare_vs_page_end_placement` is about
  `FOLLOWUPS.md` item 101: under `PageAlignLargeAllocs`, which both pool heaps carry on the two
  kernels this was measured against (26100.33438 and 29671), the allocator never hands out a VS user block in
  a page's last sixteen bytes, so a small VS chunk whose header sits at offset `0xfe0` has its
  `_POOL_HEADER` at the next page start. The flag is read per heap through the engine
  (`vs_page_align_flag`, a `dx` on `nt!ExPoolState`, after the scan, since a raw command drops
  the cached snapshot), because the walk applies its rule only where it is set: on a heap
  without it, or on a PDB with no `Config` field to hold it, the `0xff0` half does not apply and
  the `!pool` half still does. The walk put it at `0xff0` instead until dbgscope read the flag — 1,275
  chunks on one boot, each with two stale tree pointers decoded as the header. That defect is
  visible in the walk's own answer, as a class of header offsets the allocator cannot produce,
  which is why this one samples `pool_find_tag` where the two above refuse to: it asserts that no
  small VS chunk has its header at `0xff0`, then asks `!pool` about up to
  `POOL_ORACLE_PAGE_START_SAMPLES` page-aligned ones and requires a header there with the walk's
  tag and sixteen bytes more than its usable size. Big-pool chunks are excluded from both halves
  by their size, since their page-aligned start comes from the table and not from a header.

  **It costs a quarter of an hour, and the reason is worth knowing before adding queries here.**
  Measured **1,032s** on 2026-10-07 against the 29671 lab guest (941,412 chunks), windbg-mcp
  `e92b4b8` on dbgscope `0287238`; the same test took **2,665s** against the same guest the day
  before on dbgscope `401fde3`, and **1,667s** on 2026-09-24 (1,532s of it before the big-page
  samples were added, against the **626s** this said until then). What changed between the last
  two is which walks are paid for. A walk that ends `partial` was not cached, and on a live kernel
  it always does — 3,442 extents on that guest are paged pool the memory manager had trimmed — so
  every `pool_find_tag` and `pool_chunk` the helper made paid a fresh walk of the whole pool, 136s
  each there, making a multi-query test quadratic in the questions it asks. Since dbgscope#191 a
  walk that reached the end of the pool is kept even where some of it would not read, and only one
  cut short — by its budget or by a match threshold — walks again, so the queries that still pay
  are the forced ones and the ones this test deliberately bounds. **The constant still moves with
  the target**, and with the build: on `ctf-vm` a walk was 45–46s on 2026-09-24 where it had been
  ~20s, 77–83s on 2026-10-07 against the old build, and 58–62s against the new one — the big-pool
  page ranges it no longer reads were 89 MB of each walk there and 111 MB on the lab guest.
  Re-measure it rather than trusting this sentence. The four disagreements the original run found
  were all on **one** page, so the page spread is the part that must not shrink; the per-page
  count is the part that can, and `POOL_ORACLE_BIG_PAGE_SAMPLES` is the other dial.

- **`device_security` is checked against the debugger's own view of the same device.** Three
  oracles, none of them this server's code. `!devobj` -- somebody else's extension -- names the
  device object, its driver and **its security descriptor**, and every one of those has to be the
  value the tool answered with. `!object` on `\GLOBAL??` lists the directory, and its entry count
  has to equal `links_examined + links_unnamed`; the target is broken in throughout, so the two
  readings are of one state. And the four-ACE DACL
  [`driver-ioctl-walkthrough.md`](driver-ioctl-walkthrough.md) recovered by hand -- Everyone and
  RESTRICTED at `0x001200a0`, SYSTEM and Administrators at `0x001f01ff` -- asserted as a **set**,
  because the kernel builds them in a different order from the document's table and all four are
  allows, so order decides nothing here.

  Both halves earned their place by failing. The descriptor assertion is why the tool reads
  `_DEVICE_OBJECT`'s own field rather than the object header's, which is null for a device and
  would have reported every device on that build as unguarded; no unit test could have caught it,
  because a fixture would have had whatever the code expected. The count identity is why
  `links_unnamed` and `links_unread` are two fields: one figure overshot `!object` by exactly the
  one link whose target failed, because an unnamed entry is outside `links_examined` and an unread
  target is inside it.

  **It needs the engine's extension directories beside the dev build**, which `ci.yml` does not
  copy and a fresh `cargo build` does not create: `!devobj` and `!object` are `winext\ext.dll`
  exports, and without them this fails with `No export devobj found` rather than skipping. Copy
  `winext\`, `winxp\` and `triage\` from `target\release` (see
  [`install.md`](install.md)) before running the tier.

The attach test also records a **transcript** and checks the supplied KD key is nowhere in it. The
protocol tier passes a raw connection too, but its attach is refused for its shape before anything
dials — so it proves the *argument* is scrubbed and nothing about a session that then exists, takes
a label, opens a target and reports on it. Only here is that an attach that landed. Three guards
keep it from passing on nothing: the connection must actually contain a `key=`, the transcript must
contain a mask, and it must contain the kernel `session_open`. The failure message names the file
rather than printing it, since printing it would put the key in the test output.

The first run of this tier found a real bug — shutdown killed workers outright, so a disconnect
froze the target — which no dump-based tier could have found, because killing a worker that holds
a *dump* costs nothing. Both tests therefore collect their evidence and assert only after the
target has been released: an earlier draft asserted as it went, failed at the release check, and
left the target halted. A test for a bug that freezes a machine must not freeze the machine when
it fails.

### A `debug_batch` that really mutates the target

Five of the ten tests are about a batch that **patches a byte of the running kernel and puts it
back**, which is the thing the tool exists for and the thing no dump can test: a byte "patched" in a
crash dump is patched in a file nobody reads again, so a rollback that silently did nothing would
satisfy every assertion the debugger tier can make. Here the byte either reads back as it was or it
does not.

The byte is `nt`'s DOS-header `e_res2` field (`nt+0x28`) — reserved by the PE format, zero in every
image MSVC has linked, read by nothing at runtime, and stable across a detach and re-attach because
the image does not move without a reboot. Each test **probes it first**: read, write a different
value, read it back, restore. That probe decides whether the run can prove anything at all, and it
is the one place a guest with memory integrity (HVCI) enabled announces itself — such a guest
accepts a debugger write to an image page and drops it, which would leave every assertion below
passing for the wrong reason. When the probe cannot write, the test says so loudly and stops rather
than measuring a patch that never landed.

- **A failing batch restores its patch** — the assertion that cannot hold is step 4 of 5, the batch
  stops there, and a **separate later call** finds the original byte. The step after the failure
  writes a third distinct value, so "SKIPPED" is checked against the target and not only against the
  report.
- **A batch reports and rolls back inside its caller's timeout.** The server's per-call budget is
  pinned to 60s, the batch asks for ten minutes and is given nearly a minute of work; the clamp in
  `worker::batch_budget` is what makes the report arrive before the call gives up. The steps are
  many short `.sleep`s rather than a few long ones deliberately: the deadline is then crossed
  *between* steps, so the outcome does not depend on whether DbgEng honours an interrupt inside a
  `.sleep`.
- **A disconnect lets the rollback finish first**, verified from a **new server process** over a
  fresh attach — the byte outlives every process that was involved in patching it. This is the
  substance the debugger tier's version can only approximate with a log file.
- **`end_session` mid-batch does the same with a client still listening**: the batch's own call
  comes back `BATCH: ABANDONED` with the rollback complete, *and* a second attach agrees about the
  byte. Both attaches check `nt`'s base, so a guest that rebooted in between fails loudly instead of
  comparing a byte to a different byte.
- **A batch step queries the pool.** `pool_chunk`, `pool_find_tag` and `pool_census` are the only
  typed tools that are not debugger commands, so a batch that could not call them could not express
  the CTF workflow's `@chunkt1` — which sat inside the transaction, between a patch and its restore.
  The test captures `@$proc` with an `eval` step and asks `pool_chunk` about `{{proc}}`; it needs the
  same full `nt` symbols the pool tier does. Either pool answer is correct (a chunk, or an address
  the walk did not cover) and they are different facts, so both are accepted by name.

## Checking a live-kernel detach from outside the debugger

`end_session` on a live kernel answers `released: true` and `target_left_running: true` from the
debugger's side of the wire, and on 2026-09-20 a hypervisor target answered exactly that while the
guest was frozen. The teardown is shared -- dbgscope's `end_session` branches on `is_live_kernel()`
rather than on which kernel, so an ordinary NT target takes the same `clear_all_breakpoints` then
`qd` path -- and that path had never been measured on NT
([dbgscope #173](https://github.com/glslang/dbgscope/issues/173)).

[`examples/kernel_detach_regression.ps1`](../examples/kernel_detach_regression.ps1) measures it.
It reads the guest's boot identity and uptime over WinRM before the test and twice after, and
fails if the boot moved or the uptime did not. The connection string is resolved from the named
profile inside the script and passed to the test through the environment, so the debug key is
never an argument. **The resolution follows the server's, deliberately**: a
`WINDBG_MCP_PROFILE_<NAME>` variable takes precedence over the file, as `Profiles::from_host`
gives it, and the name is normalized exactly as `kdconn::normalize` does it -- so `lab-vm` and
`lab_vm` are one profile and `labvm` is another. Every way of getting that wrong ends the same
way: attaching to one kernel while the rest of the script checks another's health. Two file
entries that normalize alike are refused rather than resolved, and the entry or variable a profile
came from is printed -- the name, never the value. `-PreflightOnly` does the resolution and the
health read and stops without attaching, which is the cheap way to check that wiring first.

**Its positive control is the half that makes the postcondition mean anything.** A KDNET break-in
halts the whole machine, so the guest must go *unreachable* while the test holds it: without
checking that, a run where the attach never landed passes trivially -- up before, up after, never
debugged. A background job knocks on the guest's WinRM port every 50 ms with a half-second
timeout, and the run fails unless it was refused on **consecutive** knocks spanning at least half
a second. One refusal is a network blip on any network worth testing over; a run of them is a
machine that stopped.

Two things that guard caught, both in this script rather than in the server. Its first version
collected samples into a list and returned them when its loop ended -- and the loop is always
ended early, so it returned nothing, and the script refused to call that run a pass although the
health checks had passed. And **the probe has a resolution**: an unanswered knock costs its own
timeout, so a halt shorter than roughly twice that cannot be seen at all. A *warm* detach-only run
holds the target for only a few hundred milliseconds and falls under it, which the script reports
as "the test does not hold the target long enough to be seen" rather than passing on one sample.
Measure with a test that holds it -- `a_live_kernel_pool_walk_is_bounded_and_leaves_its_session_usable`
walks every committed pool page over the wire with the target halted throughout.

**Measured 2026-09-20** on a disposable four-processor NT guest, build 26100, against this
branch's debug build with DbgEng `10.0.29617.1000` -- the same engine the hypervisor
demonstrations used. Two pool-walk cycles, each `attach_kernel` landing and each `end_session`
reporting a completed quit-and-detach: the guest was unreachable for **209 consecutive samples
over 117.7 s** and then **212 over 119.5 s**, and after each one it answered WinRM twice with the
uptime advancing and the boot identity unchanged. Three shorter detach-only cycles beforehand
agreed on the postcondition, one of them with a 32-second window of 26 silent samples out of 30.
The guest was still up on that same boot afterwards, with its driver running.

So `qd` leaves an NT kernel executing on this build, and on four processors. One guest, one engine
version, one transport: it does not generalise to serial or 1394, to another DbgEng, or to a
target that had breakpoints armed when the teardown ran -- which is the case the hypervisor's own
four-processor runs then measured, and where a breakpoint in shared code leaves a stop owing per
other processor (`FOLLOWUPS.md` item 93).

## The live-hypervisor tier

Three variables, and only the first is a gate. `WINDBG_MCP_SMOKE_HYPERVISOR_PROFILE` names a
configured profile pointing at a **disposable** hypervisor target; without it every test here
skips.

- `WINDBG_MCP_SMOKE_HYPERVISOR_BREAK_ON_CONNECT=1` makes
  `a_live_hypervisor_session_inspects_steps_and_detaches` attach with
  `experimental_break_on_connect`. A hypervisor that is *running* has nothing to break into, so
  this is what the 2026-09-20 measurements used and what that lab needs; the two detach-only tests
  carry their own attach shape and ignore it.
- `WINDBG_MCP_SMOKE_HYPERVISOR_BREAKPOINT_HIT=1` adds the half that reads a return address off the
  stopped processor's stack, checks it is inside the `hv` image this session attached to, runs to
  it and asserts `verdict: hit` with an empty breakpoint inventory afterwards. **Opt-in on
  purpose**, and what it is opt-in *about* was settled on 2026-09-21: that address is in code every
  processor runs, so on four processors the hit left **three** further stops behind it, one per
  other processor, each a first-chance `0x80000003` at the same address and delivered on a later
  resume. `qd` has one continue to spend, so a teardown that does not drain them hands it to the
  first and the guest stops with no debugger attached -- 2 of 4 runs froze that way, each released
  again by one attach and one `end_session`. dbgscope's teardown now spends them, sized one resume
  per processor, and **10 of 10** four-processor cycles came back clean with independently healthy
  execution afterwards ([item 93](../DONE.md), closed 2026-09-21). It still halts somebody's
  hypervisor, which is why it stays a deliberate act.

**Run it through
[`examples/hypervisor_detach_regression.ps1`](../examples/hypervisor_detach_regression.ps1)
rather than through `cargo test` directly**, because the postcondition is not the debugger's to
report: a detach that answers `released: true` is not evidence the guest is executing, which is
exactly what the 2026-09-20 four-processor run demonstrated. The wrapper reads the guest's boot
identity and uptime over WinRM before and twice after, fails if either moved the wrong way, and
refuses `-BreakpointHit` on a multiprocessor guest unless `-AllowMultiprocessor` is passed --
checked per cycle, since a VM's processor count changes with a restart, and worth passing
deliberately because a guest that does freeze needs a recovery route.

## MessageManager CTF regression

[`examples/messagemanager/ctf_regression.ps1`](../examples/messagemanager/ctf_regression.ps1)
turns the MessageManager challenge into a repeatable live regression fixture. It builds a benign
mode of `mm_exploit.c`, copies it to the VM over WinRM, and waits until the process has retained real
`Tgsm` messages. It then runs the ignored Rust test through the shipped stdio MCP transport. The
test attaches over KDNET, checks that `MessageManager.sys` is loaded **before any symbol work**,
asks for one retained
allocation with `pool_find_tag { "stop_after_matches": 1 }`, verifies the result says
`match_limit_reached` with that stop condition, verifies the session still serves a register
request, and always attempts `end_session` before reporting an assertion failure.

That "before any symbol work" is the fixture's own regression, and it is
[#85](https://github.com/glslang/windbg-mcp/issues/85). The driver is loaded before the debugger
dials in, so it is in the target and not in DbgEng's inventory, and a fresh attach lists `nt` and
little else — which is how a running driver came to be reported as "not loaded". It used to be
found only *after* the tier's `load_kernel_symbols`, whose unqualified `.reload /f` resynchronised
the inventory as a side effect of fetching every PDB: the answer was right, and nothing said that a
full symbol load was what made it right. The test now asks with `refresh: true` **first**, so a
pass cannot be borrowed from the reload that follows, and asserts `refresh.synchronized` before it
believes the listing at all. Confirmed by hand against the CTF guest on 2026-08-30, on one
attach: `loaded: 1`, `modules { "filter": "MessageManager" }` matching **0**, and the same call
with `refresh: true` reporting `before: 1` against `loaded: 158` and matching the driver at
`0xfffff80343970000` with `deferred` symbols — found without fetching a PDB.

Prerequisites are a disposable VM with the challenge driver installed and running, PowerShell
remoting enabled, a working KDNET connection back to the host, the host MSVC Build Tools path used
by `build.cmd`, and full `nt` symbols. From the repository root:

```pwsh
$credential = Get-Credential
$env:WINDBG_MCP_SMOKE_KERNEL = 'net:port=50000,key=<w.x.y.z>'
$env:WINDBG_MCP_SMOKE_SYMBOLS = 'srv*C:\symbols*https://msdl.microsoft.com/download/symbols'
.\examples\messagemanager\ctf_regression.ps1 `
    -TargetHost ctf-vm -Credential $credential
```

The PowerShell runner owns the extra `WINDBG_MCP_SMOKE_CTF=1` gate and sets it only after the
fixture reports ready. The fixture does not run the race or corrupt pool metadata; it uses the
driver's ordinary Create/SetData/Delete operations to give the pool tools a stable, challenge-
specific population. Its stop file requests orderly deletion after KD detaches, with forced process
termination only as a timeout fallback.

Host artifacts go under ignored `target\ctf-regression\`. The timestamped transcript records
fixture and Cargo output but replaces the complete KDNET connection and any `key=` value; the
`PSCredential` is passed directly to `New-PSSession` and is never serialized. Remote fixture files
are removed by default. If the target is halted or has crashed, cleanup cannot reach it: recover the
VM, remove the named remote directory if necessary, and treat the transcript's detach warning as
the primary failure before rerunning.

## The TTD tier

```pwsh
$env:WINDBG_MCP_SMOKE_TTD = "1"; cargo test --test mcp_smoke -- --nocapture ttd
```

**Run it from PowerShell, or from any shell whose `hostname.exe` is System32's.** Three of the tests
record `hostname.exe` by bare name, and Git Bash's PATH resolves that to Git's MSYS copy, which
exits through `NtTerminateProcess` and never passes `ntdll!RtlExitUserProcess` — so the break-in
test's control, an unbounded `go` to that export, runs to the end of the trace instead. Measured
2026-10-13 on two recordings; `FOLLOWUPS.md` item 128 is the fix, which the relative-target test
below already has for its own fixture.

Eleven tests, and six of them a second time on a 32-bit program. Four of the eleven are why the tier
exists: **all three of the defects they cover
shipped** — `ttd_calls` and `ttd_memory` had returned blank rows since the initial commit, and
`record_trace` could neither pass an argument nor report a short recording as anything but a
failure. Nothing caught any of it, for a reason that is structural rather than an oversight: a
`.run` is tens of megabytes, none is checked in, and recording one needs elevation and `TTD.exe`.
So this is the only tier that **creates its own target** instead of opening a checked-in one.

Gated on `WINDBG_MCP_SMOKE_TTD=1` and deliberately **not** `#[ignore]`d as well, unlike the two
tiers above it. Those are double-gated because a stale variable costs a wedged VM or a run measured
in minutes; the worst this does is leave a few tens of MB in the temp directory, and against that
the rule that matters is the one `launch_tier` states — a gate nothing sets is a gap that stays
open.

**Elevation and a recorder are the host's business, not the gate's.** Both are read off the
recorder's own refusal — `TTD.exe not found`, `Administrative privileges`, `0x80070005` — and
print `SKIPPED`. Every *other* failure fails the test, which is the distinction that keeps the tier
honest: a helper that treated any error as a skip would pass on a machine where recording is
broken. Replay is a third stand-down, taken separately: a host can record a trace it cannot open, because
replay needs a WinDbg engine payload beside the binary, and by then the recording half has already
been asserted. It is keyed on the **server's own diagnostic** — the sentence
`worker::explain_trace_failure` appends when there is no `ttd\` beside the executable — and not on
`0x80070057`, which is the engine's "the parameter is incorrect" and can equally come from a trace
that failed to load for some other reason. Every other `open_trace` failure fails the test. A
`ttd\` of the *wrong architecture* is deliberately not excused: it gets the engine's error with no
such sentence, and a misconfigured bundle should be loud.

**Nine of the eleven that build their own program have a twin named `ttd_x86_…`**, which builds it for 32-bit
x86 and records it as a WOW64 process on an x64 host. Such a program passes its arguments on the
stack, keeps its process parameters at other offsets and enters the kernel by a far jump, so what is
read of an x64 one says nothing about it. The twins need `rustup target add i686-pc-windows-msvc`,
and print `SKIPPED` without it or on a host of another architecture.

| Test | Claim | How it is read |
| --- | --- | --- |
| `ttd_records_a_target_that_finishes_inside_the_startup_watch_as_complete` | #233 — `hostname.exe` finishes in ~150ms against a 2.5s watch, so it exits *inside* the window, and that is a complete recording rather than a failed start | the message says "recording complete", **and** a non-empty `.run` is in the output directory — two sources for the one fact, because the old bug was a message that contradicted the disk |
| `ttd_records_the_program_a_target_with_arguments_names` | #232 — `cmd.exe /c dir …` records, instead of TTD looking for a file with that whole name | recording at all (the old behaviour could not), plus the trace being named `cmd*`, since TTD names a trace after the program it launched |
| `ttd_resolves_a_relative_target_against_the_recorders_working_directory` | the [#235](https://github.com/glslang/windbg-mcp/pull/235) review finding — a relative target is probed where the *recorder* runs, not where the server does | a fixture copied to `<work_dir>\a program.exe` and recorded as `.\a program.exe`; the trace must be named `a program*`, because the defect recorded **`a.exe`** and reported success |
| `ttd_queries_answer_with_the_fields_they_promise` | #231 — a query returns records, not a column of bare indices; since `FOLLOWUPS.md` item 141, records as values with a count | `ttd_events` cut to three of more events, one of them a `module_loaded` with a position, path and base; `ttd_memory` with `mode: r` on a module base — read every time an image is mapped — whose first access is a read with an address, size, position and value, under a `total` no smaller than the rows; and the same range with no `mode`, which asks for `rwe` and finds at least those reads — it asked for `rwec` until TTD's refusal of that was measured, and failed |
| `ttd_console_reads_back_what_the_recorded_program_printed` | items 141 and 145 — what a recorded program printed, from the recording alone | records `tests/fixtures/ttd/analysis_fixture.rs`, built with the test's own toolchain; `ttd_calls` keeps two of its seven `WriteFile` calls with the first's length argument `0x13`, and `ttd_console` reads standard output and standard error back as exactly the strings the fixture writes, seven calls, two to other handles — and with `all_handles`, the file's `payload`, and a write to a pipe that never returned, with no `succeeded` |
| `ttd_origin_traces_the_printed_flag_to_the_table_it_was_decoded_from` | item 142 — a printed value traced to where it was made | the same fixture: the flag's first byte, from each of the two write calls that print it, must start at the store of its copy (`write_volatile`, or `copy_to_heap` where the compiler inlines it; then `memcpy`), cross a `computed` step in `decode` and end at a `no_earlier_write` step in `ENCODED`; and `ttd_memory` on the address that step names must count no writes and seventeen reads. The register `NtCreateFile` returned its status in must be a `system_call` step, and the byte the second `ReadFile` put over a zeroed buffer, where the program reads it, an `unrecorded_write` of that byte. Prints every walk under `--nocapture` |
| `ttd_calls_decodes_what_a_known_api_was_passed_and_returned` | item 143 — what a known API was passed and returned, decoded from the recording by its signature | the same fixture, which also opens its output file a second time and reads it back in two `ReadFile`s, opens a registry key that exists and one that does not, and allocates and protects the stub page: `CreateFileW` decodes all seven arguments where the record carries four, those four agreeing word for word, with the path, access, share mode and disposition named; `NtCreateFile` reads the path through `ObjectAttributes`, takes its ninth argument from the stack and writes back the handle `CreateFileW` returned, read at the return or, where the recording does not show it there, at the program's next read with `read_at` saying where — the test prints which, since recorded beside the tier's other recordings it is often the second; `RegOpenKeyExW` (`advapi32`'s on ARM64 and `kernelbase`'s elsewhere, where on Windows 11 build 26300 a stub has that name too) names `HKEY_LOCAL_MACHINE`, `KEY_READ` and `NO_ERROR` with the key handle at the return, and `ERROR_FILE_NOT_FOUND` for the absent key; `VirtualProtect` is found at the address `VirtualAlloc` returned. What the kernel wrote is asserted as the recording holds it: each output is the kernel's value, or what was there before the call and flagged `unchanged`. Both have been measured across recordings, for what the program goes on to read and for what it does not. `decode: false` drops both |
| `ttd_calls_lists_the_calls_to_every_function_a_name_has` | item 149 — the calls to every function that has a name, where the debugger takes the name for one of them | the same fixture, which has two functions named `named_twice`, one called once and the other twice, and two named `local` inside one function. Asked by the name, `ttd_calls` has to list one call to one address and two to another: with the module's name and without, in another case, and for `local`, which the debugger finds ambiguous. A name with one symbol and a wildcard are answered as they were, and a name that no function has is refused |
| `ttd_calls_gives_each_value_by_its_type_and_says_which_are_missing` | items 154 and 159 — what a function with types was passed and returned, whatever the types, and no return for a call that had none | the same fixture, asked for five of its own functions at once. One is passed a `double`, a negative number and a `bool` and returns a negative number: each has to be its type's own bits. One is passed a string slice between two numbers: the first is given, and the slice and the number after it are `null`. One is passed and returns a 16-byte integer, which used to end the 32-bit program's session: `null`, and `return_unread`. And one calls itself three times: the outermost and the innermost call have what they returned, and the two between have no `end` and no `return_value`, where TTD gives 0. A panic leaves the first and the third of four calls to the last one, and neither has an `end` or a `return_value`, where TTD gives each the next call's; this is not asked on ARM64. All seven `WriteFile` calls are decoded, past the one that never returned |
| `ttd_handles_and_virtual_memory_answer_at_a_position_from_the_recorded_calls` | item 144 — a trace's handle table and memory map at a position, rebuilt from its recorded system calls | the same fixture, which also creates a second file and never closes it. `handles`, just after the first `CreateFileW` returns, has the output file open, a `File` opened by `ntdll!NtCreateFile`, with `source` `recorded_system_calls`; at the start of the second, the same value is reported closed by `ntdll!NtClose`; at the end, the file left open is in the table by the handle its creation returned, and neither the output file nor the key that failed to open is. `virtual_memory` has no region at the stub page before its allocation, a private `read_write` one created by `ntdll!NtAllocateVirtualMemory` before its protect, and at the end it is the one executable region outside an image: `execute_read`, allocated `read_write`, naming both calls, beside the loaded modules as image rows. Every answer carries a `recorded` block saying it is `complete`, at the end of the recording too, where one close never returned |
| `ttd_written_code_finds_what_the_recorded_program_wrote_and_then_ran` | item 146 — code a recorded program wrote and then ran, found with no range given, in an image or not | the same fixture, which also patches the stub once it has run and runs it twice more, writes a byte beside it that never runs, and patches two functions of its own image — one after it has run, as a hook is, and one before, as a packer unpacks. Across the whole address space the stub's page holds two blocks, version 1 written by `run_unpacked_stub` and version 2 by the store that patched it, written after version 1 first ran and before version 2 did; the two functions are blocks in `fixture.exe`, the hook version 2 and the unpacked one version 1, each written by `patch_in_image`, and nothing else in the image is; no block covers the byte that never ran; every `unwritten` block is outside every image, since nothing outside this recording changed an image's code. Given the stub's page alone, the answer is its two blocks and no unwritten one; `limit: 1` keeps the first and counts them all; an `address` without a `size` is refused. Prints the whole answer under `--nocapture` |
| `ttd_written_code_lists_image_code_another_process_changed` | item 146 — code of an image changed by another process, which nothing in the recording wrote | records `tests/fixtures/ttd/outside_patch_fixture.rs`, which runs a function of its own, starts itself again — unrecorded — to patch it with `WriteProcessMemory`, and runs it again. The two calls' return values must be the original constant and the patched one, so a patch that failed cannot read as a change TTD missed; then `ttd_written_code` lists no written code, and the function as an `unwritten` block in `fixture.exe`, version 2, with no writer, first run after the first call returned — the only unwritten block in an image. Prints the function's `ec` accesses and the whole answer under `--nocapture` |
| `ttd_exception_triage_describes_the_exception_a_recording_is_at` | item 166 — which exception a replay is at, however it came there, and what an access violation had really tried | records `tests/fixtures/ttd/exceptions_fixture.rs`, which has five exceptions one after another: it writes to a page it has no access to, reads from it and jumps into it, raises one with parameters, and writes to the page on a second thread. Its handler keeps what it is given and has each succeed, and at the end the program prints that beside what it had been doing. Then it panics where nothing may, and ends in a `__fastfail`. At each exception that `ttd_events` lists, `exception_triage` has to give the code, address and parameters that the handler was given, and for the access violations `attempted` has to be what the program had been doing, which the parameters mostly are not. That part is for x64 and x86 programs only. The stack is that of the thread the exception is on, and the `__fastfail` is one although TTD lists it as `0xc0000025` at no address. The answer is the same where `go` or a step back came to the exception, after `ttd_console` has moved the replay and put it back, and with another thread and frame selected, which still are afterwards. At the start, where there is none, it is refused, with the position of the first. Prints every answer under `--nocapture` |
| `ttd_origin_and_ttd_console_are_not_held_by_a_slow_symbol_download` | item 164 — a call that waits for a slow symbol download can be ended, and the next one is answered whole | the same fixture, its PDB taken away once it is recorded, and a local symbol server that sends one file so slowly that it would take four minutes. `ttd_origin` waits for `fixture.pdb` where a seek lands, and `ttd_console` for `kernelbase.pdb` before it asks TTD for the calls. An `interrupt`, and for `ttd_origin` its own deadline as well, has to end that within 30 seconds: `halted` says which it was, `complete` is false and the replay is back where it was. The same call then gives what it gave with the symbols there, but for the names. Stands down on an engine before 10.0.29617, as the debugger tier's test of this does |
| `ttd_exception_triage_is_not_held_by_a_slow_symbol_download` | item 164 — nor does one hold `exception_triage`, which then says that the exception's parameters were not found in time, and not that there are none | `exceptions_fixture.rs` again, at a write to a page the program has no access to, and at an exception that it raises. The same symbol server sends `ntdll.pdb`, which the debugger waits for as it looks for the parameters: for the first one step on, where Windows has put them on the stack, and for the second in the name of the function that raises it. The call's own deadline has to end that within 15 seconds at both, and an `interrupt` at the first. Asked again, it describes the exception as it did before the symbols were slow. Stands down where the one above does |
| `ttd_a_replay_broken_in_at_its_bound_says_so_and_leaves_the_session_usable` | `FOLLOWUPS.md` item 47 — a replay that reaches its bound is broken in, says so, and leaves the session answering and moving; `run_to_address` answers `timeout` on one | `continue_async` with a 1 ms bound on `hostname.exe`'s trace, then `registers`, `go` and `reverse_go`; `run_to_address` aimed at the image's header, which nothing executes. Item 125: both cut-short runs are **put back** where they started — `replay.rewound` on the stop and on the verdict, the instruction pointer read before the run, and a `go` from there that reaches the breakpoint the unbounded control stops at, which TTD's own landing usually skipped |

**The fields test uses the two queries that need no symbols**, on purpose: the fields are then a
property of the query rather than of what the host can resolve, so it does not stand down on a
machine with no symbol server. `ttd_calls` is asserted by the console test instead, on
`kernelbase!WriteFile`, which is an export; the origin test's `decode` and `ENCODED` come from the
fixture's own PDB, built beside it.

**Each of the four was checked by putting its defect back**, which is the only evidence that a
green tier means anything: `-r1` for the depth (both queries blank, and `ttd_events` is the
assertion that fires — a defect that cannot recur now that the queries are typed), the unconditional early-exit failure, `.arg(target)` for the whole command
line, and the probe against this process's directory — which fails with `` `a01.run` is not a
recording of `a program.exe` ``, the wrong-program recording exactly as it was first measured.
The fifth was checked the same way: with dbgscope's `settle` pumping a finite wait again — the
shape [#226](https://github.com/glslang/windbg-mcp/issues/226) replaced — it fails at
`timed_out`. Not because the session wedged: in that one run the wait ignored its bound, running
151 ms against 1 ms and answering `S_OK` at the breakpoint, so the old code did not bound the
replay at all.

**The origin test fails with any one of these taken out**, checked 2026-12-30 on an x64 host (what
each is for is in `FOLLOWUPS.md` item 142). Skipping the instruction one step before the position, as
TTD's own searches do, fails both halves, whose walks then never reach `decode`. Reading `movdqu` as a
computation fails the x64 half, on the `memcpy` copy. That copy is in the fixture for its vector
registers, and the byte-wise one passes without them. Not taking the far jump for a system call fails
the 32-bit half, and not looking for unrecorded writes fails both. The console test's 32-bit half
fails with either of its two offsets moved by four bytes.

**The exception test fails, in both halves, with any one of these taken out**, checked 2027-01-01 on
an x64 host: asking TTD for the exception and not the engine for its last event, choosing the
exception's own thread, putting back the thread and the frame that were selected, and reading which
thread is selected before choosing the other. It also fails with a `dbgscope` that takes the thread
the replay is on from the engine's last event, since there is none after a step back. One thing in
that code no test here holds. Looking for the exception can change the engine's numbers for the
threads, so the selected one is read after that. In these recordings the numbers stayed the same.
`dbgscope`'s own check, `examples/ttd_exceptions_probe.rs`, has one where they do not.

### Holding `ttd_origin` to a recording

The origin test follows a few bytes of a program written for it. A unit test beside the code asks of
any recording whether what `ttd_origin` says is true of it, sampling the recording for about 45
seconds:

```pwsh
$env:WINDBG_MCP_SMOKE_TTD_ORIGIN = "C:\traces\app01.run"
cargo test --bins what_is_said_of_a_recording -- --nocapture
```

It records nothing, so it needs no `TTD.exe`, but the engine bundle, with its `ttd` directory, has to
be beside the *test* binary, whose path `cargo test --bins --no-run` prints. It prints `RAN:` with
what it looked at. With the variable unset it prints `SKIPPED` and passes.

Every instruction's hop is held to the registers and memory on either side of it, a byte at a time.
A byte said to be copied has to be the byte it came from. One said to be computed has to come out
the same whenever its inputs do, the flags among them where the step's note says they were read, and
one a conditional move left has to be one of the two it chose between. A byte with another input
that a note says is not traced is passed over, as is one said to be `unresolved`. Every search for a
register's writer is held to the last instruction the register was seen to change over, and every
load's writer to TTD's own list of the writes. A register that changes has to be one the instruction
is listed as writing, or one that an instruction that is not decoded may have written. An ARM64
exclusive store that says it failed has to have left the memory as it was.

It found two things the tier did not: a load put down to a write made three steps after it, and a
conditional move that had not moved put down to the value it did not take. It had passed over the
second for as long as it let off every instruction that reads the flags. Two runs of one `adc` or
`sbb` that differ only in the carry are rare enough that one recording of the seven had a pair, so
for those it is the unit tests that hold the rule.

**On ARM64 make one of the recordings of `arm64_accesses.rs`.** It runs each kind of load and store,
where ordinary programs run few of those that have rules of their own. Recording it takes elevation,
a second or two and 40 MB:

```pwsh
rustc --edition 2024 -O -o C:\traces\arm64_accesses.exe tests\fixtures\ttd\arm64_accesses.rs
TTD.exe -accepteula -out C:\traces C:\traces\arm64_accesses.exe
$env:WINDBG_MCP_SMOKE_TTD_ORIGIN = "C:\traces\arm64_accesses01.run"
cargo test --bins what_is_said_of_a_recording -- --nocapture
```

Six recordings of other programs passed (`FOLLOWUPS.md` item 150). This one failed: loads were put
down to exclusive stores that had failed, for which TTD lists a write all the same.

Run on 2026-12-31 over nine recordings of eight programs on ARM64, it looked at 33,025 instructions, 806
searches and 182 loads, and found nothing wrong. Run on the same day over twelve recordings of eight
programs on an x64 host, seven x64 and five 32-bit x86, it looked at 210,969 instructions, 1,130
searches and 1,256 loads, and found nothing wrong. How much it looks at depends on the machine, and it
fails where that is too little to say anything.

## The user-mode fault fixtures

`docs/samples/cppthrow-fastfail.dmp` and `docs/samples/cppthrow-fastfail-x86.dmp` are the only
**user-mode** dumps checked in, and the only samples purpose-built rather than captured. They are
what `a_user_mode_fault_is_triaged_from_its_exception_record` and
`a_32_bit_user_mode_fault_is_triaged_at_its_own_pointer_width` open, and they exist because the
faults that motivated `exception_triage` could not be checked in at all: they were 122-345 MB and
carried a live desktop session (`explorer-crash-walkthrough.md` §10).

**The 32-bit one is not a smaller copy of the first — it is a different ABI.** A 32-bit C++ throw
raises three parameters where a 64-bit one raises four, its `EXCEPTION_RECORD` is 80 bytes rather
than 152, and `TypeDescriptor::name` sits at `+8` rather than `+16`. Each of those makes a reader
using the wrong table come back **empty** rather than fail, so nothing but a real 32-bit dump
catches it: before this fixture the tool reported no thrown object at all on that whole target
class.

`docs/samples/cppthrow.cpp` is the whole program — a C++ object thrown and nothing catching it, so
the CRT calls `terminate` -> `abort` -> `__fastfail`, which is that walkthrough's first fault
exactly. The thrown type is laid out like a `winrt::hresult_error`, a `0xAABBCCDD` sentinel
immediately before the HRESULT, so the sentinel route has something real to find; a second thread
parks in `Sleep(INFINITE)` so the dump can also answer questions about thread selection.

To rebuild it:

```pwsh
$dir = 'C:\wmfixture'
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item docs\samples\cppthrow.cpp $dir
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" && cd /d C:\wmfixture && cl /nologo /EHsc /Zi /MT /Od cppthrow.cpp /Fe:cppthrow.exe'

$k = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\cppthrow.exe'
New-Item -Path $k -Force | Out-Null
New-ItemProperty -Path $k -Name DumpFolder -Value "$dir\dumps" -PropertyType ExpandString -Force
New-ItemProperty -Path $k -Name DumpType   -Value 1 -PropertyType DWord -Force   # 1 = mini
New-ItemProperty -Path $k -Name DumpCount  -Value 2 -PropertyType DWord -Force
```

**Run it with a scrubbed environment *and* a scrubbed working directory**, which is not optional
and is the step that is easy to skip:

```pwsh
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = "$dir\cppthrow.exe"; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
$psi.WorkingDirectory = $dir
$psi.EnvironmentVariables.Clear()
$psi.EnvironmentVariables.Add('SystemRoot', 'C:\Windows')
$psi.EnvironmentVariables.Add('windir', 'C:\Windows')
$psi.EnvironmentVariables.Add('Path', 'C:\Windows\system32;C:\Windows')
[System.Diagnostics.Process]::Start($psi).WaitForExit()
```

**A minidump captures the process parameters, and the environment block is only half of them.** The
first attempt at this fixture carried the machine's user name, its whole `Path` and the harness's
own variables — none of which is visible in anything a debugger prints, and all of which is in the
file. Clearing `EnvironmentVariables` fixes that half and **nothing else**: `WorkingDirectory` left
unset means the child inherits the launching shell's, so a capture run from the repository checkout
records `C:\workspace\windbg-mcp\` in `RTL_USER_PROCESS_PARAMETERS.CurrentDirectory` with a
perfectly clean environment beside it. Codex found exactly that in the first
`cppthrow-fastfail-x86.dmp` and `stale-throw-abort.dmp`, twice each in UTF-16LE, on
[#286](https://github.com/glslang/windbg-mcp/pull/286) — and the 64-bit fixture beside them did
*not* have it, because that one happened to be launched from `C:\wmfixture`. A leak that depends
on which directory you were standing in is not one a reader will reproduce, so the line is in the
block above rather than in a warning under it.

**Check before committing one, and check the whole file rather than the fields you thought of.**
`!peb` is the quick read — `CurrentDirectory` and `Environment` are both in its first dozen lines,
and both have to name only `C:\wmfixture` and `C:\Windows`. Then search the bytes, because a
field nobody has thought to print is exactly the one that leaks: every drive-letter path in the
file, ASCII **and** UTF-16LE (at both byte alignments), should be under `C:\Windows\` or
`C:\wmfixture\` — the second of those includes the `.pdb` path the linker wrote into the image's
debug directory, which is captured with the module headers and is expected.

The 32-bit one is the **same source** through `vcvars32.bat`, copied under its own name so the
two builds do not share object files, and with a WER key of its own — the key is matched on the
executable's name, so `cppthrow.exe`'s does not cover it:

```pwsh
Copy-Item docs\samples\cppthrow.cpp $dir\cppthrow32.cpp
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars32.bat" && cd /d C:\wmfixture && cl /nologo /EHsc /Zi /MT /Od cppthrow32.cpp /Fe:cppthrow32.exe'

$k32 = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\cppthrow32.exe'
New-Item -Path $k32 -Force | Out-Null
New-ItemProperty -Path $k32 -Name DumpFolder -Value "$dir\dumps" -PropertyType ExpandString -Force
New-ItemProperty -Path $k32 -Name DumpType   -Value 1 -PropertyType DWord -Force
New-ItemProperty -Path $k32 -Name DumpCount  -Value 2 -PropertyType DWord -Force
```

Then run it with the same scrubbed environment as above, pointing `$psi.FileName` at
`$dir\cppthrow32.exe`.

### The negative fixture

`docs/samples/stale-throw-abort.dmp` is the case that says the guard above is not decoration.
`docs/samples/staleabort.cpp` catches an exception and then calls `abort()` from deeper than the
throw site, so the handled exception's record is still on the stack above the aborting frame — and
the buried-throw scan **does** find one there. The fault is `0xc0000409` subcode 7 with one
parameter, byte for byte the shape of a genuine unhandled throw, so only the absence of the
exception machinery on the stack tells them apart. Build and capture it exactly as above — the
scrubbed environment *and* `WorkingDirectory`, under its own WER key — and run the same two checks
over the file it produces.

**Delete `C:\wmfixture` afterwards, or know that you are the one host the tests behave differently
on.** The dumps carry no image, and on x64 the unwind data lives in the image's `.pdata` — so a
host that still has `cppthrow.exe` unwinds the whole stack and reads the thrown type, and every
other host gets frame 0, the HRESULT from the sentinel alone, and a `SKIPPED` line saying so. Both
branches are asserted; the way to see the second is to rename the binary and re-run.

**On the 32-bit fixture only the *type* route is gated that way.** Its unwind is frame-pointer
based rather than `.pdata`-driven, so the stack walks whole with the image moved aside — measured.
What still needs the binary is `ThrowInfo` and the descriptors it points at, so a host without it
gets the HRESULT from the sentinel alone, exactly as on x64.

**Symbols are a worse signal than they look on a bench that has already opened these dumps.**
Moving `cppthrow32.exe` *and* its `.pdb` aside still resolved every frame here, because the engine
had cached the PDB — so "rename it and re-run" measures the image, not the symbols. The tier tests
gate on what they observe rather than on a claim about what CI has.

## The 32-bit managed target tier

```pwsh
cargo test --test mcp_smoke -- --nocapture a_32_bit_managed
```

Two tests — a 32-bit **dump** and a 32-bit **live process** — and they are the only ones asserting
something **this server's own engine cannot do**. An extension DLL is loaded into the debugger's
process, so a 32-bit `sos.dll` cannot be loaded by the x64 engine (`Win32 error 0n193`) and the
64-bit one refuses a 32-bit CLR — the data access DLL behind it is paired to the target's
architecture too. So `!sos.threads` answering is not a check that SOS works; it is proof that the
engine holding this target is in a 32-bit process
([#234](https://github.com/glslang/windbg-mcp/issues/234)).

**The two differ only in the route**, which is why they are a pair. A dump says what it is in its
own header; a live process has none, so its architecture is `IsWow64Process2` — asked in the
supervisor, before the spawn, because a process's architecture is fixed when its image loads. Both
answers feed one image choice (`engine::worker_images`), so the same fixture program covers both:
captured for one test, running for the other.

**The tier makes its own fixture**, which is what lets it run unattended and is why the gate is no
longer a supplied path. `csc.exe` ships with every stock Windows, so the tier compiles a small
`-platform:x86` C# program that either dumps itself with `MiniDumpWriteDump` or prints a line and
waits. Dumping *itself* is what makes the capture 32-bit with no debugger package on the host: a
32-bit process loads the 32-bit `dbghelp.dll`, where a 64-bit writer pointed at the same target
produces a dump reporting the *host's* architecture. Both were measured on this project's bench —
the 32-bit capture reads as x86 and the 64-bit capture of the same process reads as x64, which is
exactly the discrimination the routing turns on. `WINDBG_MCP_X86_DUMP=<path>` still overrides the
made one, because a real capture off a real application is a better target and there is no reason
to refuse it.

The tier **asserts the dump's size, not its existence**, and that is not belt-and-braces:
`comsvcs.dll MiniDump` was measured writing a near-empty file and reporting nothing wrong, which
passes every check that only asks whether the file is there.

**What the host needs** is `x86\windbg-mcp.exe` and a 32-bit `dbgeng.dll` beside it, in an `x86\`
directory next to the binary under test — so `target\debug\x86\` for a `cargo test` run.
**The tier builds the worker itself** (`ensure_x86_worker`), so `cargo test` on a tree with no
`x86\` directory runs it for real — *provided a 32-bit engine exists to mirror*. That is the one
half it cannot derive: the engine comes from a WinDbg package, so it is copied from
`target\release\x86` if the payload is there and otherwise nothing supplies it and
`x86_engine_tier` stands the tier down. A first-time setup is therefore still the copy block in the
skill's `setup.md`; everything after it is automatic. `cargo build` produces no worker at all — the i686 build is a second
target triple the host build never runs, and it lands in `target\i686-pc-windows-msvc\debug\`
rather than in `x86\` — and a build script cannot do it either, because cargo holds one lock over
the whole `target` directory and a nested cargo would wait on the lock its own outer build holds.
By the time a *test binary* runs that lock is released (measured: a concurrent
`cargo build --target i686-pc-windows-msvc` finishes in 0.11s), which is what makes this the first
point it is possible. It compares `ProductVersion` rather than `FileVersion`, the latter being the
bare release on every build, and rebuilds on a mismatch — which is what keeps a commit or a rebase
from leaving a stale worker behind, since `build.rs` watches the branch ref and re-stamps the
supervisor alone. The engine is mirrored from `target\release\x86`, where
the skill's `setup.md` has the payload put; on an x64 host the four DLLs in `SysWOW64` were measured to be enough
for this tier, which loads SOS but resolves no PDB. Both halves are checked before the worker is
spawned, because an image whose engine is missing fails in the *loader*, before any of this
server's code runs.

**The gate is the engine, and the worker is an assertion** — a split worth knowing before changing
either. A host with no 32-bit `dbgeng.dll` has no 32-bit debugger and stands the tier down. A host
with the engine but no 32-bit `windbg-mcp.exe` beside it is a *half-populated* directory, which
`setup.md` warns fails quietly, so it is left to fail loudly on the `limitation` assertion instead.
Gating on the worker would also mean a second copy of `engine::x86_worker_image`'s rule — which has
a fallback in it for a renamed running image — in a file that cannot call it.

Two assertions per test — three on the live one, which also checks its fixture is **still running**
after `end_session` (`FOLLOWUPS.md` item 51). That is duplication of the tier above only in
appearance: the 32-bit worker is a *second image*, and nothing else in the suite would notice if
that one alone went back to taking its target with it. The second of the two is the one that took a
wrong answer to find:

- **No `limitation` on the summary.** The fallback is deliberately loud — a host with no 32-bit
  worker still opens the target, on the x64 build, because native analysis of it works and always
  has, and says in the result that SOS is unreachable. So a run on such a host fails here rather
  than passing quietly, which is the whole point of asserting on it. It is also the only place the
  *fallback* is exercised end to end, since the supervisor's choice of image is otherwise a unit
  test (`engine::tests`). Read it off `summary.limitation`: the opener's payload is an
  `OpenedSession` and the field is on the `TargetSummary` inside it, so indexing the top level
  produced JSON null whatever the session reported and the assertion passed unconditionally.
- **`!sos.threads`, module-qualified.** A bare `!threads` resolves to `ext.dll`'s own native thread
  table, which an open has already loaded and which answers on *any* engine — the first version of
  this test "failed" by printing a perfectly good one. Same trap as `!analyze` versus
  `!ext.analyze -v` elsewhere in this document.

W7 extends both x86 tests beyond that routing proof. The dump drives `managed_triage`, filters
`managed_heap` to the fixture's rooted type, passes a returned address to `managed_object`, and
requires object fields plus root evidence. The live test calls `managed_triage` and asserts the
reported `worker_arch` is x86. These use the same C# source as the current-.NET tier, so provider
differences are measured against one workload rather than two hand-written expectations.

**A source edit invalidates the 32-bit worker, and the failure names the target rather than the
build.** `WorkerMessage::Ready` carries the build identity and the supervisor refuses a mismatch,
so an `x86\windbg-mcp.exe` from before your last edit is turned away and the session falls back to
this build — reported as the `limitation` above, which reads as "this host has no 32-bit worker".
That is what `ensure_x86_worker` exists to delete, and it is why it compares stamps rather than
checking the file is there: every edit moves the identity, `cargo fmt` included, and on a dirty tree
it carries a digest over the uncommitted diff of `build.rs`'s `INPUTS`. A commit moves it too, by
taking that diff to empty — and a rebase moves every commit on the branch at once.

**A build that succeeded is not a build that happened, which is why the placed file is read back.**
Running `cargo build --target i686-pc-windows-msvc` in the same breath as a `git checkout` or
`git reset --hard` has been seen answering `Finished in 0.09s` against files git had just
rewritten — Cargo's freshness is mtime-based, and a source and a target stamped within the same
second are not ordered. Copying that artifact and reporting success would hand back the misleading
failure above, so `ensure_x86_worker` re-reads the worker's `ProductVersion` after placing it,
deletes a stale artifact to deny cargo the reuse, and asks once more; a second failure reports
itself as a stale build rather than as a missing worker.

## The current-.NET x64 managed workflow tier

This is opt-in because the repository does not install an SDK or SOS. Point it at an **x64**
`dotnet.exe` and a compatible provider, then run the one exact test:

```pwsh
$env:WINDBG_MCP_MANAGED_DOTNET = "C:\dotnet-x64\dotnet.exe"
$env:WINDBG_MCP_SOS_PATH = "$env:USERPROFILE\.dotnet\sos\sos.dll"
$env:CARGO_PROFILE_DEV_DEBUG = "0"       # avoids emulated-x64 PDB linker limits on ARM64 hosts
$env:CARGO_PROFILE_TEST_DEBUG = "0"
cargo test --target x86_64-pc-windows-msvc --test mcp_smoke `
  a_current_dotnet_x64_dump_answers_managed_triage_and_marks_missing_heap_pages -- --nocapture
```

The harness builds `tests/fixtures/managed/ManagedFixture.csproj`, creates a full dump and a small
dump, and drives the public opt-in tools rather than raw extension commands. On the full dump it
requires runtime and provider provenance, the caught exception, managed and mixed stacks, managed
modules, a filtered heap object, object fields and a GC root. On the small dump it requires
`managed_heap.analysis_status: unavailable` with a missing-page explanation; an empty successful
census fails the test.

The accepted fixture set was also captured raw under `tests/fixtures/managed/captures`: .NET
10.0.15 x64 full/small and .NET Framework 4.8.9032 x86. Unit parser tests consume those captures,
while this tier proves that provider discovery, worker routing and the MCP schemas still compose on
a current runtime. On an x64 host the explicit cargo target is redundant; on an ARM64 host it is
what makes both the server worker and the SDK fixture use x64, and thus tests the promised route
rather than ARM64 SOS by accident.

## Manual checklist

Not automated: no runner has a kernel target, a TTD-capable engine, or elevation. Run these by hand
before a release, or when a change touches the relevant path. Drivers live in
[`examples/`](../examples/README.md) and need `cargo build --release` first. The TTD entry is the
one that shrank — most of it is now [a tier](#the-ttd-tier), and what stays here is what that tier
does not reach.

- **Live user-mode** — `examples/test_usermode.ps1`: launch `cmd.exe` under the debugger, break in,
  read registers/modules, set a breakpoint.
- **Typed user Segment Heap** — from a sibling `dbgscope` checkout, run
  `cargo run --example user_heap_smoke`. The helper launches a child of the host's architecture
  (x64 or ARM64) that retains known LFH/VS/backend/large allocations and records its own
  `HeapWalk` of the heap it created, reloads the exact `ntdll` PDB, and checks that the heap the
  child created is among the listed roots. It is listed only because roots come from `ntdll`'s
  heap list: on current Windows the PEB names the process heap alone (`FOLLOWUPS.md` item 79).
  It then verifies each pointer and
  backend, and that the created heap's allocated chunks are exactly the blocks `HeapWalk` called
  busy, writes a temporary `/ma` full-memory dump, reopens it, and repeats the checks. Set
  `WIN_KEXP_USER_HEAP_SYMBOLS` (or `_NT_SYMBOL_PATH`) when the default Microsoft symbol-store path
  is not appropriate. Missing private types are a failed prerequisite; export symbols must not be
  accepted as a layout. The dump is written to the operating system temporary directory as
  `dbgscope-user-heap-<pid>.dmp`, outside either checkout. The helper removes it after a successful
  run; after a failed run, delete that file from the temporary directory manually and never add it
  to version control.
- **Ctrl+C teardown** — `examples/ctrl_c_teardown.ps1`: a console Ctrl+C must leave a worker time
  to release its target, not kill it where it stands. Unattended, and it needs no target beyond the
  sample dump — but it is here rather than in `cargo test` because Ctrl+C cannot be aimed: the
  script runs the whole scenario in a console of its own, since an event sent to the test runner's
  console would take the runner with it. Self-checking (`PASS`/`FAIL`, exit 0/1/2); what it reads
  is whether the worker logged the release before exiting, because the worker process is gone
  either way. Run it when anything touches worker spawning or the EOF teardown.
- **Failure paths** — `examples/verify_fixes.ps1`: execution control with no debuggee returns a
  clean "No active debuggee" error, and a failed kernel attach is a clean error rather than a panic.
- **Live kernel (KDNET)** — the [live-kernel tier](#the-live-kernel-tier) covers the session
  lifecycle (attach, coexist, detach). For execution control on a real target, additionally run
  `examples/drive_kernel_test.ps1 -Connection "net:port=<n>,key=<w.x.y.z>"`: attach,
  `bp nt!NtCreateFile`, `go` to it, resume, detach. See the KDNET gotchas in `.claude/skills/live-kernel/SKILL.md` before
  diagnosing a hang.
- **TTD** — recording, the typed queries, the console and origin walks, and a bounded replay are
  the [TTD tier](#the-ttd-tier) now,
  which is where to start; it needs a WinDbg engine payload next to the binary to replay what it
  records (System32's rejects a `.run` with `0x80070057`, and the tier stands that half down rather
  than failing). What is left by hand is what the tier does not reach: **reverse stepping**
  (`step_back`, `step_over_back`) on a trace — `reverse_go` and `goto_position` are driven by the
  bound test, but only far enough to show the session still moves — and `ttd_calls` against
  **system symbols from a symbol server**, which the tier avoids deliberately (it uses an export
  and the fixture's own PDB), so that it does not stand down on a host with no symbol server. The worked example is
  [`docs/flareauthenticator-ttd-walkthrough.md`](flareauthenticator-ttd-walkthrough.md). **Read a
  row, do not count them**: issue #231 was two of these tools rendering the right number of rows
  with nothing in any of them, which a count cannot tell from a query that matched.
- **Driver IOCTL sweep** — `examples/sweep_ioctls.ps1` plus the target-side
  `examples/send_ioctls_target.ps1`; needs a benign test driver on a KDNET target.

## Binary Ninja bridge

The debugger tier includes `bridge_location_and_memory_share_the_module_coordinate`:
its instruction pointer is mapped to a PE identity and RVA, memory is read through that
coordinate, and a mismatched timestamp is refused before installing a breakpoint.
`current_location` is also measured by the result-budget test. Protocol-tier coverage checks
both new structured-result paths and the updated inspect-group membership and goldens.
See [bridge validation](binja-windbg-mcp-validation.md) for automated results and the
separate Binary Ninja UI/real-driver acceptance gates.
