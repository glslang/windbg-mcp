---
name: tiers
description: Run and interpret this repo's test tiers - what `cargo test` covers, which gates are off by default, and how to turn on the dump, bounded, live-kernel, TTD, 32-bit, image-symbol, Secure Kernel capture and live-control gates. Use before claiming a change is covered by a green run, when a tier needs enabling, or when a pass count or SKIPPED line has to be read correctly.
---

# Running the test tiers

**The pass count does not say which tiers ran.** Each gate is inside its test, so the `mcp_smoke`
harness reports the same pass count with the debugger tier off as with it on — that harness's own
result line, since a plain `cargo test` runs the crate's several hundred unit tests beside it and
prints a result line per binary. What differs between the two runs is the runtime (measured on the
ARM64 bench 2026-08-23: **1.6s against 61s** for `cargo test --test mcp_smoke`) and the `SKIPPED`
lines, which only `--nocapture` prints. Read one of those two before believing a run covered a
debugger claim. The count moves whenever a test is added, so read it off a run rather than
quoting one.

**And a gate can be a *directory beside the exe*, which prints no `SKIPPED` line at all.** The
debugger tier's `!analyze` assertions are inside `if analysis["ran"] == true`, and `ran` is false
without `winext\ext.dll` — which `ci.yml` does not copy (it takes `dbghelp.dll` and `symsrv.dll`
and no extension directory), so **every `!analyze` claim in that tier is vacuous on both CI
runners** and a green matrix says nothing about any of them. Restoring the extensions on this
bench on 2026-08-30 immediately failed a fixture that had been passing for want of ever running.
Its premise was wrong in the instructive direction: the two driver crashes were described as
disagreeing about `!analyze`'s attribution because `MessageManager` has no PDB and `HEVD` ships
one. Measured on one engine against both dumps, they do not disagree — what decides it is
`triage\triage.ini` (present: each names its driver; absent: both `Unknown_Module`; no `winext\`:
`ran: false`), and the missing PDB costs the *function*, which is not what the test read. So
`analyze_can_attribute_a_module()` asks the **host** and both branches assert, and
`docs/smoke-test.md` carries the table. Two rules fall out. A fixture whose expected value differs
per fixture is worth a second look when the thing being measured is the *engine* — one fixture
would have been enough to notice. And bundling the engine changes what the tier covers, so re-run
it after a `setup.md` copy rather than assuming a green run transfers.

**The dev exe can be locked too, and the failure is quiet.** A worker left running — a driver
script that died mid-session, a debugger tier killed partway — holds `target\debug\windbg-mcp.exe`,
and `cargo build` then fails at the final replace step with `Access is denied (os error 5)` while
everything before it succeeded. If you are driving the binary by hand rather than through
`cargo test`, the next run **silently executes the old code**, which reads as the change not
working. Kill it **by path, not by name**: the registered release server is the same image, and taking it
down with `/IM` drops every session it holds — which for a live kernel leaves the guest frozen (see
the KDNET notes in `.claude/skills/live-kernel/SKILL.md`).

**Not while a preserved worker may be among them.** An unresolved remote kernel or live Secure
Kernel worker stays alive on purpose and runs this same image, and the filter below cannot tell it
from the rest. Recover that one first, as `docs/sessions.md` says. Then, only the processes under
`target\debug`:

```pwsh
Get-Process windbg-mcp -ErrorAction SilentlyContinue |
  Where-Object { $_.Path -like '*\target\debug\*' } | Stop-Process -Force
```

Then re-read the build output before believing a behavioural result. Note `cargo clippy` and
`cargo test --bins` do *not* refresh that exe: clippy only checks, and the test harness is a
separate binary.


`cargo test` includes `tests/mcp_smoke.rs`, which spawns the **dev** binary (via
`CARGO_BIN_EXE_windbg-mcp`) and drives it over stdio — so it is also clear of the release lock.
After a dependency bump (`rmcp`, `schemars`, `tokio`, `cargo update -p dbgscope`) or an MCP spec
revision, run it and follow [`docs/smoke-test.md`](../../../docs/smoke-test.md).

Two of its tests budget **what this server costs the model driving it** — the tool surface, paid
once per conversation, and each result, paid every call. They are guarded differently, and the
difference matters when you change one:

- **The surface** is goldened, in `tests/golden/tool_budget.json`, re-recorded by the same
  `UPDATE_GOLDEN=1 cargo test --test mcp_smoke` as the shape golden beside it. Read that diff
  rather than rubber-stamping it: it is the only place the price of a reworded description or a
  widened schema shows up, and it reports per tool (`modules: modelVisible 2112 -> 4200`).
- **Results are not goldened** — their sizes move with what symbols a runner resolves, so exact
  bytes would be flaky. They are per-tool ceilings in the `budgets` slice of
  `tool_results_stay_within_their_budget`, with a table printed under `--nocapture`. So a result
  that grows *within* its ceiling produces no diff anywhere; if you need to see the movement, run
  the tier and read the table. Changing a ceiling is an edit to that slice, not a re-record.

`--nocapture` is what makes either print anything: libtest shows a passing test's output nowhere.
[`docs/token-budget.md`](../../../docs/token-budget.md) has the baseline and what it exposed — including
the two client behaviours it settled by measurement: `outputSchema` never reaches the model, and
`structuredContent` *replaces* the text block rather than accompanying it. To include the tier that
opens the sample dump through DbgEng, set the gate first (PowerShell, not `VAR=1 cmd`):

```pwsh
$env:WINDBG_MCP_SMOKE_DUMP = "1"; cargo test --test mcp_smoke
```

That tier also covers the process-per-session behaviour end to end: two sessions coexisting, a
kernel attach parked on a dead port being preserved until explicit PID-confirmed handoff, and
ordinary dump workers not outliving the connection. Unresolved remote kernels intentionally
survive automatic cleanup; synthetic dead-port tests must own and clean up their exact worker
handles, never use broad process-name kills. It opens the **dump matching this host's architecture** — an ARM64 one is
checked in beside the two x64 samples, and each architecture also has a **driver** crash — and the
four assertions that read a *target* rather than
the dump's structure check first that this host can: `nt`'s base has to read, plus a resolved PDB
for the two that walk `nt`'s types. Where it cannot they print `SKIPPED` and pass, so a green tier
on a machine without symbols is not the same claim as a green tier here; read the `SKIPPED` lines
(`--nocapture`) before concluding a change is covered. `docs/smoke-test.md` has the measurements
behind that gate. The driver-attribution test is the one that is **not** paired by architecture: it
is a table run over every checked-in driver crash on every host, because an engine with symbols
reads either dump either way round and pairing would have cost an ARM64 runner the x64 crash it
already read. A third tier is `#[ignore]`d because it runs commands out to a watchdog
deadline (minutes, not seconds) — run it by hand after a dbgscope watchdog change:

```pwsh
$env:WINDBG_MCP_SMOKE_DUMP = "1"
cargo test --test mcp_smoke -- --ignored --nocapture --test-threads=1 bounded
```

A fourth tier drives a **real KDNET target** through a full session lifecycle — attach, work
alongside a second session, detach gracefully — separately checks that a client *disconnect*
releases a live kernel session rather than killing its worker, covers the **pool walk**
(`pool_find_tag`/`pool_census`) and the **module-inventory refresh**, both of which only mean
anything over a live link, and runs a **`debug_batch`
that patches a byte of the running kernel** and has to put it back (through a failing assertion, a
clamped call budget, a disconnect and an `end_session`) — the one claim a crash dump cannot test,
because a byte patched in a dump is patched in a file nobody reads again. It is gated on the
connection string (which nobody can guess) *and* `#[ignore]`d, so a stale variable can never freeze
a VM during an ordinary `cargo test`. Run it last, on its own.

**Before deciding a live-kernel claim cannot be checked, read the profiles.** This host normally has
one configured, and a configured profile *is* a live kernel target, so the tier can be run. The
failure this is here to stop is not asking the user for a key; it is concluding "no kernel target on
this host" without looking, shipping the live claim as unverified, and saying so in a PR. Two lines
settle it:

```pwsh
Get-Content "$env:USERPROFILE\.windbg-mcp\profiles.json" -Raw | ConvertFrom-Json | Get-Member -MemberType NoteProperty | Select-Object Name
Get-ChildItem Env: | Where-Object Name -like 'WINDBG_MCP_PROFILE_*' | Select-Object Name
```

Then set the variable **from the profile, in one step**, so the key never lands in a command line, a
tool argument or this transcript:

```pwsh
$env:WINDBG_MCP_SMOKE_KERNEL = (Get-Content "$env:USERPROFILE\.windbg-mcp\profiles.json" -Raw | ConvertFrom-Json).'ctf-vm'
cargo test --test mcp_smoke -- --ignored --nocapture --test-threads=1 live_kernel
```

The tier takes the *raw* string only because it has to exercise the explicit path — not because it
needs a second copy of the key. Print the profile **name** and the port when reporting what you are
attaching to, never the value; `attach_kernel {}` lists the configured names without disclosing any
of them. Only ask the user for a raw connection when no profile is configured at all.

`--test-threads=1` is not optional: the filter matches **twelve** tests (counted 2027-01-02 by
`grep -E 'fn [a-z0-9_]*live_kernel' tests/mcp_smoke.rs`, which also finds two helpers and is
quicker than trusting this number), and the KD transport is single-owner, so in parallel the second
attach fails and can leave the target halted.

**One of them reads the guest's pool rather than this server, so a red there needs a control.**
`a_live_kernel_pool_walk_is_bounded_and_leaves_its_session_usable` puts at least eight allocated
blocks to `!pool` and compares them with the walk, and how many an anchor's pages hold is a fact
about the target. On 2026-12-05, at 42 days of `ctf-vm` uptime, one anchor held seven, and the run
failed on the *minimum* with nothing unreadable and nothing in disagreement. v0.24.0 failed
identically against that guest, which is what made it the target and not the change. Taking the
next tag's anchor did not help, because none of the next five tags offered an LFH chunk. The oracle
now uses every LFH chunk its candidate tags return as an anchor, asks about each page once, and
still requires half the minimum from stepped pages. If it fails on a minimum, run the last release
against the same guest before blaming the branch.

A fifth tier **records its own target** rather than opening a checked-in one, which is what no other
tier does and why the three TTD defects of 2026-08-25 (#231, #232, #233) all shipped: a `.run` is
tens of MB, none is in the repo, and recording needs `TTD.exe` and elevation.

```pwsh
$env:WINDBG_MCP_SMOKE_TTD = "1"; cargo test --test mcp_smoke -- --nocapture ttd
```

Gated on the variable **alone** — no `#[ignore]` beside it, unlike the two tiers above — because a
stale variable here costs a few tens of MB in `%TEMP%` rather than a wedged VM, and against that the
rule that matters is that a gate nothing sets is a gap that stays open. Two things to know before
editing it. The host's reasons to stand down (no recorder, not elevated, a trace it cannot replay)
are read off the **recorder's own refusal** rather than probed for, because probing would put a
second copy of `ttd::find_ttd`'s search in a file that cannot call it; every *other* failure fails
the test, and that split is what stops the tier passing on a machine where recording is broken. And
its assertions read **which program was recorded**, from the trace's file name — TTD names a trace
after the program it launched — because the defect that survived review was a recording that
succeeded against the *wrong* program.

**What it covers is the host's architecture, and 32-bit x86 on an x64 one.** TTD records no x64 or
x86 program on ARM64 and none for ARM64 on x64, so a green run says nothing about the other bench. The
tests that build their own program, all but the two of a slow symbol download, each have a twin named
`ttd_x86_…`, which builds it for 32 bits.
They need `rustup target add i686-pc-windows-msvc` and print `SKIPPED` without it.

**The transport does not have to be KDNET, and the target does not have to be x64.** The variable is
a DbgEng connection string, passed through untouched, so `com:port=COM1,baud=115200` is as valid as
a `net:` one. Three assertions gate themselves on what the target actually is rather than on the
tier: the KD endpoint being owned by the worker is a UDP claim, the key-redaction claim needs a key
to look for, and the two **pool** tests need an x64 target because the walker decodes x64 pool
descriptors. Each says so when it stands down; none of them passes quietly.

**The 32-bit tier has no variable.** Its gate is a 32-bit `dbgeng.dll` in an `x86` directory beside
the binary under test. `cargo test` builds the 32-bit worker itself and copies the engine from
`target\release\x86` when it is there; with no engine the tier stands down. `docs/smoke-test.md`
(*The 32-bit managed target tier*) has the setup.

## Two gates that are not in `mcp_smoke` at all

`sksym::tests::an_image_resolves_its_own_symbols_with_no_debuggee` is a **unit** test in
`src/sksym.rs`, so it rides `cargo test --bins` rather than the smoke harness — the module is
`pub(crate)` and an integration test cannot reach it. It opens `securekernel.exe` as a DbgEng image
target, loads its PDB and resolves both directions across a rebase (`FOLLOWUPS.md` item 103, gate
S2). The gate **is** the input, so a stale variable cannot point it at a file that is not there:

```pwsh
$env:WINDBG_MCP_SMOKE_SKSYM = "C:\Windows\System32\securekernel.exe"
cargo test --bins sksym -- --nocapture
```

Three things about it. **The engine has to be beside the *test* binary**, not beside
`target\debug\windbg-mcp.exe`, and where the test binary lives depends on the Cargo version.
It was `target\debug\deps\`. Cargo 1.100 writes it under
`target\debug\build\windbg-mcp\<hash>\out\`, and there is no `deps\` at all (measured 2026-12-05).
So read the path off `cargo test --bins --no-run`, which prints it, rather than from this
sentence. Copy the bundle `docs/install.md` lists into that directory: without `msdia140.dll` and
`symsrv.dll` there the PDB does not load and the test fails rather than standing down. **It asserts nothing about the type probes**, deliberately: whether a Microsoft public PDB
carries type records is Microsoft's to change, and pinning today's answer (none) would fail on
exactly the build this gate would most want to hear about — so the probes print and the reader reads
them. And the *other five* tests in that module need no engine at all and cover the arithmetic, so a
green `cargo test` with the gate off is a real claim about the rebase and no claim at all about
DbgEng.

Running `--sk-inspect --symbols` by hand is the end-to-end version and needs a capture as well; it
is the `windbg-mcp.exe` in `target\debug`, where the bundle already is.

`ttd_analysis::recorded::what_is_said_of_a_recording_is_what_it_shows` is the other, and its gate is a
recording. It samples one for about 45 seconds and holds each thing `ttd_origin` says to what the
recording shows:

```pwsh
$env:WINDBG_MCP_SMOKE_TTD_ORIGIN = "C:\traces\app01.run"
cargo test --bins what_is_said_of_a_recording -- --nocapture
```

The engine has to be beside the test binary here too, with its `ttd` directory. Run each of the two
by itself, as shown: both build an engine in the test process, which holds one debuggee.

It is for a change to how a hop is read (`src/ttd_x86.rs`, `register_hop`, `memory_hop`), to `Hunt` or
`Replay`, or to dbgscope's decoder, and takes a recording of each architecture the host can make. The
TTD tier follows a few bytes of one program, and this has found wrong answers in ordinary code that
the tier passed. On ARM64 make one of the recordings of `tests/fixtures/ttd/arm64_accesses.rs`, as
`docs/smoke-test.md` shows. Ordinary programs run few of the stores that have rules of their own, and
six recordings of other programs passed where this one failed.

## The Secure Kernel capture tier

`a_secure_kernel_capture_opens_as_a_session_and_answers_about_its_vtl1` drives the four capture
tools (`open_sk_capture`, `sk_modules`, `sk_read_memory`, `sk_symbol`) against a real checkpoint
(`FOLLOWUPS.md` item 103, gate S3), and its gate is a
**file**:

```pwsh
$env:WINDBG_MCP_SMOKE_SK_CAPTURE = "D:\Hyper-V\Virtual Machines\Snapshots\<id>.vmrs"
$env:WINDBG_MCP_SK_LIVE_POLICY = "C:\private\sk-capture-policy.json"
cargo test --test mcp_smoke a_secure_kernel_capture -- --nocapture
```

**The policy is not optional, and its absence is a panic, not a skip.** The decode loads the SDK's
`vmsavedstatedumpprovider.dll`, and the server loads a provider only from a root the startup
policy admits. So the tier asserts the variable is set before it starts. A capture needs nothing
else from the policy: `{"kit_roots": ["C:\\Program Files (x86)\\Windows Kits\\10"]}` is a whole,
valid one (`skpolicy::Policy::from_file` accepts a capture-only policy). The run on 2026-12-05
that found this had the variable unset and failed the main `mcp_smoke` run on this test alone.

`WINDBG_MCP_SMOKE_SK_IMAGE` overrides the image the decode identifies against, which defaults to
this host's `C:\Windows\System32\securekernel.exe`; give it the guest's build when the two differ,
or nothing in the capture matches and the tier asserts the negative instead of the decode.

**A file rather than a VM name, and that is gate S0's finding rather than a convenience**: a
checkpoint carries the guest's VTL1 and reads the same copied off the Hyper-V host as on it, so this
tier needs the Hyper-V role on no machine — only the `.vmrs` and the SDK's
`vmsavedstatedumpprovider.dll`.

**It asserts the shape of the answer, not the figures in it**, because the capture is the operator's:
a VBS guest's has VTL1 and a VBS-off guest's does not, and both are results. What holds either way is
that the report carries a decode **or** the reason there is none, never neither — and on this bench
both arms have been run, the pinned VBS checkpoint and the VBS-off control. The figures are in
`FOLLOWUPS.md` item 103's S3 section, where they can be compared with gates S1's and S2's for the
same capture.

**The mirror direction needs no capture** and rides the debugger tier instead:
`the_capture_tools_are_refused_on_a_debugger_session` opens the sample dump and asserts the three
capture tools are refused on it. The rule itself is a unit test
(`engine::tests::a_capture_session_accepts_its_own_ops_and_refuses_the_debugger_ones`); those two are
what say it is wired into the funnel every call passes.

## The live Secure Kernel tier

This tier drives a typed live-control session through one worker against an explicitly
disposable VBS VM. It is both `#[ignore]`d and gated by a private JSON file, so ordinary `cargo test`
cannot stop a guest even when an old environment variable remains set:

```pwsh
$env:WINDBG_MCP_SMOKE_SK_LIVE = "C:\private\live-sk-config.json"
cargo test --test mcp_smoke -- --ignored --exact a_live_secure_kernel_session_stops_steps_inspects_resumes_and_closes --nocapture
```

The JSON supplies `profile`, `control_transport`, `live_transport`, `vmwp_pid`, `dispatcher_vnd`,
`vm_id`, `partition_id`, `expected_cr3`, `instruction_address` and `instruction_bytes`; `vp`,
`read_size` and `vtl0_profile` are optional. It must contain the literal guard `"disposable": true`.
Neither that file, the provider commands nor the resulting evidence belongs in the repository.

Run the test alone under the bench's independent heartbeat, crash-record and unchanged-text audit.
It opens the live-control session, arms an exact DR0 stop, waits, compares the retained registers,
reads stopped VTL1 memory, consumes the epoch to step, consumes the next epoch to restore and
continue, and requires teardown to report both release and a running target. A green ordinary test
run makes no live-control claim; this ignored test's `RAN:` output and the independent audit do.

With `vtl0_profile` naming the same guest's NT kernel profile, `vtl0_guest` must give that guest's
expected profile claim, explicitly paired by the operator with the VTL1 VM ID. The tier requires
the attached profile to carry that claim before reading memory. It attaches after the VTL1
release and requires a physical read of the GPA VTL1 just read to fail, beside a successful physical
read of the NT image base's page (`FOLLOWUPS.md` item 124). VTL0's virtual walk is reported, not
asserted. Without that profile the run prints `NOT ASSERTED` about protection.
Each physical answer must name the requested GPA. The tier checks the paired observations, not
boot continuity; protection also requires the independent audit to exclude a guest reboot during
the handoff, since that could invalidate the saved GPA.

