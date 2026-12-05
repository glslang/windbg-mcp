# Stack-lineage analysis

`stack_lineage` is a read-only consistency check over one stopped snapshot of a
thread's stack. It correlates five independent observations and reports where
they contradict one another:

- the process's user-mode CET shadow-stack policy;
- the selected thread's ordinary and shadow return sequences;
- typed x64 unwind-region coverage;
- bounded instruction decoding immediately before each return address;
- the selected thread's Win32 start function and any current frame inside it.

The two directions are not symmetric. A contradiction among these observations
is evidence that the ordinary return sequence does not describe how control
actually arrived. Agreement is not evidence that it does: where the shadow
sequence is unavailable — no policy, no SSP, or unreadable shadow pages — a
synthetic chain assembled from unwind-coherent frames can satisfy every
remaining observation, and V1 reports it clean.

Techniques in the Stack Moonwalk family are the motivating case for the check,
not what it decides. It does not identify a named technique and does not prove
historical provenance.

## Measured genuine-family result

The release evidence includes an operator capture of unmodified SilentMoonwalk
source at commit `c9ad49f9d0a0e84c6345a991b82e011b03f6f8a6`, using its
default multi-frame desynchronised stack and stopping at
`USER32!MessageBoxA`. Upstream `SPOOFER` state, the original return slot, the
ordinary stack region, and the system-only backtrace establish the active
construction independently of `stack_lineage`; the real `SilentMoonwalk`
caller is absent from the ordinary walk.

| Image/phase | Measured public result | Independent continuation result |
|---|---|---|
| CET off, active construction | `inconclusive`: unwind 7/7; shadow `not_applicable`; call sites unresolved 6/6; origin unavailable | returned through the first chain and reached `MessageBoxA` on a second construction |
| CET on, before return | `anomalous`: unwind 7/7; shadow compared 6/6, with two matches and four contradictions; call sites and origin unavailable | not yet resumed |
| CET on, resumed | the pre-resume detector result remains the row above | Windows raised `0xc0000409`, subcode `0x39` `FAST_FAIL_CONTROL_INVALID_RETURN_ADDRESS`, at the first mismatched return |

This demonstrates detection of the contradiction left by an active published
Moonwalk construction when CET state is available. It does **not** make the
result a spoof classifier: another control-flow attack, including a ROP chain,
can create the same ordinary/shadow contradiction, and CET may prevent either
one when the mismatched return executes. With CET off, this unwind-coherent
construction is a measured V1 blind spot rather than a clean bill of health.

The path-scrubbed captures are
[`stack-lineage-moonwalk-cet-off-20261205.json`](samples/stack-lineage-moonwalk-cet-off-20261205.json)
and
[`stack-lineage-moonwalk-cet-on-20261205.json`](samples/stack-lineage-moonwalk-cet-on-20261205.json).
Their executable hashes, exact server/DbgEng/OS identities, capture procedure,
and frozen assertions are documented in [the smoke-test runbook](smoke-test.md).

## V1 support boundary

V1 accepts either a **stopped, live, local x64 user process** opened with
`launch`/`attach_process`, or an x64 user crash dump opened with `open_dump`.
On a live process it inspects the selected current thread or an operating-system
TID named by the caller. On a dump, `context` chooses the debugger's current
thread or the typed stored-exception context. Kernel targets, bare PE image
targets, TTD replays, x86/WoW64 and ARM64 are refused by name.

A named live/dump thread is resolved through dbgscope's typed `(engine id,
system tid)` inventory and selected under its debugger-context guard. A stored
exception supplies its DbgEng process-relative engine ids directly under the
same guard; those ids are never treated as host ids. Both paths restore the
original process, thread and scope; the call does not move execution or leave
debugger selection changed.

Support is capability-gated, not an OS or DbgEng version allowlist. The
measured qualification host was x64 Windows `10.0.26300` with DbgEng
`10.0.29661.1004`, a CPU advertising CET shadow stacks, and a target whose
mitigation policy enabled them. Another build is accepted when it supplies the
same typed x64 context, `ssp` register and readable target pages; missing facts
remain `unavailable` or `error` rather than being inferred from a version.

| Target profile | Evidence V1 can collect | Why another profile is refused or limited |
|---|---|---|
| stopped local x64 process | live CET policy, typed SSP/shadow pages, x64 unwind/call-site evidence, best-effort thread origin | supported current or named OS thread |
| x64 user dump | typed current or stored-exception walk, SSP/shadow pages where captured, x64 unwind/call-site evidence | host policy and thread origin cannot be safely recovered from recorded ids, so a clean aggregate is not earned |
| TTD replay | none claimed by V1 | needs positive/negative SSP-preservation fixtures and bounded typed `ThreadCreate` navigation with position restoration |
| x86/WoW64 | none claimed by V1 | needs its own calling convention, unwind/no-entry rules, shadow mapping and decoder profile |
| ARM64/ARM64EC/ARM64X | none claimed by V1 | needs architecture-specific unwind and return-protection evidence; x64 CET_U rules do not apply |
| kernel target or dump | none claimed by V1 | supervisor CET state and kernel transitions need a separate evidence and false-positive profile |
| remote live process | none claimed by V1 | local policy and thread-origin APIs cannot identify a process hosted elsewhere |

Arguments:

```json
{
  "session_id": "session returned by launch/attach_process",
  "frames": 32,
  "thread_system_id": 1234,
  "context": "current"
}
```

`frames` defaults to 32 and is capped at 256. As with `backtrace`, the worker
walks one extra frame so `frames_truncated` distinguishes an exact-length stack
from one cut off by the cap. Omit `thread_system_id` to inspect the already
selected thread. The value is an OS TID, not DbgEng's process-relative engine
id; named-thread results report both under distinct fields. `context` defaults
to `current`. `stored_exception` is dump-only and cannot be combined with
`thread_system_id`, because the stored event defines its process and thread.

### Dump evidence

Dump collection reads the typed `ssp` register and shadow pages directly from
the selected context. It never infers availability from the CONTEXT byte count,
the dump kind, or the OS version. Consequently an absent `ssp` is reported as
`shadow.status: unavailable`, while a present SSP whose pages were not captured
retains its address and reports the individual `read_gaps`.

For `stored_exception`, DbgEng walks the opaque stored context without adopting
it as the current typed register bank. The tool therefore compares that walk
with a fresh bounded walk of the event-selected thread before reading `ssp`.
Only exact raw-frame agreement binds the typed SSP to the stored stack; a
difference makes shadow evidence unavailable rather than contradictory.

The live process mitigation policy is not part of this dump profile, and a
recorded PID/TID may have been reused by the host. The tool therefore never
passes dump ids to `GetProcessMitigationPolicy` or
`NtQueryInformationThread`; `cet_policy` and `origin` are explicitly
`unavailable`. That makes an otherwise coherent dump `inconclusive`, never a
clean `no_anomaly_observed`. An actual completed shadow contradiction still
wins and makes the aggregate `anomalous`.

TTD is still gated. TTD `1.11.584.0` refused the measured fixture whenever
shadow stacks were enabled, so its non-CET traces cannot establish SSP/shadow
preservation. Support still requires positive and negative replay fixtures on a
capable recorder/replay combination, plus typed bounded memory-access and
`ThreadCreate` routes that restore the caller-selected position. A separate
non-CET experiment correctly distinguished one planted return-slot write from
25 call-written control slots, but that temporal result is not snapshot-profile
qualification.

## Reading the result

The aggregate `assessment` is one of:

- `anomalous`: at least one completed high-confidence check found a
  contradiction;
- `no_anomaly_observed`: every signal required by the V1 profile passed;
- `inconclusive`: one or more required signals were unavailable, not
  applicable, or failed.

Each signal separately reports `pass`, `anomaly`, `unavailable`,
`not_applicable`, or `error`, with explicit coverage. Missing pages,
truncation, indirect calls, overlapping x86 decodes, possible tail/thunk
transfers and absent unwind entries never become a pass.

Use the aggregate as a next-action selector:

- `anomalous`: preserve the exact stopped state or dump, then inspect each
  signal and frame marked `anomaly`; `ordinary_only`, `shadow_only`, and the
  per-frame reasons identify the contradictory return addresses;
- `no_anomaly_observed`: every required V1 signal completed and passed for this
  snapshot only; sample again while the suspected manipulation is active, and
  do not treat coherence as authentication of earlier history;
- `inconclusive`: inspect every required signal that is not `pass` and its
  reason; recapture omitted pages/state, raise `frames` if
  `frames_truncated` is true, or use a supported stopped live x64 context.

At signal level, `unavailable` asks for missing target state or a supported
profile, `not_applicable` says that signal cannot decide this target, and
`error` asks the caller to address the reported collection failure before
retrying. A completed `anomaly` is not weakened by any of those secondary
gaps.

These abridged examples show the three aggregate readings. The first is the
measured synthetic arm:

```json
{
  "assessment": "anomalous",
  "shadow": {
    "status": "anomaly",
    "evidence": {
      "coverage": { "eligible": 5, "matched": 4, "mismatched": 1 },
      "ordinary_only": [{ "frame_index": 1, "address": "0x..." }],
      "shadow_only": [{ "shadow_index": 1, "address": "0x..." }]
    }
  }
}
```

A fully covered live profile can produce a clean snapshot result. This is an
illustrative contract shape, not a provenance claim and not the measured
control result below:

```json
{
  "assessment": "no_anomaly_observed",
  "cet_policy": { "status": "pass" },
  "shadow": { "status": "pass" },
  "unwind": { "status": "pass" },
  "call_sites": { "status": "pass" }
}
```

An otherwise coherent dump remains explicitly incomplete because live-only
facts are absent:

```json
{
  "assessment": "inconclusive",
  "cet_policy": { "status": "unavailable" },
  "shadow": { "status": "pass" },
  "unwind": { "status": "pass" },
  "origin": { "status": "unavailable" }
}
```

A direct call outside the visible inner frame is not by itself anomalous:
optimized tail calls legitimately produce that shape. V1 records it as
unresolved until a future bounded control-flow check can exclude a tail or
thunk path. Shadow-stack contradictions do not depend on that weaker signal.

`origin` is best-effort evidence from the typed Win32 thread start address. It
includes the resolved symbol and half-open function range when available, plus
the current frame indices inside that range. A match is weak corroboration. No
match is `unavailable`, never `anomaly`, because a legitimate start routine may
already have returned or tail-transferred. Origin is not required for the V1
aggregate and never authenticates the intervening frames.

## Reproducing the live controls

Build the fixture and run one case through the public MCP tool:

```powershell
$build = .\tools\build_stack_lineage_fixture.ps1 | ConvertFrom-Json
.\tools\run_stack_lineage_tool.ps1 -Fixture $build.output -Case normal
.\tools\run_stack_lineage_tool.ps1 -Fixture $build.output -Case threadpool -SelectOtherThread
.\tools\run_stack_lineage_tool.ps1 -Fixture $build.output -Case synthetic
.\tools\run_stack_lineage_tool.ps1 -Dump .\target\stack-lineage-observations\normal-full.dmp -Context current
.\tools\run_stack_lineage_tool.ps1 -Dump .\target\stack-lineage-observations\normal-full.dmp -Context stored_exception
```

The runner launches an MCP server, stops at the fixture's stable break, calls
`backtrace`, `stack_lineage`, then `backtrace` again, and fails if the two stack
snapshots differ. Cases are `normal`, `tail`, `seh`, `threadpool`, `fiber`, and
`synthetic`.
`-ThreadSystemId` selects an explicit OS TID. `-SelectOtherThread` discovers a
non-current fixture thread, verifies both reported id namespaces, and uses the
same before/after check to prove the original selection was restored.
`-Dump` switches the opener to `open_dump`; `-Context` chooses `current` or
`stored_exception` while preserving the same before/after check.

The `synthetic` arm changes one ordinary return to another valid call return in
the same typed unwind region, leaves CET's shadow entry untouched, and stops
before executing `RET`. The runner requires `assessment: anomalous`, a shadow
`anomaly`, and non-zero mismatch coverage, then ends the process at that stop.
It also rejects an anomalous result from any of the five normal controls.
This timing is part of the test contract: inspecting before the replacement or
after restoration cannot reveal an ephemeral synthetic stack.

On the measured 2026-11-07 host all five public-tool controls reproduced M0's
exact shadow alignment: 6/6, 3/3, 4/4, 5/5, and 3/3 respectively. All returned
`inconclusive`, not `anomalous`: legitimate leaf/no-entry unwind cases and
tail/thunk call-site shapes remained explicitly unresolved.

The thread-pool control also retained its start function,
`ntdll!TppWorkerThread`, at frame 3 and therefore produced a weak origin
`pass`. The main, tail, SEH and fiber snapshots had already left
`mainCRTStartup`, so their origin signal was `unavailable` rather than
anomalous. The before/after backtraces remained identical in every case.

The named-thread thread-pool run selected the stopped process's non-current main
thread. Its ordinary and shadow returns matched 7/7, the response carried both
the requested OS TID and DbgEng engine id, and the original current-thread
backtrace was unchanged after collection.

The measured full `/ma` dump retained typed SSP and all six shadow returns in
both `current` and `stored_exception`; each matched 6/6 and returned
`inconclusive` because dump policy/origin evidence is deliberately unavailable.
The checked-in small user-fault dump is the negative fixture: the debugger-tier
smoke test exercises both contexts, requires missing/partial evidence not to
become an anomaly, and proves the current backtrace is identical afterwards.

On the measured adversarial arm, four of five eligible returns matched. The
forged ordinary return appeared under `ordinary_only`, its original CET entry
under `shadow_only`, and the aggregate was `anomalous`; call-site and origin
gaps did not suppress that completed contradiction. Run the complete opt-in
matrix with `WINDBG_MCP_STACK_LINEAGE_FIXTURE=1` as documented in
[smoke-test.md](smoke-test.md).

The lower-level capability measurements and full-dump preservation result are
in [stack-lineage-probe.md](stack-lineage-probe.md).
