# Stack-lineage analysis

`stack_lineage` is a read-only stopped-snapshot consistency check for active
stack manipulation such as Stack Moonwalk derivatives. It correlates five
independent observations:

- the process's user-mode CET shadow-stack policy;
- the selected thread's ordinary and shadow return sequences;
- typed x64 unwind-region coverage;
- bounded instruction decoding immediately before each return address;
- the selected thread's Win32 start function and any current frame inside it.

It does not identify a named technique and does not prove historical
provenance. A coherent synthetic chain can pass the observations available in
one snapshot.

## V1 support boundary

V1 accepts either a **stopped, live, local x64 user process** opened with
`launch`/`attach_process`, or an x64 user crash dump opened with `open_dump`.
On a live process it inspects the selected current thread or an operating-system
TID named by the caller. On a dump, `context` chooses the debugger's current
thread or the typed stored-exception context. Kernel targets, bare PE image
targets, TTD replays, x86/WoW64 and ARM64 are refused by name.

A named live/dump thread is selected through dbgscope's typed OS-TID guard. A
stored exception is selected through its distinct typed event guard because the
event carries DbgEng process-relative engine ids, not host ids. Both restore the
original process, thread and scope; the call does not move execution or leave
debugger selection changed.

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

TTD is still gated. Support requires a captured positive and negative replay
fixture, measured SSP/shadow preservation, and a typed bounded `ThreadCreate`
route that does not silently travel away from the caller-selected position.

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
snapshots differ. Cases are `normal`, `tail`, `seh`, `threadpool`, and `fiber`.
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
