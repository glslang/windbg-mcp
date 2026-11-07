# Stack-lineage analysis

`stack_lineage` is a read-only stopped-snapshot consistency check for active
stack manipulation such as Stack Moonwalk derivatives. It correlates four
independent observations:

- the process's user-mode CET shadow-stack policy;
- the current thread's ordinary and shadow return sequences;
- typed x64 unwind-region coverage;
- bounded instruction decoding immediately before each return address.

It does not identify a named technique and does not prove historical
provenance. A coherent synthetic chain can pass the observations available in
one snapshot.

## V1 support boundary

V1 accepts only the debugger's already-selected current thread in a **stopped,
live, local x64 user process** opened with `launch` or `attach_process`.
It refuses kernel targets, crash dumps, TTD replays, x86/WoW64 and ARM64 by
name. It does not select another thread, move execution or change debugger
scope.

Arguments:

```json
{
  "session_id": "session returned by launch/attach_process",
  "frames": 32
}
```

`frames` defaults to 32 and is capped at 256. As with `backtrace`, the worker
walks one extra frame so `frames_truncated` distinguishes an exact-length stack
from one cut off by the cap.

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

## Reproducing the live controls

Build the fixture and run one case through the public MCP tool:

```powershell
$build = .\tools\build_stack_lineage_fixture.ps1 | ConvertFrom-Json
.\tools\run_stack_lineage_tool.ps1 -Fixture $build.output -Case normal
```

The runner launches an MCP server, stops at the fixture's stable break, calls
`backtrace`, `stack_lineage`, then `backtrace` again, and fails if the two stack
snapshots differ. Cases are `normal`, `tail`, `seh`, `threadpool`, and `fiber`.

On the measured 2026-11-06 host all five public-tool controls reproduced M0's
exact shadow alignment: 6/6, 3/3, 4/4, 5/5, and 3/3 respectively. All returned
`inconclusive`, not `anomalous`: legitimate leaf/no-entry unwind cases and
tail/thunk call-site shapes remained explicitly unresolved.

The lower-level capability measurements and full-dump preservation result are
in [stack-lineage-probe.md](stack-lineage-probe.md).
