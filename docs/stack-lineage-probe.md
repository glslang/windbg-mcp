# Stack-lineage M0 capability probe

This probe gathers the measurements required by M0 in
[`stack-lineage-plan.md`](stack-lineage-plan.md). It is a private foreground role, not an MCP tool,
and it emits observations rather than anomaly verdicts. The disposable fixture is the only target
in its process; `DebugEngine` construction remains in `worker.rs`, and every engine call stays on
the foreground thread that created it.

Build the server and the x64 CET-compatible fixture, then run all five control cases:

```powershell
cargo build
./tools/build_stack_lineage_fixture.ps1
./tools/run_stack_lineage_probe.ps1 -FullDump
```

The runner writes `normal.json`, `tail.json`, `seh.json`, `threadpool.json`, and `fiber.json` under
`target/stack-lineage-observations/`. Each `windbg-mcp.stack-lineage-probe.v1` record contains:

- the real Windows build and CPUID CET shadow-stack bit;
- target kind, machine, process/thread ids, and user-shadow-stack process policy;
- DbgEng's register inventory and typed SSP-name attempts;
- raw instruction, return, frame, and stack offsets;
- individually read shadow-stack entries and exact-value frame correlations;
- DbgEng scope availability plus a typed host `GetThreadContext`/XSTATE cross-check;
- for the normal case with `-FullDump`, preservation of typed SSP and shadow memory after reopen;
- raw `version` and `dps @ssp` output as diagnostic oracles only.

Pinned dbgscope's typed `scope()` confirms that `GetScope` returned a context, but intentionally
keeps that context opaque. Its x64 size ladder first offers the 1,232-byte base `CONTEXT`, which the
engine accepts, so that route cannot establish whether extended state followed it. The probe
therefore uses the stopped system thread only as an independent M0 oracle: `InitializeContext`,
`GetThreadContext`, `GetXStateFeaturesMask`, and `LocateXStateFeature(XSTATE_CET_U)` provide a typed
extended buffer without parsing debugger text. Production acquisition remains DbgEng's typed
`integer_register("ssp")`.

## First measurement (2026-11-06)

The five controls ran on Windows `10.0.26300`, on a CPU reporting
`CPUID.(EAX=7,ECX=0):ECX[7] = 1`, with DbgEng `10.0.29661.1004`. The fixture policy reported flags
`0x105`, including `EnableUserShadowStack`. DbgEng enumerated 476 registers, including `ssp` and
`cetumsr`; `integer_register("ssp")` returned an aligned address and `cetumsr` read as `1`.
The independent extended context was 1,663 bytes, carried feature mask `0x803`, and located a
16-byte CET_U record whose `Ia32CetUMsr` was `1` and whose `Ia32Pl3SspMsr` exactly equalled the
typed DbgEng `ssp` value.

At each stable stop, shadow entry zero matched raw frame zero's `return_offset`, with subsequent
entries matching subsequent non-terminal frame returns one-for-one:

| Case | Frames | Readable shadow entries | Matched non-terminal returns | Observed control shape |
|---|---:|---:|---:|---|
| normal | 7 | 6 | 6 | nested calls |
| tail | 4 | 3 | 3 | optimized tail frames absent |
| SEH | 5 | 4 | 4 | stop in the handler continuation |
| thread pool | 6 | 5 | 5 | callback and worker dispatch frames |
| fiber | 4 | 3 | 3 | switched fiber stack |

The next address after each readable sequence crossed into an unreadable shadow-stack page. Both
typed reads and the `dps @ssp` oracle agreed on the readable prefix. This establishes a provisional
live-current-thread alignment rule for these controls; it does not establish a general
transition/token rule.

The normal control was also written with `.dump /ma` and reopened in the same foreground process
after the live session ended. On this capture, DbgEng returned the identical typed SSP, all six
readable shadow entries were byte-for-byte identical, and the raw frames retained the same
one-to-one alignment. The stored-event context was exactly the 1,232-byte base `CONTEXT`: its
`ContextFlags` included `CONTEXT_XSTATE`, but no extended bytes followed it. Consequently the dump
capability comes from DbgEng's typed `ssp` plus captured shadow pages, not from assuming an XSTATE
payload is appended to `ThreadContext`.

These scoped observations satisfy M0's exit gate for the live-current-thread support profile and
this full-user-dump producer. They do not generalise to other dump writers, Windows builds, TTD, or
kernel targets; those remain separate capability profiles.
