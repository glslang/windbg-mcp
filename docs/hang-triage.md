# Hang and deadlock triage

`hang_triage` takes one bounded, all-thread snapshot without asking a client to select and restore
every thread itself. It combines five independent sources: process inventory, thread inventory,
stacks, target-recorded cumulative CPU accounting, and Windows wait ownership where that host join
is safe.

## Live process workflow

Open or launch the process and keep its `session_id`. A newly launched process is stopped at its
initial breakpoint, so let it reach the suspected hang without blocking the MCP call:

```json
{ "name": "continue_async", "arguments": {
  "session_id": "<session>", "max_run_ms": 300000
} }
```

After the hang is reproducible, stop that exact execution and collect its stop:

```json
{ "name": "break_in", "arguments": {
  "session_id": "<session>", "execution": "<execution>"
} }
```

```json
{ "name": "wait_for_stop", "arguments": {
  "session_id": "<session>", "execution": "<execution>", "timeout_ms": 30000
} }
```

Then take the survey:

```json
{ "name": "hang_triage", "arguments": {
  "session_id": "<session>",
  "process_limit": 32,
  "thread_limit": 64,
  "frames": 16
} }
```

The defaults are the values above. Maximums are 256 process rows, 256 threads and 128 frames per
thread. On a multi-process user debugger session, `process` accepts exactly one explicit id
namespace — `{ "engine_id": N }` or `{ "system_id": N }`. Omit it for the selected process.

## Read the sections before the verdict

Each section has its own `status`: `ok`, `partial`, `unavailable`, `error`, or `not_started`.
These are deliberately independent. A wait provider failure does not erase the stacks, and one
unreadable stack does not turn the other thread rows into an error.

- `processes` and `threads` carry totals and truncation. The selected process is retained even if
  its row falls beyond `process_limit`.
- `stacks.stacks[]` identifies every stack by engine id and system id. Each stack owns its error
  and `frames_truncated` flag.
- `cpu.signal` is `cumulative_thread_time_100ns`. `kernel_time_100ns + user_time_100ns` is the
  row's lifetime total, not a sampled percentage. A single survey can rank known fixtures, but a
  rate requires two surveys over a known interval.
- `waits.chains[]` preserves WCT's typed thread and object nodes. `edges[]` are concrete
  waiter→object→owner relationships. `cycles[]` repeat the first thread at the end to show closure.
- `restoration.status` must be `confirmed` before assuming the debugger's original process,
  thread and frame selection survived the survey.

`waits.deadlock_detected: true` is intentionally strict: Windows WCT must report a cycle and the
returned owner edges must close it. A blocked thread, similar stacks, an unsupported wait, an
incomplete owner, or a truncated chain never becomes a deadlock verdict. Conversely,
`deadlock_detected: false` means no concrete cycle was available in this source and coverage; it
does not prove that the process is deadlock-free.

The measured ARM64 acceptance uses two threads that each own one mutex and wait for the other. It
returns two owner edges and one closed cycle. A separate CPU-spin mode has the highest cumulative
CPU row and no cycle, while a sleeping mode has no cycle and no sampled “hot” claim.

## Dumps, traces, remote targets, and kernels

Thread ids in a recorded or remote target can name unrelated live threads on the debugger host.
`hang_triage` therefore never passes them to host WCT:

- a user dump or trace can still return process/thread rows, stacks, and whatever cumulative
  timing the recording preserved, while `waits.status` is `unavailable`;
- a kernel target returns bounded processor rows and stacks; its process section and wait section
  are `unavailable` in v1;
- a remote user process likewise declines the host wait join.

Kernel resources, queued spin locks, WDF locks, Driver Verifier deadlock evidence, and a stable
critical-section adapter are W3 v2 work. WCT itself requires `SeDebugPrivilege` to inspect the
separate local debuggee process. The per-session engine worker enables it when its token holds it;
if it does not, the wait section reports `error` while the debugger-derived sections remain useful.
All selected threads share one five-second asynchronous WCT budget. A slow query is cancelled and
reported in that section rather than pinning the engine worker in WCT's uncancellable synchronous
mode.

When finished, call `end_session`. A launched process is terminated with its session; an attached
process is detached and left running under the ordinary session teardown contract.
