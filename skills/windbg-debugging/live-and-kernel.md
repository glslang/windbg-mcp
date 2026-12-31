# Playbook: live user-mode & kernel debugging

**Goal:** drive a running target (or the kernel) — break in, set breakpoints, step, and
inspect state. Kernel debugging needs **Administrator** (see [setup.md](setup.md)).

## Start a session

Pick one entry point:

- **Launch a new process.** `launch { "command_line": "C:\\path\\app.exe arg1 arg2" }`
  — stops at the initial breakpoint with a live thread context (the binding enables the
  `sxe ibp` initial-breakpoint filter, which a bare host leaves off). Optional
  `working_directory` is passed directly to process creation. Optional `environment` is a
  **complete replacement**, not an overlay: omit it to inherit, pass `{}` for an empty
  environment, or pass the exact name/value map the target should receive. `children` is
  `"ignore"` by default; `"debug"` keeps children in this debugging session after the primary
  exits. None of these values is shell-expanded. There is deliberately no suspended-launch
  option: the measured DbgEng path did not reach its initial stop and was removed rather than
  exposed as a mode that could not open a usable session.
- **Attach to a running process.** `attach_process { "pid": 1234 }` — breaks in. When only the
  executable name is known, use `attach_process { "name": "worker.exe" }`: matching is exact on
  the basename and case-insensitive. No match is refused; more than one match is refused without
  attaching and returns every candidate PID, which can then be passed explicitly. A unique match
  is bound to that process instance through the attach commit, so PID reuse cannot redirect it.
  This remains an invasive debugger attach. Noninvasive attach is a separate
  stop/inspection/teardown contract and is not hidden behind a boolean here.
- **Local kernel.** `attach_kernel_local {}` — breaks in and returns `vertarget`.
- **Remote kernel (KDNET).** `attach_kernel` — connects, breaks in, and returns `vertarget`.
  A connection string carries the target's **debug key**, and a key that arrives as a tool
  argument is in this conversation's transcript for good — copied on through context snapshots
  and summaries. So the order below is not a style preference; step 3 is the one to get right.
  1. **Know the profile name?** `attach_kernel { "profile": "<name>" }`. Done.
  2. **Don't?** Call `attach_kernel {}` with no arguments. The refusal lists the profiles this
     host has, so you never have to guess a name or ask the user for anything. A listed profile
     may also describe itself — `lab-hv (hypervisor, guest "lab")` — which is the only **explicit
     record** that two of these names are two endpoints of one machine. It is not a verification:
     `guest` is unchecked operator input, and nothing this server can ask confirms it, so treat a
     shared `guest` as the configuration's claim and confirm it with the user before anything that
     depends on the two sessions being one machine. What it beats is inferring the pairing from the
     names, which the wiring being machine-specific makes a guess: a pair that looks matched need
     not be.
  3. **No profile covers the target?** **Ask the user to create one** — do not ask for a
     connection string. Ask for the **file**, which is the only route that works mid-session:

     ```jsonc
     // %USERPROFILE%\.windbg-mcp\profiles.json — create it if it isn't there
     { "ctf-vm": "net:port=50000,key=<w.x.y.z>" }
     ```

     The values come from the target's KDNET setup (`bcdedit /dbgsettings` on the target, or
     the `windbgx -k` / `kd -k` command they already use) — you cannot guess them, and must
     never invent a placeholder key. The file is re-read on **every** attach, so the moment
     they say it's saved, go to step 1; nothing needs restarting.

     Do **not** offer `$env:WINDBG_MCP_PROFILE_…` as the fix for right now. The server reads
     its *own* environment, fixed when it started, so a variable set in the user's shell after
     that changes nothing until the server restarts. It is worth mentioning only as the way to
     configure a profile permanently in the MCP client's server definition.
  4. **Only if the user declines** — a one-off target, or they'd rather not configure anything
     — fall back to `attach_kernel { "connection": "net:port=<n>,key=<w.x.y.z>" }`. Say plainly
     that the key will then be in the transcript, so it is their call, not a silent default.

  Passing both, or neither, is refused. So is a connection string put in `profile` by mistake —
  and it is not echoed back. Sessions report their connection with the key masked
  (`net:port=50000,key=<redacted>`), so `session_status` still tells two kernel targets apart.
  A profile's own description travels with the session, in the label and as a `profile` object on
  the open and on each `session_status` row. Its `role` is **checked** against what the attach
  actually found, and a mismatch withdraws the claim rather than keeping it — so a mismatch is the
  configuration's fault and not the target's; say so and trust the attach. `guest` and any note are
  the user's word and are checked by nothing.
  Full configuration details: [setup.md](setup.md).

Each of these opens a session of its own and returns a `session_id` — opening one does not close
another, so you can keep a kernel attach live while you look at a dump. Pass the id on later calls
to route them, and `end_session { "session_id": "<id>" }` when you are done with a target (up to
four at a time).

**Ending a session ends what this server started, and nothing else.** A process you `attach_process`
attached to is detached and left running; one you `launch`ed is terminated with the session; a
kernel target is resumed and detached. So a running service is safe to attach to and look at — but
it is `launch` you want if you mean the process to go away with you, and there is no way to keep a
launched one alive past its session.

Two limits on that. A session that will not let go within its grace is **terminated**, and the
kernel takes its debuggee with it — the same recovery that rescues a parked kernel attach. And a
process added with a raw `execute { "command": ".attach <pid>" }` is not tracked as an attach at
all, so ending the session takes it; `attach_process` is the route that is.

## Capture a dump

`create_dump` writes the currently stopped target to a path on the **Windows debugger host**. It
does not invent an output directory and refuses an existing file unless `overwrite: true` is
explicit:

```json
{
  "session_id": "<session>",
  "path": "C:\\captures\\worker-mini.dmp",
  "content": { "kind": "user_mini" }
}
```

For a richer user minidump, opt into the evidence needed later, for example
`{"kind":"user_mini","private_read_write_memory":true,"handle_data":true,"full_memory_info":true}`;
`{"kind":"user_full"}` captures complete user memory. Kernel targets use `kernel_small`,
`kernel_summary`, or `kernel_full`. The chosen family must match the target.

The answer carries the absolute final path, available file size/timestamps, and DbgEng execution
status before and after the attempt. Check those fields even on an error: DbgEng can leave a
partial file before failing, so failure does not mean the path is absent. A tool-call timeout is
weaker still — the worker may still be writing. Capture is not an execution-control operation;
the normal result reports whether the target remained in the same state.

## Inspect and control

1. **Survey.** `modules {}` (`lm`, 64 rows of it — `filter` for one driver, `limit` for more),
   `threads {}` (`~`), `registers {}`.
2. **Set a breakpoint.** `set_breakpoint { "expression": "kernelbase!CreateFileW" }`
   (symbol, address, or expression). For kernel, e.g. `nt!NtCreateFile`. If the answer has
   `other_symbols`, other functions have that name and the breakpoint is on none of them: to stop in
   one, give its address.
3. **Run to it.** `go {}` — continues and pumps to the next stop. On hit, inspect with
   `backtrace {}`, `registers {}`, `disassemble {}`, `read_memory {...}`.
4. **Step.** `step_over {}` (`p`) / `step_into {}` (`t`) — only valid once stopped with a
   real thread context (after a `go`/breakpoint).
5. **Anything else.** `execute { "command": "..." }` for raw commands (e.g. `!peb`,
   `dt nt!_EPROCESS`), or `dx {...}` for data-model queries.

## Triage a hang

Use `hang_triage` for an all-thread survey instead of looping over `threads`, changing the selected
thread, and trying to restore it by hand. If a live process is still running, use
`continue_async`, reproduce the hang, then `break_in` and `wait_for_stop` before calling it. Keep
the calls sequential and carry both the session id and execution handle.

Start with the defaults:

```json
{ "session_id": "<session>", "process_limit": 32, "thread_limit": 64, "frames": 16 }
```

Read each section's status independently. Stacks and cumulative CPU accounting may be useful when
wait ownership is unavailable. `cpu.signal: cumulative_thread_time_100ns` is lifetime accounting,
not a utilization sample; compare two surveys over a known interval before calling a thread hot.
Treat `waits.deadlock_detected: true` as a positive finding: WCT reported a cycle and its concrete
waiter→object→owner edges close. Treat `false` only as “none found in this coverage.” WCT covers a
subset of Windows waits and, on the measured stopped ARM64 target, mutex ownership remained visible
while critical-section ownership did not.

Host WCT is used only for a live local user process whose PID/TIDs match the selected debuggee.
Dumps, traces, remote processes and kernels report the wait section unavailable rather than joining
their thread numbers to unrelated host threads. Kernel v1 still returns bounded processor stacks;
its process and lock sections are unavailable. See [the full walkthrough](../../docs/hang-triage.md).

## Pitfalls

- **Store-app PID gotcha:** on Windows 11 `notepad` is a Store app, so attaching to the PID
  that `Start-Process notepad` returns can hit `0xD000010A` (that PID is a transient
  launcher). Attach to a classic Win32 process instead.
- **`read_memory` is numeric/hex only.** Use `execute` → `db @rip` for register/symbol
  expressions.
- **Walk driver lists and handle tables with `walk_memory`, not a `.for` loop.** A freed node
  whose page has gone takes a MASM loop down with `0x80040205` at that node — the rows before it
  come back with the error, none after it; the walk marks it and continues, and a chain reports the node whose link would not read. Fields of one
  structure cost a single read per node, which matters over KDNET.
- **`go` is bounded by the per-call timeout** (~60s). A long-running live target may not
  reach a breakpoint within one call; on a live kernel it is force-broken at the cap.
- **Unreachable kernel target waits forever.** `attach_kernel` to a target that never
  establishes the KDNET link waits like `kd` does — a connecting link can't be cancelled
  mid-handshake — so the call reports a timeout while the attach keeps waiting. Confirm the
  target is up, booted with debugging enabled, and pointed at this host with the right
  port/key. Three things to know when it happens:
  - It costs **only that session**: other sessions and every other tool keep working.
  - **Do not re-attach.** The connection was already claimed, so a retry dials a second time.
  - `session_status` says how long it has been waiting, and whether that is past the point a
    healthy link takes (~25s for a KDNET resync). Past that, nothing on this side will end the
    wait — but the target still can: boot the guest with debugging enabled and the attach lands
    on its own. Use `end_session { "session_id": "<id>" }` when you choose to give up on it
    instead; that reclaims the session by terminating its engine process.

  A *connected* target that doesn't break in is bounded and returns an error.
- **A fresh attach does not see the drivers already loaded.** DbgEng's module inventory holds the
  loads the debugger *saw*, and a kernel attach starts from what it can read at connect time — so
  `modules` straight afterwards often lists `nt` and little else, and a driver that is loaded and
  serving IOCTLs reads as absent. **`modules { "refresh": true, "filter": "<driver>" }`**
  resynchronises the inventory first; never conclude a module is not loaded from a listing that
  did not. It finds modules and fetches no symbols — and on a live target it discards the symbols the
  engine had loaded, so **refresh first, load symbols after**, not the other way round. A `.reload /f` also
  resynchronises, as a side effect of downloading every module's PDB; that is the slow way to
  answer "is this driver loaded".
- **TTD is user-mode only** — you cannot time-travel a kernel target. For reverse
  execution, record a user-mode trace instead (see [ttd.md](ttd.md)).
- Symbol names need the full setup (`msdia140.dll` + `.sympath` + `.reload /f` at a stop) —
  see [setup.md](setup.md).
