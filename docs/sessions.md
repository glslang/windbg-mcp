# Sessions and session handles

Eight Session tools open a target. The six debugger openers (`open_dump`, `open_trace`,
`attach_kernel_local`, `attach_kernel`, `attach_process`, `launch`) each create a **session** — one
engine worker process holding one target — and return a **`session_id`**. Every tool that touches a
target accepts that id as an optional argument, and it is what **routes** the call to the right
worker.

`open_sk_capture` is a seventh, and the one whose session holds **no debuggee**: it reads a Hyper-V
checkpoint for the Secure Kernel in the guest's VTL1, which is a file rather than a target, and the
debugger tools are **refused** on it rather than answering about the `securekernel.exe` the engine
beside it has open for symbols. It counts against the same limit, ends the same way, and appears in
`session_status` as `secure_kernel`. See [Secure Kernel captures](secure-kernel/sessions.md#secure-kernel-captures).

`open_sk_live_control` is the eighth. Its worker binds operator-supplied providers and an
exact-build `vmwp` debugger adapter to a selected VP set in an explicitly disposable VBS VM. Opening
validates the request and profile and asks Hyper-V which `vmwp` owns the VM, failing when a
`vmwp_pid` assertion disagrees; it starts no provider and does not pause, attach to or inspect the
VM. The first arm starts and checks the register provider — after pausing the VM for discovery,
when the profile asks for discovery — then validates the live target under pause before it mutates
state.
See [Live Secure Kernel control](secure-kernel/sessions.md#live-secure-kernel-control).

Sessions are independent. Opening a second target does not disturb the first, a call against one
does not queue behind work in another, and ending one leaves the rest alone. Up to `4` at once; at
the limit a new open reclaims the oldest **idle** session, and if every session has a call in flight
the open is refused with the list rather than picking a victim. A disconnect attempts the same
release as `end_session`, with a shorter grace. **Unresolved remote kernel and live Secure Kernel
controllers are exceptions: their workers are never killed for it**, not by reclamation, lease
expiry, shutdown or the loss of the supervisor, and while that supervisor runs it keeps their
session slots and reservations as well. Those are the supervisor's and end with it — a live Secure
Kernel worker also holds its VM's reservation itself, which outlives it — so after supervisor loss
an orphan worker needs operator recovery. End a healthy live controller explicitly and check its
release result.

**What ending a session does to its target depends on which tool opened it.** A dump or a trace is
simply closed. A live kernel is resumed and detached, so the machine is left running rather than
frozen at its last break. A process `attach_process` attached to is **detached and left running** —
it was somebody else's process before the session and it is somebody else's afterwards — while one
`launch` started is terminated with the session, which is the honest end for a process the debugger
created. So a target that must survive the debugger is one to attach to, not to launch; and because
a disconnect and a lease expiry run the same release, that holds for a client that simply goes away
as much as for one that calls `end_session`. `end_session`'s own result says which ending it was.

**Stuck non-kernel workers are terminated after the release grace.** Consequently, "attached
processes survive" requires successful native detach; a killed debugger can take its attached
processes with it. Remote kernel workers are instead preserved when release is unconfirmed.
Terminating a kernel debugger does not establish either target resume or detach.

**And a process added through the raw `execute` hatch is not covered by any of this.**
`execute { "command": ".attach 1234" }` reaches DbgEng without going through `attach_process`, so
nothing records that the process was somebody else's, and ending the session takes it. Use
`attach_process`, which opens a session of its own and is the only route that is tracked.

Omit `session_id` and a call goes to the **current** session: the most recently opened one that will
still accept work. That is the pre-handle behaviour and it still holds. What supplying the id buys
is that the call can never land on a target you did not open — it fails loudly instead.

The asymmetry is worth knowing, because it is where the guarantee earns its keep. A raw `execute`
that releases the target or starts replacing it (`.opendump`, `.attach`, `.detach`) leaves the
session **retired**: a call naming its handle is refused, while a call naming nothing is still routed there,
because the worker is genuinely the server's current target and a caller who asked for no guarantee
gets what is in front of them. So omitting the id is not merely "whatever is current" — it is also
"whatever that target has since become".
`decode_ioctl` (pure) and `record_trace` (independent of any debug session) do not take one.

`session_status` lists every session — what it is, what state it is in, how long it has been there,
and which one is current — or reports on one you name. It never queues on any worker, so it answers
even while a session is parked.

**Stopping a call that is taking too long.** `interrupt` Ctrl+Breaks a session's engine, exactly as
Ctrl+Break does at a WinDbg prompt, and leaves the session and its target alone. Call it while the
slow call is still outstanding — it travels on the session's queue but is answered by the worker's
*request reader*, so it does not queue behind the operation it is meant to stop. That operation ends
at the debugger's next poll and returns whatever it had reached **to the call that started it**,
marked as cut short, and the session takes the next call immediately. A run on a **TTD replay** is
the exception: TTD does not leave an interrupted replay where it had got to but moves it somewhere
of its own choosing — usually past every breakpoint ahead — so the run is put back where it
started, and its stop's `replay` field says so (`rewound`, and the position). It is bound to the job that
was running when it arrived, so it can never land on the one after it; with nothing running it says
so and does nothing. Three things it cannot reach, all properties of the debugger: an operation that
never polls for the break, a symbol download that has all but stopped, or any at all where the
debugging engine is an older one ([`limitations.md`](limitations.md)), and the parked kernel attach
below.

A `debug_batch` is the one call that stops *itself*: it checks between steps and, when interrupted,
runs its `always` block and reports `BATCH: INTERRUPTED` — so no step after the interrupt is applied
and the session keeps its target, unlike `end_session`, which also stops a batch but takes the
session with it. Its **rollback is not interruptible**: cleanup runs as part of the same call, and a
restore cut short would come back `Ok` with partial output and be reported as a rollback that
completed while the target was still changed — so an `interrupt` aimed at a batch that is unwinding
says so and sends nothing, as does one repeated while a batch is still stopping. A batch that has
**lost** its target is closed to breaks for the opposite reason: it runs nothing further, so there
is nothing left to cut short, and what a break would reach instead is the engine — which is holding
something this session cannot name, and on a live kernel would be a machine nobody asked about.

## Secure Kernel sessions

A capture session and a live-control session have a page of their own,
[`docs/secure-kernel/sessions.md`](secure-kernel/sessions.md): what each admits, what it refuses,
and what ending one does. Everything else on this page applies to both.

## Taking a bounded hang snapshot

`hang_triage` expects the target to be stopped and performs the all-thread coordination in one
worker operation. For a live process that must first reach its hung state, use
`continue_async`, reproduce or wait for the hang, then `break_in` and `wait_for_stop` before the
survey. Do not pipeline those calls: the session is serial, and the stop must be collected before
the stack and context reads begin.

The survey owns one outer debugger-context guard. It may select the requested user process and
each bounded thread in turn, but `restoration.status` says whether the original process, thread and
frame selection was restored. Its process, thread, stack, CPU and wait sections fail independently;
a dump can therefore return useful stacks while its host wait-chain section is `unavailable`.
`thread_limit` bounds every per-thread section together, `frames` bounds each stack, and
`process_limit` bounds only the inventory rows. A selected process outside the process-row cap is
still retained separately.

Windows wait ownership is queried only for a live local user process and only after its PID/TIDs
are matched back to the selected debuggee. Dumps, traces, remote targets and kernel targets are
never joined to host thread numbers. Read `waits.deadlock_detected` as a positive finding only: it
requires both WCT's cycle signal and concrete waiter→object→owner edges that close. `false` means no
closed cycle was available in this source and coverage, not “the target is deadlock-free.” CPU rows
are cumulative lifetime accounting; compare two surveys over a known interval if a rate is needed.
See [Hang and deadlock triage](hang-triage.md) for the complete workflow.

## Running a target asynchronously

`go` and the stepping tools wait for the next stop and answer with it, which is what almost every
question wants. What they cannot express is the sequence a live target usually needs: **arm a
breakpoint, resume, make the thing happen that trips it, then collect the stop.** With a blocking
`go` the middle step has nowhere to go — and a guest-side `Sleep` is not a substitute, because a
kernel halted in the debugger has a halted clock.

`continue_async` resumes the target and returns at once with an **execution handle**:

```jsonc
// 1. arm it
set_breakpoint  { "session_id": "sess-…", "expression": "HEVD!IrpDeviceIoCtlHandler" }
// 2. resume — returns as soon as the target is moving
continue_async  { "session_id": "sess-…", "max_run_ms": 300000 }
//    -> { "execution": "exec-…", "running": true, "breaks_in_ms": 300000 }
// 3. …send the IOCTL from the guest, start the process, click the button…
// 4. collect the stop
wait_for_stop   { "session_id": "sess-…", "execution": "exec-…", "timeout_ms": 60000 }
```

Four rules, and each of them is a thing that would otherwise have to be discovered by being caught
by it:

- **One run per session.** A session is one engine process with one engine thread, and DbgEng moves
  a target only while that thread is pumping it, so a second run could not start until the first
  ended. Starting one is refused, naming the run already there.
- **While the target is moving, tools that read it are refused** — with `"category":
  "target_running"` and the handle to wait on. They are refused rather than queued: queued, a
  `registers` would be answered whenever the target next stopped, which could be an hour away, and
  it would describe wherever the target happened to be. `session_status`, `server_log`, `break_in`
  and `end_session` all keep working.
- **A wait that runs out is a poll, not a failure.** `wait_for_stop` answers with no `stop`, the
  target is still running, the handle is still good, and waiting again carries on. Nothing was
  cancelled and nothing was consumed — so a short `timeout_ms` is how you check on a run without
  disturbing it.
- **A stop is read, not taken.** It is filed against the handle when it happens, whether or not
  anybody is waiting, and stays there until another run replaces it. A client that disconnected
  mid-run can reconnect and read what happened; two callers reading it get the same answer.

**Every run is bounded**, and the clock starts when the target *moves* rather than when you asked —
a run waiting its turn behind another call on the same session reports no elapsed time and its whole
bound. `max_run_ms` is how long the debugger lets the target go before breaking it in itself (default 60s, maximum one hour), so a resume that reaches nothing ends rather than
leaving an engine thread waiting for ever with nobody watching. A run that ends that way reports
`timed_out`, and its position is where the target happened to be rather than a stop it reached.
`break_in` ends one early; it returns as soon as the request is lodged, and the stop it produces
arrives on the next `wait_for_stop`. It is bound to the run you name, so it can never land on
whatever the session started next — and a run that had not begun yet, because something else was
still on the engine, is **barred from starting** rather than left to run once the queue drains. It
answers `requested: false` — not an error — only when the run had already stopped by the time the
call looked, which is the ordinary race between reading a handle and acting on it. A break that
could not be *delivered* is a failure rather than that, so the two are never the same answer.

**A stop says where, and whose.** `stopped_at` is the instruction pointer, `thread` the
operating-system thread id it belongs to, and `processor` which of a kernel target's processors it
is on — absent on a user-mode target, which has no processor number rather than processor 0. Three
flags say *why* it stopped: `interrupted` (somebody broke it in), `timed_out` (it reached its
bound), `target_gone` (it ran to completion, which is an ending rather than a failure). None set
means it stopped on its own, at a breakpoint or an exception.

**`end_session` works while a target is running**, and does not wait for it: the worker's request
reader breaks the pump in as the teardown arrives, so the release is reached instead of queueing
behind a run that has no reason to end. A **client disconnect** runs that same release — with the
shorter grace above — so a target left running by a client that goes away is released on the same
path as one ended explicitly, rather than being held until its bound expires.

**Watching a call that is taking a while.** Put a `progressToken` in a call's `_meta` and it reports
on itself with MCP progress notifications while it runs: the engine worker coming up, the target
being claimed, the target being open, a teardown unwinding a transaction — and, when there is
nothing new to say, that it is still running, every ten seconds. `progress` is seconds elapsed and
there is no `total`, since the budget differs per tool and an opener spends up to 30s bringing a
worker up before its own budget starts. Nothing is sent to a call that did not ask. This matters
most over `--listen`, where `session_status` and `server_log` are on the other machine and both are
pull — see [`remote-listener.md`](./remote-listener.md).

## Unresolved remote kernel controllers

A per-call timeout abandons the *wait*, not the native job. A remote kernel timeout, failed release,
or unconfirmed worker loss becomes `kernel_unresolved`, with the reason and `engine_pid` in
`session_status`. This is sticky: a late attach result does not make the session usable again.
The failed opener returns `error.category: "recovery_required"`, its session ID, and
`target: "unknown"`, not advice that an ordinary pending open may still become usable.
Target liveness and detach remain unknown. Pending attaches and unresolved controllers refuse
additional interrupts; an ACTIVE interrupt is not a safe timeout-recovery mechanism.

An already-submitted release is different: a late successful `EndSession` reply confirms release,
closes the session, and permits worker cleanup and endpoint reuse without a recovery handoff.

So is an attach whose refusal arrives after the caller's deadline from **before** the attach claimed
anything. A KDNET port another process holds is refused that way, at `AttachKernel`. The `unknown`
was right when it was given. The refusal then proves nothing was attached, so the session closes as
failed, its worker exits and the endpoint is free. `session_status` stops listing it, and a handoff
sent afterwards is told the session never opened, with the refusal as the reason. A failure after
the attach committed proves nothing about the target, and that session stays unresolved. So does
one with a target-changing `execute` queued behind the attach, since that command may have given
the worker a target of its own.

Ordinary `end_session` reports `released: false`, `worker_terminated: false`, and
`recovery_required: true`. No native teardown is queued for an unresolved controller. Idle/capacity
reclamation, client lease expiry, and server shutdown cannot kill it automatically. On supervisor
loss, the worker retains its engine rather than exiting after an unsuccessful cleanup grace.

Within one supervisor, a KDNET port stays reserved across timeout and worker loss; profile aliases,
different keys, and alternate target addresses do not permit a second owner. Unrecognized
connection forms conservatively conflict with every remote kernel reservation. This is **not a
machine-wide lock**: another server process or native debugger is outside this registry. Do not
restart the server or start another controller as a workaround. An orphan worker cannot be adopted
by a new supervisor; inspect its PID and endpoint out of band before manual recovery.

After inspecting the target console and preparing an out-of-band recovery route, explicitly hand
off ownership using the **same session's exact reported PID**:

```jsonc
end_session { "session_id": "sess-…", "kernel_handoff_pid": 1234 }
```

This is permission to terminate that owned worker, **not** permission to reset a VM and **not** a
successful detach. The reservation is removed only after worker exit is verified using its owned
process handle. Cancelling the request does not cancel the handoff task. The result still reports
`released: false` and `recovery_required: true`, with no claim that the target is running. Verify
that the endpoint is free before starting one recovery controller. If exit cannot be verified,
the reservation remains. A lost supervisor or revoked client requires operator recovery, not a
different client taking over the handle.

These safeguards do not resolve the underlying DbgEng wait behavior; see the
[Microsoft report draft](dbgeng-exit-report.md) for evidence and limitations.

Two caveats, both in the command hatches, and both now confined to a single session. The typed tools
announce their own transitions, but `execute` can release its session's target or start replacing it
(`.opendump`, `.attach`, `.detach`, `.kill`, `.restart`, `.abandon`, `.remote`, `q`/`qd`/`qq`), and
those commands **retire** that session's handle: calls passing it are refused, while calls that pass
no id still reach the worker. `dx` is the second hatch — the data model reaches
`Debugger.Utility.Control.ExecuteCommand`, which runs any command, so an expression that touches
command execution retires the handle too, conservatively, since the command it runs is a runtime
string this server never sees.

Both matches are deliberately biased toward retiring: over-matching costs one re-open,
under-matching would let a stale handle through. Neither can be exhaustive — DbgEng has more ways to
reach the target than a name list can enumerate, and the data model is extensible. They are enforced
at the front of that session's queue, after everything queued ahead of it: checking on the caller's
side would leave a window in which an `execute { ".opendump …" }` already queued ahead retires the
handle between a caller's check and its call.

**What makes a handle mean something even where those matches miss is that the engine is asked
afterwards.** A command can reach `.opendump` without naming it — inside `.if`, `.foreach`,
`.block`, `j` or `z`, or through an alias, which resolves only when it runs — and a breakpoint's
command runs at a **hit**, which is not a moment this server can retire a handle at in advance.
(A `.opendump` that runs unseen does not replace anything by itself, either: it *adds* a target, and
the `g` after it is what makes that one current — [below](#what-opendump-does-to-a-session).) So
the engine process takes a reading of what it is holding when the target is opened — what kind of
target DbgEng says it is, which dump or trace files the session is open on, which processes it
holds (user-mode only), and, for a live kernel, the connection it is dialled on — and compares it
after every operation. That last one is there because every live kernel looks alike otherwise: same
kind, no files, no processes. It is kept as a hash, never as the string, because a KDNET connection
carries the target machine's debug key. Note *holds*, not *is pointing
at*: the debugger's current process moves on its own when a child process starts and moves by hand
on `|Ns`, and neither of those is a change of target. A difference retires the session's
handles at that point, before the operation's own answer reaches its caller.

A call that **named the session** and was already queued when the swap happened is refused by the
engine process itself rather than by the handle check, and that is not the same mechanism wearing a
different hat: a job is handed to the engine process as soon as it clears the handle check, without
waiting for the one ahead of it to answer, so retiring the handle afterwards is too late for a call
that is already past every check the server has. The engine process asks again before it runs one.

**Omitting `session_id` still reaches the new target**, which is the same rule as everywhere else
here and is worth stating because the refusal above could be read as cancelling it: a retired
session goes on taking calls that name no session, and they run against whatever the worker now
holds. Only the guarantee a handle buys is withdrawn, because only a handle ever bought one.

**And a stop this server already filed is still collectible with the retired handle.** A
`continue_async` run whose breakpoint command replaced the target retires the session at that very
stop, and `wait_for_stop` hands the result over anyway: it reads a record rather than touching a
target, and the run's own result is the thing a caller most needs at the moment they are told their
handle no longer names what they opened. `break_in` and `interrupt` are on the other side of that
line — they reach the debugger, and would reach whatever it is holding now — so they stay refused.

Two more things follow that are worth knowing at the tool surface. The retirement can arrive on a
call that did nothing wrong — the one that happened to be running when the swap was noticed answers
normally, and the *next* call naming that handle is refused. And a target that has simply **gone**
is not reported this way at all: that is an ending, carried by the stop itself, and the session
refuses further work with a stale-session error rather than a retired handle. Either way
`end_session` still accepts the handle, and opening again is how you get a target.

Note which `.detach` that last sentence is about. `execute { "command": ".detach" }` names a command
on the list above, so it **retires the handle before it runs** — that is the ordinary path and it
ends in a retired handle, not a stale-session error. What ends in a stale-session error is a target
that went without this server being able to see it coming: a launched program running to
completion, or a `.detach` hidden inside a wrapper where the scan cannot read it.

## What `.opendump` does to a session

Not what this page, and the code's own comments, said for months. `.opendump` was written up as the
command that *replaces* a session's target, and in none of the cases measured below does it do that
on its own: it **adds** a second target — a *system*, in DbgEng's word, which `||` lists — and leaves the first one current. The
first `g` afterwards is what loads the new one and makes it current; on a live kernel it does not
become current at all. Measured 2026-10-13 on the ARM64 bench, through the service build
`0.22.0+gbfd1f388` on dbgeng 10.0.29617.1000, and again through `cdb` and `kd` on the SDK's
10.0.26100.1742:

| The session holds | After `.opendump <file>` | `\|\|1s` before a `g` | The next `g` | The handle, with the `.opendump` wrapped |
|---|---|---|---|---|
| a kernel dump, adding another | two systems in `\|\|`; the original still current and `? @$ip` still answering from it | refused | loads the new dump and makes it current; `\|\|0s` and `\|\|1s` then switch either way | retired at the `g`: *a different dump or trace file* |
| a user dump, adding a kernel dump | two systems, the original current | not tried | the same | retired at the `g`: *a target of a different kind* |
| a kernel dump, adding **the same file** | a second system on the same path | not tried | makes the second one current | **not** retired (below) |
| a launched process, adding a user dump | two systems, the process current | refused | runs the process until the dump's load event stops it — from its initial breakpoint to `NtMapViewOfSection+0x4`, with a second thread — and the dump is current | retired at the `g`: *a target of a different kind* |
| a live kernel over serial, adding a kernel dump | two systems, the kernel current | refused | runs the kernel, and the dump **never loads** — not across a 60 s run broken in at this server's bound, nor at a breakpoint hit under `kd` — so `\|\|1s` is still refused after it | not retired: nothing changed |

Where both builds were asked they agree. The handle column is this server's and so was read on
29617 only, as was the user-dump row; a `||1s` before the `g` was tried through the service on the
first row only, and the other refusals in that column are `cdb`'s and `kd`'s. *Refused* is DbgEng's
`Illegal debuggee error in '||1s'`. On the build this table was read on it reached a caller of this
server as `0x80040205` alone — the code a mistyped command gets too, so on its own it said nothing
about why. Since `FOLLOWUPS.md` item 126 the engine's line arrives beside the code, in the result's
text and its `engine_output`.

**So the replacement is the `g`, which is the shape `.create` has** (`DONE.md` item 102: *"Create
will proceed with next execution"*). The reading of what the engine holds catches it there, through
`execute` and inside a `debug_batch` alike: a batch of a wrapped `.opendump`, a `||` and a `g` stops
with `TARGET REPLACED at step 3`, its cleanup `NOT ATTEMPTED` and the session `DETACHED/REPLACED by
g`. An `execute` command or a `debug_batch` step that names `.opendump` outright still retires the
handle before it runs; every row above wrapped it in `.if (1) { … }` so that it would not. Set
against those rows, that retirement is always early, and on the live-kernel row it is for a
replacement that never comes — a caller re-opens once for nothing, which is the direction the name
list is biased in on purpose.

**A switch the reading cannot see.** `.opendump` of the file the session already holds, then a
`g`, leaves the engine current on a second system with the same kind, the same path and no
processes — and those are what the reading compares, so it reads as the same target. It is the same
file read twice, so a read answers as it did. Not measured: whether debugger-side state set on the
first system, a `.cxr` or `.thread` context, follows it; a handle never certified that state.

**And `end_session` releases what the session holds whichever target is current.** A launched
process was terminated with the dump current, and again with the process made current first
(`target_left_running: false`, the process gone both times); the live kernel was resumed and
detached with the dump added (`target_left_running: true`, and the guest answered afterwards).

**What this is not evidence for:** two engine builds on one ARM64 host, serial KD rather than KDNET,
and one target of each kind. An *attached* process and a TTD trace were not asked.
