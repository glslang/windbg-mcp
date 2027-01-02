---
paths:
  - "src/**/*.rs"
  - "tests/**/*.rs"
  - "build.rs"
---

## Driving execution: the two waits, and the state a raw command can leave

**A plain `Execute` of execution-control text does not move the target.** DbgEng sets the run state
and returns; nothing happens until a `WaitForEvent` pumps it. That is why `go`/`step_*`/`reverse_*`
build `EngineOp::CommandAndWait` (→ `resumed` → `execute_and_wait`) and everything else goes through
`EngineOp::BoundedCommand` (→ `raw_command` → `execute_command_bounded`).

**The hatch used to wedge its session, and the fix is not a list of command names** (issue #226,
2026-08-25). `execute { "command": "g" }` set the run state, answered with its own echo, and left
every later `g`/`p`/`t` failing `0x80040205` while `bl`, `r` and `.lastevent` kept working — half
alive, with no way back but `end_session`. `raw_command` now calls dbgscope's `settle` after every
`Execute`, which asks the **engine** (`GetExecutionStatus`) whether it was left running and pumps it
if so. Ask the engine rather than the text: `bp X; g`, an alias, `.if (1) { g }` and
`dx …ExecuteCommand("g")` all reach execution without saying so, and the list that would catch them
cannot be finished. `debug_batch`'s `{"op": "command"}` step is the same door and is covered by the
same call, because it goes through `raw_command` too.

**Three things about that settle bite.**

- **A step prints nothing.** Measured: the pump captures module loads and a stop banner for a `g`
  and an **empty string** for a `t` or a `p`, because DbgEng prints a step's new position from the
  command's own completion rather than from the wait. So `raw_command` appends a sentence naming
  where the target ended up; without it `execute { "command": "t" }` moves the target and still
  answers with its own echo, which is indistinguishable from the bug.
- **Its budget is capped at `EXEC_WAIT_MS` as well as at what is left of the caller's clock.** The
  cap is not belt-and-braces: without it a raw `g` that reaches no stop blocks for the caller's
  whole patience, which on the default call timeout is nearly four minutes — far longer than `go`
  doing the same thing.
- **The note it appends names no tool.** It is built in the worker, which owns one session and has
  never heard of the client's surface. That is `FOLLOWUPS.md` item 43's rule, and this is exactly
  the shape it was written about.

**And underneath it: `execute_and_wait` used a *finite* `WaitForEvent` for everything that was not
a live kernel.** On expiry that returns `S_FALSE` with the target still running and the engine
holding no current process/thread, and nothing recovers — `SetInterrupt` plus another wait does not,
measured. So **any** `go`/step/`resume` that reached no stop within 60s destroyed its session, with
no `execute` involved, while reporting success. `run_to_address` had documented that hazard since it
was written and used the bounded INFINITE wait for every target type; only this path had not. It now
does, and a forced break at the bound is reported (`Interruption::Deadline` → `StopReport.timed_out`)
rather than passing for a stop.

**The last two finite waits are the openers', and they had the same defect for the same reason.**
`open_dump` and `open_trace` defer the load to the next `WaitForEvent`, so
`wait_for_event(LOAD_WAIT_MS)` *is* the load — and until
[dbgscope#136](https://github.com/glslang/dbgscope/issues/136) that call answered `Result<(), _>`,
flattening `S_FALSE` and `S_OK` into one `Ok`. A dump too large or a symbol path too cold to finish
inside 60s was therefore reported as an open that worked, and whatever the caller did next failed
with nothing connecting it to the open. It could not have been caught here: the fact was thrown away
inside the wait. dbgscope now returns a `WaitOutcome`, `worker::load_completed` reads it, and only
`Stopped` is a load that finished. Three things about it. The failure is deliberately **post-commit**
— `commit()` already sat above the wait, and the two comments there have said "a load wait that times
out still leaves DbgEng holding the dump" since they were written, so the caller is told the session
holds the target and that `end_session` is the recovery rather than another open. `Deadline` is
unreachable there (a finite bound arms no watchdog) and shares the `OnRequest` arm rather than
getting a message nothing can produce. And **the `Expired` arm is unmeasured against a real engine**:
holding a dump load past sixty seconds is not something a test can arrange, so
`a_load_that_did_not_finish_is_not_an_open_that_worked` asserts the mapping and nothing claims how
often it fires.

Two consequences worth carrying:

- **The reason the finite wait looked attractive was a sleep.** Both dbgscope watchdogs polled a
  flag on a fixed 200/300ms nap, so `join` waited out the rest of it and *every* bounded operation
  paid up to one interval — the tax `DECISIONS.md` (2026-08-02) measured at 200ms on a command whose
  unbounded median was 0.22ms, and routed the cheap queries around the bounded path to avoid.
  `Watchdog` now wakes on a condvar, so a disarm is immediate and the bound costs nothing until it
  is reached. That trade-off is retired rather than worked around; the criterion in `DECISIONS.md`
  still stands, but its price has changed.
- **The origin of a break is the watchdog's own flag**, which used to need saying because the
  watchdog reached the engine through `InterruptHandle::interrupt` like any host and so raised the
  same engine-wide flag — reading that flag alone reported the crate's own deadline as "a host
  asked". Since [dbgscope#136](https://github.com/glslang/dbgscope/issues/136) stage 2 the watchdog
  goes through a private `break_in_only` and files nothing, so the two origins are independent
  signals and there is no shared flag to misread. A host's request is instead filed against the
  **operation** it will stop, under the same lock that delivers `SetInterrupt` — which is what
  closed dbgscope#135: an operation clearing the flag as it opened could erase a request whose
  break was still on the way, and the synthetic stop was then reported as the target's own.
  `InterruptHandle::interrupt` answers a `BreakRequest` saying which operation it reached, or
  `NothingRunning`; `worker::interrupt_running` logs that and deliberately does not turn it into a
  different answer for the caller — see the comment there.

**Why nothing caught any of it.** Every tier that drives execution was the live-kernel one, which
was already on the bounded wait; a dump cannot `go`, and no tier launched a process. The debugger
tier now does (`launch_tier`, two tests in `tests/mcp_smoke.rs`). **TTD replay** was the last target
type unmeasured on this path, and is measured now (`FOLLOWUPS.md` item 47, on the ARM64 bench):
`SetInterrupt` unblocks a replay wait in both directions and the session goes on answering.

**And after touching anything in this seam, run the fuzz** —
`a_randomised_command_sequence_leaves_the_session_in_one_state_and_the_server_serving`, which is
dbgscope's `examples/session_fuzz.rs` brought up to this server's surface. Every defect above was
found by hand, one sequence at a time, and none of them is about a *command*: they are about the
state the previous one left behind, and the number of ways to reach a given state is larger than
anyone enumerates. It rides the debugger tier on a fixed seed, so CI walks one short deterministic
sequence on three real `dbgeng.dll`s; the fuzz proper is a soak of the same test, and
`docs/smoke-test.md` has the command and what the oracle does and does not assert. Two things to
know before editing it. **The oracle is a scale rather than an agreement** — a bounded run can stop
between one road and the next, so what is forbidden is a road moving *back* down
`Moving → Holding → Gone`, not two roads differing. And a walk that never leaves `Holding` asks
nothing, which is why the run prints the states it reached and asserts it reached `Gone`; a corpus
edit reshuffles the walk, so read that line rather than the green tick.

It has already paid for itself: the second seed it ran under found that a handle the raw hatch has
retired could not release its own session, while the `execute` that retires it says `end_session`
will. Fixed the same day (`FOLLOWUPS.md` item 55) — and worth reading before touching handle
routing, because it is the case where the two gates a handle passes have to widen **together**:
`Sessions::resolve` on the caller's side and `Gate::admits` at the front of the session's queue.
Backing either half out alone was tried, and the end-to-end test fails identically both ways, since
widening one only moves the refusal to a place with no caller to explain it to.

**A replay broken in is put back where the run started, by dbgscope, and the stop says so**
(`FOLLOWUPS.md` item 125, closed 2026-11-06). TTD moves an interrupted replay to a position of its
own choosing — usually the trace's end, past every breakpoint the run had not reached; now and then
that breakpoint itself with no hit reported — whatever its banner claims, on ARM64 and x64 alike.
So dbgscope's four bounded paths (`execute_and_wait`, `settle`, `run_to_address`, `ttd_step_back`)
read the position before the run (`ttd_position`, through the data model) and, when the run is cut
short, `SeekTo` it back and read the position and thread again to confirm; `CommandRun::replay` and
`RunToResult::replay` carry the landing, and this server forwards it as `StopReport::replay` and
`RunToReport::replay`. (`ttd_step_back` has nothing to carry it in: cut short, it answers no
position, and it fails where the replay did not get back.) Four things follow for this seam. **The
travel back is the pump's, not this server's**: a new path that resumes a replay gets it by going
through one of those four, and loses it by calling `Execute` and `WaitForEvent` some other way. **A trace is not a dump** to
the target type: it answers class 2, qualifier 2 (`DEBUG_USER_WINDOWS_IDNA`,
`DebuggeeType::is_ttd_replay`), which is the gate — a live target pays one `GetDebuggeeType` per
resume and never touches the data model. A replay's bound is reached only through a **caller's**
clock — `go`'s minute wants an unindexed trace of some 2.5 GB on the ARM64 bench — so a test of it
uses `continue_async`, `run_to_address` or a batch step. And the one time the pre-#226 finite wait
was put back, it ignored its bound on a replay outright (151 ms against 1 ms, `S_OK` at the
breakpoint), so "a finite wait wedges the session" is measured on live targets and not on traces.

**Where a run, a step, a seek or an open lands, the engine looks up symbols, and the break that ends a
run does not end a wait for a download there** (`FOLLOWUPS.md` item 164). The engine still counts the
target as running. So dbgscope follows an active break with passive ones: every 200 ms until the
operation has read a host's request, and beside each one of a deadline's after the first. `pump` consumes
what is left once the wait is over. Three things for code here. **Only WinDbg's engine hears either while it downloads.**
10.0.26100, which Windows and the SDK have, hears none in a command either, so a bound round anything that
needs symbols is not one there, and a test of it asks `SlowSymbols::can_be_ended` first. **An excursion is
broken into at its deadline**, so what its body reads can be short without an error. Go through
`ttd_analysis::excursion`, and read through `unless_halted`, which asks `halt` after the work as well as
before it. And **TTD must not be sent a break while it answers a listing** (item 162), so dbgscope asks for
the symbols that a `ttd_calls` needs before it holds breaks back.

**A move to another processor of a live kernel is a wait too, and dbgscope makes it** (`FOLLOWUPS.md` item
167). Over a KD connection `SetCurrentThreadId` only notes the move and answers success. So go through
`set_current_thread_engine_id`, which waits until the engine is there, with breaks held back and no deadline:
an engine that was made to give up on that wait hung, with the guest stopped. And go back before the target
runs on, as a guard of the whole context does. From another processor than the one that stopped, a run or a
step ends at once with the old stop, which a raw `~1s` still shows (item 174).

**And a live target has a lifetime, which is what makes a launch test different from every other
one here.** A dump does not go away mid-test; a process does. `go` on `cmd.exe /c ping -n 30` runs
to a breakpoint on ARM64 and to *process exit* on x64 — where `cmd` opens `ping.exe`, hits
`NtCreateFile` once and then waits thirty seconds — so the same test can be about the target's
lifetime on one architecture and not on the other. A test that is not about it asserts with a
**step**, which completes on the next instruction everywhere. (That used to be the workaround for
something worse: an exit during the wait came back as `Catastrophic failure (0x8000FFFF)`, DbgEng's
raw `E_UNEXPECTED`, reported unchanged. Fixed with [#242] — an ending is now
`StopReport::target_gone` carrying what the run captured — so the step is a preference again rather
than a way round a defect.)

**Once a target is gone the session is over, and three places say so rather than one.** dbgscope
refuses every raw command, because text driven into an engine with no debuggee is a
`STATUS_ACCESS_VIOLATION` inside DbgEng that no `catch_unwind` traps — measured on a fresh engine
as well as on one whose debuggee had just left, which is what says the trigger is the missing
debuggee and not the departure. `worker::refuse_when_the_target_is_gone` covers the typed tools,
which reach the engine's own interfaces rather than `Execute` and would otherwise each fail
differently for one fact; it exempts the openers (an engine before its target reads the same),
`end_session` (the answer every refusal gives) and `interrupt` (which never reaches the queue). And
`raw_command` reports the ending from the **run** rather than the command's name, because
`.detach`, `q` and `qd` take the target away as they return while `.kill` measurably does not — it
leaves a target that still reads a stack and goes away on the next resume. A name list would have
to get that right per engine version.

Two traps if you touch this. The refusal's category is `stale_session`, and a worker's category is
only as good as `engine::engine_error`'s match: its `_` arm folded this one into `debugger` — the
exact failure its own doc comment warns about — until the launch-tier test asserted the category
rather than the message. And a session whose target is gone is still reported `open` by
`session_status`, deliberately; `FOLLOWUPS.md` item 48 says what telling the supervisor would cost.

[#242]: https://github.com/glslang/windbg-mcp/issues/242

