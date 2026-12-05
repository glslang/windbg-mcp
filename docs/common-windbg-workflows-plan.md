# Common WinDbg workflows: coverage plan

Prepared 2026-11-29; closed 2026-12-05. This plan turns the current tool-surface gap analysis into
ordered delivery gates. It is a roadmap, not a claim that every proposed public
tool name or schema is final. Gate W0 settles those contracts before production
code changes.

Final implementation status, 2026-12-05: **the plan is complete.** All delivery gates W0–W8
have their required evidence. Core acceptance scenarios A–E pass on their stated targets; the
opt-in managed and framework-driver scenarios F and G pass with their provider- and exact-build
boundaries intact. The current combined surface, including the independently delivered
stack-lineage tool, is 109 tools and 181,675 model-visible bytes with a 558,002-byte payload,
below the enforced 184,000-byte and 570,000-byte ceilings. No delivery gate remains open.

W5 v1 remains complete. dbgscope revision
`2706ae33d9195ff1cd7fa3df5114677f3a3fca8e` provides typed memory/register writes and typed event
filter inspection/mutation, including a successful mutation report when register or filter
readback itself fails. This repository pins that exact revision. The five ordinary tools add
compare-before-write, bounded verification, architecture-safe full-register selection, confirmed
breakpoint state and separate read-only/mutating filter operations. The debugger tier passes
against native ARM64/ARM64EC and emulated x64 sacrificial processes, restores every changed value
and filter, and releases the session explicitly. The measured surface came from the Windows
executable reporting
`initialize.serverInfo.version` as `0.24.0+g3e9a3b19`.

W4 v1 remains complete. dbgscope revision
`53c3065522bc661bb7eeca5be1abb7e19ff46ae9` adds typed virtual-region and
handle-data primitives; this repository pins that exact revision. `virtual_memory`
queries one address or lists bounded regions with continuation, raw and decoded
state/protection/type, allocation identity and available image attribution.
`search_memory` accepts exact bytes, integers, target-width pointers, ASCII, UTF-8
and UTF-16, scans a bounded range page by page, and preserves free, reserved and
unreadable holes without matching across them. `handles` joins a host handle
snapshot only to the exact stopped live-local PID, then asks DbgEng for each row's
type/name/basic data; recorded targets may inspect only an explicit handle.

The W4 native acceptance builds both ARM64 and x64 MSVC fixtures on the Parallels
Windows ARM64 guest. Each exposes one three-page private allocation with
read/write, no-access and read/write pages. The typed listing and single-address
query agree with an independent Win32 `VirtualQuery` snapshot on raw state,
protection and type, while the raw `!address` comparison runs when WinDbg's
extension pack is installed (the inbox engine on this guest has no `ext.dll`). An
ASCII sentinel on both readable sides produces exactly two matches and one
page-sized unreadable hole. The handle fixture resolves a named event, keeps an
unnamed event distinct, and keeps both separate from an explicit invalid handle. A
deterministic unit seam proves that a host-verified row whose DbgEng basic read
fails reports its names `unreadable`, while an unverified invalid value has no name
evidence. All 1,691 native unit tests pass; the protocol/debugger smoke run passes
192 tests with 29 explicitly gated tests ignored. The focused W4 test passes for
both fixture architectures. dbgscope passes 476 native tests with 13 live-only
tests ignored and all four doctests. The tested executable reported
`initialize.serverInfo.version` as `0.24.0+gcf8fa07f`; its full surface is 99
tools, 163,500 model-visible bytes and a 494,875-byte payload.

**W3 v1 remains complete in the current pin.** Its original dbgscope revision
`e4e2ad5914df6d433e59f2bdf9e515af19e9daf1` added typed thread-basic timing
information with validity bits preserved as optional fields. `hang_triage` takes
one bounded process/thread snapshot with per-thread stacks, target-recorded
cumulative CPU time, and Windows Wait Chain
Traversal evidence for a live local user process. Every source has an independent
status. Dumps, traces, remote processes and kernels decline the host wait join;
kernel v1 still returns bounded processor stacks. A deadlock verdict requires both
WCT's cycle signal and concrete waiter/object/owner edges that close.

The W3 native ARM64 acceptance uses one MSVC fixture in mutex-deadlock, CPU-spin
and sleep modes. The deadlock returns two edges and one closed cycle; the known
spinner leads cumulative CPU accounting without a deadlock verdict; the sleeper
returns neither. Reopening a full dump of the deadlock retains useful stacks and
marks waits unavailable, and the checked-in kernel dump does the same for bounded
processor stacks. The first live run exposed that WCT's “in-process” flag referred
to the worker rather than its debuggee; the final path uses the explicit
cross-process and critical-section flags, enables `SeDebugPrivilege` inside the
disposable worker, and validates the first returned PID/TID before trusting a
chain. A stopped critical-section fixture still returned only root nodes on this
Windows build, so v1 claims supported wait coverage and the acceptance uses mutex
ownership; critical-section and kernel lock adapters remain W3 v2.

W2 remains complete in the same dbgscope pin, which also supplies its bounded
expression, symbol, type, typed-data, scope and source primitives. This repository
exposes `evaluate`, `symbols`, `inspect_type`, `locals` and `set_source_path`.
`current_location` always carries source attribution, while frames and instructions
resolve it only when requested. Symbol/source work shares the caller's deadline,
scoped frame reads restore the prior debugger context, and an empty DbgEng scope is
unavailable rather than a false claim that the function has no variables: the
engine's zero count cannot distinguish a genuinely empty function from a
public/stripped PDB that omitted its locals.

The W2 acceptance passed natively on the Parallels Windows ARM64 guest with the
executable reporting `initialize.serverInfo.version` as
`0.24.0+g8ca540a2`. One MSVC fixture built with a matching private PDB
resolved an ARM64 register and function,
exact and wildcard symbols, structure layout and known instance bytes, a non-top
frame's local, and source on its frame and instructions while preserving the
original context. The same source built without a PDB retained its native stack,
module+RVA coordinates and numeric disassembly, while symbols, types, locals and
source each reported unavailable. At that gate all 1,675 native unit tests passed;
the focused native acceptance, output-schema coverage, per-client surface, golden
wire surface, documented surface and token-budget checks pass. W3 moved the full
surface to 96 tools, 155,755 model-visible bytes and 474,003 payload bytes without raising W2's
158,000/475,000 ceilings. The W4 figures above supersede those historical counts.

W1 completed on 2026-11-30. The dependency audit first
found process inventory but no typed thread pairing or current engine-thread ID;
dbgscope revision `f347b219466aacb862d3672a4dc8cda91e53ef3e` now supplies those
primitives, typed process/thread selection, and a restoring `DebuggerContext`
guard, with real-engine coverage. That was W1's reviewed dependency checkpoint;
W2's pin above contains it. This repository ships bounded structured `processes`
and `threads`, full context in
`current_location`, and process/thread selectors on `backtrace`. Every result says
which engine/system-ID namespace it used and whether restoration was confirmed;
an ID in the wrong namespace is refused rather than retried as another kind.

The W1 debugger acceptance passed natively on the Parallels Windows ARM64 guest:
a multithreaded live PowerShell process and its generated full dump each exposed
PEB/TEB/data offsets, returned two explicitly selected stacks, and preserved the
original context after each; the checked-in kernel dump exposed processor/thread
context and restored it despite the kernel engine not implementing one direct
system-ID query. A separate attach test changes threads after an exception and
proves `exception_triage` reports the event/selection mismatch, closing follow-up
59. Focused W1 debugger tests, all 1,663 native unit tests, the protocol tier, and
the dbgscope native suite pass. A broad opt-in debugger sweep still has eight
unrelated fixture/environment failures (missing image/symbol inputs and existing
x86 expectations), so it is not represented as a wholly green suite. Kernel
process discovery remains separate and is refused explicitly rather than inferred
from the user-mode inventory.

Before this plan, the server already covered target lifecycle, ordinary and asynchronous execution,
breakpoints, crash and exception triage, TTD, user heaps, kernel pool, driver
IOCTL analysis, and an opt-in Secure Kernel surface. W1–W8 closed the identified
high-frequency gaps: process/thread/frame context, expressions and types, source
and locals, hang triage, generic virtual-memory and handle inspection, verified
writes, exception filters, dump capture, managed-code triage, and exact-build
framework-driver callback recovery.

Almost all of these can be reached today through `execute`. That is not the same
as being covered. A raw command returns debugger prose, inherits hidden debugger
context, has no workflow-specific bounds or structured failure, and cannot prove
that a mutation landed. The objective here is to make the common paths explicit,
typed and honest while retaining `execute` for the long tail.

## 1. Outcome and success criteria

At the end of the core plan, a client should be able to complete these workflows
without parsing a general WinDbg transcript:

1. Enumerate processes and threads, identify the selected context, inspect any
   thread's stack, and inspect a frame without leaving the session in a different
   context.
2. Evaluate an expression, resolve or search symbols, inspect a type or value,
   read arguments and locals, and join an instruction address to source where the
   target and PDB provide it.
3. Triage a live or dumped hang from a bounded snapshot of threads, stacks, waits,
   CPU use and available lock evidence, with incomplete sections labelled as such.
4. Query a virtual address, list bounded memory regions, search memory, and inspect
   handles or objects without treating an unreadable range as an empty result.
5. Write ordinary target memory or registers through typed operations that validate
   their operands and read the result back; list and change breakpoint/filter state
   with the same verification discipline.
6. Create a dump with explicit contents and overwrite policy, then reopen it and
   verify the captured target identity.

Managed-code triage and deeper framework-driver inspection are later, independently
shippable gates. They do not block the native core above.

Success is not measured by replacing every debugger command. It is measured by
the acceptance scenarios in section 12, by structured contracts that distinguish
"not present" from "could not read", and by keeping the raw escape hatch for
everything outside the common path.

## 2. Constraints carried from this repository

Every gate obeys the existing architecture rather than creating a second path
around it.

- A debuggee session still owns one worker process and one `DebugEngine`, and every
  new DbgEng call runs on that worker's engine thread. `SetInterrupt` remains the
  only approved off-thread DbgEng entry point.
- The supervisor never constructs or touches a `DebugEngine`. Pure analysis may
  live in engine-free modules, but target reads and context changes stay in the
  worker.
- Prefer typed `dbgscope` APIs. Parse debugger or extension text only where DbgEng
  exposes no typed primitive, retain the source text, and make parser uncertainty
  visible in the result.
- Every new structured tool returns `structuredContent` on success and failure,
  rejects unknown fields, uses the existing stable error categories, and declares
  honest MCP annotations.
- Every unbounded listing needs a limit, totals or continuation state, and an
  explicit truncation/coverage field. A deadline that expires produces a partial
  or not-run result, never a deceptively empty answer.
- Target-changing or context-changing raw commands continue to use the existing
  handle/fingerprint safeguards. Typed additions must not weaken them.
- Tools must refuse unsupported target kinds or architectures by name. A dump,
  live user process, live kernel, TTD trace, capture-only session and managed
  Secure Kernel facade do not all support the same questions.
- Re-derive the `tools/list` and byte-budget goldens at every surface change. Do
  not copy a byte or token count into prose without a test that keeps it current.

## 3. Public-surface strategy

The all-tools surface is already large. The plan therefore extends an existing
tool when its result can remain semantically stable, introduces a composite when
one workflow would otherwise require many tools, and adds a new tool only when the
operation has a distinct safety or result contract.

Candidate boundaries to settle in W0:

| Need | Preferred surface shape | Reason |
|---|---|---|
| Thread inventory | Make `threads` structured while preserving its text rendering | The existing tool already owns the name and workflow |
| A stack from another thread | Add an optional context selector to `backtrace` | Result remains one `StackTrace`; no union is needed |
| All-thread analysis | `hang_triage`, not `backtrace { all: true }` | A bounded composite needs per-section status and totals |
| Process inventory | New `processes` tool | No current owner exists |
| Current identity | Extend `current_location` with a full context identity | One reading should identify address space, thread, processor and frame |
| Expressions | New `evaluate` tool | A numeric value and resolution metadata are not command prose |
| Symbols and types | Settle one small query family in W0 | Avoid separate tools for every `x`/`ln`/`dt` spelling |
| Source and locals | Extend location/backtrace where stable; add a locals operation if needed | Source is context-dependent and must name the frame it read |
| Virtual memory | One region/query operation plus a separate bounded search | Listing regions and scanning bytes have different cost models |
| Handles/objects | One target-aware inspection operation initially | User and kernel implementations differ, but the evidence model can be shared |
| Writes | Separate `write_memory` and `write_register` | Their validation, architecture and rollback semantics differ |
| Breakpoint state | Extend the existing breakpoint-management surface | `enable`/`disable` should not create another inventory |
| Event filters | Read and mutation contracts may need separate tools | A read-only listing should not be annotated destructive because another mode writes |
| Dump capture | New `create_dump` tool | It writes a host file and needs explicit file/overwrite semantics |
| Managed analysis | Opt-in `managed` group with a small composite surface | Do not make the default surface pay for SOS parity |

The ordinary default surface should not grow accidentally. W0 records the measured
description-byte change for each candidate design. Prefer extending existing tools
and one composite over many single-command wrappers. A gate that materially grows
the default surface must show that a narrower schema would lose a safety property
or a complete common workflow.

## 4. Context model: the prerequisite

Process, thread and frame selection is hidden mutable debugger state. Many commands
interpret registers, stacks, locals and even virtual addresses through it. That
makes context the dependency for nearly every later gate and the first capability
to build.

### 4.1 Identity

Define a shared structured identity before defining tools:

```text
ContextIdentity {
  system_id
  process: { engine_id, system_id, data_offset?, peb? }
  thread:  { engine_id, system_id, data_offset?, teb? }
  processor?
  frame?
}
```

Fields are optional where the target kind has no such namespace. Engine IDs,
operating-system IDs and kernel data offsets must never be placed in one unlabelled
integer: WinDbg uses all three and a plausible wrong ID is worse than a refusal.
The identity carried in a result is the one the operation actually used, not a
fresh reading taken after restoration.

### 4.2 Scoped selection, not ambient selection

The preferred public contract is an optional `context` selector on operations
whose answer depends on it. The worker:

1. reads the current identity;
2. resolves and validates the requested process/thread/frame;
3. selects it on the engine thread;
4. performs the operation;
5. restores the prior selection on every path where the target still exists; and
6. reports both the context used and whether restoration was confirmed.

This is deliberately not a persistent `select_context` tool in the first slice.
Persistent selection makes a later `registers` or `read_memory` call depend on a
previous model turn and creates the same stale-state failure the session handles
otherwise avoid. Raw `execute` continues to provide `|s`, `~s`, `.process`,
`.thread` and `.frame` for an operator who explicitly wants persistent WinDbg
state. If a measured workflow later proves that scoped selectors cannot express
it, add persistent selection as an explicit mutation with read-back, not by
weakening the default.

A restoration failure must not be hidden. The result returns the answer obtained,
marks restoration unconfirmed, and reports the current identity if it can still be
read. Subsequent context-dependent calls remain possible only when they identify
their context explicitly or after `current_location` establishes it again. W0
decides whether that state needs a session-status flag.

## 5. Delivery gates

The gates are ordered by dependency. Each gate is independently releasable and
must meet its own acceptance criteria before the next gate relies on it.

### W0 — Contract, API and fixture inventory — complete

No production tool lands in this gate.

1. Record the exact raw WinDbg sequences for the acceptance scenarios in section
   12 and the target kinds on which each applies.
2. Audit `dbgscope` for typed process/thread enumeration, current/set context,
   stack-by-thread, symbol, type, source, virtual-region, event-filter, memory-write
   and register-write APIs. Open narrowly scoped upstream work for missing
   primitives rather than reaching through command text where a COM interface
   exists.
3. Settle `ContextIdentity`, `ContextSelector`, ID namespaces, restoration
   semantics and failure categories.
4. Settle candidate tool boundaries from section 3 and measure their schema and
   description costs against `tests/golden/tool_budget.json`.
5. Identify or construct redistributable fixtures: a native multi-thread dump, a
   source/PDB sample, a user-mode deadlock, a high-CPU/spin process, a handle and
   memory-map process, and a small managed dump. Live fixtures remain opt-in.
6. Record support matrices for x86, x64 and ARM64 and for dump/live/TTD/kernel.

**Exit gate:** reviewed schemas, a dependency list split between this repository
and `dbgscope`, fixture hashes and expected facts, and a measured surface budget.
No implementation begins with an unresolved ID namespace or a guessed target
support claim.

### W1 — Structured process/thread/frame context — complete 2026-11-30

Deliver the foundation used by every later context-dependent operation.

- Add typed process enumeration and convert `threads` from a bounded raw `~`
  command into records while preserving the existing human-readable rendering.
- Include current-selection flags, engine IDs, system IDs and available
  PEB/TEB/data offsets. Totals and truncation must make a bounded listing honest.
- Extend `current_location` with `ContextIdentity` and the selected frame where
  available.
- Add the shared worker-side scoped context guard.
- Let `backtrace` accept one explicit process/thread selector and return the
  context used. Keep its result one `StackTrace`; all-thread collection belongs to
  W3.
- Expose the current engine thread ID needed to distinguish the selected thread
  from an event thread, closing `FOLLOWUPS.md` item 59 only after the debugger-tier
  comparison passes.

**Acceptance:** on a multi-thread user dump, enumerate all processes and threads,
walk two different stacks by explicit selector, and prove the original context is
restored after each. Refuse an engine ID supplied in a system-ID field. Repeat the
stack check on a live process and on a kernel dump where the namespaces differ.

**Measured result (Windows ARM64, 2026-11-30):** passed for a live multithreaded
PowerShell process, the full user dump created from it, and the checked-in kernel
dump. The live exception-event comparison also passed after selecting a different
thread with `~Ns`, and item 59 moved to `DONE.md`.

### W2 — Expressions, symbols, types, locals and source — complete 2026-12-01

Build the ordinary symbolic-inspection workflow on W1's explicit context.

- Add a bounded `evaluate` operation for MASM expressions. Return numeric value,
  width, signed/unsigned renderings where meaningful, resolution state, and the
  context used. It is not an arbitrary-command surface.
- Add the smallest symbol query that covers exact resolution, nearest symbol and
  wildcard search. Every result carries module identity plus RVA where it can be
  placed, not only `module!name`.
- Add typed type-layout/value inspection through DbgEng symbols. Separate layout
  facts from a value read at an address; an unavailable PDB is not an empty type.
- Add arguments and locals for an explicit frame. Return optimized-away,
  unavailable and unreadable as different states where the engine can distinguish
  them.
- Add source path configuration and source-line lookup. Extend
  `current_location`, instructions and frames with file/line only where the engine
  resolves it. Never imply that a PDB contains the source text.
- Bound symbol and source work against the caller's clock. A cold symbol server
  must not make a new typed operation silently outlive the MCP call.

Keep `read_memory`'s numeric contract initially: `evaluate` followed by
`read_memory` is explicit and safe. W2 may add an expression alternative only if
the two-call workflow proves materially insufficient and the schema can make
numeric address, expression and image coordinate mutually exclusive.

**Acceptance:** against a matching private PDB, evaluate registers and symbols,
find an exact and wildcard symbol, inspect a structure layout and instance, select
a non-top frame, list its available locals, and map it to source. Repeat without
the PDB and verify every missing fact is labelled unavailable while module+RVA and
native stack analysis continue to work.

**Completed 2026-12-01:** `symbolic_inspection_degrades_explicitly_without_a_private_pdb`
builds both native fixtures with MSVC and passes this acceptance on ARM64. The
fixture also verifies source-backed disassembly and confirmed restoration after
the scoped calls. The no-PDB arm exposed and closed one ambiguity in DbgEng's
scope group: a zero symbol count is reported as unavailable because even a loaded
PDB may be public/stripped and omit its locals. A non-empty scope retains the
per-variable available, optimized-away, unavailable and unreadable states.

### W3 — Hang and deadlock triage — v1 complete 2026-12-02

Add one bounded composite rather than teaching a client to coordinate a dozen
context mutations.

`hang_triage` v1 collects one internally consistent snapshot:

- process and thread inventory;
- bounded stacks for every selected thread;
- current/running/waiting state and wait reason where available;
- per-thread execution time or another explicitly named CPU-use signal where the
  target records it;
- available wait objects and owners; and
- section status (`ok`, `partial`, `unavailable`, `error`, `not_started`) using the
  same independent-section discipline as `driver_surface`.

V1 does not invent a deadlock verdict from two similar stacks. A wait-for cycle is
reported only when concrete owner/waiter edges close one; otherwise the output
contains candidates and coverage. A high-CPU finding names the measured signal and
interval, or says that only cumulative time was available.

V2 adds lock adapters for user critical sections, kernel resources/queued spin
locks, WDF locks and Driver Verifier deadlock evidence. Use typed APIs or structure
walks where available. Where the only surface is an extension such as `!locks`,
retain the bounded raw section, parse only a measured stable subset, record the
extension/build provenance, and mark unparsed or ambiguous rows.

**Acceptance:** a two-thread user deadlock reports the two owner/waiter edges and
one cycle; a spin fixture reports the hot thread without claiming a deadlock; a
normal sleeping process reports neither. A kernel fixture with partial memory
returns useful stacks and a partial lock section rather than a clean result.

**Completed 2026-12-02:** `hang_triage_distinguishes_deadlock_spin_sleep_and_a_recorded_target`
passes on the Parallels Windows ARM64 guest with a two-mutex deadlock, known spinner,
sleeper and reopened full dump. `kernel_hang_triage_keeps_stacks_and_declines_host_wait_chains`
passes against the checked-in kernel dump. V1 reports the kernel and recorded lock
sections as `unavailable`, not `partial`, because no lock provider was run; the
useful stack section answers independently. The CPU signal is explicitly cumulative
100 ns accounting rather than a sampled hot-thread rate.

### W4 — Virtual memory, search, handles and objects — complete 2026-12-02

Fill the gap between raw byte reads and allocator-specific tools.

- Query the region containing one address and list bounded virtual-memory regions
  with base, size, state, protection, type and available backing identity.
- Search a bounded range for bytes, integer/pointer values, UTF-8/ASCII and UTF-16
  strings. Report ranges scanned, holes, matches omitted by the result limit and a
  continuation point.
- Enumerate handles for a process with type, granted access, object address and
  available name. Inspect one handle or kernel object without assuming that an
  absent name means an absent object.
- Add target-specific sections for VAD and PTE/page-translation evidence only after
  their support matrix is measured. Keep virtual and physical addresses labelled
  separately.
- Reuse `walk_memory` and pure engine-free decoders where that preserves holes as
  rows. Do not run arbitrary per-region debugger callbacks as part of a typed tool.

**Acceptance:** compare region totals and protections with an independent WinDbg
reading on x64 and ARM64; find known data on both sides of an unreadable hole;
resolve a known file/event handle; and distinguish an unnamed object, an unreadable
name and an invalid handle.

**Completed 2026-12-02:** `virtual_memory_search_and_handles_keep_holes_and_name_states`
passes against native ARM64 and emulated x64 fixtures on the Parallels ARM64 guest.
The guest has inbox DbgEng but no WinDbg extension pack, so raw `!address` is tried
and its missing `ext.dll` is recorded; the authoritative independent comparison is
the fixture's Win32 `VirtualQuery` snapshot. All three raw region words agree, the
search crosses the no-access page without matching through it, and the handle rows
separate present, absent and invalid evidence. The engine-free handle failure seam
separately proves that host-verified unreadable names do not collapse into the
invalid-handle state.

### W5 — Verified writes, breakpoint state and event filters — complete 2026-12-02

This is the mutation gate and is deliberately after the read-side context and
inspection work.

- Add `dbgscope` typed virtual-memory and register-write primitives. Ordinary
  worker tools use those APIs, not `eb`/`ed`/`eq` or `r reg=` command strings.
- `write_memory` accepts explicit bytes, an address/coordinate contract, optional
  expected old bytes for compare-before-write, and bounded read-back. The result
  carries old bytes, requested bytes, observed bytes and verification status.
- `write_register` validates the architecture's register namespace, rejects a
  subregister ambiguity it cannot model, selects an explicit context through W1,
  and reads the register back before restoring context.
- Refuse target kinds on which a write has no honest persistence or execution
  meaning. Do not silently turn a dump edit into a file patch.
- Extend breakpoint management with typed enable/disable and confirmed read-back,
  closing `FOLLOWUPS.md` item 94. Preserve the existing code/data breakpoint,
  one-shot, pass-count and command support.
- Add typed listing and setting of exception/event filters, including first/second
  chance handling and available process/thread/module events. Keep listing and
  mutation separate if combining them would make a read-only call advertise as
  destructive.
- Decide separately whether typed writes become `debug_batch` actions. Direct
  tools and verification land first; transaction support follows only with a
  concrete rollback workflow and explicit saved old values.

**Acceptance:** on a sacrificial live process, compare-and-write memory, write a
register, observe both through independent reads, and restore the original values.
Exercise stale expected bytes and an invalid register without mutation. Disable and
re-enable a breakpoint by ID. Set an exception filter, read it back, trigger the
event, and restore the prior filter. Close `FOLLOWUPS.md` item 2 only after both
ordinary write primitives pass this tier.

**Completed 2026-12-02:**
`verified_writes_breakpoint_state_and_event_filters_restore_the_target` passes against
native ARM64 and emulated x64 sacrificial processes on the Parallels ARM64 guest. It
compare-writes, independently reads and restores memory and a full integer register;
proves stale expected bytes and an invalid register leave state unchanged; disables,
reads back and re-enables a breakpoint; and installs, observes, triggers and removes a
first-chance exception filter. The native process reports DbgEng's ARM64EC effective
processor type (`0xa641`) while exposing the ordinary ARM64 register bank, so that exact
measured namespace is admitted without treating other unknown processor types as ARM64.
The direct tools remain outside `debug_batch`; rollback semantics for typed writes are
still the separate decision named above.

### W6 — Dump capture and richer live-session startup — complete 2026-12-03

Make capture and repeatable startup first-class without turning the tool into a
general process launcher.

- Add `create_dump` with typed user/kernel content options, explicit output path,
  `overwrite: false` by default, host-path wording, and a result containing the
  final path and available file metadata. Validate command operands before using
  `.dump` where no typed DbgEng method exists.
- State whether a live target continues, remains stopped or is affected by a
  failed capture. A timeout must not claim that no file was written.
- Extend `launch` with optional working directory and environment only after their
  process-creation semantics are implemented without shell interpolation. Add
  child-process policy and launch-suspended behavior as separate measured options.
- Add process discovery for attach; attaching by name must refuse an ambiguous
  match and return candidate PIDs. Evaluate noninvasive attach as its own semantic
  mode rather than a boolean whose limitations are undocumented.
- Preserve the existing `end_session` distinction: attached processes are detached
  and left running, launched processes are terminated, and live kernels are
  resumed/detached through their guarded teardown.

**Acceptance:** capture a chosen user-mode minidump and a richer dump, reopen both,
and verify process/module identity plus the expected difference in memory/handle
coverage. Refuse an existing output without overwrite, report an ambiguous process
name without attaching, and prove working-directory/environment behavior with a
fixture that records them.

**Completed 2026-12-03:** `create_dump` uses dbgscope's typed dump writer and content flags,
defaults to DbgEng-enforced no-overwrite, and resolves the final host path. Completed worker
attempts preserve available file metadata and target execution state on success or failure;
validation/routing failures and timeouts may omit evidence the worker never returned. Minimal and
richer user dumps were created and reopened on native ARM64 and emulated x64; their primary image
matched, while selected private memory and handle evidence appeared only in the richer capture.
Existing-path refusal left the file unchanged.

`attach_process` now accepts exactly one PID or exact case-insensitive executable basename. The
supervisor refuses zero or ambiguous matches before starting a worker, returns candidate PIDs only
in this opener's schema, and passes the selected process's creation time to the worker. The worker
rechecks the name and holds that exact process object through DbgEng's attach commit, so PID reuse
cannot redirect a name-based attachment. `launch` passes an optional working directory, a complete
replacement environment, and an `ignore`/`debug` child policy directly through DbgEng; fixtures
independently recorded the first two, and debugger process inventory plus post-teardown process
state proved the third. Attached processes remain alive after teardown, ignored launch children
remain outside the session, and debugged children are owned by it.

Two options were deliberately not exposed. A suspended DbgEng launch was measured on ARM64 and
never reached the initial stop before the opener timed out, so an unusable field was removed from
dbgscope rather than advertised. Noninvasive attach remains a separate future contract: its stop,
inspection and teardown semantics differ from the existing invasive attach and W6 did not reduce
that distinction to a boolean. The landed upstream dependency is dbgscope #212 at
`3118109a28f94ff4d734f387f3fd0ef5dcc0a18a`.

### W7 — Managed-code triage (opt-in) — complete 2026-12-04

This gate begins with a spike, because exposing unstable parsed SOS prose as a
stable schema would be worse than leaving `execute` as the honest interface.

1. Detect CLR flavor/version, worker bitness and SOS/debugger-extension readiness.
2. Compare SOS command output, debugger data-model access and any stable typed
   interface available on the supported engine. Choose one only after capturing
   versioned fixtures for .NET Framework and current .NET.
3. If a stable contract is viable, serve an opt-in `managed` group with a small
   workflow surface: managed triage (threads, mixed/managed stacks, current
   exception), managed heap census/object/root inspection, and runtime/module
   inventory.
4. Every section carries runtime and provider provenance. A minidump that lacks CLR
   pages produces `unavailable` with the missing prerequisite, not an empty heap.
5. Retain raw SOS commands for the long tail. Full SOS parity, managed breakpoint
   parity and every GC diagnostic are out of scope.

**Acceptance:** x64 current-.NET and x86 .NET Framework fixtures identify the
runtime, exception and managed stack; a rooted object can be followed from heap
census to root; a deliberately small minidump reports the unavailable sections.
The 32-bit fixture must use the repository's x86 worker path rather than loading a
32-bit extension into the x64 process.

**Completed 2026-12-04:** the spike selected a conservative parsed provider, `sos_text_v1`, after
versioned captures showed aligned command shapes on .NET 10.0.15 x64 and .NET Framework 4.8.9032
x86 while neither DbgEng's data model nor dbgscope exposed equivalent typed managed evidence. The
opt-in `managed` group now serves bounded, independently statused triage, heap and object/root
workflows; each section names its runtime, worker architecture, provider version and source
command. Full and sparse current-.NET dumps prove the heap-to-root and unavailable-page contracts,
and the shared .NET Framework fixture proves both dump and live x86 worker routes. Raw SOS remains
the long-tail interface. Provider setup, evidence and limits are recorded in
[`managed-code.md`](managed-code.md).

### W8 — Framework-driver workflows — complete 2026-12-05

Complete the highest-value driver-specific gap after the common native core.

- Implement `FOLLOWUPS.md` item 108 step 2: resolve KMDF file-object and I/O-queue
  callbacks from measured per-version framework state. Extend `driver_surface`'s
  framework section rather than creating a parallel survey.
- Carry WDF framework version, device/queue identity, callback role and
  module+RVA. Refuse an unmeasured layout rather than treating it as the closest
  known version.
- Add UMDF recognition as a distinct target/framework family; recognition is not
  a claim that callback recovery is available.
- Evaluate PnP/power-state, device-stack, outstanding-IRP and Driver Verifier
  composites from measured user workflows. Add only the ones not adequately
  covered by W3/W4 plus raw extensions.

**Acceptance:** identified WDM and KMDF controls prove that WDM dispatch remains
unchanged, KMDF callbacks resolve to the client image with their roles, an unknown
framework version refuses, and a UMDF target is labelled without being read as
KMDF. Close item 108 only with exact-build live or dump evidence.

**Completed 2026-12-05:** `driver_surface` now recovers registered file-object and
I/O-queue callback candidates for the exact measured ARM64
`Wdf01000.sys 1.35.26100.3323` identity, preserving partial per-device evidence and
refusing any one-field identity mismatch before a framework callback-memory read (the surrounding
`driver_surface` survey has already read the driver object and devices). Serial-KD acceptance
resolved `vdrvroot`'s `io_device_control` callback to `vdrvroot+0xa2b0`; the WDM
`mountmgr` control retained its own dispatch and IOCTL map; and an image-target UMDF
probe labelled `WUDFx02000!FxFrameworkEntryUm` without applying the KMDF decoder.
The PnP/power, device-stack, outstanding-IRP and Driver Verifier evaluation added no
new composite: their stable object/stack inputs are already typed, while the remaining
facts are extension-owned, build-sensitive views available through `execute`. The
result contract, exact identity and live evidence are in
[`framework-drivers.md`](framework-drivers.md). Item 108 is closed.

## 6. Result contracts shared across gates

New workflows should reuse a small vocabulary rather than inventing a different
meaning of incomplete for each tool.

- **Identity:** process, thread, frame, module and source facts name the namespace
  and image identity that make them meaningful.
- **Coverage:** listings report total/matched/returned where those counts are
  knowable; scans report address ranges attempted, read, skipped and remaining.
- **Section status:** composites use `ok`, `partial`, `unavailable`, `error` and
  `not_started`. `unavailable` is a target limitation, not a failed call.
- **Absence:** `not present`, `not captured`, `unreadable`, `not resolved` and
  `not asked` are distinct states wherever they lead to different next actions.
- **Mutation:** report requested state, prior state where read, observed state after
  the call, verification status and uncertainty after timeout/interruption.
- **Context restoration:** every scoped operation reports the context used and a
  restoration failure; no result silently describes one context while leaving
  another selected.
- **Provenance:** parsed extension or SOS evidence names the provider, command and
  available build/version. Typed DbgEng evidence does not pretend to be extension
  output.

Render human-readable text from these same records, as `modules`, `backtrace` and
the structured triage tools already do. Do not maintain a second interpretation
only for prose.

## 7. Implementation layout

The expected code shape is incremental rather than one new subsystem.

- `src/proto.rs`: new engine operations and shared context selectors.
- `src/structured.rs`: context, process/thread, symbolic, hang, virtual-memory,
  handle, mutation and capture result types beside their existing peers.
- `src/worker.rs`: all DbgEng interaction, scoped context guard, deadlines and
  target-kind refusal.
- `src/server.rs`: request schemas, operand validation, MCP annotations and routing.
- Engine-free modules for analysis that can be tested with fake inputs, proposed as
  `hang.rs`, `memmap.rs` and `managed.rs` only when the gate needs them. Do not make
  a module solely to hold a tool handler.
- `dbgscope`: typed COM primitives missing from W0's audit. Move the dependency pin
  only with an upstream test for each primitive.

One implementation may construct a context guard per operation, but it must not
nest independent guards that restore in the wrong order. A composite such as
`hang_triage` owns one outer baseline and performs all per-thread selection under
it.

## 8. Testing strategy

### 8.1 Plain `cargo test`

Every gate adds focused unit tests beside the code it covers, without a live
debugger, symbols or network:

- ID-namespace and selector validation;
- context-guard state-machine tests, including target loss and restoration failure;
- bounded-list and continuation arithmetic;
- parsers over immutable, version-labelled extension captures;
- section-status aggregation and no-false-verdict cases;
- write compare/read-back decisions against a fake address space; and
- schema tests for mutual exclusion, unknown fields and stable failure branches.

### 8.2 Protocol smoke

Update `tests/golden/tools_list.json` and `tests/golden/tool_budget.json` for every
surface change. `tests/mcp_smoke.rs` must cover:

- the advertised schemas and annotations;
- structured success and failure branches;
- surface narrowing and off-surface refusals;
- no leaked tool names in narrowed instructions; and
- existing transport/protocol negotiation.

### 8.3 Opt-in debugger tier

Add small, independently enabled tiers rather than one environment variable that
requires every fixture:

- context/source dump tier;
- user hang/live-process tier;
- memory/handle tier;
- mutation/filter tier;
- dump-capture tier;
- managed tier; and
- KMDF tier.

Each tier records engine build, OS build, target architecture, fixture hash, PDB
identity and exact expected facts. A dated live capture supports its documented
build; it is not universal evidence for every Windows version.

### 8.4 Required checks per production gate

Run:

```text
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Run `tests/mcp_smoke.rs` at its documented tier for dependency, schema or protocol
changes. Run the relevant opt-in debugger acceptance on Windows before claiming a
live workflow complete. A macOS cross-check or offline fixture does not replace a
DbgEng acceptance run.

## 9. Documentation and playbooks

Every shipped gate updates only the documentation it changes:

- `README.md` tool table and walkthrough index;
- `docs/tool-surface.md` measured surface figures;
- `docs/structured-results.md` for new shared result contracts;
- `docs/limitations.md` for target/architecture/provider boundaries;
- `docs/sessions.md` for context and new live-session semantics;
- `docs/smoke-test.md` for opt-in acceptance;
- `skills/windbg-debugging/live-and-kernel.md`, `crash-dump.md`, `heap-walking.md`
  or `setup.md` where a workflow changes; and
- a hang/deadlock walkthrough after W3, plus managed and KMDF walkthroughs only
  after their live acceptance.

Close existing follow-ups only when their stated evidence exists. In particular,
W1 may close item 59, W5 may close items 2 and 94, and W8 may close item 108. Do
not duplicate those items under new numbers while this plan is the roadmap.

## 10. Security and operational rules

- Dump paths, source paths and symbol paths refer to the debugger host. Results say
  so, and no tool expands an untrusted target string into a host path.
- `create_dump` never overwrites by default and never chooses a broad directory.
- Attach-by-name reports ambiguity; it does not pick the first privileged process.
- Memory/register writes require explicit target coordinates and are annotated
  destructive. No automatic exploit-state injection is part of this plan.
- Memory searches and handle listings can disclose target secrets exactly as raw
  memory reads can. No result claims to redact target data.
- A source or symbol server may reach the network under the debugger host's
  configuration. Tools report that dependency rather than silently changing it.
- Extension and SOS loading occurs only in the worker that owns the session. A
  provider crash costs that session, not the supervisor or another debuggee.

## 11. Risks and decisions to make early

| Risk | Required mitigation |
|---|---|
| Engine ID, system ID and kernel address are confused | Label every namespace in schema and test cross-namespace refusal |
| A scoped read leaves the wrong thread/frame selected | One outer context guard, confirmed restore, explicit failure state |
| Direct symbol/type calls block on a cold server | Bounded `dbgscope` APIs or honest documented residual bound before shipping |
| Localized/versioned extension text breaks a parser | Prefer typed APIs; retain raw evidence and version parser fixtures where unavoidable |
| All-thread/region output overruns model context | Caps, totals, filters, continuation and compact composite summaries |
| A timed-out mutation actually landed | Read-back where reachable; otherwise report uncertain and never auto-retry |
| Surface growth harms local-model use | W0 budget measurement, extend existing tools, keep managed opt-in |
| Managed tooling promises SOS parity | Ship only measured composite workflows with provider provenance |
| Context selection changes virtual address meaning | Require process+thread coherence and validate their relationship before reads |
| A dump capture partially writes a file | Report outcome as uncertain/partial, do not delete or overwrite it automatically |

Two decisions are intentionally left to W0 rather than hidden in implementation:

1. Whether a restoration failure merely marks the result or also puts the session
   in an explicit `context_uncertain` status until a fresh identity is selected.
2. Whether source/type/symbol queries fit one operation family without becoming a
   mode-heavy tool whose schema is harder to use than three small tools.

## 12. End-to-end acceptance scenarios

These scenarios are the release test for the plan, not illustrative examples.

### A. Native crash dump, private symbols

Open a multi-thread user dump; enumerate processes/threads; inspect two stacks;
select a non-top frame through a scoped call; evaluate a local and a structure;
join the frame to module+RVA and source; verify the original context afterwards.
Repeat without the PDB and confirm graceful loss of names/source/locals.

### B. User-mode deadlock and spin

Attach to a disposable two-lock deadlock and capture one `hang_triage` result that
names both edges and the cycle. Run the same call on a one-thread CPU spin and on a
normal sleeper; report the hot thread only in the spin and a cycle only in the
deadlock. End each session without leaving the process unexpectedly stopped.

### C. Memory and handles

Launch a fixture that reserves, commits and protects known regions; creates named
and unnamed handles; and places search values around an unreadable page. Query the
regions, continue a bounded search past the hole, and inspect each handle outcome.

### D. Verified mutation and event policy

On a sacrificial process, arm a breakpoint, disable/enable it, set an exception
filter, compare-and-write memory, write a register, trigger the stop, then restore
all prior values and filter state. Record read-back at each mutation. Inject a
timeout after dispatch and verify the result never claims the write did not land.

### E. Capture and reopen

Create two dump profiles from one process, reopen them as separate sessions, and
compare identity and expected memory/handle coverage. Exercise existing-file,
invalid-path and interrupted-capture outcomes without automatic cleanup.

### F. Managed exception and heap root

Open current-.NET x64 and .NET Framework x86 fixtures. Identify runtime, managed
exception, managed/native stack and one rooted object. Open a small dump lacking
heap pages and verify that the heap/root sections are unavailable rather than
empty.

### G. WDM/KMDF controls

Run `driver_surface` on an identified WDM driver and on an exact-build KMDF driver.
The WDM dispatch remains its own; the KMDF result names framework version, device,
queue and client callbacks. An unmeasured framework version refuses callback
recovery while preserving the already-supported framework recognition.

## 13. Recommended release sequence

Ship the work in four releases rather than holding everything for one surface
change:

1. **Context release:** W0 and W1. This is independently useful and removes the
   hidden-state blocker for every later workflow.
2. **Inspection release:** W2, W3 v1 and W4. This delivers source-level native
   debugging, hang snapshots and generic memory/handle inspection.
3. **Live-control release:** W5 and W6. Keep mutations and host-file creation
   together under the stricter live acceptance and security review.
4. **Ecosystem releases:** W7 and W8 independently. Managed debugging and KMDF
   callback recovery have different dependencies and neither should delay the
   common native surface.

Within each release, land pure result/analysis types and offline tests first,
typed `dbgscope` primitives second, worker wiring third, public MCP surface and
goldens fourth, and live acceptance/documentation last. A gate remains incomplete
until that last evidence exists even if its production code has landed.

## 14. Non-goals

- Wrapping every WinDbg command or extension in its own MCP tool.
- Replacing `execute` or `dx` as escape hatches.
- A debugger UI, source editor, watch window or persistent workspace.
- Symbolic/concolic input synthesis or automatic exploit-state construction.
- Automatic mutation based on a triage finding.
- Full SOS, WDF extension or Driver Verifier command parity.
- Pretending incomplete dumps contain live-only state.
- Adding another process that constructs a `DebugEngine`.
- Adding any new off-engine-thread DbgEng call.

The plan is complete when the core acceptance scenarios A–E pass on their stated
targets and the resulting surface remains within its measured budget. Scenarios F
and G close their own opt-in ecosystem gates when their provider- and build-specific
evidence is available.

**Closed 2026-12-05:** scenarios A–G have the evidence recorded in W1–W8, the measured surface is
within its enforced budget, and the named follow-ups are closed. W3 v2 lock adapters, noninvasive
attach, broader WDF/Driver Verifier parsing, and other work explicitly described as future or
outside the roadmap do not reopen this plan; any such work starts from a new scoped follow-up.
