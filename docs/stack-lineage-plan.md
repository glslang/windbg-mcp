# Stack lineage and shadow-stack coherence for windbg-mcp

Prepared 2026-10-28; revised 2026-11-07 during M4 implementation. This is the
delivery plan for a read-only debugger tool that finds inconsistencies in a
thread's apparent call lineage. Its first target is stack moonwalking and the
family of synthetic, desynchronised, truncated and replayed-stack techniques
derived from it.

The important limit is in the first sentence: this is an **inconsistency
detector**, not an authenticator. A coherent snapshot is not proof that the
recorded control flow really happened. The tool may report an anomaly, report
that it found no anomaly within measured coverage, or report that the evidence
was insufficient. It must never turn the last two into “genuine” or “clean.”

The work is measurement-gated. Milestone 0 establishes how the installed
DbgEng exposes CET state and how its raw stack frames align with a real shadow
stack. No public schema or comparison core lands before that gate passes.

## 1. Scope and decisions

### 1.1 What the tool does

The tool examines one stopped thread at one point in time and collects
independent evidence:

- the raw unwind chain, including return and stack offsets;
- whether unwind metadata covers each frame;
- whether a return address is consistent with a decodable call site;
- where available, whether the ordinary return sequence agrees with the
  hardware shadow stack;
- where available, whether the apparent origin agrees with independently
  recorded thread-start information.

Each signal keeps its own status and raw evidence. One unavailable signal does
not erase a positive anomaly from another. Conversely, incomplete evidence
prevents a “no anomaly observed” assessment.

The tool is useful to both sides of an authorised investigation: a defender can
inspect a suspicious stopped thread, and a red-team operator can ask whether a
test stack leaves an inconsistency this detector can see. It does not construct,
install or execute a spoof.

### 1.2 What it does not claim

- It does not prove historical execution from a single snapshot.
- It does not detect an ephemeral spoof after the thread has restored its
  original stack. The target must be stopped while the crafted stack is active,
  or inspected at such a point in a TTD trace.
- It does not promise to catch a replay or cloned/template stack whose ordinary
  and shadow state are both coherent.
- It does not equate valid `.pdata` with genuine execution. SilentMoonwalk is
  designed to present unwind-coherent synthetic frames.
- It does not call a thread malicious merely because its stack is corrupt or
  because an unsupported transition confused the analyser.
- V1 does not cover kernel CET, WOW64, x86, ARM64, remote processes, every dump
  format or every DbgEng build.

Temporal rigidity across repeated calls is a separate V3 investigation. It
requires repeated samples or TTD travel and is not part of the snapshot tool.

### 1.3 Technique coverage

The design is organised around evidence, not hard-coded family names:

| Technique shape | Likely V1 evidence | Limit |
|---|---|---|
| SilentMoonwalk-style synthetic/desynchronised frames | Shadow mismatch while the synthetic chain is active; possibly a call-site contradiction | Its unwind metadata may be fully coherent, and carefully selected call sites may also pass |
| Return-address truncation or a single planted frame | Raw-chain termination, call-site contradiction or shadow mismatch | A snapshot taken after restoration sees nothing |
| Crafted stack with valid unwind entries | Shadow and call-site evidence | `.pdata` presence is expected and is not authenticity evidence |
| Runtime unwind-table mutation | Possible unwind/image inconsistency in a later signal | V1's DbgEng unwind query may consume the same modified metadata and agree with it |
| CET-coherent continuation/replay | Possibly no snapshot contradiction | A coherent result is an explicit detection limit |
| Cloned/template stack | Possibly no snapshot contradiction | Needs independent origin or temporal evidence; rigidity is V3 |
| Any technique with CET disabled or state absent from the dump | Structural, call-site and origin evidence only | Shadow status is unavailable, so a clean aggregate is not earned |

The table describes expected evidence, not guaranteed catches. Each named
technique has variants, and a future variant may deliberately satisfy a signal
listed here.

### 1.4 Public-surface decisions

The public tool is named **`stack_lineage`**. That name covers all of the
signals; `shadow_lineage` would overstate the availability of CET evidence and
understate the non-CET checks.

`backtrace` remains unchanged. There is no `lineage: bool` flag:

- lineage has a materially different result model;
- the proposed “cheap” checks are not data `backtrace` already fetches;
- TTD `ThreadCreate` data is currently raw data-model output and is not
  available on ordinary live and dump sessions;
- a flag would make `StackTrace` carry an optional second analysis product.

One dedicated tool changes the golden tool count from 89 to 90. Adding a
parameter to an existing tool would never add another tool count. Description
and group byte figures are re-measured when the surface lands rather than
predicted here.

The first public version accepted only:

```text
stack_lineage
  session_id : string | null
  frames     : integer | null    // default 32, maximum 256, as backtrace
```

M4 adds state-neutral named-thread selection:

```text
  thread_system_id : integer | null
```

Omitting it analyses the already-selected current thread. Supplying it resolves
an operating-system TID through dbgscope's typed thread inventory and selects
the matching engine id under a debugger-context guard that restores the prior
process, thread and scope. M5 adds `context: current | stored_exception`;
`current` remains the default because current and faulting are different
contexts, and the stored event defines its own process and thread.

## 2. Technical corrections that shape the plan

### 2.1 CET is XSTATE or a debugger register, not three appended fields

The Windows 11 SDK used by this repository does not append
`ShadowStackPointer`, `ShadowStackPointerLimit` and
`ShadowStackPointerCommitted` to the 1,232-byte x64 `CONTEXT`. It defines user
CET state as the `XSTATE_CET_U` component, whose
`XSAVE_CET_U_FORMAT` carries `Ia32CetUMsr` and `Ia32Pl3SspMsr`.

The `dbgscope` `SCOPE_CONTEXT_SIZES` ladder proves only which buffer size
`GetScope` accepts. It does **not** prove that DbgEng returned XSTATE, that CET_U
was requested, or that bytes beyond the base context are valid. Context length
alone is therefore not a CET test.

Milestone 0 tries the narrowest typed routes in this order:

1. `DebugEngine::integer_register("ssp")`;
2. another typed DbgEng register/evaluator primitive if `ssp` is a pseudo
   register rather than an `IDebugRegisters` entry;
3. an explicitly initialised and validated XSTATE route, only if DbgEng actually
   supplies CET_U through it;
4. `dps @ssp` or `r ssp` only as a measurement oracle, not as the production
   parser.

The production route must report the difference between:

- CET policy disabled;
- CET policy enabled but this thread has no usable SSP;
- the debugger/dump did not preserve the state;
- the state was present but malformed;
- the shadow memory was not readable.

### 2.2 Policy and active thread state are different facts

`ProcessUserShadowStackPolicy` describes process policy. It includes
compatibility, strict and audit-related behaviour; it is not faithfully modelled
by `enforced | opt_in | disabled`.

An SSP describes the stopped thread's active processor state. Policy does not
substitute for an SSP, and an SSP does not reproduce every process-policy flag.
They are reported separately.

For a local live process, policy may be read by opening the debuggee process and
calling `GetProcessMitigationPolicy` in the worker. It is a typed host API, not a
debugger command. Dumps and traces need a different evidence source or report
the policy as unavailable.

Policy is context for interpreting evidence, not a prerequisite that suppresses
an otherwise valid structural finding.

### 2.3 The matcher needs raw frames

`structured::FrameInfo` is an attribution coordinate. It deliberately omits the
raw `dbgscope::StackFrame` fields needed here:

- `return_offset`;
- `stack_offset`;
- `frame_offset`.

The worker must preserve those raw fields in an internal lineage record while
also producing the usual `FrameInfo`. It must not call `backtrace()` and try to
recover them from its rendered `Output`.

The expected ordinary return sequence is derived from measured, eligible raw
frames. A shadow stack is a sequence of return addresses, not a sequence of
`FrameInfo.address` values. The exact first eligible frame, direction and
transition rules are outputs of Milestone 0 rather than remembered assumptions.

### 2.4 Unreadable memory and a mismatch are different

`dbgscope::read_memory_bounded` reads a contiguous range and returns partial
data or a short-read error at a hole. It is not a hole-skipping walker.

Shadow collection reads only a bounded window from SSP: enough entries for the
requested frame count plus a small, measured transition allowance. It reads
page-sized pieces independently so a failed page is recorded as a read gap and
a later page can still be inspected. A read gap is never emitted as an
unmatched shadow entry.

### 2.5 Snapshot coherence is not provenance

Intel CET makes ordinary near `CALL` push the same return address on both stacks
and makes `RET` compare them. That makes a mismatch strong inconsistency
evidence. It does not make a match historical proof.

Windows also validates context continuation through the existing shadow stack
and/or EH continuation metadata. The plan therefore does not assume that
`NtContinue` blindly writes arbitrary coherent ordinary and shadow stacks.
Continuation paths are measured as controls and documented as a detection
limit, not called a legitimate technique or a guaranteed bypass.

## 3. Evidence and verdict contract

### 3.1 Per-signal status

Every signal has one of:

- `pass` — the check completed and found no contradiction;
- `anomaly` — the check completed and found a contradiction;
- `unavailable` — the target or dump could carry the evidence, but this session
  did not expose it;
- `not_applicable` — the check does not apply to this target/profile;
- `error` — the check was applicable and attempted, but the query failed.

`unavailable`, `not_applicable` and `error` are never folded into `pass`.
Each signal carries a reason and the raw observations needed to reproduce its
conclusion.

### 3.2 Aggregate assessment

The aggregate is:

- `anomalous` when at least one high-confidence signal establishes a
  contradiction, even if other signals are unavailable;
- `no_anomaly_observed` only when every signal required by the selected support
  profile completed without a contradiction;
- `inconclusive` otherwise.

There is no `spoofed`, `plausible` or `clean` verdict. The tool reports
observations about a stopped snapshot, not intent or provenance.

### 3.3 Coverage

Coverage is explicit:

```text
Coverage {
  walked       : u32
  eligible     : u32
  compared     : u32
  matched      : u32
  mismatched   : u32
  unresolved   : u32
  read_gaps    : u32
  truncated    : bool
}
```

The counts are not themselves a verdict. `eligible` says which raw frames the
measured mapping permits the shadow comparison to judge. `unresolved` includes
ambiguous call sites and unclassified transition entries. `read_gaps` is
missing evidence, not target evidence.

### 3.4 Result shape

The planned structured result is:

```text
StackLineage {
  assessment       : anomalous | no_anomaly_observed | inconclusive
  architecture     : string
  context_source   : current | stored_exception
  thread           : ThreadIdentity
  frames_truncated : bool
  cet_policy       : Signal<CetPolicyEvidence>
  shadow           : Signal<ShadowEvidence>
  unwind           : Signal<UnwindEvidence>
  call_sites       : Signal<CallSiteEvidence>
  origin           : Signal<OriginEvidence>
  frames           : Vec<LineageFrame>
  limitations      : Vec<String>
}

LineageFrame {
  frame          : FrameInfo
  return_address : string | null
  stack_address  : string | null
  frame_address  : string | null
  unwind         : FrameUnwindEvidence
  call_site      : FrameCallSiteEvidence
  shadow         : FrameShadowEvidence
}

OriginEvidence {
  start_address          : string | null
  symbol                 : string | null
  displacement           : string | null
  function_start         : string | null
  function_end           : string | null
  matching_frame_indices : Vec<u32>
}
```

Exact nested field names settled in Milestone 1 and are pinned by JSON-schema
tests. Addresses follow the repository's existing padded, lowercase convention.

## 4. Signals

### 4.1 Raw unwind chain

The stack is walked once through `DebugEngine::stack_frames`, one frame beyond
the requested cap so truncation remains exact. Each raw frame is attributed
through the same helper used by `backtrace` and `crash_triage`.

For each instruction and return address, reuse
`DebugEngine::function_extent`, which already asks
`IDebugSymbols3::GetFunctionEntryByOffset` and distinguishes:

- a covering x64/ARM64 unwind region;
- no entry;
- an unsupported layout;
- a failed query.

No-entry is qualification, not an anomaly by itself. Leaf assembly, JIT code
and dynamically registered unwind information need conservative handling.
Presence of `.pdata` is not authenticity evidence.

Additional structural checks may include monotonic stack offsets, alignment and
thread stack bounds, but only after their source and legitimate exceptions are
measured. A failed stack-bound read is unavailable evidence, not “outside the
stack.”

### 4.2 Return call-site coherence

For each eligible return address, inspect the bounded bytes immediately before
it and find instruction decodings that end exactly at that address.

- A unique direct `CALL` can be checked against the next inner frame's measured
  code/unwind region. A mismatch is unresolved while a legitimate tail/thunk
  transfer could connect them; it becomes a contradiction only when separate
  bounded control-flow evidence excludes that path.
- An indirect `CALL` may establish that a call occurred but usually cannot
  establish its dynamic target; it is unresolved, not a pass against the callee.
- No unique decode is unresolved unless the bytes establish a contradiction
  without guessing.
- A valid-looking call site is weak positive evidence only; synthetic stacks can
  deliberately select one.

The decoder uses the target's effective instruction set. V1 enables this signal
only for x64.

### 4.3 Shadow-stack coherence

Once Milestone 0 has established the SSP route and ordinary/shadow alignment:

1. read a capped sequence of shadow entries beginning at the active SSP in the
   measured direction;
2. classify only transition/token shapes that the fixtures established;
3. derive the eligible ordinary return sequence from raw frames;
4. align the two ordered sequences by exact address equality rather than
   assuming frame index equals shadow index;
5. retain ordinary-only entries, shadow-only entries, matches and unresolved
   transitions separately.

An ordinary return with no corresponding shadow return is an anomaly only when
coverage proves the relevant shadow interval was read and its alignment is
unambiguous. An unreadable interval yields incomplete coverage.

Tail calls are not predeclared “gaps.” A tail call normally pushes no new return
address on either stack; the control fixtures decide how DbgEng represents it.

### 4.4 Thread origin

Origin is independent, best-effort evidence:

- local live process: a typed
  `NtQueryInformationThread(ThreadQuerySetWin32StartAddress)` query for the
  current or guarded named thread;
- TTD: a typed and bounded `ThreadCreate` query, not a scrape of the current
  unbounded `ttd_events` rendering;
- dump: documented thread metadata only when the dump actually carries it.

`BaseProcessStartAddress` is removed until a concrete structure/API, meaning and
comparison rule are documented. Generic
`BaseThreadInitThunk -> RtlUserThreadStart` terminal frames do not by themselves
authenticate the application or thread start routine.

Origin unavailable does not erase a shadow or call-site anomaly. Origin match
does not authenticate the intervening frames.

### 4.5 Temporal rigidity

Template rigidity across repeated syscalls is explicitly out of the snapshot
tool. A later V3 may:

- compare several user-selected TTD positions;
- operate on an already captured list of snapshots; or
- add an opt-in execution workflow with its own mutation and stop semantics.

It must not be smuggled into this read-only call as an implied history.

The first feasibility measurement (2026-11-07) followed each return slot to its
last TTD write in the existing six-case fixture. The synthetic case's planted
slot was the only one not written by its own call; all 25 legitimate slots in
the five controls were. This freezes a candidate slot-level signal, not a V3
contract. All legitimate writers were five-byte `call rel32` instructions, the
SEH stop was after the handler returned, and no runtime that legitimately
rewrites returns (for example, .NET thread suspension for GC) was exercised.
A production version first needs typed TTD memory-access records in dbgscope;
the current `ttd_memory` tool renders a constructed `dx` query.

## 5. Target support matrix

| Target | First supported milestone | Initial disposition |
|---|---:|---|
| Local launched/attached x64 user process, current thread | M3 | V1 target |
| Local x64 user process, arbitrary stopped thread | M4 | Requires selector/restore guard |
| x64 user dump | M5 | Capability-based; no OS-version inference |
| x64 TTD trace | Later (gated in M5) | Requires typed position/event evidence and fixtures |
| x86 / WOW64 | Later | `not_applicable` or unsupported by named signal |
| ARM64 / ARM64EC / ARM64X | Later | No x64 decoding or CET_U assumptions |
| Kernel target / kernel dump | Separate design | Supervisor CET has different state/transitions |
| Secure Kernel capture/live/KD roles | Never through this op | Refused by `refuse_op_on_kind` |

Unsupported targets must fail or return a named `not_applicable` profile before
performing architecture-specific reads. They must not produce a mostly empty
result that looks analysed.

## 6. Architecture and engine boundary

The supervisor never touches a `DebugEngine`. All DbgEng access remains in the
worker and on its engine thread:

1. establish target kind, effective architecture, context source and thread;
2. walk and retain raw frames;
3. read typed unwind and call-site evidence;
4. acquire SSP through the Milestone 0-selected typed route;
5. read the bounded shadow window page by page;
6. hand plain values to the engine-free core;
7. render the same structured values returned on the wire.

No new off-thread DbgEng call is introduced. `SetInterrupt` remains the sole
approved exception. Direct host queries such as
`GetProcessMitigationPolicy`/`NtQueryInformationThread` live in the worker and
never in the supervisor. They run only for a live local process: recorded dump
and replay ids are never handed back to the host OS.

A new op is automatically refused on the Secure Kernel roles by their
allow-list, but tests still pin that refusal. Ordinary dump/process/trace/kernel
session applicability is decided explicitly by the support profile, not by
calling all non-live targets “capture-only.”

## 7. Milestones and gates

### M0 — CET and stack-mapping capability spike

**Purpose:** replace the plan's assumptions with measurements. No public MCP
surface and no production verdict code.

**M0 complete (2026-11-06):** the private `--stack-lineage-probe` foreground role,
CET-compatible control fixture, five-case runner and versioned observation format
are described in [`stack-lineage-probe.md`](stack-lineage-probe.md).

**First measurement (2026-11-06):** on the documented Windows 26300 / DbgEng
10.0.29661.1004 host, typed `integer_register("ssp")` succeeded and the five
control cases aligned each readable shadow entry with the same-index raw frame
`return_offset`. A typed Windows extended-context cross-check located CET_U and
its PL3 SSP matched DbgEng's value. A `.dump /ma` round trip preserved that SSP,
the six readable shadow entries and their frame alignment. The stored-event
context remained the 1,232-byte base `CONTEXT` despite carrying the XSTATE flag,
so no appended CET layout is assumed. This authorises M1 for the scoped live x64
current-thread profile; other dump writers and target kinds remain unmeasured.

**Work:**

- build a small x64 CET-compatible control fixture with deterministic nested
  calls and a stable stop point;
- record OS build, CPU CET support, process policy, DbgEng build and target kind;
- enumerate DbgEng registers and probe typed `ssp`;
- compare the selected typed route with WinDbg's `dps @ssp` measurement;
- record `GetScope` acceptance sizes, `ContextFlags`, XSTATE feature mask and
  whether CET_U is genuinely present;
- capture raw `instruction_offset`, `return_offset`, `stack_offset` and
  `frame_offset` beside shadow entries;
- repeat for normal nesting, a tail call, an exception/SEH continuation, a
  thread-pool callback and a fiber or equivalent stack switch;
- create at least one full user dump and record separately whether it preserved
  SSP state and whether it preserved the shadow memory pages.

**Exit gate met:**

- a typed, reproducible SSP acquisition route exists for a live x64 user target;
- a documented mapping says which raw frame returns correspond to which shadow
  entries for the supported control cases;
- missing state, unreadable memory and CET-disabled policy are distinguishable;
- the dump result is recorded as a capability observation, not generalised from
  the Windows version.

If no typed SSP route exists, the shadow signal is deferred. The project may
continue with a structural `stack_lineage` tool only after renaming its support
profile accordingly; it does not parse debugger text in production to preserve
the original promise.

### M1 — Contract, support profile and captured fixtures

**Purpose:** freeze what the engine-free core is allowed to conclude.

**M1 complete (2026-11-06):** `src/lineage.rs` pins the five signal
statuses, three aggregate assessments, coverage counters, the required
live-x64-current-thread signal set and the complete `StackLineage`/per-frame
schema. Captured equivalents of all five M0 controls pass the measured
same-order alignment rule; ambiguity, truncation and gaps have distinct tests.

**Work:**

- turn M0 observations into small captured ordinary/shadow sequences;
- specify eligibility, first-entry alignment, transition handling and mismatch
  confidence;
- freeze the per-signal statuses, aggregate rules, coverage counters and JSON
  names;
- document the live-x64-current-thread required signal set;
- correct the technique matrix to describe signal expectations rather than
  promise named-technique detection.

**Exit gate:**

- every aggregate outcome follows mechanically from per-signal states;
- an unavailable shadow signal cannot produce `no_anomaly_observed`;
- a positive structural anomaly survives an unavailable shadow signal;
- every measured normal control has an expected non-anomalous result;
- coherent replay/template cases are documented as limits rather than catches.

### M2 — Engine-free analysis core

**Purpose:** implement and exhaustively test the evidence rules without DbgEng.

**M2 complete (2026-11-06):** the pure core performs bounded exact-value
sequence alignment, detects ambiguous duplicate mappings, retains
ordinary-only and shadow-only entries, and distinguishes read gaps and each
side's truncation from contradictions. Typed unwind outcomes keep no-entry and
unsupported layouts unresolved. The x64 call-site classifier enumerates every
possible instruction start in the final 15 bytes, accepts only a unique direct
call into the measured inner-frame range, and keeps indirect, incomplete,
overlapping, and possible tail/thunk decodes unresolved. CET-disabled,
SSP-unavailable and malformed-SSP
states remain distinct. Twenty-six debugger-free tests cover these rules and
aggregate precedence; the module has no engine dependency.

**Files:**

- `src/lineage.rs` — sequence alignment, signal aggregation and pure checks;
- optionally `src/shadowstack.rs` if the measured shadow parser is substantial;
- `src/structured.rs` — wire types and schema.

**Tests:**

- complete measured normal chain;
- ordinary-only planted return in fully read coverage;
- shadow-only entry;
- ambiguous alignment;
- unreadable page separated from a real mismatch;
- truncated ordinary and shadow sequences;
- CET disabled, SSP unavailable and malformed SSP as distinct states;
- direct call match, direct call contradiction, indirect call unresolved and
  ambiguous backward decode;
- positive anomaly plus unavailable secondary signals;
- all checks passing versus incomplete coverage.

**Exit gate:**

- `cargo test` passes without a debugger, live target, symbols or network;
- no test invents a tail-call/token rule not captured in M0;
- JSON-schema tests pin the result contract;
- the core consumes plain observations and cannot call a `DebugEngine`.

### M3 — Current-thread live x64 tool

**Purpose:** ship the narrow, useful V1 against a stopped local x64 user process.

**M3 complete (2026-11-06):** `stack_lineage` is a read-only `inspect` tool
routed through `EngineOp::StackLineage` to the owning worker's engine thread.
It refuses recorded, kernel, non-x64/WoW64 and running targets before
collection; reuses the attributed raw walk; reads live CET policy and typed
`ssp`; retains per-slot read failures; and emits unwind, call-site, shadow and
aggregate evidence through the frozen schema. The public-tool runner proves the
stack is identical before and after the call. All five M0 controls reproduce
their exact shadow mappings (6/6, 3/3, 4/4, 5/5 and 3/3) with no anomaly.
Their aggregate is deliberately `inconclusive`: legitimate no-entry unwind
frames and possible tail/thunk call paths remain unresolved. The tool surface
is now 90 tools and its wire/budget goldens are updated.

**Work:**

- add `EngineOp::StackLineage { frames }`;
- refactor the existing attributed walk so `backtrace`, `crash_triage` and
  lineage share attribution while lineage retains raw frame fields;
- reuse `DebugEngine::function_extent` and the existing instruction decoder;
- read the live process's user shadow-stack policy without suppressing other
  evidence if that host query fails;
- acquire SSP through the M0-selected typed route;
- collect a bounded page-aware shadow window;
- add `stack_lineage` to `server.rs` and the `inspect` group;
- update `tests/golden/tools_list.json` from 89 to 90 and add protocol-tier
  schema/refusal checks;
- document that the selected current thread and current stop are analysed.

**Exit gate:**

- the tool is observably read-only and leaves thread, frame and scope unchanged;
- unsupported architectures and target modes are refused by name;
- `refuse_op_on_kind` tests cover every Secure Kernel role;
- `cargo fmt --all --check`,
  `cargo clippy --all-targets -- -D warnings` and `cargo test` pass;
- a live control run agrees with the M0 measurements.

### M4 — Arbitrary live thread, policy and origin

**Purpose:** analyse a named stopped thread without leaving debugger state
changed.

**M4 complete (2026-11-07):** `dbgscope` commit
`d7b30de557ca0b748f7c4fd3c86f0f74fe1f7a90` owns the reusable typed
thread-selection guard. It maps an operating-system TID through
`IDebugSystemObjects`, keeps DbgEng's process-relative engine id separate, and
restores process, thread and scope in that order. Its live tests cover explicit
success, error return, panic unwinding, an invalid TID and a stale guard after
target replacement. windbg-mcp now accepts optional `thread_system_id`, holds
that guard across all collection, and reports both id namespaces.

The shared typed host query reads the selected thread's Win32 start address,
resolves its symbol and typed function extent, and compares that half-open range
with the captured instruction addresses. A match is weak `pass`; no current
frame is `unavailable`, never `anomaly`, because the start routine may already
have returned or tail-transferred. On the five current-thread controls, only
the thread-pool case retained its start routine (`ntdll!TppWorkerThread`, frame
3); all five remained `inconclusive`, and before/after backtraces were
identical. The named-thread thread-pool control selected its non-current main
thread, returned its distinct OS and engine ids, reproduced a 7/7 exact shadow
alignment, and left the original current-thread backtrace unchanged.

**Exit gate met:**

- tests prove selection and restoration on every exit path;
- DbgEng ids and OS tids cannot be confused at the wire;
- a policy-query failure does not suppress other findings;
- thread-origin match is never promoted to lineage authentication.

### M5 — Dumps and TTD

**Purpose:** extend only to persisted targets that demonstrably carry the
required evidence.

**Dump profile complete (2026-11-07); TTD remains gated.** `TargetOrigin` now
keeps dumps and replays separate. The public input explicitly selects `current`
or `stored_exception`; the latter selects the typed event's DbgEng process and
thread ids under the pinned dbgscope debugger-context guard, so those engine
ids cannot be confused with OS ids and process/thread/scope are restored on
success, error and unwind. A full `/ma` positive fixture preserved
typed SSP and all six shadow returns in both contexts (6/6 exact matches). The
checked-in small user-fault dump is the negative fixture: missing or partial
state remains unavailable/inconclusive and the debugger-tier smoke test proves
both context paths leave the original backtrace unchanged.

Dump PIDs/TIDs are never queried through live host APIs. CET policy and origin
are named `unavailable`; SSP absence remains distinct from readable SSP plus
shadow-page gaps. A stored walk is joined to the selected event thread's typed
SSP only after their bounded raw stacks agree exactly; otherwise the join is
unavailable, never anomalous. Kernel dumps and bare image targets are refused
before collection. TTD is not advertised: there is no checked-in replay fixture
and no typed bounded `ThreadCreate` route yet, so accepting it would fail this
milestone's own capability and state-neutrality gates. TTD `1.11.584.0` also
refused every attempt to record the fixture with shadow stacks enabled. The
non-CET temporal trace above therefore says nothing about position-correct
`ssp` or shadow pages; the CET snapshot fixture and TTD temporal fixture cover
separate questions.

**Dump work:**

- distinguish current versus stored-exception context explicitly;
- inspect SSP/XSTATE availability rather than infer it from 1,232 bytes or OS
  version;
- report shadow memory absent from the dump separately from SSP absent from the
  context;
- use documented dump thread-start metadata only where present.

**TTD work:**

- establish whether the selected TTD position exposes a trustworthy SSP and
  shadow memory, using a recorder/replay combination that admits a
  shadow-stack-enabled process;
- add typed, bounded memory-access records before promoting the measured
  last-writer experiment into a production signal;
- add a typed, bounded `ThreadCreate` lookup before using it as origin evidence;
- keep travel outside this snapshot op: it analyses the caller-selected
  position and does not silently move the trace.

**Exit gate:**

- one captured positive and negative fixture exists for every newly advertised
  target kind;
- old/minimal dumps produce `unavailable`/`inconclusive`, never a clean result;
- the operation leaves the TTD position and current thread unchanged;
- target support is capability-based and covered by tests.

**Dump exit gate met. TTD exit gate open:** positive and negative dump fixtures
cover current/stored contexts and restoration; replay work remains the TTD
bullets above and must not be inferred from dump support or from the separate
non-CET last-writer measurement.

### M6 — Adversarial fixture and false-positive matrix

**Purpose:** prove the detector sees an active inconsistency and survives normal
Windows control-flow transitions.

**M6 primitive complete (2026-11-07):** the CET-compatible fixture now links one small
x64 MASM arm whose inner function replaces its ordinary caller return with a
different, real call-return address inside the same typed unwind region. It
does not write the shadow stack and breaks before the mismatched `RET` can
execute. Through the public MCP tool this produced an unambiguous shadow
`anomaly`: four of five eligible returns matched, with one ordinary-only forged
return and the original return retained as shadow-only. The aggregate was
`anomalous` even though call-site and origin evidence remained unavailable.

The PowerShell runner now asserts that result and also asserts that normal,
tail-call, SEH continuation, thread-pool and fiber controls are never
anomalous. An opt-in MCP smoke test builds and runs all six arms under
`WINDBG_MCP_STACK_LINEAGE_FIXTURE=1`, compares every before/after backtrace,
and owns teardown while the synthetic arm is still stopped. No mismatch is
executed and the fixture exposes no reusable spoofing API.

The opt-in Windows fixture is env-gated as
`WINDBG_MCP_STACK_LINEAGE_FIXTURE=1`. Its arms stop at a common observation
point:

1. **control** — ordinary nested calls;
2. **active synthetic stack** — an ordinary return chain contains a planted
   entry while the shadow stack does not, and the process is stopped before any
   mismatched `RET` executes;
3. **normal continuation** — SEH/`NtContinue` control that exercises Windows'
   supported continuation path;
4. **thread-pool/fiber controls** — legitimate transitions likely to expose
   alignment assumptions;
5. **CET unavailable controls** — policy off and a dump without shadow pages.

The fixture is disposable and observed by the tool. It is not a reusable spoof
library. A negative arm may separately confirm that executing a mismatched
`RET` raises the expected control-protection failure, but the detection arm
must stop before that failure so there is evidence to inspect.

**Exit gate:**

- the active planted chain is `anomalous` for the expected raw reason;
- every normal control is `no_anomaly_observed` or `inconclusive` for a
  documented missing signal, never anomalous because of an unexplained
  exception;
- the replay/continuation control demonstrates the stated detection limit;
- `docs/smoke-test.md` records exact prerequisites and commands;
- repeated runs on the supported DbgEng build are stable.

**Primitive exit gate met:** the synthetic arm was repeatably caught for the raw shadow
reason above; all five normal controls stayed inconclusive for their documented
unwind/call-site/origin gaps; the exact opt-in command and prerequisites are in
[`smoke-test.md`](smoke-test.md).

### M6.1 — Genuine Moonwalk-derived capture

**Purpose:** demonstrate the detector against the published multi-frame
desynchronised unwind/control-flow construction, rather than treating one
overwritten return as proof of Stack Moonwalk coverage.

**M6.1 complete (2026-12-05).** The evidence is an operator-run capture of the
BSD-3-Clause SilentMoonwalk PoC at commit
`c9ad49f9d0a0e84c6345a991b82e011b03f6f8a6`, with its source unchanged. Only
the solution/project metadata was retargeted to the Visual Studio 2026 `v145`
toolset, with `ucrt.lib` named for the Release x64 link. The PoC used its default
desynchronised stack (`CALL_STACK_TYPE 0`) and stopped at `USER32!MessageBoxA`.
The two images used the same source/configuration with `/cetcompat` disabled or
enabled and are identified by SHA-256 in the captures.

The path-scrubbed records are
[`stack-lineage-moonwalk-cet-off-20261205.json`](samples/stack-lineage-moonwalk-cet-off-20261205.json)
and
[`stack-lineage-moonwalk-cet-on-20261205.json`](samples/stack-lineage-moonwalk-cet-on-20261205.json).
They retain the executable hashes, source commit, module identities, registers,
upstream `SPOOFER` state, original return slot, 0x1000-byte ordinary-stack
region, paired public `backtrace`/`stack_lineage` results, and continuation
event. A protocol-tier test asserts those facts without rebuilding a spoof from
the detector's own model.

**Measured arms:**

1. `moonwalk_cet_off` — all seven synthetic frames had typed unwind coverage,
   the real caller was absent, and the chain unwound through
   `BaseThreadInitThunk`/`RtlUserThreadStart`. With policy and SSP absent,
   `stack_lineage` honestly returned `inconclusive`: shadow was
   `not_applicable`, all six call sites were unresolved, and origin was
   unavailable. Continuing returned through the first construction and hit
   `MessageBoxA` on a newly selected second synthetic chain.
2. `moonwalk_cet_on_observe` — the same seven-frame shape was fully unwindable,
   but six eligible ordinary returns compared against the hardware sequence:
   two matched and four synthetic returns contradicted it. The one shadow-only
   entry was the hidden `SilentMoonwalk` caller. The aggregate was `anomalous`;
   call-site and origin gaps did not erase the completed shadow contradiction.
3. `moonwalk_cet_on_execute` — after the observation, Windows stopped the
   process at `USER32!MessageBoxA+0x49` with `0xc0000409`, subcode `0x39`
   `FAST_FAIL_CONTROL_INVALID_RETURN_ADDRESS`, reported by DbgEng as a shadow
   stack violation. This is the platform preventing the mismatched return, not
   credit for the detector verdict recorded before execution resumed.

Both observation arms produced byte-for-byte equal structured backtraces before
and after `stack_lineage`. The capture runner owned session teardown. The
existing six-arm primitive/control matrix also remained green after freezing
the genuine-family result.

**What this closes:** the server has now demonstrated that its CET contradiction
signal fires on an active published Moonwalk construction, and also measured
that the CET-off construction is outside V1's reliable detection boundary. It
does not identify the technique or distinguish it from another control-flow
attack, including a ROP chain, that creates the same ordinary/shadow
contradiction.

### M7 — Release hardening and documentation

**Purpose:** make the public promise match the measured implementation.

**M7 complete (2026-11-07):** the served 90-tool surface was re-measured at
141,420 model-visible bytes and 425,930 wire bytes; `stack_lineage` accounts for
1,773 and 9,774 bytes respectively, and the 11-tool `inspect` group is 15,258
bytes. All 28 documented surface figures agree with the running server.

The public guide now gives abridged `anomalous`, `no_anomaly_observed` and
`inconclusive` examples, an action for every aggregate and signal status, the
active-sampling requirement, and a capability-based target matrix anchored by
the measured Windows/DbgEng/x64 host without making that build an allowlist.
The rendered tool answer carries the same next action without expanding the
wire schema. The decision log freezes contradiction-not-provenance semantics;
`FOLLOWUPS.md` items 137-139 give explicit gates for temporal/TTD, non-x64 and
kernel evidence. The release checklist runs the six-arm fixture separately on
a CET-capable x64 host so hosted CI cannot turn missing hardware into a false
green.

**Exit gate met:** strict formatting and Clippy pass; 1,675 unit tests and 185
default MCP smoke tests pass with 29 environment-specific tests ignored; the
pinned Markdown linter reports zero findings across 81 files; and the opt-in
live fixture again caught the planted shadow contradiction while all five
controls stayed non-anomalous and every selection was restored.

**Work:**

- re-measure tool-description and group byte counts;
- add examples showing anomaly, no-anomaly and inconclusive results;
- document sampling timing: inspect while the synthetic stack is active;
- list supported DbgEng/OS/architecture evidence without claiming a permanent
  version boundary;
- add `DECISIONS.md` and `FOLLOWUPS.md` entries for deferred kernel,
  architecture and temporal work.

**Exit gate:**

- public prose never equates coherence with genuine history;
- every result status has actionable guidance;
- unsupported cases point to the missing evidence rather than to a generic
  failure;
- release CI and the opt-in live fixture both pass.

## 8. Milestone summary

| Milestone | Deliverable | Hard gate |
|---|---|---|
| M0 | Measured SSP and frame/shadow mapping | Typed SSP and documented alignment |
| M1 | Frozen evidence/verdict contract | Normal controls and limits specified |
| M2 | Pure analysis core | Offline tests and schema pass |
| M3 | Current-thread live x64 tool | State-neutral V1 and CI pass |
| M4 | Arbitrary live thread + origin/policy | Selector restores all debugger state |
| M5 | Dump and TTD profiles | Capability fixtures for each target kind |
| M6 | Primitive synthetic-stack fixture | Catch planted inconsistency; controls stay clean/inconclusive |
| M6.1 | Genuine Moonwalk-derived capture | Prove the spoof independently, then freeze detector and CET outcomes |
| M7 | Release hardening | Docs, budgets, CI and live runbook complete |

No milestone may claim a later target kind or signal merely because the types
exist. The exit gate is the authority to advance.

## 9. Correctness traps

- **Read failure is not pass.** It reduces coverage and usually makes a clean
  aggregate inconclusive.
- **Unknown does not erase a finding.** A proven mismatch remains anomalous when
  policy or origin is unavailable.
- **Context size is not a CET feature mask.**
- **Policy enabled is not SSP available.**
- **Shadow match is not provenance.**
- **`.pdata` match is not provenance.**
- **Full agreement across all five observations is not absence of
  manipulation**, and this is distinct from the coverage case above. A read
  failure makes a clean aggregate *inconclusive*; an unwind-coherent synthetic
  chain observed without a shadow sequence makes it clean *by contract*. V1
  specifies that outcome, so a coherent chain passing is not a detector gap to
  be discovered by test and cannot fail one.
- **A leaf/no-entry frame is not automatically suspicious.**
- **Tail calls are measured, not special-cased from lore.**
- **An unreadable page is not an unmatched return address.**
- **Current and stored-exception contexts are not interchangeable.**
- **Engine thread id and system thread id are not interchangeable.**
- **A snapshot after restoration cannot reveal an earlier ephemeral spoof.**
- **An authored stack state is not a captured technique.** A fixture whose
  frame chain is written by hand — by the debugger or into a dump — tests the
  implementation against its author's model of the technique, so a wrong model
  yields a passing straw man. Such a fixture is a sweep over stack *shapes* and
  a regression pin; ground truth about what a family member actually produces
  comes from a capture of a real one, obtained rather than written.
- **A dump cannot exercise the five-signal correlation, and the missing two are
  not the CET ones.** Host policy and thread origin come from live host APIs and
  are `unavailable` on a dump, so it reaches three observations. The shadow
  sequence is *not* among the losses: a full `/ma` round trip preserved typed
  SSP and all six shadow returns in both contexts, 6/6 exact (2026-11-07,
  above). Other dump writers remain unmeasured. So "CET needs a live target" is
  true of the *policy* signal and measured false of the shadow sequence, and a
  dump result attributed to the full correlation still overstates it.
- **Kernel CET is not user CET with different addresses.**
- **No fixed-offset context parse is accepted without a header-backed layout and
  a measured DbgEng transport contract.**

## 10. Validation commands

Every implementation milestone runs:

- `cargo fmt --all --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test`

M3 onward also runs the protocol tier in `tests/mcp_smoke.rs`. M6 adds the
explicitly env-gated live fixture. Plain `cargo test` remains independent of a
live debugger, CET hardware, symbols and network access.

## 11. References

- Intel 64 and IA-32 Architectures Software Developer's Manual, shadow-stack
  `CALL`/`RET` semantics:
  <https://cdrdv2-public.intel.com/782149/253665-sdm-vol-1.pdf>
- Microsoft x64 `CONTEXT`:
  <https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-context>
- Microsoft, Working with XSTATE Context:
  <https://learn.microsoft.com/windows/win32/debug/working-with-xstate-context>
- Microsoft, `GetProcessMitigationPolicy`:
  <https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessmitigationpolicy>
- Microsoft, user shadow-stack policy:
  <https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-process_mitigation_user_shadow_stack_policy>
- Microsoft, `/guard:ehcont` and context-continuation validation:
  <https://learn.microsoft.com/cpp/build/reference/guard-enable-eh-continuation-metadata>
- Original SilentMoonwalk description:
  <https://klezvirus.github.io/posts/Stackmoonwalk/>

## 12. Repository cross-references

- `src/worker.rs` — attributed stack walk and engine-thread op dispatch.
- `src/structured.rs` — `FrameInfo`, `StackTrace` and structured-result
  conventions.
- `src/proto.rs` — `EngineOp`.
- `src/engine.rs` — session routing and `refuse_op_on_kind`.
- `src/toolset.rs` — `inspect` group and token-budget measurement.
- `src/walk.rs` — engine-free reader-closure pattern, not a claim that contiguous
  DbgEng reads skip holes.
- `src/savedstate.rs` and dbgscope's
  <https://github.com/glslang/dbgscope/blob/main/docs/unknown-not-absent.md> —
  failure must not become a plausible answer.
- `tests/mcp_smoke.rs` / `tests/golden/tools_list.json` — wire-surface contract.
- `AGENTS.md` / `DECISIONS.md` / `FOLLOWUPS.md` — engine boundary and deferred
  design traceability.
