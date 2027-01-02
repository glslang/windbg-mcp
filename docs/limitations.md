# Limitations & notes

- **TTD is user-mode only** (a Microsoft limitation): kernel debugging and TTD are distinct session
  types — you can't time-travel a kernel target.
- `launch` and `attach_process` stop the target at its initial/break-in point with a live
  process/thread context. (The binding enables the initial-breakpoint event filter — `sxe ibp` —
  which a bare `DebugCreate` host leaves off; without it the target would run free.) Note: on
  Windows 11 `notepad` is a Store app, so attaching by the PID that `Start-Process notepad` returns
  can hit `0xD000010A` (that PID is a transient launcher) — attach to a classic Win32 process.
- `read_memory` takes a numeric/`0x`-hex address only; for register/symbol expressions use
  `execute` with `db`/`dd` (e.g. `db @rip`).
- `processes` currently enumerates the user-mode debuggee processes held by one DbgEng session.
  Kernel process discovery uses a different object walk and identity model, so a kernel call is
  refused rather than returning the wrong inventory; use `execute` with `!process 0 0` until that
  typed path is implemented. `threads` does support kernel targets, where DbgEng's rows are
  processors and each row carries the processor mapping explicitly; its user-mode `process`
  selector is refused there.
- `hang_triage` uses Windows Wait Chain Traversal only for a **live process opened on this host**.
  A dump, TTD trace, remote process or kernel target may carry thread ids that now name unrelated
  host threads, so its wait section is `unavailable` and no deadlock verdict is made. WCT requires
  `SeDebugPrivilege`; the isolated engine worker enables it when its token holds it, and otherwise
  only the wait section is `error`. WCT covers supported Windows wait objects, not every way code
  can stall. In particular, a debugger-stopped critical-section deadlock returned only root thread
  nodes on the measured Windows ARM64 guest; a mutex deadlock returned the two owner edges and
  closed cycle. A missing cycle is therefore “none in this coverage,” never proof that the process
  has no deadlock. Kernel resources, queued spin locks, WDF locks and Driver Verifier evidence are
  not in v1. CPU values are target-recorded lifetime totals in 100 ns units, not a utilization
  sample or a hot-thread verdict. All selected threads share one five-second asynchronous WCT
  budget; a timeout cancels that provider session and leaves the other sections intact.
- The `managed` tools are a **measured SOS-text contract**, not a typed DbgEng/DAC interface. The
  accepted `sos_text_v1` fixtures cover .NET 10.0.15 x64 and .NET Framework 4.8.9032 x86; every
  section therefore carries runtime/provider version and the exact command parsed. A new runtime
  or provider may leave a section `unavailable` or `error` rather than being treated as the nearest
  known output. Use module-qualified raw `!sos.*` commands through `execute` for the long tail.
  Full SOS parity, managed breakpoint parity and every GC diagnostic are outside this surface.
- Managed triage selects the first recognized CLR (`coreclr`, `clr`, then `mscorwks`) and lists any
  other recognized runtimes, but it does not merge or independently inspect multiple runtimes in
  one process. Its managed and mixed stacks are for the debugger's current thread. Sparse dumps
  are sectioned evidence: a captured exception can coexist with an `unavailable` heap or roots,
  and none of those states means the target had no objects or roots.
- SOS must match the target and worker architecture. Current .NET may require
  `WINDBG_MCP_SOS_PATH`; a service cannot assume the interactive user's `.dotnet\sos` directory is
  visible. A 32-bit .NET target requires `x86\windbg-mcp.exe` and a 32-bit engine beside it. The
  opener's `limitation` reports the x64 fallback, which preserves native analysis but cannot load
  a 32-bit SOS. See [managed-code debugging](managed-code.md) and
  [engine setup](install.md#bundling-the-windbg-engine).
- `reachable_from_dispatch` is **x86, x64 and ARM64**, and refuses anything else by name. It
  follows an instruction's control flow, which this build decodes from the encoding for those
  three sets and for no other — so on a target outside them every instruction's flow is unknown
  and any verdict would be about what could not be read rather than about the target. The refusal
  names the machine type and the tools that do work on that target, and deliberately **not** the
  list above: a reader cannot change their target's architecture, and a list repeated into a
  message is one that goes stale the first time a gate moves. Analysis that needs no control flow is unaffected there: `modules`,
  `read_memory`, `backtrace` and `disassemble` all work. **ARM64 answers on all three of these now**, which it did
  not until dbgscope decoded A64's operands: the walk needed only the flow, and `ioctl_map` and
  `driver_hazards` read what an instruction *is* — so those two declined for as long as the
  operands went unread. The gate is still there and still refuses a set whose operands this build
  cannot read; ARM64 is no longer such a set. Measured on `docs/samples/082126-7015-01.dmp`
  (26100, effective machine `0xaa64`): three `nt` routines of 30, 127 and 272 instructions walk
  with **zero** unknown flows, the engine's own rendered branch targets are reproduced from the
  encoding, and `function_extent` reports the same regions `.fnent` prints for both ARM64 unwind
  record forms.
- `reachable_from_dispatch` is a **static** call-graph walk: it follows direct calls and
  cross-function tail jumps but **not** indirect calls through function pointers or unresolved
  compiler jump tables, and it stops at any instruction whose flow it could not decode. So a
  `REACHABLE` verdict is sound (a concrete static path exists, and the path is reported), while
  `NOT REACHABLE` is best-effort within the explored bounds. **A `switch(IoControlCode)` jump table
  is crossed where it resolves**, through the same resolver `ioctl_map` publishes its tables from,
  so the two tools no longer disagree about a handler the switch selects (`FOLLOWUPS.md` item 83):
  an edge admitted there is one that resolver proved, which is what keeps `REACHABLE` sound. Where
  the table does **not** resolve the walk still ends at the jump — pass the specific handler VA as
  `from` to scope past it, or confirm dynamically with a breakpoint + `go`. That scoping narrows
  the **walk** and not the **resolver**, which reads a whole function at a time — but it still
  escapes a resolver bound in the ordinary case, because the walk probes with no tables first and
  asks the resolver only where a path from the scoped start reaches an indirect jump: a handler
  past the dispatch reaches none, so nothing is resolved and no bound of the resolver's can fire.
  Where the handler holds a switch of **its own** the resolver runs over the whole routine again, so
  a cap the *dispatch's* tables spend is reported against the scoped walk — but it no longer takes
  the handler's own switch with it: a pass that hit a cap hands over the edges it proved and says the
  set is short, rather than discarding all of them (`FOLLOWUPS.md` item 90). A `from` in another
  function does not pay this routine's tables at all. **A walk scoped that way says so**, in
  both channels, because the verdict depends on where it began: from one case block a sibling case
  is not reachable, so the same question asked from the function's entry is a different question.
- That walk is bounded by **what is left of the caller's own timeout**
  (`WINDBG_MCP_CALL_TIMEOUT_SECS`, less what it waited its turn on the session) as well as by
  `max_functions` and `max_depth`. The three are different bounds and the report says which one
  stopped it: a walk that ran out of time did *not* explore the graph it was bounded to, so it
  says so rather than reporting that the reachable call graph was fully explored. A recipe cut
  short the same way is labelled `INCOMPLETE`, because a prefix of a recipe is not a weaker
  version of one — satisfying it does not put control on the target. Each disassembly the walk
  runs carries that remaining time as its own bound, so one blocked on a deferred symbol load
  aborts rather than outliving the call that asked for it and pinning the session behind it. So do
  the commands that run *before* the walk: evaluating the address expressions and reading a
  module's base are where a cold symbol server is reached, and a deadline first consulted inside
  the walk is one the caller can outlive before it starts. So do the typed instruction decodes
  underneath it, which check what is left before each instruction
  ([dbgscope#149](https://github.com/glslang/dbgscope/issues/149)) and break into one that waits for
  a PDB when the time runs out. The IOCTL map decodes its dispatch routine through the same path and
  carries the same bound. Where the engine hears no break while it downloads, a download outlasts all
  of these: see *A call that waits for a symbol file cannot always be ended*, below.
- A `NOT REACHABLE` also says when part of the graph it explored **could not be seen**. An
  instruction whose bytes will not read, or whose encoding this build does not decode, stops the
  walk where it is; the report counts those, withholds the claim that the reachable call graph was
  fully explored, and names the remedy. Such an instruction is a **barrier** and is never stepped
  over — skipping it would join the instruction before it to whatever follows and invent an edge,
  which is the one thing a sound `REACHABLE` verdict must never rest on. **A switch it could not
  follow is counted the same way** (`FOLLOWUPS.md` item 89): an indirect jump whose targets the walk
  did not have ends that path where it is, and whatever it reaches — a switch's case blocks, or a
  callee a tail jump goes to — is missing from the graph the verdict is about, so the report counts
  the jumps and withholds the same claim. Not all of them are switches: measured on the ARM64 kernel
  dump, ordinary `nt` routines end at indirect jumps that are tail calls through a register —
  **11** on `nt!ObpLookupObjectName` inside 24 explored functions — so the dispatch switch is the
  case this was filed for rather than the only thing it counts. **The remedies are therefore given
  per case, and the report does not say which case a jump is.** For a jump table that would not
  read they are the resolver cap's own — a specific handler VA as `from`, and on a live kernel a
  module refresh first. For a destination computed at run time neither reaches it and nothing
  static will, so that one is a breakpoint and `go`. Separating the two is not available rather
  than unbuilt: the resolver answers per listing, and per site it has targets or nothing, so
  deciding that a jump *was* a switch is the analysis that did not answer. The count is of **jumps** rather
  than of functions, and it is the walk's rather than the probe's: a switch the resolver answered
  is not among them, and neither is one on a `REACHABLE` proved with no tables at all — those were
  never offered to a resolver, which is the ordinary success inside a dispatch routine. It is
  deliberately one count for three causes, because none of them is a difference a caller can act
  on: a table read and not recovered, an instruction set whose operands this build does not decode
  (so the resolver answers nothing), and a listing in no loaded module (so there is nothing to
  bound a table's reads to) all leave the graph short of the same edges.
- **One kind of unseen edge is not counted, and on ARM64 it is reachable in principle.** The counts
  above are of instructions that stopped the walk and of jumps it ended at. A *branch class the
  decoder does not know* does not stop it: it reads as an ordinary instruction and the walk
  continues along the fall-through,
  which is a real edge, having silently lost the taken one. A64's six branch classes are the Armv8
  baseline, and Armv9.6's FEAT_CMPBR adds a seventh that
  [dbgscope](https://github.com/glslang/dbgscope) does not decode — so on a target using it the
  walk is **incomplete rather than wrong**, and the difference from the bullet above is that
  nothing in the report says so. It never costs a sound `REACHABLE`, which is what the guarantee
  rests on; it weakens a `NOT REACHABLE`, which is best-effort by contract. No target on this bench
  has one, which is also why it is not decoded — masks for an encoding nothing can render would put
  a computed branch destination behind a recollection rather than a measurement.
- `device_security` reads the descriptor a device object **keeps in itself**, which is the one the kernel checks. Every other object in the namespace keeps its descriptor in its `_OBJECT_HEADER`, and a device's header field is **null** -- measured on Windows Server 26100, where `\Device\MountPointManager`'s header says nothing and `!devobj` reports the descriptor that holds the four published ACEs. The reason is the object type's own security method: `Device` carries `TypeInfo.SecurityProcedure = nt!IopGetSetSecurityObject`, which keeps the descriptor in the device object. A tool reading the header's would report every device on that build as carrying none, which is the most permissive answer there is.
- **A device that carries no descriptor is a branch nothing measured has reached, and its advice is unverified.** Where the field is empty this tool reports **only that**, and says in as many words that *whether anything guards the object in its place* is not something it read -- hedged deliberately, since a sentence naming no mechanism can still presuppose one, and a reader who takes "protected by something I cannot see" from it has been misled in the most permissive direction there is. It used to name the holding directory; that is the ordinary account of the mechanism, it has never been measured here, and the tool has no business asserting it while reading nothing to support it. Nor has the branch been reached: on a Windows Server 26100 guest every one of the **231** device objects on every driver chain carries a descriptor, including the **66** that have no name and so cannot be looked up by path at all. So *that* outcome is one whose sentence is owed a measurement rather than a case to plan around -- but do not read this as a licence to ignore the field it arrives in. `security_absent` carries **two** outcomes and the reason string is what separates them: the other is a device that **does** carry a descriptor whose bytes would not read or parse, which is reachable, names the address, and wants that address inspected rather than any directory. A caller branches on the reason, never on the field being present. `FOLLOWUPS.md` item 68 is what settling the unreached half would take.
- `device_security` answers about the **object manager's** gate and not the driver's. An access mask is what the kernel grants on an `IRP_MJ_CREATE`; a driver is free to refuse a caller the descriptor admitted, and many do, so an ACE granting `FILE_WRITE_DATA` says a handle can be opened rather than that a control code will be honoured. The descriptor it reads is the **device object's**, which is what an open **by name** is checked against: without `FILE_DEVICE_SECURE_OPEN` the kernel does not check it when a path *beneath* the device is opened, so a driver that parses its own paths is reachable through a relative open by a caller that descriptor would have refused -- the tool says so where the characteristic is clear rather than leaving it to be inferred. Two counts say what the link search could not check, and they are **not** summable into one: `links_unnamed` counts directory entries the namespace could not name, which were never examined, while `links_unread` counts links that were examined and whose target would not read. What the directory holds is `links_examined + links_unnamed`; a single combined figure satisfies no identity and double-counts. The links it lists are the ones in `\GLOBAL??`, the system-wide DOS device directory; a link in a session's own `\Sessions\<n>\DosDevices` is not searched, those being per-logon with no one answer to give, so a device reachable only that way has an empty list here and is still reachable. A link is matched to a device by its **target path**, case-insensitively and ignoring a trailing separator, which means a link reached through a *chain* of links is not matched -- and that a link to `\Device\HarddiskVolume1\dir` is correctly not a link to the volume. The directory enumeration runs under the call's own deadline rather than only inside it: the walk is polled per entry and per chain link, so a large directory over a slow wire is cut short and reported as a partial search instead of running on after the caller has stopped waiting. It needs a **live kernel target**: a kernel minidump carries no object namespace at all -- the root directory pointer, the type table and the header cookie all read as unavailable -- so there is nothing to walk, and the refusal says that rather than sending someone to check a device name that was correct.
- `ioctl_map` recovers what it can **follow**, and what it could not is in the answer rather than missing from it. It reads compare chains, the `sub`-and-compare form a compiler emits for a rebased switch, and a jump table -- the last only when the bounds check and the table's base were both recovered, the index is the control code itself, and every entry lands in one of the image's **executable sections** (the loader's extent is not that question: `.rdata`, `.data` and the headers are all inside it, so a table matched by accident would otherwise have data addresses published as cases), because a table read at a guessed address or a guessed length is a list of plausible addresses reported as codes the driver accepts, and a switch whose index is the code **shifted** (`shr eax,2`) has several codes reaching each slot with nothing in the walk saying which of them the driver takes, so that jump is left unresolved rather than answered with one of them. **A64 sizes a table's entries to the routine and scales them in the fold**, which is two more things to get right and neither of them fails safe: the ARM64 `mountmgr`'s own dispatch routine has a four-byte `ldrsw` table and a single-signed-byte `ldrsb` one feeding two different `br`s in the same function, and the `add x8,x9,x8,lsl #2` that folds the base in is saying the entries are *instruction* counts rather than displacements. An entry read at the wrong width, read unsigned where the load sign-extends, or added unscaled lands inside the image as readily as the right one -- so each is a rule here rather than something the executable-section check below catches, and a modifier the walk cannot read refuses the table instead of being dropped. The index steps one entry at a time, which is what makes the load's scale and its width the same number and a load where they differ some other array. **A base A64 builds in two instructions is still a base** -- `adrp x8,<page>` / `add x8,x8,#<offset>` is how a page-relative address is formed there, for ordinary globals well inside `adr`'s ±1 MB rather than only in a large driver, and the `add` is followed; what ends it is the *offset landing in a narrow register*, since `add w8,w8,#K` writes four bytes of a 64-bit base and zeroes the rest, so the table goes back unresolved rather than being read at an address execution never formed. Every indirect **jump** it did not follow is listed, so a map with entries there is a **lower bound** on what the driver accepts; an indirect call is not listed, for the reason below. A code computed at run time, or compared inside a callee, is not there at all, and neither is one tested only in **part** -- `cmp r13w,2003h` constrains sixteen bits of a `ULONG` and matches every code sharing them, so it is not reported as a code at all rather than as the wrong one. The control code itself is `[[Irp+0xb8]+0x18]`, traced from the dispatch routine's second argument where the code allows -- which takes a **whole** pointer, so a byte of one read out of `+0xb8` ends the chain rather than continuing it, and a field at a displacement, so `[rax+rcx*4+18h]` is an array element rather than the code -- and taken from the bare `+0x18` displacement where it does not -- `code_proved` says which, and a `+0x18` off an arbitrary register is an ordinary thing for code to do, so an unproved map may be about another structure. A case says where control goes when a code matches; whether the driver **accepts** it is a separate question, answered only where the landing block gives evidence and left open otherwise. A block that sets an NTSTATUS error and returns is a rejection -- including the ordinary shape that stores the status into `Irp->IoStatus.Status` and calls a completion routine first, which is why a call alone is never read as acceptance and a rejection reports no handler, and including one written before the unconditional tail jump a shared epilogue is reached through, that being one path continuing rather than a fact established before the routine chose. A status the case block merely **arrived** with is evidence and not a verdict: storing a default failure into the IRP before deciding and letting each case overwrite it is an ordinary shape, so reading that as every case refusing would take the handler away from every code the driver accepts -- such a case comes back `accepted` absent, which is this saying it cannot tell. What matters is what the routine returns rather than what it loaded: an error overwritten before the `ret` is not a refusal, and neither is one left in the **return register** across a call -- a call returns its own status there, so a driver that means to return one reloads it, which is a thing this can see. A tail **jump out of the routine** ends it the same way, the callee supplying what the routine returns, so a dispatcher that loads a default error before its compare chain and reaches a case through `jmp handler` is accepting that code; a jump that lands back in the same listing is one path continuing and carries the status with it. The IRP's copy is untouched by a call, which is where the ordinary rejection puts it. **That field**, off a register the walk watched the IRP reach, rather than any store: an error-looking constant put in a stack local would otherwise come back as a code the driver refuses, with its handler taken away. Sizes are proven exact or absent, and five things have to hold before a compare counts as an exact length at all: it must be **at the field's width**, since `cmp cx,20h` accepts every length whose low sixteen bits are 32 and requiring 32 of a caller is not what that driver does, its base must be a register this walk watched the IO stack location reach (a displacement is not a type -- `cmp [rsp+10h],20h` is a stack slot), it must be inside the case's own region (`uf` prints regions in sequence, so a case that returns early would otherwise inherit the next one's compare), **exact** means the path continues on equality, which is `jne` -- `cmp length,0` / `je failure` rejects zero rather than requiring it -- and the branch that leaves must be the one that *fails*, since `cmp length,20h` / `jne handler` has the success on the other edge. Everything short of that is still reported, as evidence rather than as a size. A case recovered through a **jump table** has no size at all and no evidence either, whatever its landing block checks: the walk settles what a block knows over the edges the instruction encoding gives it, an indirect jump gives none, and the table that says where it goes is read after the facts have stopped moving -- so the registers on the way into that block are the ones some *other* path left there. `mountmgr` has a landing five table entries and one compare all reach, and lending that compare's registers to the five would publish its length check as the required size of codes whose own path overwrote the register it reads. It answers on **x86, x64 and ARM64**, and refuses an instruction set whose operands this build cannot read -- this needs the immediate a compare holds and the register it is compared against, and without operands a routine's whole compare chain is invisible, so the map would report a driver accepting no codes rather than a question it could not ask. The refusal says so and points at `reachable_from_dispatch`. ARM64 was such a set until dbgscope#170, and three things had to arrive with the operands for the answer there to be worth having: a **layout of its own**, since the structure offsets are x64's but none of the register names are; `movk`, because A64 cannot state a control code in a compare and builds anything above `0xfff` across two instructions; and the rule that operand zero is the destination only where the decoder says it is **written**, since A64 names a store's source first and a store read as a load invents cases out of writes to the field. The structure offsets follow the target's bitness, and on x86 both arguments arrive on the stack, so a code comes from the bare displacement and every case says so.
- `ioctl_map` forgets whatever an instruction **writes**, which the decoder answers rather than this inferring it from a first operand: `xchg eax,r13d` writes both, and `mul ecx` writes `eax` and `edx` while naming neither, so a control code that survived either would be published as a code the driver accepts. A status in the return register is one of those facts and dies with the register, so a block that loads an error and then returns something it computed is not refusing. `ioctl_map` walks a dispatch routine's **blocks and edges** rather than its listing, so a fact reaches a block only along a path that carries it: what a block knows is what every path into it agrees on, and a bounds check holds on the path it admits rather than on the one it rejects. That agreement is reached by sweeping the routine until nothing changes, and the sweeps are **bounded**: a routine that exhausts them leaves beliefs a later path would have taken away, so every case and table resting on one is discarded and `unsettled` says so. A code read off the bare `+0x18` displacement survives that, because it is something a block says on its own rather than something a path carried, and it is already marked unproved. Two things it still decides rather than proves. A slot of a jump table that goes to the switch's **default** is not reported as a code, the default being the bounds check's own branch target: a dense table covers every index in its range and a compiler fills the ones it has no case for, so `mountmgr`'s two 81-entry tables hold 13 codes each. And an indirect **call** is not a dispatch decision and is not listed as unresolved -- a driver reaches its imports that way, so every dispatch routine is full of them. A block no edge reaches -- a listing that begins mid-function -- is read with nothing believed about any register, so a code compared *through* one is not recovered there rather than recovered wrongly; a code compared at the bare `+0x18` displacement needs no register and is still recovered, as unproved. And **both** edges of a conditional branch it cannot decide are taken as live, which is what makes an undecided branch a lower bound rather than a guess -- but a branch whose condition is a **constant** is decided, and only one of its edges is swept. The six self-cancelling idioms (`cmp r,r`, `sub r,r` and `xor r,r`, plus `test r,r`, `and r,r` and `or r,r` over a register holding a literal this walk watched in) fix the zero flag for every request, so an equality branch reading them goes one way whatever the code was and the block on the other edge is read with nothing believed -- the same state a block no edge reaches is read in, with the same two answers: a code compared through a register is not recovered there, and one compared at the bare displacement still is, as unproved. Nothing further is folded: a flag write whose result depends on the **code** -- `sub r13w,8`, which leaves a zero exactly for the codes ending in 8 -- is decided per request rather than once, and deciding it is path sensitivity, which this tool does not have. Nor is a branch that reads a **register** as well as the flags, `loope` being `ZF` and a counter both, so a known flag settles half of it and the edge stays live. No compiler emits any of this, its own branch being what it would break, so a routine with one is hand-written or obfuscated (`FOLLOWUPS.md` item 67, in `DONE.md`).
- **Every name in a rendered answer is escaped, and that is because the target chose it.** A driver's `DriverName`, an object path, a module name, and the library and import names in an image's import table are all strings somebody being *analysed* wrote. Printed raw into a line-oriented result they can add lines to it — a heading, a finding, an ANSI escape — so each goes through `structured::renderable`, which escapes anything that could leave the row it was printed in. Escaped rather than refused: a driver named something hostile still has to be describable. The structured half was never affected, since a JSON string carries a newline without it meaning anything; this is about what a client *shows*.
- **Nothing a target holds is redacted from an answer, and that is deliberate.** A dump, a trace or a live target answers with what is in it — account names, paths, command lines, environment blocks, whatever its memory holds — and every tool returns that as read: to the client, and through it to whatever model the client sends its context to. No scrub is attempted because none would work. What a capture carries is its evidence, a filter would be a guess about which strings are somebody's, and a partial scrub reads as a complete one. The one place anything is masked is this server's own [transcript](./transcripts.md), and what it masks is whatever looks like a **credential** — a KDNET key, a `key=` or `password=`, including one the target printed — so a transcript protects the connection rather than the target's contents, and is not an exact record of what a tool answered. So treat a dump, and anything carrying answers about one, as being as sensitive as the machine it came from, and withhold or scrub it yourself before it leaves your hands.
- `driver_surface` **stops where a device chain leaves its driver**, rather than following it. Each `_DEVICE_OBJECT` says which driver owns it, and a `NextDevice` that points at a device owned by somebody else — corruption, or a driver object written to on purpose — would otherwise have that device's fields and its **security descriptor** reported as this driver's, along with everything after it on that chain. The foreign device is named in the halt and is not listed among this driver's, because it exists and only its membership here is false.
- **On a live kernel, run `modules` with `refresh: true` before surveying a driver.** The debugger's module inventory holds the loads it *saw*, so a fresh attach holds `nt` and little else — measured on a KDNET target: **1** module at attach against **156** after a refresh. Every driver loaded before the attach is then absent from the inventory rather than from the target, and a tool that needs a module extent has nothing to resolve against. `driver_surface` and `ioctl_map` still answer, and answer *worse*: measured on mountmgr, **19** control codes instead of **45**, with both 81-entry jump tables unresolved, because following a table requires the image's executable ranges. The map says so — the tables are listed under `unresolved`, which is what makes a short map read as a lower bound — and the hazard section names the refresh as the remedy. It is not done automatically (`FOLLOWUPS.md` item 72). A refresh carries its own call's clock (item 54), and one that runs out of it leaves the inventory **smaller** than it started -- the engine rebuilds its module list rather than adding to it, so a refresh stopped part-way on the ARM64 bench held 20, 43 or 91 of 181 modules -- which makes it the wrong thing for a composite to start with only part of its budget left. A `modules` call whose refresh stopped says so above the listing, with both counts.
- `driver_surface` is the other three tools' answers joined at one driver object, and **every way each of them can be wrong it is wrong here too** -- the bullets above are its limits as much as theirs, because the IOCTL and hazard sections are `ioctl_map`'s and `driver_hazards`' own results carried whole rather than re-derived. What it adds is a **per-section status**, and the reason it is per-section rather than one verdict is that the four are read from different things and fail independently: a dispatch routine that will not disassemble says nothing about whether the import table read. So `ok`, `partial`, `unavailable` and `error` are four answers and not two, and `error` itself carries two -- a section that tried and failed, and one the survey's shared clock never reached -- which `not_started` above the sections tells apart by naming the first section that did not begin. And `unavailable` is deliberately not folded into `error` -- a target that cannot answer a section is not a failure of the call, and reporting it as one sends a reader to debug the server. Three specific boundaries. It needs a **live kernel target** for the same reason `device_security` does and no other: a driver object is in pool and is reached by walking the object namespace, and a kernel minidump captures neither -- but note that the two sections read from the *image* would answer perfectly well on a dump, which is what `driver_hazards` and `ioctl_map` are for, and the refusal names them. The per-section rule **stops at the driver object**: every section is read from something the driver object points at, so a driver object that will not resolve is the whole call failing rather than four empty sections — because three empty sections is exactly what a driver with no devices, no control codes and no sensitive imports looks like, and the fourth -- an empty dispatch table -- is not something any driver has at all, which is a tell a reader should not have to notice. And a device here carries its descriptor but **not the symbolic links that reach it**: that search lists a whole directory per device, so running it down a chain would multiply the most expensive part of `device_security` by the device count -- `device_security` on one device's path is where the links are, and nothing here should be read as saying a device is unreachable from user mode.
- `driver_surface` gives a device a **path** by listing `\Device` and matching addresses, which answers a narrower question than it looks like. A device with no path is one *that directory* does not hold, and that covers both a device the object manager filed under no name at all and one filed somewhere else -- a directory listing cannot tell them apart, which is why the result names the directory it searched and the rendering says "not in this directory" rather than "unnamed". The distinction is not academic: of the **231** device objects measured on a Windows Server 26100 guest, **66** carry no name in their object header, and that measurement counted headers where this counts a directory, so the two numbers are not interchangeable. Reading the gates is a second pass over the chain, and it runs on the **call's own clock** rather than only inside it: it is several target reads per device on top of the one that discovered the device, so it is polled per device and a survey that runs out reports the devices it did not reach rather than reading on after its caller has stopped waiting. A chain that ended at a **null `DeviceObject`** has established that the driver created no devices, and the directory listing is then beside the point -- so that section is `ok` even where `\\Device` would not list in full, and the rendering says the driver created none rather than that none were read. With devices present the listing matters again, because each of them has a path to be missing. A device the gate pass did not reach keeps the fields the chain walk read and loses only its descriptor's **contents**: that it carries one, and at what address, were read off the device object before the halt, and the third `security_absent` reason states both rather than reporting the question as open -- an open question there reads as the permissive case, which is the opposite of what was established. The device **chain** itself is bounded twice, and the two catch different shapes -- a visited set catches a `NextDevice` ring, and a cap catches a chain whose every link is a fresh address and so never repeats. A device that will not read is reported as **on** the chain and ends it: it is a device this driver created, and what is missing is what it says about itself, so dropping it would report a shorter chain rather than a hole in one.
- `driver_surface` maps the IOCTL handler **only when it is inside the driver's own image**, and says so rather than mapping it otherwise. A `MajorFunction[0x0e]` pointing outside the image is the kernel's stub for a major this driver does not handle, a filter forwarding into the driver below it, or -- the third case, which this used to fold into the other two -- the dispatcher of a **driver framework** the driver binds to; mapping any of them would report another image's control codes as this driver's. Which one it is, the answer now says: see the framework bullet below. `ioctl_map` takes that address directly if it is wanted anyway. The dispatch table is reported **grouped by handler** with every major function accounted for, the null entries included -- the I/O manager fills an unhandled major with its own stub rather than leaving it empty, so a null entry is a driver object that has been written to. How many major functions the table holds is read off the target rather than taken as `wdm.h`'s 28, because the cost of being wrong is reading past the object and reporting whatever follows it as a dispatch routine.
- **A KMDF driver's dispatch table is the framework's, and the driver tools say so rather than reading it as the driver's own.** `driver_surface`, `driver_hazards`, `ioctl_map` and `reachable_from_dispatch` carry `framework` when either independent tell fires: a `WdfVersionBind` import from `WdfLdr.sys`, or every dispatch entry read being in `Wdf01000.sys`. Absence is not a negative, and neither tell implies the other: `WdfDriverInitNoDispatchOverride` leaves a KMDF client's own table in place, while a WDM filter may forward one entry into framework code. `driver_surface` now also reads **registered callback candidates** from KMDF's per-device file-object and I/O-queue state, but only for the exact ARM64 `Wdf01000.sys 1.35.26100.3323` identity measured here (machine `0xaa64`, timestamp `0x13a4411b`, image size `0xd7000`, checksum `0x000dd168`). The answer carries that runtime identity, WDM and `FxDevice` addresses, file-object and queue addresses, queue dispatch mode, callback role, and module+RVA. A build or architecture outside that tuple returns `callbacks.status: unavailable` **before target memory is read**; it is never treated as the closest known layout. Internal object types, sizes, back-pointers and list links are validated, and unreadable, malformed, capped, timed-out or interrupted walks are reported as partial/error evidence rather than as an empty callback set. The candidates are deliberately **not a route table**: a class extension may own a registered method, and a manual queue may be consumed by code registered in none of these slots, so no result claims which routine a particular request reaches or that an absent role means no handler exists. UMDF is recognised separately when code is in `WUDFx02000.dll`; that labels a distinct user-mode framework family and never applies the KMDF decoder. Recognition still begins with an image name rather than an identity, so the matched module remains named for comparison with `images`; only callback recovery is exact-build gated.
- `driver_hazards` is **evidence, not a verdict**, and each of its three limits is a way to reach a
  wrong conclusion from a right answer. An **import is not a call**: the tool reports the call sites
  it found in the code it scanned, and a call through a pointer stored earlier leaves none. An
  **absent import excludes nothing**, because a driver can resolve an export at run time through
  `MmGetSystemRoutineAddress` and leave no import-table entry at all. And a **call site is not a
  reachable one** -- whether the dispatch routine gets there is a separate question, with its own
  tool. There is no decompiler here, so "this driver copies a user buffer without probing it" is not
  a question it answers; what it answers is that the driver imports both, and where each is called.
  What counts as sensitive is a curated judgement rather than a fact about Windows, which is why the
  result carries the version of the list it was scanned with. It answers on **x86, x64 and ARM64**, and refuses an
  instruction set whose operands this build cannot read -- the same operand gate `ioctl_map` has
  and not the reachability walk's flow gate. ARM64 was refused until dbgscope#170; what had to
  arrive with the operands is a family table **per architecture** (x86's `str` is the task register
  and A64's is an ordinary store, so one table reported every store in an ARM64 image as a
  descriptor-table access) and a pass that follows `adrp`/`ldr`/`blr`, A64 having no pc-relative
  memory operand for an import call to name its slot in. `privileged` is the decoder's own answer about an instruction, and
  a sensitive call is named by the import slot inside a memory operand; neither is a question about
  control flow, so on a set whose operands are unread this would report a driver with no privileged
  instructions and no call sites, which is what a clean driver looks like.
- **An executable section is not all instructions, and `privileged` says which of its findings are
  in code the compiler emitted.** The scan decodes each executable section from its first byte to
  its last, and a compiler puts jump tables, string literals, import descriptors, `TraceLogging`
  metadata and alignment padding in `.text` beside the code -- so a linear decode walks those bytes
  and reports what they happen to spell. Four of x86's one-byte port-I/O opcodes are ASCII letters
  (`6c`-`6f` are `l`, `m`, `n`, `o`), which is why the noise is overwhelmingly `insb`/`outsd`.
  Measured on `docs/samples/081226-2187-01.dmp`: across the 34 modules with any findings the scan
  finds 7,515 privileged instructions and **1,512 of them, 20%, are in bytes no unwind entry
  covers** -- half of the 2,994 it actually lists. The concentration is what matters rather than
  the average: `tpm` reports 638 of which 623 are inside `tpm!TraceLoggingMetadata` and its
  neighbours, `DTrace` 880 of which 879 are data, and `nt` 5,535 of which **none** is. What
  separates them with no symbols is the image's own
  **unwind table**: the `RUNTIME_FUNCTION` records the x64 and ARM64 ABIs oblige a compiler to emit
  for the code it generates, carried by a stripped third-party driver exactly as by a Microsoft one,
  and read-only -- so present on a dump for the same reason the code is. Each row's `standing` says what that
  table answered, and three counts partition `privileged_count` between the three standings exactly
  -- `in_function_privileged`, `uncovered_privileged`, `unverified_privileged` -- so an unanswered
  query is never counted as the answer *this is code*. Three
  limits on reading it. **`no_unwind_entry` is a qualification and not a verdict**, having three
  readings this cannot choose between -- data, code nobody emitted an unwind record for, or a table
  that would not read -- which is why those findings are listed and counted rather than dropped.
  The second reading is what settled that, and it is measured rather than hypothetical: on
  `docs/samples/082126-7015-01.dmp`, 240 of ARM64 `nt`'s 1,373 findings have no entry and the first
  of them is `nt!HalpStartupStub`, hand-written assembly whose `mrs x1,DAIF` and `msr daifset,#1`
  are exactly what this tool is for. A filter would have dropped them. **`in_function` is not a guarantee the byte is an instruction**: a jump table
  embedded inside a function's own region is covered by that function's entry, so the table narrows
  the question rather than settling it. And **x86 cannot be asked at all** -- 32-bit Windows has no
  unwind table -- so an x86 image **keeps the whole of this problem**, and says so rather than
  implying a coverage it has not got: measured on `docs/samples/cppthrow-fastfail-x86.dmp`, the
  32-bit `ntdll` reports 10,623 privileged instructions, every one counted in
  `unverified_privileged` and none in the other two, which is the answer it gave before this
  existed. A target whose entry layout
  this build does not decode, and an engine whose query failed, answer the same way. The **call sites** are not exposed to any of this, which was measured
  rather than assumed: all 10,349 of them across the same dump are inside covered regions, a
  slot-relative indirect call in random data being a far rarer coincidence than a one-byte opcode.
  Issue [#303](https://github.com/glslang/windbg-mcp/issues/303) has the evidence.
- **What an image's import table can and cannot name, which is what decides whether a short
  `sinks` is a small driver or a question nobody asked.** Three shapes a sensitive import can take
  that a name-keyed list cannot be matched against, and a fourth directory that is read for none of
  them. A **bound** library leaves its names only in the import address table, which is writable
  and which this never dereferences, so it is named in `unnamed_libraries`. An import by **ordinal**
  carries no name in this image at all, only the number -- so it is counted in `ordinal_imports`
  and **not** in `other_imports`: `other_imports` means *asked,
  and not on the list*, where an ordinal was never asked, and folding the two reported a driver
  importing a sensitive export by ordinal as one holding none. Either channel makes `sinks` a lower
  bound, and `driver_surface`'s section note for this scan says so when either is set. Resolving an
  ordinal is not attempted, and would not always succeed if it were: it needs the exporting module
  loaded and readable in the same session, and then a name to find -- **an export declared
  `NONAME` is in no export-name table**, so for those a name exists nowhere rather than in another
  image, and the count is the whole of the answer there is. It is exact either way. A **delay-loaded** import is not read at all: the reader takes data directories
  0 and 1 (export and import) and never looks at directory 13, the delay-load descriptor table, so
  an API reached through a delay-load thunk is in neither `sinks` nor `other_imports` and **nothing
  in the answer says so** -- the one silent omission of the three, and the reason this bullet
  exists. It is rare on this tool's usual subject rather than impossible: the linker's own
  delay-load helper calls `LoadLibrary`/`GetProcAddress`, which kernel mode does not have, so a
  driver would have to supply a helper of its own -- but the tool scans whatever module it is
  pointed at, and on a **user-mode** image the hole is an ordinary one. And the **export** directory
  is located and deliberately not parsed: nothing here answers a question about what an image
  exports, and `driver_surface` reads a dispatch table from the driver object rather than from an
  export table. What the reader does **refuse** rather than answer is a malformed import table --
  the whole walk returns an error instead of a short list, so a truncated or wrapped name RVA is
  never answered with a fabricated name. That refusal is what 120 modules of
  `docs/samples/081226-2187-01.dmp` were scanned to check during
  [#301](https://github.com/glslang/windbg-mcp/pull/301) (116 parsed cleanly, 4 unreadable, 0
  malformed), and it says nothing about the three above: an import by ordinal or through a delay-
  load thunk is well-formed PE, so a clean parse is not evidence that none was there. Issue
  [#302](https://github.com/glslang/windbg-mcp/issues/302) has the detail.
- On a **dump**, whether a driver's code reads at all depends on whether the engine can obtain its
  image, and the dump's type does not predict it — probe rather than assume. Measured on the
  x64 kernel minidump under `docs/samples/`, with no executable image path set: every code RVA
  probed across `mountmgr` read and the walk returned a complete answer. What a dump never yields
  is a driver's **writable** pages, so the import address table reads as `????` however the code is
  obtained — which is why imports are named from the read-only import lookup table and no slot is
  ever dereferenced. When code will not read, the remedies are a symbol path that can serve the
  image binary (the Microsoft symbol server serves images as well as symbols) or `.exepath` plus
  `.reload /f` for a driver it does not have.
- The **kernel pool** tools (`pool_find_tag`, `pool_chunk`, `pool_census`, `pool_diagnostics`) walk the allocator's own
  descriptors through dbgscope rather than shelling out to `!pool`/`!poolused`, so all four read
  one snapshot and cannot disagree with each other. They need a **broken-in x64 or ARM64 kernel**
  target — ARM64 since dbgscope#179, which lifted the gate after the walk was checked against
  `!pool` block for block on a live ARM64 kernel (`FOLLOWUPS.md` item 96).
  Walking every pool page is expensive, so the snapshot is **cached per session** and reused; pass
  `refresh: true` after letting the target run, or you are reading a photograph of a target that has
  since moved. A walk that does happen is bounded by **what is left of the caller's own timeout**
  (`WINDBG_MCP_CALL_TIMEOUT_SECS`, less what the query waited its turn on the session), so it can
  neither outlive the call that asked for it nor stop early while that call is still waiting; a walk
  cut short still answers, and every result says how much of the pool it reached. `interrupt` ends
  one sooner. `pool_find_tag` can also stop deliberately at a nonzero `stop_after_matches` count;
  that result reports `match_limit_reached`, is not cached, and keeps its counts as floors. A
  cached snapshot still answers instead, with the counts its walk reached — everything, for a
  `complete` walk; what it could read, for a `partial` one. This traversal threshold is
  independent of `limit`, which caps only the rows rendered. A query that reaches the engine with
  no time left to walk in — a call timeout at or under the 15s the reply itself reserves, or a
  long wait behind other work on the session — is
  *refused* rather than run, since a truncated walk is discarded rather than cached; without
  `refresh` it is still answered from the cached snapshot if there is one. Two semantics worth knowing: only *allocated* chunks are indexed by tag (a freed
  chunk's tag is not reliably preserved, so `pool_find_tag` is no way to look for freed memory — ask
  about a specific address with `pool_chunk` instead), and `pool_chunk` reports three outcomes that are
  easy to conflate. A chunk in an explicitly free state (`ReusableFree` or `CachedFree`) is the
  one that means a pointer the target still holds is dangling. **`Allocated` does not mean the
  reverse:** a freed LFH block can wait on its subsegment's delayed-free list, where it keeps its tag
  and is still reported allocated (`FOLLOWUPS.md` item 97). In a dump of a running ARM64 26100.10248
  kernel (2026-12-29) that was 25,485 of 936,577 allocated chunks. `pool_find_tag` lists them and
  `pool_census` counts them, so both run over `!poolused`: by 3.5% for nonpaged allocations there,
  and for the tag `CcBc` by 690 to 12.
  An address **not covered by the
  snapshot** is not the opposite finding: a region the walk never reached looks exactly like
  memory that was never pool, so read the coverage the tools print — and `pool_diagnostics` for
  what was missed — before concluding the pointer never pointed at pool. A span reported
  `Unreadable` is the walk's own limit (a Verifier guard page reads that way) and says nothing
  about whether the allocator freed anything. `pool_chunk` also
  reports the **neighbouring** chunks, which is what tells you what a reclaim would land next to. `pool_diagnostics` returns the walk's own diagnostics filtered by substring: a real walk emits tens of thousands across a hundred-plus categories, so any per-call summary truncates and the one line explaining a specific heap is never in the truncated head — filter by a heap address or a phrase to reach it.
- The **pool trace** (`pool_trace`, `pool_trace_read`) records allocations rather than walking
  them, so it needs a **live** kernel and a target that runs. It reads the allocator's arguments
  where the calling convention puts them — x64's and ARM64's registers, or on x86 the stack at
  the call, where `ExAllocatePool2`'s 64-bit `POOL_FLAGS` takes two slots — and a machine this
  build does not know is refused rather than read as x64. The register readers are measured on
  live kernels, ARM64 on 2026-10-09 and x64 on 2026-10-13, and the readings are in
  `CHANGELOG.md`'s entry for the trace; **the x86 reader is measured against a 32-bit user-mode
  process and not against an x86 kernel**, of which this project's bench has none: the convention
  is the compiler's and is the same in both modes, but no trace has yet been armed on a 32-bit
  kernel (`FOLLOWUPS.md` item 121). It traps only the traced driver's own
  call sites, two breakpoint stops per allocation, each a round trip over the KD link — about 25 ms
  on 115200-baud serial — so it suits a driver's handful of allocations rather than a hot path.
  The call sites are the ones `driver_hazards` finds for `ExAllocatePool`, `ExAllocatePool2`,
  `ExAllocatePool3`, `ExAllocatePoolWithTag` and `ExAllocatePoolWithQuotaTag`. An allocator off
  that list is not traced — `ExAllocatePoolWithTagPriority` among them — and neither are the two
  `Mm` allocators the scan does list, which allocate outside the pool; nor is a call through a
  pointer the scan cannot follow to the import. A site in pageable code that is not
  resident when the trace is armed cannot be read, so it is neither found nor armed — the arm result
  reports those bytes, and running the driver then arming again finds what it brought in. A driver
  with more than the 4 MiB of code the scan reads of any image is refused rather than armed from
  its first 4 MiB. A call
  already in flight when the trace is armed returns to a breakpoint with no call pending and is not
  recorded. The trace's breakpoints are the ones `breakpoints` lists with the command
  `$$ pool_trace <n>` — a comment, which the engine runs as nothing — and that mark, not the id,
  is how it tells its own from a breakpoint that was given one of their ids after something
  cleared it: clearing one stops its site recording, and any breakpoint set afterwards, on the same
  instruction or not, is the caller's and stops. And DbgEng prints `Breakpoint N hit` for every hit, including the ones the trace lets
  through, so the stop that ends a run carries one line per breakpoint stop: about 37 KB for a full
  1,024-allocation trace.
- The **user Segment Heap** tools share that typed decoder. They discover roots by following
  `ntdll`'s process heap list, which is what `GetProcessHeaps` walks. They reach it through the
  process heap's PDB-typed `UserContext`, and check every entry against the heap it names. They do
  not trust the PEB for this. On current Windows `_PEB.ProcessHeaps` names the process heap alone,
  and it is the answer only on a build that keeps no list. A list that cannot be followed makes the
  walk `partial`, with a diagnostic naming where it stopped. They require a stopped x64 user
  target (or a dump with sufficient memory) and the exact loaded `ntdll` PDB. `heap_list` reports
  every root and explicitly separates Segment Heaps walked from classic NT, unknown, and unreadable
  heaps skipped. V1 does not decode classic NT heaps, WOW64, or ARM64; use `!heap` for classic heaps.
  Snapshots are cached per target/PEB/`ntdll` image and invalidated when execution resumes; pass
  `refresh: true` for the final observation after target execution. Allocation `capacity` is always
  allocator-backed, while `requested_size` is optional and appears only when the selected schema
  validates exact unused-byte metadata. `heap_allocations` defaults to `state: allocated`; when
  investigating freed memory, pass `state: reusable_free` or `state: cached_free` explicitly. Two
  further states are gaps rather than chunks: `uncommitted` is address space with no pages behind
  it, confirmed against the memory manager (`QueryVirtual`) rather than inferred from where the
  span lies, and `unreadable` is everything else the walk could not read — memory the process
  does have, *and* memory nothing could be asked about. `unreadable` is the conservative bucket
  rather than a claim, so it alone makes the walk `partial`, and `walk.unreadable_gaps` counts it;
  `walk.uncommitted_gaps` counts `uncommitted`, so what a complete answer forgave stays visible. A
  kernel pool walk cannot be asked that question and counts every span it could not read. Read
  `layout`, `scope`, and `walk` before treating an absent allocation as evidence. The agent workflow is in
  [`skills/windbg-debugging/heap-walking.md`](../skills/windbg-debugging/heap-walking.md).
- **A 32-bit user-mode target is opened by a worker of its own architecture, and what that buys and
  costs is worth knowing before you reach for either.** An extension DLL is loaded into the
  debugger's own process, so SOS on a 32-bit .NET target is reachable only from a 32-bit host: the
  32-bit `sos.dll` will not load into an x64 engine (`Win32 error 0n193`) and the 64-bit one loads
  and then refuses the target (`Failed to load data access DLL, 0x80004005`), the CLR data access
  DLL being paired to the target's architecture as well as the host's. So a 32-bit dump, and an
  `attach_process` on a WoW64 process, are routed to an `x86\windbg-mcp.exe` worker. Nothing about
  that is visible to a client — one server, one handle, one tool surface — and where the worker or
  its 32-bit engine is absent the target **still opens**, on the x64 build, with an opener
  `limitation` saying SOS is unreachable rather than a failure: native analysis of such a target
  works and always has. Two things such a session does not have, and only one of them is about the
  worker. The `heap_*` tools refuse a 32-bit process whichever worker holds it — a 32-bit worker
  sees an x86 machine (*"heap walking supports x64 and ARM64 targets only (machine 0x14c)"*), and
  a 64-bit one sees WoW64, whose 64-bit heaps are the emulation layer's rather than the
  program's — so SOS's own `!dumpheap`/`!eeheap` are the managed equivalent. The other **is** the 32-bit worker's own trade: a live WoW64 `attach_process`
  there sees only the 32-bit half of the process. The emulation layer above 4 GiB (`wow64.dll`,
  `wow64cpu.dll`, `wow64win.dll` and the 64-bit `ntdll`) is what the x64 engine reaches with
  `!wow64exts.sw` and this one cannot — measured on one process, 36 modules against 30. That is the
  right trade when you are here for SOS and the wrong one for debugging the thunk layer itself; for
  both halves, take a `procdump64.exe -ma` capture and open that, which routes to the x64 engine. A
  dump loses nothing, a 32-bit capture never having held the 64-bit side. The engine payload to copy
  is in [`setup.md`](../skills/windbg-debugging/setup.md).
- **`crash_triage` reads a bug check two ways, and keeps them apart.** The code and its parameters
  (`ReadBugCheckData`), the stack, each frame's module, and the crashing process (out of the current
  `_EPROCESS`'s audit name — the full image name, not the 15-byte `ImageFileName` that turns
  `mm_exploit_v5.exe` into `mm_exploit_v5.`) are engine reads. The pool tag, the
  failure bucket, the blamed module and the per-parameter explanations exist nowhere but `!analyze`'s
  own output, so they are extracted from it and confined to the `analysis` object. **Prefer
  `faulting_frame` to `analysis.module_name`**: the frame's `module+RVA` is computed from the load
  base, so it names the driver on any host that can read the dump, while `!analyze`'s attribution
  additionally needs `triage\triage.ini` beside the engine and reports `Unknown_Module` without it
  (`skills/windbg-debugging/setup.md` has the copy step). A missing PDB costs the *function* on
  both — neither answer names one. **Which frame is the culprit is still a guess, though — only the offset is computed.**
  `faulting_frame` is the innermost frame that *could* be a kernel driver: not `nt`/`hal`, not the
  framework layers that sit on a stack on somebody else's behalf (KMDF's `Wdf01000`, Driver
  Verifier), and not a user-mode module — a kernel stack that unwinds past the system call boundary
  runs on into `ntdll` and the caller's own `.exe`, and neither can be a driver. It is still
  positional, so a crash routed through a layer this build does not recognise names that layer
  instead of the driver behind it. The text
  prints `!analyze`'s attribution beside it whenever the two disagree and tells you to settle it
  from `frames`, where every `module+RVA` is sound whichever guess is right. `faulting_frame` is
  **absent** when the whole captured stack is in those images; `faulting_frame_note` then says
  whether that is the crash itself (a `0x9F` watchdog fires on an idle CPU — the culprit is not on
  that stack, and the bug check *arguments* are where to go next) or merely the 16-frame default
  cap, which `frames` raises to 128. `analyze: false` skips `!analyze` for a fast answer of
  everything else. **The call leaves the session exactly as it found it**, which running the same
  `!analyze -v` through `execute` does not: the analysis resets the selected scope to the target's
  default, so a `.frame`/`.cxr`/`.thread` a caller had chosen would be silently discarded — `crash_triage`
  saves that context and restores it (`DebuggerContextGuard`,
  [dbgscope#98](https://github.com/glslang/dbgscope/issues/98)),
  which is why the tool reports itself read-only. The stack it walks is the **default** context
  (the crash, on a crash dump) whenever the analysis ran to completion — running it is what resets
  the scope there — and whatever the session has selected when it did not: `analyze: false`, no
  time left, no `ext.dll`, or a run the deadline cut short before the reset it does partway
  through its output. `analysis.ran` and `analysis.truncated` distinguish them. Needs a kernel
  target
  *stopped at a bug check* — a live kernel that has not crashed yet, and a dump that is not a crash
  dump, are both **refused** with a message saying which of the two they are.
- **`exception_triage` reports three kinds of fact and labels the weakest.** The exception record,
  its decoded code and the stack are reads of the dump. The thrown C++ **type** is decoded from
  MSVC's own `ThrowInfo`/`CatchableType`/`TypeDescriptor` chain, whose layout the compiler fixes.
  The thrown **HRESULT** is located by the `0xAABBCCDD` sentinel a `winrt::hresult_error` carries,
  which no header states — so it comes with `hresult_confidence`, `corroborated` when the type name
  independently said `hresult_error` and `convention` when the sentinel stands alone.
- **The thrown type needs the throwing module's image, and a minidump does not contain it.**
  `ThrowInfo` and everything it points at live in the image's `.rdata`, which the debugger reads
  off the binary on disk — measured: the walk succeeds while the executable is at its recorded path
  and returns `????????` once it is moved aside. So a dump from another machine, or one whose
  binaries have moved, reports no `type_name` and says why in `type_note`, and the HRESULT still
  comes back, because the thrown object is on the *stack* and therefore captured. Neither route is
  a superset of the other; both are tried.
- **A minidump without the faulting module's image unwinds badly on x64, and that is a fact about
  dumps rather than about this server.** (x86 is not affected the same way — its unwind is
  frame-pointer based, and the 32-bit fixture walks its whole stack with the image moved aside.) The unwind data lives in the image's `.pdata`, which a
  minidump does not capture, so the engine reads it off the binary on disk. Measured on the
  checked-in fixture with its executable moved aside: frame 0 is right either way — it comes from
  the recorded context rather than from unwinding — and beyond it the frames alternate between
  resolved ones and frames attributed to no module at all. Every frame's `module`+`rva` is still
  computed rather than guessed, so a *hole* in the attribution is the signal: a walk with one is a
  walk this host could not do, not a stack with an unusual frame in it. Put the binaries where the
  debugger can find them (`.exepath`, or beside the dump) before reading a stack from a dump that
  came from another machine.
- **`0xc0000409`'s dismissal is conditional, because for two subcodes the code's name is the
  literal truth.** `FAST_FAIL_LEGACY_GS_VIOLATION` (0) and `FAST_FAIL_STACK_COOKIE_CHECK_FAILURE`
  (2) are the compiler reporting that a `/GS` guard between a local buffer and the return address
  was overwritten — so stack corruption *is* the finding there, and the summary says so instead of
  leading with "not a stack buffer overrun".
- **The value after the `0xAABBCCDD` sentinel must be a failed `HRESULT`.** The sentinel is four
  bytes with no header behind it, so it occurs by chance; the claim about a hit has always been
  that the number after it decodes, and now that is tested rather than asserted. A
  `winrt::hresult_error` exists to carry a failure, so bit 31 is set in every one — a success code
  or a small member value there means the object is not one and the match was a coincidence. The
  check is structural rather than "resolves to a message", so a failed `HRESULT` from a component
  whose table this host lacks is still reported.
- **The `0xAABBCCDD` sentinel is not read when the thrown type was read and is not an
  `hresult_error`.** Those four bytes have no header behind them, so they occur inside objects that
  have nothing to do with `winrt`; what makes a hit believable is the *type* saying to expect one.
  A type that was read and disagrees is contrary evidence rather than absent evidence, so no
  `hresult` is reported and `type_note` says why — reporting the dword after a coincidental match
  would invent a failure code out of some unrelated member's value. The sentinel still answers when
  the type could not be read at all, which is the ordinary minidump case.
- **A `0xc0000409` with no parameters reports no subcode**, rather than the zero an absent field
  would default to — zero is `FAST_FAIL_LEGACY_GS_VIOLATION`, so defaulting named a specific
  security check that the record never mentioned. Every real `__fastfail` supplies a subcode; one
  that does not is truncated or synthetic, and the summary says so.
- **A search that did not run reports no result.** The buried-throw scan is skipped when the
  caller passes `scan_stack: false`, when the fault shape never buries a throw, and when the walk
  gave no frame to anchor on — and the summary used to tell all three that *no throw record was
  found on this stack*, which is the result of a search none of them performed. A caller who turned
  the scan off was being handed the outcome of the search they had just declined. The state that
  means "nothing was looked for" is now its own and carries which of the four reasons applied, so
  the summary says the stack was not searched instead of what searching it found.
- **And it draws no conclusion from the subcode it has not got.** Preserving the field was half of
  that: the summary went on giving such a record the dismissal above — "not a stack buffer
  overrun" — which is the *other* thing only a subcode can support, since the two `/GS` subcodes
  are exactly that. So there are three answers rather than two, and a record with no parameters
  gets the one that says nothing has been established. A negative finding read off an absent field
  is the same mistake as a positive one, and reads more convincingly.
- **A scanned throw record is never this fault's cause, only a candidate for it.** A C++
  `EXCEPTION_RECORD` outlives the frames that held it: a `try`/`catch` unwinds past one without
  erasing it, so a later direct `abort()` running deeper than the old throw site finds a valid
  record above its stack pointer. Measured, on `docs/samples/stale-throw-abort.dmp` — the scan
  really does promote a candidate there, so "the scan will not find one" is not the guard. And
  **no property of the stack separates the two**: in both cases the record sits above the stack
  pointer inside a live caller's frame. So `thrown.provenance` says `scanned` for anything the scan
  produced and `reported` only when the debugger stopped on the throw itself, and the summary never
  names an uncaught exception on the strength of a scan. What settles it is whether the throw site
  is on the stack above, which the frames are there for a reader to check.

  What *is* checked is the candidate rather than the stack: a thrown object is copied onto the
  stack by `_CxxThrowException`, so a record whose `object` points outside the scanned range
  belongs to no throw on this thread. On the stale-abort fixture that rejects the only candidate —
  its `object` is a code address in the faulting image — and the tool reports no throw at all,
  which is right. It is necessary rather than sufficient: a genuinely stale record has its object
  on the stack too.
- **An exception code is decoded as an `NTSTATUS`, and a bare code is decoded as both.** The two
  namespaces overlap and the system message table answers for the wrong one where they do:
  `0x80000003` is `STATUS_BREAKPOINT`, and `FormatMessage` reads it as `E_INVALIDARG` — "One or
  more arguments are invalid". So `exception_triage` decodes the record's code as a status, while
  `decode_error_reporting`, which is given a number of unknown provenance, reports every reading
  and leads with the `HRESULT` one. Both tools carry `system_message` and `ntstatus_message`
  side by side regardless; the difference is only which leads.
- **The buried-throw scan runs on one fault shape, and reports nothing on the others.** It is
  `abort`'s fail-fast — `0xc0000409` with subcode 7 and **exactly one** parameter — because that is
  the fault whose cause is somewhere other than its own record. It deliberately does *not* run on
  every fault that carries no throw: a C++ `EXCEPTION_RECORD` outlives the frames that held it, so
  an access violation deeper on the stack than an old `try`/`catch` would find that handled
  exception's object and report it as the cause. A specific wrong answer is worse than none, so on
  an access violation, a breakpoint or a WIL fail-fast there is no `thrown` and the record's own
  fields are the whole answer.
- **The C++ EH decode is laid out at the *target's* pointer width, which is not this build's.**
  A 32-bit throw raises **three** parameters where a 64-bit one raises four — the fourth is an image
  base, and a 32-bit graph's links are absolute pointers needing none — its `EXCEPTION_RECORD` is 80
  bytes rather than 152 with the parameter count and the parameters both earlier, and
  `TypeDescriptor::name` sits at `+8` rather than `+16`. All measured, by building one program twice
  and having it print its own record and walk its own graph. Every one of those differences makes a
  mismatched reader come back *empty* rather than fail, so the width is asked per target rather
  than assumed; `docs/samples/cppthrow-fastfail-x86.dmp` is the fixture that keeps it honest.
- **Asking takes three questions, and only one of them can be asked about a dump.** The engine's
  `GetActualProcessorType` answers for the **physical processor**, so a WoW64 process on an x64 box
  comes back `0x8664` — measured, by launching `C:\Windows\SysWOW64\cmd.exe` under a 64-bit
  worker. It is nonetheless the right answer for a dump, whose header records the machine it was
  written for, so a process **running on this machine** is asked about a second way:
  `IsWow64Process2` on the process id, which is what the worker routing already uses to pick an
  image. Nothing else is: a dump's and a TTD trace's recorded process ids name a process that had
  exited before the file was written, and some unrelated live process may have inherited the number
  since — which is not a query that fails but one that succeeds about the wrong process, so it would
  be a confident wrong width on a target whose own file already says the right one. A kernel's
  belong to the debugged machine and were never this host's at all. The third question is asked
  first: the engine's *effective* machine (`GetEffectiveProcessorType`), which follows a WoW64
  target across the transition, and **a 32-bit answer from it is decisive**. It is the one source
  that can say 32 about a dump of a WoW64 process that a 64-bit writer took, once the engine is on
  its 32-bit side (`.effmach x86`); until it was asked (`FOLLOWUPS.md` item 58) such a dump's
  throws read as `other` with nothing recovered. A 64-bit answer from it decides nothing, and the
  reason is a measurement rather than caution: under the x64 engine, an uncaught 32-bit throw
  stops it on its **second chance in 64-bit code** — `wow64!Wow64pNotifyDebugger`, 2026-10-14 —
  where the effective machine reads x64 and the record is the three-parameter 32-bit throw's. The
  process's own width, from the OS, is what reads it right there. (ARM64, emulating x86, reports
  the same stop from the 32-bit `KERNELBASE!RaiseException`, with the effective machine already
  x86.)
- **`exception_triage`'s stack comes from the stored crash context where the target has one.** That
  is what `.ecxr` adopts, walked without `.ecxr`'s effect on the session, so the caller's selected
  thread and frame are left alone — which is what lets the tool be read-only where `crash_triage`
  needed a guard. A kernel session is **refused** — a kernel crash dump carries no stored
  event at all, measured, and its bug check is `crash_triage`'s.
- **Two fields, because "not from the stored context" has two causes and they are not the same
  news.** `stored_crash_context` is what the target *had*; `frames_from_stored_context` is what the
  walk got. Both true is the crash. Both false is a **live** target, where the stack is whatever
  thread is selected and is not promised to be a crash, or a TTD trace, which the next point is
  about. The pair that matters is
  `stored_crash_context` true with `frames_from_stored_context` false: a dump written *for* a fault
  whose own crash context would not walk, which on a dump usually means the faulting module's image
  — and so its unwind data — is not where the debugger can read it. The walk is best-effort by
  design, since the record and the thrown object are the answer and a triage that could not walk
  still carries both; what it must not do is describe that failure as a target that had nothing to
  walk from.
- **In a TTD trace, `exception_triage` describes the exception that the replay is at**, whether a run,
  a step or `goto_position` came there. It takes it from TTD's own list, says in `position` where it
  is, and walks the stack of the thread it is on, whichever is selected. Where there is none it fails,
  and names the nearest ones before and after. The debugger's `.lastevent` and `.exr -1` have the
  exception only where a run, or a step forward, has just stopped at it. After `goto_position` they say
  `0x80000003`, a breakpoint that the program never had. So they do after `handles`, `virtual_memory`,
  `ttd_console`, `ttd_origin`, and a `ttd_calls` that read what an argument points to, since those move
  the replay and put it back.
- **What a TTD trace has as the parameters of an access violation is mostly wrong**, and `attempted`
  is what to go by. TTD's recorder makes that record itself, and the program's own handler was given
  the same one. It has most writes and jumps as reads, and most addresses rounded down: a write to
  `0x1234` was recorded as a read of `0x1220`. The instruction and the registers are right, so
  `attempted` is worked out from those, and the summary goes by it. It also has the value of a
  pointer that is no address, such as freed memory's `0xdddddddddddddddd`, for which the parameters
  are all ones, as they are outside of a trace. It has several entries where the trace does not say
  which of them failed, as for a `movs` between two places in the same 32 bytes. A guard page and a
  stack overflow are the same. An ARM64 trace was not measured: there is no `attempted` there, and the
  summary says so.
- **A TTD trace can lack an access violation that the program has outside of one.** The recorder goes
  by the low 48 bits of an x64 address. So where those are memory that the program can use, a read or
  a write through a pointer that is no address went through in a trace. So did a `movaps` of an address
  that is not aligned.
- **TTD's list has no parameters for any exception.** They are read where the program has them, and
  where that fails `parameters_missing` is set. A `__fastfail` is in the list as `0xc0000025` at address
  0. `exception_triage` has it as `0xc0000409` with its subcode, and `ttd_events` as TTD has it.
- **`decode_error_reporting` reads the host's message tables, not the target's.** The structural
  fields — severity, facility, code, the customer bit — are arithmetic and cannot differ between
  hosts. They can differ between *readings*, and the facility is where: an HRESULT's is eleven bits
  and an NTSTATUS's is twelve, so a value with bit 27 set has two, and both are reported. The
  message text comes from this machine (`FormatMessageW`, plus `ntdll`'s table for an `NTSTATUS`),
  so a dump from a build that words an error differently is described in this host's words;
  `message_provenance` says so on every answer that carries one — and says only that, since this
  tool is pure and the value it decoded came from its own argument rather than from any target. It
  reports **both** readings
  rather than choosing, because a bare dword does not say which space it came from: severity is one
  bit as an HRESULT and two as an NTSTATUS, and `0x80670015` is a *failed* HRESULT whose top two
  bits read as an NTSTATUS *warning*.
- **`crash_triage` tries `!analyze -v` and then `!ext.analyze -v`**, and reports which one worked
  under `analysis.command`. A **manual** `execute` has to pick, and on the bundled engine the
  answer is the module-qualified `!ext.analyze -v` — the unqualified form does not resolve there
  even after `.load ext` (see [*Bundling the WinDbg engine*](./install.md#bundling-the-windbg-engine)). On a **partial minidump**, a
  dereference of a page that wasn't captured — `? poi(<addr>)`, a `.for` loop's `poi` — fails
  with `An unexpected exception was raised (0x80040205)` and the engine's `Memory access error`
  line beside it, while `dq`, `dps`, `db` and `dt` of the same page print `????????` or
  `Memory read error` and succeed. Either way, query the specific field you need (e.g.
  `dt nt!_DRIVER_OBJECT <addr> DriverName`) instead of dumping whole structures. See the
  [crash-dump walkthrough](crash-dump-walkthrough.md#5-pitfall-partial-minidumps-and-0x80040205).
- **That failure ends a `.for` loop where it happens**, which is what `walk_memory` is for: one
  unmapped dereference takes the whole script down, so no node after it is read — the rows before
  it come back with the error — and the node it happened on is usually the interesting one. Walk a list, an array or a chain with `walk_memory` and each hole
  is a marked value instead.
- Single-stepping is only valid once the target is stopped with a real thread context (after a
  `go`/step or a breakpoint hit). Stepping straight after a bare `goto_position` to the very start of
  a trace (before any thread is live) returns `0x80040205` — `go` to a breakpoint first.
- Symbol *names* (`module!func`) need (a) `msdia140.dll` bundled next to the binary, (b) a symbol
  path pointing at the PDBs (`.sympath …`), and (c) for TTD, reloading at a *stopped* position
  (after a `go`/breakpoint, not straight off a `!tt`) so the module's PDB is matched and loaded.
  With those, e.g. `ttd_calls("ucrtbase!__stdio_common_vfprintf")` returns the exact call count.
  Without symbols, the data model, navigation, and memory reads still work — query by address.
- **A name two functions have is resolved to one of them, or to none.** `kernelbase!RegOpenKeyExW` on
  x64 Windows 11 build 26300 is the function and a stub, and the debugger picks the stub without saying
  so.
  - `ttd_calls` asks for both, and `symbols` lists both for the exact name.
  - `set_breakpoint`, `ioctl_trace`, `run_to_address`, `disassemble` and `evaluate` go to the stub and
    give the other's address in `other_symbols`. Looking for it takes longer in a larger symbol file:
    0.5 s in one of 260 MB, each time a name is given.
  - Every other tool that takes a name goes to the stub and does not mention the other, `xrefs_to` and
    `reachable_from_dispatch` among them. So does a name inside a `dx` expression.

  On ARM64 the same name has three symbols, and the debugger picks none of them. `run_to_address` and
  `disassemble` then fail and say where they are, and `evaluate` has no value and lists them in
  `other_symbols`.

  No tool finds the public symbol of a C++ template instance that takes a class by its name. Give
  `symbols` a pattern with a `*` before the class (`vector_nothrow<*change_sequence>`).
- **TTD gives some of a call's values wrongly, and `ttd_calls` leaves those out.** Where a function's
  symbols give its types, TTD loses count of the arguments at a structure passed or returned by value,
  and on ARM64 at a `float` or `double` in a function that takes a `...` as well.
  It gives 0 for a `float` or `double` that x86 code returned, and for what a call returned whose
  return it did not find. `ttd_calls` gives none of these and says so in the call, and some of the
  arguments it leaves out are ones that TTD had right (`FOLLOWUPS.md` item 154). A `dx` expression
  gets them as TTD has them, and one that reads a 128-bit integer can end the session.
- **A call that was left without returning can still be said to have returned.** TTD gives a call that
  an exception or a `longjmp` left the return of another call from the same place. `ttd_calls` takes that
  back, and where a program throws a lot this takes time: 4 seconds for 240 calls that each caught an
  exception, in a recording of 92 MB, and about three times as long for as many that one left. It can miss
  a call that was left without Windows' own unwinder, as by a switch of fibers, or on x86 by a `longjmp`
  with no handler on its way, and one where it cannot tell whose return that was. On x64 and x86 that can be
  a call with a memory fence or an atomic instruction right after it, in a program with several threads
  (`FOLLOWUPS.md` item 175), or one of a function that another was called for and then jumped to. On ARM64
  it is rare: an exception has to have been caught after the last call from the same place, and the function
  has to have run on for a while before it returned. In a `dx` expression, each call has the return that TTD
  gives it. `FOLLOWUPS.md` item 159.
- **In a recording of a 32-bit x86 program, asking for the calls to a function that takes long
  structures by value can end the session**, through `ttd_calls` and `dx` alike. `FOLLOWUPS.md` item 158.
- **One command at a time per session.** Sessions run concurrently, but each one is a single engine
  processing operations serially, so a call against a busy session waits its turn. Issue tool calls
  for a given session **sequentially — await each result before sending the next**: the server does
  not order concurrent in-flight requests against each other, so pipelining them (firing several
  calls before their results return) can run a command before the one that establishes its state,
  and is meaningless for stateful, order-dependent debugger commands anyway. Standard MCP clients
  already serialize call→result, so this is only a concern for custom/batched callers.
- **Sessions are a bounded resource.** Each is a process holding a dump, a trace, or a live target,
  and at most `4` are open at once. `end_session` when you are done with one rather than relying on
  the oldest idle session being reclaimed.
- TTD **replay** (`open_trace`) needs `TTDReplay.dll` discoverable but **not** elevation; TTD
  **recording** (`record_trace`) needs `TTD.exe` **and** Administrator. `record_trace` captures the
  recorder's startup output to `<out_dir>\ttd_record.log` and watches it briefly, so a fast failure
  (e.g. running un-elevated → `0x80070005 Access is denied`) is reported as an error rather than a
  false "recording started". A target that *finishes* inside that watch is the other case, and is
  reported as a **complete** recording naming the finished `.run` — so `record_trace` answers one
  of two things on success, and only one of them has a trace ready to open.
- **Control-flow tools (`go`/`step*`/`reverse_*`) wait 60s for a stop, then break the target in.**
  The command is issued and the engine pumped to the next stop; if the target has not reached one
  by then the debugger raises a Ctrl+Break, so the call returns with the target *stopped where it
  happened to be* rather than left running. That case is reported rather than left to be inferred:
  `timed_out` is set in the structured result and the text says so. It is not an error and not an
  `interrupt` — nobody asked — and the next move is to run the target on, or to give it something
  to stop at.
- **On a TTD trace, a replay that is broken in makes no progress: it is put back where the run
  started** — at its bound, through `break_in`, or by `interrupt` alike, and on `run_to_address`
  and a raw `execute` of `g` as well as the typed resumes. TTD does not leave an interrupted replay
  where it had got to, whatever its banner's "approximately how far we had gone" says: measured on
  ARM64 (TTD 1.11.610.0) and x64 (1.11.617.0), it is usually the trace's end for a forward run,
  **past** every breakpoint the run had not reached, and now and then that breakpoint itself with no
  hit reported. So the server reads the position before the run and travels back to it, and the stop
  says so in its `replay` field — `rewound: true` and the position. A cut-short replay is therefore
  one to run again with a longer bound, and no breakpoint is skipped. If the travel back fails, the
  field says `rewound: false` with both positions, and a breakpoint between them may have been passed
  without a hit: `reverse_go` finds it. `FOLLOWUPS.md` item 125.
- **`go` can end one step past a trace's last position, and `reverse_go` finds no stop from there.** It
  did so in traces of a program that ended in a `__fastfail`. `reverse_go` then took its whole 60s and
  left the replay where it was. After one `step_back` it ran back as usual.
- **Nothing stops TTD while it searches a recording.** `ttd_calls`, `ttd_memory`, `ttd_events` and the
  tools built on them look for an `interrupt` and at their time limit between two records. The search
  before the first record runs to its end, so a call can outlast both by that long.
- **An `interrupt` or the time limit can end the session during a `dx` that asks for `TTD.Calls`**, or a
  raw command that does. One that comes while TTD looks for the functions becomes an exception that
  nothing catches. That is the first part of the query, and it takes longest for a wildcard in a module
  with its own PDB: with limits at random moments, 25 of 54 runs of `TTD.Calls("mix!*").Count()` on a
  test program `mix` ended so, and none of 76 for one function's name. `ttd_calls` lets neither through.
  `FOLLOWUPS.md` item 162.
- **A call that waits for a symbol file cannot always be ended.** The debugger downloads a module's
  symbols inside whichever call first needs them, and that call waits. With WinDbg's engine beside the
  server, an `interrupt` ends the wait, and the call answers with what it has. So does the call's own time
  limit, but not in a `disassemble`, nor while a stack is walked, as `backtrace` and the triage tools do
  (`FOLLOWUPS.md` item 56). The engine of Windows itself and of the SDK hears neither while it downloads.
  Nor does WinDbg's until the next 4 KB have come, which took 7 seconds at 500 bytes a second. Where
  nothing more comes, both give up after about half a minute. Until then only `end_session` frees the
  session. It stops the session's process after 20 seconds, which can take a program that it is attached
  to with it. All of this was measured on ARM64, with engines 10.0.29617 and 10.0.26100.

  After a wait that was ended, the module is without its symbols, and later calls do not ask for them
  again. `.reload` with the module's name does. A program that had stopped, and was waiting for them
  there, can stop once more in `ntdll!DbgBreakPoint` when it is run on, or twice where it was a time
  limit that ended the wait. On a live kernel none of this was measured (item 168). `FOLLOWUPS.md` item
  164.
- **A raw `execute` of an execution-control command works, and is not the same as the typed tool.**
  `g`, `p`, `t`, `bp X; g` and anything else that reaches execution moves the target: the server
  asks the engine whether a command left it running and pumps it if so, under the same 60s bound.
  What you get back is the debugger's output plus a line naming where the target ended up — there
  is no structured `stopped_at`, no typed `timed_out`, and a step prints nothing of its own, so
  that line is the only position in the answer. The typed tools are still the better call.
- **On a live kernel, go back to the processor that stopped before the target runs on.** After a raw `~1s` a
  `go` or a step ends at once: the processor that had stopped reports its stop again, and the target has not
  run. So choose that one again first, with `~<n>s`. No tool does it for you. One that looks at other
  processors undoes only its own moves. `FOLLOWUPS.md` item 174.
- **A target that runs to completion ends the session, and that is not a failure.** A `go` (or a
  step, or a raw `g`) whose debuggee exits reports the ending — `target_gone` in the structured
  result, and a sentence beside it — carrying whatever the run printed on the way there, which is
  the only copy: the command prints its own echo, while module loads, a breakpoint banner and an
  embedded script's output all arrive during the wait. `.detach`, `q` and `qd` end it the same way.
  Afterwards every call on that session is refused with one message and the category
  `stale_session`; `end_session` releases it, and opening again gets a fresh target. There is no
  way to reopen a target inside an existing session, and `session_status` still reports such a
  session as `open`.
