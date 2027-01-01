# Playbook: Time Travel Debugging (`.run` traces)

**Goal:** record (or open) a deterministic user-mode trace, navigate it forward and
backward, and answer questions with the TTD data model (every call to a function, every
access to an address, the module/thread/exception timeline).

**Prerequisite:** the **WinDbg engine must be bundled** next to the binary — System32's
engine rejects `.run` files with `0x80070057`. See [setup.md](setup.md). Replay needs no
elevation; **recording does**.

TTD positions are `major:minor` (a sequencing point and a step within it), not wall-clock.

## 1. Get a trace

- **Record** (Administrator, and a `TTD.exe` — the `ttd\TTD.exe` bundled beside the server is
  found without `PATH`, which only overrides it):
  `record_trace { "out_dir": "C:\\traces", "target": "C:\\path\\app.exe arg" }`.
  If the target needs a specific environment or working directory to run — a Qt app's
  `QT_QPA_PLATFORM_PLUGIN_PATH`, or an anti-analysis "run me from here" guard — pass
  `"env": ["KEY=VALUE", …]` and/or `"working_dir": "C:\\path"`; they're applied to the
  recorded target (the recorder inherits the server's env otherwise).
- **Open** an existing trace:
  `open_trace { "path": "C:\\traces\\app01.run" }` — returns
  `@$curprocess.TTD.Lifetime` (e.g. `[C:0, 124:8C2]`), confirming replay is live. It also
  flags an **unindexed** `.run` (freshly recorded traces have no `.idx`): the first
  data-model query then builds an in-memory index and can run long — let it finish.
  `index_trace {}` builds a **persistent** `.idx` (`!ttdext.index`) so queries and re-opens
  are fast.

## 2. Navigate — forward and backward

| Tool | cmd | UI |
|------|-----|----|
| `go` | `g` | F9 continue |
| `step_over` / `step_into` | `p` / `t` | F8 / F7 |
| `reverse_go` | `g-` | Shift+F9 reverse continue |
| `step_over_back` / `step_back` | `p-` / `t-` | Shift+F8 / Shift+F7 |
| `goto_position` | `!tt` | go to timestamp |

Typical loop: `set_breakpoint { "expression": "0x..." }` → `goto_position { "position": "0" }`
→ `go {}` (stops at the first hit, reporting `Time Travel Position`). From there `go` again
for the next hit forward, `reverse_go` to step back to the previous hit, or single-step in
either direction. Jump anywhere with `goto_position { "position": "25:508" }`.

> **Stepping needs a stop context.** Step *after* a `go`/breakpoint hit. Stepping straight
> off `goto_position 0` (before any thread is live) returns `0x80040205` — `go` somewhere
> first.

## 3. Analyze with the data model

- **Calls to a function (across the whole trace):**
  `ttd_calls { "function": "kernelbase!CreateFileW" }` — each call as values, in trace order:
  start and end position, thread, caller, argument words, return value. `total` counts every call
  the query found, so a `limit` (default 50) below it says how many you did not get. Wildcards work
  (`"ntdll!Nt*"`). A call to one of about 190 known Win32 and `Nt*` APIs — files, registry,
  processes, memory, modules, pipes, network, crypto — also comes back decoded: every argument by
  name, strings read, flags named, outputs read again at the return, the return value named
  (`NO_ERROR`, `STATUS_OBJECT_NAME_NOT_FOUND`). An output of one value (a handle, a size) that
  the replay does not show changed at the return is read where the program next read it, and
  `read_at` says where. An output marked `unchanged` and with no `read_at` read the same at the
  return as at the call; for a buffer the kernel filled that usually means the recording does not
  hold the write, not that nothing was written — `ttd_memory` with `mode: "r"` on the buffer finds
  where the program first read it, and what it read. `decode: false` gives the words alone.
  Where the function's symbols give its types, as a program's own PDB does, an argument or a return
  value is its type's own bits: a `double` its eight bytes, a negative `int` in 32. Where TTD cannot
  be relied on for the value, the argument is `null`, or `return_unread` is set: for a structure or
  anything else over 8 bytes, for every argument after one or of a function that returns one, for a
  `float` or `double` and every argument after it where an ARM64 function takes a `...` as well, and for
  a `float` or `double` that 32-bit code returned. Go to the call's `start` or `end` and read those
  yourself. A call with no `end` is one whose return was not found: it was still running when the
  recording ended, an exception left it, or it was made again from the same place before it returned,
  as most of a recursion's calls are. TTD itself gives a call that an exception left the return of
  another from the same place, and `dx` passes that on, as `ttd_calls` does for an ARM64 program. So
  there, two calls to a function with the same end (`TimeEnd` in `dx`) can mean that the first threw.
  To filter or project, use `dx` LINQ:
  `dx { "expression": "@$cursession.TTD.Calls(\"ntdll!NtCreateFile\").Where(c => c.ReturnValue != 0).Count()" }`
  `dx` gives every value as TTD has it, right or wrong, and 0 for what a call with no return
  returned. Reading a 128-bit integer there, through `Parameters` or `ReturnValue`, can end the
  session. In a recording of a 32-bit program, so can listing the calls to a function that takes long
  structures by value, from `ttd_calls` as well as from `dx`. And during a `dx` for the calls to a
  wildcard, so can an `interrupt` or the time limit, which `ttd_calls` is safe from.
  Two functions of a module can have one name. `ttd_calls` finds the calls to both, and `dx` only to
  the one the debugger picks, so there put the first letter in brackets:
  `kernelbase![R]egOpenKeyExW`.
- **Accesses to a memory range:**
  `ttd_memory { "address": "0x...", "size": 14, "mode": "w" }` — each access with its kind,
  position, instruction and function, thread, and the bytes read or written (`mode` = any of
  `r`/`w`/`e`/`c`; omit for all). A `total` of 0 writes with `complete: true` is an answer:
  nothing in the recording wrote that range. An unfinished query's zero is not.
- **Event timeline (modules / threads / exceptions):** `ttd_events {}`. An exception has its code and
  address there.
- **What an exception was:** `goto_position` to it, then `exception_triage {}` — its kind, the stack of
  the thread it is on, and for an access violation what its instruction tried, in `attempted`. Go by
  that and not by the parameters, which TTD's recorder makes itself and mostly gets wrong. Do not go
  by `.lastevent` or `.exr -1`: after `goto_position` they name a breakpoint that the program never had.
- **What the program printed:** `ttd_console {}` — its `WriteFile`/`WriteConsole` output read
  back out of the recording, split into stdout and stderr by the handles the process held at each
  call, with a position per write. A write goes by the handle it used, so a redirected stdout is
  still stdout; writes to any other handle are counted and left out unless you pass
  `all_handles: true`. Each write's text is what the call asked to write, and one whose call failed
  or never returned is marked and kept out of the joined streams. Output made by direct system
  call is not seen.
- **Where a value came from:** `ttd_origin { "address": "0x...", "size": 1, "position": "36:202B" }`
  (or `"register": "rax"` instead of the address). It walks back writer by writer — the store, the
  load or copy that filled the register stored, the computation that produced that — and gives
  each hop's position, instruction and function. A branch ends at a constant, a system call,
  `no_earlier_write` or `unrecorded_write`. `no_earlier_write` is memory nothing in the recording
  wrote before that point: image data, or bytes that came from before the recording or from the
  kernel. `unrecorded_write` is bytes written over the last recorded write by something that is not
  recorded: the kernel, as `ReadFile` fills a buffer the program had cleared, another process, or
  one of a few instructions, such as x64's `maskmovdqu` and ARM64's `dc zva`. Its note gives a
  position where the replay shows them and an earlier one where it does not. That can be a few calls
  after the one that wrote them, and where the same bytes came more than once it need not be the
  last time. An `unresolved` step's note says where and why the walk lost the value. A `computed`
  step is followed to its inputs, four at most. Its note counts any past those, and names any of a
  kind that is not traced. The processor's flags are one: a conditional move is followed to both
  values it chose between, and not to what was compared. The usual start is a call found with
  `ttd_calls` — a `WriteFile`, a `send` — tracing its buffer argument from the call's `start`.
- **Code the program wrote and then ran:** `ttd_written_code {}` — unpacked, injected, patched,
  JIT or self-modifying code, searched for across the whole address space (or give `address` and
  `size`). Images are searched too, since a packer may unpack into its own image and a hook
  patches one. Each block is instructions that ran for the first time, or again after their bytes
  changed, whose bytes recorded writes produced: where it is, its `version` (2 or more when other
  bytes ran at those addresses first — a patched stub, a hooked function), its `first_run`, and the
  instructions that wrote it and when. Code that ran with no recorded write to it is listed apart
  as `unwritten`: written before the recording began, by another process or the kernel, or mapped
  from a file. Outside every image that is how code injected from another process looks. Inside
  an image it is listed only where it ran changed after the module's own code there had run —
  a `version` of 2 or more — which is how a hook another process placed looks; a hook placed
  before the code first ran cannot be told from the image's own bytes. Expect a few unwritten blocks
  that are not the program's. The test fixture's recordings held these: just past `ntdll`'s image, a
  `ret` or a `jmp rax` the loader called as a thread started (ARM64 and x64); three blocks of the
  recorder's own `TTDRecordCPU.dll`, which no module event names and the loader called as a DLL
  loaded (x64 and x86); and the `jmp 0033:…` by which a 32-bit program enters 64-bit code to make a
  system call.
- **Handles and the memory map at a position:** `goto_position` there, then `handles {}` or
  `virtual_memory {}`. A recording holds neither table, so on a trace both are rebuilt from its
  calls to `ntdll`'s handle and memory stubs: each handle names the call that opened it (asked about
  by value after its close, the call that closed it too), and each region the recorded calls, if
  any, that allocated it and last changed its protection. At a block of written code's
  `first_run`, its region's `created` and `protected` calls date the allocation and the change
  that made it executable. `recorded` says what the answer rests on: a handle or region from before the
  recording, from a direct system call, from a stub it does not follow or from another process is
  not seen — nor is a call naming this process by a real handle rather than the current-process
  pseudo-handle — and `unmatched` counts closes and frees of things it never saw made.
- **Anything else:** raw `dx { "expression": "..." }`, e.g.
  `-g @$curprocess.TTD.Threads` or
  `-g @$curprocess.TTD.Events.Where(e => e.Type == "ModuleLoaded")`. `Events` and `Threads` hang
  off `@$curprocess.TTD`; `Calls` and `Memory` off `@$cursession.TTD`.

## 4. Calls with symbols (the part that needs PDBs)

Symbol names like `ucrtbase!__stdio_common_vfprintf` only resolve after a settled context:

```text
execute { "command": ".sympath srv*C:\\ProgramData\\Dbg\\sym*https://msdl.microsoft.com/download/symbols" }
set_breakpoint { "expression": "0x..." }
goto_position  { "position": "0" }
go {}
execute { "command": ".reload /f" }
execute { "command": "lm m <mod>" }     # want "(pdb symbols)", not "(export symbols)"
```

Then `ttd_calls`/`dx` by name work. To inspect a specific call, travel to it
(`goto_position { "position": "25:508" }`) and read `registers {}` / arguments.

## Pitfalls

- **`.run` won't open / `0x80070057`** → System32 engine; bundle the WinDbg engine
  ([setup.md](setup.md)).
- **`module!name` won't resolve / `(export symbols)` only** → `msdia140.dll` not bundled,
  no `.sympath`, or you reloaded off a bare `!tt`. Bundle it, set the path, `go` to a stop,
  `.reload /f`.
- **`lm m <mod>` looks empty but full `lm` shows the module** → its symbols aren't loaded;
  `.reload` at a stopped position.
- The `__stdio_common_vfprintf` display alias has two underscores; `_stdio_common_vfprintf`
  is the alias — match the real symbol.
- **Never run an unbounded memory search on a trace.** A whole-address-space
  `execute { "command": "s -u 0 L?0x400000000000 …" }` sends the engine into a scan that can
  run for minutes, and every later engine call for that session queues behind it. **Scope every
  search** to a real region: a module range (`lm`), a heap segment from the PEB
  (`dt ntdll!_PEB @$peb ProcessHeap`), or a stack window — and prefer the indexed data model
  (`ttd_calls`/`ttd_memory`) over raw `s`. If you do launch one, `execute` is on the bounded
  path so it self-aborts before your call gives up; other sessions are unaffected either way,
  and `end_session` ends the session outright if you would rather not wait.
- **`registers {}` empty** → no thread context at this position (a module-load break, or a
  bare `goto_position 0`). Travel to a settled position after a `go`/breakpoint, or read one
  register with `execute { "command": "r rip" }`.

## Technique: tabulate a pure function for a solver

To recover "what input passes this check" when the check is a math function of the input
(a hash, a per-digit transform), **evaluate the function directly** instead of reversing it.
On a **live** target (`attach_process`), break at the function's call site, then loop:
set the argument registers, set `rip` to the call site, `go` to just past the call, read the
return — for every input you care about. A WinDbg `.for` script with `.logopen` dumps the
whole table to a file; feed it to an SMT solver (e.g. Z3). See the FlareAuthenticator TTD
walkthrough (`docs/flareauthenticator-ttd-walkthrough.md`) for a full worked example.
(Watch the `.for` **radix**: the default is 16, so `10` means `0x10` — write bounds as `0xa`.)
