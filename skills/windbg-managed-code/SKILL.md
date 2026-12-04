---
name: windbg-managed-code
description: Triage .NET Framework or current .NET targets with windbg-mcp's opt-in structured SOS tools, including managed threads, stacks, exceptions, heap census, object fields and GC roots.
---

# Managed-code debugging via the `windbg` MCP server

Use the opt-in `managed` group for the common SOS path; use raw `execute` only for work outside
that measured surface.

## Before opening the target

- Start the server with `--tools managed,inspect` (or add both groups to the ordinary groups you
  need). `inspect` supplies the raw escape hatch used for thread selection and uncommon SOS work.
- For current .NET, make sure a compatible SOS is installed. Set `WINDBG_MCP_SOS_PATH` to its
  `sos.dll` when the worker cannot discover it automatically.
- For a 32-bit .NET Framework target, verify `x86\windbg-mcp.exe` and the x86 engine payload are
  both present. Read the opener's `summary.limitation`; do not mistake the x64 fallback for a
  working managed route.

The exact setup and provider boundary are in
[the managed-code documentation](../../docs/managed-code.md).

## Triage, then narrow

1. Open the dump or attach to the process.
2. Call `managed_triage`. Read each section's status independently and retain the runtime,
   provider version, worker architecture, and command provenance.
3. If a different managed thread matters, select its SOS debugger id with `execute` using the
   ordinary WinDbg thread-selection command, then call `managed_triage` again. Its managed and
   mixed stacks are for the current thread.
4. Call `managed_heap` with no filter for the bounded census. A sparse dump returning
   `analysis_status: unavailable` is missing evidence; it is not an empty heap.
5. Repeat `managed_heap` with `type_filter` for the type under investigation. Choose an address
   from `objects` and pass it to `managed_object`.
6. Read `object` and `roots` independently. Leave roots enabled for retention analysis; use
   `roots: false` when only fields are needed or a large heap makes root discovery unnecessary.

Every listing is bounded. Treat `truncated: true` as a prompt to narrow or raise the relevant
limit, not as a complete inventory. When SOS has a useful command that these three tools do not
model, run its module-qualified form through `execute` (for example `!sos.<command>`), and keep
that raw text separate from the typed contract.
