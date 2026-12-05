# Managed-code debugging

The opt-in `managed` tool group provides a small, structured SOS workflow for .NET Framework and
current .NET targets. It is deliberately not a wrapper for every SOS command: the three tools cover
triage, heap census, and object/root inspection, while `execute` remains the honest route for the
long tail.

Start the server with the group enabled:

```pwsh
windbg-mcp.exe --tools managed,inspect
# Or include it with the ordinary tools:
windbg-mcp.exe --tools session,inspect,managed
```

`session` is included automatically. The `managed` group is omitted from the default surface
because its contract is parsed extension output rather than a typed DbgEng API. `--tools all`
includes it.

## Provider setup

The worker first detects `coreclr`, `clr`, or `mscorwks`, then loads a target-compatible SOS and
proves it with `!sos.eeversion`. For .NET Framework, it uses the local Windows Framework directory
that matches the worker architecture and CLR generation. For current .NET, install SOS and, when
automatic discovery does not reach it, set an explicit path before starting the server:

```pwsh
dotnet tool install --global dotnet-sos   # use `dotnet tool update` when already installed
dotnet-sos install
$env:WINDBG_MCP_SOS_PATH = "$env:USERPROFILE\.dotnet\sos\sos.dll"
windbg-mcp.exe --tools managed,inspect
```

Use `dotnet-sos install --architecture X86` when the target is routed to an x86 worker on an x64
host. A provider has to match the worker process architecture.

The path must name a DLL whose architecture matches the worker and whose DAC/provider supports the
target runtime. The worker also checks the current user's `.dotnet\sos\sos.dll` and the server's
`winext\sos\sos.dll` and `winext\winext\sos\sos.dll`. A service runs under a different profile,
so configure `WINDBG_MCP_SOS_PATH` in the service environment or place the provider in its
deployment rather than assuming an interactive user's install is visible.

For .NET Framework, the worker selects `SOS.dll` from the local Windows
`Microsoft.NET\Framework` or `Framework64` runtime directory that matches the worker and CLR
generation. These locations, the configured/current-user location above, and both bundled
locations are the complete allowlist. The worker does not use `.loadby` or load native code from
a runtime directory merely because that directory was recorded in an untrusted dump.

A 32-bit .NET Framework target needs the repository's 32-bit worker and a 32-bit engine in the
`x86\` deployment directory. The opener reports a `limitation` when that route is unavailable;
native inspection still works, but no configuration can load a 32-bit extension into the x64
worker. See [Install and engine setup](install.md#bundling-the-windbg-engine).

## Workflow

1. Open or attach to the target, then call `managed_triage`. It returns every recognized runtime,
   the selected runtime/provider, managed threads, current managed and mixed stacks, the current
   exception, and a managed-module inventory. Lists are bounded and retain `total` and
   `truncated`.
2. Call `managed_heap` without a filter for a type census. Call it again with a safe type
   substring, such as `RootedObject`, to receive matching object addresses as well as statistics.
3. Pass one returned address to `managed_object`. It returns typed object fields and, by default,
   bounded GC-root evidence. Set `roots: false` when field inspection alone is enough.

The triage stacks describe the debugger's current thread. To investigate another managed thread,
use its SOS debugger id to select that thread with raw `execute`, then rerun `managed_triage`.
There is intentionally no managed breakpoint or managed execution-control surface in this gate.

## Reading the result

Every independently useful section carries:

- `status`: `ok`, `partial`, `unavailable`, `error`, or `not_started` (`managed_heap` calls the
  field `analysis_status` so it cannot collide with the tool outcome's `status`);
- runtime identity and worker architecture;
- provider name/version (`sos_text_v1` for this contract); and
- the exact SOS command whose output was parsed.

An absent CLR, incompatible SOS, sparse dump, interrupted command, and complete empty result are
therefore different states. In particular, a minidump without CLR heap pages reports the heap as
`unavailable` with the missing prerequisite; it never returns an apparently valid empty heap.
Object fields and root discovery are separate sections because a sparse capture can contain one
without the handle tables or stacks needed for the other.

## Why this provider contract exists

The W7 spike captured the same command family from .NET 10.0.15 x64 full and small dumps and from
.NET Framework 4.8.9032 x86. Runtime version, thread, stack, exception, module, heap, object, and
root shapes aligned closely enough to parse conservatively. DbgEng's data model did not expose an
equivalent managed thread/object/root contract, and dbgscope has no typed SOS, DAC, or ClrMD layer.
The accepted provider is therefore the versioned `sos_text_v1` parser, with raw captures under
`tests/fixtures/managed/captures` and parser tests that require the measured shapes.

That decision sets the boundary: new SOS prose is not silently treated as the closest known
version. Section status and provenance remain visible, and raw `execute` is available when a
command outside the measured workflow is required.
