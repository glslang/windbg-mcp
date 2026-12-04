# Use with an MCP client

Point your client at the built binary, e.g. Claude Code:

```jsonc
// .mcp.json  (or claude_desktop_config.json under "mcpServers")
{
  "mcpServers": {
    "windbg": {
      "command": "C:\\workspace\\windbg-mcp\\target\\release\\windbg-mcp.exe"
    }
  }
}
```

## On another machine

The server has to run where DbgEng does, but the client and the model do not. `--listen <addr>`
serves the same tools over HTTP instead of stdio, so a Mac can drive a Windows VM:

```console
# Windows, with WINDBG_MCP_LISTEN_TOKEN set to a long random string
windbg-mcp.exe --listen 127.0.0.1:8765
# client machine — the same string, spelled out: the variable lives on the Windows
# host, and a shell without it sends an empty bearer and gets a 401 on every call
ssh -N -L 8765:127.0.0.1:8765 windbg-vm
claude mcp add windbg-vm --transport http http://127.0.0.1:8765/ \
  --header "Authorization: Bearer <the same string>"
```

Install it as a **Windows service** (`--install-service --listen <addr>`, elevated, and from a
directory Windows protects — see [Run it as a Windows
service](remote-listener.md#run-it-as-a-windows-service)) and it survives
logout, starts at boot, and gets a defined `PATH` and working directory — which is what decides
whether the engine DLLs beside the exe are the ones that load. `Stop-Service` releases every debug
target before exiting, because a live kernel that is merely killed is left frozen. Its clients are
changed in place — `--add-listen-client`, `--remove-listen-client`, `--rotate-listen-client`, each
generating the token itself, writing it beside the credential file and printing only a fingerprint,
and `--set-listen-client-tools` for which tools one of them is served — so adding, revoking or
re-toolling one costs neither a reinstall nor the sessions the service is holding.
`--list-listen-clients` asks who may connect and what each is served **without changing anything**,
and answers for the environment instead where no service is installed.

**Bind loopback and forward over SSH.** This endpoint runs `execute`, `debug_batch` and `launch`
against a live kernel, and the token is sent in clear — a hypervisor's guest network is not private
when the machine being debugged shares it. [`remote-listener.md`](./remote-listener.md)
covers the tokens — **one per client**, each with its own sessions and, where you want one, its own
tool surface, so two people or two agents on one listener cannot reach each other's targets and need
not share a budget — the session lease and its grace, and the one thing a `409` means: this
credential's own expired sessions are still being released, so ask again in a moment. Nothing else
is refused for contention — a credential may hold several MCP sessions, and requests of one client
never wait on another's. For a one-off, [`remote-phase0.md`](./remote-phase0.md) does the
same job over plain `ssh` with no listener; for driving it from a **local model** rather than a
hosted one, [`local-model.md`](./local-model.md) is the runbook and the numbers that
decide whether it fits.

## As a Claude Code plugin

This repo is also a [Claude Code marketplace](https://code.claude.com/docs/en/plugin-marketplaces)
with two plugins. `windbg-mcp` registers the `windbg` MCP server **and** the skills that know how to
drive it — `windbg-debugging` (setup, crash-dump, live/kernel, and TTD playbooks),
`windbg-managed-code`, `windbg-secure-kernel`, and `msrc-patch-diff`:

```text
/plugin marketplace add glslang/windbg-mcp
/plugin install windbg-mcp@windbg-mcp
```

The plugin ships source, not a binary, so after installing you still put the server binary in
place — download a prebuilt release or build from source — and (for `.run` replay, crash-dump
`!analyze`, and the kernel driver tools) bundle the WinDbg engine — the skill's `setup.md`
walks through it, and it mirrors the [*Build or download*](./install.md#build-or-download) and
[*Bundling the WinDbg engine*](./install.md#bundling-the-windbg-engine) sections of the install
guide. Then `/reload-plugins` to connect the server. The plugin points at `${CLAUDE_PLUGIN_ROOT}/target/release/windbg-mcp.exe`.

The plugin starts the server with `--no-skills`, because it installs the same skills itself: served
over MCP as well, each would appear twice under two names. See [*Skills over MCP*](#skills-over-mcp)
for every other client.

`windbg-pane` is a mod — a plugin of hooks rather than of a server — that draws a WinDbg-style pane
beside the conversation from the server's tool calls as they happen: disassembly with the stop
marked, registers with what changed since the last read, stack, memory, breakpoints, and a command
window showing the WinDbg equivalent of each call. It watches and never changes a call, and it
follows any MCP server whose name contains `windbg`, so it works with the plugin's server, with one
registered by hand, and with one reached over `--listen`:

```text
/plugin install windbg-pane@windbg-mcp
```

Then `/reload-plugins`; the pane opens on the first `windbg` call, and `/windbg-pane` opens, closes
and clears it. [`mods/windbg-pane/README.md`](../mods/windbg-pane/README.md) is its own document.
It is versioned apart from the server, because what it has to keep up with is the Claude Code build
rather than DbgEng — [*Releasing the pane mod*](./releasing.md#releasing-the-pane-mod) says how.

## Skills over MCP

The server also serves its playbooks itself, through the MCP skills extension
([SEP-2640](https://modelcontextprotocol.io/extensions/skills/overview),
`io.modelcontextprotocol/skills`), so a client with no plugin — one reaching a listener, an install
from the release zip, Scoop or the registry, or a host that is not Claude Code — can still find and
load them. In Claude Code they appear as `/<server>:<skill>`, for example `/windbg:windbg-debugging`.

They are compiled into the binary, so they always describe the build that serves them, and they are
served **per client**, by the rule the tool descriptions keep: a client is offered a skill only when
it can call every tool that skill names. The default surface gets `windbg-debugging`;
`windbg-managed-code` needs the `managed` and `inspect` groups (or `--tools all`);
`windbg-secure-kernel` needs the `securekernel` group plus `inspect` and `exec` (or `--tools all`);
a narrower surface such as `--tools crash` gets none, and its server then declares neither the
extension nor the `resources` capability. `msrc-patch-diff` is not served: it ships only with the
plugin.

A skill also carries the pages it links to. A plugin install is the repository, so a link into
`docs/` resolves there; over MCP a skill is only what it serves, so each page a playbook links to
directly is served inside the skill, at `docs/…` under it, and the served links are pointed at those
copies. A link to anything else — the bundled pages' own links, mostly — is served as a GitHub URL
at the release tag of the binary's version, so it can still be followed. A tag rather than the
commit, because a client binds its approval of a skill to the exact bytes served: a rebuild of the
same version serves the same skill and is not asked about again. The files on disk are not changed.

`--no-skills` turns them off on stdio, which is what the plugin passes. A listener has no plugin
beside it, so the flag is refused there.

## From the official MCP registry

The server is listed in the [official MCP registry](https://registry.modelcontextprotocol.io) as
**`io.github.glslang/windbg-mcp`**. Clients that support the registry — or that install
[MCPB](https://github.com/anthropics/mcpb) bundles directly — can add it by name: the client
downloads that release's `.mcpb` bundle, verifies its SHA-256, and wires up the `windbg-mcp.exe`
inside it as an stdio server, with no Rust build or manual binary placement.

The bundle is **Windows x64 only** and ships just the server binary, so the one-time engine setup
still applies — for TTD `.run` replay, crash-dump `!analyze`, and the
`driver_object`/`device_object`/`irp_stack` tools, drop the WinDbg engine DLLs next to the
client-extracted `windbg-mcp.exe` (the skill's `setup.md` covers it). Basic live and crash-dump
work runs on the in-box `System32` engine without them — a kernel attach included, but not those
three tools, which need `winxp\kdexts.dll`.
