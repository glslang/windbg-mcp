# CLAUDE.md

Guidance for Claude Code working in this repo. `README.md` is the map — it carries the tool table
and links out to one document per topic under `docs/` (`architecture.md`, `sessions.md`,
`tool-surface.md`, `structured-results.md`, …); this file covers the non-obvious operational
workflows.

**Most of that guidance is not in this file, and that is deliberate.** What every session needs is
here; what only a *part* of the tree needs is a path-scoped rule under `.claude/rules/`, loaded when
Claude reads a file it covers; what is a *procedure* is a skill under `.claude/skills/`, whose body
costs nothing until it is invoked. *Where the rest of it lives* below is the index of both. Add to
this file only what a session touching none of those files still has to know — it is loaded in
full, every time, and length here is paid for by every other instruction competing with it.

## What this is

**Unresolved remote kernel and live Secure Kernel workers intentionally survive automatic cleanup
and supervisor loss.**
Never bulk-kill them to unlock a development executable. Use the exact session/PID recovery handoff
while its supervisor still owns it, or inspect orphan ownership and target health out of band.
Worker termination does not resume/detach a target; see `docs/sessions.md`.

`windbg-mcp` is a Rust MCP server (`rmcp`; stdio, or HTTP under `--listen`) exposing
**WinDbg/DbgEng** for live user-mode,
kernel, crash-dump, and Time Travel Debugging (TTD) work. The low-level DbgEng bindings come from
the sibling crate [`dbgscope`](https://github.com/glslang/dbgscope) (a **git dependency we grow
ourselves**, pinned to a `rev` — do not add third-party DbgEng crates).

**A new DbgEng primitive is a typed `dbgscope` method**, returning `Result<_, DbgEngError>` rather
than `panic!`/`.expect`, never the `execute` text hatch. It is here rather than in
`.claude/rules/cargo-and-dependencies.md` with the rest of the dbgscope material because it binds a
Rust-only change, which loads that rule never — it is scoped to the manifests and `build.rs`.

**The binary has two roles.** Started normally it is the **supervisor**: MCP on stdio — or over HTTP,
where `--listen` routes the same non-worker role to `serve_http` — and no DbgEng in either case.
Re-executed with `--engine-worker` it owns exactly one debug session, because dbgeng.dll holds one
debuggee session per process. Key source: `src/engine.rs` (the supervisor — session registry,
worker supervision, routing), `src/worker.rs` (the child process and the engine thread inside it),
`src/proto.rs` (the wire protocol between them), `src/server.rs` (the MCP tools),
`src/kdconn.rs` (KDNET connection profiles and the redacting `Connection` type), `src/ttd.rs`,
`src/main.rs` (role selection).

Practical consequences when debugging this server: a stack trace or log line can come from either
role (both write to the supervisor's stderr, told apart by `tracing` target — `windbg_mcp::worker`
against `windbg_mcp::engine` and friends). Request-channel EOF initiates cleanup, except for
unresolved remote kernel and live Secure Kernel controllers, which remain for operator recovery.

The same records are also readable **through the tool surface**: `server_log` serves a bounded ring
of them (`src/logbridge.rs`), with a worker's tagged by session, which is the only way to see them
when the client is not on this machine (`--listen`). It is a copy of the stderr stream, not a
replacement — worker stderr is forwarded through a private pipe — so it holds nothing below the level the server was
started with; `RUST_LOG` widens both together. The ring is bounded, so it holds the run-up to a
failure rather than a session's history — a transcript (below) is what keeps history.

The **supervisor↔worker protocol channel** is a pair of inherited anonymous pipes, *not* the
worker's stdio: anything a worker prints to stdout is drained into the log and cannot reach the
protocol.


## Where the rest of it lives

**Rules load themselves; skills you invoke.** A rule under `.claude/rules/` carries a `paths:` glob
and is pulled into context when Claude reads a file matching it. The ones about something other
than this server's code are scoped to that thing — a `Cargo.toml`, a `.md`, a `.ps1` — with
`measurement-provenance.md` the exception that binds **both**, because what counts as evidence is
the same question in a doc and in a guard. The rest about the code share **one** scope:
`src/**/*.rs`, `tests/**/*.rs` and `build.rs` — which is
`build.rs`'s own `INPUTS` less the two manifests, those having a rule of their own, and less
`skills/` and the `docs/` pages the skills bundle, which are Markdown the binary compiles in and
`markdown-and-docs.md` already covers. That trigger is
a **read**, not a grep, so if you are about to reason about a subsystem from search results alone,
open the rule first.

**They share a scope because per-rule scoping was measured and did not pay**: every tool call
crosses `server.rs`, `engine.rs`, `proto.rs` and `worker.rs`, so most code rules bind most code
files, and hand-maintained per-rule lists kept missing a file a rule binds. The saving that still
pays is the other axis: a session that touches no Rust never loads the code rules. The globs
intersect, so do not state how many rules a given file loads; `/handoff` carries the
measurements and what went wrong with them.

So the *Covers* column is the index. The ten code rules are split by **subject**, not by which
files trip them — read it to pick the one you want.

| Rule (`.claude/rules/`) | Loads when you touch | Covers |
|---|---|---|
| `cargo-and-dependencies.md` | `Cargo.toml`, `Cargo.lock`, `build.rs` | moving the `dbgscope` `rev` pin, why a `[patch]` is never committed, and why a green dbgscope PR says nothing about Miri |
| `cross-target-check.md` | any `src/` or `tests/` Rust, or `build.rs` | type-checking the whole crate from a Mac, `build.rs`'s PE version resource and its expected warning, reading a dependency's pinned source with `cargo fetch`/`metadata` |
| `markdown-and-docs.md` | `**/*.md` | CI's two non-Rust gates: `cargo fmt --all --check` and the markdownlint globs |
| `powershell-scripts.md` | `**/*.ps1`, `tools/**`, `examples/**` | the three ways a shipped `.ps1` fails only under PowerShell 5.1; draining stderr when driving the server from a script; handling a token so it stays out of the transcript |
| `measurement-provenance.md` | `tools/**`, `docs/**/*.md`, any `src/` or `tests/` Rust, or `build.rs` | which build answered, why an exe's date is not evidence, why a narrowed surface has to be captured from a narrowed listener — and why *"this fails safe"* is a hypothesis needing a test rather than a property |
| `msrc-patch-diff.md` | `skills/msrc-patch-diff/**`, `docs/cve-patch-diff-acceptance.md`, `docs/samples/cve-*` | the plugin-only skill that still moves the build identity, the Python CI never runs, where evidence may live, dating facts about the outside world, keeping partial acceptance partial, and where its secrets sit |
| `execution-waits.md` | any `src/` or `tests/` Rust, or `build.rs` | the two waits, what a raw `execute` of execution-control text leaves behind, `settle`, the load-wait outcome, the session fuzz |
| `async-runs.md` | any `src/` or `tests/` Rust, or `build.rs` | `continue_async`: the slot, the filing task, the refusal, `submit_gate`, breaking the pump, bars, `break_in` against `interrupt` |
| `session-teardown.md` | any `src/` or `tests/` Rust, or `build.rs` | what `end_session` does to a dump, a live kernel, an attached process and a launched one — and the handle it still accepts |
| `spawned-console.md` | any `src/` or `tests/` Rust, or `build.rs` | `CREATE_NO_WINDOW` and why it is conditional; what a launched debuggee gets instead |
| `worker-architecture.md` | any `src/` or `tests/` Rust, or `build.rs` | the 32-bit worker image: deciding before the engine exists, `x86\`, the build-identity check, falling back |
| `tool-surface.md` | any `src/` or `tests/` Rust, or `build.rs` | adding a tool: the second file, output schemas carrying no prose, per-client surfaces, `TOOL_NOTES`/`SUMMARY_NOTES` |
| `listener-clients.md` | any `src/` or `tests/` Rust, or `build.rs` | several clients on one listener: credentials, per-client surfaces, ambient identity, the lease, driving `2026-07-28` by hand |
| `transcripts.md` | any `src/` or `tests/` Rust, or `build.rs` | `WINDBG_MCP_TRANSCRIPT`, what it records that stderr cannot, and `--render-cast` |
| `secure-kernel-live.md` | any `src/` or `tests/` Rust, or `build.rs` | driving the live-control tools: the `extra` group, quiet-to-arm against busy-to-stop, CR3 discovered rather than asserted, the step's root, per-VP debug registers, what a passing run does *not* establish, and what the M7.2 join can and cannot decide from a capped or interval-only capture |

| Skill (`.claude/skills/`) | Invoke when |
|---|---|
| `/tiers` | before claiming a change is covered by a green run, or to turn on the dump, bounded, live-kernel, TTD or 32-bit tier |
| `/review-round` | working bot findings on a PR, or before calling a review done |
| `/live-kernel` | attaching to a kernel target, walking a driver's IOCTL dispatch, or diagnosing a parked attach or unresolved symbols |
| `/live-hypervisor` | attaching to the Microsoft hypervisor, holding it and an NT session at once, correlating a hypercall across the two, or diagnosing a guest left frozen after a detach |
| `/eval-bench` | running `tools/local_model_eval.py`, adding or re-grading a task, or writing up a benchmark result |
| `/redeploy` | loading rebuilt code into the running server, over stdio or as a service, when a release build fails with `Access is denied`, or when the registered server answers `ECONNREFUSED` |
| `/handoff` | updating the handoff docs, closing a `FOLLOWUPS.md` item, or writing prose that states a rule about how this code behaves |

Three things about this layout that are easy to get wrong. **`skills/` at the repo root is not
`.claude/skills/`**: the first is the *shipped* skill set (`windbg-debugging`,
`windbg-managed-code`, `windbg-secure-kernel`, `msrc-patch-diff`), published through
`.claude-plugin/plugin.json` to
whoever installs the plugin and — all but the last — compiled into the binary and served over MCP
by `src/skills.rs`; the second is this repo's own working guidance and ships nowhere. Put nothing
about editing this codebase in `skills/`. A file added to a served skill must also be added to
`skills::SOURCES`, and so must a `docs/` page one links to — which then also goes in `build.rs`'s
`INPUTS` — and a tool name written into any of them decides which clients are offered the skill. **A rule's prose
is not linted** — CI's markdownlint globs cover `docs/**` and `skills/**`, and `.claude/**` is in
neither. And **this file lives in `.claude/`, not at the repository root**, because the root is
also the plugin root (`marketplace.json` names `"."`) and a `CLAUDE.md` there draws a
`claude plugin validate` warning that the release checklist's `--strict` run fails on; Claude Code
loads `./.claude/CLAUDE.md` as project instructions exactly as it loads `./CLAUDE.md`, and
`.gitignore` excepts it from `.claude/*`. Moving it back is how a release gate goes red.

## Updating the running windbg MCP after code changes

**A rebuild does not reach the server your session is talking to until that process is replaced, so do
not run a plain `cargo build --release` in the checkout it runs from.** That usually compiles everything
and then fails to replace `target\release\windbg-mcp.exe`, which the server is running:
`Access is denied (os error 5)`. When it does replace it, the server refuses new sessions until it is
restarted. What to do instead depends on whether Claude Code started that server over stdio or it is a
Windows service behind `--listen`.

**`/redeploy`** says how to tell which one you have, gives both procedures, and shows how to prove
which build is answering. Invoke it before you build there or stop the service: a stop ends every
client's debug sessions, not only yours, and a preserved worker (*What this is*, above) outlives it
still holding its target.

## Local verification (no session restart needed)

For a compile/behavior check without touching the locked release exe, use the **dev profile**
(writes `target/debug`, which the registered release server never holds): `cargo test` and
`cargo clippy --all-targets -- -D warnings`, which is what CI runs — without the flag a local run
passes over the warning the job will fail on. The release
build differs only in optimization and is exercised by CI on a fresh runner.

The dev exe can be locked too — by a worker left running from a driver script or a killed tier —
and the failure is quiet: `cargo build` fails at the final replace step with
`Access is denied (os error 5)` after everything before it succeeded, and the next run silently
executes the old code. `.claude/skills/tiers/SKILL.md` has the kill-by-path recipe (never `/IM`,
which would drop every session the registered release server holds), what a pass count does and
does not say, and how to turn each tier on.

## Plugin vs. dev build

This project is also installable as a user-scope Claude Code plugin (`windbg-mcp@windbg-mcp`), which
is a snapshot of the last *published* release and does **not** track working-tree edits.

**Which server your session is talking to is a property of the setup, so this file does not say —
`claude mcp list` does.** A local stdio build, the plugin, and an HTTP service on a forwarded
loopback port are all ordinary. The plugin's own manifest
([`.claude-plugin/plugin.json`](../.claude-plugin/plugin.json)) declares **stdio**, running
`${CLAUDE_PLUGIN_ROOT}/target/release/windbg-mcp.exe` — but the same binary serves HTTP under
`--listen`, as a foreground listener or a service, reached directly or through a forward, and a host
may register it that way instead of or beside the plugin. Read the registration, match it to a column
of `/redeploy`'s table, and only then decide what makes a change live: a `/mcp` reconnect, or a
service restart. **With the server on another machine, `ECONNREFUSED` at a loopback URL means that
the tunnel to it is down**: `/redeploy` has the steps that bring it back.

What is durable, and worth knowing before you look: the **plugin is a snapshot of the last published
release**, so a plugin-provided server never runs your working tree however many times you rebuild.
A plugin is enabled per machine through `enabledPlugins` in `.claude/settings.local.json`, which
`.gitignore` excludes along with the rest of `.claude/*` bar `CLAUDE.md`, `rules/` and `skills/` — so anything
about that file's contents is a statement about one working copy and does not belong here.

Keep machine-specific server wiring out of version control. The registration lives in
`~/.claude.json` under this project, and an **HTTP** one carries a **bearer token** for the listener,
so treat that file the way `.claude/rules/powershell-scripts.md` says to treat a token: do not print
it, and verify it by hash if you must check it at all.
