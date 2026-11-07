# Releasing

The plugin sets an explicit `version` in
[`.claude-plugin/plugin.json`](../.claude-plugin/plugin.json), so users only receive an update
when that version changes — pushing commits alone does not trigger one. **That is also the answer to
"is a documentation change worth a release?"**: the `skills/` a plugin installs come with it, so a
skill fix merged to `main` reaches GitHub and nobody's machine until the version moves. 0.13.1 was
exactly that and nothing else.

To cut a release, bump
`version` in `plugin.json` and `Cargo.toml`, bump the release badge near the top of [`README.md`](../README.md),
add a matching entry to
[`CHANGELOG.md`](../CHANGELOG.md), and tag the commit `vX.Y.Z`. The checklist below is the whole of
it, in order, with the three things that are not in that sentence. Pushing the tag runs
[`release.yml`](../.github/workflows/release.yml), which verifies the tag matches both manifest
versions and the README badge, builds `windbg-mcp.exe`, and attaches the zip + SHA256 checksum to the GitHub release.
It also builds an [MCPB](https://github.com/anthropics/mcpb) bundle
(`windbg-mcp-vX.Y.Z-windows-x64.mcpb`, described by
[`packaging/mcpb/manifest.json`](../packaging/mcpb/manifest.json)) and publishes a
[`server.json`](../server.json) entry to the [official MCP Registry](https://registry.modelcontextprotocol.io)
(`io.github.glslang/windbg-mcp`) with the `mcp-publisher` CLI over GitHub OIDC — no secrets. CI
stamps the release version into both files and the bundle's SHA-256 into `server.json`, so
neither is part of the manual bump list above.
The zip also gets a signed
[build-provenance attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
tying it to the workflow run that built it — verify with:

```pwsh
gh attestation verify <zip> --repo glslang/windbg-mcp `
   --signer-workflow glslang/windbg-mcp/.github/workflows/release.yml
```

(`--repo` alone only proves the attestation came from *some* workflow in this repo;
`--signer-workflow` pins it to the release workflow.)

## The checklist

**Release prep goes straight to `main`.** It bypasses the repo's *Main Branch* ruleset (a PR plus
`Build & test` and `Documentation lint`) on admin privilege, and that is sanctioned for this and
nothing else: version bumps and a CHANGELOG section its own author wrote carry no review value, the
bypass is logged by GitHub either way, and the required checks still run on the pushed commit.
**Every other change — features, fixes, documentation, the examples — takes a PR.** Read the
ruleset with `gh api repos/glslang/windbg-mcp/rules/branches/main`; the branch-protection endpoint
404s here, because protection is a ruleset rather than branch protection, which reads as "no
protection" if you stop there.

1. **Bump four files, not three.** `Cargo.toml`, `.claude-plugin/plugin.json`, the `README.md`
   badge — and **`Cargo.lock`**, which holds this crate's own version. `cargo update -p windbg-mcp`
   does it. The workflow builds `--locked`, so a stale lock fails the release build after the
   guards have passed, which is the expensive place to find out. Leave `server.json` and
   `packaging/mcpb/manifest.json` alone: CI stamps both. The pane mod's manifest is not on this
   list either, for the opposite reason — its version moves on its own, when the mod changes
   ([*Releasing the pane mod*](#releasing-the-pane-mod) below).

   **Not `--offline`, and not `--locked` either** — both fail here, for opposite reasons, and the
   flag that looks like the safe one is the one that breaks. `--offline` cannot check out the
   pinned `dbgscope` revision on a cache that has not already got it, so on a fresh clone it exits
   101 without touching the lock. A `cargo fetch --locked` to populate that cache first is worse:
   at this point in the checklist `Cargo.toml` is *ahead* of `Cargo.lock` by construction — that is
   the whole point of the step — so `--locked` refuses with *"cannot update the lock file … because
   --locked was passed"*. What confines the update is **`-p`**, not either flag: measured on this
   crate, the bare command reports *"45 unchanged dependencies behind latest"* and moves one line.
   `git diff Cargo.lock` is the check, and it should show exactly that line.
2. **Add the CHANGELOG section, and keep an empty `## [Unreleased]` above it.** *Renaming*
   `## [Unreleased]` to `## [X.Y.Z]` leaves the `[Unreleased]:` link definition at the foot of the
   file unreferenced, and **Documentation lint fails on MD053** — the one gate that catches release
   prep, and it catches it after the push. Add the new `[X.Y.Z]:` definition beside it and repoint
   `[Unreleased]:` at the new tag. That section *is* the GitHub release body.

   **And re-derive the section against the tree before trusting it.** Its entries are written by
   the PRs that land, and a PR can land without one: cutting 0.23.0 found four user-visible changes
   since the tag with no entry at all — a new tool, a group turned opt-in, a startup policy every
   Secure Kernel opener now needs, and an argument default that moved — three of them in commits
   whose message was one line, so nothing but the tree said so. Four diffs find what reading the
   section cannot, and each name they print that the section does not mention is an entry to write:

   ```console
   diff <(git show v<last>:tests/golden/tools_list.json | grep -o '"name": *"[a-z_0-9]*"' | sort -u) \
        <(grep -o '"name": *"[a-z_0-9]*"' tests/golden/tools_list.json | sort -u)   # tools added
   git diff v<last>..main -- DONE.md | grep '^+## '                                  # items closed
   git diff v<last>..main -- src | grep -A1 -E '^[-+]\s*#\[default\]'                   # defaults moved
   git diff v<last>..main -- src/server.rs | grep -E '^[-+].*Defaults to'               # defaults stated
   ```

   The third prints an enum's `#[default]` leaving one variant and landing on another — on
   `v0.22.0..main` it shows `Redirect` losing it and `Natural` gaining it — and has to read all of
   `src`, because an argument's enum lives beside its subsystem rather than in `src/server.rs`,
   where the attribute never appears. The fourth is the coarse one: it reads doc comments, so it
   catches a default that only prose states (*Defaults to 30 seconds*) and prints a line for every
   new argument that has one. Neither is `#[serde(default)]`, which marks a field as *optional* and
   on the same range prints seventeen lines, none of them a value that moved. The arm mode is the
   case to remember: no item heading names it, and cutting 0.23.0 found it by reading an item's
   body to the end, which is the slow way and the one that gets skipped.
3. **Dry-run both guards locally**, rather than by eye. They are twenty lines into
   [`release.yml`](../.github/workflows/release.yml) and take a second in `pwsh` — but copy them
   with one change, or the dry-run is worse than not running it. The workflow reads the tag from
   `$env:GITHUB_REF_NAME`, which Actions supplies and your shell does not, so a **verbatim** copy
   compares all three manifests against an empty string and reports a mismatch on a correct tree.
   Set `$tag` yourself. The second guard needs no tag at all: like the workflow, it takes the
   version from `Cargo.toml`, which the first guard has just pinned to the tag.

   ```pwsh
   $tag    = '0.13.1'   # the version about to be released, without the leading v
   $cargo  = [regex]::Match((Get-Content Cargo.toml -Raw), '(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"').Groups[1].Value
   $plugin = (Get-Content .claude-plugin/plugin.json -Raw | ConvertFrom-Json).version
   $readme = [regex]::Match((Get-Content README.md -Raw), 'img\.shields\.io/badge/release-v([^-]+)-').Groups[1].Value
   if ($cargo -ne $tag -or $plugin -ne $tag -or $readme -ne $tag) {
     throw "Version mismatch: tag v$tag, Cargo.toml $cargo, plugin.json $plugin, README badge $readme"
   }
   if ((Get-Content CHANGELOG.md -Raw) -notmatch "(?m)^## \[$([regex]::Escape($cargo))\]") {
     throw "CHANGELOG.md has no '## [$cargo]' section"
   }
   "guards pass: $tag"
   ```

   Dry-run the lint too, with CI's own globs:
   `npx markdownlint-cli2@0.23.2 README.md CHANGELOG.md "docs/**/*.md" "skills/**/*.md"`.
4. **`claude plugin validate . --strict`** — worth running, but know what it answers. It validates
   the marketplace manifest and the plugin's layout; it is **not** a check that the version bump
   is consistent, and it passes just as happily before the bump as after. The version agreement
   is release.yml's guard and nothing else's. **What `--strict` does guard is the plugin root**,
   which is the repository root here (`marketplace.json` names `"."`): a `CLAUDE.md` at a plugin
   root is never loaded as plugin context, the validator warns when it finds one, and `--strict`
   turns that warning into a failure — which is why this repo's `CLAUDE.md` lives in `.claude/`,
   where Claude Code loads it as project instructions all the same. Measured 2026-10-07 on
   Claude Code 2.1.292, cutting 0.22.0, with the file still at the root: `--strict` failed on
   that tree and on `v0.21.0`'s alike, and passed once the file moved.
5. **Run the opt-in stack-lineage fixture on a CET-capable x64 host.** Hosted CI
   does not promise the hardware shadow-stack state this test measures, so it
   remains a separate release gate rather than a silently skipped CI claim. It
   builds all six arms, requires the active planted contradiction to be
   anomalous, requires all five Windows controls to stay non-anomalous, and
   verifies debugger selection restoration after every call:

   ```pwsh
   $env:WINDBG_MCP_STACK_LINEAGE_FIXTURE = "1"
   cargo test --test mcp_smoke stack_lineage_detects_the_active_synthetic_fixture_without_false_positive_controls -- --exact --nocapture
   ```

   The exact prerequisites and measured support boundary are in
   [`smoke-test.md`](smoke-test.md) and [`stack-lineage.md`](stack-lineage.md).
6. **Commit, push, and wait for `main`'s CI to go green *before* tagging.** Then tag annotated —
   `git tag -a vX.Y.Z -m "Release X.Y.Z"` — and push the tag.

**Tagging is the irreversible step**, which is why it is last and why the wait is not optional: the
tag push publishes to the official MCP Registry, and a version number there is spent. A failed
build can be re-run; a published `io.github.glslang/windbg-mcp` version cannot be taken back and
reused.

## Releasing the pane mod

[`mods/windbg-pane/`](../mods/windbg-pane/README.md) is the second plugin the marketplace lists —
a mod, a plugin of hooks rather than of a server — and it is released the way the skill is, not
the way the binary is. **A mod has no artifact.** Installing it copies the folder out of this
repository, and a user's `claude plugin update windbg-pane@windbg-mcp` reinstalls only when the
`version` in
[`mods/windbg-pane/.claude-plugin/plugin.json`](../mods/windbg-pane/.claude-plugin/plugin.json)
has moved — the same rule as the skill at the top of this file, and for the same reason. So the
whole of a pane release is that one field: `release.yml` does not build, zip, attest or publish
it, the tag does not carry it, and the MCPB bundle and the MCP registry entry never include it —
those are the server for clients that are not Claude Code, and a mod runs nowhere else.

**Its version is its own, deliberately.** The server's compatibility axis is DbgEng and the MCP
revision; the mod's is the **Claude Code build**, whose engine writes the mod's API as types when
it loads it (`.claude-plugin/types/`, git-ignored). A new Claude Code can move that API with no
change to this repository, and the fix is then a mod release with nothing to say about the server
— tying the two numbers would cut a server release, with a registry version spent, to ship a pane
fix. The reverse holds too: a server release that changes no payload the pane folds leaves the
pane's version where it is, and a user's update finds nothing to do.

So, when `mods/windbg-pane/` has changed since its version last moved:

1. **Bump `version` in `mods/windbg-pane/.claude-plugin/plugin.json`**, in the PR that makes the
   change or in the release-prep commit, whichever lands it. A documentation-only change under
   `mods/` is the same case as a skill fix: it reaches nobody until the version moves.
2. **Write its CHANGELOG entry under the server's section**, led by the mod's name and new version
   (`**windbg-pane 0.2.0**: …`), so one file still says what a given date shipped and a reader of
   the server's release notes sees that the pane changed without a second changelog to find.
3. **Run what CI runs**: `claude plugin validate mods/windbg-pane` and
   `claude plugin test mods/windbg-pane`. The *WinDbg pane mod* job runs both on a pinned Claude
   Code build (`@anthropic-ai/claude-code@2.1.302` in [`ci.yml`](../.github/workflows/ci.yml)),
   because a mod's tests are a statement about one build's engine: when a newer Claude Code moves
   the API, moving that pin is the change that shows it, and a green run on the old pin says
   nothing about the new build. Move the pin deliberately, with the mod, and say so in the entry.

Nothing else in the checklist changes. The guards in `release.yml` compare the server's three
manifests and never read the mod's, which is right: the tag is the server's.

## What the release is not

**It is not Authenticode signed**, so SmartScreen shows an "unknown publisher" prompt and Defender
may quarantine it — `Trojan:Win32/Bearfoos.B!ml` is the verdict this project has actually drawn, on
a locally built binary. That suffix marks a machine-learning score rather than a signature match, so
the same file lands either side of the line on different days. The attestation above does not help:
it is a supply-chain claim a user verifies deliberately, and nothing on the machine reads it. The
binary does carry a full PE version resource, which is the other cause Microsoft names for that
detection on its own binaries, but the metadata is the cheap half rather than the fix
([`FOLLOWUPS.md`](../FOLLOWUPS.md) item 50 is the certificate decision that remains).

So if a release is reported as quarantined, the fix is a **developer submission**, and it is the
maintainer's to make rather than the reporter's. At
[Microsoft's file submission portal](https://www.microsoft.com/wdsi/filesubmission), submit the
artifact as a **software developer** rather than as a customer: that route runs automated analysis
against the file and, for a clean one, clears the detection for every machine rather than for the
one that reported it — usually within hours, though nothing promises a turnaround. Point the
reporter at [`skills/windbg-debugging/setup.md`](../skills/windbg-debugging/setup.md)'s note
meanwhile: verify the SHA-256 and the attestation, and leave the file in quarantine until the
submission is answered.

Two things about that. It is **per artifact**, so every release needs its own — and the release
before it having been cleared says nothing, since an `!ml` verdict is scored on the file in front of
it. And it is the step that gets *shorter* once the binary is signed: a signature is a stable
identity for the reputation to attach to, where an unsigned build starts from nothing each time.
Worth doing pre-emptively on a release rather than waiting for the first report.

### Switching signing on

The workflow already has the steps; they are skipped while no certificate is configured, and the
build log says so (`No code-signing certificate is configured`). Two repository secrets turn them
on, and nothing else needs editing:

| name | what it holds |
|---|---|
| `CODE_SIGNING_PFX` | the `.pfx`, base64-encoded (`[Convert]::ToBase64String([IO.File]::ReadAllBytes('cert.pfx'))`) |
| `CODE_SIGNING_PFX_PASSWORD` | its password |

Optionally `CODE_SIGNING_TIMESTAMP_URL` as a repository **variable**, if the issuer wants its own
RFC 3161 timestamp server rather than the default.

Check it with a **`workflow_dispatch` dry run** before tagging: signing is deliberately not limited
to tag pushes, so a dry run exercises the whole path and uploads the artifact without publishing
anything.

**A certificate bought today probably is not a `.pfx`.** Since June 2023 the CA/Browser Forum has
required code-signing private keys to live on FIPS 140-2 Level 2 hardware or an equivalent cloud
HSM, so an OV certificate normally arrives on a **token** or as a **cloud signing** service. A
physical token cannot be reached from a GitHub-hosted runner at all — that would mean signing by
hand or running a self-hosted runner — so if the choice is open, take the cloud option. Switching to
one changes a single line in `release.yml`: the `signtool sign` invocation swaps `/f`/`/p` for the
provider flags the vendor documents. Everything around it — where the steps sit relative to
packaging, which files are signed, and the verification — is unaffected.
