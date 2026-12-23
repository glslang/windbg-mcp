---
paths:
  - "skills/msrc-patch-diff/**"
  - "docs/cve-patch-diff-acceptance.md"
  - "docs/samples/cve-*"
---

## The MSRC patch-diff skill

**It is shipped but not served, and it is still a build input.** The plugin publishes
`skills/msrc-patch-diff/`, and `src/skills.rs` names it in `PLUGIN_ONLY`. A file added to it
therefore needs no `SOURCES` entry, and a tool name written into it decides nothing about which
clients are offered a skill. But `build.rs` lists all of `skills` in `INPUTS`, and the dirty stamp is
a digest of `git diff HEAD` over those inputs. An uncommitted edit to this skill's Python or
Markdown stamps the server `-dirty.<digest>`, and committing it moves the stamp again. On a tree
that also serves a bench, that is the 32-bit worker identity trap in
`.claude/rules/worker-architecture.md`, set off by a skill the server never serves.

**CI lints its Markdown and runs none of its Python.** `skills/**/*.md` is in the markdownlint
globs; no workflow runs `scripts/test_evidence.py`. Run the tests from the skill directory with
`python3 -B -m unittest discover -s scripts`. For a new test, invert the condition it covers in a
throwaway copy and watch it fail. Run the copy with
`python3 -B -X pycache_prefix="$(mktemp -d)" -m unittest discover -s scripts`. `-B` only stops
`.pyc` files from being written. A cached one whose recorded mtime and size match a same-size
mutant still runs instead of the mutant, so the test stays green and the mutation looks missed.
Deleting `__pycache__` does not reliably prevent this: Apple's `/usr/bin/python3` keeps its cache
under `~/Library/Caches/com.apple.python`, not beside the source.

**Evidence stays out of the repository and out of temporary folders.** Relative paths in the
skill's commands are relative to the skill directory. A relative `--out` therefore writes
Microsoft binaries and PDBs into the checkout, where `git diff HEAD` does not see them. Plain
`git status` lists a DLL but not a PDB, driver or executable, because `.gitignore` excludes
`*.pdb`, `*.sys` and `*.exe`; `git status --ignored` shows them too. Commit the kinds of file
[the acceptance record](../../docs/cve-patch-diff-acceptance.md) commits under `docs/samples/`,
such as its acquisition evidence (source URLs, hashes, download manifests) and normalised
captures with opaque IDs and temporary paths rewritten. Never commit DLLs, PDBs or credentials.
Anything under `/private/tmp` is lost to routine cleanup. The BinDiff build behind
that record was lost that way, and the next CVE run had to rebuild it before it could compare
anything.

**Facts about the outside world name the build and the date.** What `similarity_status` reports
depends on Binary Ninja's edition and build, and what Winbindex covers changes over time. MSRC
records get revised. So the skill says "on 6.0.10905 Personal" and "when this was checked on
2026-12-16". An undated version reads as a permanent property and goes stale without anyone
noticing.

Mechanism claims are worse, because they sound like reasoning. The run that added those facts
drafted three that were false, each caught only by checking it against the thing itself:

- that pip's leftover `dist-info` makes the old version the one reported (the new one was, and
  both are visible);
- that an ARM64 guest cannot run an x64 DLL (it emulates x64; the reason not to load the DLL is
  that loading it executes it);
- that `timeline`'s hashes show which files were only rebuilt (a hash cannot tell a rebuild with
  identical code from a code change).

[`measurement-provenance.md`](measurement-provenance.md) has the general form.

**A nearby result does not upgrade an acceptance item.** The statuses are `passed`, `failed`,
`not_run` and `tentative`, and the partial forms stay partial in the skill and in every record:

- A substitute diff is reported outside acceptance.
- An `open_dump` of the selected build's file exercises the coordinate guard. It is recorded
  apart from the live handoff.
- An unchanged generation, identity and modified flag is less than the unchanged-analysis check,
  which needs names, types, comments and analysis bytes captured before and after.

**Secrets pass through this workflow in three places.**

- The companion's bearer token is in its private `profiles.json`.
- The listener's token is in the client's MCP registration, as an `Authorization` header.
- A companion WinDbg profile holds a copy of that same listener token.

Scripts read them in-process and print key names at most. A backup of `profiles.json` taken
before editing it is a second copy of the token, so report where it is and that it should be
deleted.
