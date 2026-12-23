---
name: redeploy
description: Load rebuilt code into the running windbg-mcp server - telling a stdio registration from a Windows service behind `--listen`, checking for live sessions before a stop, building while the old server still runs, restaging the 32-bit worker, and proving which build is answering. Use when a change has to reach the registered server, when updating or restarting the bench's service, or when `cargo build --release` fails with `Access is denied (os error 5)`.
---

# Loading rebuilt code into the running server

To check a change *without* replacing the running server, use the dev profile instead (*Local
verification* in `.claude/CLAUDE.md`). And a server the *plugin* provides is out of reach of all of
this: it runs the last published release, whatever you rebuild (*Plugin vs. dev build*, same file).

**There are two shapes, and which one you are in decides the procedure.** Both run
`target\release\windbg-mcp.exe` and hold it open, so `cargo build --release` fails either way at its
last step with `Access is denied (os error 5)`, *after* compiling successfully. Either way the path
is freed by **renaming** the exe: Windows will not delete or overwrite a running image, but it will
rename one. What differs is what loads the new code, and whose debug sessions that ends:

| | **stdio** | **service over `--listen`** |
|---|---|---|
| Started by | Claude Code, per session | the SCM, at boot (`AUTO_START`) |
| Holds the exe | the client's own child process | the service |
| New code loads on | `/mcp` reconnect | `sc.exe stop`, then `sc.exe start` |
| Loading it ends | this client's debug sessions | **every** client's debug sessions |
| `/mcp` reconnect alone | **is** the fix | changes **nothing**: it reopens a socket to the same process |

## Which shape you are in

**Read the registration, not the host.** `claude mcp list` prints each server's transport: a URL
marked `(HTTP)` is the second column, a command line is the first. A running service proves nothing
on its own. A host can serve HTTP clients from one *and* register a stdio server for this project,
and then `sc.exe query` picks the wrong column. That is worse than guessing, because
`session_status` answers for whichever server is **registered**: you would read the stdio
supervisor's empty session list and then stop a service holding somebody else's live targets.

**`(HTTP)` is not enough on its own either**, because a listener can also run in the *foreground*
(`docs/remote-listener.md`). The registered URL may then be a process the SCM knows nothing about,
with an unrelated service beside it. What settles it is which process holds the socket on the
**server's** machine.

**The registered URL gives the *local* port, which need not be the server's.** A forward is
`-L <local>:<host>:<remote>`, and `ssh` treats the two ports as separate fields. Comparing the URL's
port against the service would then reject the right service, or, if an unrelated one listens on the
*local* number, match that one and send you to stop it. So ask, on the client, who holds the URL's
port, and read the forward from that process:

```console
$ lsof -nP -iTCP:9000 -sTCP:LISTEN                  # on Windows, Get-NetTCPConnection as below
COMMAND   PID ...
ssh     41207 ...
$ ps -ww -o args= -p 41207
ssh -f -N -L 9000:127.0.0.1:8765 <user>@<guest>     # local 9000 -> the server's 8765
```

**If `ssh` holds it there is a forward, whatever its command line shows.** `-L9000:…`, `-NL 9000:…`
and a bind address in front are all accepted. A forward can also come from `~/.ssh/config`, and then
`ssh -G <host>` prints it as `localforward`. Or it was added to a connection that was already open,
and then neither shows it: ask whoever set it up. So do not search the process list for `-L` and take
an empty answer as no forward. An empty answer from `lsof` does not say that either, since it leaves
out other users' processes. Repeat it with `sudo`, and if it is still empty the tunnel is down.

There is no forward on the client when the URL names another machine, or when the server itself holds
the port, and then the URL's own port is the one. Once you have the server's port, ask who holds it on
the server's machine:

```pwsh
$remote = 8765                                                           # the forward's, if there is one
(Get-NetTCPConnection -LocalPort $remote -State Listen).OwningProcess    # the listener's pid
(Get-CimInstance Win32_Service -Filter "Name='windbg-mcp'").ProcessId    # the service's pid
```

The same number twice means it is the service. A mismatch means the endpoint you are talking to is
*not* that service, and stopping it releases somebody else's targets while changing nothing about
yours.

## Between the rename and the restart

The old server keeps running its old code from the renamed file, and the sessions it already holds
are unaffected. **A new open may be refused, though, so keep this gap short.** Every session needs a
new worker process, and the supervisor finds the image for it with `std::env::current_exe()`
(`engine::worker_exe`). Rust's documentation says a platform may answer with the path the program was
*loaded* from rather than its new name, and on Windows the call is `GetModuleFileNameW`. If it does,
the old supervisor starts whatever is at `target\release\windbg-mcp.exe` by then: nothing until the
build finishes, and afterwards the new build, which it turns away when the two build identities
differ (*"the engine worker at … is build …, and this server is build …"*).

**That is read from source and has not been measured here.** The comment on
`engine::tests::a_renamed_supervisor_still_finds_the_released_worker` assumes the opposite, that
workers keep coming from the `.stale` file. Whichever is true, the answer to an open refused that way
is to finish the restart, not to debug the open.

## The stdio shape

1. **Rename the locked exe out of the way:**

   ```console
   mv target/release/windbg-mcp.exe target/release/windbg-mcp.exe.stale
   ```

2. **Build into the free path** with `cargo build --release`. This builds the `dbgscope` revision
   pinned in `Cargo.lock`. If the change depends on a newly pushed `dbgscope` commit, move the pin
   first and commit both together: edit the `rev` in `Cargo.toml`, then `cargo update -p dbgscope`,
   which alone does **not** move a `rev` pin (`.claude/rules/cargo-and-dependencies.md`). For a large
   change, run the build once *before* the rename as well. It compiles everything and fails only at
   the replace, which keeps the gap after the rename short.
3. **Load the new binary** by reconnecting: `/mcp`, then reconnect `windbg` (or restart Claude Code).
   Only after this do the tools run the new code. Prove it before you open a session, since each one
   adds a row:

   ```pwsh
   Get-Process windbg-mcp |
     Select-Object Id, StartTime, @{n='Build'; e={$_.MainModule.FileVersionInfo.ProductVersion}} |
     Sort-Object StartTime
   ```

   **Read the row that started at your reconnect.** If there is none, the reconnect did not start a
   new server. Its build has to name the commit you built, and a `-dirty.<digest>` after that is right
   if you built uncommitted work. Do not read an older row: the version comes from the file at the
   process's path, so an old process can show the new build.
4. **Delete `windbg-mcp.exe.stale`** once the old process is gone, and not before: it demand-pages
   code from that file.

If this host has a 32-bit worker in `target\release\x86\`, the rebuild has stranded that too. Step 5
below says how to rebuild it. Copy it in after the reconnect.

**The delete can be refused**, because reconnecting ends the supervisor and its workers but not a
preserved worker (*What this is* in `.claude/CLAUDE.md`), which may be running from that file. Recover
that one as `docs/sessions.md` says, and do not kill it to free the file. Until then leave the file
alone, and use another suffix for the next rename.

## The service shape

The registered server is **not** a child of Claude Code here. It is a Windows service, often on
another machine, reached over HTTP and perhaps through an ssh forward. The wiring is per machine and
this repository is public, so it is shown with placeholders. Read your own from the host:

```console
$ sc.exe qc windbg-mcp     # on the server's machine
BINARY_PATH_NAME : <repo>\target\release\windbg-mcp.exe --service --listen 127.0.0.1:<port>
START_TYPE       : 2   AUTO_START          SERVICE_START_NAME : LocalSystem
$ ps -ww -o args= -p <pid> # on the client, for the pid that holds the URL's port (above)
ssh -f -N -L <local>:127.0.0.1:<remote> <user>@<guest>
```

**`sc.exe`, never bare `sc`.** In PowerShell, which is the shell `README.md`'s own install steps use,
`sc` is an alias for `Set-Content`, so `sc stop windbg-mcp` writes the text `windbg-mcp` to a file
called `stop` and reports nothing wrong. Over ssh into `cmd.exe` the bare name happens to reach the
real thing, which is how a runbook written from an ssh session ships a command that fails silently
for everyone reading it in a PowerShell window.

**Run each step as its own command and read what it printed before the next.** Do not chain them with
`&&`: it is a PowerShell 7 operator and a parse error in 5.1, and a stop at the end of a chain is one
nobody looked at first.

The order below, building before the stop, ran on the ARM64 bench guest on 2026-09-24. That run did
not cover the 32-bit worker in steps 5 and 7, since none was staged there, or the way back in step 8.
Both are reasoned from the identity check rather than measured. The other readings are from the same
guest on 2026-09-18.

### 1. See what a stop would end

**Stopping the service ends every session it holds, other people's included**, because its workers
exit with it. Look now, and again right before the stop.

**The exception is a preserved worker** (*What this is* in `.claude/CLAUDE.md`): an unresolved remote
kernel or live Secure Kernel session outlives the stop and keeps its target, and no new supervisor
can adopt it. Recover it *first*, while this service still owns it, as `docs/sessions.md` says. The
count below misses one left by an earlier supervisor.

**`session_status` alone does not answer this.** It reports **the calling client's** sessions only
(`Sessions::snapshot` filters `s.owner == caller`, deliberately: another client's handles would be
unusable, and listing them would say how many clients this server has and what they are debugging).
On a listener serving one credential that is the whole truth. On one serving several, a clean
`session_status` is no evidence at all about the others. What settles what is open *right now* is the
**worker count of the service you matched above**, since a supervisor spawns one worker per live
session, as its direct child:

```pwsh
$svc = (Get-CimInstance Win32_Service -Filter "Name='windbg-mcp'").ProcessId
@(Get-CimInstance Win32_Process -Filter "Name='windbg-mcp.exe' AND ParentProcessId=$svc").Count
```

**Scoped to that pid on purpose.** A bare `Get-Process windbg-mcp` counts every supervisor on the
machine and all of their workers, so with a stdio server beside it an idle service reads as holding
sessions. Measured: one open session added one process whose parent was the service.

**Neither of those is a roster, and `--list-listen-clients` is not one either.** It reads the
credential *file*, and the file and the running service can disagree: a `--remove-listen-client` or
`--rotate-listen-client` whose reload failed leaves a token the service still accepts and the file no
longer names, which is exactly the case you would run it to check. There is no way to ask the service
what it has in force, because its only channel carries a status code and no data
(`docs/remote-listener.md`). And the count is a reading *at an instant*: a client the file does not
name can open a session between your check and your stop. So on a multi-client listener this is a
maintenance window and out-of-band coordination, not a check. Nothing in the server will do it for
you, and nothing in it can.

### 2. Put the tree on the commit you mean to run

*That* commit, named. A branch under review is not `main`, and fetching `main` here builds a
different tree and then attributes everything you measure to the code you meant.

```console
git -C <repo> status --short
```

**Stop if that prints anything.** A shared bench's tree is often dirty, with files copied there by
`scp` for one, and a build of it may not be the commit you name. Commit, stash or copy the work aside.
Do not clear it with `reset --hard`, which discards uncommitted tracked work without asking, and
leaves a clean tree that cannot tell you what it destroyed. Then:

```console
git -C <repo> fetch <url> <branch-or-full-sha>
git -C <repo> merge --ff-only FETCH_HEAD
git -C <repo> log --oneline -1
```

**Check the head with that last line** rather than trusting the fetch. If the merge answers
`Not possible to fast-forward`, the tree is on a branch that has diverged, for instance one since
squash-merged. `git -C <repo> switch --detach FETCH_HEAD` gets there without discarding anything: it
leaves the old branch where it was, and stops rather than overwrite a local edit.

Fetch **over HTTPS by URL**. The bench guest's `origin` is an SSH remote with no key on it, so a plain
`git fetch` fails with *"make sure you have the correct access rights"*, which reads as a permissions
problem and is a missing key. Giving the URL avoids reconfiguring their remote (`dbgscope`'s remote
there is already HTTPS and fetches fine).

### 3. Build once with the service still up

**Check free space first.** The bench guest fills up, and the failure names a compiler bug rather
than a disk (`rustc-LLVM ERROR: IO failure on output stream`). Measured 2026-09-18: **2.0 GB** free
against a 9.79 GB `target\debug\incremental`. Deleting that one directory, which is regenerable,
git-ignored and *not* `target\release`, gave 11.0 GB back.

**Then `cd <repo>`, and only then build.** The `git -C <repo>` above updates that checkout **without
changing the shell's directory**, so a bare `cargo build` run from anywhere else either finds no
manifest or, worse, builds a different checkout and restarts the service on it. The paths below are
relative to `<repo>` for the same reason.

```console
cargo build --release
```

**Expect one particular failure**: `failed to remove file … Access is denied (os error 5)`.
Everything has compiled by then, so this is the pre-warm that keeps the next step short. Any other
error is a real one, and nothing about the running service has been touched yet.

### 4. Rename the exe and build again

```console
ren target\release\windbg-mcp.exe windbg-mcp.exe.stale
cargo build --release
```

With the pre-warm done, this build took about 30 seconds. If it fails, rename `.stale` back: the
service never stopped. If the *rename* fails because a `.stale` is already there, delete that one
first, and if the delete is refused, a preserved worker may still be running from it: leave it and
pick another suffix.

### 5. Rebuild the 32-bit worker, if this host has one

**Step 4 did not rebuild it, and the identity check will reject the old one.** `x86\windbg-mcp.exe`
is a second target triple Cargo does not build for you, and the build identity on
`WorkerMessage::Ready` refuses a worker built from *any* other state of the tree. **A commit changes
the identity**, not just a code change, since it digests the uncommitted diff of `build.rs`'s
`INPUTS` and committing takes that diff to empty (`.claude/rules/worker-architecture.md`). So a
documentation-only commit is enough to strand it, and the symptom reads as a *missing* file rather
than a stale one: "this host could not give the target a 32-bit worker", with every 32-bit dump and
WoW64 attach losing SOS.

```console
cargo build --release --target i686-pc-windows-msvc
```

That lands in the triple's own directory, not in the `x86\` subdirectory the loader rule needs, so it
still has to be copied. **Not yet**: until the stop, the old supervisor would turn the new worker away
exactly as the new one will turn away the old.

**It also needs a 32-bit `dbgeng.dll` beside it, and without one the copy buys nothing.**
`engine::x86_worker_image` returns `None` unless both files are in `x86\`, and that check is not
caution. The engine is an import-table dependency the loader resolves *before `main`*, so a worker
with no engine next to it does not fail to open a dump; it fails to **start**, as a loader error with
no Rust in it. Without the pair, an x86 target still opens in the 64-bit build and only SOS is lost,
which is deliberate and not a failure (`.claude/rules/worker-architecture.md`).

The bench guest had no `target\release\x86\` at all when checked on 2026-09-18, so there this step is
for whoever wants 32-bit sessions with SOS, and skipping it strands nothing.

### 6. Look again, then stop

**Repeat step 1's count.** The builds took minutes, and somebody can have opened a session since.

```console
sc.exe stop windbg-mcp
sc.exe query windbg-mcp
```

**The second line is what says `STOPPED`.** `sc.exe stop` prints the state at the moment of the
request, which is still `RUNNING`, and the gap is not always brief: a stop ends the accept loop and
*then* releases every target, which on a host holding a live kernel is minutes. `STOP_PENDING` is not
stopped, and connections already accepted are served until the process exits. The name is fixed by
`--install-service`, which is why `README.md`'s install ends `Start-Service windbg-mcp`. The *path* it
was installed from is the machine-specific half, and `sc.exe qc` prints that.

### 7. Stage the 32-bit worker, then start

The first two lines are only for a host that did step 5. The rename keeps the old worker for the way
back in step 8. If a `.stale` is already there, do as in step 4. If there is no old worker, skip the
rename, and `mkdir target\release\x86` first if the directory is missing too:

```console
ren target\release\x86\windbg-mcp.exe windbg-mcp.exe.stale
copy target\i686-pc-windows-msvc\release\windbg-mcp.exe target\release\x86\
sc.exe start windbg-mcp
```

### 8. Prove which build is answering, then delete `.stale`

**Neither the service state nor the exe's date is proof.** `RUNNING` says a process started, and a
date says when a file was written, not what from (`.claude/rules/measurement-provenance.md`). Read
the new process's version:

```pwsh
$svc = (Get-CimInstance Win32_Service -Filter "Name='windbg-mcp'").ProcessId
(Get-Process -Id $svc).MainModule.FileVersionInfo.ProductVersion    # 0.19.0+g18c958fa on 2026-09-24
```

It has to name step 2's commit, with no `-dirty`. **Ask the new pid only.** That property is read from
the file at the process's path, not from its memory, so for a process started *before* the exe was
replaced it can name a build that process is not running.

Then make one MCP call. The `serverInfo.version` in the `initialize` reply is compiled into the code
that is answering, so it is the authority if the two disagree. **There is nothing to do on the client
first**: a tunnel survives the restart (it forwards a port, and only the far end went away), and the
next tool call reconnects on its own. Measured: an `open_dump` straight after `sc.exe start` succeeded
with no `/mcp` reconnect.

Only then delete `target\release\windbg-mcp.exe.stale`, and the one in `x86\` if step 7 made it.
**Until you do, they are the way back, and they go back together**: count the sessions and stop as in
step 6, swap the names in both directories, then start. The old server turns the new 32-bit worker
away, so swapping only the server's own exe costs every 32-bit target its SOS. If a delete is refused,
see the end of *The stdio shape*.

**Do not paste a bench's own wiring into this file.** The hostname, account and port are
machine-specific, `AGENTS.md` keeps them out of version control, and the repository is public, which
is how a sandbox guest's name reached a tracked file once and had to be taken out again.
