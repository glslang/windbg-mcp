---
name: redeploy
description: Load rebuilt code into the running windbg-mcp server - telling a stdio registration from a Windows service behind `--listen`, checking for live sessions before a stop, building while the old server still runs, restaging the 32-bit worker, proving which build is answering, and bringing back the ssh tunnel to it. Use when a change has to reach the registered server, before any `cargo build --release` in the checkout a running server uses, when updating or restarting the bench's service, when that build fails with `Access is denied (os error 5)`, or when the registered server answers `ECONNREFUSED`.
---

# Loading rebuilt code into the running server

To check a change *without* replacing the running server, use the dev profile instead (*Local
verification* in `.claude/CLAUDE.md`). And a server the *plugin* provides is out of reach of all of
this: it runs the last published release, whatever you rebuild (*Plugin vs. dev build*, same file).

**There are two shapes, and which one you are in decides the procedure.** Both run
`target\release\windbg-mcp.exe`, and a plain `cargo build --release` over a running exe can go two
ways. Usually it compiles everything and then fails with `Access is denied (os error 5)`, because
Windows will not delete the last name of a running exe. But a version bump or a Cargo update can leave
the old exe a second name in Cargo's own folders. Then the build succeeds, and puts the new exe under a
server still running the old one. So both shapes first give the exe a second name themselves,
`windbg-mcp.exe.stale`. That lets the build replace it, and keeps the old build as the way back. What
differs is what loads the new code, and whose debug sessions that ends:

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
out other users' processes. Repeat it with `sudo`, and if it is still empty the tunnel is down
(*When the tunnel is down*, below).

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

## When the tunnel is down

**With the server on another machine, `ECONNREFUSED` at a loopback URL says that nothing holds the port
on this one.** It says nothing about the server. The tunnel is an `ssh` process that somebody started.
It ends when either machine restarts, or when the server's has not answered for a few minutes, as while
it is suspended. Nothing starts it again, and that is on purpose: the server's machine may be off, so the
tunnel is brought up when it is needed and not at login.

1. **See whether the server's machine is up**, and read the port its service listens on:

   ```console
   ssh -o ConnectTimeout=10 <user>@<guest> sc.exe query windbg-mcp
   ssh -o ConnectTimeout=10 <user>@<guest> sc.exe qc windbg-mcp
   ```

   If `ssh` itself times out, the machine is most likely off or suspended, and no tunnel will help
   until it is back. A hypervisor on this machine can say which: `prlctl list -a` for Parallels.
2. **Start the tunnel.** `<local>` is the port in the registered URL, and `<remote>` the one after
   `--listen`:

   ```console
   ssh -f -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L <local>:127.0.0.1:<remote> <user>@<guest>
   ```

   It returns as soon as the port is open. `Address already in use` means that something else has the
   port, perhaps a tunnel that is up already.
3. **Check it with `claude mcp list`**, which should say `Connected`. A session that began while the
   tunnel was down goes on without the server's tools until the user reconnects it: `/mcp`.

These steps brought it back on 2027-01-02.

## Between the build and the restart

**Once the new exe is in place, the old server refuses new sessions, so restart soon after the build.**
The sessions it already holds carry on, and can be ended as usual. A new one needs a new worker
process, which the supervisor starts from `std::env::current_exe()` (`engine::worker_exe`). On Windows
that stays the path the server was started from, whatever has happened to the file since. So the old
supervisor starts the new build, and turns it away when the two build identities differ: *"the engine
worker at … is build …, and this server is build …"*. The answer to that is to finish the restart, not
to debug the open.

Measured on the ARM64 bench guest on 2026-12-23, with a 0.24.0 server whose exe was replaced by 0.25.0.

## The stdio shape

**Call `session_status` before you start.** The reconnect in step 3 ends this client's sessions, and an
unresolved remote kernel or live Secure Kernel session has to be recovered first, while this server
still owns it, as `docs/sessions.md` says. No new server can adopt one.

1. **Give the running exe a second name:**

   ```console
   fsutil hardlink create target/release/windbg-mcp.exe.stale target/release/windbg-mcp.exe
   ```

2. **Build** with `cargo build --release`. This builds the `dbgscope` revision pinned in `Cargo.lock`.
   If the change depends on a newly pushed `dbgscope` commit, move the pin first and commit both
   together: edit the `rev` in `Cargo.toml`, then `cargo update -p dbgscope`, which alone does **not**
   move a `rev` pin (`.claude/rules/cargo-and-dependencies.md`). If either command fails, step 5 below
   says what to do.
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
   process's path, so an old process can show the new build. If your client shows the `initialize`
   reply, the `serverInfo.version` in it settles the question (step 8).
4. **Delete `windbg-mcp.exe.stale`** once the old process is gone, and not before: it demand-pages
   code from that file.

If this host has a 32-bit worker in `target\release\x86\`, the rebuild has stranded that too. Rebuild
it as in step 4 below and, after the reconnect, swap it in with step 7's rename and copy.

**The delete can be refused**, because reconnecting ends the supervisor and its workers but not a
preserved worker (*What this is* in `.claude/CLAUDE.md`), which may be running from that file. Recover
that one as `docs/sessions.md` says, and do not kill it to free the file. Until then leave the file
alone, and use another suffix next time.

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

These steps ran on the ARM64 bench guest on 2026-12-23, the way back in step 8 included. The 32-bit
worker in steps 4 and 7 did not, since none is staged there: that part is reasoned from the identity
check rather than measured. Undated readings are from the same guest on 2026-09-18.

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

### 3. Get ready to build

**Check free space first.** The bench guest fills up, and the failure names a compiler bug rather
than a disk (`rustc-LLVM ERROR: IO failure on output stream`). Measured 2026-09-18: **2.0 GB** free
against a 9.79 GB `target\debug\incremental`. Deleting that one directory, which is regenerable,
git-ignored and *not* `target\release`, gave 11.0 GB back.

**Then `cd <repo>`, and only then build.** The `git -C <repo>` above updates that checkout **without
changing the shell's directory**, so a bare `cargo build` run from anywhere else either finds no
manifest or, worse, builds a different checkout and restarts the service on it. The paths below are
relative to `<repo>` for the same reason.

### 4. Build the 32-bit worker, if this host has one

**Step 5 does not build it, and the identity check will reject the old one.** `x86\windbg-mcp.exe`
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
exactly as the new one will turn away the old. It is built before step 5 because that build is the one
after which the old server refuses new sessions.

**Skip this step, and the first two lines of step 7, on a host with no
`target\release\x86\windbg-mcp.exe`.** The bench guest had none when checked on 2026-12-23. Nothing is
stranded there: a 32-bit target opens in the 64-bit build, and only SOS is lost. Setting up a 32-bit
worker for the first time is a separate job that also needs a 32-bit engine: see `docs/install.md`.

### 5. Give the running exe a second name, then build

```console
fsutil hardlink create target\release\windbg-mcp.exe.stale target\release\windbg-mcp.exe
cargo build --release
```

The service goes on running the old build, which is now the `.stale` file. When this build finishes it
starts refusing new sessions (*Between the build and the restart*), so go straight on to step 6.

**If the first command says the file already exists**, that is the `.stale` of an earlier redeploy.
Delete it and repeat. If the delete is refused, a preserved worker may still be running from it: leave
it and pick another suffix.

**If the build fails on the code**, the running service has not been touched. Fix it and build again,
without the first command. **If it still ends in `Access is denied`**, this host will not replace a
running exe that way. Delete `.stale`, rename the exe to that name instead, and build again. If that
build fails, rename `.stale` back before anything else: with nothing at the path, the running server
refuses new sessions and no new one can start.

### 6. Look again, then stop

**Repeat step 1's count.** The builds took minutes, and somebody can have opened a session since.

```console
sc.exe stop windbg-mcp
sc.exe query windbg-mcp
```

**The second line is what says `STOPPED`.** `sc.exe stop` prints the state at the moment of the
request, `RUNNING` or `STOP_PENDING`, and the gap is not always brief: a stop ends the accept loop and
*then* releases every target, which on a host holding a live kernel is minutes. `STOP_PENDING` is not
stopped, and connections already accepted are served until the process exits. The name is fixed by
`--install-service`, which is why `README.md`'s install ends `Start-Service windbg-mcp`. The *path* it
was installed from is the machine-specific half, and `sc.exe qc` prints that.

### 7. Stage the 32-bit worker, then start

The first two lines are only for a host that did step 4. The rename keeps the old worker for the way
back in step 8. If a `.stale` is already there, do as in step 5:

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
(Get-Process -Id $svc).MainModule.FileVersionInfo.ProductVersion    # 0.25.0+g5fc52ad8 on 2026-12-23
```

It has to name step 2's commit, with no `-dirty`. **Ask the new pid only.** That property is read from
the file at the process's path, not from its memory, so for a process started *before* the exe was
replaced it can name a build that process is not running.

Then make one MCP call. The `serverInfo.version` in the `initialize` reply is compiled into the code
that is answering, so it is the authority if the two disagree. Claude Code writes that reply to the
file named by `--debug-file`, as `serverVersion`. **There is nothing to do on the client
first**: a tunnel survives the restart (it forwards a port, and only the far end went away), and the
next tool call reconnects on its own. Measured: an `open_dump` straight after `sc.exe start` succeeded
with no `/mcp` reconnect.

Only then delete `target\release\windbg-mcp.exe.stale`, and the one in `x86\` if step 7 made it.
**Until you do, they are the way back, and they go back together**: count the sessions and stop as in
step 6, swap the names wherever there is a `.stale`, then start. The old server turns the new 32-bit
worker away, so swapping only the server's own exe costs every 32-bit target its SOS. If a delete is
refused, see the end of *The stdio shape*.

**Do not paste a bench's own wiring into this file.** The hostname, account and port are
machine-specific, `AGENTS.md` keeps them out of version control, and the repository is public, which
is how a sandbox guest's name reached a tracked file once and had to be taken out again.
