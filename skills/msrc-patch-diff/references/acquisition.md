# Acquisition and release evidence

Run the helper with Python 3.10 or later; it uses the standard library. Paths below
are relative to this skill directory. Each command requires a new output directory
and preserves source metadata. Downloads are limited to 128 MiB per binary.
Keep evidence, and any BinDiff build, outside temporary folders: macOS clears
`/private/tmp` on reboot and in routine cleanup.

## MSRC lookup

```console
python3 scripts/evidence.py msrc CVE-2026-83498 --out ~/msrc-evidence/cve-83498/msrc
```

The [official CVRF API](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API/blob/main/docs/swagger.json)
provides `updates/{CVE}` to identify documents and `cvrf/{document-ID}` to retrieve
them using `Accept: application/json`. The helper joins product IDs to names and
preserves exact vulnerability records. It does not guess a release or filename.
Errors, HTML or unexpected formats mean retrieval failed, not that the CVE is absent.

Use [Windows release health](https://learn.microsoft.com/en-us/windows/release-health/)
and its product update histories to check dates, Preview/OOB labels, KBs and
supersedence. Stable means non-preview production updates in the selected product.

## Binary inventory and download

Winbindex is a metadata index; binary bytes come from Microsoft. Its
[source/data layout](https://github.com/m417z/winbindex) and
[ARM64 index](https://github.com/m417z/winbindex-data-arm64) are public. Check the
product lane and PE machine type. Shared updates can name additional Windows
versions; retain that relationship in the manifest.

Lanes are named after client releases (`11-24H2`, `22H2`, `1809`, …). Windows Server
2016 and 2019 share their KBs with Windows 10 1607 and 1809, but Server 2022 and
2025 ship their own KBs and builds (2025's July 2026 fix is 10.0.26100.33158, not
the client's 26100.8875). No MSMQ file was indexed for either when this was checked
on 2026-12-16. Do not substitute a client lane's file for one of those; use the
Update Catalog. When a lane is missing, the helper's error lists the lanes that
are indexed for that file.

```console
python3 scripts/evidence.py timeline vertdll.dll --arch x64 --windows 11-24H2 \
  --out ~/msrc-evidence/cve-83498/timeline
python3 scripts/evidence.py inventory vertdll.dll --arch x64 --windows 11-24H2 \
  --kb KB5124008 --out ~/msrc-evidence/cve-83498/current-index
python3 scripts/evidence.py inventory vertdll.dll --arch x64 --windows 11-24H2 \
  --kb KB5121003 --out ~/msrc-evidence/cve-83498/previous-index
python3 scripts/evidence.py download \
  --inventory ~/msrc-evidence/cve-83498/current-index/inventory.json \
  --sha256 SELECTED_SHA256 --out ~/msrc-evidence/cve-83498/target
```

`timeline` prints each update of the lane carrying the file, oldest first, with
its hash, file version and Microsoft's heading, and marks with `*` each row whose
hash differs from the row before it. Its dates and Preview/Out-of-band labels are
index metadata: confirm them in Microsoft's update history before choosing a pair.

Choose a hash from `inventory.json`; resolve multiple entries using assembly/path
metadata instead of choosing the first. Repeat download for the reference.
`download.json` records the entry, Microsoft URL, SHA-256 and measured PE identity.
A matching hash verifies consistency with selected metadata. Independently verify
Authenticode/catalog signatures where tooling is available; otherwise record
`not_verified`. Index signature metadata is not a local signature verification.

For missing artifacts, follow the remediation link to
[Microsoft Update Catalog](https://www.catalog.update.microsoft.com/), verify the
product/architecture/KB and download its actual linked Microsoft package URL.
Preserve package hashes and file lists. Extract without installing. Modern
checkpoint/delta packages may require a matching base and Windows servicing tools.
Do not rename a delta into a DLL or borrow a same-named file from another branch.
Report unavailable bases/tooling and preserve completed work.

## Worked selection: CVE-2026-83498

MSRC's September 2026 record, retrieved 2026-09-09, identifies a VBS Enclave issue.
For Windows 11 24H2 x64/ARM64, its remediation is KB5124008, fixed OS build
10.0.26100.9445, with `Supercedence: 5121003`. Other products have different fixed
builds/KBs; do not reuse this pair for every affected product.

The record's `AffectedFiles` lists are empty. Microsoft documents
[vertdll.dll as a VBS enclave API component](https://learn.microsoft.com/en-us/windows/win32/trusted-execution/enclaves-available-in-vertdll),
so it is a defensible **candidate**, not an MSRC-confirmed affected filename.
For 24H2 x64, Winbindex associates file version 10.0.26100.9444 with KB5124008 and
10.0.26100.8972 with KB5121003. File versions differ from the OS builds. Intervening
KB5120998 is labeled Preview and excluded from the stable pair. Recheck Microsoft
update history when using this example; these dated observations are not a permanent
definition of current and previous stable.

A changed vertdll.dll function is evidence about those files. The CVE number does
not by itself establish which function fixes the vulnerability.

## Worked selection: CVE-2026-50447

MSRC's July 2026 record, retrieved 2026-12-16, describes an MSMQ heap overflow
reached through a "maliciously formed domain name". For Windows 11 24H2 x64 the
remediation is KB5101650 (26100.8875), with `Supercedence: 5094126`.

On that date the current and previous stable releases were two December
out-of-band updates, KB5143899 and KB5143579. Both carry the same mqqm.dll hash, so
that pair has nothing to compare, and the fix-boundary pair KB5094126 → KB5101650
does the work. KB5095093, the June preview in between, changed instruction text in
two mqqm.dll functions and no function's structure. Comparing it with KB5101650
therefore isolated what July added.

Index hashes showed which MSMQ files changed at the boundary. Diffing those files
found code changes only in mqqm.dll; mqac.sys, mqsec.dll and mqrt.dll were rebuilt
with identical code. The same CVRF document
fixes four other MSMQ CVEs, and mqqm.dll had three new feature-gated sites. Mapping
by CWE and vector made one site the best candidate, but no site parses a domain
name. The report therefore left the attribution open.

External BinDiff then scored six of 5,633 matches below 1.0: the five functions of
the three fix sites and one WIL initializer. All 51 unmatched functions were new in the target. It scored
1.0 for the 72 other functions the instruction diff had flagged, mostly trace-ID
renumbering. A fix that only changes a constant would also score 1.0, so filtering by
score alone can miss one.

## External BinDiff build

The [Personal acceptance](https://github.com/glslang/windbg-mcp/blob/main/docs/cve-patch-diff-acceptance.md)
ran a BinDiff 8 CLI that was built locally, not installed. It came from the BN SDK's
BinDiff fork at commit `a83d07f038463839533ee91f487fff701537a309`, with the one-line
`MutexLock(&mutex)` change its pinned Abseil needs, as the companion's
[validation record](https://github.com/glslang/binja-windbg-mcp/blob/main/docs/binja-windbg-mcp-validation.md#personal-similarity-validation--2026-09-08)
describes. Its SHA-256,
`22a508a735f049b0aa71de8a0a4d5f58fc66698d0acc751d48a6e24043152ecc`, is in
[`similarity-windbg-20260911.json`](https://github.com/glslang/windbg-mcp/blob/main/docs/samples/similarity-windbg-20260911.json).
That build lived under `/private/tmp` and was gone by 2026-12-16.

It was rebuilt that day outside temporary folders, against the SDK-pinned BinExport,
with CMake 4.0 and Apple clang 21. Only the CLI target is needed:

```console
mkdir ~/bindiff-build && cd ~/bindiff-build
git init -q src && git -C src remote add origin https://github.com/Vector35/google_bindiff.git
git -C src fetch -q --depth 1 origin a83d07f038463839533ee91f487fff701537a309
git -C src checkout -q FETCH_HEAD
git init -q binexport && git -C binexport remote add origin https://github.com/Vector35/binexport.git
git -C binexport fetch -q --depth 1 origin c29b5f7767a66ddefefde03e4530cad0cd6b8639
git -C binexport checkout -q FETCH_HEAD
sed -i '' 's/absl::MutexLock lock(g_queue_mutex);/absl::MutexLock lock(\&g_queue_mutex);/' \
  src/main_portable.cc
cmake -S src -B build -DCMAKE_BUILD_TYPE=Release \
  -DBINDIFF_ENABLE_IDAPRO=OFF -DBINEXPORT_ENABLE_IDAPRO=OFF \
  -DBINDIFF_BUILD_TESTING=OFF -DBINDIFF_BUILD_BENCHMARK=OFF \
  -DBINEXPORT_BUILD_TESTING=OFF -DBINEXPORT_BUILD_BENCHMARK=OFF
cmake --build build --target bindiff -j
```

Every fetched dependency (Abseil, Protobuf, googletest, SQLite) is pinned by hash.
The binary reports `BinDiff 8 (@internal, <build date>)`, so a rebuild does not
reproduce the recorded hash: record the new SHA-256 and both source commits in the
manifest, because the hash says which binary produced a capture. Pass its absolute
path to the GUI helper below, or set `similarity.bindiff_path` as the companion's
[setup](https://github.com/glslang/binja-windbg-mcp/blob/main/docs/similarity.md#personal-setup)
describes. The companion reads that setting when its listener starts, so restart
BN after changing it.

## GUI capture fallback

When native MCP is unavailable, the bundled [GUI capture helper](../scripts/gui_capture.py)
can run in an empty, disposable BN6 Personal GUI. For an isolated process use
`--new-instance`, `BN_USER_DIRECTORY` and `BN_QSETTINGS_POSTFIX` as described in
[BN troubleshooting](https://docs.binary.ninja/guide/troubleshooting.html). Merely
changing the user directory can forward the launch to an existing instance.
Complete the first-run wizard before starting a capture. For an automated disposable
profile, write `{"ui.allowWelcome": false}` to its `settings.json` before launch.
BN 6.0.10601 on macOS can abort when the application Quit action closes the main
window while `FirstSetupDialog` is still active, even without the companion loaded.
The helper refuses to start or request quit through an active modal dialog.
Run one disposable instance at a time and record its exit status before starting
the next; an exit code of zero, without forced termination, is required for clean
shutdown evidence. Keep this setting scoped to the disposable profile.
Put the companion checkout and
this skill's `scripts` directory on that GUI's Python path, with the companion's
dependencies installed, then run from its Python console:

```python
from gui_capture import start

start(
    "/absolute/path/to/msrc-evidence/cve-83498/reference/vertdll.dll",
    "/absolute/path/to/msrc-evidence/cve-83498/target/vertdll.dll",
    "/absolute/path/to/bindiff",
    "/absolute/path/to/msrc-evidence/cve-83498/capture",
)
```

The helper opens only these two files, creates its own companion workspace, records
all match/unmatched pages and up to ten diffs, navigates to a target match, compares
before/after hashes of analysis state and bytes, and writes `capture.json`.
It closes its comparison and workspace. It leaves the views open by default;
`quit_on_finish=True` requests exit through the application's Quit action; confirm
it actually exits before recording quit acceptance. Quit refusal is retained under
`cleanup_errors`; a successful request alone does not establish clean exit.
This is a direct companion API
capture, not an MCP transport or live WinDbg test.

If a previous capture shows generation changes caused by displaying the target
function, rerun in a fresh disposable GUI with `prepare_target_rva` set to that
target RVA (an integer, for example `0x1000`). The helper navigates there and waits
for analysis before taking its baseline, recording this preparation in the capture.
It still checks generations across comparison and result navigation. Use an RVA
from the exact target build's prior capture; preparation does not establish CVE
relevance or justify accepting generation changes during the measured run.
