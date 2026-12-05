[CmdletBinding()]
param(
    [string] $Server,
    [string] $Fixture,
    [string] $Dump,
    [ValidateSet('normal', 'tail', 'seh', 'threadpool', 'fiber', 'synthetic')]
    [string] $Case = 'normal',
    [ValidateRange(1, 256)]
    [int] $Frames = 64,
    [Nullable[uint32]] $ThreadSystemId,
    [switch] $SelectOtherThread,
    [ValidateSet('current', 'stored_exception')]
    [string] $Context = 'current'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Relative paths are resolved against PowerShell's location, not [IO.Path]::GetFullPath's: that uses
# the process working directory, which Set-Location does not move (it is often the home directory).
# Resolved once, here, so the file Test-Path checks below is the file that is launched or opened.
function Resolve-UserPath([string] $Path) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

if (-not $Server) {
    $Server = Join-Path $PSScriptRoot '..\target\debug\windbg-mcp.exe'
}
$Server = Resolve-UserPath $Server
if ($Fixture) {
    $Fixture = Resolve-UserPath $Fixture
}
if ($Dump) {
    $Dump = Resolve-UserPath $Dump
}
if (-not (Test-Path -LiteralPath $Server -PathType Leaf)) {
    throw "windbg-mcp was not found at $Server; run cargo build first or pass -Server"
}
if ($Fixture -and $Dump) {
    throw '-Fixture and -Dump are mutually exclusive'
}
if (-not $Fixture -and -not $Dump) {
    $build = & (Join-Path $PSScriptRoot 'build_stack_lineage_fixture.ps1') | ConvertFrom-Json
    $Fixture = $build.output
}
if ($Fixture -and -not (Test-Path -LiteralPath $Fixture -PathType Leaf)) {
    throw "stack-lineage fixture was not found at $Fixture"
}
if ($Dump -and -not (Test-Path -LiteralPath $Dump -PathType Leaf)) {
    throw "stack-lineage dump was not found at $Dump"
}
if ($SelectOtherThread -and $null -ne $ThreadSystemId) {
    throw '-SelectOtherThread and -ThreadSystemId are mutually exclusive'
}
if (-not $Dump -and $Context -ne 'current') {
    throw '-Context stored_exception requires -Dump'
}

$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $Server
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $false
$process = [Diagnostics.Process]::new()
$process.StartInfo = $start
if (-not $process.Start()) {
    throw 'windbg-mcp did not start'
}

$nextId = 0
function Invoke-McpRequest([string] $Method, [hashtable] $Params) {
    $script:nextId++
    $request = @{
        jsonrpc = '2.0'
        id = $script:nextId
        method = $Method
        params = $Params
    } | ConvertTo-Json -Compress -Depth 20
    $process.StandardInput.WriteLine($request)
    $process.StandardInput.Flush()
    while ($true) {
        $line = $process.StandardOutput.ReadLine()
        if ($null -eq $line) {
            throw "windbg-mcp closed stdout while answering $Method"
        }
        $reply = $line | ConvertFrom-Json
        if ($null -eq $reply.PSObject.Properties['id'] -or $reply.id -ne $script:nextId) {
            continue
        }
        if ($null -ne $reply.PSObject.Properties['error']) {
            throw "$Method failed: $($reply.error | ConvertTo-Json -Compress -Depth 20)"
        }
        return $reply
    }
}

try {
    Invoke-McpRequest 'initialize' @{
        protocolVersion = '2025-11-25'
        capabilities = @{}
        clientInfo = @{ name = 'stack-lineage-runner'; version = '1' }
    } | Out-Null
    $process.StandardInput.WriteLine((@{
        jsonrpc = '2.0'
        method = 'notifications/initialized'
        params = @{}
    } | ConvertTo-Json -Compress))
    $process.StandardInput.Flush()

    if ($Dump) {
        $opened = Invoke-McpRequest 'tools/call' @{
            name = 'open_dump'
            arguments = @{ path = $Dump }
        }
    } else {
        $commandLine = '"{0}" {1}' -f $Fixture, $Case
        $opened = Invoke-McpRequest 'tools/call' @{
            name = 'launch'
            arguments = @{ command_line = $commandLine }
        }
    }
    $session = $opened.result.structuredContent.session_id
    if (-not $session) {
        throw "target opener returned no session_id: $($opened | ConvertTo-Json -Compress -Depth 20)"
    }

    if (-not $Dump) {
        Invoke-McpRequest 'tools/call' @{
            name = 'go'
            arguments = @{ session_id = $session }
        } | Out-Null
    }
    $before = Invoke-McpRequest 'tools/call' @{
        name = 'backtrace'
        arguments = @{ session_id = $session; frames = $Frames }
    }
    if ($SelectOtherThread) {
        $current = Invoke-McpRequest 'tools/call' @{
            name = 'stack_lineage'
            arguments = @{ session_id = $session; frames = 1 }
        }
        $currentThread = [uint32] $current.result.structuredContent.thread.system_id
        $threads = Invoke-McpRequest 'tools/call' @{
            name = 'threads'
            arguments = @{ session_id = $session }
        }
        $threadText = ($threads.result.content | ForEach-Object { $_.text }) -join "`n"
        $other = [regex]::Matches($threadText, 'Id:\s+[0-9a-fA-F]+\.([0-9a-fA-F]+)') |
            ForEach-Object { [Convert]::ToUInt32($_.Groups[1].Value, 16) } |
            Where-Object { $_ -ne $currentThread } |
            Select-Object -First 1
        if ($null -eq $other) {
            throw "the $Case fixture exposed no non-current thread`n$threadText"
        }
        $ThreadSystemId = [uint32] $other
    }
    $lineageArguments = @{ session_id = $session; frames = $Frames; context = $Context }
    if ($null -ne $ThreadSystemId) {
        $lineageArguments.thread_system_id = [uint32] $ThreadSystemId
    }
    $lineage = Invoke-McpRequest 'tools/call' @{
        name = 'stack_lineage'
        arguments = $lineageArguments
    }
    $after = Invoke-McpRequest 'tools/call' @{
        name = 'backtrace'
        arguments = @{ session_id = $session; frames = $Frames }
    }
    if (($before.result.structuredContent | ConvertTo-Json -Compress -Depth 20) -ne
        ($after.result.structuredContent | ConvertTo-Json -Compress -Depth 20)) {
        throw 'stack_lineage changed the selected stack, thread, frame or scope'
    }
    if ($null -ne $ThreadSystemId) {
        $reported = [uint32] $lineage.result.structuredContent.thread.system_id
        if ($reported -ne [uint32] $ThreadSystemId) {
            throw "stack_lineage reported thread $reported after thread $ThreadSystemId was requested"
        }
        if ($null -eq $lineage.result.structuredContent.thread.engine_id) {
            throw 'stack_lineage did not report the selected DbgEng thread id separately'
        }
    }
    if (-not $Dump) {
        $assessment = [string] $lineage.result.structuredContent.assessment
        if ($Case -eq 'synthetic') {
            if ($assessment -ne 'anomalous' -or
                $lineage.result.structuredContent.shadow.status -ne 'anomaly' -or
                [int] $lineage.result.structuredContent.shadow.evidence.coverage.mismatched -lt 1) {
                throw "the active synthetic return was not detected: $($lineage.result.structuredContent | ConvertTo-Json -Compress -Depth 20)"
            }
        } elseif ($assessment -eq 'anomalous') {
            throw "the normal $Case control was classified as anomalous: $($lineage.result.structuredContent | ConvertTo-Json -Compress -Depth 20)"
        }
    }

    Invoke-McpRequest 'tools/call' @{
        name = 'end_session'
        arguments = @{ session_id = $session }
    } | Out-Null
    $lineage.result.structuredContent | ConvertTo-Json -Depth 30
}
finally {
    $process.StandardInput.Close()
    if (-not $process.WaitForExit(5000)) {
        # Process.Kill(bool) is .NET Core only, so it throws under Windows PowerShell 5.1, which is
        # the shell the smoke tier runs this in. taskkill /T kills the same tree, by this PID only.
        & taskkill.exe /T /F /PID $process.Id | Out-Null
    }
    $process.Dispose()
}
