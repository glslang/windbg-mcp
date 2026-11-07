[CmdletBinding()]
param(
    [string] $Server,
    [string] $Fixture,
    [ValidateSet('normal', 'tail', 'seh', 'threadpool', 'fiber')]
    [string] $Case = 'normal',
    [ValidateRange(1, 256)]
    [int] $Frames = 64,
    [Nullable[uint32]] $ThreadSystemId,
    [switch] $SelectOtherThread
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Server) {
    $Server = Join-Path $PSScriptRoot '..\target\debug\windbg-mcp.exe'
}
if (-not (Test-Path -LiteralPath $Server -PathType Leaf)) {
    throw "windbg-mcp was not found at $Server; run cargo build first or pass -Server"
}
if (-not $Fixture) {
    $build = & (Join-Path $PSScriptRoot 'build_stack_lineage_fixture.ps1') | ConvertFrom-Json
    $Fixture = $build.output
}
if (-not (Test-Path -LiteralPath $Fixture -PathType Leaf)) {
    throw "stack-lineage fixture was not found at $Fixture"
}
if ($SelectOtherThread -and $null -ne $ThreadSystemId) {
    throw '-SelectOtherThread and -ThreadSystemId are mutually exclusive'
}

$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = [IO.Path]::GetFullPath($Server)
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

    $commandLine = '"{0}" {1}' -f ([IO.Path]::GetFullPath($Fixture)), $Case
    $opened = Invoke-McpRequest 'tools/call' @{
        name = 'launch'
        arguments = @{ command_line = $commandLine }
    }
    $session = $opened.result.structuredContent.session_id
    if (-not $session) {
        throw "launch returned no session_id: $($opened | ConvertTo-Json -Compress -Depth 20)"
    }

    Invoke-McpRequest 'tools/call' @{
        name = 'go'
        arguments = @{ session_id = $session }
    } | Out-Null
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
    $lineageArguments = @{ session_id = $session; frames = $Frames }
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

    Invoke-McpRequest 'tools/call' @{
        name = 'end_session'
        arguments = @{ session_id = $session }
    } | Out-Null
    $lineage.result.structuredContent | ConvertTo-Json -Depth 30
}
finally {
    $process.StandardInput.Close()
    if (-not $process.WaitForExit(5000)) {
        $process.Kill($true)
    }
    $process.Dispose()
}
