[CmdletBinding()]
param(
    [string] $Server = (Join-Path $PSScriptRoot '..\target\debug\windbg-mcp.exe'),
    [string] $Fixture,
    [ValidateSet('normal', 'tail', 'seh', 'threadpool', 'fiber')]
    [string] $Case = 'normal',
    [ValidateRange(1, 256)]
    [int] $Frames = 64
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = [IO.Path]::GetFullPath($Server)
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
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
            throw "windbg-mcp closed stdout while answering $Method`n$($process.StandardError.ReadToEnd())"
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
    $lineage = Invoke-McpRequest 'tools/call' @{
        name = 'stack_lineage'
        arguments = @{ session_id = $session; frames = $Frames }
    }
    $after = Invoke-McpRequest 'tools/call' @{
        name = 'backtrace'
        arguments = @{ session_id = $session; frames = $Frames }
    }
    if (($before.result.structuredContent | ConvertTo-Json -Compress -Depth 20) -ne
        ($after.result.structuredContent | ConvertTo-Json -Compress -Depth 20)) {
        throw 'stack_lineage changed the selected stack, thread, frame or scope'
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
