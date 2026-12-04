<#
.SYNOPSIS
Capture the raw provider evidence used to qualify the opt-in managed tools.

.DESCRIPTION
This is a maintainer probe, not an end-user workflow. It drives windbg-mcp over
stdio, opens one dump, loads the caller-selected SOS build, and writes every
command's unmodified output plus a manifest. Keep accepted captures under
tests/fixtures/managed/captures with a runtime-and-architecture-labelled name.
#>
param(
    [Parameter(Mandatory = $true)]
    [string] $Exe,

    [Parameter(Mandatory = $true)]
    [string] $Dump,

    [Parameter(Mandatory = $true)]
    [string] $RuntimeModule,

    [Parameter(Mandatory = $true)]
    [string] $SosLoadCommand,

    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'

function Get-Property {
    param($Object, [string] $Name)
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Send-Request {
    param([string] $Method, $Parameters, [int] $TimeoutMs = 120000)

    $id = $script:NextId
    $script:NextId++
    $message = @{ jsonrpc = '2.0'; id = $id; method = $Method }
    if ($null -ne $Parameters) { $message.params = $Parameters }
    $script:Input.WriteLine(($message | ConvertTo-Json -Depth 32 -Compress))

    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    while ($true) {
        $remaining = [int] [Math]::Min(
            [int]::MaxValue,
            ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        if ($remaining -le 0) { throw "Timed out waiting for $Method." }

        $read = $script:Process.StandardOutput.ReadLineAsync()
        if (-not $read.Wait($remaining)) { throw "Timed out waiting for $Method." }
        $line = $read.Result
        if ($null -eq $line) { throw "windbg-mcp closed stdout during $Method." }
        if (-not $line.Trim()) { continue }
        try { $response = $line | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        if ((Get-Property $response 'id') -eq $id) { return $response }
    }
}

function Send-Notification {
    param([string] $Method)
    $script:Input.WriteLine((@{ jsonrpc = '2.0'; method = $Method } |
        ConvertTo-Json -Depth 8 -Compress))
}

function Invoke-Tool {
    param([string] $Name, $Arguments, [int] $TimeoutMs = 120000)
    $response = Send-Request 'tools/call' @{ name = $Name; arguments = $Arguments } $TimeoutMs
    $protocolError = Get-Property $response 'error'
    if ($null -ne $protocolError) {
        throw "$Name failed at the protocol layer: $(Get-Property $protocolError 'message')"
    }
    return (Get-Property $response 'result')
}

function Get-Text {
    param($Result)
    $parts = @(
        Get-Property $Result 'content' |
            Where-Object { (Get-Property $_ 'type') -eq 'text' } |
            ForEach-Object { Get-Property $_ 'text' }
    )
    return ($parts -join "`n")
}

function Capture-Command {
    param([string] $File, [string] $Command)
    $result = Invoke-Tool 'execute' @{ session_id = $script:Session; command = $Command }
    $text = Get-Text $result
    [IO.File]::WriteAllText(
        (Join-Path $OutputDirectory $File),
        ($text -replace "`r`n", "`n"),
        (New-Object Text.UTF8Encoding($false)))
    $script:Commands += [ordered]@{ file = $File; command = $Command }
    return $text
}

$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = (Resolve-Path $Exe)
$info.WorkingDirectory = Split-Path -Parent $info.FileName
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.RedirectStandardInput = $true
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $false
$utf8 = New-Object Text.UTF8Encoding($false)
$info.StandardOutputEncoding = $utf8

[IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
$script:Process = [Diagnostics.Process]::Start($info)
$script:Input = New-Object IO.StreamWriter($script:Process.StandardInput.BaseStream, $utf8)
$script:Input.AutoFlush = $true
$script:NextId = 1
$script:Commands = @()
$script:Session = $null

try {
    [void] (Send-Request 'initialize' @{
        protocolVersion = '2024-11-05'
        capabilities = @{}
        clientInfo = @{ name = 'managed-provider-capture'; version = '1' }
    } 30000)
    Send-Notification 'notifications/initialized'

    $opened = Invoke-Tool 'open_dump' @{ path = (Resolve-Path $Dump).Path }
    $structured = Get-Property $opened 'structuredContent'
    if ((Get-Property $structured 'status') -ne 'ok') {
        throw "open_dump failed: $(Get-Text $opened)"
    }
    $script:Session = Get-Property $structured 'session_id'
    if (-not $script:Session) { throw 'open_dump returned no session_id.' }

    [void] (Capture-Command '00-sos-load.txt' $SosLoadCommand)
    [void] (Capture-Command '01-extension-chain.txt' '.chain')
    [void] (Capture-Command '02-runtime-version.txt' '!sos.eeversion')
    [void] (Capture-Command '10-threads.txt' '!sos.threads')
    [void] (Capture-Command '11-managed-stack.txt' '!sos.clrstack')
    [void] (Capture-Command '12-current-exception.txt' '!sos.pe')
    [void] (Capture-Command '13-mixed-stack.txt' '!sos.dumpstack')
    [void] (Capture-Command '14-managed-modules.txt' '!sos.dumpdomain')
    [void] (Capture-Command '20-heap-stat.txt' '!sos.dumpheap -stat')
    $typed = Capture-Command '21-rooted-type.txt' '!sos.dumpheap -type WindbgMcpManagedFixture.RootedObject'

    $match = [regex]::Match(
        $typed,
        '(?m)^\s*(?<address>[0-9a-fA-F`]{8,})\s+[0-9a-fA-F`]{8,}\s+\d+\s*$')
    if ($match.Success) {
        $address = $match.Groups['address'].Value
        [void] (Capture-Command '22-object.txt' "!sos.dumpobj $address")
        [void] (Capture-Command '23-roots.txt' "!sos.gcroot $address")
    }

    [void] (Capture-Command '30-data-model-process.txt' 'dx @$curprocess')
    [void] (Capture-Command '31-data-model-process-recursive.txt' 'dx -r2 @$curprocess')

    $manifest = [ordered]@{
        schema = 'windbg-mcp.managed-provider-capture.v1'
        dump = [ordered]@{
            name = [IO.Path]::GetFileName($Dump)
            length = (Get-Item $Dump).Length
        }
        server = [ordered]@{
            file_version = (Get-Item $Exe).VersionInfo.FileVersion
            product_version = (Get-Item $Exe).VersionInfo.ProductVersion
        }
        runtime_module = $RuntimeModule
        sos_load_command = $SosLoadCommand
        commands = $script:Commands
    }
    [IO.File]::WriteAllText(
        (Join-Path $OutputDirectory 'manifest.json'),
        ($manifest | ConvertTo-Json -Depth 16),
        $utf8)
} finally {
    if ($script:Session) {
        try { [void] (Invoke-Tool 'end_session' @{ session_id = $script:Session } 30000) } catch {}
    }
    try { $script:Input.Close() } catch {}
    try {
        if (-not $script:Process.HasExited) { $script:Process.Kill() }
    } catch {}
}
