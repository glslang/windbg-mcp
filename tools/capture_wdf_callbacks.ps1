<#
.SYNOPSIS
Capture exact-build KMDF callback evidence from a serial kernel target.

.DESCRIPTION
This is a maintainer probe, not an end-user workflow. It starts windbg-mcp over
stdio, attaches to a serial kernel target, records the WDF image identity and
framework inventory, optionally runs driver_surface, and always ends the
session. The connection is deliberately restricted to COM transport so a
KDNET key can never reach a command line or a capture.
#>
param(
    [Parameter(Mandatory = $true)]
    [string] $Exe,

    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory,

    [string] $Connection = 'com:port=com1,baud=115200',

    [string] $Driver,

    [string] $SymbolPath = $env:_NT_SYMBOL_PATH
)

$ErrorActionPreference = 'Stop'

if (-not $Connection.StartsWith('com:', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'This capture accepts COM transport only; do not pass a KDNET key to it.'
}
if (-not $SymbolPath) {
    throw 'Set _NT_SYMBOL_PATH or pass -SymbolPath so the kernel and WDF types can be loaded.'
}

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

        $read = $script:PendingRead
        if ($null -eq $read) {
            $read = $script:Process.StandardOutput.ReadLineAsync()
            $script:PendingRead = $read
        }
        if (-not $read.Wait($remaining)) { throw "Timed out waiting for $Method." }
        $script:PendingRead = $null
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
    $result = Get-Property $response 'result'
    if (Get-Property $result 'isError') {
        throw "$Name was refused: $(Get-Text $result)"
    }
    return $result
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

function Write-Json {
    param([string] $File, $Value)
    [IO.File]::WriteAllText(
        (Join-Path $OutputDirectory $File),
        ($Value | ConvertTo-Json -Depth 32),
        $script:Utf8)
}

function Capture-Tool {
    param([string] $Stem, [string] $Name, $Arguments, [int] $TimeoutMs = 120000)
    $result = Invoke-Tool $Name $Arguments $TimeoutMs
    Write-Json "$Stem.json" $result
    [IO.File]::WriteAllText(
        (Join-Path $OutputDirectory "$Stem.txt"),
        ((Get-Text $result) -replace "`r`n", "`n"),
        $script:Utf8)
    $script:Calls += [ordered]@{ stem = $Stem; tool = $Name }
    return $result
}

$resolvedExe = (Resolve-Path $Exe).Path
$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = $resolvedExe
$info.WorkingDirectory = Split-Path -Parent $resolvedExe
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.RedirectStandardInput = $true
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $false
$script:Utf8 = New-Object Text.UTF8Encoding($false)
$info.StandardOutputEncoding = $script:Utf8

[IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
$script:Process = [Diagnostics.Process]::Start($info)
$script:Input = New-Object IO.StreamWriter($script:Process.StandardInput.BaseStream, $script:Utf8)
$script:Input.AutoFlush = $true
$script:NextId = 1
$script:Calls = @()
$script:Session = $null
$script:PendingRead = $null
$captureFailure = $null
$cleanupFailure = $null

try {
    $initialized = Send-Request 'initialize' @{
        protocolVersion = '2024-11-05'
        capabilities = @{}
        clientInfo = @{ name = 'wdf-callback-capture'; version = '1' }
    } 30000
    $initializeError = Get-Property $initialized 'error'
    if ($null -ne $initializeError) {
        throw "initialize failed: $(Get-Property $initializeError 'message')"
    }
    $serverInfo = Get-Property (Get-Property $initialized 'result') 'serverInfo'
    Send-Notification 'notifications/initialized'

    Write-Host '[wdf-capture] waiting for the serial kernel target'
    $attached = Capture-Tool '00-attach' 'attach_kernel' @{
        connection = $Connection
    } 300000
    $script:Session = Get-Property (Get-Property $attached 'structuredContent') 'session_id'
    if (-not $script:Session) { throw 'attach_kernel returned no session_id.' }
    Write-Host '[wdf-capture] attached; collecting exact-build evidence'

    [void] (Capture-Tool '01-wdf-module' 'modules' @{
        session_id = $script:Session
        filter = 'Wdf01000'
        refresh = $true
        limit = 8
    })
    [void] (Capture-Tool '01a-kernel-symbols' 'set_symbol_path' @{
        session_id = $script:Session
        path = $SymbolPath
        append = $false
        reload = '/f nt'
    } 180000)
    [void] (Capture-Tool '02-wdf-symbols' 'execute' @{
        session_id = $script:Session
        command = '.reload /f Wdf01000.sys'
    } 180000)
    [void] (Capture-Tool '03-wdf-identity' 'execute' @{
        session_id = $script:Session
        command = 'lmvm Wdf01000'
    })
    [void] (Capture-Tool '04-wdfldr-symbols' 'execute' @{
        session_id = $script:Session
        command = '.reload /f wdfldr.sys'
    } 180000)
    [void] (Capture-Tool '05-framework-drivers' 'execute' @{
        session_id = $script:Session
        command = '!wdfkd.wdfldr'
    } 180000)
    [void] (Capture-Tool '06-modules' 'modules' @{
        session_id = $script:Session
        filter = '*'
        limit = 1000
    })

    if ($Driver) {
        $surface = Capture-Tool '10-driver-surface' 'driver_surface' @{
            session_id = $script:Session
            driver = $Driver
        } 180000
        $surfaceContent = Get-Property $surface 'structuredContent'
        $deviceSection = Get-Property $surfaceContent 'devices'
        $driverDevices = @(Get-Property $deviceSection 'devices')
        $framework = Get-Property $surfaceContent 'framework'
        if ($driverDevices.Count -gt 0 -and
            (Get-Property $framework 'framework') -eq 'kmdf') {
            $deviceAddress = Get-Property $driverDevices[0] 'address'
            $fxDevice = "poi(poi(${deviceAddress}+0x40)-0x30)"
            [void] (Capture-Tool '11-wdf-device-help' 'execute' @{
                session_id = $script:Session
                command = '!wdfkd.help wdfdevice'
            })
            [void] (Capture-Tool '12-wdf-queues-help' 'execute' @{
                session_id = $script:Session
                command = '!wdfkd.help wdfdevicequeues'
            })
            [void] (Capture-Tool '13-fx-device-expression' 'execute' @{
                session_id = $script:Session
                command = "? $fxDevice"
            })
            [void] (Capture-Tool '14-fx-device' 'execute' @{
                session_id = $script:Session
                command = "dt Wdf01000!FxDevice $fxDevice"
            })
            [void] (Capture-Tool '15-fx-pkg-general' 'execute' @{
                session_id = $script:Session
                command = "dt Wdf01000!FxPkgGeneral poi($fxDevice+0x2d0)"
            })
            [void] (Capture-Tool '16-file-object-list' 'execute' @{
                session_id = $script:Session
                command = "dl poi($fxDevice+0x2d0)+0x80"
            })
            [void] (Capture-Tool '16a-file-object-info' 'execute' @{
                session_id = $script:Session
                command = "dt -r1 Wdf01000!FxFileObjectInfo poi(poi($fxDevice+0x2d0)+0x80)"
            })
            [void] (Capture-Tool '17-fx-pkg-io' 'execute' @{
                session_id = $script:Session
                command = "dt Wdf01000!FxPkgIo poi($fxDevice+0x2c0)"
            })
            [void] (Capture-Tool '18-io-queue-list' 'execute' @{
                session_id = $script:Session
                command = "dl poi($fxDevice+0x2c0)+0x80"
            })
            [void] (Capture-Tool '18a-io-queue' 'execute' @{
                session_id = $script:Session
                command = "dt -r1 Wdf01000!FxIoQueue poi(poi($fxDevice+0x2c0)+0x80)-0x388"
            })
            [void] (Capture-Tool '19-wdf-device' 'execute' @{
                session_id = $script:Session
                command = "!wdfkd.wdfdevice $deviceAddress"
            })
            [void] (Capture-Tool '20-wdf-device-queues' 'execute' @{
                session_id = $script:Session
                command = "!wdfkd.wdfdevicequeues $deviceAddress"
            })
        }
    }

    $manifest = [ordered]@{
        schema = 'windbg-mcp.wdf-callback-capture.v1'
        transport = 'serial'
        server = [ordered]@{
            reported = $serverInfo
            file_version = (Get-Item $resolvedExe).VersionInfo.FileVersion
            product_version = (Get-Item $resolvedExe).VersionInfo.ProductVersion
        }
        driver = $Driver
        calls = $script:Calls
    }
    Write-Json 'manifest.json' $manifest
    Write-Host '[wdf-capture] capture complete'
} catch {
    $captureFailure = $_
} finally {
    if ($script:Session) {
        try {
            $ended = Invoke-Tool 'end_session' @{ session_id = $script:Session } 30000
            $endContent = Get-Property $ended 'structuredContent'
            $released = Get-Property $endContent 'released'
            $recoveryRequired = Get-Property $endContent 'recovery_required'
            if ($released -ne $true) {
                $details = Get-Text $ended
                if ($recoveryRequired -eq $true) {
                    throw "end_session did not confirm release and recovery is required: $details"
                }
                throw "end_session did not confirm release: $details"
            }
            Write-Host '[wdf-capture] kernel session ended'
        } catch {
            $cleanupFailure = $_
            Write-Warning "The kernel session could not be ended cleanly: $($_.Exception.Message)"
        }
    }
    try { $script:Input.Close() } catch {}
    try {
        if (-not $script:Process.HasExited) { $script:Process.Kill() }
    } catch {}
}

if ($null -ne $cleanupFailure) {
    if ($null -ne $captureFailure) {
        throw "$($captureFailure.Exception.Message) Cleanup also failed: $($cleanupFailure.Exception.Message)"
    }
    throw $cleanupFailure
}
if ($null -ne $captureFailure) {
    throw $captureFailure
}
