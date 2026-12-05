param(
    [string]$Exe = "$PSScriptRoot\..\target\release\windbg-mcp.exe",
    # A UDP port nothing on this host is using. The script holds it itself, so no target and no
    # debugger package are involved.
    [int]$Port = 50000
)
$ErrorActionPreference = "Stop"

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $Exe
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $false
$utf8 = New-Object System.Text.UTF8Encoding($false)
$psi.StandardOutputEncoding = $utf8
$psi.WorkingDirectory = Split-Path $Exe
$proc = [System.Diagnostics.Process]::Start($psi)
$stdin = New-Object System.IO.StreamWriter($proc.StandardInput.BaseStream, $utf8)
$stdin.AutoFlush = $true
Write-Host "[verify] windbg-mcp pid=$($proc.Id)" -ForegroundColor Cyan

$script:nextId = 1
function Send-Notification([string]$m, $p) {
    $msg = @{ jsonrpc = "2.0"; method = $m }; if ($p) { $msg.params = $p }
    $stdin.WriteLine(($msg | ConvertTo-Json -Depth 20 -Compress))
}
function Send-Request([string]$m, $p, [int]$timeoutMs = 60000) {
    $id = $script:nextId; $script:nextId++
    $msg = @{ jsonrpc = "2.0"; id = $id; method = $m }; if ($p) { $msg.params = $p }
    $stdin.WriteLine(($msg | ConvertTo-Json -Depth 20 -Compress))
    $deadline = [DateTime]::UtcNow.AddMilliseconds($timeoutMs)
    while ($true) {
        $rem = ($deadline - [DateTime]::UtcNow).TotalMilliseconds
        if ($rem -le 0) { throw "timeout id=$id ($m)" }
        $t = $proc.StandardOutput.ReadLineAsync()
        if (-not $t.Wait([int]$rem)) { throw "timeout id=$id ($m)" }
        $line = $t.Result
        if ($null -eq $line) { throw "SERVER CLOSED STDOUT (crash) while waiting id=$id ($m)" }
        if ($line.Trim() -eq "") { continue }
        try { $o = $line | ConvertFrom-Json } catch { continue }
        if (($o.PSObject.Properties.Name -contains 'id') -and $o.id -eq $id) { return $o }
    }
}
function Call([string]$name, $toolArgs, [int]$t = 60000) {
    if (-not $toolArgs) { $toolArgs = @{} }
    $p = @{ name = $name; arguments = $toolArgs }
    return Send-Request "tools/call" $p $t
}
# A tool that fails answers with a *result* carrying isError, not a JSON-RPC error; the latter is
# kept for a request the protocol itself refused.
function Get-Message($resp) {
    if ($resp.error) { return $resp.error.message }
    return ($resp.result.content | Where-Object { $_.type -eq 'text' } | ForEach-Object { $_.text }) -join "`n"
}
function Test-Failed($resp) {
    return [bool]$resp.error -or ($resp.result.isError -eq $true)
}
function Report([string]$label, $resp, [string]$expectSubstr) {
    Write-Host "`n--- $label ---" -ForegroundColor Yellow
    $msg = Get-Message $resp
    if ($resp.error) { Write-Host "error.message: $msg" }
    else { Write-Host "result (isError=$(Test-Failed $resp)): $msg" }
    if ($expectSubstr) {
        if ($msg -match [regex]::Escape($expectSubstr)) { Write-Host "PASS: contains '$expectSubstr'" -ForegroundColor Green }
        else { Write-Host "FAIL: expected '$expectSubstr'" -ForegroundColor Red }
    }
}

try {
    Send-Request "initialize" @{ protocolVersion = "2024-11-05"; capabilities = @{}; clientInfo = @{ name = "verify"; version = "0.1" } } 30000 | Out-Null
    Send-Notification "notifications/initialized" $null

    Write-Host "`n========== BUG 2: execution control with no debuggee must not crash ==========" -ForegroundColor Magenta
    Report "go (no target)"         (Call "go" @{})        "no debug session is open"
    Report "step_into (no target)"  (Call "step_into" @{}) "no debug session is open"
    Report "step_over (no target)"  (Call "step_over" @{}) "no debug session is open"
    # Liveness probe: if the process had crashed on the go calls above, this throws "SERVER CLOSED STDOUT".
    Report "modules (server still alive?)" (Call "modules" @{}) $null
    Write-Host "[verify] server survived execution-control-with-no-debuggee calls" -ForegroundColor Green

    Write-Host "`n========== BUG 1: attach failure must be a clean error, not a panic ==========" -ForegroundColor Magenta
    # Hold the KDNET port here, exclusively, so the attach fails on its bind (0x80004005) at once.
    # An attach that bound the port would instead wait for a target that is never coming. This
    # used to start kd.exe from a hard-coded WinDbg package path, which stopped existing when the
    # package updated, and then quietly tested a different failure.
    if (Get-NetUDPEndpoint -LocalPort $Port -ErrorAction SilentlyContinue) {
        throw "UDP $Port is already in use on this host; choose a free one with -Port"
    }
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.ExclusiveAddressUse = $true
    $udp.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, $Port)))
    Write-Host "[verify] UDP $Port held by this script"
    try {
        # The key is a placeholder: the attach fails before any packet would carry it.
        $r = Call "attach_kernel" @{ connection = "net:port=$Port,key=<KDNET-KEY>" } 90000
    }
    finally { $udp.Close() }
    Report "attach_kernel (port held / failure path)" $r $null
    $m = Get-Message $r
    if ($m -match 'panic') { Write-Host "FAIL: still panics ($m)" -ForegroundColor Red }
    elseif (-not (Test-Failed $r)) { Write-Host "FAIL: the attach did not fail with the port held" -ForegroundColor Red }
    else { Write-Host "PASS: clean error, no panic" -ForegroundColor Green }

    # A failed attach that claimed no target must not leave a worker behind.
    $status = Get-Message (Call "session_status" @{})
    if ($status -match 'engine pid (\d+)') { Write-Host "FAIL: a session survived the failed attach (engine pid $($Matches[1]))" -ForegroundColor Red }
    else { Write-Host "PASS: no session left behind" -ForegroundColor Green }

    Write-Host "`n[verify] done" -ForegroundColor Green
}
finally {
    try { $stdin.Close() } catch {}
    Start-Sleep -Milliseconds 400
    try { if (-not $proc.HasExited) { $proc.Kill() } } catch {}
}
