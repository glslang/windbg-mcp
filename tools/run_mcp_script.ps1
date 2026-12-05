<#
.SYNOPSIS
Runs a list of windbg-mcp tool calls from a script file, with no model in the loop.

.DESCRIPTION
Starts its own windbg-mcp supervisor over stdio, performs the MCP handshake, and runs each line of
the script as one tools/call. Every result (structuredContent, text, isError, elapsed time) is
written to one capture file, headed by the serverInfo that answered, so a capture says which build
produced it. A variable whose value names a file is hashed before the server starts and recorded
under input_files; non-file variables remain under vars.

Script format, one call per line ('#' starts a comment line; blank lines are skipped):

    launch          "{{exe}}"
    set_breakpoint  user32!MessageBoxA
    go
    execute         dq poi(MyModule!returnAddress) L1
    modules         ntdll
    backtrace       frames=128
    stack_lineage   frames=128 context=current
    modules         {"filter":"ntdll","refresh":true}

- After the tool name, trailing name=value tokens whose name is one of the tool's parameters are
  arguments. The value is a JSON literal (128, true, "x") for a non-string parameter and the raw
  text for a string one.
- Whatever is left is the positional argument, taken verbatim (quotes included). It fills the
  tool's single required parameter, or the one in $Positional below (set_breakpoint takes it as its
  expression, modules as its filter).
- A remainder starting with '{' is a JSON object of arguments.
- {{name}} is replaced from -Vars before anything runs. A name with no value is refused.
- session_id is filled in from the most recent opener (any result carrying a session_id) for every
  tool that takes one, unless the line sets it.

Every line is checked against the server's own tools/list before the first call: an unknown tool,
an unknown parameter or a missing variable stops the run with nothing executed.

A call still unanswered after -TimeoutSeconds (a 'go' that hits nothing, say) is sent one
'interrupt' for its session. Its partial result comes back on the original call, is recorded with
interrupted_by_runner = true, and counts as a failed step. If even that brings no answer within 30 s,
the server is asked nothing more: stdin is closed, and the supervisor's own end-of-input cleanup
releases the target.

Sessions the script opened and did not end are ended in the 'finally' block, including after a
failed step. For a launched process end_session terminates the debuggee.

.EXAMPLE
.\tools\run_mcp_script.ps1 -Script .\tools\mcp_scripts\moonwalk_capture.txt `
    -Vars @{ exe = 'C:\lab\SilentMoonwalk.exe' } -Out .\moonwalk-cet-off.json

.EXAMPLE
foreach ($b in 'C:\lab\cet-off\SilentMoonwalk.exe', 'C:\lab\cet-on\SilentMoonwalk.exe') {
    $name = Split-Path (Split-Path $b -Parent) -Leaf
    .\tools\run_mcp_script.ps1 -Script .\tools\mcp_scripts\moonwalk_capture.txt `
        -Vars @{ exe = $b } -Out ".\capture-$name.json" -ContinueOnError
}
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $Script,
    # A hashtable, or name=value strings (the only form 'powershell -File' can pass).
    [object[]] $Vars = @(),
    [string] $Out,
    [string] $Server,
    [ValidateRange(1, 86400)]
    [int] $TimeoutSeconds = 300,
    [switch] $ContinueOnError
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Tools whose positional argument is not their single required parameter.
$Positional = @{
    set_breakpoint = 'expression'
    modules = 'filter'
}

# Relative paths are resolved against PowerShell's location, not [IO.Path]::GetFullPath's: that uses
# the process working directory, which Set-Location does not move (it is often the home directory).
function Resolve-UserPath([string] $Path) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

if (-not $Server) {
    $Server = Join-Path $PSScriptRoot '..\target\debug\windbg-mcp.exe'
}
$Server = Resolve-UserPath $Server
if (-not (Test-Path -LiteralPath $Server -PathType Leaf)) {
    throw "windbg-mcp was not found at $Server; run cargo build first or pass -Server"
}
$Script = Resolve-UserPath $Script
if (-not (Test-Path -LiteralPath $Script -PathType Leaf)) {
    throw "script was not found at $Script"
}

# --- Parse and substitute, before the server is started -------------------------------------

$variables = @{}
foreach ($v in $Vars) {
    if ($v -is [Collections.IDictionary]) {
        foreach ($k in $v.Keys) { $variables[[string] $k] = [string] $v[$k] }
    } elseif ([string] $v -match '^(\w+)=(.*)$') {
        $variables[$Matches[1]] = $Matches[2]
    } else {
        throw "-Vars '$v' is neither a hashtable nor name=value"
    }
}

# Preserve the identity of file-valued inputs before a launched process can change or disappear.
# Non-file variables remain in 'vars' but do not get an entry here.
$inputFiles = [ordered]@{}
foreach ($key in @($variables.Keys | Sort-Object)) {
    try {
        $candidate = Resolve-UserPath $variables[$key]
    } catch {
        continue
    }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        continue
    }
    $item = Get-Item -LiteralPath $candidate
    $inputFiles[$key] = [ordered]@{
        path = $item.FullName
        length = [int64] $item.Length
        last_write_utc = $item.LastWriteTimeUtc.ToString('o')
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $item.FullName).Hash.ToLowerInvariant()
    }
}

$utf8 = New-Object Text.UTF8Encoding $false
$sourceLines = [IO.File]::ReadAllLines($Script, $utf8)
$steps = New-Object Collections.Generic.List[object]
for ($i = 0; $i -lt $sourceLines.Length; $i++) {
    $raw = $sourceLines[$i].Trim()
    if ($raw.Length -eq 0 -or $raw.StartsWith('#')) {
        continue
    }
    $line = [regex]::Replace($raw, '\{\{(\w+)\}\}', {
            param($m)
            $key = $m.Groups[1].Value
            if (-not $variables.ContainsKey($key)) {
                throw "line $($i + 1): {{$key}} has no value; pass -Vars $key=..."
            }
            $variables[$key]
        })
    $split = [regex]::Match($line, '^(\S+)\s*(.*)$')
    $steps.Add([pscustomobject]@{
            line = $i + 1
            source = $raw
            tool = $split.Groups[1].Value
            rest = $split.Groups[2].Value
            arguments = $null
        })
}
if ($steps.Count -eq 0) {
    throw "$Script has no steps"
}

# --- Server process --------------------------------------------------------------------------

$start = New-Object Diagnostics.ProcessStartInfo
$start.FileName = $Server
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
# stderr stays inherited: a redirected stderr nobody drains fills and blocks the server.
$start.RedirectStandardError = $false
$start.StandardOutputEncoding = $utf8
$process = New-Object Diagnostics.Process
$process.StartInfo = $start
if (-not $process.Start()) {
    throw 'windbg-mcp did not start'
}

$script:nextId = 0
$script:wedged = $false
$script:pendingRead = $null
$script:interruptedByRunner = $false
$InterruptGraceSeconds = 30
function Send-Message([hashtable] $Message) {
    $json = $Message | ConvertTo-Json -Compress -Depth 50
    # .NET Framework has no StandardInputEncoding, so write UTF-8 bytes to the stream itself.
    $bytes = $utf8.GetBytes($json + "`n")
    $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $process.StandardInput.BaseStream.Flush()
}

function Invoke-Mcp([string] $Method, [hashtable] $Params) {
    $label = $Method
    if ($Method -eq 'tools/call') { $label = $Params.name }
    $script:nextId++
    $id = $script:nextId
    $script:interruptedByRunner = $false
    Send-Message @{ jsonrpc = '2.0'; id = $id; method = $Method; params = $Params }
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ($true) {
        $left = [int] [Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)
        # One read at a time: a read that timed out is still pending and is waited on again.
        if ($null -eq $script:pendingRead) {
            $script:pendingRead = $process.StandardOutput.ReadLineAsync()
        }
        if (-not $script:pendingRead.Wait($left)) {
            $session = $null
            if ($Method -eq 'tools/call' -and $Params.arguments -and $Params.arguments.Contains('session_id')) {
                $session = $Params.arguments['session_id']
            }
            if ($session -and -not $script:interruptedByRunner -and $Params.name -ne 'interrupt') {
                # Ctrl+Break the overrunning call; its partial result comes back on *this* id.
                Write-Host "      $label is past $TimeoutSeconds s; sending interrupt"
                $script:interruptedByRunner = $true
                $script:nextId++
                Send-Message @{
                    jsonrpc = '2.0'; id = $script:nextId; method = 'tools/call'
                    params = @{ name = 'interrupt'; arguments = @{ session_id = $session } }
                }
                $deadline = [DateTime]::UtcNow.AddSeconds($InterruptGraceSeconds)
                continue
            }
            # Still busy: nothing more can be asked of it.
            $script:wedged = $true
            throw "$label got no answer within $TimeoutSeconds s"
        }
        $text = $script:pendingRead.Result
        $script:pendingRead = $null
        if ($null -eq $text) {
            throw "windbg-mcp closed stdout while answering $label"
        }
        if ($text.Trim().Length -eq 0) {
            continue
        }
        $reply = $text | ConvertFrom-Json
        $hasId = $null -ne $reply.PSObject.Properties['id']
        if (-not $hasId -or $reply.id -ne $id) {
            continue   # a notification, or an answer to something else
        }
        return $reply
    }
}

$opened = New-Object Collections.Generic.List[string]
$ended = New-Object Collections.Generic.HashSet[string]
$records = New-Object Collections.Generic.List[object]
$capture = [ordered]@{
    schema = 'windbg-mcp.script-capture.v1'
    script = $Script
    script_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $Script).Hash.ToLowerInvariant()
    vars = $variables
    input_files = $inputFiles
    server_path = $Server
    server_info = $null
    protocol_version = $null
    host_os = [Environment]::OSVersion.VersionString
    started_utc = [DateTime]::UtcNow.ToString('o')
    finished_utc = $null
    outcome = $null
    steps = $records
}
$failed = $false

try {
    $init = Invoke-Mcp 'initialize' @{
        protocolVersion = '2025-11-25'
        capabilities = @{}
        clientInfo = @{ name = 'run_mcp_script'; version = '1' }
    }
    if ($null -ne $init.PSObject.Properties['error']) {
        throw "initialize failed: $($init.error | ConvertTo-Json -Compress -Depth 20)"
    }
    $capture.server_info = $init.result.serverInfo
    $capture.protocol_version = $init.result.protocolVersion
    Write-Host ("server {0} {1}" -f $init.result.serverInfo.name, $init.result.serverInfo.version)
    Send-Message @{ jsonrpc = '2.0'; method = 'notifications/initialized'; params = @{} }

    # The schemas the steps are checked against: this server's, not a list kept here.
    $schemas = @{}
    $cursor = $null
    do {
        $params = @{}
        if ($cursor) { $params.cursor = $cursor }
        $page = Invoke-Mcp 'tools/list' $params
        foreach ($tool in $page.result.tools) {
            $schemas[$tool.name] = $tool.inputSchema
        }
        $cursor = $null
        if ($null -ne $page.result.PSObject.Properties['nextCursor']) {
            $cursor = $page.result.nextCursor
        }
    } while ($cursor)

    foreach ($step in $steps) {
        $where = "line $($step.line) ($($step.tool))"
        if (-not $schemas.ContainsKey($step.tool)) {
            throw "${where}: this server serves no tool of that name"
        }
        $schema = $schemas[$step.tool]
        $properties = @{}
        if ($null -ne $schema.PSObject.Properties['properties']) {
            foreach ($p in $schema.properties.PSObject.Properties) {
                $properties[$p.Name] = $p.Value
            }
        }
        $required = @()
        if ($null -ne $schema.PSObject.Properties['required']) {
            $required = @($schema.required)
        }
        $arguments = [ordered]@{}
        $rest = $step.rest
        if ($rest.StartsWith('{')) {
            foreach ($p in ($rest | ConvertFrom-Json).PSObject.Properties) {
                $arguments[$p.Name] = $p.Value
            }
            $rest = ''
        }
        # Peel trailing name=value tokens that name a parameter of this tool.
        while ($true) {
            $m = [regex]::Match($rest, '(?:^|\s)(\w+)=(\S+)$')
            if (-not $m.Success -or -not $properties.ContainsKey($m.Groups[1].Value)) {
                break
            }
            $name = $m.Groups[1].Value
            $value = $m.Groups[2].Value
            $type = @()
            if ($null -ne $properties[$name].PSObject.Properties['type']) {
                $type = @($properties[$name].type)
            }
            if (($type -contains 'string') -and -not ($type -contains 'integer' -or $type -contains 'boolean')) {
                $arguments[$name] = $value
            } else {
                try {
                    $arguments[$name] = $value | ConvertFrom-Json
                } catch {
                    $arguments[$name] = $value
                }
            }
            $rest = $rest.Substring(0, $m.Index).TrimEnd()
        }
        if ($rest.Length -gt 0) {
            $target = $null
            if ($Positional.ContainsKey($step.tool)) {
                $target = $Positional[$step.tool]
            } elseif ($required.Count -eq 1) {
                $target = $required[0]
            }
            if (-not $target) {
                if ($rest -match '^(\w+)=') {
                    throw "${where}: '$($Matches[1])' is not a parameter of $($step.tool)"
                }
                throw "${where}: '$rest' has nowhere to go; this tool needs name=value arguments"
            }
            $arguments[$target] = $rest
        }
        foreach ($name in $arguments.Keys) {
            if (-not $properties.ContainsKey($name)) {
                throw "${where}: '$name' is not a parameter of $($step.tool)"
            }
        }
        foreach ($name in $required) {
            if (-not $arguments.Contains($name)) {
                throw "${where}: missing required parameter '$name'"
            }
        }
        $step.arguments = $arguments
    }

    # --- Run -----------------------------------------------------------------------------------

    foreach ($step in $steps) {
        $arguments = [ordered]@{}
        foreach ($k in $step.arguments.Keys) { $arguments[$k] = $step.arguments[$k] }
        $takesSession = $null -ne $schemas[$step.tool].PSObject.Properties['properties'] -and
            $null -ne $schemas[$step.tool].properties.PSObject.Properties['session_id']
        if ($takesSession -and -not $arguments.Contains('session_id') -and $opened.Count -gt 0) {
            $arguments['session_id'] = $opened[$opened.Count - 1]
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $reply = Invoke-Mcp 'tools/call' @{ name = $step.tool; arguments = $arguments }
        $clock.Stop()

        $record = [ordered]@{
            line = $step.line
            source = $step.source
            tool = $step.tool
            arguments = $arguments
            elapsed_ms = $clock.ElapsedMilliseconds
            interrupted_by_runner = $script:interruptedByRunner
            is_error = $script:interruptedByRunner
            rpc_error = $null
            text = $null
            structured = $null
        }
        if ($null -ne $reply.PSObject.Properties['error']) {
            $record.is_error = $true
            $record.rpc_error = $reply.error
        } else {
            $result = $reply.result
            if ($null -ne $result.PSObject.Properties['isError'] -and $result.isError) {
                $record.is_error = $true
            }
            if ($null -ne $result.PSObject.Properties['content']) {
                $record.text = (@($result.content | Where-Object { $_.type -eq 'text' } |
                            ForEach-Object { $_.text }) -join "`n")
            }
            if ($null -ne $result.PSObject.Properties['structuredContent']) {
                $record.structured = $result.structuredContent
                $sc = $result.structuredContent
                if ($null -ne $sc -and $null -ne $sc.PSObject.Properties['session_id'] -and
                    $sc.session_id -and -not $opened.Contains([string] $sc.session_id)) {
                    $opened.Add([string] $sc.session_id)
                }
            }
        }
        if ($step.tool -eq 'end_session' -and $arguments.Contains('session_id') -and -not $record.is_error) {
            [void] $ended.Add([string] $arguments['session_id'])
        }
        $records.Add([pscustomobject] $record)

        $mark = 'ok '
        if ($record.is_error) { $mark = 'ERR' }
        Write-Host ("[{0}] {1,7} ms  {2}: {3}" -f $mark, $record.elapsed_ms, $step.line, $step.source)
        if ($record.is_error) {
            $failed = $true
            $detail = $record.text
            if ($record.rpc_error) { $detail = $record.rpc_error | ConvertTo-Json -Compress -Depth 20 }
            Write-Host "      $detail"
            if (-not $ContinueOnError) {
                break
            }
        }
    }
    $capture.outcome = 'completed'
    if ($failed) { $capture.outcome = 'step_failed' }
}
catch {
    $capture.outcome = "aborted: $($_.Exception.Message)"
    $failed = $true
    Write-Host "aborted: $($_.Exception.Message)"
}
finally {
    foreach ($session in $opened) {
        if ($ended.Contains($session) -or $process.HasExited -or $script:wedged) {
            continue
        }
        try {
            $bye = Invoke-Mcp 'tools/call' @{ name = 'end_session'; arguments = @{ session_id = $session } }
            Write-Host "ended session $session"
        } catch {
            Write-Host "end_session $session failed: $($_.Exception.Message)"
        }
    }
    $capture.finished_utc = [DateTime]::UtcNow.ToString('o')
    try { $process.StandardInput.Close() } catch { }
    # End of input is the supervisor's cue to release its targets; give that time before a kill.
    if (-not $process.WaitForExit(60000)) {
        Write-Host 'windbg-mcp did not exit within 60 s of end of input; killing it'
        $process.Kill()
    }
    $process.Dispose()

    $json = [pscustomobject] $capture | ConvertTo-Json -Depth 60
    if ($Out) {
        $outPath = Resolve-UserPath $Out
        [IO.File]::WriteAllText($outPath, $json, $utf8)
        Write-Host "capture written to $outPath"
    } else {
        $json
    }
}
if ($failed) {
    exit 1
}
exit 0
