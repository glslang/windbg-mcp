[CmdletBinding()]
param(
    [string] $Server = (Join-Path $PSScriptRoot '..\target\debug\windbg-mcp.exe'),
    [string] $Fixture,
    [string] $OutputDirectory = (Join-Path $PSScriptRoot '..\target\stack-lineage-observations'),
    [ValidateRange(1, 256)]
    [int] $Frames = 64,
    [ValidateRange(1, 512)]
    [int] $ShadowEntries = 64,
    [ValidateRange(1, 300000)]
    [int] $TimeoutMs = 10000,
    [switch] $FullDump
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

$outputDirectoryPath = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $outputDirectoryPath | Out-Null
foreach ($caseName in @('normal', 'tail', 'seh', 'threadpool', 'fiber')) {
    $output = Join-Path $outputDirectoryPath "$caseName.json"
    $arguments = @(
        '--stack-lineage-probe', '--target', $Fixture, '--case', $caseName,
        '--frames', $Frames, '--shadow-entries', $ShadowEntries, '--timeout-ms', $TimeoutMs
    )
    if ($FullDump -and $caseName -eq 'normal') {
        $arguments += @('--dump', (Join-Path $outputDirectoryPath 'normal-full.dmp'))
    }
    $json = & $Server @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "stack-lineage probe case '$caseName' failed with exit code $LASTEXITCODE"
    }
    $parsed = $json | ConvertFrom-Json
    if ($parsed.schema -ne 'windbg-mcp.stack-lineage-probe.v1') {
        throw "stack-lineage probe case '$caseName' returned an unexpected schema"
    }
    $json | Set-Content -LiteralPath $output -Encoding utf8
    Write-Output $output
}
