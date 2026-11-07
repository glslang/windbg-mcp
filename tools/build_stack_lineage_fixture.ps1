[CmdletBinding()]
param(
    [string] $OutputDirectory = (Join-Path $PSScriptRoot '..\target\stack-lineage-fixture')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) {
    throw "vswhere.exe was not found at $vswhere"
}
$installation = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $installation) {
    throw 'Visual Studio C++ Build Tools were not found'
}
$developerShell = Join-Path $installation 'Common7\Tools\Launch-VsDevShell.ps1'
if (-not (Test-Path -LiteralPath $developerShell)) {
    throw "Visual Studio developer shell was not found at $developerShell"
}
& $developerShell -Arch amd64 -HostArch amd64 -SkipAutomaticLocation | Out-Null

$outputDirectoryPath = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $outputDirectoryPath | Out-Null
$source = Join-Path $PSScriptRoot 'stack_lineage_fixture.c'
$assembly = Join-Path $PSScriptRoot 'stack_lineage_synthetic.asm'
$output = Join-Path $outputDirectoryPath 'stack_lineage_fixture.exe'
$object = Join-Path $outputDirectoryPath 'stack_lineage_fixture.obj'
$assemblyObject = Join-Path $outputDirectoryPath 'stack_lineage_synthetic.obj'
$pdb = Join-Path $outputDirectoryPath 'stack_lineage_fixture.pdb'

$assemblyOutput = & ml64.exe /nologo /c /Zi "/Fo$assemblyObject" $assembly 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "ml64.exe failed with exit code $LASTEXITCODE`n$($assemblyOutput -join [Environment]::NewLine)"
}

$buildOutput = & cl.exe /nologo /std:c17 /W4 /WX /O2 /Zi /GS /guard:cf $source $assemblyObject `
    "/Fo:$object" "/Fe:$output" /link /incremental:no /debug:full "/pdb:$pdb" /opt:noref `
    /opt:noicf /guard:cf /guard:ehcont /cetcompat 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "cl.exe failed with exit code $LASTEXITCODE`n$($buildOutput -join [Environment]::NewLine)"
}

$headers = & dumpbin.exe /nologo /headers $output 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin.exe failed with exit code $LASTEXITCODE"
}
if (($headers -join "`n") -notmatch '(?i)CET compatible') {
    throw 'the built fixture does not carry the CET-compatible image flag'
}

[pscustomobject]@{
    schema = 'windbg-mcp.stack-lineage-fixture-build.v1'
    output = $output
    pdb = $pdb
    sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $output).Hash.ToLowerInvariant()
} | ConvertTo-Json
