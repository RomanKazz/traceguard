[CmdletBinding()]
param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_ROOT = 'C:\TraceGuardLab\dotnet'
$dotnet = 'C:\TraceGuardLab\dotnet\dotnet.exe'
& $dotnet build "$Project\collectors\TraceGuard.Probe" -o C:\TraceGuardLab\probe
if ($LASTEXITCODE -ne 0) { throw 'Probe build failed' }
& $dotnet build "$Project\collectors\TraceGuard.Etl" -o C:\TraceGuardLab\decoder
if ($LASTEXITCODE -ne 0) { throw 'Decoder build failed' }
$id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$out = "C:\TraceGuardLab\Recordings\$id"
$work = "C:\TraceGuardLab\Protected\$id"
New-Item -ItemType Directory -Path $out -Force | Out-Null
# Snapshot records processes already alive before recording. Access failures remain explicit.
Get-CimInstance Win32_Process | Select-Object ProcessId,CreationDate,ExecutablePath | ConvertTo-Json -Depth 4 | Set-Content "$out\processes-before.json" -Encoding UTF8
& wpr.exe -start FileIO
if ($LASTEXITCODE -ne 0) { throw 'WPR start failed; existing sessions were not cancelled' }
try {
    & C:\TraceGuardLab\probe\TraceGuard.Probe.exe $work $out
    if ($LASTEXITCODE -ne 0) { throw 'Child probe failed' }
} finally {
    & wpr.exe -stop "$out\fileio.etl" -skipPdbGen
    if ($LASTEXITCODE -ne 0) { throw "WPR stop failed: $out" }
}
& $dotnet C:\TraceGuardLab\decoder\TraceGuard.Etl.dll "$out\fileio.etl" "$out\decoded.jsonl" | Tee-Object "$out\decoder-summary.json"
if ($LASTEXITCODE -ne 0) { throw 'Decoder failed' }
Copy-Item $out "$Project\recordings" -Recurse
Write-Output "TRACEGUARD_OUTPUT=$id"
