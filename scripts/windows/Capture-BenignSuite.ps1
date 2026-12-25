param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), [ValidateRange(0,3)][int]$Variant = 0)
$ErrorActionPreference = 'Stop'
$env:DOTNET_ROOT = 'C:\TraceGuardLab\dotnet'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$dotnet = "$env:DOTNET_ROOT\dotnet.exe"
foreach ($name in @('Workloads','Etl')) {
    & $dotnet build "$Project\collectors\TraceGuard.$name" -o "C:\TraceGuardLab\$name"
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
}
$id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$out = "C:\TraceGuardLab\Recordings\$id"
New-Item -ItemType Directory -Path $out | Out-Null
& wpr.exe -start FileIO
if ($LASTEXITCODE -ne 0) { throw 'WPR start failed' }
try {
    foreach ($scenario in @('edit','backup','rename_edit','failures')) {
        & C:\TraceGuardLab\Workloads\TraceGuard.Workloads.exe $scenario "C:\TraceGuardLab\Protected\$id\$scenario" "$out\$scenario" $Variant
        if ($LASTEXITCODE -ne 0) { throw "Unexpected workload outcome: $scenario" }
    }
} finally {
    & wpr.exe -stop "$out\fileio.etl" -skipPdbGen
    if ($LASTEXITCODE -ne 0) { throw 'WPR stop failed' }
}
& "$Project\scripts\windows\Verify-BenignCopies.ps1" -RecordingDirectory $out
& $dotnet C:\TraceGuardLab\Etl\TraceGuard.Etl.dll "$out\fileio.etl" "$out\decoded.jsonl" | Tee-Object "$out\decoder-summary.json"
if ($LASTEXITCODE -ne 0) { throw 'Decode failed' }
Copy-Item $out "$Project\recordings" -Recurse
Write-Output "TRACEGUARD_OUTPUT=$id"
