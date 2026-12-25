param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$ErrorActionPreference = 'Stop'
$env:DOTNET_ROOT = 'C:\TraceGuardLab\dotnet'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$dotnet = "$env:DOTNET_ROOT\dotnet.exe"
foreach ($name in @('Probe', 'Snapshot', 'Etl')) {
    & $dotnet build "$Project\collectors\TraceGuard.$name" -o "C:\TraceGuardLab\$name"
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
}
$id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$out = "C:\TraceGuardLab\Recordings\$id"
$work = "C:\TraceGuardLab\Protected\$id"
New-Item -ItemType Directory -Path $out -Force | Out-Null
$child = Start-Process C:\TraceGuardLab\Probe\TraceGuard.Probe.exe -ArgumentList @($work, $out, "$out\go") -PassThru
$started = $false
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while (!(Test-Path "$out\ready")) {
        if ($child.HasExited -or [DateTime]::UtcNow -gt $deadline) { throw 'Child did not become ready' }
        Start-Sleep -Milliseconds 100
    }
    & wpr.exe -start FileIO
    if ($LASTEXITCODE -ne 0) { throw 'WPR start failed' }
    $started = $true
    & C:\TraceGuardLab\Snapshot\TraceGuard.Snapshot.exe "$out\process-snapshot.json"
    if ($LASTEXITCODE -ne 0) { throw 'Snapshot failed' }
    New-Item -ItemType File "$out\go" | Out-Null
    if (!$child.WaitForExit(30000)) { throw 'Child timed out' }
    if ($child.ExitCode -ne 0) { throw 'Child failed' }
} finally {
    if (!$child.HasExited) { $child.Kill(); $child.WaitForExit() }
    if ($started) {
        & wpr.exe -stop "$out\fileio.etl" -skipPdbGen
        if ($LASTEXITCODE -ne 0) { throw 'WPR stop failed' }
    }
}
& $dotnet C:\TraceGuardLab\Etl\TraceGuard.Etl.dll "$out\fileio.etl" "$out\decoded.jsonl" | Tee-Object "$out\decoder-summary.json"
if ($LASTEXITCODE -ne 0) { throw 'Decoder failed' }
Copy-Item $out "$Project\recordings" -Recurse
Write-Output "TRACEGUARD_OUTPUT=$id"
