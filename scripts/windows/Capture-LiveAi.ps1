param([Parameter(Mandatory=$true)][string]$RunId, [string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), [switch]$Sustained, [switch]$BenignSuite,
    [switch]$Controls, [switch]$SlowControl, [switch]$StudyControl, [ValidateSet(0,5,10,25,50,100)][int]$FlushMs=0,
    [ValidateSet('OFS','OSF','FOS','FSO','SFO','SOF','OFQ','OQF','FOQ','FQO','QFO','QOF','OFE','OEF','FOE','FEO','EOF','EFO')][string]$TrialOrder, [switch]$BaselineAfter,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$ForestHash,
    [ValidateRange(1,256)][int]$FileCount=64, [ValidateRange(1024,1048576)][int]$FileBytes=262144,
    [ValidateRange(1,2147483647)][int]$Seed=20261127,[switch]$AdditionalUtilities,[ValidateSet('AB','BA')][string]$ResponsePair)
$ErrorActionPreference = 'Stop'
if ($RunId -notmatch '^\d{8}T\d{9}Z-liveai$') { throw 'Invalid run identifier' }
$env:DOTNET_ROOT = 'C:\TraceGuardLab\dotnet'
$projects = @('LiveAi','Workloads','Simulation')
if ($ResponsePair -or $Controls) { $projects += 'SequenceWorkloads' }
if ($TrialOrder) { $projects += 'SequenceWorkloads','Trial' }
foreach ($name in $projects) {
    & "$env:DOTNET_ROOT\dotnet.exe" build "$Project\collectors\TraceGuard.$name" -o "C:\TraceGuardLab\$name" --verbosity quiet
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
}
& C:\TraceGuardLab\LiveAi\TraceGuard.LiveAi.exe --self-test
if ($LASTEXITCODE -ne 0) { throw "Scope filter checks failed" }
$out = "C:\TraceGuardLab\Recordings\$RunId"
$shared = "$Project\recordings\$RunId"
New-Item -ItemType Directory -Path $out | Out-Null
if ($ForestHash) {
    Copy-Item -LiteralPath "$Project\experiments\early_forest.json" -Destination "$out\forest.json"
    if ((Get-FileHash -LiteralPath "$out\forest.json" -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ForestHash) {
        throw 'Portable forest checksum mismatch'
    }
}
function Invoke-TrialBaseline {
    & C:\TraceGuardLab\Trial\TraceGuard.Trial.exe $RunId baseline
    if ($LASTEXITCODE -ne 0) { throw 'Baseline failed' }
}
if ($TrialOrder -and !$BaselineAfter) { Invoke-TrialBaseline }
if ($BenignSuite) {
    & "$Project\scripts\windows\Live-NativeWorkloads.ps1" -Out $out -Root "C:\TraceGuardLab\Protected\$RunId" -Phase Prepare -FileCount $FileCount -FileBytes $FileBytes -Seed $Seed -AdditionalUtilities:$AdditionalUtilities
}
$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = 'C:\TraceGuardLab\LiveAi\TraceGuard.LiveAi.exe'
$info.Arguments = '"' + $out + '" "' + "$shared\transport" + '" "C:\TraceGuardLab\Protected" 35'
if ($TrialOrder) { $info.Arguments += ' --trial' }
$early = $TrialOrder -like '*E*'
if ($early -and (!$ForestHash -or !$FlushMs)) { throw 'Early trial needs the local forest and flush timer' }
$quality = $TrialOrder -like '*Q*' -or $early
if ($quality) { $info.Arguments = $info.Arguments.Replace(' 35 --trial',' 40 --trial') }
if ($FlushMs) { $info.Arguments += " --flush-ms $FlushMs" }
if ($ForestHash) { $info.Arguments += ' --local' }
$info.UseShellExecute = $false
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$monitor = New-Object Diagnostics.Process
$monitor.StartInfo = $info
if (!$monitor.Start()) { throw 'Could not start live AI collector' }
$stdout = $monitor.StandardOutput.ReadToEndAsync()
$stderr = $monitor.StandardError.ReadToEndAsync()
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (!(Test-Path "$shared\transport\ready.json")) {
        if ($monitor.HasExited) { throw ('Collector exited: ' + $stderr.Result) }
        if ([DateTime]::UtcNow -gt $deadline) { throw 'Collector ready timeout' }
        Start-Sleep -Milliseconds 50
    }
    if ($quality) {
        & C:\TraceGuardLab\Trial\TraceGuard.Trial.exe $RunId $TrialOrder "$shared\transport"
        if ($LASTEXITCODE -ne 0) { throw 'Quality trial failed' }
        # Start inside this ETW session so the process image and lifetime can be attributed.
        & "$PSHOME\powershell.exe" -NoProfile -File "$Project\scripts\windows\Export-Fixtures.ps1" -RunId $RunId
        if ($LASTEXITCODE -ne 0) { throw 'Independent export failed' }
        if ($early) {
            foreach ($job in @('batch_convert','atomic_save','batch_reformat')) {
                & C:\TraceGuardLab\SequenceWorkloads\TraceGuard.SequenceWorkloads.exe $job "$out\$job"
                if ($LASTEXITCODE -ne 0) { throw "Benign control failed $job" }
            }
            $counts = if ($BaselineAfter) { 128,32 } else { 32,128 }
            foreach ($count in $counts) {
                & C:\TraceGuardLab\Simulation\TraceGuard.Simulation.exe "$out\simulation-$count" $count
                if ($LASTEXITCODE -ne 0) { throw 'Fast fixture failed' }
                $modes = if ($BaselineAfter) { 'respond','observe' } else { 'observe','respond' }
                foreach ($phase in $modes) {
                    & C:\TraceGuardLab\Simulation\TraceGuard.Simulation.exe "$out\$phase-$count" $count "local-$phase"
                    if ($LASTEXITCODE -ne 0) { throw 'Cooperative fixture failed' }
                }
            }
        }
    } elseif ($TrialOrder) {
        & C:\TraceGuardLab\Trial\TraceGuard.Trial.exe $RunId $TrialOrder
        if ($LASTEXITCODE -ne 0) { throw 'Supervised trial failed' }
        & C:\TraceGuardLab\SequenceWorkloads\TraceGuard.SequenceWorkloads.exe batch_export "$out\batch_export"
        if ($LASTEXITCODE -ne 0) { throw 'Benign export failed' }
    } elseif ($ResponsePair) {
        & C:\TraceGuardLab\SequenceWorkloads\TraceGuard.SequenceWorkloads.exe batch_reformat "$out\batch_reformat"
        if ($LASTEXITCODE -ne 0) { throw 'Benign reformat failed' }
        $modes = if ($ResponsePair -eq 'AB') { 'observe','respond' } else { 'respond','observe' }
        foreach ($mode in $modes) {
            & C:\TraceGuardLab\Simulation\TraceGuard.Simulation.exe "$out\$mode" 32 paced $mode "$shared\transport"
            if ($LASTEXITCODE -ne 0) { throw "Cooperative workload failed: $mode" }
        }
    } elseif ($BenignSuite) {
        & "$Project\scripts\windows\Live-NativeWorkloads.ps1" -Out $out -Root "C:\TraceGuardLab\Protected\$RunId" -Phase Run -FileCount $FileCount -FileBytes $FileBytes -Seed $Seed -AdditionalUtilities:$AdditionalUtilities
    } else {
    & C:\TraceGuardLab\Workloads\TraceGuard.Workloads.exe edit "C:\TraceGuardLab\Protected\$RunId\edit" "$out\edit" 1
    if ($LASTEXITCODE -ne 0) { throw 'Edit workload failed' }
    $editPath = "C:\TraceGuardLab\Protected\$RunId\edit\notes.txt"
    [ordered]@{path=$editPath;sha256=(Get-FileHash $editPath -Algorithm SHA256).Hash.ToLowerInvariant();
        matches_expected=([IO.File]::ReadAllText($editPath) -ceq "first draft`nrevision`nrevision")} |
        ConvertTo-Json | Set-Content "$out\edit-verification.json" -Encoding UTF8
    if ($Controls) {
        $scenarios = @('atomic_save','batch_reformat','batch_convert')
        if ($StudyControl) { $scenarios += 'batch_export' }
        foreach ($scenario in $scenarios) {
            $extraArgs = @()
            if ($SlowControl -and $scenario -eq 'batch_convert') { $extraArgs += '--slow' }
            if (-not $SlowControl -and $scenario -eq 'batch_export') { $extraArgs += '--slow' }
            & C:\TraceGuardLab\SequenceWorkloads\TraceGuard.SequenceWorkloads.exe $scenario "$out\$scenario" @extraArgs
            if ($LASTEXITCODE -ne 0) { throw "Benign control failed: $scenario" }
        }
    }
    foreach ($count in @(32,128)) {
        & C:\TraceGuardLab\Simulation\TraceGuard.Simulation.exe "$out\simulation-$count" $count
        if ($LASTEXITCODE -ne 0) { throw "Simulation failed: $count" }
    }
    if ($Sustained) {
        & C:\TraceGuardLab\Simulation\TraceGuard.Simulation.exe "$out\simulation-paced" 32 paced
        if ($LASTEXITCODE -ne 0) { throw 'Paced simulation failed' }
    }
    }
} finally {
    if (!$monitor.WaitForExit(50000)) { throw 'Collector did not finish on its bounded timer' }
    if ($TrialOrder -and $BaselineAfter) { Invoke-TrialBaseline }
    [IO.File]::WriteAllText("$out\collector.stdout.txt", $stdout.Result)
    [IO.File]::WriteAllText("$out\collector.stderr.txt", $stderr.Result)
    # Host-produced predictions/transport stay in place; these names are guest artifacts.
    Get-ChildItem $out | ForEach-Object { Copy-Item $_.FullName $shared -Recurse }
    Write-Output "TRACEGUARD_OUTPUT=$RunId"
}
if ($monitor.ExitCode -ne 0) { throw "Collector failed: $($monitor.ExitCode)" }
