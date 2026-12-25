#Requires -Version 5.1
#Requires -RunAsAdministrator
# Passive by default. -Burst tests only new disposable fixtures launched by the supervisor.
[CmdletBinding()]
param([switch]$Burst)

$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$demoId = [guid]::NewGuid().ToString('N')
$output = "C:\TraceGuardLab\Demos\$demoId"
$root = "C:\TraceGuardLab\Protected\Demo-$demoId"
$transport = "$output\transport"
$dotnet = (Get-Command dotnet.exe -CommandType Application).Source
$plan = Get-Content -Raw -LiteralPath "$project\experiments\early.json" | ConvertFrom-Json
$model = "$project\experiments\early_forest.json"
if ((Get-FileHash -LiteralPath $model).Hash.ToLowerInvariant() -cne $plan.forest_sha256) {
    throw 'The portable model differs from the study plan.'
}
foreach ($folder in @('C:\TraceGuardLab', 'C:\TraceGuardLab\Demos', 'C:\TraceGuardLab\Protected')) {
    if ((Test-Path -LiteralPath $folder) -and
        ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'A linked test directory is not supported.'
    }
}
New-Item -Type Directory -Path $output, $root | Out-Null
Copy-Item -LiteralPath $model -Destination "$output\forest.json"
$build = @('LiveAi', 'Simulation')
if ($Burst) { $build += 'Trial' } else { $build += 'SequenceWorkloads' }
foreach ($name in $build) {
    & $dotnet build "$project\collectors\TraceGuard.$name" -c Release -o "$output\$name" --nologo -v:q
    if ($LASTEXITCODE -ne 0) { throw "Cannot build $name" }
}
$previous = $env:TRACEGUARD_DEMO_ID
$collector = $null
try {
    $env:TRACEGUARD_DEMO_ID = $demoId
    # Keep the native handle so Windows PowerShell 5.1 can read the exit code
    # reliably after WaitForExit. No shell is involved in argument handling.
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = "$output\LiveAi\TraceGuard.LiveAi.exe"
    $start.UseShellExecute = $false
    $start.Arguments = '"{0}" "{1}" "{2}" 15 --flush-ms 25 --demo' -f $output, $transport, $root
    if ($Burst) { $start.Arguments = '"{0}" "{1}" "{2}" 45 --flush-ms 25 --demo' -f $output, $transport, $root }
    $collector = [Diagnostics.Process]::Start($start)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath "$transport\ready.json")) {
        if ($collector.HasExited -or $timer.Elapsed.TotalSeconds -gt 12) { throw 'ETW startup failed' }
        Start-Sleep -Milliseconds 50
    }
    if ($Burst) {
        & "$output\Trial\TraceGuard.Trial.exe" --burst $demoId
        if ($LASTEXITCODE -ne 0 -or $collector.HasExited) { throw 'Burst run failed' }
    } else {
        & "$output\SequenceWorkloads\TraceGuard.SequenceWorkloads.exe" atomic_save "$output\ordinary"
        if ($LASTEXITCODE -ne 0) { throw 'Ordinary task failed' }
        & "$output\Simulation\TraceGuard.Simulation.exe" "$output\simulation" 128
        if ($LASTEXITCODE -ne 0) { throw 'Simulation failed' }
    }
} finally {
    $env:TRACEGUARD_DEMO_ID = $previous
    if ($null -ne $collector -and !$collector.WaitForExit(55000)) { throw 'ETW session timeout' }
}
if ($collector.ExitCode -ne 0) { throw 'Capture failed. Discard its decisions.' }
$info = Get-Content -Raw -LiteralPath "$output\collector-summary.json" | ConvertFrom-Json
if ($info.events_lost -ne 0 -or $info.session_still_active -or $info.failure -or
    $info.local_forest -cne $plan.forest_sha256 -or $info.exported_events -ne 0 -or
    (Get-Item -LiteralPath "$output\decoded.jsonl").Length -ne 0 -or
    (Get-Item -LiteralPath "$transport\frames.jsonl").Length -ne 0) {
    throw 'Invalid session or unexpected raw events written'
}
$decisions = @(Get-Content -LiteralPath "$output\early-decisions.jsonl" | ForEach-Object { $_ | ConvertFrom-Json })
$times = [long[]](Get-Content -Raw -LiteralPath "$output\early-publication.json" | ConvertFrom-Json)
if ($decisions.Count -ne $info.local_scores -or $times.Count -ne $decisions.Count) { throw 'Missing decisions' }
if ($Burst) {
    $expected = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($expected.ComputeHash([Text.Encoding]::ASCII.GetBytes(('A' * 1048576)))).Replace('-','').ToLowerInvariant() }
    finally { $expected.Dispose() }
    foreach ($pair in 1..12) {
        foreach ($mode in @('O','E')) {
            $name = '{0:D2}-{1}' -f $pair,$mode
            $trial = Get-Content -Raw -LiteralPath "$output\$name.json" | ConvertFrom-Json
            $saved = @($trial.hashes | Where-Object { $_.original -and $_.sha256 -ceq $hash }).Count
            [pscustomobject]@{pair=$pair; mode=$mode; saved=$saved; requested=($null -ne $trial.requested)} | ConvertTo-Json -Compress
        }
    }
    Write-Output "Results $output"
    return
}
foreach ($task in @('ordinary', 'simulation')) {
    $metaFile = if ($task -eq 'ordinary') { 'metadata.json' } else { 'simulation-metadata.json' }
    $meta = Get-Content -Raw -LiteralPath "$output\$task\$metaFile" | ConvertFrom-Json
    $actions = @(Get-Content -LiteralPath "$output\$task\actions.jsonl" | ForEach-Object { $_ | ConvertFrom-Json })
    $scores = @($decisions | Where-Object { $_.pid -eq $meta.pid -and
        $_.path.StartsWith($meta.test_directory.ToLowerInvariant() + '\', [StringComparison]::Ordinal) })
    if ($scores.Count -eq 0 -or $actions.Count -ne 2 * $meta.count) { throw "No complete evidence for $task" }
    $alerts = @($scores | Where-Object { $_.alert })
    $ms = $null
    $onTime = $false
    if ($alerts.Count -gt 0) {
        $when = $times[$alerts[0].id-1]
        $ms = [math]::Round(1000 * ($when - $actions[0].qpc_before) / $info.qpc_frequency, 3)
        $onTime = $when -ge $actions[0].qpc_before -and $when -lt $actions[-1].qpc_after
    }
    [pscustomobject]@{task=$task; files=$meta.count; scores=$scores.Count; alert=($alerts.Count -gt 0)
                      latency_ms=$ms; before_last_action=$onTime} | ConvertTo-Json -Compress
}
Write-Output "Results $output"
Write-Output "Only new test files in $root"
