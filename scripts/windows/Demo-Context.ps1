#Requires -Version 5.1
#Requires -RunAsAdministrator
# Bounded ETW observation. No process intervention or user-supplied documents.
[CmdletBinding()]
param(
    [ValidateSet('demo','writes','smoke','train','test','benign','exports','moveSmoke','moveDemo','moveTrain','moveTest','moveStress','moveMatched','moveHoldout')][string]$Phase = 'demo',
    [ValidateRange(1,12)][int]$Slot = 1,
    [ValidatePattern('^[0-9a-f]{32}$')][string]$RunId = [guid]::NewGuid().ToString('N'),
    [switch]$Reconcile,
    [switch]$ExportStudy
)
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$planPath = "$project\experiments\context.json"
$plan = Get-Content -Raw -LiteralPath $planPath | ConvertFrom-Json
$activity = $Phase -like 'move*'
if ($Reconcile -and $Phase -ne 'moveHoldout') { throw 'Reconciliation requires generated holdout exports' }
$scored = $activity -or $Phase -in @('demo','writes','test','benign','exports')
if ($Phase -eq 'train' -and $Slot -gt $plan.train_sessions) { throw 'Development slot outside plan' }
switch ($Phase) {
    'writes' {
        $challenge = "$project\experiments\writes.json"
        $controls = Get-Content -Raw -LiteralPath $challenge | ConvertFrom-Json
        if ($Slot -gt $controls.sessions) { throw 'Write slot outside plan' }
        $jobs = $controls.pairs
    }
    'train' { $jobs = $plan.train }
    'test'  { $jobs = $plan.test }
    'smoke' { $jobs = @($plan.train[0],$plan.train[3]) }
    'demo'  { $jobs = @($plan.test[0],$plan.test[2],$plan.test[-1]) }
    'exports' {
        $jobs = @()
        $challenge = "$project\experiments\export_generalization.json"
        $controls = Get-Content -Raw -LiteralPath $challenge | ConvertFrom-Json
        if ($Slot -gt $controls.sessions) { throw 'Report slot outside plan' }
    }
    'benign' {
        $jobs = @()
        $challenge = "$project\experiments\benign_transfer.json"
        $controls = Get-Content -Raw -LiteralPath $challenge | ConvertFrom-Json
        if ($Slot -gt $controls.sessions) { throw 'Control slot outside plan' }
    }
}
$draft = @()
if ($activity) {
    $challenge = "$project\experiments\activity.json"
    $controls = Get-Content -Raw -LiteralPath $challenge | ConvertFrom-Json
    if ($Slot -gt $controls.sessions) { throw 'Activity slot outside plan' }
    $jobs = @()
    $names = if ($Phase -in @('moveTest','moveDemo')) { $controls.test } else { $controls.train }
    if ($Phase -eq 'moveStress') {
        $extra = "$project\experiments\activity_stress.json"
        $stress = Get-Content -Raw -LiteralPath $extra | ConvertFrom-Json
        $names = $stress.stress
    }
    if ($Phase -eq 'moveHoldout') {
        $extra = "$project\experiments\activity_holdout.json"
        $names = (Get-Content -Raw -LiteralPath $extra | ConvertFrom-Json).holdout
    }
    if ($Phase -eq 'moveMatched') {
        $extra = "$project\experiments\activity_matched.json"
        $names = (Get-Content -Raw -LiteralPath $extra | ConvertFrom-Json).matched
    }
    if ($Phase -eq 'moveDemo') { $names = $names[0,5,7] }
    if ($Phase -eq 'moveSmoke') { $names = $names[0..2] }
    foreach ($task in $names) {
        foreach ($ending in @('_ok','_short')) { $draft += [pscustomobject]@{task=($task+$ending)} }
    }
}
for ($i=0; $i -lt $jobs.Count; $i++) {
    $count = $plan.counts[($Slot + $i) % $plan.counts.Count]
    $pace = $plan.pace_ms[($Slot - 1 + 3*$i) % $plan.pace_ms.Count]
    $seed = $plan.seed + 100*$Slot + $i
    if ($Phase -eq 'writes') { $seed += 20000 } elseif ($scored) { $seed += 10000 }
    foreach ($name in $jobs[$i]) {
        $draft += [pscustomobject]@{task=$name; seed=$seed; count=$count; delay=$pace}
    }
}
$rng = [Random]::new($plan.seed + $Slot)
for ($i=$draft.Count-1; $i -gt 0; $i--) {
    $j = $rng.Next($i + 1)
    $draft[$i],$draft[$j] = $draft[$j],$draft[$i]
}
$output = "C:\TraceGuardLab\Demos\$RunId"
$root = "C:\TraceGuardLab\Protected\Demo-$RunId"
$transport = "$output\transport"
$dotnet = (Get-Command dotnet.exe -CommandType Application).Source
function Get-FileDigest([string]$File) { (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant() }
foreach ($folder in @('C:\TraceGuardLab','C:\TraceGuardLab\Demos','C:\TraceGuardLab\Protected')) {
    if ((Test-Path -LiteralPath $folder) -and
        ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected link in test directory'
    }
}
New-Item -Type Directory -Path $output,$root | Out-Null
Copy-Item -LiteralPath "$project\experiments\early_forest.json" -Destination "$output\forest.json"
if ((Get-FileDigest "$output\forest.json") -cne $plan.original_model_sha256) { throw 'Different original model' }
$mode = '--context-record'
$modelHash = $null
if ($scored) {
    $model = if ($Phase -eq 'exports') { 'export' } else { 'context' }
    $trainedOn = if ($Phase -eq 'exports') { $challenge } else { $planPath }
    $freeze = Get-Content -Raw -LiteralPath "$project\experiments\$($model)_freeze.json" | ConvertFrom-Json
    Copy-Item -LiteralPath "$project\experiments\$($model)_forest.json" -Destination "$output\context-model.json"
    $modelHash = Get-FileDigest "$output\context-model.json"
    if ($modelHash -cne $freeze.model_sha256 -or (Get-FileDigest $trainedOn) -cne $freeze.plan_sha256) {
        throw 'Model or plan differs from the frozen version'
    }
    $mode = '--context-demo'
}
$build = @('LiveAi','ContextFixtures')
$activityHash = $null
$comparison = $null
$candidate = $null
$options = @()
if ($Phase -eq 'writes') {
    $mode = '--writes-demo'
    $options = @('-p:EnableSourceControlManagerQueries=false','-p:IncludeSourceRevisionInInformationalVersion=false')
    Copy-Item -LiteralPath "$project\experiments\writes_forest.json" -Destination "$output\writes-model.json"
    if ((Get-FileDigest "$output\writes-model.json") -cne $controls.model) { throw 'Unexpected write forest' }
}
if ($activity) {
    $mode = '--activity-record'
    $options = @('-p:EnableSourceControlManagerQueries=false','-p:IncludeSourceRevisionInInformationalVersion=false')
    if ($Phase -in @('moveTest','moveDemo','moveStress','moveMatched','moveHoldout')) {
        $held = Get-Content -Raw -LiteralPath "$project\experiments\activity_freeze.json" | ConvertFrom-Json
        Copy-Item -LiteralPath "$project\experiments\activity_forest.json" -Destination "$output\activity-model.json"
        $activityHash = Get-FileDigest "$output\activity-model.json"
        if ($activityHash -cne $held.model_sha256 -or (Get-FileDigest $challenge) -cne $held.plan_sha256) {
            throw 'Unexpected activity model or plan'
        }
        if ($Phase -in @('moveStress','moveDemo')) {
            Copy-Item -LiteralPath "$project\experiments\activity_freeze.json" -Destination "$output\activity-comparison.json"
            $comparison = Get-FileDigest "$output\activity-comparison.json"
            if ($Phase -eq 'moveStress' -and ($stress.freeze_sha256 -cne $comparison -or
                $stress.model_sha256 -cne $activityHash -or $stress.plan_sha256 -cne $held.plan_sha256)) {
                throw 'Models changed after the first test'
            }
        }
        if ($Phase -eq 'moveHoldout') {
            # Same second scoring channel, with the frozen model for this phase.
            $lock = Get-Content -Raw -LiteralPath "$project\experiments\activity_expanded_freeze.json" | ConvertFrom-Json
            Copy-Item -LiteralPath "$project\experiments\activity_expanded_forest.json" -Destination "$output\activity-mixed.json"
            $candidate = Get-FileDigest "$output\activity-mixed.json"
            if ($candidate -cne $lock.model_sha256 -or (Get-FileDigest $extra) -cne $lock.holdout_sha256) {
                throw 'Holdout forest or task plan changed'
            }
        }
        if ($Phase -in @('moveMatched','moveDemo')) {
            $mix = Get-Content -Raw -LiteralPath "$project\experiments\activity_mixed_freeze.json" | ConvertFrom-Json
            Copy-Item -LiteralPath "$project\experiments\activity_mixed_forest.json" -Destination "$output\activity-mixed.json"
            $candidate = Get-FileDigest "$output\activity-mixed.json"
            if ($candidate -cne $mix.model_sha256 -or $mix.plan_sha256 -cne $held.plan_sha256 -or
                ($Phase -eq 'moveMatched' -and (Get-FileDigest $extra) -cne $mix.matched_plan_sha256)) {
                throw 'Mixed model or paired protocol changed'
            }
        }
        $mode = '--activity-demo'
    }
}
if ($Phase -eq 'exports') { $build = @('LiveAi') }
if ($Phase -eq 'benign') {
    if ((Get-FileDigest "$project\experiments\context_freeze.json") -cne $controls.freeze_sha256) {
        throw 'Control study requires the original frozen thresholds'
    }
    $build = @('LiveAi')
    & "$PSScriptRoot\Context-Benign.ps1" -RunId $RunId -Slot $Slot -Action Prepare
}
foreach ($name in $build) {
    & $dotnet build "$project\collectors\TraceGuard.$name" -c Release -o "$output\$name" --nologo -v:q @options
    if ($LASTEXITCODE -ne 0) { throw "Cannot build $name" }
}
if ($activity) {
    & "$output\ContextFixtures\TraceGuard.ContextFixtures.exe" --migration $RunId $Phase $Slot prepare
    if ($LASTEXITCODE -ne 0) { throw 'Input generation failed' }
}
if ($Reconcile) {
    $expected = @{}
    foreach ($job in $names) {
        $items = @(Get-Content -Raw -LiteralPath "$output\$job.expected.json" | ConvertFrom-Json)
        $expected[$job] = @($items | ForEach-Object { $_ })
        $seen = @{}
        if ($expected[$job].Count -lt 1 -or $expected[$job].Count -gt 32) { throw 'Incomplete reference' }
        foreach ($item in $expected[$job]) {
            if (!$item.name -or !$item.sha256 -or $seen.ContainsKey($item.name)) { throw 'Invalid fixture reference' }
            $seen[$item.name] = $true
            if ($item.name -cnotmatch '^batch-[0-9]{2}\.(txt\.view|table)$' -or
                $item.sha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid fixture reference' }
        }
    }
    $registered = [Diagnostics.Stopwatch]::GetTimestamp()
}
$seconds = 75
$start = New-Object System.Diagnostics.ProcessStartInfo
$start.FileName = "$output\LiveAi\TraceGuard.LiveAi.exe"
$start.UseShellExecute = $false
$start.Arguments = '"{0}" "{1}" "{2}" {3} --flush-ms 25 {4}' -f $output,$transport,$root,$seconds,$mode
$collector = [Diagnostics.Process]::Start($start)
try {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath "$transport\ready.json")) {
        if ($collector.HasExited -or $timer.Elapsed.TotalSeconds -gt 12) { throw 'ETW startup failed' }
        Start-Sleep -Milliseconds 50
    }
    $cases = foreach ($job in $draft) {
        if ($collector.HasExited) { throw 'Collector ended before the last job' }
        $name = $job.task
        if ($activity) {
            & "$output\ContextFixtures\TraceGuard.ContextFixtures.exe" --migration $RunId $Phase $Slot $name
        } elseif ($name.StartsWith('ps_')) {
            & "$PSHOME\powershell.exe" -NoProfile -File "$PSScriptRoot\Context-TextJob.ps1" -RunId $RunId -Job $name -Seed $job.seed -Count $job.count -Delay $job.delay
        } else {
            & "$output\ContextFixtures\TraceGuard.ContextFixtures.exe" $RunId $name $job.seed $job.count $job.delay
        }
        if ($LASTEXITCODE -ne 0) { throw "Fixture failed: $name" }
        Get-Content -Raw -LiteralPath "$output\$name.json" | ConvertFrom-Json
    }
    if ($Phase -eq 'benign') {
        $cases = @(& "$PSScriptRoot\Context-Benign.ps1" -RunId $RunId -Slot $Slot -Action Run)
    }
    if ($Phase -eq 'exports') {
        $cases = @(& "$PSScriptRoot\Context-Reports.ps1" -RunId $RunId -Slot $Slot)
    }
} finally {
    if (!$collector.HasExited) {
        Start-Sleep -Milliseconds 1000
        [IO.File]::WriteAllText("$output\fixtures-complete","done")
    }
    if (!$collector.WaitForExit(80000)) { throw 'ETW timeout' }
}
if ($collector.ExitCode -ne 0) { throw 'Capture failed' }
$info = Get-Content -Raw -LiteralPath "$output\collector-summary.json" | ConvertFrom-Json
if ($info.events_lost -ne 0 -or $info.session_still_active -or $info.failure -or $info.exported_events -ne 0 -or
    $info.context_forest -cne $modelHash -or $info.local_forest -cne $plan.original_model_sha256 -or
    (Get-Item -LiteralPath "$output\decoded.jsonl").Length -ne 0 -or
    (Get-Item -LiteralPath "$transport\frames.jsonl").Length -ne 0) { throw 'Invalid session or unexpected raw events' }
$record = [ordered]@{
    phase=$Phase; slot=$Slot; cases=$cases; plan=(Get-FileDigest $planPath)
    collector=(Get-FileDigest "$output\LiveAi\TraceGuard.LiveAi.dll")
}
if ($Phase -eq 'writes') {
    if ($info.write_forest -cne $controls.model -or $info.local_scores -ne 0) { throw 'Unexpected decisions' }
    $record.plan = Get-FileDigest $challenge
    $record.fixture = Get-FileDigest "$output\ContextFixtures\TraceGuard.ContextFixtures.dll"
    $record.powershell = Get-FileDigest $PSCommandPath
} elseif ($activity) {
    if (!$info.activity_enabled -or $info.activity_forest -cne $activityHash -or $info.activity_mixed -cne $candidate -or
        $info.activity_comparison -cne $comparison) { throw 'Unexpected activity collector' }
    $record.plan = Get-FileDigest $challenge
    if ($Phase -in @('moveStress','moveMatched','moveHoldout')) { $record.plan = Get-FileDigest $extra }
    $record.fixture = Get-FileDigest "$output\ContextFixtures\TraceGuard.ContextFixtures.dll"
    $record.powershell = Get-FileDigest $PSCommandPath
} elseif ($Phase -eq 'benign') {
    $record.plan = Get-FileDigest $challenge
    $record.fixture = Get-FileDigest "$PSScriptRoot\Live-NativeWorkloads.ps1"
    $record.powershell = Get-FileDigest "$PSScriptRoot\Context-Benign.ps1"
} elseif ($Phase -eq 'exports') {
    $record.plan = Get-FileDigest $challenge
    $record.fixture = Get-FileDigest "$PSScriptRoot\Context-Reports.ps1"
    $record.powershell = Get-FileDigest $PSCommandPath
} else {
    $record.fixture = Get-FileDigest "$output\ContextFixtures\TraceGuard.ContextFixtures.dll"
    $record.powershell = Get-FileDigest "$PSScriptRoot\Context-TextJob.ps1"
}
[IO.File]::WriteAllText("$output\cases.json",($record | ConvertTo-Json -Compress -Depth 5))
if ($Reconcile) {
    $reviews = foreach ($case in $cases) {
        $task = $case.job
        $job = $task -creplace '_(ok|short)$',''
        if (!$expected.ContainsKey($job) -or $task -cnotmatch '^[a-z_]+_(ok|short)$' -or
            $registered -ge $case.begin) { throw 'Unregistered export' }
        $folder = "$root\$task"
        $checks = @()
        $exact = $false
        try {
            if ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link' }
            $all = @(Get-ChildItem -LiteralPath $folder -Force)
            $marker = Get-Item -LiteralPath "$folder\session.txt"
            if ($marker.PSIsContainer -or ($marker.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $marker.Length -ne 1 -or [IO.File]::ReadAllBytes($marker.FullName)[0] -ne 1) { throw 'Invalid marker' }
            $exact = $all.Count -eq ($expected[$job].Count + 1)
            $seen = @{}
        if ($expected[$job].Count -lt 1 -or $expected[$job].Count -gt 32) { throw 'Incomplete reference' }
        foreach ($item in $expected[$job]) {
            if (!$item.name -or !$item.sha256 -or $seen.ContainsKey($item.name)) { throw 'Invalid fixture reference' }
            $seen[$item.name] = $true
                $file = Get-Item -LiteralPath "$folder\$($item.name)"
                if ($file.PSIsContainer -or $file.Name -cne $item.name -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 1048576) { throw 'Invalid output' }
                $checks += Get-FileDigest $file.FullName
            }
        } catch { $exact = $false }
        $required = @($expected[$job] | ForEach-Object { $_.sha256 })
        $confirmed = $exact -and $checks.Count -eq $required.Count -and ($checks -join ',') -ceq ($required -join ',')
        [pscustomobject]@{task=$task; expected=$required; actual=$checks; exact=$exact; confirmed=$confirmed}
    }
    [IO.File]::WriteAllText("$output\review.json",([ordered]@{
        registered=$registered; verified=[Diagnostics.Stopwatch]::GetTimestamp(); reviews=$reviews
    } | ConvertTo-Json -Compress -Depth 6))
}
if ($ExportStudy) {
    $group = if ($Phase -eq 'writes') { 'writes-v1' } elseif ($activity) { 'activity-v1' } elseif ($Phase -eq 'benign') { 'benign-transfer-v1' } elseif ($Phase -eq 'exports') { 'export-generalization-v1' } else { 'context-v1' }
    if ($Reconcile) { $group = 'review-v1' }
    $share = "$project\recordings\$group\$RunId"
    New-Item -Type Directory -Path $share | Out-Null
    $files = @('cases.json','collector-summary.json','collector-resources.json','early-decisions.jsonl','early-publication.json','context-events.jsonl')
    if ($Phase -eq 'writes') { $files += @('write-decisions.jsonl','write-publication.json') }
    if ($activity) { $files += @('activity-events.jsonl','activity-decisions.jsonl','activity-publication.json') }
    if ($Reconcile) { $files += 'review.json' }
    foreach ($file in $files) {
        Copy-Item -LiteralPath "$output\$file" -Destination "$share\$file"
    }
}
if ($Phase -in @('moveDemo','moveHoldout')) {
    $rows = @(Get-Content -LiteralPath "$output\activity-decisions.jsonl" | ForEach-Object { $_ | ConvertFrom-Json })
    $streams = @(Get-Content -LiteralPath "$output\activity-events.jsonl" | ForEach-Object { $_ | ConvertFrom-Json })
    $times = [long[]](Get-Content -Raw -LiteralPath "$output\activity-publication.json" | ConvertFrom-Json)
    if ($times.Count -ne $rows.Count -or $rows.Count -ne $info.activity_scores) { throw 'Incomplete decisions' }
    for ($i=0; $i -lt $rows.Count; $i++) {
        $rows[$i] | Add-Member -NotePropertyName published -NotePropertyValue $times[$i]
    }
    foreach ($case in $cases) {
        $found = @($streams | Where-Object { $_.pid -eq $case.pid -and $_.start -le $case.begin -and
                      $_.events[0][0] -ge $case.begin -and $_.events[0][0] -le $case.last })
        if ($found.Count -ne 1) { throw 'Ambiguous activity instance' }
        $scores = @($rows | Where-Object { $_.pid -eq $case.pid -and $_.start -eq $found[0].start })
        $forest = $scores | Where-Object { $_.alert } | Select-Object -First 1
        $tree = $scores | Where-Object { $_.treeAlert } | Select-Object -First 1
        $mixed = $scores | Where-Object { $_.mixedAlert } | Select-Object -First 1
        $approved = $false
        if ($Reconcile) {
            $review = @($reviews | Where-Object { $_.task -ceq $case.job })
            $approved = $review.Count -eq 1 -and $review[0].confirmed
        }
        $method = if ($Phase -eq 'moveHoldout') { 'expanded' } else { 'mixed' }
        $report = [ordered]@{task=$case.job; rows=$case.rows; retained=$case.retained; evaluations=$scores.Count;
            verified_export=$approved; unresolved_alert=($null -ne $forest -and !$approved)
            needs_review=(!$approved -and ($Reconcile -or $null -ne $forest));
            missing_ids=($case.rows-$case.retained);
            alert=($null -ne $forest); timely=($null -ne $forest -and $forest.published -lt $case.last);
            tree_alert=($null -ne $tree); tree_timely=($null -ne $tree -and $tree.published -lt $case.last)
        }
        $report[$method + '_alert'] = $null -ne $mixed
        $report[$method + '_timely'] = $null -ne $mixed -and $mixed.published -lt $case.last
        [pscustomobject]$report | ConvertTo-Json -Compress
    }
}
if ($Phase -eq 'demo') {
    $rows = @(Get-Content -LiteralPath "$output\early-decisions.jsonl" | ForEach-Object { $_ | ConvertFrom-Json })
    $streams = @(Get-Content -LiteralPath "$output\context-events.jsonl" | ForEach-Object { $_ | ConvertFrom-Json })
    $times = [long[]](Get-Content -Raw -LiteralPath "$output\early-publication.json" | ConvertFrom-Json)
    if ($times.Count -ne $rows.Count -or $rows.Count -ne $info.local_scores) { throw 'Incomplete decision log' }
    foreach ($case in $cases) {
        $matchesForJob = @($streams | Where-Object { $_.pid -eq $case.pid -and $_.start -le $case.begin -and
                                $_.events[0][0] -le $case.begin -and $_.events[-1][0] -ge $case.begin })
        if ($matchesForJob.Count -ne 1) { throw 'Ambiguous process instance' }
        $instance = $matchesForJob[0]
        $renames = @($instance.events | Where-Object { $_[1] -eq 3 -and $_[0] -ge $case.first -and $_[0] -le $case.last })
        $scores = @($rows | Where-Object { $_.pid -eq $case.pid -and $_.start -eq $instance.start })
        if ($renames.Count -ne $case.count -or $scores.Count -gt ($case.count-1)) {
            throw 'Inconsistent process evidence'
        }
        $priorities = @($scores | Where-Object { $_.priorityAlert })
        $latency = $null
        $timely = $null
        if ($priorities.Count) {
            $published = $times[$priorities[0].id-1]
            $latency = [Math]::Round(($published - $case.first)*1000.0/$case.frequency,3)
            $timely = $published -lt $case.last
        }
        # Descriptive flag only. Equal byte counts convey no information about
        # whether particular records survived. Never relabel this as detection.
        $sameSize = $scores.Count -gt 0 -and @($scores | Where-Object { $_.vector[4] -ne 1 }).Count -eq 0
        [pscustomobject]@{task=$case.job; preserved=$case.preserved; total=$case.count;
            evaluations=$scores.Count; all_equal_volume=$sameSize;
            old_alert=(@($scores | Where-Object { $_.score -ge 0.5 }).Count -gt 0);
            context_alert=($priorities.Count -gt 0);
            alert_ms=$latency; timely=$timely
        } | ConvertTo-Json -Compress
    }
}
Write-Output "Validated $Phase slot $Slot ($($cases.Count) processes). Local evidence $output"
