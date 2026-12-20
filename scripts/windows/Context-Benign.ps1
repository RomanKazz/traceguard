# Windows-only negative controls. Each conversion works in a new directory of generated records.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{32}$')][string]$RunId,
    [Parameter(Mandatory)][ValidateRange(1,8)][int]$Slot,
    [Parameter(Mandatory)][ValidateSet('Prepare','Run','Convert')][string]$Action,
    [ValidateSet('csv_atomic','csv_staging','json_compact','utf8_export')][string]$Task
)
$ErrorActionPreference = 'Stop'
$root = "C:\TraceGuardLab\Protected\Demo-$RunId"
$output = "C:\TraceGuardLab\Demos\$RunId"
$project = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$plan = Get-Content -Raw -LiteralPath "$project\experiments\benign_transfer.json" | ConvertFrom-Json
$count = [int]$plan.counts[$Slot-1]
$seed = [int]$plan.seed + 100*$Slot
foreach ($folder in @('C:\TraceGuardLab','C:\TraceGuardLab\Protected','C:\TraceGuardLab\Demos',$root,$output)) {
    if ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Unexpected link in test directory'
    }
}

if ($Action -eq 'Convert') {
    if (!$Task) { throw 'Expected a job name' }
    $dir = "$root\$Task"
    New-Item -Type Directory -Path $dir | Out-Null
    $rng = [Random]::new($seed)
    $digests = foreach ($i in 1..$count) {
        $rows = @(foreach ($j in 1..24) {
            [pscustomobject]@{row=$j; batch=$i; value=$rng.Next(100000,999999)}
        })
        $text = ($rows | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine
        $text += [Environment]::NewLine
        $src = "$dir\source-$i.txt"
        $utf8 = [Text.UTF8Encoding]::new($false)
        if ($Task -in @('csv_atomic','csv_staging')) {
            $target = "$dir\export-$i.csv"
            $temp = if ($Task -eq 'csv_atomic') { "$target.tmp" } else { "$dir\stage-$i.tmp" }
            $rows | Export-Csv -LiteralPath $temp -Encoding UTF8 -NoTypeInformation -NoClobber
            [IO.File]::Move($temp,$target)
            if ([IO.File]::ReadAllText($target) -cne $text) { throw 'CSV export differs' }
        } elseif ($Task -eq 'json_compact') {
            $target = "$dir\export-$i.json"
            [IO.File]::WriteAllText($src,(ConvertTo-Json -InputObject $rows),$utf8)
            $values = @(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($src)) | ForEach-Object { $_ })
            [IO.File]::WriteAllText($src,(ConvertTo-Json -InputObject $values -Compress),$utf8)
            [IO.File]::Move($src,$target)
            $result = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($target))
            $actual = ($result | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine
            if (($actual + [Environment]::NewLine) -cne $text) { throw 'JSON rows changed' }
        } else {
            $target = "$dir\export-$i.csv"
            [IO.File]::WriteAllText($src,$text,[Text.Encoding]::Unicode)
            $decoded = [IO.File]::ReadAllText($src)
            [IO.File]::WriteAllText($src,$decoded,$utf8)
            [IO.File]::Move($src,$target)
            if ([IO.File]::ReadAllText($target,$utf8) -cne $text -or
                (Get-Item -LiteralPath $target).Length -ne $utf8.GetByteCount($text)) {
                throw 'Text conversion differs'
            }
        }
        (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
    }
    if ($digests.Count -ne $count -or @(Get-ChildItem -LiteralPath $dir -File).Count -ne $count) {
        throw 'Incomplete conversion'
    }
    $receipt = "$output\$Task.hashes"
    [IO.File]::WriteAllLines($receipt,[string[]]$digests,[Text.Encoding]::ASCII)
    return
}

foreach ($suite in @('archive','utilities')) {
    $out = "$output\$suite"
    if ($Action -eq 'Prepare') { New-Item -Type Directory -Path $out | Out-Null }
    $argsNative = @{
        Root="$root\$suite"; Out=$out; Phase=$Action; FileCount=$count; FileBytes=8192
        Seed=$seed; AdditionalUtilities=($suite -eq 'utilities')
    }
    & "$PSScriptRoot\Live-NativeWorkloads.ps1" @argsNative
    if ($Action -eq 'Run') {
        $checks = Get-Content -Raw -LiteralPath "$out\native-verification.json" | ConvertFrom-Json
        $wanted = if ($suite -eq 'archive') { 2*$count } else { $count+2 }
        if ($checks.Count -ne $wanted -or @($checks | Where-Object { !$_.equal }).Count) {
            throw "Invalid utility outputs for $suite. Got $($checks.Count), expected $wanted"
        }
        $log = Get-Content -Raw -LiteralPath "$out\native-metadata.json" | ConvertFrom-Json
        foreach ($run in $log.runs) {
            [pscustomobject]@{
                job=$run.scenario; pid=$run.pid; begin=$run.qpc_before; end=$run.qpc_after
                program=$run.image_sha256_at_run; count=$count; verified=$true
            }
        }
    }
}
if ($Action -eq 'Prepare') { return }
$program = (Get-FileHash -LiteralPath "$PSHOME\powershell.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
$jobs = @($plan.conversions)
if (($Slot % 2) -eq 0) { [Array]::Reverse($jobs) }
foreach ($job in $jobs) {
    $begin = [Diagnostics.Stopwatch]::GetTimestamp()
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = "$PSHOME\powershell.exe"
    $start.UseShellExecute = $false
    $start.Arguments = @(
        '-NoProfile','-NonInteractive','-File',('"{0}"' -f $PSCommandPath),
        '-RunId',$RunId,'-Slot',$Slot,'-Action','Convert','-Task',$job
    ) -join ' '
    $proc = [Diagnostics.Process]::Start($start)
    if (!$proc.WaitForExit(30000) -or $proc.ExitCode -ne 0) { throw "Conversion failed for $job" }
    $end = [Diagnostics.Stopwatch]::GetTimestamp()
    $receipt = (Get-FileHash -LiteralPath "$output\$job.hashes" -Algorithm SHA256).Hash.ToLowerInvariant()
    [pscustomobject]@{
        job=$job; pid=$proc.Id; begin=$begin; end=$end; program=$program; count=$count
        verified=$true; receipt=$receipt
    }
}
if ((Get-FileHash -LiteralPath "$output\csv_atomic.hashes").Hash -cne
    (Get-FileHash -LiteralPath "$output\csv_staging.hashes").Hash) {
    throw 'CSV tasks yielded different final bytes'
}
