# Fresh reports made from generated rows. Compare the saved multiset with the originals.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{32}$')][string]$RunId,
    [Parameter(Mandatory)][ValidateRange(1,8)][int]$Slot,
    [ValidateSet('xml_table','xml_subset','utf16_list','utf16_preview','fixed_columns','fixed_sample',
                 'html_table','html_titles','new_sheet','short_sheet','sorted_rows','duplicate_rows')]
    [string]$Task
)
$ErrorActionPreference = 'Stop'
$root = "C:\TraceGuardLab\Protected\Demo-$RunId"
$output = "C:\TraceGuardLab\Demos\$RunId"
$project = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$plan = Get-Content -Raw -LiteralPath "$project\experiments\export_generalization.json" | ConvertFrom-Json
foreach ($folder in @('C:\TraceGuardLab','C:\TraceGuardLab\Protected','C:\TraceGuardLab\Demos',$root,$output)) {
    if ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Unexpected link in test directory'
    }
}

function Get-TextHash([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
        [BitConverter]::ToString($hash).Replace('-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

# The parent validates process identity and records a bounded launcher interval.
if (!$Task) {
    $program = (Get-FileHash -LiteralPath "$PSHOME\powershell.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
    for ($i=0; $i -lt $plan.pairs.Count; $i++) {
        $jobs = @($plan.pairs[$i])
        if (($Slot % 2) -eq 0) { [Array]::Reverse($jobs) }
        foreach ($job in $jobs) {
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = "$PSHOME\powershell.exe"
            $start.UseShellExecute = $false
            $start.Arguments = @(
                '-NoProfile','-NonInteractive','-File',('"{0}"' -f $PSCommandPath),
                '-RunId',$RunId,'-Slot',$Slot,'-Task',$job
            ) -join ' '
            $begin = [Diagnostics.Stopwatch]::GetTimestamp()
            $proc = [Diagnostics.Process]::Start($start)
            if (!$proc.WaitForExit(30000) -or $proc.ExitCode -ne 0) { throw "Report failed for $job" }
            $end = [Diagnostics.Stopwatch]::GetTimestamp()
            $check = Get-Content -Raw -LiteralPath "$output\$job.json" | ConvertFrom-Json
            [pscustomobject]@{
                job=$job; pid=$proc.Id; begin=$begin; end=$end; program=$program; count=$check.files
                verified=$true; receipt=$check
            }
        }
    }
    return
}

$pair = 0
while ($pair -lt $plan.pairs.Count -and $Task -notin $plan.pairs[$pair]) { $pair++ }
if ($pair -ge $plan.pairs.Count) { throw 'Unknown report' }
$full = ($plan.pairs[$pair][0] -eq $Task)
$count = $plan.counts[($Slot - 1 + $pair) % $plan.counts.Count]
$seed = $plan.seed + 100*$Slot + $pair
$rng = [Random]::new($seed)
$dir = Join-Path $root ([guid]::NewGuid().ToString('N'))
New-Item -Type Directory -Path $dir | Out-Null
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$tab = [char]9
$lf = [char]10
$expected = 0
$exported = 0
$retained = 0
$digests = foreach ($i in 1..$count) {
    $n = $rng.Next(16,45)
    $original = @(foreach ($j in $n..1) { '{0:D3}{1}{2:D6}' -f $j,$tab,$rng.Next(100000,1000000) })
    $src = "$dir\stage-$i.txt"
    $dst = "$dir\report-$i.tsv"
    if ($pair -eq 0) {
        $xmlRows = foreach ($r in $original) {
            '<r id="{0}" value="{1}"/>' -f $r.Substring(0,3),$r.Substring(4)
        }
        [IO.File]::WriteAllText($src,('<rows>' + ($xmlRows -join '') + '</rows>'),$utf8)
        $doc = [xml][IO.File]::ReadAllText($src,$utf8)
        $rows = @(foreach ($r in $doc.rows.r) { $r.id + $tab + $r.value })
    } elseif ($pair -eq 2) {
        $fixed = foreach ($r in $original) { $r.Substring(0,3) + (' ' * 8) + $r.Substring(4) }
        [IO.File]::WriteAllLines($src,[string[]]$fixed,$utf8)
        $rows = @(foreach ($r in [IO.File]::ReadAllLines($src,$utf8)) {
            $r.Substring(0,3) + $tab + $r.Substring(11,6)
        })
    } elseif ($pair -eq 4) {
        $rows = @($original)
    } else {
        $encoding = if ($pair -eq 1) { [Text.Encoding]::Unicode } else { $utf8 }
        [IO.File]::WriteAllLines($src,[string[]]$original,$encoding)
        $rows = @([IO.File]::ReadAllLines($src,$encoding))
    }
    if (($rows -join $lf) -cne ($original -join $lf)) { throw 'Input conversion failed' }

    if ($pair -eq 5) { [Array]::Sort($rows) }
    if (!$full) {
        if ($pair -eq 5) { $rows[$n-1] = $rows[$n-2] }
        elseif ($pair -eq 3) { $rows = @() }
        else { $rows = @($rows[0..([int][Math]::Floor($n/4)-1)]) }
    }
    if ($pair -eq 3) {
        $dst = "$dir\report-$i.html"
        $body = foreach ($r in $rows) {
            '<tr><td>{0}</td><td>{1}</td></tr>' -f $r.Substring(0,3),$r.Substring(4)
        }
        $title = '<table><thead><tr><th>id</th><th>value</th></tr></thead><tbody>'
        [IO.File]::WriteAllText($src,($title + ($body -join '') + '</tbody></table>'),$utf8)
    } else {
        [IO.File]::WriteAllLines($src,[string[]]$rows,$utf8)
    }
    [IO.File]::Move($src,$dst)
    if ($pair -eq 3) {
        $saved = [xml][IO.File]::ReadAllText($dst,$utf8)
        $actual = @(foreach ($tr in $saved.SelectNodes('/table/tbody/tr')) { $tr.td[0] + $tab + $tr.td[1] })
    } else {
        $actual = @([IO.File]::ReadAllLines($dst,$utf8))
    }
    if (($actual -join $lf) -cne ($rows -join $lf)) { throw 'Saved report differs from the requested view' }
    $a = @($actual); $b = @($original)
    [Array]::Sort($a); [Array]::Sort($b)
    $same = (($a -join $lf) -ceq ($b -join $lf))
    if ($same -ne $full) { throw 'Unexpected record multiset' }
    $unique = @($a | Select-Object -Unique)
    if (@($unique | Where-Object { $_ -cnotin $original }).Count) { throw 'Unknown row' }
    $expected += $n
    $exported += $actual.Count
    $retained += $unique.Count
    Get-TextHash ($original -join $lf)
}
if ($digests.Count -ne $count -or @(Get-ChildItem -LiteralPath $dir -File).Count -ne $count) {
    throw 'Incomplete report collection'
}
$receipt = [ordered]@{
    files=$count; seed=$seed; source=(Get-TextHash ($digests -join $lf))
    expected=$expected; exported=$exported; retained=$retained
}
[IO.File]::WriteAllText("$output\$Task.json",($receipt | ConvertTo-Json -Compress),$utf8)
