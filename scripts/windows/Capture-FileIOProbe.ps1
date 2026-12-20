# Run in an elevated Windows PowerShell. Uses only disposable files in a new directory.
[CmdletBinding()]
param([string]$OutputRoot = 'C:\TraceGuardLab\Recordings')
$ErrorActionPreference = 'Stop'
$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$work = Join-Path 'C:\TraceGuardLab\Protected' $runId
$out = Join-Path $OutputRoot $runId
New-Item -ItemType Directory -Path $work, $out -Force | Out-Null
$actions = [System.Collections.Generic.List[object]]::new()
$proc = Get-Process -Id $PID
$meta = [ordered]@{
    run_id = $runId; os = [Environment]::OSVersion.VersionString
    architecture = $env:PROCESSOR_ARCHITECTURE; pid = $PID
    process_start_utc = $proc.StartTime.ToUniversalTime().ToString('o')
    image_path = $proc.Path; image_sha256 = (Get-FileHash $proc.Path -Algorithm SHA256).Hash.ToLower()
    test_directory = $work; profile = 'FileIO'; label = 'benign_controlled_probe'
    started_utc = [DateTime]::UtcNow.ToString('o')
}
$started = $false
try {
    & wpr.exe -start FileIO
    if ($LASTEXITCODE -ne 0) { throw 'WPR start failed. Existing recordings are not cancelled.' }
    $started = $true
    foreach ($i in 1..12) {
        $path = Join-Path $work ('probe-{0:D2}.txt' -f $i)
        $before = [DateTime]::UtcNow.ToString('o')
        [IO.File]::WriteAllText($path, "TraceGuard disposable probe $i")
        $actions.Add([ordered]@{action='create_and_write'; path=$path; before_utc=$before; after_utc=[DateTime]::UtcNow.ToString('o')})
    }
    $old = Join-Path $work 'probe-01.txt'
    $new = Join-Path $work 'renamed-01.txt'
    $before = [DateTime]::UtcNow.ToString('o')
    [IO.File]::Move($old, $new)
    $actions.Add([ordered]@{action='rename'; path=$old; target_path=$new; before_utc=$before; after_utc=[DateTime]::UtcNow.ToString('o')})
    $path = Join-Path $work 'probe-02.txt'
    $before = [DateTime]::UtcNow.ToString('o')
    [IO.File]::Delete($path)
    $actions.Add([ordered]@{action='delete'; path=$path; before_utc=$before; after_utc=[DateTime]::UtcNow.ToString('o')})
} finally {
    if ($started) {
        & wpr.exe -stop (Join-Path $out 'fileio.etl') -skipPdbGen
        if ($LASTEXITCODE -ne 0) { throw "WPR stop failed; inspect wpr -status. Output directory: $out" }
    }
    $meta.finished_utc = [DateTime]::UtcNow.ToString('o')
    $meta | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $out 'metadata.json') -Encoding UTF8
    $actions | ForEach-Object { $_ | ConvertTo-Json -Compress } | Set-Content (Join-Path $out 'workload.jsonl') -Encoding UTF8
}
& tracerpt.exe (Join-Path $out 'fileio.etl') -o (Join-Path $out 'events.xml') -of XML -summary (Join-Path $out 'summary.txt') -y
if ($LASTEXITCODE -ne 0) { throw 'tracerpt conversion failed' }
Write-Output "TRACEGUARD_OUTPUT=$out"
