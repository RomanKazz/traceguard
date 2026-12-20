param([Parameter(Mandatory=$true)][string]$RunId, [switch]$Fast)
$ErrorActionPreference = 'Stop'
if ($RunId -notmatch '^\d{8}T\d{9}Z-liveai$') { throw 'Incorrect trial ID' }
$dir = "C:\TraceGuardLab\Recordings\$RunId"
if (Test-Path "HKCU:\Software\TraceGuardLab_$RunId") { throw 'Registry marker still present' }
if ($Fast) {
    $result = foreach ($count in @(32,128)) {
        foreach ($mode in @('observe','respond')) {
            $record = Get-Content -Raw -LiteralPath "$dir\$mode-$count\response.json" | ConvertFrom-Json
            if ($record.mode -ne $mode -or $record.root -notmatch '^C:\\TraceGuardLab\\Protected\\Simulation-[0-9a-f]{32}$' -or
                $record.evidence.Count -ne $count) { throw 'Wrong cooperative fixture' }
            if ((Get-Item -LiteralPath $record.root).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked directory' }
            if (@(Get-ChildItem -LiteralPath $record.root -Force).Count -ne $count) { throw 'Unexpected file set' }
            for ($n = 0; $n -lt $count; $n++) {
                $path = Join-Path $record.root ('fixture-{0:D3}.txt' -f $n)
                $original = Test-Path -LiteralPath $path -PathType Leaf
                if ($original -eq (Test-Path -LiteralPath "$path.simulated" -PathType Leaf)) { throw 'Ambiguous fixture' }
                if (!$original) { $path += '.simulated' }
                if ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked file' }
                $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
                [ordered]@{mode="$mode-$count";index=$n;original=$original;sha256=$hash}
            }
        }
    }
    ConvertTo-Json -InputObject @($result) -Compress
    return
}
$lastMode = if (Test-Path -LiteralPath "$dir\Q.json") { 'Q' } elseif (Test-Path -LiteralPath "$dir\E.json") { 'E' } else { 'S' }
$result = foreach ($mode in @('O','F',$lastMode)) {
    $record = Get-Content -Raw -LiteralPath "$dir\$mode.json" | ConvertFrom-Json
    if ($record.root -notmatch '^C:\\TraceGuardLab\\Protected\\Simulation-[0-9a-f]{32}$') { throw 'Invalid root' }
    foreach ($n in 0..31) {
        $path = Join-Path $record.root ('fixture-{0:D3}.txt' -f $n)
        $original = Test-Path -LiteralPath $path -PathType Leaf
        if ($original -eq (Test-Path -LiteralPath "$path.simulated" -PathType Leaf)) { throw 'Invalid pair' }
        if (!$original) { $path += '.simulated' }
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $expected = $record.hashes[$n]
        if ($expected.index -ne $n -or $expected.original -ne $original -or $expected.sha256 -ne $hash) { throw 'Evidence mismatch' }
        [ordered]@{mode=$mode; index=$n; original=$original; sha256=$hash}
    }
}
ConvertTo-Json -InputObject @($result) -Compress
