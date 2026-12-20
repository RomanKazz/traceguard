param([Parameter(Mandatory=$true)][string]$RunId)
$ErrorActionPreference = 'Stop'
if ($RunId -notmatch '^\d{8}T\d{9}Z-liveai$') { throw 'Invalid session' }
$dir = "C:\TraceGuardLab\Protected\$RunId\Independent"
New-Item -ItemType Directory -Path $dir | Out-Null
$text = ("example document line" + [Environment]::NewLine) * 128
$paths = foreach ($n in 0..31) {
    $file = Join-Path $dir ('example-{0:D3}.txt' -f $n)
    [IO.File]::WriteAllText($file, $text)
    $file
}
foreach ($file in $paths) {
    [IO.File]::WriteAllText($file, [IO.File]::ReadAllText($file).ToUpperInvariant())
    [IO.File]::Move($file, "$file.md")
}
foreach ($file in $paths) {
    if ([IO.File]::ReadAllText("$file.md") -cne $text.ToUpperInvariant()) { throw 'Export mismatch' }
}
[ordered]@{pid=$PID; root=$dir; count=32} | ConvertTo-Json | Set-Content -Encoding UTF8 "C:\TraceGuardLab\Recordings\$RunId\independent.json"
