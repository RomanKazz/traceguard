# Windows PowerShell test worker. All input is new example text created in
# this invocation. The parent records the actual process, never the job name.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{32}$')][string]$RunId,
    [Parameter(Mandatory)][ValidateSet('ps_upper','ps_newlines','ps_reset','ps_title')][string]$Job,
    [Parameter(Mandatory)][ValidateRange(1,1000000)][int]$Seed,
    [Parameter(Mandatory)][ValidateSet(12,16,24,32)][int]$Count,
    [Parameter(Mandatory)][ValidateRange(0,60)][int]$Delay
)
$ErrorActionPreference = 'Stop'
$root = "C:\TraceGuardLab\Protected\Demo-$RunId"
$output = "C:\TraceGuardLab\Demos\$RunId"
foreach ($folder in @('C:\TraceGuardLab','C:\TraceGuardLab\Protected',$root,'C:\TraceGuardLab\Demos',$output)) {
    if ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link' }
}
$dir = Join-Path $root ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$rng = [Random]::new($Seed)
$paths = foreach ($i in 0..($Count-1)) {
    $file = Join-Path $dir ('{0:D2}.txt' -f $i)
    $text = "Example" + [Environment]::NewLine + ('example record text' + [Environment]::NewLine) * $rng.Next(24,181) + 'record-end'
    $buffer = [Text.Encoding]::UTF8.GetBytes($text)
    $stream = [IO.File]::Open($file,[IO.FileMode]::CreateNew)
    try { $stream.Write($buffer,0,$buffer.Length) } finally { $stream.Dispose() }
    $file
}
$expected = @{}
$begin = [Diagnostics.Stopwatch]::GetTimestamp()
$first = 0L
$last = 0L
foreach ($file in $paths) {
    if ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected file link' }
    $expected[$file] = switch ($Job) {
        'ps_upper'    { [IO.File]::ReadAllText($file).ToUpperInvariant() }
        'ps_newlines' { [IO.File]::ReadAllText($file).Replace([Environment]::NewLine,[string][char]10) }
        'ps_reset'    { 'New example' }
        'ps_title'    { [IO.File]::ReadAllText($file).Split([char]10)[0] }
    }
    if ($first -eq 0) { $first = [Diagnostics.Stopwatch]::GetTimestamp() }
    [IO.File]::WriteAllText($file,$expected[$file])
    [IO.File]::Move($file,"$file.md")
    $last = [Diagnostics.Stopwatch]::GetTimestamp()
    if ($Delay -and $file -ne $paths[-1]) { [Threading.Thread]::Sleep($Delay) }
}
$preserved = 0
foreach ($file in $paths) {
    $content = [IO.File]::ReadAllText("$file.md")
    if ($content -cne $expected[$file]) { throw 'Failed output validation' }
    if ($content.ToLowerInvariant().Contains('record-end')) { $preserved++ }
}
$want = if ($Job -in @('ps_upper','ps_newlines')) { $Count } else { 0 }
if ($preserved -ne $want) { throw 'Unexpected record preservation' }
$metadata = [ordered]@{
    job=$Job; count=$Count; seed=$Seed; delay=$Delay; preserved=$preserved; pid=$PID
    begin=$begin; first=$first; last=$last; frequency=[Diagnostics.Stopwatch]::Frequency
} | ConvertTo-Json -Compress
[IO.File]::WriteAllText("$output\$Job.json",$metadata)
