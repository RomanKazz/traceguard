param([string]$RecordingId = '20261108T204040195Z')
$ErrorActionPreference = 'Stop'
$project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$dotnet = 'C:\TraceGuardLab\dotnet\dotnet.exe'
& $dotnet build "$project\collectors\TraceGuard.Etl" -o C:\TraceGuardLab\decoder
if ($LASTEXITCODE -ne 0) { throw 'build failed' }
$out = "C:\TraceGuardLab\Recordings\$RecordingId"
& $dotnet C:\TraceGuardLab\decoder\TraceGuard.Etl.dll "$out\fileio.etl" "$out\decoded.jsonl"
if ($LASTEXITCODE -ne 0) { throw 'decode failed' }
Copy-Item "$out\decoded.jsonl" "$project\recordings\$RecordingId\decoded.jsonl" -Force
