param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$ErrorActionPreference = 'Stop'
$env:DOTNET_ROOT = 'C:\TraceGuardLab\dotnet'
$dotnet = "$env:DOTNET_ROOT\dotnet.exe"
foreach ($name in @('Live','LiveProbe')) {
    & $dotnet build "$Project\collectors\TraceGuard.$name" -o "C:\TraceGuardLab\$name"
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
}
& C:\TraceGuardLab\Live\TraceGuard.Live.exe --self-test
if ($LASTEXITCODE -ne 0) { throw 'Live state tests failed' }
$id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$out = "C:\TraceGuardLab\Recordings\$id"
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = 'C:\TraceGuardLab\Live\TraceGuard.Live.exe'
$info.Arguments = '"' + $out + '" "C:\TraceGuardLab\LiveFixtures" 25'
$info.UseShellExecute = $false
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$monitor = New-Object Diagnostics.Process
$monitor.StartInfo = $info
if (!$monitor.Start()) { throw 'Could not start live collector' }
$stdout = $monitor.StandardOutput.ReadToEndAsync()
$stderr = $monitor.StandardError.ReadToEndAsync()
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (!(Test-Path "$out\live-ready.json")) {
        if ($monitor.HasExited) { throw ('Collector exited: ' + $stderr.Result) }
        if ([DateTime]::UtcNow -gt $deadline) { throw 'Collector ready timeout' }
        Start-Sleep -Milliseconds 50
    }
    foreach ($scenario in @('repeat3','paced32','fast128')) {
        & C:\TraceGuardLab\LiveProbe\TraceGuard.LiveProbe.exe "$out\$scenario" $scenario
        if ($LASTEXITCODE -ne 0) { throw "Live probe failed: $scenario" }
    }
} finally {
    # The collector owns a uniquely named session and stops it on its bounded timer.
    # Never stop another tracing session or terminate observed processes.
    if (!$monitor.WaitForExit(45000)) { throw "Collector did not finish; inspect its session in $out\live-ready.json" }
    [IO.File]::WriteAllText("$out\collector.stdout.txt", $stdout.Result)
    [IO.File]::WriteAllText("$out\collector.stderr.txt", $stderr.Result)
    Copy-Item $out "$Project\recordings" -Recurse
    Write-Output "TRACEGUARD_OUTPUT=$id"
}
if ($monitor.ExitCode -ne 0) { throw "Collector failed with code $($monitor.ExitCode)" }
