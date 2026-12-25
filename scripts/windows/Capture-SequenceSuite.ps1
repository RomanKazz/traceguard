param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), [switch]$IdentityEvidence)
$ErrorActionPreference = 'Stop'
$env:DOTNET_ROOT = 'C:\TraceGuardLab\dotnet'
$projects = @('LiveAi','SequenceWorkloads')
if ($IdentityEvidence) { $projects += 'IdentityProbe' }
foreach ($name in $projects) {
    & "$env:DOTNET_ROOT\dotnet.exe" build "$Project\collectors\TraceGuard.$name" -o "C:\TraceGuardLab\$name" --verbosity quiet
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
}
& C:\TraceGuardLab\LiveAi\TraceGuard.LiveAi.exe --self-test
if ($LASTEXITCODE -ne 0) { throw 'Scope checks failed' }
$id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-sequence'
$out = "C:\TraceGuardLab\Recordings\$id"
$shared = "$Project\recordings\$id"
New-Item -ItemType Directory -Path $out,$shared | Out-Null
$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = 'C:\TraceGuardLab\LiveAi\TraceGuard.LiveAi.exe'
$info.Arguments = '"' + $out + '" "' + "$shared\transport" + '" "C:\TraceGuardLab\Protected" 20'
$info.UseShellExecute = $false
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$monitor = New-Object Diagnostics.Process
$monitor.StartInfo = $info
if (!$monitor.Start()) { throw 'Collector did not start' }
$stdout = $monitor.StandardOutput.ReadToEndAsync()
$stderr = $monitor.StandardError.ReadToEndAsync()
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (!(Test-Path "$shared\transport\ready.json")) {
        if ($monitor.HasExited -or [DateTime]::UtcNow -gt $deadline) { throw 'Collector readiness failed' }
        Start-Sleep -Milliseconds 50
    }
    foreach ($scenario in @('atomic_save','batch_reformat')) {
        if ($IdentityEvidence) {
            & C:\TraceGuardLab\IdentityProbe\TraceGuard.IdentityProbe.exe $scenario "$out\$scenario"
        } else {
            & C:\TraceGuardLab\SequenceWorkloads\TraceGuard.SequenceWorkloads.exe $scenario "$out\$scenario"
        }
        if ($LASTEXITCODE -ne 0) { throw "Workload failed: $scenario" }
    }
} finally {
    if (!$monitor.WaitForExit(35000)) { throw 'Collector did not stop on its timer' }
    [IO.File]::WriteAllText("$out\collector.stdout.txt", $stdout.Result)
    [IO.File]::WriteAllText("$out\collector.stderr.txt", $stderr.Result)
    Get-ChildItem $out | ForEach-Object { Copy-Item $_.FullName $shared -Recurse }
    Write-Output "TRACEGUARD_OUTPUT=$id"
}
if ($monitor.ExitCode -ne 0) { throw "Collector failed: $($monitor.ExitCode)" }
