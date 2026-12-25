param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$ErrorActionPreference = 'Stop'
$env:DOTNET_ROOT = 'C:\TraceGuardLab\dotnet'
foreach ($name in @('LiveAi','Simulation','Benchmark')) {
    & "$env:DOTNET_ROOT\dotnet.exe" build "$Project\collectors\TraceGuard.$name" -o "C:\TraceGuardLab\$name" --verbosity quiet
    if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }
}
$id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-overhead'
$out = "C:\TraceGuardLab\Recordings\$id"
$shared = "$Project\recordings\$id"
New-Item -ItemType Directory -Path $out,$shared | Out-Null
try {
    & C:\TraceGuardLab\Benchmark\TraceGuard.Benchmark.exe $out $shared 'C:\TraceGuardLab\Simulation\TraceGuard.Simulation.exe' 'C:\TraceGuardLab\LiveAi\TraceGuard.LiveAi.exe'
    if ($LASTEXITCODE -ne 0) { throw 'Benchmark failed' }
} finally {
    Get-ChildItem $out | ForEach-Object { Copy-Item $_.FullName $shared -Recurse -Force }
    Write-Output "TRACEGUARD_OUTPUT=$id"
}
