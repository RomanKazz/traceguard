param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$ErrorActionPreference = 'Stop'
$env:DOTNET_ROOT = 'C:\TraceGuardLab\dotnet'
& "$env:DOTNET_ROOT\dotnet.exe" build "$Project\collectors\TraceGuard.IdentityProbe" -o 'C:\TraceGuardLab\IdentityProbe' --verbosity quiet
if ($LASTEXITCODE -ne 0) { throw 'IdentityProbe build failed' }
$id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-identity-failures'
$out = "C:\TraceGuardLab\Recordings\$id"
& C:\TraceGuardLab\IdentityProbe\TraceGuard.IdentityProbe.exe --adversarial $out
$result = $LASTEXITCODE
Copy-Item $out "$Project\recordings" -Recurse
Write-Output "TRACEGUARD_OUTPUT=$id"
if ($result -ne 0) { throw "Identity failure checks failed: $result" }
