param([Parameter(Mandatory=$true)][string]$Id,[string]$Project=(Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$ErrorActionPreference='Stop'
if ($Id -notmatch '^\d{8}T\d{9}Z-liveai$') {throw 'Invalid recording id'}
$out="C:\TraceGuardLab\Recordings\$Id"
$checks=foreach ($mode in @('observe','respond')) {
    $meta=Get-Content -Raw "$out\$mode\response.json" | ConvertFrom-Json
    if ($meta.root -notmatch '^C:\\TraceGuardLab\\Protected\\Simulation-[0-9a-f]{32}$') {throw 'Wrong fixture root'}
    $files = @(Get-ChildItem -LiteralPath $meta.root -File)
    if ($files.Count -ne 32) {throw 'Wrong number of final files'}
    foreach ($i in 0..31) {
        $name = 'fixture-{0:D3}.txt' -f $i
        $found = @($files | Where-Object {$_.Name -ceq $name -or $_.Name -ceq ($name+'.simulated')})
        if ($found.Count -ne 1) {throw 'Missing or duplicate fixture'}
        [pscustomobject]@{mode=$mode;index=$i;name=$found[0].Name;hash=(Get-FileHash -LiteralPath $found[0].FullName).Hash.ToLowerInvariant()}
    }
}
$checks | ConvertTo-Json | Set-Content "$out\independent-hashes.json" -Encoding UTF8
Copy-Item "$out\independent-hashes.json" "$Project\recordings\$Id" -Force
