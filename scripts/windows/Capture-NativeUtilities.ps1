param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$ErrorActionPreference = 'Stop'
$dotnet = 'C:\TraceGuardLab\dotnet\dotnet.exe'
& $dotnet build "$Project\collectors\TraceGuard.Etl" -o C:\TraceGuardLab\Etl
if ($LASTEXITCODE -ne 0) { throw 'Decoder build failed' }
$id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$out = "C:\TraceGuardLab\Recordings\$id"
$root = "C:\TraceGuardLab\Protected\$id"
$source = "$root\source"
$copy = "$root\copy"
$extract = "$root\extract"
$archive = "$root\documents.tar"
New-Item -ItemType Directory -Path $out,$source,$copy,$extract | Out-Null
$random = New-Object Random 2026
foreach ($i in 0..11) {
    $data = New-Object byte[] (256 * [Math]::Pow(2,($i % 5)))
    $random.NextBytes($data)
    [IO.File]::WriteAllBytes((Join-Path $source ('sample-{0:D2}.bin' -f $i)), $data)
}
$runs = [Collections.Generic.List[object]]::new()
function Run-Tool([string]$Scenario, [string]$Exe, [string[]]$Arguments, [string[]]$ExpectedPaths) {
    $hash = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLowerInvariant()
    $before = [Diagnostics.Stopwatch]::GetTimestamp()
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $info
    if (!$process.Start()) { throw "Could not start: $Scenario" }
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if (!$process.WaitForExit(30000)) { $process.Kill(); $process.WaitForExit(); throw "Timed out: $Scenario" }
    [IO.File]::WriteAllText("$out\$Scenario.stdout.txt", $stdout.Result)
    [IO.File]::WriteAllText("$out\$Scenario.stderr.txt", $stderr.Result)
    $after = [Diagnostics.Stopwatch]::GetTimestamp()
    $code = $process.ExitCode
    $runs.Add([ordered]@{scenario=$Scenario;pid=$process.Id;image_path=$Exe;image_sha256_at_run=$hash;
        version=(Get-Item $Exe).VersionInfo.FileVersion;arguments=$Arguments;exit_code=$code;
        qpc_before=$before;qpc_after=$after;expected_paths=$ExpectedPaths})
    if (($Scenario -eq 'robocopy_copy' -and ($code -lt 0 -or $code -ge 8)) -or ($Scenario -ne 'robocopy_copy' -and $code -ne 0)) { throw "Tool failed: $Scenario ($code)" }
}
& wpr.exe -start FileIO
if ($LASTEXITCODE -ne 0) { throw 'WPR start failed' }
try {
    $names = @(Get-ChildItem $source -File | Select-Object -ExpandProperty Name)
    Run-Tool 'robocopy_copy' "$env:SystemRoot\System32\robocopy.exe" @($source,$copy,'/E','/R:0','/W:0','/COPY:DAT','/NP') @($names | ForEach-Object { Join-Path $copy $_ })
    Run-Tool 'tar_create' "$env:SystemRoot\System32\tar.exe" @('-cf',$archive,'-C',$source,'.') @($archive)
    Run-Tool 'tar_extract' "$env:SystemRoot\System32\tar.exe" @('-xf',$archive,'-C',$extract) @($names | ForEach-Object { Join-Path $extract $_ })
} finally {
    & wpr.exe -stop "$out\fileio.etl" -skipPdbGen
    if ($LASTEXITCODE -ne 0) { throw 'WPR stop failed' }
    [ordered]@{schema_version=1;source='windows_native_utilities';label='benign';test_directory=$root;
        qpc_frequency=[Diagnostics.Stopwatch]::Frequency;runs=@($runs.ToArray())} | ConvertTo-Json -Depth 8 | Set-Content "$out\native-metadata.json" -Encoding UTF8
}
$verification = foreach ($file in Get-ChildItem $source -File) {
    $hash = (Get-FileHash $file.FullName -Algorithm SHA256).Hash
    foreach ($entry in @(@{scenario='robocopy_copy';directory=$copy},@{scenario='tar_extract';directory=$extract})) {
        $target = Join-Path $entry.directory $file.Name
        $targetHash = (Get-FileHash $target -Algorithm SHA256).Hash
        [pscustomobject]@{scenario=$entry.scenario;source=$file.FullName;target=$target;source_sha256=$hash;target_sha256=$targetHash;equal=($hash -eq $targetHash)}
    }
}
$verification | ConvertTo-Json -Depth 5 | Set-Content "$out\native-verification.json" -Encoding UTF8
if (@($verification | Where-Object {!$_.equal}).Count -gt 0) { throw 'File contents differ' }
if ((Get-ChildItem $copy -File).Count -ne 12 -or (Get-ChildItem $extract -File).Count -ne 12) { throw 'Unexpected output count' }
& $dotnet C:\TraceGuardLab\Etl\TraceGuard.Etl.dll "$out\fileio.etl" "$out\decoded.jsonl" | Tee-Object "$out\decoder-summary.json"
if ($LASTEXITCODE -ne 0) { throw 'Decode failed' }
Copy-Item $out "$Project\recordings" -Recurse
Write-Output "TRACEGUARD_OUTPUT=$id"
