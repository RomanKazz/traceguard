param([string]$Out, [string]$Root, [ValidateSet('Prepare','Run')][string]$Phase,
    [ValidateRange(1,256)][int]$FileCount=64, [ValidateRange(1024,1048576)][int]$FileBytes=262144,
    [ValidateRange(1,2147483647)][int]$Seed=20261127, [switch]$AdditionalUtilities)
$ErrorActionPreference = 'Stop'
$source = "$Root\source"
$copy = "$Root\copy"
$extract = "$Root\extract"
$archive = "$Root\documents.tar"
if ($Phase -eq 'Prepare') {
    if (Test-Path $Root) { throw 'Fixture root must be fresh' }
    New-Item -ItemType Directory -Path $source,$copy,$extract | Out-Null
    $random = New-Object Random $Seed
    foreach ($i in 0..($FileCount - 1)) {
        $data = New-Object byte[] $FileBytes
        $random.NextBytes($data)
        [IO.File]::WriteAllBytes((Join-Path $source ('sample-{0:D2}.bin' -f $i)), $data)
    }
    if ($AdditionalUtilities) {
        $lines = [string[]]@(1..($FileCount * 20) | ForEach-Object { $random.Next(100000,999999).ToString() })
        [IO.File]::WriteAllLines("$Root\input.txt", $lines, [Text.Encoding]::ASCII)
        [Array]::Sort($lines, [StringComparer]::Ordinal)
        [IO.File]::WriteAllLines("$Out\expected-sort.txt", $lines, [Text.Encoding]::ASCII)
    }
    return
}
$runs = [Collections.Generic.List[object]]::new()
function Run-Tool([string]$Scenario, [string]$Exe, [string[]]$Arguments, [string[]]$ExpectedPaths) {
    $hash = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLowerInvariant()
    $before = [Diagnostics.Stopwatch]::GetTimestamp()
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = ($Arguments | ForEach-Object {
        if (!$AdditionalUtilities -or $_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }) -join ' '
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $info
    if (!$process.Start()) { throw "Could not start: $Scenario" }
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if (!$process.WaitForExit(30000)) { throw "Timed out: $Scenario" }
    [IO.File]::WriteAllText("$out\$Scenario.stdout.txt", $stdout.Result)
    [IO.File]::WriteAllText("$out\$Scenario.stderr.txt", $stderr.Result)
    $after = [Diagnostics.Stopwatch]::GetTimestamp()
    $code = $process.ExitCode
    $runs.Add([ordered]@{scenario=$Scenario;pid=$process.Id;image_path=$Exe;image_sha256_at_run=$hash;
        version=(Get-Item $Exe).VersionInfo.FileVersion;arguments=$Arguments;exit_code=$code;
        qpc_before=$before;qpc_after=$after;expected_paths=$ExpectedPaths})
    if (($Scenario -eq 'robocopy_copy' -and ($code -lt 0 -or $code -ge 8)) -or ($Scenario -ne 'robocopy_copy' -and $code -ne 0)) { throw "Tool failed: $Scenario ($code)" }
}
    $names = @(Get-ChildItem $source -File | Select-Object -ExpandProperty Name)
if ($AdditionalUtilities) {
    $copyPaths = @($names | ForEach-Object { Join-Path $copy $_ })
    Run-Tool 'xcopy' "$env:SystemRoot\System32\xcopy.exe" @("$source\*",$copy,'/I','/Y','/Q') $copyPaths
    Run-Tool 'sort' "$env:SystemRoot\System32\sort.exe" @("$Root\input.txt",'/O',"$Root\sorted.txt") @("$Root\sorted.txt")
    $member = Join-Path $source $names[0]
    Run-Tool 'makecab' "$env:SystemRoot\System32\makecab.exe" @($member,"$Root\sample.cab") @("$Root\sample.cab")
    Run-Tool 'expand' "$env:SystemRoot\System32\expand.exe" @("$Root\sample.cab","$Root\restored.bin") @("$Root\restored.bin")
    $pairs = @(
        foreach ($name in $names) { @{scenario='xcopy';source=(Join-Path $source $name);target=(Join-Path $copy $name)} }
        @{scenario='sort';source="$Out\expected-sort.txt";target="$Root\sorted.txt"}
        @{scenario='expand';source=$member;target="$Root\restored.bin"}
    )
    $checks = foreach ($pair in $pairs) {
        $pair.source_sha256 = (Get-FileHash $pair.source).Hash
        $pair.target_sha256 = (Get-FileHash $pair.target).Hash
        $pair.equal = $pair.source_sha256 -eq $pair.target_sha256
        $pair
    }
    [ordered]@{schema_version=1;source='windows_native_utilities';label='benign';test_directory=$Root;
        suite='additional_utilities';qpc_frequency=[Diagnostics.Stopwatch]::Frequency;runs=@($runs.ToArray());
        file_count=$FileCount;file_bytes=$FileBytes;fixture_seed=$Seed;usage='held_out_live_audit_no_training'} |
        ConvertTo-Json -Depth 8 | Set-Content "$Out\native-metadata.json" -Encoding UTF8
    $checks | ConvertTo-Json -Depth 5 | Set-Content "$Out\native-verification.json" -Encoding UTF8
    if (@($checks | Where-Object {!$_.equal}).Count -or (Get-ChildItem $copy -File).Count -ne $FileCount) {
        throw 'Unexpected fixture contents'
    }
    return
}
    Run-Tool 'robocopy_copy' "$env:SystemRoot\System32\robocopy.exe" @($source,$copy,'/E','/R:0','/W:0','/COPY:DAT','/NP') @($names | ForEach-Object { Join-Path $copy $_ })
    Run-Tool 'tar_create' "$env:SystemRoot\System32\tar.exe" @('-cf',$archive,'-C',$source,'.') @($archive)
    Run-Tool 'tar_extract' "$env:SystemRoot\System32\tar.exe" @('-xf',$archive,'-C',$extract) @($names | ForEach-Object { Join-Path $extract $_ })

[ordered]@{schema_version=1;source='windows_native_utilities';label='benign';test_directory=$root;
    qpc_frequency=[Diagnostics.Stopwatch]::Frequency;runs=@($runs.ToArray());file_count=$FileCount;file_bytes=$FileBytes;
    fixture_seed=$Seed;usage='held_out_live_audit_no_training'} | ConvertTo-Json -Depth 8 | Set-Content "$out\native-metadata.json" -Encoding UTF8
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
if ((Get-ChildItem $copy -File).Count -ne $FileCount -or (Get-ChildItem $extract -File).Count -ne $FileCount) { throw 'Unexpected output count' }
