param([Parameter(Mandatory=$true)][string]$RecordingDirectory)
$ErrorActionPreference = 'Stop'
$metadata = Get-Content "$RecordingDirectory\backup\metadata.json" -Raw | ConvertFrom-Json
$count = if ($null -ne $metadata.copy_count) { [int]$metadata.copy_count } else { 12 }
$results = foreach ($i in 0..($count-1)) {
    $source = Join-Path $metadata.test_directory ('document-{0:D2}.txt' -f $i)
    $target = Join-Path $metadata.test_directory ('backup-{0:D2}.txt' -f $i)
    $sourceHash = (Get-FileHash $source -Algorithm SHA256).Hash
    $targetHash = (Get-FileHash $target -Algorithm SHA256).Hash
    [pscustomobject]@{source=$source; target=$target; source_sha256=$sourceHash; target_sha256=$targetHash; equal=($sourceHash -eq $targetHash)}
}
$results | ConvertTo-Json | Set-Content "$RecordingDirectory\copy-verification.json" -Encoding UTF8
if ($results.Where({!$_.equal}).Count -gt 0) { throw 'Copy contents differ' }
