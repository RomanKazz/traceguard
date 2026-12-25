param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$ErrorActionPreference = 'Stop'
$id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-protected-write'
$out = "C:\TraceGuardLab\Recordings\$id"
New-Item -ItemType Directory $out | Out-Null
$path = Join-Path $out 'fixture.txt'
[IO.File]::WriteAllText($path,'saved document')
$hash = (Get-FileHash $path).Hash
$original = (Get-Acl $path).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
[IO.File]::WriteAllText("$out\original-dacl.sddl",$original)
$results = @()
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
try {
    $acl = Get-Acl $path
    $rights = [Security.AccessControl.FileSystemRights]'WriteData, AppendData'
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,$rights,'Deny'))
    Set-Acl $path $acl
    foreach ($op in @('overwrite','append')) {
        $code = 0
        try {
            if ($op -eq 'append') { [IO.File]::AppendAllText($path,'revision') }
            else { [IO.File]::WriteAllText($path,'edited document') }
        } catch {
            $code = $_.Exception.GetBaseException().HResult -band 65535
        }
        $results += [pscustomobject]@{operation=$op;win32_code=$code;sha256_after=(Get-FileHash $path).Hash}
    }
} finally {
    $acl = Get-Acl $path
    $acl.SetSecurityDescriptorSddlForm($original,[Security.AccessControl.AccessControlSections]::Access)
    Set-Acl $path $acl
}
$restored = (Get-Acl $path).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access) -ceq $original
[IO.File]::AppendAllText($path,' revision')
$writable = [IO.File]::ReadAllText($path) -ceq 'saved document revision'
$passed = $restored -and $writable -and @($results | Where-Object { $_.win32_code -ne 5 -or $_.sha256_after -ne $hash }).Count -eq 0
[ordered]@{mode='preconfigured_file_dacl';model_invoked=$false;original_sha256=$hash;attempts=$results;
    original_dacl_restored=$restored;post_restore_write_verified=$writable;passed=$passed} |
    ConvertTo-Json -Depth 5 | Set-Content "$out\write-control.json" -Encoding UTF8
Copy-Item $out "$Project\recordings" -Recurse
Write-Output "TRACEGUARD_OUTPUT=$id"
if (!$passed) {throw 'Protected write experiment failed'}
