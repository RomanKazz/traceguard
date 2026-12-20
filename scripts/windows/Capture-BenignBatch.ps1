param([string]$Project = '\\Mac\Home\TraceGuard')
$ErrorActionPreference = 'Stop'
foreach ($variant in 1..3) {
    & "$Project\scripts\windows\Capture-BenignSuite.ps1" -Project $Project -Variant $variant
}
