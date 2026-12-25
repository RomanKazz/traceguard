param([string]$Project = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
$ErrorActionPreference = 'Stop'
foreach ($variant in 1..3) {
    & "$Project\scripts\windows\Capture-BenignSuite.ps1" -Project $Project -Variant $variant
}
