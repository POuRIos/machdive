param(
    [string]$Version = "3.0.0"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RepoRoot "dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$BinCandidates = @(
    (Join-Path $RepoRoot "target\x86_64-pc-windows-gnullvm\release\machdive.exe"),
    (Join-Path $RepoRoot "target\release\machdive.exe")
)
$BinSrc = $BinCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $BinSrc) {
    throw "Release binary not found. Run cargo build --release -p machdive-engine first."
}

$BinOut = Join-Path $DistDir "machdive-v$Version-windows-x86_64.exe"
Copy-Item -Force $BinSrc $BinOut

$SkillZip = Join-Path $DistDir "machdive-skill-v$Version.zip"
if (Test-Path $SkillZip) {
    Remove-Item -Force $SkillZip
}
Compress-Archive -Path (Join-Path $RepoRoot "skills\machdive\*") -DestinationPath $SkillZip -Force

$SumPath = Join-Path $DistDir "SHA256SUMS.txt"
$Lines = @()
foreach ($File in @($BinOut, $SkillZip)) {
    $Hash = (Get-FileHash -Path $File -Algorithm SHA256).Hash.ToLower()
    $Name = Split-Path -Leaf $File
    $Lines += "$Hash  $Name"
}
$Lines | Set-Content -Path $SumPath -Encoding ASCII

Write-Host "Packaged MachDive v$Version release artifacts in ${DistDir}:"
Get-Content $SumPath
