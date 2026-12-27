param(
    [ValidateSet("all", "claude", "codex", "antigravity", "cursor", "windsurf", "gemini", "opencode")]
    [string]$Agent = "all",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$SkillSrc = Join-Path $RepoRoot "skills\machdive"

if (-not (Test-Path $SkillSrc)) {
    throw "Skill source not found at $SkillSrc"
}

$Targets = @{
    "claude"      = Join-Path $env:USERPROFILE ".claude\skills\machdive"
    "codex"       = Join-Path $env:USERPROFILE ".codex\skills\machdive"
    "antigravity" = Join-Path $env:USERPROFILE ".gemini\config\skills\machdive"
    "cursor"      = Join-Path $env:USERPROFILE ".cursor\skills\machdive"
    "windsurf"    = Join-Path $env:USERPROFILE ".codeium\windsurf\skills\machdive"
    "gemini"      = Join-Path $env:USERPROFILE ".gemini\skills\machdive"
    "opencode"    = Join-Path $env:USERPROFILE ".config\opencode\skills\machdive"
}

$Selected = if ($Agent -eq "all") { $Targets.Keys } else { @($Agent) }

foreach ($Key in $Selected) {
    $Dst = $Targets[$Key]
    if ($DryRun) {
        Write-Host "[DryRun] Would install skill for '$Key' -> $Dst"
    } else {
        $Parent = Split-Path -Parent $Dst
        New-Item -ItemType Directory -Force -Path $Parent | Out-Null
        if (Test-Path $Dst) {
            Remove-Item -Recurse -Force $Dst
        }
        Copy-Item -Recurse -Force $SkillSrc $Dst
        Write-Host "Installed MachDive skill for '$Key' -> $Dst"
    }
}

$BinCandidates = @(
    (Join-Path $RepoRoot "target\x86_64-pc-windows-gnullvm\release\machdive.exe"),
    (Join-Path $RepoRoot "target\release\machdive.exe")
)
$FoundBin = $BinCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
$BinDstDir = Join-Path $env:USERPROFILE ".machdive\bin"

if ($FoundBin) {
    if ($DryRun) {
        Write-Host "[DryRun] Would install native binary $FoundBin -> $BinDstDir\machdive.exe"
    } else {
        New-Item -ItemType Directory -Force -Path $BinDstDir | Out-Null
        Copy-Item -Force $FoundBin (Join-Path $BinDstDir "machdive.exe")
        Write-Host "Installed native binary -> $BinDstDir\machdive.exe"
    }
} else {
    Write-Host "Note: Native binary not found locally; download the GitHub Release binary (Python fallback_daemon.py is non-production only)."
}

Write-Host "MachDive installation complete."
