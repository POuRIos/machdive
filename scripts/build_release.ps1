param(
    [string]$Version = "3.2.7",
    [switch]$SkipPerfGate
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RepoRoot "dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$BenchJsonSrc = Join-Path $RepoRoot "benchmarks\results\v$Version-release-gate-benchmark.json"
if (-not (Test-Path $BenchJsonSrc)) {
    throw "Release-gate benchmark evidence missing: $BenchJsonSrc"
}

$PerfGateObj = $null
if (-not $SkipPerfGate) {
    $VerifyScript = Join-Path $RepoRoot "scripts\verify_perf_gate.py"
    $GateOut = python $VerifyScript --version $Version
    if ($LASTEXITCODE -ne 0) {
        Write-Host $GateOut
        throw "Mechanical performance release gate FAILED for v$Version."
    }
    $GateParsed = $GateOut | ConvertFrom-Json
    $BenchHash = (Get-FileHash -Path $BenchJsonSrc -Algorithm SHA256).Hash.ToLower()
    $PerfGateObj = [ordered]@{
        passed = [bool]$GateParsed.passed
        baseline_version = $GateParsed.baseline_version
        code_tree_sha256 = $GateParsed.code_tree_sha256
        code_tree_file_count = $GateParsed.code_tree_file_count
        benchmark_json = "v$Version-release-gate-benchmark.json"
        benchmark_json_sha256 = $BenchHash
        required_checks_passed = $GateParsed.required_checks_passed
        required_checks_total = $GateParsed.required_checks_total
    }
}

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

$BenchOut = Join-Path $DistDir "v$Version-release-gate-benchmark.json"
Copy-Item -Force $BenchJsonSrc $BenchOut

$SumPath = Join-Path $DistDir "SHA256SUMS.txt"
$Lines = @()
$Artifacts = @()
foreach ($File in @($BinOut, $SkillZip, $BenchOut)) {
    $Hash = (Get-FileHash -Path $File -Algorithm SHA256).Hash.ToLower()
    $Name = Split-Path -Leaf $File
    $Size = (Get-Item -Path $File).Length
    $Lines += "$Hash  $Name"
    $Artifacts += [ordered]@{
        name = $Name
        sha256 = $Hash
        size_bytes = $Size
    }
}
$Lines | Set-Content -Path $SumPath -Encoding ASCII

$CommitSha = (git -C $RepoRoot rev-parse HEAD 2>$null)
if (-not $CommitSha) { $CommitSha = "unknown" }
$RustcVersion = (rustc --version 2>$null)
if (-not $RustcVersion) { $RustcVersion = "unknown" }

$ProvenancePath = Join-Path $DistDir "PROVENANCE.json"
$Provenance = [ordered]@{
    project = "machdive"
    version = $Version
    commit_sha = $CommitSha.Trim()
    rustc_version = $RustcVersion.Trim()
    target = "windows-x86_64"
    built_at_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    perf_gate = $PerfGateObj
    artifacts = $Artifacts
}
$ProvJson = $Provenance | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($ProvenancePath, $ProvJson, [System.Text.UTF8Encoding]::new($false))

Write-Host "Packaged MachDive v$Version release artifacts in ${DistDir}:"
Get-Content $SumPath
Write-Host "Generated PROVENANCE.json:"
Get-Content $ProvenancePath
