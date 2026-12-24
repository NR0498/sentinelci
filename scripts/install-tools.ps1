param(
    [string]$JenkinsUrl = "https://get.jenkins.io/war-stable/latest/jenkins.war",
    [string]$ExpectedSha256 = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$jenkinsDir = Join-Path $repoRoot "tools\jenkins"
$ansibleDir = Join-Path $repoRoot "tools\ansible"
$jenkinsWar = Join-Path $jenkinsDir "jenkins.war"
$jenkinsTemp = Join-Path $jenkinsDir "jenkins.war.download"

New-Item -ItemType Directory -Force -Path $jenkinsDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $jenkinsDir "home") | Out-Null
New-Item -ItemType Directory -Force -Path $ansibleDir | Out-Null

if (-not $ExpectedSha256) {
    $checksumUrl = "$JenkinsUrl.sha256"
    Write-Host "Fetching official SHA-256 checksum from $checksumUrl"
    $checksumLine = (Invoke-WebRequest -Uri $checksumUrl -UseBasicParsing).Content.Trim()
    $ExpectedSha256 = ($checksumLine -split "\s+")[0].ToLowerInvariant()
}

if ($ExpectedSha256 -notmatch "^[a-f0-9]{64}$") {
    throw "Invalid SHA-256 checksum format: '$ExpectedSha256'. Refusing unverified download."
}

Write-Host "Downloading Jenkins WAR from $JenkinsUrl"
Invoke-WebRequest -Uri $JenkinsUrl -OutFile $jenkinsTemp

$actualHash = (Get-FileHash -Path $jenkinsTemp -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
    Remove-Item -Force $jenkinsTemp -ErrorAction SilentlyContinue
    throw "SHA-256 verification FAILED for jenkins.war! Expected=$ExpectedSha256 Actual=$actualHash"
}

Move-Item -Force $jenkinsTemp $jenkinsWar
Write-Host "Verified jenkins.war SHA-256: $actualHash"

Write-Host "Building repo-local Ansible Docker runner"
docker build -t sentinelci-ansible:local $ansibleDir

Write-Host "Tool installation complete."
Write-Host "Start Jenkins with: powershell -ExecutionPolicy Bypass -File scripts\run-jenkins.ps1"
Write-Host "Run Ansible with: powershell -ExecutionPolicy Bypass -File scripts\run-ansible.ps1"
