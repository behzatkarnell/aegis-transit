<#
.SYNOPSIS
    AegisTransit Windows Installer
.DESCRIPTION
    Downloads the matching AegisTransit release archive and SHA256SUMS.txt from GitHub Releases,
    verifies the SHA-256 checksum, installs aegis.exe into $env:LOCALAPPDATA\AegisTransit\bin,
    and ensures the install directory is present in the User PATH.
.PARAMETER Version
    Optional release tag (e.g. v0.1.0). Also respects $env:AEGIS_VERSION. Defaults to latest.
.PARAMETER InstallDir
    Optional target directory. Also respects $env:AEGIS_INSTALL_DIR.
    Defaults to $env:LOCALAPPDATA\AegisTransit\bin.
#>

[CmdletBinding()]
param(
    [string]$Version = $env:AEGIS_VERSION,
    [string]$InstallDir = $env:AEGIS_INSTALL_DIR
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "behzatkarnell/aegis-transit"
$Target = "x86_64-pc-windows-msvc"
$BinaryName = "aegis.exe"

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "AegisTransit\bin"
}

$headers = @{
    "User-Agent" = "AegisTransit-Installer/1.0"
    "Accept"     = "application/vnd.github+json"
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    $releaseApiUrl = "https://api.github.com/repos/$Repo/releases/latest"
} else {
    $tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $releaseApiUrl = "https://api.github.com/repos/$Repo/releases/tags/$tag"
}

Write-Host "Querying release metadata from $releaseApiUrl ..." -ForegroundColor Cyan
$release = Invoke-RestMethod -Uri $releaseApiUrl -Headers $headers
$releaseTag = $release.tag_name
if ([string]::IsNullOrWhiteSpace($releaseTag)) {
    throw "Could not resolve release tag from GitHub Releases API response."
}

$zipAsset = $release.assets | Where-Object { $_.name -like "aegis-*-$Target.zip" } | Select-Object -First 1
if (-not $zipAsset) {
    $expectedAssetName = "aegis-$releaseTag-$Target.zip"
    throw "Release '$releaseTag' does not contain expected Windows asset '$expectedAssetName'."
}

$sumsAsset = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1
if (-not $sumsAsset) {
    throw "Release '$releaseTag' does not contain SHA256SUMS.txt."
}

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aegis-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

try {
    $sumsPath = Join-Path $tempDir "SHA256SUMS.txt"
    $zipPath = Join-Path $tempDir $zipAsset.name
    $extractDir = Join-Path $tempDir "extract"

    Write-Host "Downloading SHA256SUMS.txt ..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $sumsAsset.browser_download_url -Headers $headers -OutFile $sumsPath -UseBasicParsing

    Write-Host "Downloading $($zipAsset.name) ..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $zipAsset.browser_download_url -Headers $headers -OutFile $zipPath -UseBasicParsing

    $sumLine = Get-Content -Path $sumsPath | Where-Object {
        $parts = ($_ -split '\s+', 2)
        $parts.Count -eq 2 -and $parts[1].Trim() -eq $zipAsset.name
    } | Select-Object -First 1

    if (-not $sumLine) {
        throw "No SHA-256 entry found for '$($zipAsset.name)' in SHA256SUMS.txt."
    }

    $expectedHash = ($sumLine -split '\s+', 2)[0].Trim().ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 verification failed for $($zipAsset.name) (expected $expectedHash, got $actualHash)."
    }
    Write-Host "Verified SHA-256: $actualHash" -ForegroundColor Green

    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $exeFile = Get-ChildItem -Path $extractDir -Filter $BinaryName -Recurse -File | Select-Object -First 1
    if (-not $exeFile) {
        throw "Binary '$BinaryName' not found inside $($zipAsset.name)."
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $destExe = Join-Path $InstallDir $BinaryName
    Copy-Item -Path $exeFile.FullName -Destination $destExe -Force

    # Add InstallDir to User PATH cleanly if not already present
    $normalizedTarget = $InstallDir.TrimEnd('\')
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $existingEntries = @()
    if (-not [string]::IsNullOrWhiteSpace($userPath)) {
        $existingEntries = $userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }

    $alreadyPresent = $existingEntries | Where-Object { $_.TrimEnd('\').Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase) }
    if (-not $alreadyPresent) {
        $newUserPath = if ($existingEntries.Count -gt 0) {
            ($existingEntries -join ';') + ";$normalizedTarget"
        } else {
            $normalizedTarget
        }
        [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
        $env:Path = "$env:Path;$normalizedTarget"
        Write-Host "Added '$normalizedTarget' to User PATH." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "Installed AegisTransit CLI to: $destExe" -ForegroundColor Green
    & $destExe --version

    Write-Host ""
    Write-Host "Quickstart:" -ForegroundColor Cyan
    Write-Host "  aegis keygen --out alice.secret.json"
    Write-Host "  aegis demo-chaos"
    Write-Host "  aegis dashboard --listen 127.0.0.1:7070"
}
finally {
    if (Test-Path $tempDir) {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
