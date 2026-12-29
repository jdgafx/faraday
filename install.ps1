# Faraday one-command Windows installer — https://github.com/jdgafx/faraday
# Usage:
#   irm https://raw.githubusercontent.com/jdgafx/faraday/main/install.ps1 | iex
param(
    [string]$Repo = "jdgafx/faraday",
    [string]$Version = "latest",
    [string]$InstallDir = "$env:USERPROFILE\.local\bin",
    [switch]$SkipWslBootstrap,
    [switch]$SkipDoctor
)

$ErrorActionPreference = "Stop"

function Write-Log($Msg) { Write-Host "[faraday] $Msg" }

if ($Repo -notmatch '\A[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*\z') {
    throw "Invalid -Repo '$Repo' (expected owner/repo)"
}
if ($Version -ne "latest" -and $Version -notmatch '\A[A-Za-z0-9][A-Za-z0-9._-]*\z') {
    throw "Invalid -Version '$Version' (allowed: latest or [A-Za-z0-9][A-Za-z0-9._-]*)"
}

if ($Version -eq "latest") {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "faraday-installer" }
    $Version = $release.tag_name
}

if (-not $Version -or $Version -notmatch '\A[A-Za-z0-9][A-Za-z0-9._-]*\z') {
    throw "Unable to resolve valid Faraday release tag from https://github.com/$Repo/releases"
}

$target = "x86_64-pc-windows-msvc"
$archive = "faraday-$Version-$target.zip"
$baseUrl = "https://github.com/$Repo/releases/download/$Version"
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("faraday-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $zipPath = Join-Path $tmpDir $archive
    $sumsPath = Join-Path $tmpDir "SHA256SUMS.txt"

    Write-Log "Downloading Faraday $Version ($target)..."
    Invoke-WebRequest -Uri "$baseUrl/$archive" -OutFile $zipPath
    Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath

    $expected = (Get-Content $sumsPath | Where-Object { $_ -match "\s+\*?$([regex]::Escape($archive))$" } | Select-Object -First 1) -split '\s+' | Select-Object -First 1
    if (-not $expected) { throw "Checksum for $archive missing from SHA256SUMS.txt" }
    $actual = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    if ($actual -ne $expected.ToLowerInvariant()) {
        throw "SHA-256 mismatch for $archive (expected $expected, got $actual)"
    }
    Write-Log "SHA-256 verified: $actual"

    Expand-Archive -Path $zipPath -DestinationPath $tmpDir -Force
    $exe = Get-ChildItem -Path $tmpDir -Recurse -Filter "faraday.exe" | Select-Object -First 1
    if (-not $exe) { throw "faraday.exe not found in archive" }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Path $exe.FullName -Destination (Join-Path $InstallDir "faraday.exe") -Force
    Write-Log "Installed faraday.exe to $InstallDir\faraday.exe"

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not ($userPath -split ';' | Where-Object { $_ -eq $InstallDir })) {
        [Environment]::SetEnvironmentVariable("Path", "$InstallDir;$userPath", "User")
        $env:Path = "$InstallDir;$env:Path"
        Write-Log "Added $InstallDir to User PATH"
    }

    & (Join-Path $InstallDir "faraday.exe") --version
    if ($LASTEXITCODE -ne 0) { throw "faraday.exe --version failed with exit code $LASTEXITCODE" }

    if (-not $SkipWslBootstrap -and (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
        & wsl.exe --status *> $null
        if ($LASTEXITCODE -eq 0) {
            Write-Log "Detected WSL2 — downloading & verifying install.sh for Faraday $Version..."
            $installShPath = Join-Path $tmpDir "install.sh"
            Invoke-WebRequest -Uri "$baseUrl/install.sh" -OutFile $installShPath
            $expectedSh = (Get-Content $sumsPath | Where-Object { $_ -match "\s+\*?install\.sh$" } | Select-Object -First 1) -split '\s+' | Select-Object -First 1
            if (-not $expectedSh) { throw "Checksum for install.sh missing from SHA256SUMS.txt (fail-closed)" }
            $actualSh = (Get-FileHash -Algorithm SHA256 -Path $installShPath).Hash.ToLowerInvariant()
            if ($actualSh -ne $expectedSh.ToLowerInvariant()) {
                throw "SHA-256 mismatch for install.sh (expected $expectedSh, got $actualSh)"
            }
            Write-Log "install.sh SHA-256 verified: $actualSh — bootstrapping inside default WSL2 distro..."
            $shBody = [System.IO.File]::ReadAllText($installShPath, [System.Text.UTF8Encoding]::new($false))
            $shBody = ($shBody -replace "`r`n", "`n") -replace "`r", ""
            if (-not $shBody.EndsWith("`n")) { $shBody += "`n" }
            $shBody | & wsl.exe -- env "FARADAY_REPO=$Repo" sh -s -- --yes --version "$Version"
            if ($LASTEXITCODE -ne 0) { throw "WSL2 bootstrap failed with exit code $LASTEXITCODE" }
        }
    }

    if (-not $SkipDoctor) {
        & (Join-Path $InstallDir "faraday.exe") doctor
        if ($LASTEXITCODE -ne 0) { throw "faraday.exe doctor reported host readiness failure (exit code $LASTEXITCODE; re-run with -SkipDoctor only if you accept degraded checks)" }
    }

    Write-Log "Done! Open a new terminal and run: faraday doctor"
}
finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
}
