# ShadowHorn CLI one-line installer for Windows (PowerShell).
# Usage: irm https://raw.githubusercontent.com/ShadowHorn-io/ShadowHorn/main/scripts/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = "ShadowHorn-io/ShadowHorn"
$Version = $env:SHADOWHORN_VERSION

$Arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { "amd64" }
    "ARM64" { "arm64" }
    default { throw "Unsupported Windows architecture: $($env:PROCESSOR_ARCHITECTURE)" }
}

if (-not $Version) {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "ShadowHorn-Installer" }
    $Version = $Release.tag_name
}

if (-not $Version) {
    throw "Could not determine latest ShadowHorn release version."
}

$Archive = "shadowhorn_${Version}_windows_${Arch}.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("shadowhorn-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    $ChecksumsPath = Join-Path $TmpDir "checksums.txt"

    Write-Host "Downloading ShadowHorn CLI $Version (windows/$Arch)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing

    $ExpectedLine = Get-Content $ChecksumsPath | Where-Object { $_ -match "\s+$([regex]::Escape($Archive))$" } | Select-Object -First 1
    if ($ExpectedLine) {
        $ExpectedSha = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
        $ActualSha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualSha -ne $ExpectedSha) {
            throw "SHA-256 checksum mismatch for $Archive!"
        }
    }

    $InstallDir = if ($env:SHADOWHORN_INSTALL_DIR) { $env:SHADOWHORN_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "ShadowHorn\bin" }
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $PathEntries = $UserPath -split ";" | Where-Object { $_ -ne "" }
    if ($PathEntries -notcontains $InstallDir) {
        $NewUserPath = ($PathEntries + $InstallDir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH."
    }

    Write-Host ""
    Write-Host "Installed shadowhorn $Version to $InstallDir\shadowhorn.exe"
    Write-Host "Next step: run 'shadowhorn' to complete one-time setup and launch!"
}
finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
