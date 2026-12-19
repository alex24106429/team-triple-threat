# Build the standalone service, Kestrel GUI and the Kestrel installer.
#
# Requirements on the build machine:
#   * Python 3.10+ with PyInstaller, PyQt6, PyYAML, pyetwkit, pywin32
#   * Inno Setup 6 (ISCC.exe)
#   * Network access on the first run to fetch Sysmon64.exe (or place it at
#     installer/vendor/Sysmon64.exe)
#
# Run from an elevated PowerShell prompt in the repository root:
#   powershell -ExecutionPolicy Bypass -File installer/build.ps1

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$InstallerDir = $PSScriptRoot
$DistDir = Join-Path $InstallerDir "dist"
$WorkDir = Join-Path $InstallerDir "build"
$VendorDir = Join-Path $InstallerDir "vendor"

function Find-Iscc {
    $candidates = @(
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
    ) | Where-Object { $_ -and (Test-Path $_) }
    if ($candidates.Count -eq 0) {
        throw "Inno Setup 6 (ISCC.exe) was not found. Install it with: choco install innosetup -y"
    }
    return $candidates[0]
}

function Ensure-Sysmon {
    New-Item -ItemType Directory -Force -Path $VendorDir | Out-Null
    $target = Join-Path $VendorDir "Sysmon64.exe"
    if (Test-Path $target) { return $target }

    $local = "C:\Windows\Sysmon64.exe"
    if (Test-Path $local) {
        Copy-Item $local $target -Force
        return $target
    }

    Write-Host "Downloading Sysmon from Sysinternals..."
    $zip = Join-Path $env:TEMP "Sysmon.zip"
    $extract = Join-Path $env:TEMP "SysmonDownload"
    New-Item -ItemType Directory -Force -Path $extract | Out-Null
    Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath $extract -Force
    Copy-Item (Join-Path $extract "Sysmon64.exe") $target -Force
    return $target
}

Write-Host "==> Building standalone sigmatch service"
python -m PyInstaller `
    --noconfirm --clean `
    --distpath $DistDir `
    --workpath $WorkDir `
    (Join-Path $InstallerDir "sigmatch-service.spec")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed for sigmatch-service" }

Write-Host "==> Building Kestrel GUI"
python -m PyInstaller `
    --noconfirm --clean `
    --distpath $DistDir `
    --workpath $WorkDir `
    (Join-Path $InstallerDir "kestrel-gui.spec")
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed for kestrel-gui" }

Write-Host "==> Checking Sysmon"
Ensure-Sysmon | Out-Null

$iscc = Find-Iscc
Write-Host "==> Building installer with $iscc"
& $iscc (Join-Path $InstallerDir "kestrel.iss")
if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed" }

Write-Host "Installer written to $DistDir\KestrelSetup.exe"
