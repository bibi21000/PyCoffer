# PyCoffer installer for Windows.
#
# Installs PyCoffer in a virtual environment owned by the user
# (%LOCALAPPDATA%\PyCoffer\venv), creates pycoffer shims in
# %LOCALAPPDATA%\PyCoffer\bin and adds that directory to the user PATH.
#
# Usage (in PowerShell):
#   powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
#     (installs from the GitHub sources : the PyPI release 0.1.4 ships
#      older metadata and plugins)
#   powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -PipSpec pycoffer
#     (for the latest PyPI release)
#
# See QUICKGUIDE.md for the first steps after the installation.
param(
    [string]$PipSpec = "git+https://github.com/bibi21000/PyCoffer.git"
)
$ErrorActionPreference = "Stop"

$PycofferHome = Join-Path $env:LOCALAPPDATA "PyCoffer"
$Venv = Join-Path $PycofferHome "venv"
$BinDir = Join-Path $PycofferHome "bin"

function Fail($message) {
    Write-Host "ERROR: $message" -ForegroundColor Red
    exit 1
}

# Find a python 3.9+ interpreter : the py launcher first, then python3/python.
$found = $null
foreach ($candidate in @(
    @{ Cmd = "py"; Args = @("-3") },
    @{ Cmd = "python3"; Args = @() },
    @{ Cmd = "python"; Args = @() })) {
    $command = Get-Command $candidate.Cmd -ErrorAction SilentlyContinue
    if (-not $command) { continue }
    & $candidate.Cmd @($candidate.Args) -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) { $found = $candidate; break }
}

if (-not $found) {
    Fail "no python 3.9+ found. Install python from https://www.python.org/downloads/ (tick 'Add python.exe to PATH') or run: winget install Python.Python.3.12"
}

Write-Host "==> Using python : $(& $found.Cmd @($found.Args) --version)"

if (Test-Path $Venv) {
    Write-Host "==> Reusing the existing virtual environment in $Venv"
} else {
    Write-Host "==> Creating the virtual environment in $Venv"
    & $found.Cmd @($found.Args) -m venv $Venv
}

$VenvPython = Join-Path $Venv "Scripts\python.exe"

Write-Host "==> Installing $PipSpec from pip (this may take a minute)"
& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install $PipSpec

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

# Shims : the commands live in bin\, the venv stays private.
$ShimPycoffer = Join-Path $BinDir "pycoffer.cmd"
$ShimStatic = Join-Path $BinDir "pycoffer_static.cmd"
$ExePycoffer = Join-Path $Venv "Scripts\pycoffer.exe"
$ExeStatic = Join-Path $Venv "Scripts\pycoffer_static.exe"
Set-Content -Path $ShimPycoffer -Value "@echo off`r`n`"$ExePycoffer`" %*" -Encoding ASCII
Set-Content -Path $ShimStatic -Value "@echo off`r`n`"$ExeStatic`" %*" -Encoding ASCII

# Add the shims directory to the user PATH (persisted) and this session.
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($UserPath -split ";") -notcontains $BinDir) {
    $NewPath = if ($UserPath) { "$UserPath;$BinDir" } else { $BinDir }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    $env:Path = "$env:Path;$BinDir"
    Write-Host "==> $BinDir added to your user PATH (open a new terminal to use it everywhere)"
}

Write-Host ""
Write-Host "PyCoffer is installed."
& $ShimPycoffer version
Write-Host ""
Write-Host "Next steps (see QUICKGUIDE.md) :"
Write-Host "  pycoffer generate -f secret -o $env:USERPROFILE\.pycofferrc"
Write-Host "  copy profiles\survival-windows.yml $env:USERPROFILE\.pycoffer-profiles.yml"
