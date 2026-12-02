<#
.SYNOPSIS
  One-time setup of the RUN folder: a second checkout of this repository that only ever holds main, which the running app uses.
  Does NOT need administrator rights, does not touch the scheduled task, and does not stop or change the running app.

.DESCRIPTION
  1. git worktree at $RunFolder, holding main's commit (detached: your editing folder may have main checked out at the same time).
  2. Its own Python environment (backend\requirements.txt, the same packages as here) and its own web app build.
  3. Copies backend\.env and frontend\.env once (never prints them; never overwrites an existing one in the run folder).
  The database is NOT copied here: scripts\switch-to-run-folder.ps1 copies it at the moment of the switch, with the app stopped.
#>
param([string]$RunFolder = "C:\SNWebShield-Run", [string]$Ref = "main", [switch]$SkipEnv)
$ErrorActionPreference = "Stop"
$source = Split-Path $PSScriptRoot -Parent
function Step($what, [scriptblock]$command) { & $command; if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)." } }

if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this from a NORMAL PowerShell window, not as administrator: otherwise the run folder belongs to Administrators and Git refuses to work in it. Nothing was changed."
}
if ((Resolve-Path $source).Path.TrimEnd('\') -ieq $RunFolder.TrimEnd('\')) { throw "Run this from the editing folder, not from the run folder." }
if (-not (Test-Path (Join-Path $RunFolder ".git"))) {
  if ((Test-Path $RunFolder) -and (Get-ChildItem -Force $RunFolder)) { throw "$RunFolder exists and is not empty. Nothing was changed." }
  Step "git worktree add" { git -C $source worktree add --detach $RunFolder $Ref }
} else { Write-Host "$RunFolder is already a checkout; continuing." }

$python = Join-Path $RunFolder "backend\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
  $mine = Join-Path $source "backend\.venv\Scripts\python.exe"
  $base = (& $mine -c "import sys; print(sys.base_prefix)").Trim()
  Step "Create the virtual environment" { & (Join-Path $base "python.exe") -m venv (Join-Path $RunFolder "backend\.venv") }
}
Step "pip install" { & $python -m pip install --quiet -r (Join-Path $RunFolder "backend\requirements.txt") }

if (-not $SkipEnv) {
  foreach ($file in "backend\.env", "frontend\.env") {
    $from = Join-Path $source $file; $to = Join-Path $RunFolder $file
    if ((Test-Path $from) -and -not (Test-Path $to)) { Copy-Item $from $to; Write-Host "Copied $file (contents not shown)." }
  }
}

Push-Location (Join-Path $RunFolder "frontend")
try { Step "npm ci" { cmd /c "npm ci" }; Step "npm run build" { cmd /c "npm run build" } } finally { Pop-Location }

Write-Host ""
Write-Host "Run folder ready: $RunFolder (the running app still uses the old folder)."
Write-Host "Next, as administrator: $RunFolder\scripts\switch-to-run-folder.ps1 -Show   (shows the change, does nothing)"
