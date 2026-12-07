<#
.SYNOPSIS
  Updates the run folder to the latest main and restarts the app. Run the copy IN THE RUN FOLDER:  C:\SNWebShield-Run\scripts\update-run.ps1
  Only main (or -Ref) is ever run; whatever is half-done in your editing folder has no effect.

.DESCRIPTION
  Always in this order: stop the app, back up the database (a verified copy with a timestamp in SNWebShield-Backups), update the code and rebuild, upgrade the
  database, start, check that the API and the web app answer. If anything fails after the code changed, the app is stopped, the previous code is checked out and
  built, the backup is restored when the database upgrade had been started, and the previous version is started. If that way back fails too, the app is left
  STOPPED and the message says where the backup is. Nothing is reported as updated unless the health check passed.
  It does not start at all with less than 2 GB free on the system drive. After a successful update it removes old backups: of the files it and the database copy
  make (snwebshield-before-update-*.db, snwebshield-before-copy-*.db) the newest 10 are kept, and any older than 30 days is deleted. Nothing else is touched.
  If Task Scheduler refuses to stop or start the task from a normal window, run it as administrator.
#>
param([string]$RunFolder = "C:\SNWebShield-Run", [string]$Ref = "main", [string]$TaskName = "SNWebShield-Supervisor", [string]$BackupFolder = "$env:USERPROFILE\SNWebShield-Backups")
$ErrorActionPreference = "Stop"
function Step($what, [scriptblock]$command) { & $command; if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)." } }
$backend = Join-Path $RunFolder "backend"
$frontend = Join-Path $RunFolder "frontend"
$python = Join-Path $backend ".venv\Scripts\python.exe"

if (-not (Test-Path (Join-Path $RunFolder ".git"))) { throw "$RunFolder is not set up: run scripts\setup-run-folder.ps1 first." }
$changes = git -C $RunFolder status --porcelain
if ($LASTEXITCODE -ne 0) {
  $record = $null
  $pointer = Join-Path $RunFolder ".git"
  if (Test-Path $pointer -PathType Leaf) { $record = ((Get-Content $pointer -TotalCount 1) -replace '^gitdir:\s*', '').Trim() -replace '/', '\' }
  $fix = "icacls `"$RunFolder`" /setowner `"$env:USERDOMAIN\$env:USERNAME`" /T /C /Q"
  if ($record) { $fix += "`n  icacls `"$record`" /setowner `"$env:USERDOMAIN\$env:USERNAME`" /T /C /Q" }
  throw "Git cannot work in $RunFolder. If it says 'dubious ownership', BOTH the run folder and Git's record of it (inside the editing folder) must belong to you. In an ADMINISTRATOR window run:`n  $fix`nthen try again. Nothing was changed."
}
if ($changes) { throw "$RunFolder has changed files. It is never edited by hand: look with 'git -C $RunFolder status' first. Nothing was changed." }
$previous = (git -C $RunFolder rev-parse HEAD).Trim()
$target = (git -C $RunFolder rev-parse "$Ref^{commit}").Trim()
if ($LASTEXITCODE -ne 0) { throw "Unknown ref $Ref." }
Write-Host "Run folder: $($previous.Substring(0,7)) -> $($target.Substring(0,7)) ($Ref)"

# Test seams: the tests define these first, so the real script can be run without a real app, task, build or database.
if (-not (Get-Command Invoke-BackendPython -ErrorAction SilentlyContinue)) {
  function Invoke-BackendPython([string[]]$arguments) {
    Push-Location $backend
    try { $out = & $python @arguments; if ($LASTEXITCODE -ne 0) { throw "python $($arguments -join ' ') failed (exit $LASTEXITCODE)." }; return $out }
    finally { Pop-Location }
  }
}
if (-not (Get-Command Invoke-Checkout -ErrorAction SilentlyContinue)) {
  function Invoke-Checkout($commit) { Step "git checkout" { git -C $RunFolder checkout --quiet --detach $commit } }
}
if (-not (Get-Command Invoke-Build -ErrorAction SilentlyContinue)) {
  function Invoke-Build {
    Step "pip install" { & $python -m pip install --quiet -r (Join-Path $backend "requirements.txt") }
    Push-Location $frontend
    try { Step "npm ci" { cmd /c "npm ci" }; Step "npm run build" { cmd /c "npm run build" } } finally { Pop-Location }
  }
}
if (-not (Get-Command Test-AppStopped -ErrorAction SilentlyContinue)) {
  function Test-AppStopped {
    $deadline = (Get-Date).AddSeconds(30)
    do {
      Start-Sleep -Seconds 3
      try { Invoke-RestMethod http://127.0.0.1:8000/api/v1/health -TimeoutSec 3 | Out-Null; $up = $true } catch { $up = $false }
    } while ($up -and (Get-Date) -lt $deadline)
    -not $up
  }
}
if (-not (Get-Command Test-AppHealthy -ErrorAction SilentlyContinue)) {
  function Test-AppHealthy {
    $deadline = (Get-Date).AddSeconds(90)
    do {
      Start-Sleep -Seconds 3
      try { $api = (Invoke-RestMethod http://127.0.0.1:8000/api/v1/health -TimeoutSec 5).status } catch { $api = $null }
      try { $web = (Invoke-WebRequest http://127.0.0.1:5173/ -UseBasicParsing -TimeoutSec 5).StatusCode } catch { $web = $null }
    } until (($api -eq "ok" -and $web -eq 200) -or (Get-Date) -gt $deadline)
    $api -eq "ok" -and $web -eq 200
  }
}

function Stop-App {
  try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch { throw "Could not stop the task (run this as administrator). ($($_.Exception.Message))" }
  if (-not (Test-AppStopped)) { throw "The app still answers after stopping the task (was it also started by hand?). Stop it first." }
}
function Start-App { Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop }

# The database helper is copied aside BEFORE the code changes, so the way back does not depend on the version that is checked out.
$guardFolder = Join-Path ([IO.Path]::GetTempPath()) ("snws-update-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $guardFolder | Out-Null
$guard = Join-Path $guardFolder "db_guard.py"
Copy-Item (Join-Path $PSScriptRoot "..\backend\app\cli\db_guard.py") $guard
$database = ([string](Invoke-BackendPython @("-m", "app.cli.database_file", "--path"))).Trim()

if (-not (Get-Command Get-FreeBytes -ErrorAction SilentlyContinue)) {
  function Get-FreeBytes { (New-Object System.IO.DriveInfo($env:SystemDrive)).AvailableFreeSpace }
}
$free = Get-FreeBytes
if ($free -lt 2GB) {
  throw ("NOTHING was changed. Only {0:N1} GB is free on {1}; an update needs at least 2 GB. Free some space (old files in $BackupFolder are one place to look), then run this again." -f ($free / 1GB), $env:SystemDrive)
}

# Only the backup names this project's own tools write; every other file in the folder is left alone.
function Remove-OldBackups([string]$justMade) {
  $backups = @(Get-ChildItem -LiteralPath $BackupFolder -File -ErrorAction Stop |
    Where-Object { $_.Name -match '^snwebshield-before-(update|copy)-\d{8}T\d+Z\.db$' } | Sort-Object LastWriteTime -Descending)
  $limit = (Get-Date).AddDays(-30)
  $removed = 0
  for ($i = 0; $i -lt $backups.Count; $i++) {
    if ($backups[$i].FullName -eq $justMade) { continue }
    if ($i -ge 10 -or $backups[$i].LastWriteTime -lt $limit) { Remove-Item -LiteralPath $backups[$i].FullName -Force -ErrorAction Stop; $removed++ }
  }
  Write-Host "Old backups removed: $removed (kept the newest 10, none older than 30 days)."
}

# 1. stop
try { Stop-App } catch { Start-App; throw "NOTHING was changed. $($_.Exception.Message)" }

# 2. back up
$saved = $null
try {
  if (Test-Path $database) {
    $saved = [string](@(Invoke-BackendPython @($guard, "backup", $database, $BackupFolder))[-1])
    $saved = $saved.Trim()
    Write-Host "Database backed up and checked: $saved"
  }
} catch { Start-App; throw "The database backup failed, so NOTHING was changed and the app was started again. $($_.Exception.Message)" }

# 3-6. update, migrate, start, health check
$migrating = $false
try {
  Invoke-Checkout $target
  Invoke-Build
  $migrating = $true
  Invoke-BackendPython @("-m", "alembic", "upgrade", "head") | ForEach-Object { Write-Host $_ }
  Start-App
  if (-not (Test-AppHealthy)) { throw "The health check failed: the API or the web app did not answer." }
} catch {
  $why = $_.Exception.Message
  Write-Warning "Update failed: $why"
  Write-Warning "Going back to $($previous.Substring(0,7))."
  try {
    Stop-App
    Invoke-Checkout $previous
    if ($migrating -and $saved) { Invoke-BackendPython @($guard, "restore", $saved, $database) | ForEach-Object { Write-Host $_ } }
    Invoke-Build
    Start-App
  } catch {
    throw "UPDATE FAILED AND SO DID THE WAY BACK. The app may be stopped; do not start it before this is sorted out. Previous commit: $previous. Database backup: $saved. Update error: $why. Way-back error: $($_.Exception.Message)"
  }
  if (-not (Test-AppHealthy)) { throw "UPDATE FAILED. The previous version was put back but does not answer. Check $env:USERPROFILE\SNWebShield-Private\logs. Database backup: $saved. Update error: $why" }
  throw "UPDATE FAILED. The previous version ($($previous.Substring(0,7))) is running again. Reason: $why"
} finally {
  Remove-Item -Recurse -Force $guardFolder -ErrorAction SilentlyContinue
}
Write-Host "Updated to $($target.Substring(0,7)). Running: API ok, web app ok."
if (Test-Path -LiteralPath $BackupFolder) {
  try { Remove-OldBackups $saved } catch { Write-Warning "The update worked, but old backups could not all be removed: $($_.Exception.Message)" }
}
