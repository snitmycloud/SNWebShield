<#
.SYNOPSIS
  Updates the run folder to the latest main and restarts the app. Run the copy IN THE RUN FOLDER:  C:\SNWebShield-Run\scripts\update-run.ps1
  Only main (or -Ref) is ever run; whatever is half-done in your editing folder has no effect.

.DESCRIPTION
  Stops the task, backs up the database, checks out the new commit, installs requirements, builds the web app, upgrades the database, starts the task and
  checks that the API and the web app answer. If something fails BEFORE the database upgrade, the previous commit is checked out and built again.
  If Task Scheduler refuses to stop or start the task from a normal window, run it as administrator.
#>
param([string]$RunFolder = "C:\SNWebShield-Run", [string]$Ref = "main", [string]$TaskName = "SNWebShield-Supervisor", [switch]$NoRestart)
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

function Build {
  Step "pip install" { & $python -m pip install --quiet -r (Join-Path $backend "requirements.txt") }
  Push-Location $frontend
  try { Step "npm ci" { cmd /c "npm ci" }; Step "npm run build" { cmd /c "npm run build" } } finally { Pop-Location }
}

if (-not $NoRestart) {
  try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch { throw "Could not stop the task (run this as administrator). Nothing was changed. ($($_.Exception.Message))" }
  Start-Sleep -Seconds 8
}
$upgrading = $false
try {
  if (Test-Path (Join-Path $backend "snwebshield_dev.db")) { Push-Location $backend; try { Step "Database backup" { & $python -m app.cli.backup_database } } finally { Pop-Location } }
  Step "git checkout" { git -C $RunFolder checkout --quiet --detach $target }
  Build
  $upgrading = $true
  Push-Location $backend
  try { Step "Database upgrade" { & $python -m alembic upgrade head } } finally { Pop-Location }
} catch {
  if (-not $upgrading) {
    Write-Warning "Update failed before the database was touched: going back to $($previous.Substring(0,7))."
    git -C $RunFolder checkout --quiet --detach $previous
    Build
  } else { Write-Warning "The database upgrade failed. Do not retry blindly: the backup made just now is in $env:USERPROFILE\SNWebShield-Backups." }
  throw
} finally {
  if (-not $NoRestart) { Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop }
}
Write-Host "Updated to $($target.Substring(0,7))."
if ($NoRestart) { exit 0 }

$deadline = (Get-Date).AddSeconds(90)
do {
  Start-Sleep -Seconds 3
  try { $api = (Invoke-RestMethod http://127.0.0.1:8000/api/v1/health -TimeoutSec 5).status } catch { $api = $null }
  try { $web = (Invoke-WebRequest http://127.0.0.1:5173/ -UseBasicParsing -TimeoutSec 5).StatusCode } catch { $web = $null }
} until (($api -eq "ok" -and $web -eq 200) -or (Get-Date) -gt $deadline)
if ($api -eq "ok" -and $web -eq 200) { Write-Host "Running: API ok, web app ok." } else { Write-Warning "API=$api web=$web. Check Admin > Workers and $env:USERPROFILE\SNWebShield-Private\logs." }
