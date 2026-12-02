<#
.SYNOPSIS
  Moves the "SNWebShield-Supervisor" task from the editing folder to the run folder. RUN AS ADMINISTRATOR.
  -Show only prints the change (no administrator needed, nothing is stopped or modified).

.DESCRIPTION
  Changes ONLY the task's action (which python runs and in which folder). Trigger (at startup), settings, user and run level stay as they are.
  Steps: stop the task, copy the database into the run folder (verified; anything already there is backed up first), change the action, start the task.
  Windows asks for your password again because the task runs when you are not logged in; it is passed only to Task Scheduler.
  Undo: run again with -From and -To swapped.
#>
param([string]$From = "C:\SNWebShield-Local", [string]$To = "C:\SNWebShield-Run", [string]$TaskName = "SNWebShield-Supervisor", [switch]$Show)
$ErrorActionPreference = "Stop"
$python = Join-Path $To "backend\.venv\Scripts\python.exe"
$backend = Join-Path $To "backend"

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Write-Host "Task: $TaskName"
if ($task) {
  Write-Host "  now     program : $($task.Actions[0].Execute)"
  Write-Host "          argument: $($task.Actions[0].Arguments)"
  Write-Host "          start in: $($task.Actions[0].WorkingDirectory)"
} else { Write-Host "  (not readable or not registered from this window; run as administrator to see it)" }
Write-Host "  after   program : $python"
Write-Host "          argument: -m app.cli.supervisor"
Write-Host "          start in: $backend"
Write-Host "  unchanged: trigger (at startup), restart on failure, no time limit, run as you, limited run level."
Write-Host "  also     : the database is copied from $From\backend to $backend while the app is stopped."
if ($Show) { Write-Host "-Show: nothing was changed."; exit 0 }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Run this as administrator." }
if (-not $task) { throw "No task named $TaskName. Install it from the run folder instead: $To\scripts\install-autostart.ps1" }
if (-not (Test-Path $python)) { throw "The run folder is not set up: run scripts\setup-run-folder.ps1 first." }
if (-not (Test-Path (Join-Path $To "frontend\dist\index.html"))) { throw "The web app is not built in $To." }
if (-not (Test-Path (Join-Path $backend ".env"))) { throw "$backend\.env is missing." }

# The database each folder uses: the RUN folder's code reads that folder's own backend\.env (the editing folder may be on a branch without this command).
function Get-DbPath($folder) {
  Push-Location (Join-Path $folder "backend")
  $env:PYTHONPATH = $backend
  try { $out = (& $python (Join-Path $backend "app\cli\database_file.py") --path); if ($LASTEXITCODE -ne 0) { throw "Cannot find the database of $folder." }; return $out.Trim() }
  finally { Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue; Pop-Location }
}
$old = Get-DbPath $From
$new = Get-DbPath $To
if ($old -ieq $new) { throw "Both folders point at the same database ($new). Remove the absolute DATABASE_URL from one backend\.env." }
Write-Host "Database: $old  ->  $new"

$cred = Get-Credential -UserName $task.Principal.UserId -Message "Your Windows password, given only to Task Scheduler."
if (-not $cred) { throw "Cancelled. Nothing was changed." }

Stop-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 8
try {
  Push-Location $backend
  try { & $python -m app.cli.database_file --copy-from $old; if ($LASTEXITCODE -ne 0) { throw "Database copy failed." }
        & $python -m alembic upgrade head; if ($LASTEXITCODE -ne 0) { throw "Database upgrade failed." } }
  finally { Pop-Location }
  $action = New-ScheduledTaskAction -Execute $python -Argument "-m app.cli.supervisor" -WorkingDirectory $backend
  Set-ScheduledTask -TaskName $TaskName -Action $action -User $cred.UserName -Password $cred.GetNetworkCredential().Password | Out-Null
  Write-Host "Task now runs from $To."
} finally {
  Start-ScheduledTask -TaskName $TaskName
}
Start-Sleep -Seconds 15
try { Write-Host ("API: " + (Invoke-RestMethod http://127.0.0.1:8000/api/v1/health -TimeoutSec 10).status) } catch { Write-Warning "The API did not answer yet; check Admin > Workers and the logs in $env:USERPROFILE\SNWebShield-Private\logs." }
