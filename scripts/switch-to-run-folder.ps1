<#
.SYNOPSIS
  Moves the "SNWebShield-Supervisor" task from the editing folder to the run folder. RUN AS ADMINISTRATOR.
  -Show only prints the change (no administrator needed, nothing is stopped or modified).

.DESCRIPTION
  Changes ONLY the task's action (which python runs and in which folder). Trigger (at startup), settings, user and run level stay as they are.
  Steps: ask for your password and CHECK it (by saving the task's current action again, which changes nothing) BEFORE anything is stopped or copied; then stop the
  task, copy the database into the run folder (verified; anything already there is backed up first), change the action, read it back, start the task.
  Success is printed only when the task really points at the new folder. Any failure stops with an error.
  Windows asks for your password because the task runs when you are not logged in; it is passed only to Task Scheduler.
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

# Test seams: the tests define these first, so the real script can be run without administrator rights and without a real task.
if (-not (Get-Command Test-RunAdmin -ErrorAction SilentlyContinue)) {
  function Test-RunAdmin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
}
if (-not (Get-Command Invoke-RunPython -ErrorAction SilentlyContinue)) {
  # Runs the RUN folder's python in a folder's backend. Returns its output; throws when it fails.
  function Invoke-RunPython($workingFolder, [string[]]$arguments) {
    Push-Location (Join-Path $workingFolder "backend")
    $env:PYTHONPATH = $backend
    try { $out = & $python @arguments; if ($LASTEXITCODE -ne 0) { throw "python $($arguments -join ' ') failed (exit $LASTEXITCODE)." }; return $out }
    finally { Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue; Pop-Location }
  }
}

if (-not (Test-RunAdmin)) { throw "Run this as administrator." }
if (-not $task) { throw "No task named $TaskName. Install it from the run folder instead: $To\scripts\install-autostart.ps1" }
if (-not (Test-Path $python)) { throw "The run folder is not set up: run scripts\setup-run-folder.ps1 first." }
if (-not (Test-Path (Join-Path $To "frontend\dist\index.html"))) { throw "The web app is not built in $To." }
if (-not (Test-Path (Join-Path $backend ".env"))) { throw "$backend\.env is missing." }

# The database each folder uses: the RUN folder's code reads that folder's own backend\.env (the editing folder may be on a branch without this command).
$helper = Join-Path $backend "app\cli\database_file.py"
$old = ([string](Invoke-RunPython $From @($helper, "--path"))).Trim()
$new = ([string](Invoke-RunPython $To @($helper, "--path"))).Trim()
if ($old -ieq $new) { throw "Both folders point at the same database ($new). Remove the absolute DATABASE_URL from one backend\.env." }
Write-Host "Database: $old  ->  $new"

$cred = Get-Credential -UserName $task.Principal.UserId -Message "Your Windows password, given only to Task Scheduler."
if (-not $cred) { throw "Cancelled. Nothing was changed." }
$user = $cred.UserName
$password = $cred.GetNetworkCredential().Password

# CHECK THE PASSWORD FIRST: save the task's CURRENT action again (changes nothing). Task Scheduler refuses a wrong password here, with the app still running.
try {
  Set-ScheduledTask -TaskName $TaskName -Action $task.Actions -User $user -Password $password -ErrorAction Stop | Out-Null
} catch {
  throw "Windows did not accept the user name or password. NOTHING was changed: the app was not stopped and no database was copied. ($($_.Exception.Message))"
}
Write-Host "Password accepted."

Stop-ScheduledTask -TaskName $TaskName -ErrorAction Stop
Start-Sleep -Seconds 8
$switched = $false
try {
  Invoke-RunPython $To @("-m", "app.cli.database_file", "--copy-from", $old) | ForEach-Object { Write-Host $_ }
  Invoke-RunPython $To @("-m", "alembic", "upgrade", "head") | ForEach-Object { Write-Host $_ }
  $action = New-ScheduledTaskAction -Execute $python -Argument "-m app.cli.supervisor" -WorkingDirectory $backend
  Set-ScheduledTask -TaskName $TaskName -Action $action -User $user -Password $password -ErrorAction Stop | Out-Null
  $now = (Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop).Actions[0]
  if ($now.Execute -ine $python -or $now.WorkingDirectory -ine $backend) { throw "The task still points at $($now.WorkingDirectory) after the change." }
  $switched = $true
} catch {
  Write-Host "THE SWITCH FAILED: the task was NOT moved. It is being started again as it was (from $From)."
  throw
} finally {
  Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
}
if (-not $switched) { throw "The switch did not complete." }
Write-Host "Task now runs from $To."
Start-Sleep -Seconds 15
try { Write-Host ("API: " + (Invoke-RestMethod http://127.0.0.1:8000/api/v1/health -TimeoutSec 10).status) } catch { Write-Warning "The API did not answer yet; check Admin > Workers and the logs in $env:USERPROFILE\SNWebShield-Private\logs." }
