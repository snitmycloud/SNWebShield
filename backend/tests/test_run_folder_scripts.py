"""The switch script, run for real by PowerShell with fake Task Scheduler commands: a wrong password changes nothing, a failure never prints success."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
pytestmark = pytest.mark.skipif(os.name != "nt" or shutil.which("powershell") is None, reason="Windows PowerShell only")

HARNESS = r"""
$ErrorActionPreference = "Stop"
$log = "@LOG@"
function Note($text) { Add-Content -Path $log -Value $text }
$global:current = [pscustomobject]@{ Execute = "C:\old\python.exe"; Arguments = "-m app.cli.supervisor"; WorkingDirectory = "C:\old\backend" }
function Get-ScheduledTask { param($TaskName, $ErrorAction) [pscustomobject]@{ Actions = @($global:current); Principal = [pscustomobject]@{ UserId = "someone" } } }
function Get-Credential { param($UserName, $Message) New-Object System.Management.Automation.PSCredential("someone", (ConvertTo-SecureString "fake-test-value" -AsPlainText -Force)) }
function New-ScheduledTaskAction { param($Execute, $Argument, $WorkingDirectory) [pscustomobject]@{ Execute = $Execute; Arguments = $Argument; WorkingDirectory = $WorkingDirectory } }
$global:sets = 0
function Set-ScheduledTask {
  param($TaskName, $Action, $User, $Password, $ErrorAction)
  $global:sets++
  Note "set#$($global:sets) $(@($Action)[0].WorkingDirectory)"
  if ("@MODE@" -eq "wrong-password") { Write-Error "The user name or password is incorrect. HRESULT 0x8007052e" -ErrorAction Stop }
  if ("@MODE@" -eq "change-fails" -and $global:sets -eq 2) { Write-Error "Access is denied." -ErrorAction Stop }
  if (-not ("@MODE@" -eq "silently-ignored" -and $global:sets -eq 2)) { $global:current = @($Action)[0] }
}
function Stop-ScheduledTask { param($TaskName, $ErrorAction) Note "stop" }
function Start-ScheduledTask { param($TaskName, $ErrorAction) Note "start" }
function Start-Sleep { param($Seconds) }
function Invoke-RestMethod { param($Uri, $TimeoutSec) [pscustomobject]@{ status = "ok" } }
function Test-RunAdmin { $true }
function Invoke-RunPython($workingFolder, [string[]]$arguments) {
  if ($arguments -contains "--path") { return "$workingFolder\backend\snwebshield_dev.db" }
  Note "python $($arguments -join ' ')"
  if ("@MODE@" -eq "copy-fails" -and ($arguments -contains "--copy-from")) { throw "Database copy failed." }
}
& "@SCRIPT@" -From "@FROM@" -To "@TO@"
"""


def run(tmp_path, mode):
    source, target, log = tmp_path / "old", tmp_path / "run", tmp_path / "log.txt"
    for path in ("backend/.venv/Scripts/python.exe", "frontend/dist/index.html", "backend/.env"):
        (target / path).parent.mkdir(parents=True, exist_ok=True)
        (target / path).write_text("x", encoding="ascii")
    source.mkdir()
    log.write_text("", encoding="ascii")
    text = HARNESS
    for key, value in (("@LOG@", log), ("@MODE@", mode), ("@SCRIPT@", SCRIPTS / "switch-to-run-folder.ps1"), ("@FROM@", source), ("@TO@", target)):
        text = text.replace(key, str(value))
    harness = tmp_path / "harness.ps1"
    harness.write_text(text, encoding="ascii")
    done = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(harness)], capture_output=True, text=True, timeout=120)
    return done, log.read_text(encoding="ascii", errors="replace").split("\n")[:-1], target


def said(done):
    return " ".join((done.stdout + done.stderr).split())


def test_a_wrong_password_stops_before_the_app_is_stopped_or_the_database_copied(tmp_path):
    done, calls, _ = run(tmp_path, "wrong-password")
    assert done.returncode != 0 and "NOTHING was changed" in said(done) and "Task now runs from" not in said(done)
    assert len(calls) == 1 and calls[0].startswith("set#1 C:\\old\\backend")      # only the check, with the CURRENT action


def test_the_password_is_checked_first_then_stop_copy_change_start_and_only_then_success(tmp_path):
    done, calls, target = run(tmp_path, "ok")
    assert done.returncode == 0, said(done)
    assert [c.split()[0] for c in calls] == ["set#1", "stop", "python", "python", "set#2", "start"]
    assert calls[0].endswith("C:\\old\\backend") and "--copy-from" in calls[2] and "upgrade head" in calls[3] and calls[4].endswith(str(target / "backend"))
    assert f"Task now runs from {target}" in said(done) and "fake-test-value" not in said(done) + "".join(calls)


@pytest.mark.parametrize("mode", ["change-fails", "silently-ignored", "copy-fails"])
def test_any_later_failure_prints_no_success_and_starts_the_task_again(tmp_path, mode):
    done, calls, _ = run(tmp_path, mode)
    assert done.returncode != 0 and "Task now runs from" not in said(done) and "THE SWITCH FAILED" in said(done)
    assert calls[-1] == "start" and "stop" in calls


def test_every_task_scheduler_change_in_the_scripts_stops_on_error():
    for script in ("switch-to-run-folder.ps1", "update-run.ps1", "install-autostart.ps1", "uninstall-autostart.ps1"):
        for line in (SCRIPTS / script).read_text(encoding="utf-8-sig").splitlines():
            code = line.split("#")[0]
            if any(code.strip().startswith(c) or f" {c} " in code for c in ("Set-ScheduledTask", "Register-ScheduledTask", "Unregister-ScheduledTask", "Start-ScheduledTask")) and "Get-Command" not in code:
                if code.strip().startswith(("Set-", "Start-", "Unregister-")) and "`" not in code:
                    assert "-ErrorAction Stop" in code, (script, line)
    assert "-ErrorAction Stop | Out-Null" in (SCRIPTS / "install-autostart.ps1").read_text(encoding="utf-8-sig")
    assert "NORMAL PowerShell" in (SCRIPTS / "setup-run-folder.ps1").read_text(encoding="ascii")
