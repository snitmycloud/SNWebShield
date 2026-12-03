"""update-run.ps1: stop, verified backup, update, migrate, start, health check - and the way back. The database helper is tested on real SQLite files; the script
is run for real by PowerShell with a fake task, build, git checkout and app."""
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from app.cli import db_guard

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "update-run.ps1"
windows = pytest.mark.skipif(os.name != "nt" or shutil.which("powershell") is None or shutil.which("git") is None, reason="Windows PowerShell and git only")


def make(path, *values):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE t (v TEXT)")
    db.executemany("INSERT INTO t VALUES (?)", [(v,) for v in values])
    db.commit()
    db.close()


def values(path):
    db = sqlite3.connect(path)
    try:
        return [r[0] for r in db.execute("SELECT v FROM t")]
    finally:
        db.close()


def test_the_backup_is_a_checked_copy_and_restore_puts_it_back_without_the_failed_versions_leftovers(tmp_path, capsys):
    database = tmp_path / "app.db"
    make(database, "one", "two")
    assert db_guard.main(["backup", str(database), str(tmp_path / "backups")]) == 0
    saved = Path(capsys.readouterr().out.strip().splitlines()[-1])
    assert saved.parent == tmp_path / "backups" and values(saved) == ["one", "two"]
    database.write_bytes(b"ruined by a half-done migration")
    leftover = tmp_path / "app.db-wal"
    leftover.write_bytes(b"x")
    assert db_guard.main(["restore", str(saved), str(database)]) == 0
    assert values(database) == ["one", "two"] and not leftover.exists()


def test_a_damaged_backup_is_refused_before_anything_is_removed(tmp_path):
    database, bad = tmp_path / "app.db", tmp_path / "bad.db"
    make(database, "keep")
    bad.write_bytes(b"not a database")
    assert db_guard.main(["restore", str(bad), str(database)]) == 1 and values(database) == ["keep"]
    assert db_guard.main(["backup", str(tmp_path / "missing.db"), str(tmp_path)]) == 1


HARNESS = r"""
$ErrorActionPreference = "Stop"
$log = "@LOG@"
function Note($text) { Add-Content -Path $log -Value $text }
function Stop-ScheduledTask { param($TaskName, $ErrorAction) Note "stop"; if ("@MODE@" -eq "cannot-stop") { Write-Error "Access is denied." -ErrorAction Stop } }
function Start-ScheduledTask { param($TaskName, $ErrorAction) Note "start" }
function Test-AppStopped { $true }
$global:health = 0
function Test-AppHealthy { $global:health++; Note "health"; -not ("@MODE@" -eq "unhealthy" -and $global:health -eq 1) }
$global:builds = 0
function Invoke-Build { $global:builds++; Note "build"; if (("@MODE@" -eq "build-fails" -and $global:builds -eq 1) -or "@MODE@" -eq "way-back-fails") { throw "npm run build failed." } }
function Invoke-Checkout($commit) { Note "checkout $commit" }
function Invoke-BackendPython([string[]]$arguments) {
  if ($arguments -contains "--path") { return "@DATABASE@" }
  if ($arguments -contains "backup") { Note "backup"; if ("@MODE@" -eq "backup-fails") { throw "backup failed" }; return "C:\backups\saved.db" }
  if ($arguments -contains "restore") { Note "restore $($arguments[2])"; return }
  Note "migrate"
  if ("@MODE@" -eq "migration-fails") { throw "alembic failed" }
}
& "@SCRIPT@" -RunFolder "@RUN@" -Ref "main"
"""


def run(tmp_path, mode):
    repo, log, database = tmp_path / "run", tmp_path / "log.txt", tmp_path / "app.db"
    repo.mkdir()
    database.write_text("x", encoding="ascii")
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    for command in (["init", "-q", "-b", "main"], ["commit", "-q", "--allow-empty", "-m", "one"]):
        subprocess.run(git + command, check=True, capture_output=True)
    head = subprocess.run(git + ["rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    log.write_text("", encoding="ascii")
    text = HARNESS
    for key, value in (("@LOG@", log), ("@MODE@", mode), ("@SCRIPT@", SCRIPT), ("@RUN@", repo), ("@DATABASE@", database)):
        text = text.replace(key, str(value))
    harness = tmp_path / "harness.ps1"
    harness.write_text(text, encoding="ascii")
    done = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(harness)], capture_output=True, text=True, timeout=120)
    calls = [line.replace(head, "HEAD") for line in log.read_text(encoding="ascii", errors="replace").splitlines()]
    return done, calls, " ".join((done.stdout + done.stderr).split())


GOOD = ["stop", "backup", "checkout HEAD", "build", "migrate", "start", "health"]


@windows
def test_a_good_update_runs_in_order_and_only_then_says_updated(tmp_path):
    done, calls, said = run(tmp_path, "ok")
    assert done.returncode == 0, said
    assert calls == GOOD and "Updated to" in said


@windows
@pytest.mark.parametrize("mode", ["migration-fails", "unhealthy"])
def test_a_failed_migration_or_health_check_restores_the_backup_and_starts_the_previous_code(tmp_path, mode):
    done, calls, said = run(tmp_path, mode)
    assert done.returncode != 0 and "Updated to" not in said and "is running again" in said, said
    back = calls[len(GOOD[:5 if mode == "migration-fails" else 7]):]
    assert back == ["stop", "checkout HEAD", "restore C:\\backups\\saved.db", "build", "start", "health"]


@windows
def test_a_failed_build_goes_back_without_touching_the_database(tmp_path):
    done, calls, said = run(tmp_path, "build-fails")
    assert done.returncode != 0 and "is running again" in said
    assert calls == ["stop", "backup", "checkout HEAD", "build", "stop", "checkout HEAD", "build", "start", "health"]


@windows
@pytest.mark.parametrize("mode, expected", [("cannot-stop", ["stop", "start"]), ("backup-fails", ["stop", "backup", "start"])])
def test_nothing_changes_when_the_app_cannot_be_stopped_or_backed_up(tmp_path, mode, expected):
    done, calls, said = run(tmp_path, mode)
    assert done.returncode != 0 and calls == expected and "NOTHING was changed" in said


@windows
def test_if_the_way_back_fails_too_the_app_is_not_started_and_the_backup_is_named(tmp_path):
    done, calls, said = run(tmp_path, "way-back-fails")
    assert done.returncode != 0 and "SO DID THE WAY BACK" in said and "saved.db" in said.replace(" ", "") and "start" not in calls
