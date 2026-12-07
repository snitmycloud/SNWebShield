"""update-run.ps1: stop, verified backup, update, migrate, start, health check - and the way back. The database helper is tested on real SQLite files; the script
is run for real by PowerShell with a fake task, build, git checkout and app."""
import os
import shutil
import sqlite3
import subprocess
import time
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
function Get-FreeBytes { if ("@MODE@" -eq "disk-full") { 1.5GB } else { 50GB } }
function Invoke-BackendPython([string[]]$arguments) {
  if ($arguments -contains "--path") { return "@DATABASE@" }
  if ($arguments -contains "backup") { Note "backup"; if ("@MODE@" -eq "backup-fails") { throw "backup failed" }; return "C:\backups\saved.db" }
  if ($arguments -contains "restore") { Note "restore $($arguments[2])"; return }
  Note "migrate"
  if ("@MODE@" -eq "migration-fails") { throw "alembic failed" }
}
& "@SCRIPT@" -RunFolder "@RUN@" -Ref "main" -BackupFolder "@BACKUPS@"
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
    for key, value in (("@LOG@", log), ("@MODE@", mode), ("@SCRIPT@", SCRIPT), ("@RUN@", repo), ("@DATABASE@", database), ("@BACKUPS@", tmp_path / "backups")):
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


def old_backups(folder):
    """13 recent backups (number 0 newest), one 40 days old, and files the script must never touch."""
    folder.mkdir()
    now = time.time()
    names = [f"snwebshield-before-{'copy' if i % 5 == 0 else 'update'}-202612{20 - i:02d}T101010000000Z.db" for i in range(13)]
    for i, name in enumerate(names):
        (folder / name).write_text("x")
        os.utime(folder / name, (now - i * 3600, now - i * 3600))
    other = ["snwebshield-before-auth-correctness-20261101T101010000000Z.db", "snwebshield-before-update-mine.db", "notes.txt"]
    for name in other + ["snwebshield-before-update-20261101T101010000000Z.db"]:
        (folder / name).write_text("x")
        os.utime(folder / name, (now - 40 * 86400, now - 40 * 86400))
    return names, other


def left(folder):
    return {p.name for p in folder.iterdir()}


@windows
def test_a_good_update_keeps_the_newest_ten_backups_and_leaves_other_files_alone(tmp_path):
    names, other = old_backups(tmp_path / "backups")
    done, _, said = run(tmp_path, "ok")
    assert done.returncode == 0 and "Old backups removed: 4" in said, said
    assert left(tmp_path / "backups") == set(names[:10]) | set(other)


@windows
def test_a_backup_older_than_30_days_goes_even_when_there_are_fewer_than_ten(tmp_path):
    folder = tmp_path / "backups"
    folder.mkdir()
    for name, days in (("snwebshield-before-update-20261201T1Z.db", 1), ("snwebshield-before-update-20261001T1Z.db", 31)):
        (folder / name).write_text("x")
        os.utime(folder / name, (time.time() - days * 86400,) * 2)
    done, _, said = run(tmp_path, "ok")
    assert done.returncode == 0 and left(folder) == {"snwebshield-before-update-20261201T1Z.db"}, said


@windows
@pytest.mark.parametrize("mode", ["unhealthy", "build-fails", "backup-fails", "disk-full"])
def test_nothing_is_removed_unless_the_update_succeeded(tmp_path, mode):
    old_backups(tmp_path / "backups")
    before = left(tmp_path / "backups")
    done, _, _ = run(tmp_path, mode)
    assert done.returncode != 0 and left(tmp_path / "backups") == before


@windows
def test_with_less_than_2_gb_free_it_does_not_even_stop_the_app(tmp_path):
    done, calls, said = run(tmp_path, "disk-full")
    assert done.returncode != 0 and calls == [] and "NOTHING was changed" in said and "2 GB" in said


def test_the_fresh_clone_check_judges_tests_by_exit_code_not_by_stderr():
    text = (SCRIPT.parent / "fresh-clone-check.ps1").read_text(encoding="ascii")
    for step in ("6. Backend tests", "7a. Frontend: npm ci", "7b. Frontend: npm test", "7c. Frontend: npm run build"):
        body = text.split(f'Step "{step}" {{', 1)[1][:200]
        assert '$ErrorActionPreference = "Continue"' in body, step
