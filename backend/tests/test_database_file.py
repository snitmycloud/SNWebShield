"""The run-folder database copy: consistent, backed up before replacing, and never onto itself."""
import sqlite3
from pathlib import Path

from app.cli import database_file
from app.core.config import settings

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def make(path: Path, value: str):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE t (v TEXT)")
    db.execute("INSERT INTO t VALUES (?)", (value,))
    db.commit()
    db.close()


def value(path: Path) -> str:
    db = sqlite3.connect(path)
    try:
        return db.execute("SELECT v FROM t").fetchone()[0]
    finally:
        db.close()


def test_the_copy_replaces_this_folders_database_after_backing_it_up(tmp_path, monkeypatch, capsys):
    source, target = tmp_path / "live.db", tmp_path / "run" / "snwebshield_dev.db"
    make(source, "live data")
    target.parent.mkdir()
    make(target, "old run data")
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{target.as_posix()}")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    assert database_file.main(["--path"]) == 0 and capsys.readouterr().out.strip() == str(target.resolve())
    assert database_file.main(["--copy-from", str(source)]) == 0
    assert value(target) == "live data" and value(source) == "live data"
    [backup] = list((tmp_path / "home" / "SNWebShield-Backups").glob("*.db"))
    assert value(backup) == "old run data" and not list(target.parent.glob("*.copying"))


def test_it_refuses_the_same_file_and_a_missing_source(tmp_path, monkeypatch, capsys):
    db = tmp_path / "one.db"
    make(db, "x")
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{db.as_posix()}")
    assert database_file.main(["--copy-from", str(db)]) == 3 and "same file" in capsys.readouterr().err
    assert database_file.main(["--copy-from", str(tmp_path / "nothing.db")]) == 2 and value(db) == "x"


def test_the_run_folder_scripts_are_plain_ascii_and_only_the_switch_changes_the_task_action():
    texts = {name: (SCRIPTS / name).read_text(encoding="ascii") for name in ("setup-run-folder.ps1", "switch-to-run-folder.ps1", "update-run.ps1")}      # PowerShell 5.1 misreads other encodings
    assert "Set-ScheduledTask" in texts["switch-to-run-folder.ps1"] and "Set-ScheduledTask" not in texts["setup-run-folder.ps1"] + texts["update-run.ps1"]
    assert "if ($Show)" in texts["switch-to-run-folder.ps1"] and "--detach" in texts["setup-run-folder.ps1"] and "--detach" in texts["update-run.ps1"]
    for text in texts.values():
        assert "Register-ScheduledTask" not in text and ".env" not in "".join(line for line in text.splitlines() if "Get-Content" in line)      # never reads a .env, never prints one


def test_the_ownership_error_names_both_the_run_folder_and_gits_record_of_it():
    text = (SCRIPTS / "update-run.ps1").read_text(encoding="ascii")
    assert 'icacls `"$RunFolder`"' in text and 'icacls `"$record`"' in text and "BOTH" in text
