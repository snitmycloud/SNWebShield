"""Backup and restore of the SQLite database for scripts/update-run.ps1. Standard library only and imports nothing from the app: the update script copies this
file aside before it changes the code, so the same helper works whichever version is checked out. Run it only while the app is stopped. No record is ever printed.

    python db_guard.py backup <database> <folder>      # verified copy with a timestamp; the LAST line printed is its path
    python db_guard.py restore <backup> <database>     # puts a backup back, after checking it
"""
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path


def _read_only(path: Path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def _facts(db) -> dict:
    """Integrity plus the number of rows in every table: what a good copy must share with its source."""
    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise RuntimeError("The database failed its integrity check.")
    names = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
    return {n: db.execute('SELECT COUNT(*) FROM "{}"'.format(n.replace('"', '""'))).fetchone()[0] for n in names}


def copy_verified(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".copying")
    temporary.unlink(missing_ok=True)
    source_db, target_db = _read_only(source), sqlite3.connect(temporary)
    try:
        source_db.backup(target_db)
        same = _facts(target_db) == _facts(source_db)
    finally:      # Windows cannot rename a file that is still open
        target_db.close()
        source_db.close()
    if not same:
        temporary.unlink(missing_ok=True)
        raise RuntimeError("The copy does not match the database it was made from; nothing was changed.")
    temporary.replace(destination)


def backup(database: Path, folder: Path) -> Path:
    destination = folder / f"snwebshield-before-update-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}.db"
    copy_verified(database, destination)
    return destination


def restore(saved: Path, database: Path) -> None:
    check = _read_only(saved)
    try:
        _facts(check)      # refuse a damaged backup BEFORE anything is removed
    finally:
        check.close()
    for extra in ("-wal", "-shm", "-journal"):      # leftovers of the failed version must not be replayed onto the restored file
        database.with_name(database.name + extra).unlink(missing_ok=True)
    copy_verified(saved, database)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 3 or argv[0] not in ("backup", "restore"):
        print(__doc__, file=sys.stderr)
        return 2
    first, second = Path(argv[1]), Path(argv[2])
    try:
        if not first.is_file():
            raise RuntimeError(f"There is no database at {first}.")
        if argv[0] == "backup":
            print(backup(first, second))
        else:
            restore(first, second)
            print(f"Restored {second} from {first}")
    except (OSError, sqlite3.Error, RuntimeError) as error:
        print(f"{argv[0]} failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
