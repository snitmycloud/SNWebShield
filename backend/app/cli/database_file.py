"""Where this folder's SQLite database is, and a safe copy into it (used when the running app moves to its own run folder).

    python -m app.cli.database_file --path                 # print the database file this folder uses
    python -m app.cli.database_file --copy-from <file>     # copy that database into this folder's own, consistently

Run it from a `backend` folder: the configured path is relative to it. The copy uses SQLite's backup API (consistent even if the source is being read), checks the
result's integrity, backs up any database it would replace into ~/SNWebShield-Backups first, and refuses when source and destination are the same file (two
folders must never share one database by accident). No record is ever printed.
"""
import argparse
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.engine import make_url

from app.core.config import settings


def database_path() -> Path | None:
    url = make_url(settings.database_url)
    if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
        return None
    return Path(url.database).resolve()


def _copy(source: Path, destination: Path) -> None:
    """A consistent copy through a temporary file, integrity-checked, then renamed into place."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".copying")
    temporary.unlink(missing_ok=True)
    source_db = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
    target_db = sqlite3.connect(temporary)
    try:
        source_db.backup(target_db)
        healthy = target_db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:      # close both: Windows cannot rename a file that is still open
        target_db.close()
        source_db.close()
    if not healthy:
        temporary.unlink(missing_ok=True)
        raise RuntimeError("The copy failed its integrity check; nothing was changed.")
    temporary.replace(destination)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--path", action="store_true")
    group.add_argument("--copy-from", type=Path)
    args = parser.parse_args(argv)
    destination = database_path()
    if destination is None:
        print("This command supports file-based SQLite only.", file=sys.stderr)
        return 2
    if args.path:
        print(destination)
        return 0
    source = args.copy_from.resolve()
    if not source.is_file():
        print(f"There is no database at {source}.", file=sys.stderr)
        return 2
    if destination == source or (destination.exists() and destination.samefile(source)):
        print("Source and destination are the same file: this folder already uses it. Check DATABASE_URL in backend/.env.", file=sys.stderr)
        return 3
    if destination.exists():
        keep = Path.home() / "SNWebShield-Backups" / f"snwebshield-before-copy-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')}.db"
        _copy(destination, keep)
        print(f"The database that was here is backed up: {keep}")
    _copy(source, destination)
    print(f"Copied {source} to {destination}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
