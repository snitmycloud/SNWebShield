"""One-off correction: findings a full scan called "fixed" without proof that the website changed go back to Open.

    python -m app.cli.reopen_unproven_fixed                  # dry run: counts only, changes nothing
    python -m app.cli.reopen_unproven_fixed --apply          # backs the database up first, then corrects

Run it in the backend folder of the copy whose database should be corrected. Every full-scan "fixed" record is judged again with the product's own
proof rule (services/fix_proof.py) against the scan that listed the finding and the scan that called it fixed. A record with proof stays fixed.
A record confirmed by a re-check, or one whose scans are no longer stored, is left alone and counted. Nothing is deleted: the old "finding fixed"
audit entries stay, and each correction adds its own entry. The finding is not marked as "came back", because the website did not change.
"""
import argparse
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.engine import make_url

from app.cli import db_guard
from app.core.config import settings
from app.db.session import SessionLocal
from app.models.scan import FindingState, Scan, ScanFinding
from app.models.website import Website
from app.services import finding_states, fix_proof
from app.services import job_engine as engine

ACTION = "finding_fixed_withdrawn"


def judge(db, state: FindingState) -> str | None:
    """The verdict of today's rule for this "fixed" record, or None when it cannot be judged (re-check, or the scans are gone)."""
    if state.fixed_how != "full_scan":
        return None
    scan = db.get(Scan, state.fixed_scan_id) if state.fixed_scan_id else None
    if scan is None or not state.last_seen_scan_id:
        return None
    old_rows = list(db.scalars(select(ScanFinding).where(ScanFinding.scan_id == state.last_seen_scan_id)))
    row = next((r for r in old_rows if r.fingerprint == state.fingerprint), None)
    if row is None:
        return None
    new_rows = list(db.scalars(select(ScanFinding).where(ScanFinding.scan_id == scan.id)))
    return fix_proof.judge(row, old_seen=fix_proof.seen_in_scan(db, state.last_seen_scan_id, old_rows),
                           new_seen=fix_proof.seen_in_scan(db, scan.id, new_rows), new_steps=(scan.result or {}).get("steps") or {},
                           open_ports=fix_proof.open_ports_of(db, scan.id))


def counts_by_status(db) -> dict:
    return dict(db.execute(select(FindingState.status, func.count()).group_by(FindingState.status)).all())


def correct(db, apply: bool) -> dict:
    domains = dict(db.execute(select(Website.id, Website.domain)).all())
    found: Counter = Counter()
    before = counts_by_status(db)
    for state in db.scalars(select(FindingState).where(FindingState.status == "fixed")).all():
        verdict = judge(db, state)
        outcome = "not judged" if verdict is None else "stays fixed" if verdict == fix_proof.FIXED else \
            "reopen: no longer listed" if verdict == fix_proof.WITHDRAWN else "reopen: could not confirm"
        found[(domains.get(state.website_id, "?"), outcome)] += 1
        if not apply or not outcome.startswith("reopen"):
            continue
        engine.event(db, ACTION, resource_id=state.website_id, actor_id=None, detail={
            "fingerprint": state.fingerprint, "check_id": state.check_id, "reason": outcome.removeprefix("reopen: "), "fixed_scan_id": state.fixed_scan_id,
            "fixed_at": state.fixed_at.isoformat() if state.fixed_at else None, "why": "marked fixed without proof that the website changed"})
        state.status, state.fixed_at, state.fixed_scan_id, state.fixed_how = "open", None, None, None
    db.flush()
    after = counts_by_status(db)
    reopened = sum(n for (_, outcome), n in found.items() if outcome.startswith("reopen"))
    if apply and reopened:
        engine.event(db, "fixed_records_corrected", detail={"reopened": reopened, "before": before, "after": after})
    return {"before": before, "after": after, "by_website": found, "to_reopen": reopened}


def database_path() -> Path:
    url = make_url(settings.database_url)
    if not url.drivername.startswith("sqlite") or not url.database:
        raise ValueError("This correction only knows how to back up an SQLite database.")
    path = Path(url.database).resolve()
    if not path.is_file():
        raise ValueError(f"There is no database at {path}.")
    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="correct the records (default: only count them)")
    args = parser.parse_args(argv)
    with SessionLocal() as db:
        try:
            path = database_path()
            print(f"Database: {path}")
            if args.apply:
                if db.scalar(select(func.count()).select_from(Scan).where(Scan.status.in_(("queued", "running")))):
                    raise ValueError("A scan is queued or running. Try again when it has finished.")
                copy = Path.home() / "SNWebShield-Backups" / f"snwebshield-before-fixed-correction-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')}.db"
                db_guard.copy_verified(path, copy)
                print(f"Backed up and checked: {copy}")
            result = correct(db, args.apply)
            if args.apply:
                db.commit()
            else:
                db.rollback()
        except (ValueError, OSError, RuntimeError) as error:
            print(f"Nothing was changed: {error}")
            return 1
    for (domain, outcome), n in sorted(result["by_website"].items()):
        print(f"  {domain}: {outcome}: {n}")
    print(f"Records by status before: {result['before']}")
    print(f"Records by status after:  {result['after']}" if args.apply else f"Dry run: {result['to_reopen']} would be reopened. Nothing was changed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
