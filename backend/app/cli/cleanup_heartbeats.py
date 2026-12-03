"""Remove the heartbeat rows of roles that no longer exist. Only the names listed here are ever touched, and the removal is audit-logged.

    python -m app.cli.cleanup_heartbeats            # show what would be removed
    python -m app.cli.cleanup_heartbeats --apply
"""
import argparse
import sys
from datetime import timedelta

from sqlalchemy import select

from app.core.time import as_utc, utc_now
from app.db.session import SessionLocal
from app.models.jobs import WorkerHeartbeat
from app.services import job_engine as engine

RETIRED = ("scheduler", "monitoring-worker", "notification-dispatcher", "assessment-worker")


def cleanup(db, apply: bool) -> list[str]:
    old = utc_now() - timedelta(days=1)      # a row that is still beating is never removed, whatever its name
    rows = [r for r in db.scalars(select(WorkerHeartbeat).where(WorkerHeartbeat.name.in_(RETIRED))) if as_utc(r.seen_at) < old]
    names = sorted(r.name for r in rows)
    if apply and rows:
        detail = {"removed": [{"name": r.name, "last_seen": as_utc(r.seen_at).isoformat()} for r in rows], "by": "command line"}
        for row in rows:
            db.delete(row)
        engine.event(db, "retired_heartbeats_removed", detail=detail)
        db.commit()
    return names


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    with SessionLocal() as db:
        names = cleanup(db, args.apply)
    print(f"{'Removed' if args.apply else 'Would remove'} {len(names)} retired heartbeat row(s): {', '.join(names) or '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
