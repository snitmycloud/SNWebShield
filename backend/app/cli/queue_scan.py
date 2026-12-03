"""Queue ONE standard scan of an approved test target for the administrator who owns it, to check a new version end to end. Development only.

    python -m app.cli.queue_scan --domain scanme.nmap.org

No sign-in, token or password is involved. It goes through the same checks as the Scan now button (ownership, one scan at a time, the plan's and the test
target's daily limits), refuses anything that is not an approved test target owned by an administrator, refuses in production, and is audit-logged. The
running scan worker picks the scan up.
"""
import argparse
import sys

from fastapi import HTTPException
from sqlalchemy import select

from app.core import environment
from app.core.config import settings
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.website import Website
from app.services import job_engine as engine, scans


def queue(db, domain: str) -> str:
    if domain not in settings.approved_test_targets:
        raise ValueError(f"{domain} is not an approved test target.")
    rows = db.execute(select(Website, Admin).join(Admin, Admin.id == Website.owner_id)
                      .where(Website.domain == domain, Website.removed_at.is_(None), Admin.role == "admin", Admin.is_active.is_(True))).all()
    if len(rows) != 1:
        raise ValueError(f"Expected exactly one administrator website for {domain}, found {len(rows)}.")
    website, admin = rows[0]
    scan, _, already = scans.request_manual_scan(db, website, admin, "standard")
    if already:
        raise ValueError(f"A scan is already running for {domain}: {scan.id}")
    engine.event(db, "scan_queued_from_command_line", resource_id=website.id, actor_id=admin.id, detail={"scan_id": scan.id, "domain": domain})
    db.commit()
    return scan.id


def main(argv=None) -> int:
    if environment.refuse_in_production("queue_scan"):
        return 3
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--domain", required=True)
    args = parser.parse_args(argv)
    with SessionLocal() as db:
        try:
            print(f"Queued scan {queue(db, args.domain)}")
        except (ValueError, HTTPException) as error:
            print(f"Not queued: {getattr(error, 'detail', error)}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
