"""Accuracy benchmark on the fixed public test targets.

    python -m app.cli.benchmark --admin-email you@example.com --target scanme.nmap.org
    python -m app.cli.benchmark --admin-email you@example.com --all
    python -m app.cli.benchmark --scan-id <id> --target scanme.nmap.org      # compare an existing scan; contacts nothing

* Only targets on the fixed, ENABLED test list can be scanned (config.TEST_TARGETS). A listed-but-disabled target is refused.
* The scan is a normal product scan requested through the same code path (verification, daily limit per target, audit, the scan worker).
  The scan worker must be running. The administrator must have added the target in the app first (Websites > Add website).
* Ground truth is read from data/ground_truth/<target>.json (make it with app.cli.import_ground_truth). Without it the scan result is only
  listed, not scored.
* The report is saved to docs/accuracy/<date>-<target>.json. Nothing here prints a password, token or key.
"""
import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import select

from app.core.config import LISTED_BUT_DISABLED_TARGETS, settings
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.scan import Scan, ScanFinding
from app.models.website import Website
from app.services import benchmark, scans
from app.services import job_engine as engine

ROOT = Path(__file__).resolve().parents[3]
TRUTH_DIR = ROOT / "data" / "ground_truth"
REPORT_DIR = ROOT / "docs" / "accuracy"
DONE = ("completed", "incomplete", "refused")


def findings_of(db, scan_id: str) -> list[dict]:
    rows = db.scalars(select(ScanFinding).where(ScanFinding.scan_id == scan_id))
    return [{"check_id": r.check_id, "title": r.title, "port": r.port, "severity": r.severity, "confidence": r.confidence, "cve_id": r.cve_id,
             "group": r.group} for r in rows]


def ports_of(db, scan_id: str) -> list[dict]:
    from app.models.scan import ScanPort
    return [{"port": r.port, "state": r.state, "service": r.service, "product": r.product, "version": r.version}
            for r in db.scalars(select(ScanPort).where(ScanPort.scan_id == scan_id))]


def report_for(db, target: str, scan: Scan, truth_dir: Path, include_info: bool) -> dict:
    complete = scan.status == "completed"
    found = findings_of(db, scan.id)
    truth_file = truth_dir / f"{target}.json"
    if truth_file.is_file():
        report = benchmark.compare(benchmark.load_truth(truth_file), found, include_info=include_info, scan_complete=complete, ports=ports_of(db, scan.id))
    else:
        report = {"target": target, "status": "no_ground_truth" if complete else "could_not_benchmark",
                  "reason": "No ground truth file yet (data/ground_truth/%s.json): the findings are listed, not scored." % target if complete
                  else "The scan did not finish, so nothing was compared.", "reported": found}
    report.update(port_scan=(scan.result or {}).get("ports"), scan_id=scan.id, scan_status=scan.status, scan_started=scan.started_at.isoformat() if scan.started_at else None,
                  scan_ended=scan.ended_at.isoformat() if scan.ended_at else None, finding_count=len(found))
    return report


def run_scan(db, admin: Admin, target: str, wait: int) -> Scan:
    website = db.scalar(select(Website).where(Website.owner_id == admin.id, Website.domain == target, Website.removed_at.is_(None)))
    if website is None:
        raise SystemExit(f"{target} is not in this administrator's websites. Add it first in the app (Websites > Add website).")
    scan = scans.request_scan(db, website, "manual")   # the same checks as a person pressing Scan now: ownership, daily limit, audit
    engine.event(db, "benchmark_scan_requested", resource_id=website.id, actor_id=admin.id, detail={"target": target, "scan_id": scan.id})
    db.commit()
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        time.sleep(5)
        db.expire_all()
        scan = db.get(Scan, scan.id)
        if scan.status in DONE:
            return scan
    return db.get(Scan, scan.id)


def main(argv=None) -> int:
    from app.core import environment
    if environment.refuse_in_production("benchmark"):
        return 3
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--admin-email")
    parser.add_argument("--target", action="append", default=[])
    parser.add_argument("--all", action="store_true", help="every enabled test target")
    parser.add_argument("--scan-id", help="compare an existing scan instead of starting one (needs exactly one --target)")
    parser.add_argument("--truth-dir", type=Path, default=TRUTH_DIR)
    parser.add_argument("--out", type=Path, default=REPORT_DIR)
    parser.add_argument("--wait", type=int, default=1200, help="seconds to wait for a scan (default 1200)")
    parser.add_argument("--include-info", action="store_true", help="also compare informational findings")
    args = parser.parse_args(argv)
    targets = list(settings.approved_test_targets) if args.all else [t.strip().lower() for t in args.target]
    if not targets:
        print("Choose --target <domain> or --all.")
        return 1
    for t in targets:
        if t in LISTED_BUT_DISABLED_TARGETS:
            print(f"{t} is on the test list but NOT ENABLED: the owner's permission to scan it is not confirmed (docs/ACCURACY_LAB.md).")
            return 1
        if t not in settings.approved_test_targets:
            print(f"{t} is not on the fixed test target list. Only these can be benchmarked: {', '.join(settings.approved_test_targets)}")
            return 1
    if args.scan_id and len(targets) != 1:
        print("--scan-id needs exactly one --target.")
        return 1
    if not args.scan_id and not args.admin_email:
        print("--admin-email is needed to start scans.")
        return 1
    args.out.mkdir(parents=True, exist_ok=True)
    status = 0
    with SessionLocal() as db:
        admin = None
        if not args.scan_id:
            admin = db.scalar(select(Admin).where(Admin.email == args.admin_email.strip().lower(), Admin.role == "admin", Admin.is_active.is_(True)))
            if admin is None:
                print("No active administrator with that email.")
                return 1
        for target in targets:
            try:
                scan = db.get(Scan, args.scan_id) if args.scan_id else run_scan(db, admin, target, args.wait)
                if scan is None:
                    print("That scan was not found.")
                    return 1
                report = report_for(db, target, scan, args.truth_dir, args.include_info)
            except HTTPException as error:
                detail = error.detail["message"] if isinstance(error.detail, dict) else error.detail
                report = {"target": target, "status": "could_not_benchmark", "reason": str(detail)}
                status = 3
            except benchmark.BenchmarkError as error:
                report = {"target": target, "status": "could_not_benchmark", "reason": str(error)}
                status = 2
            if report["status"] in ("compared",):
                print(benchmark.summary_text(report))
            elif report["status"] == "no_ground_truth":
                print(f"{target}: scan {report['scan_status']}, {report['finding_count']} findings. {report['reason']}")
            else:
                print(f"{target}: COULD NOT BENCHMARK. {report.get('reason', '')}")
                status = status or 2
            if report.get("port_scan"):
                ps = report["port_scan"]
                print(f"  our port scan: {ps.get('scanned')} scanned, {ps.get('open')} open, {ps.get('closed')} closed, {ps.get('filtered')} filtered (no answer)")
            report["benchmark_version"] = 1
            report["created_at"] = datetime.now(UTC).isoformat()
            (args.out / f"{datetime.now(UTC):%Y-%m-%d}-{target}.json").write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
            engine.event(db, "benchmark_finished", actor_id=admin.id if admin else None,
                         detail={"target": target, "status": report["status"], "counts": report.get("counts")})
            db.commit()
    return status


if __name__ == "__main__":
    sys.exit(main())
