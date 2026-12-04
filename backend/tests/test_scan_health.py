"""Admin scan health: only administrators, honest counts, and the failure log's top errors."""
from datetime import timedelta
from uuid import uuid4

from app.core import failure_log
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.scan import Scan
from app.services import coverage, scan_health
from tests.test_monitor import account_headers, client, verified_site  # noqa: F401  (client is a fixture)

URL = "/api/v1/admin/scan-health"


def add(site, owner, status, steps=None, code="x", age=1, seconds=60):
    at = utc_now() - timedelta(days=age)
    with SessionLocal() as db:
        scan = Scan(id=str(uuid4()), website_id=site, owner_id=owner, scan_type="standard", trigger="manual", status=status, requested_at=at, started_at=at,
                    ended_at=at + timedelta(seconds=seconds), result={"code": code, "steps": steps or {}})
        db.add(scan)
        db.commit()
        return scan.id


def test_only_administrators_may_see_it(client):
    assert client.get(URL).status_code in (401, 403)
    _, _, customer = account_headers(client)
    assert client.get(URL, headers=customer).status_code == 403
    _, _, admin = account_headers(client, role="admin")
    assert client.get(URL, headers=admin).status_code == 200 and client.get(URL + "?days=400", headers=admin).status_code == 422


def test_outcomes_unfinished_checks_and_failures_are_counted_for_the_period(client):
    owner, _, _, site, _ = verified_site(client, plan="pro")
    with SessionLocal() as db:
        before = scan_health.report(db)
    off = {"nuclei": {"state": "skipped", "reason": "test_target"}}
    add(site, owner, "completed", off, seconds=40)
    broken = add(site, owner, "incomplete", {"configuration": {"state": "could_not_check", "reason": "unexpected_error"}, **off}, code="some_checks_incomplete")
    add(site, owner, "incomplete", code="worker_stopped", age=20)
    failure_log.record("scan-worker", "record_score", OSError(), scan_id=broken)
    with SessionLocal() as db:
        after = scan_health.report(db)
    assert after["scans"] - before["scans"] == 2 and after["statuses"]["incomplete"] - before["statuses"]["incomplete"] == 1
    row = next(r for r in after["recent"] if r["scan_id"] == broken)
    assert row["code"] == "some_checks_incomplete" and row["unfinished"] == [coverage.LABELS["configuration"]]
    assert not any(c["step"] == "nuclei" and any(x["code"] == "test_target" for x in c["reasons"]) for c in after["checks"])      # off on purpose
    assert after["failures"][0]["operation"] == "record_score" and after["failures"][0]["errors"] == [{"error": "OSError", "count": 1}]


def test_the_coverage_box_says_why_an_extra_check_was_skipped():
    box = coverage.build({"steps": {"ports": {"state": "ok", "scanned": 1}, "page": {"state": "ok", "host": "a.example"}, "nuclei": {"state": "skipped", "reason": "test_target"}}})
    assert box["not_applicable"][-1]["detail"] == "extra template checks are not run on test targets"
    assert not [x for x in box["not_checked"] if x["key"] == "nuclei"]


def test_pages_crawled_are_listed_per_scan(client):
    owner, _, _, site, _ = verified_site(client, plan="pro")
    scan_id = add(site, owner, "completed", {"zap": {"state": "ok", "pages": 12, "partial": "crawl_time_limit"}}, seconds=30)
    with SessionLocal() as db:
        row = next(r for r in scan_health.report(db)["crawls"] if r["scan_id"] == scan_id)
    assert (row["pages"], row["partial"], row["finished"]) == (12, True, True)


def test_step_times_of_the_newest_scans_are_listed(client):
    owner, _, _, site, _ = verified_site(client, plan="pro")
    rows = [{"step": "ports", "start": 0.5, "seconds": 3.0, "outcome": "ok"}]
    scan_id = add(site, owner, "completed", {}, seconds=30)
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        scan.result = {**(scan.result or {}), "timings": rows}
        db.commit()
        found = next(t for t in scan_health.report(db)["timelines"] if t["scan_id"] == scan_id)
    assert found["timings"] == rows
