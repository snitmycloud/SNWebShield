"""The score trend point is never lost silently, and the subdomain list is retried and falls back to a dated saved answer."""
import asyncio
import json
from datetime import timedelta

from app.core import failure_log
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.jobs import ExecutionEvent
from app.models.scan import VulnCache
from app.models.watch import ScoreHistory
from app.services import coverage, detect_subdomains, score_history, scans
from tests.test_monitor import add_finding, add_scan, client, verified_site  # noqa: F401  (client is a fixture)


def logged():
    return "".join(p.read_text(encoding="utf-8") for p in failure_log.folder().glob("failures-*.log"))


def points(scan_id):
    with SessionLocal() as db:
        return db.query(ScoreHistory).filter_by(scan_id=scan_id).count()


def test_a_busy_database_is_tried_again_and_every_failure_is_logged(client, monkeypatch):
    owner, _, _, site, _ = verified_site(client, plan="pro")
    scan_id = add_scan(site, owner, when=utc_now())
    real, calls = score_history.record, []

    def flaky(db, scan, **kw):
        calls.append(1)
        if len(calls) < 3:
            raise OSError("database is locked")
        return real(db, scan, **kw)
    monkeypatch.setattr(score_history, "record", flaky)
    monkeypatch.setattr(scans.time, "sleep", lambda s: None)
    with SessionLocal() as db:
        assert scans._record_trend_point(db, scan_id) is True
    assert points(scan_id) == 1 and logged().count(f"operation=record_score website={site} scan={scan_id} error=OSError") == 2


def test_the_backfill_fills_missing_points_once(client):
    owner, _, _, site, _ = verified_site(client, plan="pro")
    old = add_scan(site, owner, when=utc_now() - timedelta(days=4))
    with SessionLocal() as db:
        db.query(ExecutionEvent).filter_by(action=scans.BACKFILL_DONE).delete()
        db.commit()
        assert scans.backfill_trend_once(db) >= 1
    assert points(old) == 1
    later = add_scan(site, owner, when=utc_now() - timedelta(days=3))
    with SessionLocal() as db:
        assert scans.backfill_trend_once(db) is None
    assert points(later) == 0


def run(domain):
    return asyncio.run(detect_subdomains.list_subdomains(domain, SessionLocal))


def test_one_retry_then_a_dated_saved_answer_for_seven_days_only(monkeypatch):
    answers, calls = [json.dumps([{"name_value": "a.retry-example.org"}])], []

    def fetch(base):
        calls.append(base)
        if len(calls) == 1 or not answers:
            raise OSError("down")
        return answers.pop()
    monkeypatch.setattr(detect_subdomains, "fetch", fetch)
    first = run("retry-example.org")
    assert first["status"] == "listed" and len(calls) == 2 and "from_date" not in first
    saved = run("retry-example.org")
    assert saved["names"] == ["a.retry-example.org"] and saved["from_date"] == utc_now().date().isoformat() and len(calls) == 4 and isinstance(saved["error"], OSError)
    with SessionLocal() as db:
        db.query(VulnCache).filter_by(source="crtsh", key="retry-example.org").one().fetched_at = utc_now() - timedelta(days=8)
        db.commit()
    assert run("retry-example.org")["status"] == "could_not_check"
    assert run("never-seen-example.org")["status"] == "could_not_check"


def test_the_coverage_box_dates_a_saved_list():
    box = coverage.build({"steps": {"page": {"state": "ok", "host": "x"}, "subdomains": {"state": "ok", "found": 2, "from_date": "2026-12-01"}}})
    assert "from 2026-12-01" in next(x["detail"] for x in box["checked"] if x["key"] == "subdomains")
