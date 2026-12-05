"""DEV_UNLIMITED_SCANS: skips only the daily limits, only outside production, and says so in the audit log."""
from datetime import timedelta
import logging

import pytest
from sqlalchemy import select

from app.core import environment
from app.core.config import Settings, settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.jobs import ExecutionEvent
from app.models.scan import Scan
from app.models.website import Website
from app.services import scans
from account_helpers import account_headers
from test_monitor import client, verified_site  # noqa: F401  (client is a fixture)


@pytest.fixture
def unlimited(monkeypatch):
    monkeypatch.setattr(settings, "dev_unlimited_scans", True)
    monkeypatch.setattr(settings, "environment", "development")


def events(action, site):
    with SessionLocal() as db:
        return list(db.scalars(select(ExecutionEvent).where(ExecutionEvent.action == action, ExecutionEvent.resource_id == site)))


def finish(site):
    """The website's scans end."""
    with SessionLocal() as db:
        for scan in db.scalars(select(Scan).where(Scan.website_id == site, Scan.status.in_(("queued", "running")))):
            scan.status = "completed"
        db.commit()


def scan_now(client, headers, site):
    return client.post(f"/api/v1/websites/{site}/scan", headers=headers, json={"scan_type": "standard"})


def test_it_is_off_by_default(monkeypatch):
    monkeypatch.delenv("DEV_UNLIMITED_SCANS", raising=False)
    assert Settings(_env_file=None).dev_unlimited_scans is False


def test_normally_the_second_scan_of_the_day_is_refused(client):
    _, _, headers, site, _ = verified_site(client, plan="free")
    assert scan_now(client, headers, site).status_code == 200
    finish(site)
    assert scan_now(client, headers, site).status_code == 429
    assert events("limits_bypassed", site) == [] and client.get("/api/v1/auth/me/plan", headers=headers).json()["unlimited_scans"] is False


def test_the_daily_limit_is_skipped_with_a_five_minute_gap_and_each_scan_is_audited(client, unlimited):
    owner, _, headers, site, _ = verified_site(client, plan="free")
    assert client.get("/api/v1/auth/me/plan", headers=headers).json()["unlimited_scans"] is True
    assert scan_now(client, headers, site).status_code == 200
    again = scan_now(client, headers, site)
    assert again.status_code == 200 and again.json()["already_running"] is True      # one at a time per website
    finish(site)
    soon = scan_now(client, headers, site)
    assert soon.status_code == 429 and "5 minutes" in soon.json()["detail"]["message"]
    for number in (1, 2, 3):
        with SessionLocal() as db:      # move everything that happened more than 5 minutes into the past
            for event in db.scalars(select(ExecutionEvent).where(ExecutionEvent.resource_id == site, ExecutionEvent.action == "scan_requested")):
                event.occurred_at = utc_now() - timedelta(minutes=6)
            db.commit()
        assert scan_now(client, headers, site).status_code == 200, number
        finish(site)
    logged = events("limits_bypassed", site)
    assert len(logged) == 4 and all(e.actor_id == owner and e.detail["kind"] == "manual_scan" for e in logged)


def test_ownership_is_still_needed(client, unlimited):
    _, _, headers, site, _ = verified_site(client, plan="free")
    with SessionLocal() as db:
        db.get(Website, site).verification_status = "lost"
        db.commit()
    assert scan_now(client, headers, site).status_code == 409
    _, _, other = account_headers(client)
    assert scan_now(client, other, site).status_code == 404 and events("limits_bypassed", site) == []


def test_the_server_wide_limit_still_holds(client, unlimited, monkeypatch):
    monkeypatch.setattr(settings, "scan_max_concurrent", 1)
    with SessionLocal() as db:
        db.query(Scan).filter(Scan.status.in_(("queued", "running"))).update({Scan.status: "completed"})
        db.commit()
    for _ in range(2):
        _, _, headers, site, _ = verified_site(client, plan="free")
        assert scan_now(client, headers, site).status_code == 200
    with SessionLocal() as db:
        assert scans.claim(db) is not None and scans.claim(db) is None


def test_production_logs_an_error_and_ignores_it(client, monkeypatch, caplog):
    monkeypatch.setattr(settings, "dev_unlimited_scans", True)
    _, _, headers, site, _ = verified_site(client, plan="free")
    monkeypatch.setattr(settings, "environment", "production")
    assert environment.unlimited_scans() is False
    with caplog.at_level(logging.ERROR, logger="snwebshield"):
        environment.report_ignored_dev_settings()
    assert "DEV_UNLIMITED_SCANS" in caplog.text and "ignored" in caplog.text
    with SessionLocal() as db:
        website = db.get(Website, site)
        from app.models.admin import Admin
        account = db.get(Admin, website.owner_id)
        scans.request_manual_scan(db, website, account)
        db.commit()
        for scan in db.scalars(select(Scan).where(Scan.website_id == site)):
            scan.status = "completed"
        db.commit()
        assert scans.scan_now_status(db, website, account)["reason"] == "limit_reached"
    assert events("limits_bypassed", site) == []


def test_the_test_target_limit_is_never_skipped(client, unlimited, monkeypatch):
    _, _, headers, site, domain = verified_site(client, plan="free")
    monkeypatch.setattr(settings.__class__, "approved_test_targets", property(lambda self: (domain,)))
    monkeypatch.setattr(settings.__class__, "test_target_limit", lambda self, name: 0)
    with SessionLocal() as db:
        from app.models.admin import Admin
        website = db.get(Website, site)
        status = scans.scan_now_status(db, website, db.get(Admin, website.owner_id))
        assert status["allowed"] is False and status["limit_info"]["message"].startswith("Test target limit reached")
