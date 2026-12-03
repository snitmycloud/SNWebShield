"""Audit history order. The Windows clock can give two events the same time; the history must still show them in the order they happened."""
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from account_helpers import account_headers
from app.db.session import SessionLocal
from app.main import app
from app.services import job_engine as engine

W = "/api/v1/websites"
FROZEN = datetime(2026, 12, 3, 8, 0, tzinfo=UTC)


def test_events_in_the_same_clock_tick_keep_their_order_in_the_history(monkeypatch):
    monkeypatch.setattr(engine, "utc_now", lambda: FROZEN)
    with TestClient(app) as client:
        _, _, admin = account_headers(client, "admin")
        site = client.post(W, headers=admin, json={"domain": "tick.example.org"}).json()
        for number in range(5):     # separate commits, like separate requests
            with SessionLocal() as db:
                engine.event(db, "alert_sent", resource_id=site["id"], detail={"days": number})
                db.commit()
        history = client.get(f"{W}/{site['id']}/audit", headers=admin).json()["events"]
    assert [e["detail"].get("days") for e in history[:5]] == [4, 3, 2, 1, 0]
    assert history[-1]["action"] == "website_added"


def test_a_clock_set_back_by_a_lot_is_recorded_as_it_reads(monkeypatch):
    monkeypatch.setattr(engine, "utc_now", lambda: FROZEN)
    assert engine._event_time() >= FROZEN
    earlier = FROZEN - timedelta(hours=1)
    monkeypatch.setattr(engine, "utc_now", lambda: earlier)
    assert engine._event_time() == earlier      # only ties and tiny steps are adjusted: real times are never rewritten
