"""A session is valid only while it is live: not ended, not idle for 30 minutes, not older than 12 hours, for an active account whose role and
password have not changed since it started."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.main import app
from app.models import Admin
from app.models.session import AccountSession
from test_auth import create_admin_and_login

ME = "/api/v1/auth/me"


def only_session(admin_id):
    with SessionLocal() as db:
        return db.query(AccountSession).filter(AccountSession.account_id == admin_id).one().id


def change(session_id, **values):
    with SessionLocal() as db:
        row = db.get(AccountSession, session_id)
        for key, value in values.items():
            setattr(row, key, value)
        db.commit()


@pytest.mark.parametrize("state, reason", [
    ({"last_seen_at": lambda: utc_now() - timedelta(minutes=settings.session_idle_minutes, seconds=1)}, "idle"),
    ({"expires_at": lambda: utc_now() - timedelta(seconds=1)}, "expired"),
    ({"ended_at": lambda: utc_now(), "end_reason": lambda: "logout"}, "logout"),
])
def test_a_session_that_is_idle_too_old_or_ended_is_refused_and_stays_ended(state, reason):
    with TestClient(app) as client:
        admin, headers = create_admin_and_login(client)
        session_id = only_session(admin.id)
        change(session_id, **{k: v() for k, v in state.items()})
        assert client.get(ME, headers=headers).status_code == 401
        change(session_id, last_seen_at=utc_now(), expires_at=utc_now() + timedelta(hours=1))   # an ended session never comes back
        assert client.get(ME, headers=headers).status_code == 401
        with SessionLocal() as db:
            assert db.get(AccountSession, session_id).end_reason == reason


def test_the_session_limits_are_30_minutes_idle_and_12_hours_in_all():
    assert (settings.session_idle_minutes, settings.session_max_hours) == (30, 12)
    with TestClient(app) as client:
        admin, _ = create_admin_and_login(client)
        with SessionLocal() as db:
            row = db.get(AccountSession, only_session(admin.id))
            assert abs((row.expires_at - row.created_at) - timedelta(hours=12)) < timedelta(seconds=2)


def test_using_the_app_keeps_the_session_alive_but_background_refreshes_do_not():
    with TestClient(app) as client:
        admin, headers = create_admin_and_login(client)
        session_id = only_session(admin.id)
        earlier = utc_now() - timedelta(minutes=20)
        change(session_id, last_seen_at=earlier)
        assert client.get(ME, headers={**headers, "X-SNWS-Background": "1"}).status_code == 200
        with SessionLocal() as db:
            assert abs(db.get(AccountSession, session_id).last_seen_at - earlier.replace(tzinfo=None)) < timedelta(seconds=1)
        assert client.get(ME, headers=headers).status_code == 200
        with SessionLocal() as db:
            assert utc_now().replace(tzinfo=None) - db.get(AccountSession, session_id).last_seen_at < timedelta(seconds=5)


def test_deactivating_an_account_ends_its_sessions():
    with TestClient(app) as client:
        admin, headers = create_admin_and_login(client)
        with SessionLocal() as db:
            db.get(Admin, admin.id).is_active = False
            db.commit()
        assert client.get(ME, headers=headers).status_code == 401


def test_unknown_email_is_rejected():
    with TestClient(app) as client:
        result = client.post("/api/v1/auth/login", json={"email": "unknown@example.com", "password": "Synthetic-password-123!"})
        assert result.status_code == 401
        assert result.json()["detail"] == "Incorrect email or password"
