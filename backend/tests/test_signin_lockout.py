"""Sign-in lockout: the message, what lifts it, and the development-only command that clears it for one account."""
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.cli import clear_lockout
from app.core import environment
from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.main import app
from app.models.admin import Admin
from app.models.jobs import ExecutionEvent
from app.models.security import AuthEvent
from app.services import auth_audit
from account_helpers import PASSWORD, make_account

BAD = "wrong-password-value-1!"


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def attempt(client, email, password=PASSWORD):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def lock(client, email):
    for _ in range(settings.login_max_failures):
        assert attempt(client, email, BAD).status_code == 401


def test_the_message_says_how_long_and_is_the_same_for_an_unknown_email(client):
    _, email = make_account("user")
    lock(client, email)
    lock(client, "nobody@example.com")
    known, unknown = attempt(client, email), attempt(client, "nobody@example.com")
    assert known.status_code == unknown.status_code == 429
    assert known.json()["detail"]["code"] == "sign_in_locked" and known.json()["detail"]["used"] == "Too many failed attempts."
    words = ("code", "limit", "used", "next", "upgrade", "hint")
    assert [unknown.json()["detail"][k] for k in words] == [known.json()["detail"][k] for k in words]
    assert set(unknown.json()["detail"]) == set(known.json()["detail"])


def test_trying_again_while_locked_does_not_extend_the_lock(client, monkeypatch):
    _, email = make_account("user")
    lock(client, email)
    start = utc_now()
    monkeypatch.setattr(auth_audit, "utc_now", lambda: start + timedelta(minutes=14, seconds=30))
    last = attempt(client, email)
    assert last.status_code == 429 and 0 < int(last.headers["Retry-After"]) <= 60
    until = datetime.fromisoformat(last.json()["detail"]["available_at"])
    assert until.second == 0 and 0 < (until - utc_now()).total_seconds() <= 120
    monkeypatch.setattr(auth_audit, "utc_now", lambda: start + timedelta(minutes=15, seconds=5))
    assert attempt(client, email).status_code == 200


def test_a_password_reset_lifts_the_lock(client):
    account_id, email = make_account("user")
    lock(client, email)
    with SessionLocal() as db:
        auth_audit.record(db, "password_reset", email, "testclient", admin_id=account_id)
        db.commit()
    assert attempt(client, email).status_code == 200


def test_the_command_clears_one_account_only_and_is_audited(client, capsys):
    account_id, email = make_account("user")
    _, other = make_account("user")
    lock(client, email)
    lock(client, other)
    with SessionLocal() as db:
        before = db.get(Admin, account_id).password_hash
        events = db.query(AuthEvent).count()
    assert clear_lockout.main(["--email", email.upper()]) == 0
    output = capsys.readouterr().out
    with SessionLocal() as db:
        assert db.get(Admin, account_id).password_hash == before and before not in output
        assert db.query(AuthEvent).count() == events        # nothing added to or removed from the sign-in log
        row = db.scalar(select(ExecutionEvent).where(ExecutionEvent.action == auth_audit.LOCKOUT_CLEARED))
        assert row.detail["account_id"] == account_id and email not in str(row.detail)
    assert attempt(client, other).status_code == 429
    assert attempt(client, email).status_code == 200
    lock(client, email)                                    # the limit still applies afterwards
    assert attempt(client, email).status_code == 429


def test_the_command_removes_only_that_accounts_failures_from_the_address_limit(client):
    _, email = make_account("user")
    lock(client, email)
    for index in range(settings.login_max_failures * 3):
        attempt(client, f"stuff-{index}@example.com", BAD)
    assert attempt(client, email).status_code == 429
    with SessionLocal() as db:
        clear_lockout.clear(db, email)
    assert attempt(client, email).status_code == 200
    for index in range(settings.login_max_failures):
        attempt(client, f"more-{index}@example.com", BAD)
    assert attempt(client, "another@example.com", BAD).status_code == 429


def test_the_command_refuses_production_and_unknown_accounts(client, monkeypatch, capsys):
    _, email = make_account("user")
    assert clear_lockout.main(["--email", "nobody@example.com"]) == 1
    lock(client, email)
    with monkeypatch.context() as patch:
        patch.setattr(environment, "is_production", lambda: True)
        assert clear_lockout.main(["--email", email]) == 3
    with SessionLocal() as db:
        assert db.query(ExecutionEvent).filter_by(action=auth_audit.LOCKOUT_CLEARED).count() == 0
        clear_lockout.clear(db, email)
    monkeypatch.setattr(environment, "is_production", lambda: True)   # an event left from development is ignored
    assert attempt(client, email).status_code == 429
