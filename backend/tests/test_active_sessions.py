"""Settings > Active sessions: list, end one, sign out everywhere; every change is in the sign-in audit log. And: a sign-in never reuses a
session value the browser brought with it (no session fixation)."""
import hashlib

import pytest
from fastapi.testclient import TestClient

from account_helpers import PASSWORD, account_headers, login, session_headers
from app.db.session import SessionLocal
from app.main import app
from app.models.security import AuthEvent
from app.models.session import AccountSession
from app.services import sessions

A = "/api/v1/auth"
CHROME_WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
FIREFOX_ANDROID = "Mozilla/5.0 (Android 14; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0"


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def sign_in(client, email, agent):
    response = client.post(f"{A}/login", headers={"User-Agent": agent}, json={"email": email, "password": PASSWORD})
    assert response.status_code == 200
    return session_headers(response)


def events(account_id, kind):
    with SessionLocal() as db:
        return [e.detail for e in db.query(AuthEvent).filter(AuthEvent.admin_id == account_id, AuthEvent.event_type == kind)]


# --- session fixation ----------------------------------------------------------------------------------------------------------------------

def test_a_sign_in_always_starts_a_new_session_and_never_adopts_the_one_the_browser_brought(client):
    account_id, email, existing = account_headers(client)
    planted = "attacker-chosen-value-0123456789abcdefghijklmnopqrs"
    for brought in (f"{sessions.cookie_name()}={planted}", existing["Cookie"]):
        response = client.post(f"{A}/login", headers={"Cookie": brought}, json={"email": email, "password": PASSWORD})
        fresh = response.cookies.get(sessions.cookie_name())
        assert fresh and fresh not in (planted, existing["Cookie"].split("=", 1)[1])
    with SessionLocal() as db:
        rows = db.query(AccountSession).filter(AccountSession.account_id == account_id).all()
        assert len({r.id for r in rows}) == len(rows) == 3                                  # three sign-ins, three different sessions
        assert hashlib.sha256(planted.encode()).hexdigest() not in {r.token_sha256 for r in rows}
    assert client.get(f"{A}/me", headers={"Cookie": f"{sessions.cookie_name()}={planted}"}).status_code == 401


# --- the list ------------------------------------------------------------------------------------------------------------------------------

def test_the_list_shows_this_accounts_live_sessions_this_one_first_and_no_secrets(client):
    account_id, email, _ = account_headers(client)
    phone = sign_in(client, email, FIREFOX_ANDROID)
    here = sign_in(client, email, CHROME_WINDOWS)
    _, _, stranger = account_headers(client)
    listed = client.get(f"{A}/sessions", headers=here)
    assert listed.status_code == 200
    body = listed.json()
    assert (body["idle_minutes"], body["max_hours"]) == (30, 12)
    rows = body["sessions"]
    assert len(rows) == 3 and rows[0]["current"] and rows[0]["device"] == "Chrome on Windows"
    assert "Firefox on Android" in [r["device"] for r in rows] and sum(r["current"] for r in rows) == 1
    for secret in (here["Cookie"].split("=", 1)[1], here["X-CSRF-Token"], phone["Cookie"].split("=", 1)[1], phone["X-CSRF-Token"]):
        assert secret not in listed.text
    assert set(rows[0]) == {"id", "current", "device", "ip", "started_at", "last_used_at", "ends_at"}
    assert len(client.get(f"{A}/sessions", headers=stranger).json()["sessions"]) == 1      # only its own
    client.post(f"{A}/logout", headers=phone)
    assert len(client.get(f"{A}/sessions", headers=here).json()["sessions"]) == 2          # ended ones are not listed


@pytest.mark.parametrize("agent, shown", [
    (CHROME_WINDOWS, "Chrome on Windows"), (FIREFOX_ANDROID, "Firefox on Android"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15", "Safari on Mac"),
    ("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 Edg/131.0", "Edge on Windows"),
    ("<script>alert(1)</script>", "Unknown browser"), ("", "Unknown browser"),
])
def test_the_device_is_named_from_a_fixed_list_never_the_raw_text(agent, shown):
    assert sessions.device(agent) == shown


# --- ending sessions -----------------------------------------------------------------------------------------------------------------------

def test_ending_another_device_signs_only_that_device_out_and_is_audited(client):
    account_id, email, here = account_headers(client)
    other = sign_in(client, email, FIREFOX_ANDROID)
    target = next(r["id"] for r in client.get(f"{A}/sessions", headers=here).json()["sessions"] if not r["current"])
    ended = client.post(f"{A}/sessions/{target}/end", headers=here)
    assert ended.status_code == 200 and ended.json() == {"ended": 1, "signed_out": False}
    assert client.get(f"{A}/me", headers=other).status_code == 401 and client.get(f"{A}/me", headers=here).status_code == 200
    assert events(account_id, "session_ended") == [{"session_id": target, "this_device": False, "device": "Firefox on Android"}]
    assert client.post(f"{A}/sessions/{target}/end", headers=here).status_code == 404          # already ended


def test_ending_this_device_signs_out_here(client):
    _, _, here = account_headers(client)
    current = client.get(f"{A}/sessions", headers=here).json()["sessions"][0]["id"]
    ended = client.post(f"{A}/sessions/{current}/end", headers=here)
    assert ended.json()["signed_out"] is True and "max-age=0" in ended.headers["set-cookie"].lower()
    assert client.get(f"{A}/me", headers=here).status_code == 401


def test_nobody_can_end_or_even_find_someone_elses_session(client):
    _, _, mine = account_headers(client)
    _, _, theirs = account_headers(client)
    their_id = client.get(f"{A}/sessions", headers=theirs).json()["sessions"][0]["id"]
    for path in (f"{A}/sessions/{their_id}/end", f"{A}/sessions/does-not-exist/end"):
        refused = client.post(path, headers=mine)
        assert refused.status_code == 404 and refused.json()["detail"] == "This session was not found, or it has already ended."
    assert client.get(f"{A}/me", headers=theirs).status_code == 200


def test_sign_out_everywhere_ends_every_session_including_this_one_and_is_audited(client):
    account_id, email, here = account_headers(client)
    others = [sign_in(client, email, agent) for agent in (CHROME_WINDOWS, FIREFOX_ANDROID)]
    _, _, stranger = account_headers(client)
    done = client.post(f"{A}/sessions/end-all", headers=here)
    assert done.status_code == 200 and done.json() == {"ended": 3, "signed_out": True}
    assert "max-age=0" in done.headers["set-cookie"].lower()
    assert all(client.get(f"{A}/me", headers=h).status_code == 401 for h in [here, *others])
    assert client.get(f"{A}/me", headers=stranger).status_code == 200
    assert events(account_id, "sessions_ended_all") == [{"sessions_ended": 3}]


def test_ending_sessions_needs_the_csrf_value_and_a_sign_in(client):
    _, _, here = account_headers(client)
    current = client.get(f"{A}/sessions", headers=here).json()["sessions"][0]["id"]
    cookie_only = {"Cookie": here["Cookie"]}
    assert client.post(f"{A}/sessions/end-all", headers=cookie_only).status_code == 403
    assert client.post(f"{A}/sessions/{current}/end", headers=cookie_only).status_code == 403
    assert client.post(f"{A}/sessions/end-all", headers={**here, "Origin": "https://evil.example"}).status_code == 403
    assert client.get(f"{A}/sessions").status_code == 401
    assert client.get(f"{A}/me", headers=here).status_code == 200


def test_password_change_reset_and_disable_record_how_many_sessions_ended(client):
    account_id, email, here = account_headers(client)
    sign_in(client, email, FIREFOX_ANDROID)
    changed = client.post(f"{A}/change-password", headers=here, json={"current_password": PASSWORD, "new_password": "Another-strong-pass-456!"})
    assert changed.status_code == 200
    assert events(account_id, "password_changed") == [{"sessions_ended": 2}]
    _, _, admin = account_headers(client, role="admin")
    assert client.post(f"/api/v1/admin/users/{account_id}/disable", headers=admin).status_code == 200
    assert events(account_id, "account_disabled")[0]["sessions_ended"] == 1


def test_the_new_security_events_are_append_only_like_every_sign_in_event(client):
    account_id, _, here = account_headers(client)
    client.post(f"{A}/sessions/end-all", headers=here)
    with SessionLocal() as db:
        row = db.query(AuthEvent).filter(AuthEvent.event_type == "sessions_ended_all").one()
        row.reason = "changed"
        with pytest.raises(ValueError):
            db.commit()
