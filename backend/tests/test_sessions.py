"""Cookie sessions, CSRF and the Origin check (application track, step 1)."""
import hashlib

import pytest
from fastapi.testclient import TestClient

from account_helpers import PASSWORD, account_headers, latest_link_token, login, make_account, session_headers
from app.core.config import settings
from app.db.session import SessionLocal
from app.main import app
from app.models.session import AccountSession
from app.services import sessions

A = "/api/v1/auth"
GOOD_ORIGIN = "http://localhost:5173"      # CORS_ORIGINS in conftest
EVIL = "https://evil.example"


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def cookie_line(response):
    return next(v for k, v in response.headers.multi_items() if k.lower() == "set-cookie")


def rows(account_id):
    with SessionLocal() as db:
        return list(db.query(AccountSession).filter(AccountSession.account_id == account_id).order_by(AccountSession.created_at))


def test_sign_in_sets_an_httponly_lax_cookie_and_gives_the_page_no_credential(client):
    _, email = make_account()
    response = client.post(f"{A}/login", json={"email": email, "password": PASSWORD})
    line = cookie_line(response).lower()
    token = response.cookies.get("snws_session")
    assert line.startswith("snws_session=") and "httponly" in line and "samesite=lax" in line and "path=/" in line
    assert "secure" not in line                                   # development over http://127.0.0.1
    assert set(response.json()) == {"csrf_token", "expires_at", "idle_minutes", "admin", "mfa_setup_required"} and response.json()["idle_minutes"] == 30
    assert token not in response.text and response.json()["csrf_token"] != token


def test_only_a_hash_of_the_session_is_stored(client):
    account_id, email = make_account()
    token = login(client, email)["Cookie"].split("=", 1)[1]
    [row] = rows(account_id)
    assert row.token_sha256 == hashlib.sha256(token.encode()).hexdigest()
    assert token not in str(vars(row))


def test_in_production_the_cookie_is_secure_with_the_host_prefix(client, monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")
    _, email = make_account()
    response = client.post(f"{A}/login", json={"email": email, "password": PASSWORD})
    line = cookie_line(response).lower()
    assert line.startswith("__host-snws_session=") and "secure" in line and "httponly" in line and "samesite=lax" in line and "domain=" not in line
    assert client.get(f"{A}/me", headers=session_headers(response)).status_code == 200


def test_a_change_needs_the_csrf_value_of_this_very_session_but_reading_does_not(client):
    _, _, headers = account_headers(client)
    _, _, other = account_headers(client)
    cookie = {"Cookie": headers["Cookie"]}
    assert client.get("/api/v1/websites", headers=cookie).status_code == 200
    for csrf in (None, "", "0" * 64, other["X-CSRF-Token"]):
        sent = {**cookie, **({"X-CSRF-Token": csrf} if csrf is not None else {})}
        refused = client.post("/api/v1/websites", headers=sent, json={"domain": "csrf.example.com"})
        assert refused.status_code == 403 and refused.json()["detail"]["code"] == "csrf"
        assert client.put("/api/v1/alerts/preferences/new_open_port", headers=sent, json={"enabled": False}).status_code == 403
    assert client.post("/api/v1/websites", headers=headers, json={"domain": "csrf.example.com"}).status_code == 201


def test_requests_from_another_site_are_refused_even_with_valid_credentials(client):
    _, email, headers = account_headers(client)
    for extra in ({"Origin": EVIL}, {"Origin": "null"}, {"Sec-Fetch-Site": "cross-site"}):
        refused = client.post("/api/v1/websites", headers={**headers, **extra}, json={"domain": "o.example.com"})
        assert refused.status_code == 403 and refused.json()["detail"]["code"] == "origin_refused"
        assert client.post(f"{A}/login", headers=extra, json={"email": email, "password": PASSWORD}).status_code == 403
    assert client.post("/api/v1/websites", headers={**headers, "Origin": GOOD_ORIGIN, "Sec-Fetch-Site": "same-site"}, json={"domain": "o.example.com"}).status_code == 201
    assert client.get("/api/v1/websites", headers={**headers, "Origin": EVIL}).status_code == 200      # reading is not a change (CORS keeps the answer from the other site)
    assert client.post("/api/v1/billing/webhook", headers={"Origin": EVIL}, content=b"{}").json().get("detail", {}) != {
        "code": "origin_refused", "message": "This request came from a page we do not trust, so it was refused."}      # Razorpay signs its own


def test_the_browser_may_send_the_csrf_header_and_put_from_the_app(client):
    answer = client.options("/api/v1/alerts/preferences/x", headers={"Origin": GOOD_ORIGIN, "Access-Control-Request-Method": "PUT",
                                                                     "Access-Control-Request-Headers": "x-csrf-token,content-type"})
    assert answer.status_code == 200 and answer.headers["access-control-allow-credentials"] == "true"
    assert answer.headers["access-control-allow-origin"] == GOOD_ORIGIN


def test_the_app_can_ask_whether_it_is_signed_in(client):
    _, _, headers = account_headers(client)
    again = client.get(f"{A}/session", headers={"Cookie": headers["Cookie"]})
    assert again.status_code == 200 and again.json()["csrf_token"] == headers["X-CSRF-Token"]
    assert client.get(f"{A}/session").status_code == 401


def test_sign_out_ends_the_session_and_removes_the_cookie(client):
    account_id, _, headers = account_headers(client)
    out = client.post(f"{A}/logout", headers=headers)
    assert out.status_code == 204 and "max-age=0" in cookie_line(out).lower()
    assert client.get(f"{A}/me", headers=headers).status_code == 401
    assert [r.end_reason for r in rows(account_id)] == ["logout"]


def test_a_password_change_ends_every_session_and_starts_one_new_one(client):
    account_id, email, first = account_headers(client)
    second = login(client, email)
    changed = client.post(f"{A}/change-password", headers=first, json={"current_password": PASSWORD, "new_password": "Another-strong-pass-456!"})
    assert changed.status_code == 200, changed.text
    assert client.get(f"{A}/me", headers=first).status_code == 401 and client.get(f"{A}/me", headers=second).status_code == 401
    assert client.get(f"{A}/me", headers=session_headers(changed)).status_code == 200
    assert sorted(r.end_reason or "live" for r in rows(account_id)) == ["live", "password_changed", "password_changed"]


def test_a_password_reset_ends_every_session(client):
    account_id, email, headers = account_headers(client)
    client.post(f"{A}/forgot-password", json={"email": email})
    token = latest_link_token(email, "reset-password")
    assert client.post(f"{A}/reset-password", json={"token": token, "new_password": "Another-strong-pass-456!"}).status_code == 200
    assert client.get(f"{A}/me", headers=headers).status_code == 401
    assert [r.end_reason for r in rows(account_id)] == ["password_reset"]


def test_disabling_an_account_ends_its_sessions(client):
    _, _, admin = account_headers(client, role="admin")
    user_id, _, user = account_headers(client)
    assert client.post(f"/api/v1/admin/users/{user_id}/disable", headers=admin).status_code == 200
    assert client.get(f"{A}/me", headers=user).status_code == 401
    assert [r.end_reason for r in rows(user_id)] == ["account_disabled"]


def test_the_session_value_is_not_kept_anywhere_the_page_could_read_it():
    assert sessions.cookie_name() == "snws_session"
    with TestClient(app) as client:
        _, email = make_account()
        response = client.post(f"{A}/login", json={"email": email, "password": PASSWORD})
        me = client.get(f"{A}/me", headers=session_headers(response))
        assert response.cookies.get("snws_session") not in me.text
