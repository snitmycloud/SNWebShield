"""Change email: password and two-factor, both addresses confirm, sessions end, and nothing reveals who has an account."""
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.admin import Admin, EmailChange
from app.models.security import AuthEvent
from account_helpers import PASSWORD, account_headers, enroll_mfa, latest_link_token, make_account, outbox_messages, totp_now
from test_monitor import client  # noqa: F401  (fixture)

E = "/api/v1/auth/email-change"


def ask(client, headers, new, password=PASSWORD, code=""):
    return client.post(E, headers=headers, json={"new_email": new, "password": password, "code": code})


def fresh(prefix="new"):
    return f"{prefix}-{uuid4().hex[:10]}@example.com"


def link(address):
    return latest_link_token(address, "confirm-email-change")


def use(client, token, what="confirm"):
    return client.post(f"{E}/{what}", json={"token": token})


def email_of(account_id):
    with SessionLocal() as db:
        return db.get(Admin, account_id).email


def events(account_id):
    with SessionLocal() as db:
        return [e.event_type for e in db.scalars(select(AuthEvent).where(AuthEvent.admin_id == account_id).order_by(AuthEvent.id))]


@pytest.mark.parametrize("order", [("old", "new"), ("new", "old")])
def test_it_changes_only_after_both_addresses_confirm_and_signs_out_everywhere(client, order):
    account_id, old, headers = account_headers(client)
    new = fresh()
    assert ask(client, headers, new.upper()).status_code == 202
    tokens = {"old": link(old), "new": link(new)}
    first = use(client, tokens[order[0]])
    assert first.status_code == 200 and first.json()["status"] == "waiting" and email_of(account_id) == old
    done = use(client, tokens[order[1]])
    assert done.json()["status"] == "changed" and email_of(account_id) == new
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
    client.cookies.clear()
    assert client.post("/api/v1/auth/login", json={"email": old, "password": PASSWORD}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": new, "password": PASSWORD}).status_code == 200
    for address in (old, new):
        assert any("was changed" in m["Subject"] for m in outbox_messages(address))
    assert {"email_change_requested", "email_change_confirmed", "email_changed"} <= set(events(account_id))
    assert use(client, tokens["old"]).status_code == 400 and use(client, tokens["new"]).status_code == 400


def test_one_side_alone_never_changes_it_even_twice(client):
    account_id, old, headers = account_headers(client)
    new = fresh()
    ask(client, headers, new)
    token = link(new)
    assert use(client, token).status_code == 200 and use(client, token).status_code == 400
    assert email_of(account_id) == old and client.get(E, headers=headers).json()["pending"]["old_confirmed"] is False


def test_the_password_is_needed_and_wrong_ones_lead_to_the_lockout(client):
    account_id, _, headers = account_headers(client)
    for _ in range(settings.login_max_failures):
        assert ask(client, headers, fresh(), password="wrong-password-123!").status_code == 400
    assert ask(client, headers, fresh()).status_code == 429
    with SessionLocal() as db:
        assert db.get(EmailChange, account_id) is None


def test_with_two_factor_on_a_code_is_needed_too(client):
    account_id, _, headers = account_headers(client)
    with SessionLocal() as db:
        enroll_mfa(db, account_id)
        db.commit()
    assert ask(client, headers, fresh()).status_code == 400
    assert ask(client, headers, fresh(), code=totp_now()).status_code == 202


def test_an_address_that_already_has_an_account_looks_exactly_the_same(client):
    _, taken = make_account()
    answers = []
    for target in (taken, fresh()):
        _, old, headers = account_headers(client)
        made = ask(client, headers, target)
        body = made.json()["pending"]
        answers.append((made.status_code, sorted(body), body["old_confirmed"], body["new_confirmed"]))
        mine = outbox_messages(old)[-1]
        assert "confirm-email-change?token=" in mine.get_body(preferencelist=("plain",)).get_content()
        assert use(client, link(old)).json() == {"status": "waiting", "message": "Confirmed. Now open the link we sent to the new address."}
    assert answers[0] == answers[1]
    notice = outbox_messages(taken)[-1].get_body(preferencelist=("plain",)).get_content()
    assert "token=" not in notice and "already has an account" in notice


def test_an_address_taken_in_the_meantime_is_not_taken_over(client):
    account_id, old, headers = account_headers(client)
    new = fresh()
    ask(client, headers, new)
    old_token, new_token = link(old), link(new)
    other, _ = make_account(email=new)
    use(client, old_token)
    assert use(client, new_token).status_code == 409
    assert email_of(account_id) == old and email_of(other) == new and client.get(E, headers=headers).json()["pending"] is None


@pytest.mark.parametrize("how", ["stop_link", "settings", "new_password", "expired", "disabled", "newer_request"])
def test_a_stopped_or_outdated_change_can_no_longer_be_confirmed(client, how):
    account_id, old, headers = account_headers(client)
    new = fresh()
    ask(client, headers, new)
    old_token, new_token = link(old), link(new)
    use(client, old_token)
    if how == "stop_link":
        assert use(client, new_token, "stop").json()["status"] == "cancelled"
    elif how == "settings":
        assert client.post(f"{E}/cancel", headers=headers).json()["pending"] is None
    elif how == "new_password":
        assert client.post("/api/v1/auth/change-password", headers=headers,
                           json={"current_password": PASSWORD, "new_password": "Another-strong-pass-456!"}).status_code == 200
    elif how == "newer_request":
        ask(client, headers, fresh())
    else:
        with SessionLocal() as db:
            if how == "expired":
                db.get(EmailChange, account_id).expires_at = utc_now() - timedelta(minutes=1)
            else:
                db.get(Admin, account_id).is_active = False
            db.commit()
    assert use(client, new_token).status_code == 400 and email_of(account_id) == old


def test_old_reset_links_stop_working_after_the_change(client):
    _, old, headers = account_headers(client)
    new = fresh()
    ask(client, headers, new)
    old_token, new_token = link(old), link(new)
    client.post("/api/v1/auth/forgot-password", json={"email": old})
    reset = latest_link_token(old, "reset-password")
    use(client, old_token)
    use(client, new_token)
    assert client.post("/api/v1/auth/reset-password", json={"token": reset, "new_password": "Another-strong-pass-456!"}).status_code == 400


def test_limits_same_address_csrf_and_sign_in(client):
    _, old, headers = account_headers(client)
    assert ask(client, headers, old).status_code == 422
    for _ in range(3):
        assert ask(client, headers, fresh()).status_code == 202
    assert ask(client, headers, fresh()).status_code == 429
    client.cookies.clear()
    assert ask(client, {"Cookie": headers["Cookie"]}, fresh()).status_code == 403
    assert client.get(E).status_code == 401
