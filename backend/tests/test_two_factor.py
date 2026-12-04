"""Two-factor sign-in (application track step 3): setup, the code step, backup codes, enforcement for staff, and the command-line reset."""
import base64
import hashlib

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from pydantic import SecretStr

from account_helpers import (MFA_SECRET, PASSWORD, account_headers, login, make_account, outbox_messages, second_step, session_headers,
                             totp_now)
from app.cli import create_mfa_key, reset_mfa
from app.core import environment
from app.core.config import settings
from app.db.session import SessionLocal
from app.main import app
from app.models.mfa import AccountMfa, LoginChallenge, MfaBackupCode
from app.models.security import AuthEvent
from app.services import mfa

A = "/api/v1/auth"
STAFF = ("admin", "lead_analyst", "analyst")


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def password_step(client, email, password=PASSWORD):
    return client.post(f"{A}/login", json={"email": email, "password": password})


def code_step(client, challenge, code):
    return client.post(f"{A}/login/mfa", json={"challenge": challenge, "code": code})


def events(account_id, kind=None):
    with SessionLocal() as db:
        query = db.query(AuthEvent).filter(AuthEvent.admin_id == account_id)
        if kind:
            query = query.filter(AuthEvent.event_type == kind)
        return [(e.event_type, e.reason, e.detail) for e in query.order_by(AuthEvent.id)]


def set_up(client, headers, password=PASSWORD):
    """Through the real API: show the secret, confirm it, return (secret, backup codes)."""
    shown = client.post(f"{A}/mfa/setup", headers=headers, json={"password": password})
    assert shown.status_code == 200, shown.text
    secret = shown.json()["secret"]
    done = client.post(f"{A}/mfa/enable", headers=headers, json={"code": mfa.code_at(secret, mfa.current_step())})
    assert done.status_code == 200, done.text
    return secret, done.json()["backup_codes"]


def forget_used_step(account_id):
    with SessionLocal() as db:
        db.get(AccountMfa, account_id).last_used_step = None
        db.commit()


# --- the code itself --------------------------------------------------------------------------------------------------------------------------

def test_codes_match_the_published_test_vectors():
    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")      # RFC 6238 appendix B, SHA-1
    for seconds, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")):
        assert mfa.code_at(secret, seconds // 30) == code


def test_a_code_is_good_for_one_step_either_side_and_only_once():
    now = 1_000_000.0
    step = mfa.current_step(now)
    for offset in (-1, 0, 1):
        assert mfa.matching_step(MFA_SECRET, mfa.code_at(MFA_SECRET, step + offset), None, now) == step + offset
    for offset in (-2, 2):
        assert mfa.matching_step(MFA_SECRET, mfa.code_at(MFA_SECRET, step + offset), None, now) is None
    assert mfa.matching_step(MFA_SECRET, mfa.code_at(MFA_SECRET, step), step, now) is None
    for bad in ("", "12345", "1234567", "abcdef", None):
        assert mfa.matching_step(MFA_SECRET, bad, None, now) is None


# --- setup ------------------------------------------------------------------------------------------------------------------------------------

def test_a_customer_turns_it_on_and_gets_ten_codes_once_and_other_sessions_end(client):
    account_id, email, headers = account_headers(client)
    other = login(client, email)
    assert client.get(f"{A}/mfa", headers=headers).json() == {"enabled": False, "required": False, "backup_codes_left": 0, "available": True}
    shown = client.post(f"{A}/mfa/setup", headers=headers, json={"password": PASSWORD}).json()
    assert shown["uri"].startswith("otpauth://totp/SNwebshield:") and shown["secret"] in shown["uri"] and shown["qr_svg"].startswith("<svg")
    assert client.get(f"{A}/mfa", headers=headers).json()["enabled"] is False              # nothing yet
    secret, codes = shown["secret"], None
    done = client.post(f"{A}/mfa/enable", headers=headers, json={"code": mfa.code_at(secret, mfa.current_step())})
    codes = done.json()["backup_codes"]
    assert len(codes) == len(set(codes)) == 10 and all(len(c) == 19 and c.count("-") == 3 for c in codes)
    assert client.get(f"{A}/me", headers=headers).status_code == 200 and client.get(f"{A}/me", headers=other).status_code == 401
    assert client.get(f"{A}/mfa", headers=headers).json()["backup_codes_left"] == 10
    with SessionLocal() as db:
        row = db.get(AccountMfa, account_id)
        assert secret not in row.secret_encrypted and mfa.decrypt(row.secret_encrypted) == secret          # encrypted at rest
        stored = {c.code_sha256 for c in db.query(MfaBackupCode)}
        assert stored == {hashlib.sha256(c.replace("-", "").encode()).hexdigest() for c in codes}          # only hashes
    assert events(account_id, "mfa_enabled") == [("mfa_enabled", "", {"replaced": False, "sessions_ended": 1})]


def test_setup_needs_the_password_and_a_matching_code(client):
    account_id, _, headers = account_headers(client)
    assert client.post(f"{A}/mfa/setup", headers=headers, json={"password": "wrong-password-1!"}).status_code == 400
    shown = client.post(f"{A}/mfa/setup", headers=headers, json={"password": PASSWORD}).json()
    good = mfa.code_at(shown["secret"], mfa.current_step())
    wrong = f"{(int(good) + 1) % 1000000:06d}"
    assert client.post(f"{A}/mfa/enable", headers=headers, json={"code": wrong}).status_code == 400
    assert client.get(f"{A}/mfa", headers=headers).json()["enabled"] is False
    assert [reason for _, reason, _ in events(account_id, "mfa_failure")] == ["settings_confirmation", "setup_code"]


def test_without_a_valid_key_nothing_is_stored_and_the_message_says_what_to_do(client, monkeypatch):
    _, _, headers = account_headers(client)
    monkeypatch.setattr(settings, "mfa_encryption_key", SecretStr(""))
    refused = client.post(f"{A}/mfa/setup", headers=headers, json={"password": PASSWORD})
    assert refused.status_code == 503 and "create_mfa_key" in refused.json()["detail"]["message"]
    assert client.get(f"{A}/mfa", headers=headers).json()["available"] is False
    with SessionLocal() as db:
        assert db.query(AccountMfa).count() == 0


# --- signing in -------------------------------------------------------------------------------------------------------------------------------

def test_the_password_alone_signs_nobody_in(client):
    account_id, email = make_account("user", two_factor=True)
    first = password_step(client, email)
    assert first.status_code == 200 and set(first.json()) == {"mfa_required", "challenge", "expires_in"} and first.json()["expires_in"] == 300
    assert not first.cookies and "set-cookie" not in first.headers
    challenge = first.json()["challenge"]
    assert client.get(f"{A}/me", headers={"Cookie": f"snws_session={challenge}"}).status_code == 401      # it is not a session
    assert events(account_id) == []                                                                       # and not yet a successful sign-in
    done = code_step(client, challenge, totp_now())
    assert done.status_code == 200 and client.get(f"{A}/me", headers=session_headers(done)).status_code == 200
    assert events(account_id, "login_success")[0][2]["second_factor"] == "totp"
    assert code_step(client, challenge, totp_now()).status_code == 401                                    # the step is used up


def test_the_same_code_cannot_be_used_twice(client):
    account_id, email = make_account("user", two_factor=True)
    code = totp_now()
    assert code_step(client, password_step(client, email).json()["challenge"], code).status_code == 200
    again = code_step(client, password_step(client, email).json()["challenge"], code)
    assert again.status_code == 401 and again.json()["detail"]["code"] == "mfa_bad_code"


def test_a_backup_code_works_once_in_any_writing_and_is_audited(client):
    account_id, email, headers = account_headers(client)
    _, codes = set_up(client, headers)
    typed = codes[0].lower().replace("-", " ")
    done = code_step(client, password_step(client, email).json()["challenge"], typed)
    assert done.status_code == 200, done.text
    assert code_step(client, password_step(client, email).json()["challenge"], codes[0]).status_code == 401
    assert events(account_id, "mfa_backup_used") == [("mfa_backup_used", "", {"codes_left": 9})]
    assert events(account_id, "login_success")[-1][2]["second_factor"] == "backup"


def test_a_sign_in_step_dies_after_five_wrong_codes_and_wrong_codes_lock_the_account_like_wrong_passwords(client, monkeypatch):
    monkeypatch.setattr(settings, "login_max_failures", 50)
    _, email = make_account("user", two_factor=True)
    challenge = password_step(client, email).json()["challenge"]
    for _ in range(5):
        assert code_step(client, challenge, "000000" if totp_now() != "000000" else "000001").status_code == 401
    assert code_step(client, challenge, totp_now()).json()["detail"]["code"] == "mfa_challenge_expired"
    monkeypatch.setattr(settings, "login_max_failures", 5)
    locked = password_step(client, email)
    assert locked.status_code == 429 and "Too many failed attempts" in locked.json()["detail"]["message"]


def test_a_sign_in_step_ends_after_five_minutes_or_a_password_change_or_disable(client):
    from datetime import timedelta
    from app.core.time import utc_now
    from app.models import Admin
    account_id, email = make_account("user", two_factor=True)
    changes = (lambda db: setattr(db.query(LoginChallenge).order_by(LoginChallenge.created_at.desc()).first(), "expires_at", utc_now() - timedelta(seconds=1)),
               lambda db: setattr(db.get(Admin, account_id), "password_changed_at", utc_now() + timedelta(seconds=1)),
               lambda db: setattr(db.get(Admin, account_id), "is_active", False))
    for change in changes:
        challenge = password_step(client, email).json().get("challenge")
        with SessionLocal() as db:
            change(db)
            db.commit()
        assert code_step(client, challenge, totp_now()).status_code == 401
        with SessionLocal() as db:
            db.get(Admin, account_id).password_changed_at = None
            db.commit()


def test_a_password_reset_does_not_turn_it_off(client):
    from account_helpers import latest_link_token
    _, email = make_account("user", two_factor=True)
    client.post(f"{A}/forgot-password", json={"email": email})
    token = latest_link_token(email, "reset-password")
    assert client.post(f"{A}/reset-password", json={"token": token, "new_password": "Another-strong-pass-456!"}).status_code == 200
    assert password_step(client, email, "Another-strong-pass-456!").json()["mfa_required"] is True


def test_a_wrong_key_never_accepts_a_code_but_a_backup_code_still_works(client, monkeypatch):
    account_id, email, headers = account_headers(client)
    secret, codes = set_up(client, headers)
    monkeypatch.setattr(settings, "mfa_encryption_key", SecretStr(Fernet.generate_key().decode()))
    forget_used_step(account_id)
    refused = code_step(client, password_step(client, email).json()["challenge"], mfa.code_at(secret, mfa.current_step()))
    assert refused.status_code == 503 and "backup code" in refused.json()["detail"]["message"]
    assert code_step(client, password_step(client, email).json()["challenge"], codes[1]).status_code == 200


# --- staff must have it ------------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("role", STAFF)
def test_staff_without_it_can_only_set_it_up_or_sign_out(client, role):
    _, email = make_account(role, two_factor=False)
    response = password_step(client, email)
    assert response.status_code == 200 and response.json()["mfa_setup_required"] is True
    headers = session_headers(response)
    for method, path in (("get", "/api/v1/websites"), ("get", f"{A}/sessions"), ("get", f"{A}/me/plan"), ("get", "/api/v1/alerts/preferences"),
                         ("get", "/api/v1/admin/users"), ("get", "/api/v1/billing"), ("post", f"{A}/sessions/end-all")):
        refused = getattr(client, method)(path, headers=headers)
        assert refused.status_code == 403 and refused.json()["detail"]["code"] == "mfa_setup_required", path
    refused = client.post(f"{A}/change-password", headers=headers, json={"current_password": PASSWORD, "new_password": "Another-strong-pass-456!"})
    assert refused.json()["detail"]["code"] == "mfa_setup_required"
    assert client.get(f"{A}/me", headers=headers).status_code == 200 and client.get(f"{A}/session", headers=headers).json()["mfa_setup_required"] is True
    set_up(client, headers)
    assert client.get("/api/v1/websites", headers=headers).status_code == 200
    assert client.post(f"{A}/logout", headers=headers).status_code == 204


def test_a_customer_who_becomes_staff_must_set_it_up(client):
    from app.models import Admin
    account_id, email, headers = account_headers(client)
    with SessionLocal() as db:
        db.get(Admin, account_id).role = "analyst"
        db.commit()
    assert client.get("/api/v1/websites", headers=headers).status_code == 401              # the old session ends with the role change
    assert password_step(client, email).json()["mfa_setup_required"] is True


@pytest.mark.parametrize("role", STAFF)
def test_staff_cannot_turn_it_off_but_can_move_to_a_new_phone(client, role):
    account_id, email, headers = account_headers(client, role=role)
    refused = client.post(f"{A}/mfa/disable", headers=headers, json={"password": PASSWORD, "code": totp_now()})
    assert refused.status_code == 403 and refused.json()["detail"]["code"] == "mfa_required_for_role"
    forget_used_step(account_id)
    assert client.post(f"{A}/mfa/setup", headers=headers, json={"password": PASSWORD}).status_code == 400          # a working setup needs a code too
    shown = client.post(f"{A}/mfa/setup", headers=headers, json={"password": PASSWORD, "code": totp_now()}).json()
    forget_used_step(account_id)
    second = password_step(client, email)
    assert second_step(client, second).status_code == 200                       # the OLD authenticator still works until the new one is confirmed
    done = client.post(f"{A}/mfa/enable", headers=headers, json={"code": mfa.code_at(shown["secret"], mfa.current_step())})
    assert done.status_code == 200 and events(account_id, "mfa_enabled")[-1][2]["replaced"] is True


def test_a_customer_turns_it_off_with_password_and_code(client):
    account_id, email, headers = account_headers(client)
    secret, codes = set_up(client, headers)
    assert client.post(f"{A}/mfa/disable", headers=headers, json={"password": PASSWORD, "code": "000000"}).status_code == 400
    assert client.post(f"{A}/mfa/disable", headers=headers, json={"password": "wrong-password-1!", "code": codes[0]}).status_code == 400
    done = client.post(f"{A}/mfa/disable", headers=headers, json={"password": PASSWORD, "code": codes[0]})
    assert done.status_code == 200, done.text
    assert "mfa_required" not in password_step(client, email).json()
    with SessionLocal() as db:
        assert db.query(AccountMfa).count() == 0 and db.query(MfaBackupCode).count() == 0
    assert [e[0] for e in events(account_id, "mfa_disabled")] == ["mfa_disabled"]


def test_new_backup_codes_replace_the_old_ones(client):
    account_id, email, headers = account_headers(client)
    _, old = set_up(client, headers)
    new = client.post(f"{A}/mfa/backup-codes", headers=headers, json={"password": PASSWORD, "code": old[0]})
    assert new.status_code == 200 and not set(new.json()["backup_codes"]) & set(old)
    assert code_step(client, password_step(client, email).json()["challenge"], old[1]).status_code == 401
    assert [e[0] for e in events(account_id, "mfa_codes_renewed")] == ["mfa_codes_renewed"]


def test_changing_two_factor_settings_needs_the_csrf_value(client):
    _, _, headers = account_headers(client)
    for path in ("mfa/setup", "mfa/enable", "mfa/disable", "mfa/backup-codes"):
        assert client.post(f"{A}/{path}", headers={"Cookie": headers["Cookie"]}, json={"password": PASSWORD, "code": "123456"}).status_code in (403, 422)


# --- the command-line reset ---------------------------------------------------------------------------------------------------------------------

def test_no_address_in_the_api_can_reset_someone_elses_two_factor():
    paths = set(app.openapi()["paths"])
    assert not [p for p in paths if "mfa" in p and ("reset" in p or "{" in p)]
    assert {p for p in paths if "/mfa" in p} == {f"{A}/login/mfa", f"{A}/mfa", f"{A}/mfa/setup", f"{A}/mfa/enable", f"{A}/mfa/disable", f"{A}/mfa/backup-codes"}


@pytest.mark.parametrize("production", [False, True])
def test_the_reset_command_needs_the_email_typed_ends_sessions_audits_and_tells_all_admins(client, monkeypatch, capsys, production):
    target_id, email, headers = account_headers(client, role="analyst")
    _, first_admin = make_account("admin")
    _, second_admin = make_account("admin")
    _, other_staff = make_account("lead_analyst")
    monkeypatch.setattr(environment, "is_production", lambda: production)
    for typed in ("", "someone-else@example.com", "yes"):
        assert reset_mfa.main(["--email", email], ask=lambda prompt: typed, interactive=True) == 2
    with SessionLocal() as db:
        assert mfa.enabled(db, target_id)
    assert not outbox_messages(first_admin)
    assert reset_mfa.main(["--email", email.upper()], ask=lambda prompt: f"  {email}  ", interactive=True) == 0
    with SessionLocal() as db:
        assert not mfa.enabled(db, target_id) and db.query(MfaBackupCode).filter_by(account_id=target_id).count() == 0
    [event] = events(target_id, "mfa_reset")
    assert event[1] == "command_line" and event[2]["environment"] == ("production" if production else "development") and event[2]["sessions_ended"] == 1
    for admin_email in (first_admin, second_admin):
        [message] = outbox_messages(admin_email)
        assert email in message.get_body(preferencelist=("plain",)).get_content()
    assert not outbox_messages(other_staff)
    monkeypatch.setattr(environment, "is_production", lambda: False)
    assert password_step(client, email).json()["mfa_setup_required"] is True and client.get(f"{A}/me", headers=headers).status_code == 401
    assert PASSWORD not in capsys.readouterr().out


def test_in_production_the_reset_command_refuses_without_a_person_at_the_terminal(monkeypatch):
    target_id, email = make_account("admin")
    monkeypatch.setattr(environment, "is_production", lambda: True)

    def never(prompt):
        raise AssertionError("must not even ask")
    assert reset_mfa.main(["--email", email], ask=never, interactive=False) == 3
    with SessionLocal() as db:
        assert mfa.enabled(db, target_id)


def test_the_reset_command_says_so_for_unknown_accounts_and_accounts_without_it():
    _, email = make_account("user")
    assert reset_mfa.main(["--email", "nobody@example.com"], ask=lambda p: "", interactive=True) == 1
    assert reset_mfa.main(["--email", email], ask=lambda p: email, interactive=True) == 1


# --- the key tool ------------------------------------------------------------------------------------------------------------------------------

def test_the_key_is_added_once_never_printed_and_the_rest_of_the_file_is_kept(tmp_path, monkeypatch, capsys):
    env = tmp_path / ".env"
    env.write_bytes(b"A=1\r\nMFA_ENCRYPTION_KEY=\r\nB=two words")
    monkeypatch.setattr(create_mfa_key, "ENV_FILE", env)
    assert create_mfa_key.main([]) == 0
    lines = env.read_bytes().split(b"\r\n")
    assert lines[0] == b"A=1" and lines[2] == b"B=two words"
    key = lines[1].split(b"=", 1)[1]
    Fernet(key)
    assert key.decode() not in capsys.readouterr().out
    assert create_mfa_key.main([]) == 1 and env.read_bytes().split(b"\r\n")[1] == lines[1]          # never replaced
    fresh = tmp_path / "new.env"
    fresh.write_bytes(b"A=1")
    assert create_mfa_key.create(fresh) and fresh.read_bytes().startswith(b"A=1\nMFA_ENCRYPTION_KEY=")
