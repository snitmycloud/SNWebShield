"""Delete my account: who may, the confirmation, the grace period, what goes and what stays, retention and restores."""
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select, text

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.billing import Invoice, Payment, Subscription
from app.models.jobs import ExecutionEvent
from app.models.scan import Scan
from app.models.security import AuthEvent
from app.models.website import Website
from app.services import account_deletion, data_export, razorpay_client, scheduling
from account_helpers import PASSWORD, account_headers, enroll_mfa, latest_link_token, login, outbox_messages, totp_now
from test_monitor import add_scan, client, verified_site  # noqa: F401  (fixture)

D = "/api/v1/auth/deletion"


@pytest.fixture(autouse=True)
def own_ledger(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "deletion_ledger_file", tmp_path / "ledger.jsonl")


def ask(client, headers, password=PASSWORD, code=""):
    return client.post(D, headers=headers, json={"password": password, "code": code})


def account(account_id):
    with SessionLocal() as db:
        return db.get(Admin, account_id)


def schedule(client, email, headers):
    assert ask(client, headers).json()["status"] == "check_email"
    client.cookies.clear()
    done = client.post(f"{D}/confirm", json={"token": latest_link_token(email, "confirm-delete-account")})
    assert done.status_code == 200, done.text


def run(days=8):
    with SessionLocal() as db:
        return account_deletion.tick(db, utc_now() + timedelta(days=days))


def test_without_two_factor_the_password_alone_changes_nothing_until_the_link(client):
    account_id, email, headers = account_headers(client)
    assert ask(client, headers, password="Wrong-password-1").status_code == 400
    assert ask(client, headers).json() == {"status": "check_email"}
    assert account(account_id).deletion_requested_at is None
    token = latest_link_token(email, "confirm-delete-account")
    assert client.post(f"{D}/confirm", json={"token": token}).status_code == 200
    assert client.post(f"{D}/confirm", json={"token": token}).status_code == 400
    row = account(account_id)
    assert row.deletion_requested_at is not None and 6 < (row.delete_after - row.deletion_requested_at).days + 0.5 < 8
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_with_two_factor_a_code_is_needed_and_it_is_scheduled_at_once(client):
    account_id, email, headers = account_headers(client)
    with SessionLocal() as db:
        enroll_mfa(db, account_id)
        db.commit()
    assert ask(client, headers).status_code == 400 and account(account_id).deletion_requested_at is None
    done = ask(client, headers, code=totp_now())
    assert done.json()["status"] == "scheduled" and account(account_id).deletion_requested_at is not None
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_staff_cannot_delete_themselves(client):
    account_id, _, headers = account_headers(client, role="analyst")
    refused = ask(client, headers)
    assert refused.status_code == 403 and account(account_id).deletion_requested_at is None


def test_the_grace_period_stops_work_and_signing_in_only_allows_keeping_the_account(client):
    account_id, email, headers, site_id, _ = verified_site(client)
    add_scan(site_id, account_id, when=utc_now() - timedelta(days=30))
    schedule(client, email, headers)
    again = login(client, email)
    assert client.get("/api/v1/websites", headers=again).json()["detail"]["code"] == "deletion_pending"
    assert client.post("/api/v1/auth/export-data", headers=again, json={"password": PASSWORD}).status_code == 403
    assert client.get("/api/v1/auth/me", headers=again).json()["delete_after"]
    with SessionLocal() as db:
        before = len(list(db.scalars(select(Scan).where(Scan.website_id == site_id))))
        scheduling.run_due(db, limit=1000)
        assert len(list(db.scalars(select(Scan).where(Scan.website_id == site_id)))) == before and not db.get(Admin, account_id).running
    assert run(days=1)["deleted"] == 0
    assert client.post(f"{D}/cancel", headers=again).status_code == 200
    assert account(account_id).running and client.get("/api/v1/websites", headers=again).status_code == 200
    assert run()["deleted"] == 0 and account(account_id).deleted_at is None


def test_after_the_grace_period_the_data_goes_and_the_audit_record_stays(client):
    account_id, email, headers, site_id, domain = verified_site(client)
    add_scan(site_id, account_id, when=utc_now())
    other_id, _, _, other_site, other_domain = verified_site(client)
    add_scan(other_site, other_id, when=utc_now())
    schedule(client, email, headers)
    assert run()["deleted"] == 1
    row = account(account_id)
    assert row.deleted_at and not row.is_active and email not in row.email and row.password_hash == "!" and row.full_name == "Deleted account"
    with SessionLocal() as db:
        site = db.get(Website, site_id)
        assert site.domain is None and site.url == "" and site.removed_at
        assert db.scalar(select(Scan).where(Scan.owner_id == account_id)) is None
        assert db.scalar(select(AuthEvent).where(AuthEvent.admin_id == account_id, AuthEvent.event_type == "account_deleted"))
        assert db.get(Website, other_site).domain == other_domain and db.scalar(select(Scan).where(Scan.owner_id == other_id))
    assert client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}).status_code == 401
    assert any("has been deleted" in m["Subject"] for m in outbox_messages(email))
    assert run()["deleted"] == 0


def test_a_running_scan_delays_the_deletion(client):
    account_id, email, headers, site_id, _ = verified_site(client)
    schedule(client, email, headers)
    scan_id = add_scan(site_id, account_id, when=utc_now(), status="running")
    assert run()["deleted"] == 0 and account(account_id).deleted_at is None
    with SessionLocal() as db:
        db.get(Scan, scan_id).status = "completed"
        db.commit()
    assert run()["deleted"] == 1


def test_audit_records_cannot_be_changed_except_to_anonymise_a_year_after_deletion(client):
    account_id, email, headers = account_headers(client)
    schedule(client, email, headers)
    run()
    empty = text("UPDATE auth_events SET client_ip = '', email_sha256 = '', detail = '{}' WHERE admin_id = :me")
    with SessionLocal() as db:
        for statement in (empty, text("DELETE FROM auth_events WHERE admin_id = :me")):
            with pytest.raises(Exception, match="append-only"):
                db.execute(statement, {"me": account_id})
            db.rollback()
        db.get(Admin, account_id).deleted_at = utc_now() - timedelta(days=400)
        db.commit()
        with pytest.raises(Exception, match="append-only"):
            db.execute(text("UPDATE auth_events SET reason = 'x', client_ip = '', email_sha256 = '', detail = '{}' WHERE admin_id = :me"), {"me": account_id})
        db.rollback()
    run(days=0)
    with SessionLocal() as db:
        rows = list(db.scalars(select(AuthEvent).where(AuthEvent.admin_id == account_id)))
        assert rows and all(r.email_sha256 == "" and r.client_ip == "" and r.detail == {} for r in rows)
        assert all(e.detail == {} for e in db.scalars(select(ExecutionEvent).where(ExecutionEvent.actor_id == account_id)))


def test_a_restored_account_is_deleted_again_from_the_ledger(client):
    account_id, email, headers = account_headers(client)
    schedule(client, email, headers)
    run()
    line = settings.deletion_ledger_file.read_text(encoding="utf-8")
    assert email not in line
    with SessionLocal() as db:      # as an older backup would have it
        row = db.get(Admin, account_id)
        row.email, row.is_active, row.deleted_at, row.deletion_requested_at = email, True, None, None
        db.commit()
    assert run(days=0)["repeated"] == 1 and account(account_id).deleted_at and email not in account(account_id).email


def test_every_table_of_an_account_is_deleted_or_kept_on_purpose():
    handled = {m.__tablename__ for m in (*account_deletion.BY_SCAN, *account_deletion.BY_WEBSITE, *account_deletion.BY_ACCOUNT)}
    handled |= {"finding_reports", "alerts", "scans", "alert_webhooks", "alert_webhook_deliveries", "revoked_tokens"}
    kept = {"websites", "subscriptions", "payments", "invoices", "auth_events", "execution_events"}
    assert set(data_export.EXPORTED) | set(data_export.LEFT_OUT) == handled | kept


def paid(account_id):
    """A running subscription with one invoice."""
    key = uuid4().hex[:10]
    with SessionLocal() as db:
        now = utc_now()
        sub = Subscription(account_id=account_id, plan="pro", interval="monthly", razorpay_subscription_id=f"sub_{key}", status="active",
                           current_period_end=now + timedelta(days=20), cancel_at_period_end=False, created_at=now, updated_at=now)
        db.add(sub)
        db.flush()
        payment = Payment(account_id=account_id, subscription_id=sub.id, razorpay_payment_id=f"pay_{key}", amount_paise=100, status="captured", created_at=now)
        db.add(payment)
        db.flush()
        db.add(Invoice(number=f"T-{key}", account_id=account_id, subscription_id=sub.id, payment_id=payment.id, issued_at=now, amount_paise=100,
                       details={"buyer": {"name": "Buyer"}, "plan": "pro"}))
        db.commit()
        return sub.id


def test_a_paid_plan_is_cancelled_at_period_end_and_invoices_stay_for_the_tax_period(client, monkeypatch):
    monkeypatch.setattr(razorpay_client, "configured", lambda: False)
    account_id, email, headers = account_headers(client, plan="pro")
    sub_id = paid(account_id)
    schedule(client, email, headers)
    with SessionLocal() as db:
        assert db.get(Subscription, sub_id).cancel_at_period_end
    run()

    def invoice():
        with SessionLocal() as db:
            return db.scalar(select(Invoice).where(Invoice.account_id == account_id)).details

    assert invoice()["buyer"] == {"name": "Buyer"}
    run(days=365 * settings.billing_retention_years + 30)
    assert invoice() == {"buyer": {}, "plan": "pro"}


def test_when_the_payment_service_does_not_answer_nothing_is_scheduled(client, monkeypatch):
    class Down:
        def cancel_subscription(self, *args, **kwargs):
            raise razorpay_client.RazorpayError("down")

    monkeypatch.setattr(razorpay_client, "configured", lambda: True)
    monkeypatch.setattr(razorpay_client, "Client", Down)
    account_id, email, headers = account_headers(client, plan="pro")
    sub_id = paid(account_id)
    ask(client, headers)
    token = latest_link_token(email, "confirm-delete-account")
    assert client.post(f"{D}/confirm", json={"token": token}).status_code == 502
    assert account(account_id).deletion_requested_at is None and client.get("/api/v1/auth/me", headers=headers).status_code == 200
    with SessionLocal() as db:
        assert not db.get(Subscription, sub_id).cancel_at_period_end
