"""When the 7 days run out: cancel at Razorpay too, flag a late charge for a refund review, and forget stale checkouts."""
from datetime import timedelta

from sqlalchemy import select

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.billing import Invoice, Subscription
from app.services import billing, razorpay_client
from account_helpers import account_headers, outbox_messages
from test_billing import (B, FakeRazorpay, account_plan, billing_on, checkout, client, events, fail_payment, paid_pro, rz, state)  # noqa: F401  (fixtures)

LATER = timedelta(days=7, hours=1)


def tick(now, reconcile=False):
    with SessionLocal() as db:
        return billing.tick(db, now, reconcile=reconcile)


def mine(action, account_id):
    return [e for e in events(action) if e.actor_id == account_id]


def cancels(rz, sid):
    return [c for c in rz.calls if c[1] == f"/subscriptions/{sid}/cancel" and not c[2]["cancel_at_cycle_end"]]


def invoice_count(account_id):
    with SessionLocal() as db:
        return len(list(db.scalars(select(Invoice.id).where(Invoice.account_id == account_id))))


def late_charge(rz, sid, payment_id):
    rz.subs[sid]["status"] = "active"
    rz.invoices[sid].append({"status": "paid", "payment_id": payment_id, "amount_paid": 55000})


def test_the_subscription_is_cancelled_at_razorpay_when_the_grace_period_ends(client, rz):
    account_id, _, _, sid, _ = paid_pro(client, rz)
    fail_payment(client, rz, sid)
    tick(utc_now() + LATER)
    assert account_plan(account_id) == "free" and len(cancels(rz, sid)) == 1 and rz.subs[sid]["status"] == "cancelled"
    assert mine("provider_subscription_cancelled", account_id)


def test_a_cancel_that_fails_is_tried_again_until_it_works(client, rz, monkeypatch):
    account_id, _, _, sid, _ = paid_pro(client, rz)
    fail_payment(client, rz, sid)
    real = FakeRazorpay.__call__

    def no_cancel(self, method, path, body):
        if path.endswith("/cancel"):
            raise razorpay_client.RazorpayError("unreachable", "down")
        return real(self, method, path, body)

    monkeypatch.setattr(FakeRazorpay, "__call__", no_cancel)
    tick(utc_now() + LATER)
    assert account_plan(account_id) == "free" and mine("provider_cancel_failed", account_id) and not mine("provider_subscription_cancelled", account_id)
    monkeypatch.setattr(FakeRazorpay, "__call__", real)
    tick(utc_now() + LATER, reconcile=True)
    tick(utc_now() + LATER, reconcile=True)
    assert len(mine("provider_subscription_cancelled", account_id)) == 1 and rz.subs[sid]["status"] == "cancelled"


def test_nothing_is_taken_away_or_cancelled_while_razorpay_cannot_be_reached(client, rz):
    account_id, _, _, sid, _ = paid_pro(client, rz)
    fail_payment(client, rz, sid)
    rz.fail = True
    tick(utc_now() + LATER)
    assert account_plan(account_id) == "pro" and not mine("provider_cancel_needed", account_id)
    rz.fail = False
    tick(utc_now() + LATER)
    assert account_plan(account_id) == "free"


def test_a_payment_made_just_before_the_end_is_found_and_keeps_the_plan(client, rz):
    account_id, _, _, sid, _ = paid_pro(client, rz)
    fail_payment(client, rz, sid)
    rz.pay(sid, f"saved_{account_id}")
    tick(utc_now() + LATER)
    assert account_plan(account_id) == "pro" and not cancels(rz, sid)


def test_a_late_charge_is_flagged_for_review_and_never_restores_the_plan(client, rz):
    account_id, _, h, sid, _ = paid_pro(client, rz)
    fail_payment(client, rz, sid)
    tick(utc_now() + LATER)
    _, admin_email, admin = account_headers(client, role="admin")
    invoices = invoice_count(account_id)
    late_charge(rz, sid, f"late_{account_id}")
    tick(utc_now() + LATER, reconcile=True)
    tick(utc_now() + LATER, reconcile=True)
    assert account_plan(account_id) == "free" and invoice_count(account_id) == invoices
    assert len(mine("refund_review_needed", account_id)) == 1
    assert any("refund review" in m["Subject"] for m in outbox_messages(admin_email))
    assert not [c for c in rz.calls if "refund" in c[1]]                    # nothing is refunded automatically
    waiting = client.get("/api/v1/admin/subscriptions", headers=admin).json()["refund_reviews"]
    assert f"late_{account_id}" in [r["payment"] for r in waiting]
    url = f"/api/v1/admin/billing/refund-reviews/late_{account_id}/reviewed"
    assert client.post(url, headers=h, json={}).status_code == 403          # a customer cannot
    _, _, admin = account_headers(client, role="admin")
    assert client.post(url, headers=admin, json={}).status_code == 200
    assert client.post(url, headers=admin, json={}).status_code == 404 and mine("refund_reviewed", account_id) == []
    assert any(e.detail["payment"] == f"late_{account_id}" for e in events("refund_reviewed"))


def test_with_billing_off_the_cancellation_still_reaches_razorpay(client, rz, monkeypatch):
    account_id, _, _, sid, _ = paid_pro(client, rz)
    fail_payment(client, rz, sid)
    monkeypatch.setattr(settings, "billing_enabled", False)
    tick(utc_now() + LATER)
    assert account_plan(account_id) == "free" and len(cancels(rz, sid)) == 1


def test_with_billing_off_a_customer_can_still_check_and_cancel(client, rz, monkeypatch):
    _, _, h, sid, _ = paid_pro(client, rz)
    monkeypatch.setattr(settings, "billing_enabled", False)
    assert client.post("/api/v1/billing/refresh", headers=h, json={}).status_code == 200
    assert client.post("/api/v1/billing/cancel", headers=h, json={}).status_code == 200
    assert [c for c in rz.calls if c[1] == f"/subscriptions/{sid}/cancel" and c[2]["cancel_at_cycle_end"]]


def age(sid, hours):
    with SessionLocal() as db:
        db.scalar(select(Subscription).where(Subscription.razorpay_subscription_id == sid)).created_at = utc_now() - timedelta(hours=hours)
        db.commit()


def test_an_unfinished_checkout_is_only_shown_as_being_confirmed_for_an_hour(client, rz):
    _, _, h = account_headers(client)
    sid = checkout(client, h)["subscription_id"]
    assert state(client, h)["subscription"]["status"] == "created"
    age(sid, 2)
    assert state(client, h)["subscription"] is None
    assert checkout(client, h)["subscription_id"] == sid                     # trying again resumes it, and it shows again
    assert state(client, h)["subscription"]["status"] == "created"


def test_an_expired_checkout_is_not_shown_and_never_takes_a_plan_away(client, rz):
    account_id, email, h = account_headers(client)
    sid = checkout(client, h)["subscription_id"]
    with SessionLocal() as db:
        db.get(Admin, account_id).plan = "pro"                               # set by an administrator
        db.commit()
    rz.subs[sid]["status"] = "expired"
    client.post(f"{B}/refresh", headers=h)
    assert state(client, h)["subscription"] is None and account_plan(account_id) == "pro"
    assert not [m for m in outbox_messages(email) if "plan has ended" in m["Subject"]]
