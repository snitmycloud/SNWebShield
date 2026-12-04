"""RBI e-mandate rule: a renewal above Rs 15,000 waits for the customer's approval; it is shown, emailed and treated like the grace period."""
from datetime import timedelta

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.services import billing
from account_helpers import account_headers, outbox_messages
from test_billing import (B, account_plan, billing_on, checkout, client, event_body, events, post_webhook, rz, state)  # noqa: F401  (fixtures)


def paid(client, rz, plan, interval, amount):
    account_id, email, h = account_headers(client)
    sid = checkout(client, h, plan, interval)["subscription_id"]
    rz.pay(sid, f"pay_{account_id}", amount=amount)
    client.post(f"{B}/refresh", headers=h)
    return account_id, email, h, sid


def renewal_due(rz, sid):
    """The next period's invoice exists and is not paid; Razorpay still calls the subscription active."""
    rz.invoices[sid].append({"status": "issued", "billing_start": int((utc_now() - timedelta(hours=1)).timestamp())})


def tick(now=None):
    with SessionLocal() as db:
        billing.tick(db, now or utc_now(), reconcile=False)


def mails(email, words):
    return [m["Subject"] for m in outbox_messages(email) if words in m["Subject"]]


def test_the_limit_is_above_fifteen_thousand_rupees():
    assert not billing.needs_approval(15_000_00) and billing.needs_approval(15_000_01)


def test_a_business_yearly_renewal_asks_for_approval_by_screen_and_email_and_keeps_the_plan(client, rz):
    account_id, email, h, sid = paid(client, rz, "business", "yearly", 29_990_00)
    assert state(client, h)["subscription"]["approval_needed"] is False
    renewal_due(rz, sid)
    client.post(f"{B}/refresh", headers=h)
    first = state(client, h)["subscription"]
    assert first["approval_needed"] is True and first["grace_until"] and account_plan(account_id) == "business"
    client.post(f"{B}/refresh", headers=h)                                   # asking again must not restart the clock
    assert state(client, h)["subscription"]["grace_until"] == first["grace_until"]
    tick()
    tick()
    assert len(mails(email, "Approve your renewal")) == 1 and not mails(email, "Payment failed")
    assert len([e for e in events("renewal_approval_needed") if e.actor_id == account_id]) == 1


def test_the_payment_ends_the_wait(client, rz):
    account_id, _, h, sid = paid(client, rz, "business", "yearly", 29_990_00)
    renewal_due(rz, sid)
    client.post(f"{B}/refresh", headers=h)
    rz.invoices[sid].pop()
    rz.pay(sid, f"renew_{account_id}", amount=29_990_00, days=365)
    post_webhook(client, event_body("subscription.charged", rz.subs[sid]))
    client.post(f"{B}/refresh", headers=h)
    view = state(client, h)["subscription"]
    assert view["grace_until"] is None and view["approval_needed"] is False and account_plan(account_id) == "business"


def test_without_approval_the_plan_ends_after_the_grace_period(client, rz):
    account_id, _, h, sid = paid(client, rz, "business", "yearly", 29_990_00)
    renewal_due(rz, sid)
    client.post(f"{B}/refresh", headers=h)
    tick(utc_now() + timedelta(days=7, hours=1))
    assert account_plan(account_id) == "free"


def test_a_period_that_ended_without_a_new_charge_also_counts_as_waiting(client, rz):
    _, _, h, sid = paid(client, rz, "business", "yearly", 29_990_00)
    rz.subs[sid]["current_end"] = int((utc_now() - timedelta(hours=7)).timestamp())
    client.post(f"{B}/refresh", headers=h)
    assert state(client, h)["subscription"]["approval_needed"] is True


def test_plans_up_to_the_limit_are_not_affected(client, rz):
    _, email, h, sid = paid(client, rz, "business", "monthly", 2_999_00)
    renewal_due(rz, sid)
    client.post(f"{B}/refresh", headers=h)
    tick()
    view = state(client, h)["subscription"]
    assert view["grace_until"] is None and view["approval_needed"] is False and not mails(email, "Approve your renewal")


def test_a_cancelled_subscription_is_not_asked_to_approve(client, rz):
    _, _, h, sid = paid(client, rz, "business", "yearly", 29_990_00)
    assert client.post(f"{B}/cancel", headers=h).status_code == 200
    renewal_due(rz, sid)
    client.post(f"{B}/refresh", headers=h)
    assert state(client, h)["subscription"]["grace_until"] is None
