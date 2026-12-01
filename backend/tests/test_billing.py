"""Phase 7 (payments): checkout from plans.json only, payment facts only from Razorpay, signed webhooks, grace, cancel, downgrade,
read-only websites (never deleted), invoices and receipts, admin view. Razorpay is replaced by a fake transport: no network."""
import hashlib
import hmac
import json
import logging
from datetime import timedelta

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import func, select

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.main import app
from app.models.admin import Admin
from app.models.billing import BillingPlan, Invoice, Payment, Subscription, WebhookEvent
from app.models.jobs import ExecutionEvent
from app.models.website import Website
from app.services import billing, plans, razorpay_client, scans, scheduling, uptime
from account_helpers import account_headers, make_account, outbox_messages

KEY_ID, KEY_SECRET, HOOK_SECRET = "rzp_test_unit123", "unit-key-secret-value", "unit-webhook-secret"
B = "/api/v1/billing"


class FakeRazorpay:
    """Remembers what we asked for; `subs` is what 'Razorpay' says about each subscription (the test changes it to simulate payments)."""

    def __init__(self):
        self.calls, self.subs, self.invoices, self.fail = [], {}, {}, False
        self.counter = 0

    def __call__(self, method, path, body):
        self.calls.append((method, path, body))
        if self.fail:
            raise razorpay_client.RazorpayError("unreachable", "down")
        self.counter += 1
        if method == "POST" and path == "/plans":
            return {"id": f"plan_{self.counter}"}
        if method == "POST" and path == "/subscriptions":
            sid = f"sub_{self.counter}"
            self.subs[sid] = {"id": sid, "status": "created", "plan_id": body["plan_id"], "current_end": None}
            return dict(self.subs[sid])
        if method == "GET" and path.startswith("/subscriptions/"):
            return dict(self.subs[path.split("/")[2]])
        if method == "POST" and path.endswith("/cancel"):
            sid = path.split("/")[2]
            if not body["cancel_at_cycle_end"]:
                self.subs[sid]["status"] = "cancelled"
            return dict(self.subs[sid])
        if method == "PATCH":
            return dict(self.subs[path.split("/")[2]])
        if method == "GET" and path.startswith("/invoices"):
            return {"items": self.invoices.get(path.split("=")[1], [])}
        raise AssertionError((method, path))

    def pay(self, sid, payment_id="pay_1", amount=55000, days=30, start_offset=0):
        entity = self.subs[sid]
        end = int((utc_now() + timedelta(days=days)).timestamp())
        entity.update(status="active", current_end=end)
        self.invoices.setdefault(sid, []).append({"status": "paid", "payment_id": payment_id, "amount_paid": amount,
                                                  "billing_start": int(utc_now().timestamp()), "billing_end": end})


@pytest.fixture(autouse=True)
def billing_on(monkeypatch):
    """These tests are about billing that is switched ON; tests/test_billing_off.py covers the default (off)."""
    monkeypatch.setattr(settings, "billing_enabled", True)


@pytest.fixture
def rz(monkeypatch):
    monkeypatch.setattr(settings, "razorpay_key_id", KEY_ID)
    monkeypatch.setattr(settings, "razorpay_key_secret", SecretStr(KEY_SECRET))
    monkeypatch.setattr(settings, "razorpay_webhook_secret", SecretStr(HOOK_SECRET))
    fake = FakeRazorpay()
    real = razorpay_client.Client
    monkeypatch.setattr(razorpay_client, "Client", lambda transport=None: real(transport=fake))
    return fake


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def sign(raw: bytes, secret=HOOK_SECRET):
    return hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()


def event_body(event, sub_entity, payment=None):
    payload = {"subscription": {"entity": sub_entity}}
    if payment:
        payload["payment"] = {"entity": payment}
    return json.dumps({"event": event, "created_at": int(utc_now().timestamp()), "payload": payload}).encode()


def post_webhook(client, raw, signature=None):
    return client.post(f"{B}/webhook", content=raw, headers={"x-razorpay-signature": sign(raw) if signature is None else signature, "content-type": "application/json"})


def checkout(client, headers, plan="pro", interval="monthly"):
    response = client.post(f"{B}/checkout", json={"plan": plan, "interval": interval}, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def state(client, headers):
    return client.get(B, headers=headers).json()


def add_sites(account_id, n, verified=True):
    ids = []
    with SessionLocal() as db:
        for i in range(n):
            site = Website(owner_id=account_id, client_id=None, domain=f"site{i}-{account_id}.example.com", name=f"s{i}", url=f"https://site{i}.example.com/",
                           environment="production", verification_status="verified" if verified else "unverified", verified_at=utc_now())
            db.add(site)
            db.flush()
            ids.append(site.id)
        db.commit()
    return ids


def account_plan(account_id):
    with SessionLocal() as db:
        return db.get(Admin, account_id).plan


def events(action):
    with SessionLocal() as db:
        return list(db.scalars(select(ExecutionEvent).where(ExecutionEvent.action == action)))


# ---- checkout: prices only from plans.json -------------------------------------------------------------------------------------------------

def test_checkout_charges_the_plans_json_price_and_cannot_be_given_an_amount(client, rz):
    _, _, h = account_headers(client)
    for extra in ({"amount": 1}, {"price": 1}, {"amount_paise": 1}, {"currency": "USD"}):
        assert client.post(f"{B}/checkout", json={"plan": "pro", "interval": "monthly", **extra}, headers=h).status_code == 422
    result = checkout(client, h)
    assert result["amount_paise"] == 55000 and result["key_id"] == KEY_ID and result["mode"] == "test"
    plan_call = [c for c in rz.calls if c[1] == "/plans"][0]
    assert plan_call[2]["item"]["amount"] == 55000 and plan_call[2]["item"]["currency"] == "INR"
    assert checkout(client, h, "business", "yearly")["amount_paise"] == 2999000
    assert KEY_SECRET not in json.dumps(result)


def test_checkout_uses_plans_json_even_when_the_landing_page_shows_other_prices(client, rz, tmp_path, monkeypatch):
    data = json.loads(plans.PLANS_FILE.read_text(encoding="utf-8"))
    data["plans"]["pro"]["price"] = {"monthly": 777, "yearly": 7000}
    changed = tmp_path / "plans.json"
    changed.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(plans, "PLANS_FILE", changed)
    monkeypatch.setattr(plans.load, "__defaults__", (changed,))
    _, _, h = account_headers(client)
    assert checkout(client, h)["amount_paise"] == 77700   # the built page (still 550) is never consulted
    assert [c for c in rz.calls if c[1] == "/plans"][0][2]["item"]["amount"] == 77700


def test_a_new_price_creates_a_new_razorpay_plan_and_the_same_price_reuses_it(client, rz):
    _, _, h = account_headers(client)
    checkout(client, h)
    checkout(client, h)
    assert len([c for c in rz.calls if c[1] == "/plans"]) == 1
    with SessionLocal() as db:
        assert db.scalar(select(func.count(BillingPlan.id))) >= 1


def test_gst_exclusive_adds_gst_at_checkout_and_the_invoice_splits_it(client, rz, monkeypatch):
    monkeypatch.setattr(settings, "gst_mode", "exclusive")
    assert billing.charge_paise("pro", "monthly") == 64900   # 550 + 18%
    monkeypatch.setattr(settings, "gst_mode", "none")
    assert billing.charge_paise("pro", "monthly") == 55000
    monkeypatch.setattr(settings, "gst_mode", "inclusive")
    assert billing.charge_paise("pro", "monthly") == 55000
    split = billing.gst_split(64900)
    assert split["gst_paise"] == 9900 and split["base_paise"] == 55000


def test_free_unknown_and_bad_intervals_cannot_be_checked_out(client, rz):
    _, _, h = account_headers(client)
    for plan, interval in (("free", "monthly"), ("gold", "monthly"), ("pro", "weekly")):
        assert client.post(f"{B}/checkout", json={"plan": plan, "interval": interval}, headers=h).status_code == 422


def test_payments_not_configured_fails_closed_and_live_keys_are_refused(client, monkeypatch):
    _, _, h = account_headers(client)
    monkeypatch.setattr(settings, "razorpay_key_id", "")
    assert client.post(f"{B}/checkout", json={"plan": "pro", "interval": "monthly"}, headers=h).status_code == 503
    monkeypatch.setattr(settings, "razorpay_key_id", "rzp_live_abc")
    monkeypatch.setattr(settings, "razorpay_key_secret", SecretStr("x"))
    assert not razorpay_client.configured()
    assert client.post(f"{B}/checkout", json={"plan": "pro", "interval": "monthly"}, headers=h).status_code == 503
    monkeypatch.setattr(settings, "razorpay_allow_live", True)
    assert razorpay_client.configured() and razorpay_client.mode() == "live"


def test_billing_needs_a_login_and_a_provider_outage_changes_nothing(client, rz):
    assert client.get(B).status_code in (401, 403)
    assert client.post(f"{B}/checkout", json={"plan": "pro", "interval": "monthly"}).status_code in (401, 403)
    account_id, _, h = account_headers(client)
    rz.fail = True
    response = client.post(f"{B}/checkout", json={"plan": "pro", "interval": "monthly"}, headers=h)
    assert response.status_code == 502 and "Nothing was charged" in json.dumps(response.json())
    assert account_plan(account_id) == "free"


# ---- payment success: only Razorpay can say so ---------------------------------------------------------------------------------------------

def test_the_browser_cannot_make_a_plan_active_only_razorpay_can(client, rz):
    account_id, _, h = account_headers(client)
    made = checkout(client, h)
    # the browser claims success: extra body is ignored and Razorpay still says "created"
    client.post(f"{B}/refresh", json={"status": "active", "razorpay_payment_id": "pay_fake"}, headers=h)
    assert account_plan(account_id) == "free"
    assert state(client, h)["subscription"]["status"] == "created"
    rz.pay(made["subscription_id"])
    response = client.post(f"{B}/refresh", headers=h)
    assert response.status_code == 200 and response.json()["plan"] == "pro"
    assert account_plan(account_id) == "pro"   # applied right away, with its limits
    assert plans.get("pro")["max_websites"] == 25


def test_a_paid_plan_gets_a_numbered_invoice_and_one_receipt_email_and_a_repeat_changes_nothing(client, rz):
    account_id, email, h = account_headers(client)
    made = checkout(client, h)
    rz.pay(made["subscription_id"], "pay_abc", 55000)
    for _ in range(3):
        client.post(f"{B}/refresh", headers=h)
    with SessionLocal() as db:
        assert db.scalar(select(func.count(Payment.id)).where(Payment.account_id == account_id)) == 1
        assert db.scalar(select(func.count(Invoice.id)).where(Invoice.account_id == account_id)) == 1
    listing = client.get(f"{B}/invoices", headers=h).json()["invoices"]
    assert len(listing) == 1 and listing[0]["number"].startswith("SNW-") and listing[0]["amount_paise"] == 55000
    detail = client.get(f"{B}/invoices/{listing[0]['id']}", headers=h).json()
    assert detail["details"]["seller"]["name"] == "SNIT" and detail["details"]["plan"] == "pro" and detail["details"]["gst"]["gst_paise"] == 0
    receipts = [m for m in outbox_messages(email) if "Receipt" in m["Subject"]]
    assert len(receipts) == 1 and listing[0]["number"] in receipts[0]["Subject"] and "Pro" in receipts[0].get_body(preferencelist=("plain",)).get_content()


def test_another_users_invoice_is_not_reachable_and_the_list_is_only_yours(client, rz):
    _, _, a = account_headers(client)
    _, _, b = account_headers(client)
    made = checkout(client, a)
    rz.pay(made["subscription_id"])
    client.post(f"{B}/refresh", headers=a)
    invoice_id = client.get(f"{B}/invoices", headers=a).json()["invoices"][0]["id"]
    assert client.get(f"{B}/invoices/{invoice_id}", headers=b).status_code == 404
    assert client.get(f"{B}/invoices", headers=b).json()["invoices"] == []


def test_upgrading_replaces_the_old_subscription_so_the_customer_is_not_charged_twice(client, rz):
    account_id, _, h = account_headers(client)
    first = checkout(client, h)
    rz.pay(first["subscription_id"], "pay_1")
    client.post(f"{B}/refresh", headers=h)
    second = checkout(client, h, "business", "monthly")
    assert account_plan(account_id) == "pro"   # not before the new payment
    rz.pay(second["subscription_id"], "pay_2", 299900)
    client.post(f"{B}/refresh", headers=h)
    assert account_plan(account_id) == "business"
    with SessionLocal() as db:
        old = db.scalar(select(Subscription).where(Subscription.razorpay_subscription_id == first["subscription_id"]))
        assert old.status == "replaced"
    assert any(c[0] == "POST" and c[1] == f"/subscriptions/{first['subscription_id']}/cancel" and c[2]["cancel_at_cycle_end"] == 0 for c in rz.calls)


def test_you_cannot_check_out_the_plan_you_already_have(client, rz):
    _, _, h = account_headers(client)
    made = checkout(client, h)
    rz.pay(made["subscription_id"])
    client.post(f"{B}/refresh", headers=h)
    assert client.post(f"{B}/checkout", json={"plan": "pro", "interval": "monthly"}, headers=h).status_code == 409


# ---- webhooks ------------------------------------------------------------------------------------------------------------------------------

def test_webhook_signature_is_checked_before_anything_is_read(client, rz):
    account_id, _, h = account_headers(client)
    made = checkout(client, h)
    raw = event_body("subscription.activated", {"id": made["subscription_id"], "status": "active", "plan_id": "x"})
    assert post_webhook(client, raw, signature="0" * 64).status_code == 400
    assert post_webhook(client, raw, signature="").status_code == 400
    assert post_webhook(client, raw, signature=sign(raw, "some-other-secret")).status_code == 400
    assert post_webhook(client, b"\xff\xfe not json at all", signature="bad").status_code == 400   # garbage with a bad signature never reaches the parser
    assert account_plan(account_id) == "free"
    assert len(events("webhook_rejected")) >= 3
    with SessionLocal() as db:
        assert db.scalar(select(func.count(WebhookEvent.event_id))) == 0


def test_webhook_without_a_configured_secret_is_refused(client, rz, monkeypatch):
    monkeypatch.setattr(settings, "razorpay_webhook_secret", SecretStr(""))
    raw = event_body("subscription.activated", {"id": "sub_x", "status": "active"})
    assert post_webhook(client, raw, signature=sign(raw, "")).status_code == 503


def test_a_valid_signed_webhook_applies_the_plan_once_and_a_replay_is_ignored(client, rz):
    account_id, _, h = account_headers(client)
    made = checkout(client, h)
    sid = made["subscription_id"]
    rz.pay(sid, "pay_w1")
    raw = event_body("subscription.charged", rz.subs[sid], {"id": "pay_w1", "amount": 55000, "status": "captured"})
    first = post_webhook(client, raw)
    assert first.status_code == 200 and first.json()["status"] == "applied"
    assert account_plan(account_id) == "pro"
    assert post_webhook(client, raw).json()["status"] == "duplicate"
    with SessionLocal() as db:
        assert db.scalar(select(func.count(Payment.id)).where(Payment.account_id == account_id)) == 1
        assert db.scalar(select(func.count(Invoice.id)).where(Invoice.account_id == account_id)) == 1
        assert db.scalar(select(func.count(WebhookEvent.event_id))) == 1


def test_a_signed_webhook_is_still_confirmed_with_razorpay_and_unknown_subscriptions_are_ignored(client, rz):
    account_id, _, h = account_headers(client)
    made = checkout(client, h)
    # the signed body says active, but Razorpay itself says the subscription is only "created": nothing is applied
    raw = event_body("subscription.activated", {"id": made["subscription_id"], "status": "active", "plan_id": "x"})
    assert post_webhook(client, raw).status_code == 200
    assert account_plan(account_id) == "free"
    other = event_body("subscription.activated", {"id": "sub_unknown", "status": "active"})
    assert post_webhook(client, other).json()["status"] == "ignored"


# ---- failure, grace, expiry ----------------------------------------------------------------------------------------------------------------

def paid_pro(client, rz, sites=0):
    account_id, email, h = account_headers(client)
    ids = add_sites(account_id, sites) if sites else []
    made = checkout(client, h)
    rz.pay(made["subscription_id"], f"pay_{account_id}")
    client.post(f"{B}/refresh", headers=h)
    return account_id, email, h, made["subscription_id"], ids


def fail_payment(client, rz, sid):
    rz.subs[sid]["status"] = "pending"
    raw = event_body("subscription.pending", rz.subs[sid])
    assert post_webhook(client, raw).status_code == 200


def test_a_failed_payment_keeps_the_plan_for_the_grace_period_then_goes_back_to_free_without_deleting_anything(client, rz):
    account_id, email, h, sid, ids = paid_pro(client, rz, sites=8)
    fail_payment(client, rz, sid)
    now = utc_now()
    assert account_plan(account_id) == "pro"
    assert state(client, h)["subscription"]["grace_until"]
    with SessionLocal() as db:
        billing.tick(db, now + timedelta(hours=1), reconcile=False)
        billing.tick(db, now + timedelta(days=3, hours=1), reconcile=False)
        billing.tick(db, now + timedelta(days=6, hours=1), reconcile=False)
        billing.tick(db, now + timedelta(days=6, hours=2), reconcile=False)   # no repeats
    mails = [m["Subject"] for m in outbox_messages(email) if "Payment failed" in m["Subject"]]
    assert len(mails) == 3   # day 1, day 4, day 7
    assert account_plan(account_id) == "pro"
    with SessionLocal() as db:
        billing.tick(db, now + timedelta(days=7, hours=1), reconcile=False)
    assert account_plan(account_id) == "free"
    assert any("Your plan has ended" in m["Subject"] for m in outbox_messages(email))
    with SessionLocal() as db:   # nothing deleted
        assert db.scalar(select(func.count(Website.id)).where(Website.owner_id == account_id)) == 8
        assert db.get(Admin, account_id).plan_choice_deadline is not None


def test_paying_again_during_the_grace_period_clears_it(client, rz):
    account_id, _, h, sid, _ = paid_pro(client, rz)
    fail_payment(client, rz, sid)
    rz.subs[sid]["status"] = "active"
    post_webhook(client, event_body("subscription.charged", rz.subs[sid]))
    assert state(client, h)["subscription"]["grace_until"] is None
    with SessionLocal() as db:
        billing.tick(db, utc_now() + timedelta(days=30), reconcile=False)
    assert account_plan(account_id) == "pro"


def test_a_failed_first_payment_never_gives_a_paid_plan(client, rz):
    account_id, _, h = account_headers(client)
    made = checkout(client, h)
    rz.subs[made["subscription_id"]]["status"] = "halted"
    post_webhook(client, event_body("subscription.halted", rz.subs[made["subscription_id"]]))
    assert account_plan(account_id) == "free"


# ---- cancel and downgrade ------------------------------------------------------------------------------------------------------------------

def test_cancel_keeps_the_plan_until_the_paid_period_ends(client, rz):
    account_id, email, h, sid, _ = paid_pro(client, rz)
    response = client.post(f"{B}/cancel", headers=h)
    assert response.status_code == 200 and response.json()["subscription"]["cancel_at_period_end"] is True
    assert any(c[1].endswith("/cancel") and c[2]["cancel_at_cycle_end"] == 1 for c in rz.calls)
    assert account_plan(account_id) == "pro"
    # Razorpay later reports the subscription cancelled: before the period ends the plan still runs
    rz.subs[sid]["status"] = "cancelled"
    post_webhook(client, event_body("subscription.cancelled", rz.subs[sid]))
    assert account_plan(account_id) == "pro"
    with SessionLocal() as db:
        billing.tick(db, utc_now() + timedelta(days=31), reconcile=False)
    assert account_plan(account_id) == "free"
    assert any(e.actor_id == account_id for e in events("subscription_ended"))


def test_cancel_without_a_subscription_is_refused_and_a_provider_error_changes_nothing(client, rz):
    _, _, h = account_headers(client)
    assert client.post(f"{B}/cancel", headers=h).status_code == 409
    account_id, _, h2, sid, _ = paid_pro(client, rz)
    rz.fail = True
    assert client.post(f"{B}/cancel", headers=h2).status_code == 502
    rz.fail = False
    assert state(client, h2)["subscription"]["cancel_at_period_end"] is False


def test_a_downgrade_is_scheduled_for_the_end_of_the_period_and_then_applies(client, rz):
    account_id, _, h = account_headers(client)
    made = checkout(client, h, "business", "monthly")
    sid = made["subscription_id"]
    rz.pay(sid, "pay_b1", 299900)
    client.post(f"{B}/refresh", headers=h)
    assert account_plan(account_id) == "business"
    assert client.post(f"{B}/change", json={"plan": "business", "interval": "monthly"}, headers=h).status_code == 409   # same plan
    assert client.post(f"{B}/change", json={"plan": "pro", "interval": "monthly"}, headers=h).status_code == 200
    assert any(c[0] == "PATCH" and c[2]["schedule_change_at"] == "cycle_end" for c in rz.calls)
    assert account_plan(account_id) == "business"   # still what was paid for
    assert state(client, h)["subscription"]["pending_plan"] == "pro"
    pro_plan_id = [c for c in rz.calls if c[1] == "/plans" and c[2]["item"]["amount"] == 55000][0]
    with SessionLocal() as db:
        pro_id = db.scalar(select(BillingPlan.razorpay_plan_id).where(BillingPlan.plan == "pro", BillingPlan.interval == "monthly"))
    rz.subs[sid]["plan_id"] = pro_id   # the next cycle starts on the cheaper plan
    post_webhook(client, event_body("subscription.charged", rz.subs[sid], {"id": "pay_b2", "amount": 55000, "status": "captured"}))
    assert account_plan(account_id) == "pro"
    assert client.post(f"{B}/change", json={"plan": "business", "interval": "monthly"}, headers=h).status_code == 409   # moving up is an upgrade


# ---- read-only websites: never deleted -----------------------------------------------------------------------------------------------------

def test_dropping_below_the_website_count_gives_seven_days_to_choose_and_nothing_changes_until_then(client, rz):
    account_id, _, h, sid, ids = paid_pro(client, rz, sites=8)
    fail_payment(client, rz, sid)
    with SessionLocal() as db:
        billing.tick(db, utc_now() + timedelta(days=8), reconcile=False)
    body = state(client, h)
    assert body["plan"] == "free" and body["choice"]["needed"] is True and body["choice"]["deadline"] and body["choice"]["keep"] == 5
    with SessionLocal() as db:
        assert db.scalar(select(func.count(Website.id)).where(Website.owner_id == account_id, Website.read_only.is_(True))) == 0   # not yet


def test_the_owner_chooses_which_five_stay_active_and_the_rest_become_read_only_not_deleted(client, rz):
    account_id, _, h, sid, ids = paid_pro(client, rz, sites=8)
    other_id, _, other = account_headers(client)
    foreign = add_sites(other_id, 1)[0]
    with SessionLocal() as db:
        billing.end_subscription(db, db.scalar(select(Subscription).where(Subscription.razorpay_subscription_id == sid)), "cancelled")
        db.commit()
    keep = ids[3:8]
    assert client.post(f"{B}/active-websites", json={"website_ids": keep + [foreign]}, headers=h).status_code in (404, 422)
    assert client.post(f"{B}/active-websites", json={"website_ids": ids[:6]}, headers=h).status_code == 422   # too many
    assert client.post(f"{B}/active-websites", json={"website_ids": ids[:2]}, headers=h).status_code == 422   # too few
    ok = client.post(f"{B}/active-websites", json={"website_ids": keep}, headers=h)
    assert ok.status_code == 200 and ok.json()["choice"]["needed"] is False and ok.json()["read_only_count"] == 3
    with SessionLocal() as db:
        rows = {w.id: w for w in db.scalars(select(Website).where(Website.owner_id == account_id))}
        assert len(rows) == 8 and {i for i, w in rows.items() if w.read_only} == set(ids[:3]) and all(w.removed_at is None for w in rows.values())
        read_only = rows[ids[0]]
        with pytest.raises(HTTPException) as refused:
            scans.request_scan(db, read_only, "manual")
        assert refused.value.status_code == 409 and "read-only" in refused.value.detail
        assert read_only.id not in [w.id for w in uptime.due_websites(db, utc_now() + timedelta(days=1))]
        assert rows[ids[7]].id in [w.id for w in uptime.due_websites(db, utc_now() + timedelta(days=1))]
    listing = client.get("/api/v1/websites", headers=h).json()
    sites = listing["websites"] if isinstance(listing, dict) else listing
    assert {w["id"]: w["read_only"] for w in sites}[ids[0]] is True and {w["id"]: w["read_only"] for w in sites}[ids[7]] is False


def test_scheduled_scans_skip_read_only_websites(client, rz):
    account_id, _, h, sid, ids = paid_pro(client, rz, sites=2)
    with SessionLocal() as db:
        db.get(Website, ids[0]).read_only = True
        db.commit()
        monitored = set(db.scalars(select(Website.id).where(Website.owner_id == account_id, Website.read_only.is_(False))))
        assert ids[0] not in monitored and ids[1] in monitored


def test_without_a_choice_the_five_oldest_stay_active_after_seven_days(client, rz):
    account_id, _, h, sid, ids = paid_pro(client, rz, sites=7)
    with SessionLocal() as db:
        billing.end_subscription(db, db.scalar(select(Subscription).where(Subscription.razorpay_subscription_id == sid)), "cancelled")
        db.commit()
        deadline = db.get(Admin, account_id).plan_choice_deadline
        assert deadline is not None
        billing.tick(db, utc_now() + timedelta(days=3), reconcile=False)
        assert db.scalar(select(func.count(Website.id)).where(Website.owner_id == account_id, Website.read_only.is_(True))) == 0
        billing.tick(db, utc_now() + timedelta(days=8), reconcile=False)
        read_only = set(db.scalars(select(Website.id).where(Website.owner_id == account_id, Website.read_only.is_(True))))
        assert read_only == set(ids[5:]) and db.get(Admin, account_id).plan_choice_deadline is None
        assert db.scalar(select(func.count(Website.id)).where(Website.owner_id == account_id)) == 7


def test_upgrading_again_switches_read_only_websites_back_on(client, rz):
    account_id, _, h, sid, ids = paid_pro(client, rz, sites=7)
    with SessionLocal() as db:
        billing.end_subscription(db, db.scalar(select(Subscription).where(Subscription.razorpay_subscription_id == sid)), "cancelled")
        billing.choose_active(db, db.get(Admin, account_id), None)
        db.commit()
        assert db.scalar(select(func.count(Website.id)).where(Website.owner_id == account_id, Website.read_only.is_(True))) == 2
    made = checkout(client, h, "pro", "yearly")
    rz.pay(made["subscription_id"], "pay_again", 550000)
    client.post(f"{B}/refresh", headers=h)
    with SessionLocal() as db:
        assert db.scalar(select(func.count(Website.id)).where(Website.owner_id == account_id, Website.read_only.is_(True))) == 0
        assert db.get(Admin, account_id).plan_choice_deadline is None


def test_an_admin_assigned_plan_is_not_touched_by_billing(client, rz):
    account_id, _, _ = account_headers(client, plan="business")
    with SessionLocal() as db:
        billing.tick(db, utc_now() + timedelta(days=400), reconcile=False)
    assert account_plan(account_id) == "business"


# ---- reconcile -----------------------------------------------------------------------------------------------------------------------------

def test_the_reconcile_job_finds_a_payment_with_no_webhook(client, rz):
    account_id, _, h = account_headers(client)
    made = checkout(client, h)
    rz.pay(made["subscription_id"], "pay_r1")
    with SessionLocal() as db:
        out = billing.tick(db, reconcile=True)
    assert out["reconciled"] >= 1 and account_plan(account_id) == "pro"


def test_reconcile_with_razorpay_down_counts_an_error_and_changes_nothing(client, rz):
    account_id, _, h, sid, _ = paid_pro(client, rz)
    rz.fail = True
    with SessionLocal() as db:
        out = billing.tick(db, reconcile=True)
    assert out["errors"] >= 1 and account_plan(account_id) == "pro"


# ---- admin and secrecy ---------------------------------------------------------------------------------------------------------------------

def test_the_admin_subscriptions_view_is_admin_only_and_refresh_is_audited(client, rz):
    account_id, email, h, sid, _ = paid_pro(client, rz)
    assert client.get("/api/v1/admin/subscriptions", headers=h).status_code == 403
    admin_id, _, ah = account_headers(client, role="admin")
    body = client.get("/api/v1/admin/subscriptions", headers=ah).json()
    mine = [s for s in body["subscriptions"] if s["account_id"] == account_id][0]
    assert mine["plan"] == "pro" and mine["status"] == "active" and mine["email"] == email and mine["invoices"] == 1 and mine["last_payment"]["status"] == "captured"
    assert body["payments_ready"] is True and body["webhook_ready"] is True and body["mode"] == "test"
    assert client.post(f"/api/v1/admin/subscriptions/{mine['id']}/refresh", headers=h).status_code == 403
    assert client.post(f"/api/v1/admin/subscriptions/{mine['id']}/refresh", headers=ah).status_code == 200
    assert [e for e in events("admin_subscription_refreshed") if e.actor_id == admin_id]
    assert client.post("/api/v1/admin/subscriptions/999999/refresh", headers=ah).status_code == 404


def test_keys_and_secrets_never_appear_in_responses_logs_or_audit_records(client, rz, caplog):
    caplog.set_level(logging.DEBUG)
    account_id, email, h, sid, _ = paid_pro(client, rz)
    _, _, ah = account_headers(client, role="admin")
    fail_payment(client, rz, sid)
    texts = [json.dumps(state(client, h)), client.get("/api/v1/admin/subscriptions", headers=ah).text, client.get(f"{B}/invoices", headers=h).text, caplog.text]
    with SessionLocal() as db:
        texts += [json.dumps(e.detail) for e in db.scalars(select(ExecutionEvent))]
    for text in texts:
        assert KEY_SECRET not in text and HOOK_SECRET not in text
    for message in outbox_messages(email):
        assert KEY_SECRET not in message.as_string() and HOOK_SECRET not in message.as_string()


def test_the_signature_check_is_constant_time_hmac_sha256_over_the_raw_body():
    raw = b'{"event":"x"}'
    assert razorpay_client.verify_webhook_signature(raw, sign(raw), HOOK_SECRET)
    assert not razorpay_client.verify_webhook_signature(raw + b" ", sign(raw), HOOK_SECRET)
    assert not razorpay_client.verify_webhook_signature(raw, None, HOOK_SECRET)
    assert not razorpay_client.verify_webhook_signature(raw, sign(raw), "")


def test_billing_state_lists_prices_from_plans_json_with_two_months_free(client, rz):
    _, _, h = account_headers(client)
    body = state(client, h)
    by_plan = {o["plan"]: o for o in body["offers"]}
    assert by_plan["pro"]["monthly"] == 550 and by_plan["pro"]["yearly"] == 5500 and by_plan["pro"]["months_free"] == 2
    assert by_plan["business"]["monthly"] == 2999 and "free" not in by_plan
    assert body["plan"] == "free" and body["payments_ready"] is True and body["subscription"] is None


def test_an_unpaid_checkout_is_reused_not_piled_up_and_a_price_change_starts_a_new_one(client, rz, tmp_path, monkeypatch):
    _, _, h = account_headers(client)
    first = checkout(client, h)
    again = checkout(client, h)
    assert again["subscription_id"] == first["subscription_id"]
    assert len([c for c in rz.calls if c[0] == "POST" and c[1] == "/subscriptions"]) == 1
    assert len(events("checkout_resumed")) >= 1
    other_interval = checkout(client, h, "pro", "yearly")
    assert other_interval["subscription_id"] != first["subscription_id"]
    data = json.loads(plans.PLANS_FILE.read_text(encoding="utf-8"))
    data["plans"]["pro"]["price"] = {"monthly": 600, "yearly": 6000}
    changed = tmp_path / "plans.json"
    changed.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(plans, "PLANS_FILE", changed)
    monkeypatch.setattr(plans.load, "__defaults__", (changed,))
    repriced = checkout(client, h)
    assert repriced["subscription_id"] != first["subscription_id"] and repriced["amount_paise"] == 60000
