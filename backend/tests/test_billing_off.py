"""BILLING_ENABLED=false (the default): no NEW checkout or plan change. Cancelling, checking, webhooks and the reconcile job still reach Razorpay."""
import hashlib
import hmac
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import func, select

from app.core.config import Settings, settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.main import app
from app.models.admin import Admin
from app.models.billing import Subscription, WebhookEvent
from app.models.website import Website
from app.services import billing, razorpay_client
from account_helpers import account_headers
from test_billing import FakeRazorpay, add_sites, event_body

B = "/api/v1/billing"
MESSAGE = "Paid plans are coming soon"


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def rz(monkeypatch):
    """Razorpay keys ARE set (so only the switch can be what stops things) but billing is off."""
    monkeypatch.setattr(settings, "razorpay_key_id", "rzp_test_off123")
    monkeypatch.setattr(settings, "razorpay_key_secret", SecretStr("off-secret-value"))
    monkeypatch.setattr(settings, "razorpay_webhook_secret", SecretStr("off-webhook-secret"))
    monkeypatch.setattr(settings, "billing_enabled", False)
    fake = FakeRazorpay()
    real = razorpay_client.Client
    monkeypatch.setattr(razorpay_client, "Client", lambda transport=None: real(transport=fake))
    return fake


def test_billing_is_off_by_default_even_when_the_keys_are_set(monkeypatch):
    monkeypatch.delenv("BILLING_ENABLED", raising=False)
    assert Settings(_env_file=None).billing_enabled is False
    monkeypatch.setenv("RAZORPAY_KEY_ID", "rzp_test_x")
    assert Settings(_env_file=None).billing_enabled is False


def test_the_billing_page_says_off_lists_the_plans_and_never_says_payments_are_ready(client, rz):
    _, _, h = account_headers(client)
    body = client.get(B, headers=h).json()
    assert body["billing_enabled"] is False and body["payments_ready"] is False
    assert body["plan"] == "free" and body["max_websites"] == 5
    assert {o["plan"] for o in body["offers"]} == {"pro", "business"}   # the plans and prices from plans.json are still shown


@pytest.mark.parametrize("method,path,body", [
    ("post", f"{B}/checkout", {"plan": "pro", "interval": "monthly"}),
    ("post", f"{B}/change", {"plan": "pro", "interval": "monthly"})])
def test_a_new_checkout_or_plan_change_refuses_with_a_plain_message_and_never_calls_razorpay(client, rz, method, path, body):
    account_id, _, h = account_headers(client)
    response = getattr(client, method)(path, json=body, headers=h)
    assert response.status_code == 503 and response.json()["detail"]["code"] == "billing_off" and MESSAGE in response.json()["detail"]["message"]
    assert rz.calls == []
    with SessionLocal() as db:
        assert db.scalar(select(func.count(Subscription.id)).where(Subscription.account_id == account_id)) == 0


def test_webhooks_are_still_checked_and_read_while_billing_is_off(client, rz):
    raw = event_body("subscription.activated", {"id": "sub_x", "status": "active"})
    signed = hmac.new(b"off-webhook-secret", raw, hashlib.sha256).hexdigest()
    headers = {"content-type": "application/json"}
    assert client.post(f"{B}/webhook", content=raw, headers={**headers, "x-razorpay-signature": "bad"}).status_code == 400
    assert client.post(f"{B}/webhook", content=raw, headers={**headers, "x-razorpay-signature": signed}).status_code == 200


def test_the_reconcile_job_still_asks_razorpay_and_plan_deadlines_still_run(client, rz):
    account_id, _, h = account_headers(client, plan="free")
    ids = add_sites(account_id, 7)
    with SessionLocal() as db:
        db.add(Subscription(account_id=account_id, plan="pro", interval="monthly", razorpay_subscription_id="sub_waiting", status="created", created_at=utc_now(), updated_at=utc_now()))
        rz.subs["sub_waiting"] = {"id": "sub_waiting", "status": "created", "plan_id": "x", "current_end": None}
        db.get(Admin, account_id).plan_choice_deadline = utc_now() - timedelta(days=1)
        db.commit()
        result = billing.tick(db, utc_now(), reconcile=True)
    assert any("sub_waiting" in str(call) for call in rz.calls)
    assert result["chosen"] == 1                                         # the 7-day choice still ends: the 5 oldest stay active
    with SessionLocal() as db:
        assert set(db.scalars(select(Website.id).where(Website.owner_id == account_id, Website.read_only.is_(True)))) == set(ids[5:])


def test_an_admin_can_still_change_a_plan_by_hand_and_the_limits_follow(client, rz):
    _, _, admin = account_headers(client, "admin")
    user_id, _, user = account_headers(client, plan="pro")
    add_sites(user_id, 8)
    assert client.post(f"/api/v1/admin/users/{user_id}/plan", json={"plan": "free"}, headers=admin).status_code == 200
    body = client.get(B, headers=user).json()
    assert body["plan"] == "free" and body["choice"]["needed"] is True and body["choice"]["keep"] == 5   # the 7-day choice starts
    chosen = [w["id"] for w in body["choice"]["websites"]][:5]
    assert client.post(f"{B}/active-websites", json={"website_ids": chosen}, headers=user).status_code == 200   # choosing which stay active works while billing is off
    assert client.post(f"/api/v1/admin/users/{user_id}/plan", json={"plan": "pro"}, headers=admin).status_code == 200
    assert client.get(B, headers=user).json()["read_only_count"] == 0                                            # and a higher plan switches them back on


def test_the_free_limit_from_plans_json_still_applies(client, rz):
    user_id, _, h = account_headers(client)
    add_sites(user_id, 5)
    response = client.post("/api/v1/websites", json={"domain": "one-more.example.com"}, headers=h)
    assert response.status_code == 402 and response.json()["detail"]["code"] == "plan_limit"


def test_invoices_can_still_be_read_and_the_admin_view_says_billing_is_off(client, rz):
    _, _, h = account_headers(client)
    assert client.get(f"{B}/invoices", headers=h).json() == {"invoices": []}
    _, _, admin = account_headers(client, "admin")
    view = client.get("/api/v1/admin/subscriptions", headers=admin).json()
    assert view["billing_enabled"] is False and view["payments_ready"] is False
    assert client.post("/api/v1/admin/subscriptions/1/refresh", headers=admin).status_code in (404, 503)
    with SessionLocal() as db:
        db.add(Subscription(account_id=1, plan="pro", interval="monthly", razorpay_subscription_id="sub_adm", status="created", created_at=utc_now(), updated_at=utc_now()))
        rz.subs["sub_adm"] = {"id": "sub_adm", "status": "created", "plan_id": "x", "current_end": None}
        db.commit()
        sub_id = db.scalar(select(Subscription.id).where(Subscription.razorpay_subscription_id == "sub_adm"))
    client.post(f"/api/v1/admin/subscriptions/{sub_id}/refresh", headers=admin)
    assert any("sub_adm" in str(call) for call in rz.calls)               # an admin may still look at an existing subscription


def test_turning_billing_on_enables_the_actions_again(client, rz, monkeypatch):
    monkeypatch.setattr(settings, "billing_enabled", True)
    _, _, h = account_headers(client)
    assert client.post(f"{B}/checkout", json={"plan": "pro", "interval": "monthly"}, headers=h).status_code == 200
    assert client.get(B, headers=h).json()["payments_ready"] is True
