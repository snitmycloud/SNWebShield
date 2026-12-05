"""Business webhooks: who may add them, which addresses are accepted, signing, retries, the log, the test button and ownership."""
import hashlib
import hmac
import json
from datetime import timedelta

import pytest
from pydantic import SecretStr
from sqlalchemy import select

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.webhook import AlertWebhook, AlertWebhookDelivery
from app.models.website import Website
from app.services import alerts, ip_policy, webhooks
from account_helpers import account_headers
from test_monitor import client, inbox, verified_site  # noqa: F401  (client is a fixture)

W = "/api/v1/webhooks"
URL = "https://hooks.customer.example.com/in/abc123token"
IP = "93.184.216.34"


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    monkeypatch.setattr(webhooks, "resolve", lambda host: IP)


class Receiver:
    def __init__(self, *answers):
        self.answers, self.got = list(answers) or [200], []

    def __call__(self, ip, host, path, body, headers):
        self.got.append((ip, host, path, body, headers))
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer


def add(client, headers, kind="generic", url=URL, types=("site_down_up",)):
    return client.post(W, headers=headers, json={"kind": kind, "label": "Ops", "url": url, "alert_types": list(types)})


def business(client, **kw):
    owner, email, headers, site, domain = verified_site(client, plan="business")
    made = add(client, headers, **kw)
    assert made.status_code == 201, made.text
    return owner, email, headers, site, domain, made.json()


def raise_one(site, kind="site_down_up", key="k"):
    with SessionLocal() as db:
        alerts.raise_alert(db, db.get(Website, site), kind, key, headline="Your website is down", what="secret detail", do="Check.")
        db.commit()


def run(receiver, now=None):
    with SessionLocal() as db:
        return webhooks.tick(db, now or utc_now(), receiver)


def log_of(client, headers, hook):
    return client.get(f"{W}/{hook}/deliveries", headers=headers).json()["deliveries"]


def test_only_the_business_plan_can_add_one(client):
    _, _, headers, _, _ = verified_site(client, plan="pro")
    refused = add(client, headers)
    assert refused.status_code == 402 and "Business" in refused.json()["detail"]["message"]
    assert client.get(W, headers=headers).json()["included"] is False


@pytest.mark.parametrize("url", ["http://a.example.com/x", "https://127.0.0.1/x", "https://[::1]/x", "https://localhost/x", "https://a.example.com:8443/x",
                                 "https://user:pw@a.example.com/x", "https://a.example.com/x#f", "https://a.example.com/a b", "https://2130706433/x", "ftp://a.example.com/"])
def test_unsafe_addresses_are_refused(client, url):
    _, _, headers, _, _ = verified_site(client, plan="business")
    assert add(client, headers, url=url).status_code == 422


def test_slack_addresses_must_be_slack(client):
    _, _, headers, _, _ = verified_site(client, plan="business")
    assert add(client, headers, kind="slack", url=URL).status_code == 422
    made = add(client, headers, kind="slack", url="https://hooks.slack.com/services/T0/B0/xyz")
    assert made.status_code == 201 and made.json()["secret"] is None


@pytest.mark.parametrize("answer", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "192.168.1.1"])
def test_a_name_that_leads_to_a_private_address_is_refused_when_added_and_when_sending(client, monkeypatch, answer):
    monkeypatch.undo()
    monkeypatch.setattr(ip_policy.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (answer, 443))])
    with pytest.raises(ip_policy.Blocked):
        webhooks.resolve("rebound.example.com")


def test_a_name_that_turns_private_after_adding_is_never_contacted(client, monkeypatch):
    _, _, headers, site, _, made = business(client)
    raise_one(site)

    def private(host):
        raise ip_policy.Blocked("private_or_reserved_address")

    monkeypatch.setattr(webhooks, "resolve", private)
    receiver = Receiver()
    run(receiver)
    assert receiver.got == [] and log_of(client, headers, made["created"])[0]["error"] == "private_or_reserved_address"


def test_the_secret_is_shown_once_and_address_and_secret_are_stored_encrypted(client):
    _, _, headers, _, _, made = business(client)
    assert made["secret"].startswith("whsec_")
    listed = client.get(W, headers=headers).text
    assert made["secret"] not in listed and "abc123token" not in listed and "hooks.customer.example.com" in listed
    with SessionLocal() as db:
        row = db.get(AlertWebhook, made["created"])
        assert "abc123token" not in row.url_encrypted and made["secret"] not in row.secret_encrypted


def test_an_alert_is_sent_signed_to_the_pinned_address_without_the_details(client):
    _, _, headers, site, domain, made = business(client)
    raise_one(site)
    receiver = Receiver(200)
    assert run(receiver)["delivered"] >= 1
    ip, host, path, body, sent = [g for g in receiver.got if g[1] == "hooks.customer.example.com" and domain.encode() in g[3]][0]
    assert (ip, path) == (IP, "/in/abc123token")
    expected = "sha256=" + hmac.new(made["secret"].encode(), sent["X-SNWS-Timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
    assert sent["X-SNWS-Signature"] == expected
    data = json.loads(body)
    assert data["event"] == "site_down_up" and data["website"] == domain and f"/#/websites/{site}" in data["link"]
    assert b"secret detail" not in body
    [entry] = log_of(client, headers, made["created"])
    assert entry["status"] == "delivered" and entry["response_status"] == 200 and entry["attempts"] == 1


def test_only_the_chosen_types_are_sent_and_the_email_switch_does_not_matter(client):
    _, email, headers, site, _, made = business(client, types=("site_down_up",))
    client.put("/api/v1/alerts/preferences/site_down_up", headers=headers, json={"enabled": False})
    raise_one(site, "verification_lost")
    raise_one(site, "site_down_up")
    assert [e["type"] for e in log_of(client, headers, made["created"])] == ["site_down_up"] and len(inbox(email)) == 1   # only the other type was emailed


@pytest.mark.parametrize("answer, reason", [(500, "refused_by_receiver"), (302, "redirect_not_followed"), (OSError("x"), "could_not_connect"), (TimeoutError(), "timed_out")])
def test_a_failure_is_retried_on_the_schedule_and_given_up_after_the_last(client, answer, reason):
    _, _, headers, site, _, made = business(client)
    raise_one(site)
    receiver, now = Receiver(answer), utc_now()
    for wait in (0, *webhooks.RETRY_AFTER_SECONDS):
        now += timedelta(seconds=wait)
        run(receiver, now - timedelta(seconds=1) if wait else now + timedelta(seconds=1))   # one second early: nothing
        run(receiver, now + timedelta(seconds=2))
        now += timedelta(seconds=2)
    [entry] = log_of(client, headers, made["created"])
    assert entry["status"] == "failed" and entry["attempts"] == 6 and entry["error"] == reason and entry["next_attempt_at"] is None


def test_nothing_is_sent_after_a_downgrade_a_removed_website_or_a_disabled_account(client):
    for change in ("downgrade", "removed", "disabled"):
        owner, _, _, site, _, _ = business(client)
        raise_one(site)
        with SessionLocal() as db:
            if change == "downgrade":
                db.get(Admin, owner).plan = "pro"
            elif change == "removed":
                db.get(Website, site).removed_at = utc_now()
            else:
                db.get(Admin, owner).is_active = False
            db.commit()
        receiver = Receiver()
        run(receiver)
        with SessionLocal() as db:
            row = db.scalar(select(AlertWebhookDelivery).join(AlertWebhook).where(AlertWebhook.account_id == owner))
            assert row.status == "failed" and row.error == "no_longer_wanted", change


def test_without_the_key_deliveries_wait_and_nothing_can_be_added(client, monkeypatch):
    _, _, headers, site, _, made = business(client)
    raise_one(site)
    monkeypatch.setattr(settings, "webhook_encryption_key", SecretStr(""))
    receiver = Receiver()
    assert run(receiver)["unavailable"] and receiver.got == []
    assert add(client, headers).status_code == 503 and log_of(client, headers, made["created"])[0]["attempts"] == 0


def test_the_test_button_sends_once_logs_it_and_is_limited(client, monkeypatch):
    _, _, headers, _, _, made = business(client)
    receiver = Receiver(500)
    monkeypatch.setattr(webhooks, "transport", receiver)
    url = f"{W}/{made['created']}/test"
    first = client.post(url, headers=headers, json={}).json()
    assert first["status"] == "failed" and first["response_status"] == 500 and first["next_attempt_at"] is None
    for _ in range(4):
        assert client.post(url, headers=headers, json={}).status_code == 200
    limited = client.post(url, headers=headers, json={})
    assert limited.status_code == 429 and limited.json()["detail"]["available_at"] and len(receiver.got) == 5


def test_someone_elses_webhook_is_not_found_and_changes_need_csrf(client):
    _, _, headers, _, _, made = business(client)
    hook = made["created"]
    _, _, other, _, _ = verified_site(client, plan="business")
    for method, path, body in (("get", f"{W}/{hook}/deliveries", None), ("post", f"{W}/{hook}/test", {}), ("delete", f"{W}/{hook}", None),
                               ("put", f"{W}/{hook}/types", {"alert_types": ["site_down_up"]})):
        response = client.request(method.upper(), path, headers=other, json=body)
        assert response.status_code == 404, path
    no_csrf = {k: v for k, v in headers.items() if k.lower() != "x-csrf-token"}
    assert client.delete(f"{W}/{hook}", headers=no_csrf).status_code in (401, 403)
    assert client.delete(f"{W}/{hook}", headers=headers).json()["webhooks"] == []


def test_three_is_the_most_and_types_must_be_known(client):
    _, _, headers, _, _, _ = business(client)
    assert add(client, headers, types=()).status_code == 422 and add(client, headers, types=("nonsense",)).status_code == 422
    assert add(client, headers).status_code == 201 and add(client, headers).status_code == 201
    assert add(client, headers).status_code == 422


def test_the_connection_is_pinned_to_the_checked_address(monkeypatch):
    seen = {}

    def connect(address, timeout=None):
        seen["address"] = address
        raise OSError("stop here")

    monkeypatch.setattr(webhooks.socket, "create_connection", connect)
    with pytest.raises(OSError):
        webhooks.transport(IP, "hooks.customer.example.com", "/x", b"{}", {})
    assert seen["address"] == (IP, 443)
