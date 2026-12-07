"""Alert webhooks (Business plan): Slack and generic, signed, retried, logged.

The address comes from a customer, so it is treated as hostile:
* https on port 443 only, a DNS name (never an IP literal), no user name or password in it; Slack addresses must be hooks.slack.com/services/...
* before EVERY attempt the name is resolved once, every answer must be a public address (ip_policy), and the connection is pinned to that
  address while the certificate is checked against the name;
* no redirects are followed, only the status number of the answer is looked at (the body is never read or logged), and the whole attempt
  is cut off after a few seconds.
The address and the signing secret are stored encrypted with WEBHOOK_ENCRYPTION_KEY (backend/.env, docs/RUNBOOK.md); without it nothing is sent.

Generic webhooks are signed:  X-SNWS-Signature: sha256=HMAC-SHA256(secret, "<X-SNWS-Timestamp>." + body).  Slack cannot check a signature.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import threading
from datetime import timedelta
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, func, select, update

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.admin import Admin
from app.models.webhook import AlertWebhook, AlertWebhookDelivery
from app.models.website import Website
from app.services import ip_policy, plans

MAX_PER_ACCOUNT = 3
TIMEOUT_SECONDS = 5
HARD_LIMIT_SECONDS = 10
RETRY_AFTER_SECONDS = (60, 300, 1800, 7200, 43200)   # after attempts 1..5; the sixth failure is final
KEEP_DAYS = 30
BATCH = 20
KEY_MISSING = "Webhooks are not available on this server yet: the administrator has to create the webhook encryption key."


class WebhookError(ValueError):
    """A plain message for the person who typed the address."""


class KeyProblem(RuntimeError):
    pass


def _fernet() -> Fernet:
    try:
        return Fernet(settings.webhook_encryption_key.get_secret_value().encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise KeyProblem(KEY_MISSING) from error


def key_ready() -> bool:
    try:
        _fernet()
        return True
    except KeyProblem:
        return False


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(stored: str) -> str:
    try:
        return _fernet().decrypt(stored.encode("ascii")).decode("utf-8")
    except InvalidToken as error:
        raise KeyProblem("This webhook cannot be read: the server's encryption key changed. Remove it and add it again.") from error


def included(account: Admin) -> bool:
    return "webhook" in plans.get(account.plan).get("alerts", [])


def check_url(kind: str, url: str) -> tuple[str, str]:
    """(host, path with query) for an address we are willing to send to; WebhookError otherwise. Does not resolve the name."""
    text = (url or "").strip()
    if not text or len(text) > 500 or not re.fullmatch(r"[\x21-\x7e]+", text):
        raise WebhookError("Enter the full https:// address, without spaces (up to 500 characters).")
    parts = urlsplit(text)
    try:
        port = parts.port
    except ValueError:
        raise WebhookError("That address has an invalid port.") from None
    host = (parts.hostname or "").rstrip(".")
    if parts.scheme != "https" or port not in (None, 443):
        raise WebhookError("Only https:// addresses on the normal port (443) are allowed.")
    if parts.username or parts.password or parts.fragment or "\\" in text:
        raise WebhookError("The address must not contain a user name, a password, # or \\.")
    if "." not in host or not re.fullmatch(r"[a-z0-9.-]{1,253}", host) or not re.search(r"[a-z]", host.rsplit(".", 1)[-1]):
        raise WebhookError("Use a public host name, not an IP address or a local name.")
    try:
        ipaddress.ip_address(host)
        raise WebhookError("Use a public host name, not an IP address.")
    except WebhookError:
        raise
    except ValueError:
        pass
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    if kind == "slack" and (host != "hooks.slack.com" or not parts.path.startswith("/services/")):
        raise WebhookError("A Slack webhook address starts with https://hooks.slack.com/services/")
    return host, path


def resolve(host: str) -> str:
    return ip_policy.resolve_public(host, 443)[0]


class _Pinned(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str):
        super().__init__(host, 443, timeout=TIMEOUT_SECONDS, context=ssl.create_default_context())
        self.pinned_ip = ip

    def connect(self):
        sock = socket.create_connection((self.pinned_ip, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def transport(ip: str, host: str, path: str, body: bytes, headers: dict) -> int:
    """One POST to the pinned address. Returns the status number; the answer's body is never read."""
    connection = _Pinned(host, ip)

    def cut():
        sock = connection.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    guard = threading.Timer(HARD_LIMIT_SECONDS, cut)
    guard.daemon = True
    guard.start()
    try:
        connection.request("POST", path, body=body, headers=headers)
        return connection.getresponse().status
    finally:
        guard.cancel()
        connection.close()


def sign(secret: str, timestamp: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()


def _slack_text(value: str) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _body(hook: AlertWebhook, payload: dict) -> bytes:
    if hook.kind == "slack":
        text = f"*{_slack_text(payload['website'])}*: [{_slack_text(payload.get('severity', 'info')).upper()}] {_slack_text(payload['title'])}\n{_slack_text(payload['link'])}"
        return json.dumps({"text": text}).encode("utf-8")
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def send_once(hook: AlertWebhook, delivery: AlertWebhookDelivery, now=None, send=None) -> tuple[bool, int | None, str | None]:
    """(delivered, status number, short reason). KeyProblem is raised: that is our fault, not the receiver's."""
    now = now or utc_now()
    url = decrypt(hook.url_encrypted)
    secret = decrypt(hook.secret_encrypted) if hook.secret_encrypted else None
    try:
        host, path = check_url(hook.kind, url)
        ip = resolve(host)
    except ip_policy.Blocked as error:
        return False, None, error.code[:60]
    except WebhookError:
        return False, None, "address_not_allowed"
    body = _body(hook, delivery.payload)
    timestamp = str(int(now.timestamp()))
    headers = {"Content-Type": "application/json", "User-Agent": f"{settings.brand_short}-Webhook", "X-SNWS-Delivery": str(delivery.id), "X-SNWS-Timestamp": timestamp}
    if secret:
        headers["X-SNWS-Signature"] = sign(secret, timestamp, body)
    try:
        status = (send or transport)(ip, host, path, body, headers)
    except ssl.SSLCertVerificationError:
        return False, None, "certificate_not_valid"
    except (TimeoutError, socket.timeout):
        return False, None, "timed_out"
    except (OSError, http.client.HTTPException, ValueError):
        return False, None, "could_not_connect"
    if 200 <= status < 300:
        return True, status, None
    return False, status, "redirect_not_followed" if 300 <= status < 400 else "refused_by_receiver"


def record_result(delivery: AlertWebhookDelivery, result, now, *, retry: bool = True) -> None:
    delivered, status, reason = result
    delivery.attempts += 1
    delivery.response_status, delivery.error = status, reason
    if delivered or not retry or delivery.attempts > len(RETRY_AFTER_SECONDS):
        delivery.status, delivery.finished_at, delivery.next_attempt_at = "delivered" if delivered else "failed", now, None
    else:
        delivery.status, delivery.next_attempt_at = "pending", now + timedelta(seconds=RETRY_AFTER_SECONDS[delivery.attempts - 1])


def add(db, account: Admin, kind: str, label: str, url: str, alert_types: list[str]) -> tuple[AlertWebhook, str | None]:
    """The new webhook and, for a generic one, its signing secret (shown this once)."""
    from app.services.alerts import ALERT_TYPES
    if kind not in ("slack", "generic"):
        raise WebhookError("Choose Slack or generic.")
    types = [t for t in ALERT_TYPES if t in set(alert_types)]
    if not types or set(alert_types) - set(ALERT_TYPES):
        raise WebhookError("Choose at least one alert type from the list.")
    host, _ = check_url(kind, url)
    try:
        resolve(host)
    except ip_policy.Blocked:
        raise WebhookError("That host name does not lead to a public address, so nothing can be sent there.") from None
    if (db.scalar(select(func.count(AlertWebhook.id)).where(AlertWebhook.account_id == account.id)) or 0) >= MAX_PER_ACCOUNT:
        raise WebhookError(f"You can have up to {MAX_PER_ACCOUNT} webhooks. Remove one first.")
    secret = _make_secret() if kind == "generic" else None
    hook = AlertWebhook(account_id=account.id, kind=kind, label=(label or "").strip()[:60] or host[:60], url_host=host, url_encrypted=encrypt(url.strip()),
                        secret_encrypted=encrypt(secret) if secret else None, alert_types=types, created_at=utc_now())
    db.add(hook)
    db.flush()
    return hook, secret


def _make_secret() -> str:
    return "whsec_" + secrets.token_urlsafe(32)


def new_secret(hook: AlertWebhook) -> str:
    secret = _make_secret()
    hook.secret_encrypted = encrypt(secret)
    return secret


def mine(db, account_id: int, webhook_id: int) -> AlertWebhook | None:
    return db.scalar(select(AlertWebhook).where(AlertWebhook.id == webhook_id, AlertWebhook.account_id == account_id))


def remove(db, hook: AlertWebhook) -> None:
    db.execute(delete(AlertWebhookDelivery).where(AlertWebhookDelivery.webhook_id == hook.id))
    db.delete(hook)


def view(hook: AlertWebhook) -> dict:
    return {"id": hook.id, "kind": hook.kind, "label": hook.label, "host": hook.url_host, "alert_types": hook.alert_types,
            "signed": hook.secret_encrypted is not None, "created_at": as_utc(hook.created_at).isoformat()}


def delivery_view(row: AlertWebhookDelivery) -> dict:
    iso = lambda v: as_utc(v).isoformat() if v else None
    return {"id": row.id, "type": row.alert_type, "title": row.payload.get("title", ""), "status": row.status, "attempts": row.attempts,
            "response_status": row.response_status, "error": row.error, "at": iso(row.created_at), "next_attempt_at": iso(row.next_attempt_at)}


def queue(db, owner: Admin, website: Website, alert_type: str, title: str, link: str, now, severity: str) -> int:
    """One pending delivery for each of the owner's webhooks that chose this alert type. Email switches play no part."""
    if not included(owner):
        return 0
    payload = {"event": alert_type, "website": website.domain or website.name, "severity": severity, "title": title, "link": link, "occurred_at": as_utc(now).isoformat()}
    made = 0
    for hook in db.scalars(select(AlertWebhook).where(AlertWebhook.account_id == owner.id)):
        if alert_type in hook.alert_types:
            db.add(AlertWebhookDelivery(webhook_id=hook.id, website_id=website.id, alert_type=alert_type, payload=payload, status="pending", attempts=0,
                                        created_at=now, next_attempt_at=now))
            made += 1
    return made


def tick(db, now=None, send=None) -> dict:
    """Send what is due (monitor role). Each row is claimed and committed BEFORE the network call, so it is never sent twice at once."""
    now = now or utc_now()
    result = {"delivered": 0, "failed": 0, "dropped": 0}
    db.execute(delete(AlertWebhookDelivery).where(AlertWebhookDelivery.status != "pending", AlertWebhookDelivery.created_at < now - timedelta(days=KEEP_DAYS)))
    db.commit()
    if not key_ready():
        return {**result, "unavailable": True}    # kept waiting; no attempt is counted for a fault of ours
    due = list(db.scalars(select(AlertWebhookDelivery.id).where(AlertWebhookDelivery.status == "pending", AlertWebhookDelivery.next_attempt_at <= now)
                          .order_by(AlertWebhookDelivery.next_attempt_at).limit(BATCH)))
    for delivery_id in due:
        claimed = db.execute(update(AlertWebhookDelivery).where(AlertWebhookDelivery.id == delivery_id, AlertWebhookDelivery.status == "pending",
                                                                AlertWebhookDelivery.next_attempt_at <= now)
                             .values(next_attempt_at=now + timedelta(minutes=2)))
        db.commit()
        if not claimed.rowcount:
            continue
        row = db.get(AlertWebhookDelivery, delivery_id)
        hook = db.get(AlertWebhook, row.webhook_id)
        owner = db.get(Admin, hook.account_id) if hook else None
        website = db.get(Website, row.website_id) if row.website_id else None
        if hook is None or owner is None or not owner.running or not included(owner) or website is None or website.removed_at is not None or website.owner_id != owner.id:
            row.status, row.error, row.finished_at, row.next_attempt_at = "failed", "no_longer_wanted", now, None
            result["dropped"] += 1
        else:
            try:
                outcome = send_once(hook, row, now, send)
            except KeyProblem:
                outcome = (False, None, "key_problem")
            record_result(row, outcome, now)
            result["delivered" if outcome[0] else "failed"] += 1
        db.commit()
    return result
