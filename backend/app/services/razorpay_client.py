"""A small Razorpay REST client (standard library only; no new package).

* Talks only to https://api.razorpay.com/v1 (a fixed address, not a setting).
* Keys come from settings (backend/.env). They are never logged, never returned and never put in an error message.
* TEST MODE FIRST: a live key (rzp_live_...) is refused unless RAZORPAY_ALLOW_LIVE=true.
* Webhook signature: HMAC-SHA256 of the raw request body with the webhook secret, compared in constant time.
"""
import base64
import hashlib
import hmac
import json
import urllib.error
import urllib.request

from app.core.config import settings

API_BASE = "https://api.razorpay.com/v1"
TIMEOUT_SECONDS = 20


class RazorpayError(Exception):
    """A Razorpay call failed. `code` is a short machine word; the message never contains keys."""

    def __init__(self, code: str, message: str = "", status: int | None = None):
        super().__init__(message or code)
        self.code, self.status = code, status


def mode() -> str:
    key = settings.razorpay_key_id
    return "live" if key.startswith("rzp_live_") else "test" if key.startswith("rzp_test_") else "none"


def configured() -> bool:
    return mode() != "none" and bool(settings.razorpay_key_secret.get_secret_value()) and (mode() == "test" or settings.razorpay_allow_live)


def public_key() -> str:
    """The key id is public (Checkout.js needs it). The secret never leaves the server."""
    return settings.razorpay_key_id


def webhook_configured() -> bool:
    return bool(settings.razorpay_webhook_secret.get_secret_value())


def verify_webhook_signature(raw_body: bytes, signature: str | None, secret: str | None = None) -> bool:
    secret = settings.razorpay_webhook_secret.get_secret_value() if secret is None else secret
    if not secret or not signature:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, str(signature).strip())


def parse_error(raw) -> tuple[str, str]:
    """(code, message) from a Razorpay error body of ANY shape: {"error": {"code", "description"}}, {"error": "text"}, {"message": ...}, a list,
    plain text, HTML, empty or not JSON. Always short, never raises, and never contains anything but what the service said (no keys)."""
    try:
        text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    except Exception:
        return "", ""
    try:
        data = json.loads(text)
    except Exception:
        return "", " ".join(text.split())[:200]
    node = data.get("error", data) if isinstance(data, dict) else data
    if isinstance(node, dict):
        code, message = node.get("code") or node.get("reason") or "", node.get("description") or node.get("message") or ""
    elif isinstance(node, str):
        code, message = "", node
    elif isinstance(node, list) and node:
        return parse_error(json.dumps(node[0]))
    else:
        code, message = "", ""
    return str(code)[:40], " ".join(str(message).split())[:200]


def _http(method: str, path: str, body: dict | None) -> dict:
    if not configured():
        raise RazorpayError("not_configured", "Payments are not set up on this server.")
    token = base64.b64encode(f"{settings.razorpay_key_id}:{settings.razorpay_key_secret.get_secret_value()}".encode()).decode()
    request = urllib.request.Request(API_BASE + path, method=method, data=None if body is None else json.dumps(body).encode("utf-8"),
                                     headers={"Authorization": f"Basic {token}", "Content-Type": "application/json", "User-Agent": f"{settings.brand_name}"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:   # noqa: S310 - fixed https host
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        try:
            raw = error.read()
        except Exception:
            raw = b""
        code, message = parse_error(raw)
        for secret in (settings.razorpay_key_secret.get_secret_value(), settings.razorpay_webhook_secret.get_secret_value(), settings.razorpay_key_id):
            if secret and len(secret) >= 6:
                message = message.replace(secret, "***")   # a service message must never carry a key back to a log or a page
        raise RazorpayError(code or "http_error", message, error.code) from None
    except Exception as error:
        raise RazorpayError("unreachable", type(error).__name__) from None


class Client:
    """`transport(method, path, body) -> dict` is replaceable, so tests never touch the network."""

    def __init__(self, transport=None):
        self.call = transport or _http

    def create_plan(self, *, name: str, interval: str, amount_paise: int, currency: str = "INR") -> dict:
        period, every = ("monthly", 1) if interval == "monthly" else ("yearly", 1)
        return self.call("POST", "/plans", {"period": period, "interval": every, "item": {"name": name, "amount": amount_paise, "currency": currency}})

    def create_subscription(self, *, plan_id: str, total_count: int, notes: dict) -> dict:
        return self.call("POST", "/subscriptions", {"plan_id": plan_id, "total_count": total_count, "customer_notify": 1, "notes": notes})

    def fetch_subscription(self, subscription_id: str) -> dict:
        return self.call("GET", f"/subscriptions/{subscription_id}", None)

    def cancel_subscription(self, subscription_id: str, at_cycle_end: bool) -> dict:
        return self.call("POST", f"/subscriptions/{subscription_id}/cancel", {"cancel_at_cycle_end": 1 if at_cycle_end else 0})

    def change_plan_at_cycle_end(self, subscription_id: str, plan_id: str) -> dict:
        return self.call("PATCH", f"/subscriptions/{subscription_id}", {"plan_id": plan_id, "schedule_change_at": "cycle_end"})

    def subscription_invoices(self, subscription_id: str) -> list[dict]:
        return list((self.call("GET", f"/invoices?subscription_id={subscription_id}", None) or {}).get("items") or [])
