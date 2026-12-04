"""Cookie sign-in sessions and CSRF protection.

* The cookie holds 32 random bytes; the database keeps only their SHA-256. It is HttpOnly, SameSite=Lax (a link from an alert email
  keeps the person signed in), Path=/, and in production Secure with the `__Host-` prefix. Nothing that signs a person in is ever
  given to the page's JavaScript or kept in browser storage.
* CSRF: every request that changes something must carry `X-CSRF-Token`, an HMAC of the session value under the server secret. The page
  learns it from the sign-in answer or from GET /auth/session and keeps it in memory only. The Origin check is in core/origin.py.
* Ends after `session_idle_minutes` without the PERSON using the app (requests marked as background polling do not count), after
  `session_max_hours` in any case, at sign-out, and when the password changes or is reset or the account is disabled.
"""
import hashlib
import hmac
import re
import secrets
from datetime import timedelta
from uuid import uuid4

from sqlalchemy import delete, select, update

from app.core import environment
from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.session import AccountSession

COOKIE_DEV, COOKIE_PRODUCTION = "snws_session", "__Host-snws_session"
CSRF_HEADER = "x-csrf-token"
BACKGROUND_HEADER = "x-snws-background"       # "1": automatic refresh, not the person: does not keep the session alive
TOUCH_EVERY = timedelta(seconds=60)
KEEP_ENDED = timedelta(days=7)


def cookie_name() -> str:
    return COOKIE_PRODUCTION if environment.is_production() else COOKIE_DEV


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def csrf_for(token: str) -> str:
    from app.core.security import get_jwt_signing_key       # the server secret (JWT_SECRET_KEY); raises if it is not set
    return hmac.new(get_jwt_signing_key().encode("utf-8"), b"csrf:" + token.encode("utf-8"), hashlib.sha256).hexdigest()


def csrf_ok(token: str, presented: str | None) -> bool:
    return bool(presented) and hmac.compare_digest(str(presented), csrf_for(token))


def start(db, account, ip: str, user_agent: str) -> tuple[AccountSession, str]:
    now = utc_now()
    token = secrets.token_urlsafe(32)
    row = AccountSession(id=str(uuid4()), account_id=account.id, token_sha256=digest(token), role=account.role, created_at=now, last_seen_at=now,
                         expires_at=now + timedelta(hours=settings.session_max_hours), client_ip=str(ip)[:64], user_agent=str(user_agent or "")[:200])
    db.add(row)
    # tidy up: sessions that can never be used again (ended or past their maximum) for a week
    db.execute(delete(AccountSession).where(AccountSession.expires_at < now - KEEP_ENDED))
    db.execute(delete(AccountSession).where(AccountSession.ended_at.is_not(None), AccountSession.ended_at < now - KEEP_ENDED))
    return row, token


def why_invalid(row: AccountSession | None, now=None) -> str | None:
    if row is None:
        return "unknown"
    now = now or utc_now()
    if row.ended_at is not None:
        return "ended"
    if now >= as_utc(row.expires_at):
        return "expired"
    if now >= as_utc(row.last_seen_at) + timedelta(minutes=settings.session_idle_minutes):
        return "idle"
    return None


def find(db, token: str | None) -> AccountSession | None:
    """The live session for this cookie value, or None. A session found past its time is ended here."""
    if not token or len(token) > 200:
        return None
    row = db.scalar(select(AccountSession).where(AccountSession.token_sha256 == digest(token)))
    reason = why_invalid(row)
    if reason in ("expired", "idle"):
        end(db, row, reason)
        db.commit()
    return None if reason else row


def touch(db, row: AccountSession, background: bool) -> None:
    now = utc_now()
    if not background and now - as_utc(row.last_seen_at) >= TOUCH_EVERY:
        row.last_seen_at = now
        db.commit()


def end(db, row: AccountSession, reason: str) -> None:
    if row.ended_at is None:
        row.ended_at, row.end_reason = utc_now(), reason[:30]


def end_all(db, account_id: int, reason: str, *, keep: str | None = None) -> int:
    """End every live session of an account (except `keep`). Returns how many were ended."""
    query = update(AccountSession).where(AccountSession.account_id == account_id, AccountSession.ended_at.is_(None))
    if keep:
        query = query.where(AccountSession.id != keep)
    return db.execute(query.values(ended_at=utc_now(), end_reason=reason[:30]).execution_options(synchronize_session=False)).rowcount or 0


def set_cookie(response, token: str) -> None:
    response.set_cookie(cookie_name(), token, max_age=settings.session_max_hours * 3600, path="/", httponly=True, samesite="lax",
                        secure=environment.is_production())


def clear_cookie(response) -> None:
    response.delete_cookie(cookie_name(), path="/", httponly=True, samesite="lax", secure=environment.is_production())


def answer(row: AccountSession, token: str, account) -> dict:
    """What the page gets after sign-in: the CSRF value and the limits. Never the session value itself."""
    return {"csrf_token": csrf_for(token), "expires_at": as_utc(row.expires_at).isoformat(), "idle_minutes": settings.session_idle_minutes,
            "admin": account}


_BROWSERS = (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari"))
_SYSTEMS = (("Windows", "Windows"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Mac OS X", "Mac"), ("CrOS", "ChromeOS"),
            ("Linux", "Linux"))


def device(user_agent: str) -> str:
    """'Chrome on Windows', from the browser's own description. Only a fixed set of words is ever shown, never the raw text."""
    agent = str(user_agent or "")
    browser = next((name for mark, name in _BROWSERS if mark in agent), None)
    system = next((name for mark, name in _SYSTEMS if re.search(re.escape(mark), agent)), None)
    if browser and system:
        return f"{browser} on {system}"
    return browser or system or "Unknown browser"


def live(db, account_id: int) -> list[AccountSession]:
    now = utc_now()
    rows = db.scalars(select(AccountSession).where(AccountSession.account_id == account_id, AccountSession.ended_at.is_(None))
                      .order_by(AccountSession.last_seen_at.desc()))
    return [r for r in rows if why_invalid(r, now) is None]


def listing(db, account_id: int, current_id: str) -> list[dict]:
    """The account's live sessions, this one first. No session value or CSRF value is ever listed."""
    rows = sorted(live(db, account_id), key=lambda r: r.id != current_id)
    return [{"id": r.id, "current": r.id == current_id, "device": device(r.user_agent), "ip": r.client_ip,
             "started_at": as_utc(r.created_at).isoformat(), "last_used_at": as_utc(r.last_seen_at).isoformat(),
             "ends_at": as_utc(r.expires_at).isoformat()} for r in rows]
