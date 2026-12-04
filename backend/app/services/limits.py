"""One shape for every refusal because a limit was reached.

    {code, limit, used, next, available_at, upgrade, hint, message, ...}

`used` says what ran out, `next` names what becomes available, `available_at` is when (UTC, ISO 8601; None when waiting does not help),
`upgrade` is true only when a bigger plan would raise this limit. The browser builds the sentence with the time in the viewer's own zone;
`message` is the same sentence with the time in UTC, for anything that is not the browser.
"""
from datetime import datetime, timedelta

from fastapi import HTTPException

from app.core.time import utc_now
from app.services import plans

UPGRADE = "Upgrade for more."


def next_utc_day(now: datetime | None = None) -> datetime:
    """Daily limits reset at 00:00 UTC."""
    return (now or utc_now()).replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)


def upgrade_helps(plan: dict, key: str) -> bool:
    """Is there a plan that allows more of `key` (a number or a yes/no in plans.json) than this one?"""
    return any(other.get(key, 0) > plan.get(key, 0) for other in plans.load()["plans"].values())


def info(limit: str, used: str, *, next: str = "", available_at: datetime | None = None, upgrade: bool = False, hint: str = "") -> dict:
    parts = [used]
    if next and available_at:
        parts.append(f"{next} available at {available_at:%d %b %H:%M} UTC.")
    if upgrade:
        parts.append(UPGRADE)
    if hint:
        parts.append(hint)
    return {"limit": limit, "used": used, "next": next, "available_at": available_at.isoformat() if available_at else None,
            "upgrade": upgrade, "hint": hint, "message": " ".join(parts)}


def refused(status: int, code: str, details: dict, *, retry_after: int | None = None, **extra) -> HTTPException:
    if retry_after is None and details["available_at"]:
        retry_after = max(1, int((datetime.fromisoformat(details["available_at"]) - utc_now()).total_seconds()))
    return HTTPException(status, {"code": code, **details, **extra},
                         headers={"Retry-After": str(retry_after)} if retry_after else None)
