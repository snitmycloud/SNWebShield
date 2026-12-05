"""A fresh "it is really you" before sensitive changes: the password, or a two-factor code when that is on.
It counts for 10 minutes and only for the session that gave it. Nothing new is stored: the audit event is the record."""
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import select

from app.core.time import utc_now
from app.models.jobs import ExecutionEvent
from app.services import mfa

VALID_MINUTES = 10
ACTION = "reconfirmed"


def method(db, account_id: int) -> str:
    return "code" if mfa.enabled(db, account_id) else "password"


def fresh(db, account_id: int, session_id: int) -> bool:
    rows = db.scalars(select(ExecutionEvent.detail).where(ExecutionEvent.action == ACTION, ExecutionEvent.actor_id == account_id,
                                                          ExecutionEvent.occurred_at > utc_now() - timedelta(minutes=VALID_MINUTES)))
    return any((detail or {}).get("session") == session_id for detail in rows)


def require(db, account_id: int, session_id: int) -> None:
    if fresh(db, account_id, session_id):
        return
    how = method(db, account_id)
    raise HTTPException(403, {"code": "reconfirm_required", "method": how,
                              "message": "Please confirm it is you: enter a code from your authenticator app." if how == "code" else "Please confirm it is you: enter your password."})
