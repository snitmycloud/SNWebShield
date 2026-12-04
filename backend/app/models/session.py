"""Signed-in sessions (server side). The browser holds only an HttpOnly cookie with a random value; this table keeps its SHA-256.

A session ends after SESSION_IDLE_MINUTES without the person using the app, after SESSION_MAX_HOURS in any case, at sign-out, and when
the password is changed or reset or the account is disabled. Ended rows are kept for a week, then removed (the sign-in audit trail is
in `auth_events`, which is never edited).
"""
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AccountSession(Base):
    __tablename__ = "account_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)              # shown in "Active sessions"; not a credential
    account_id: Mapped[int] = mapped_column(ForeignKey("admins.id", ondelete="CASCADE"), index=True)
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(20))                              # a role change ends the session's privileges
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))    # last time the PERSON used the app (not background polling)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_reason: Mapped[str | None] = mapped_column(String(30), nullable=True)
    client_ip: Mapped[str] = mapped_column(String(64))
    user_agent: Mapped[str] = mapped_column(String(200))
