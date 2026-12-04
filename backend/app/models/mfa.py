"""Two-factor sign-in (authenticator app, TOTP).

* `account_mfa`: one row per account. The secret is stored ENCRYPTED (key in .env, never in the database or git). `pending_encrypted` holds a
  new secret between "show the QR code" and "confirm with a code", so a half-finished setup never replaces a working one.
* `mfa_backup_codes`: only SHA-256 hashes; each works once.
* `login_challenges`: the step between a correct password and the code. It is not a session: it can only be used to submit a code.
"""
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AccountMfa(Base):
    __tablename__ = "account_mfa"
    account_id: Mapped[int] = mapped_column(ForeignKey("admins.id", ondelete="CASCADE"), primary_key=True)
    secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    pending_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_step: Mapped[int | None] = mapped_column(Integer, nullable=True)   # a code can be used once
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class MfaBackupCode(Base):
    __tablename__ = "mfa_backup_codes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("admins.id", ondelete="CASCADE"), index=True)
    code_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class LoginChallenge(Base):
    __tablename__ = "login_challenges"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("admins.id", ondelete="CASCADE"), index=True)
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failures: Mapped[int] = mapped_column(Integer, default=0)
