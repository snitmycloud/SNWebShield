"""Two-factor sign-in with an authenticator app (TOTP, RFC 6238: SHA-1, 6 digits, 30 seconds) and one-time backup codes.

* The TOTP secret is stored encrypted with MFA_ENCRYPTION_KEY (a Fernet key in backend/.env; see docs/RUNBOOK.md). Without the key, or with
  the wrong one, codes from the app cannot be checked: that is reported, never treated as correct. Backup codes do not need the key.
* A code is accepted for the current 30-second step and one either side, and only once.
* Backup codes: 10 of 80 random bits each, shown once, stored as SHA-256, each works once.
* Staff (admin, lead_analyst, analyst) must set it up; customers may.
"""
import base64
import hashlib
import hmac
import io
import re
import secrets
import struct
import time
from datetime import timedelta
from urllib.parse import quote
from uuid import uuid4

import segno
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, func, select, update

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.admin import ADMIN_ROLES
from app.models.mfa import AccountMfa, LoginChallenge, MfaBackupCode

ISSUER = f"{settings.brand_name}"
STEP_SECONDS = 30
DIGITS = 6
WINDOW = 1
BACKUP_CODES = 10
CHALLENGE_MINUTES = 5
CHALLENGE_MAX_FAILURES = 5
KEY_MISSING = ("Two-factor sign-in is not set up on this server: MFA_ENCRYPTION_KEY is missing or not valid. "
               "The server administrator must run: python -m app.cli.create_mfa_key (see docs/RUNBOOK.md).")


class KeyProblem(RuntimeError):
    pass


def _fernet() -> Fernet:
    try:
        return Fernet(settings.mfa_encryption_key.get_secret_value().encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise KeyProblem(KEY_MISSING) from error


def key_ready() -> bool:
    try:
        _fernet()
        return True
    except KeyProblem:
        return False


def required_for(role: str) -> bool:
    return role in ADMIN_ROLES


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def code_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 10 ** DIGITS:0{DIGITS}d}"


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP_SECONDS)


def matching_step(secret: str, code: str, last_used: int | None, now: float | None = None) -> int | None:
    """The step this code belongs to, or None. A step at or before the last used one is refused."""
    if not re.fullmatch(rf"\d{{{DIGITS}}}", code or ""):
        return None
    step = current_step(now)
    for candidate in range(step - WINDOW, step + WINDOW + 1):
        if hmac.compare_digest(code_at(secret, candidate), code) and (last_used is None or candidate > last_used):
            return candidate
    return None


def encrypt(secret: str) -> str:
    return _fernet().encrypt(secret.encode("ascii")).decode("ascii")


def decrypt(stored: str) -> str:
    try:
        return _fernet().decrypt(stored.encode("ascii")).decode("ascii")
    except InvalidToken as error:
        raise KeyProblem("Your authenticator codes cannot be checked on this server (its encryption key changed). Use a backup code, "
                         "then set up your authenticator again.") from error


def row_for(db, account_id: int) -> AccountMfa | None:
    return db.get(AccountMfa, account_id)


def enabled(db, account_id: int) -> bool:
    row = row_for(db, account_id)
    return bool(row and row.enabled_at and row.secret_encrypted)


def setup_required(db, account) -> bool:
    return required_for(account.role) and not enabled(db, account.id)


def otpauth_uri(email: str, secret: str) -> str:
    return f"otpauth://totp/{quote(ISSUER)}:{quote(email)}?secret={secret}&issuer={quote(ISSUER)}&digits={DIGITS}&period={STEP_SECONDS}"


def qr_svg(uri: str) -> str:
    out = io.BytesIO()
    segno.make(uri, error="m").save(out, kind="svg", scale=5, border=4, dark="#000000", light="#ffffff", xmldecl=False)
    return out.getvalue().decode("utf-8")


def begin_setup(db, account) -> dict:
    """A new secret waiting to be confirmed. A working setup is not touched until the new one is confirmed."""
    secret = new_secret()
    stored = encrypt(secret)
    row = row_for(db, account.id)
    if row is None:
        row = AccountMfa(account_id=account.id, created_at=utc_now())
        db.add(row)
    row.pending_encrypted = stored
    uri = otpauth_uri(account.email, secret)
    return {"secret": secret, "uri": uri, "qr_svg": qr_svg(uri)}


def _normalise_backup(code: str) -> str:
    return re.sub(r"[\s-]", "", code or "").upper()


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def new_backup_codes(db, account_id: int) -> list[str]:
    """Replace all backup codes. The codes are returned once and never again."""
    db.execute(delete(MfaBackupCode).where(MfaBackupCode.account_id == account_id))
    codes = []
    for _ in range(BACKUP_CODES):
        raw = base64.b32encode(secrets.token_bytes(10)).decode("ascii")          # 16 characters, 80 bits
        codes.append("-".join(raw[i:i + 4] for i in range(0, 16, 4)))
        db.add(MfaBackupCode(account_id=account_id, code_sha256=_digest(raw), created_at=utc_now()))
    return codes


def backup_codes_left(db, account_id: int) -> int:
    return int(db.scalar(select(func.count()).select_from(MfaBackupCode).where(
        MfaBackupCode.account_id == account_id, MfaBackupCode.used_at.is_(None))) or 0)


def confirm_setup(db, account, code: str) -> list[str] | None:
    """Turn on (or replace) the authenticator if the code matches the pending secret. Returns the new backup codes, or None."""
    row = row_for(db, account.id)
    if row is None or not row.pending_encrypted:
        return None
    step = matching_step(decrypt(row.pending_encrypted), code, None)
    if step is None:
        return None
    row.secret_encrypted, row.pending_encrypted, row.enabled_at, row.last_used_step = row.pending_encrypted, None, utc_now(), step
    return new_backup_codes(db, account.id)


def check_code(db, account_id: int, code: str) -> str | None:
    """"totp" or "backup" if the code is right (and now used up), else None."""
    row = row_for(db, account_id)
    if row is None or not row.enabled_at or not row.secret_encrypted:
        return None
    code = (code or "").strip()
    if re.fullmatch(r"\d{6}", code.replace(" ", "")):
        step = matching_step(decrypt(row.secret_encrypted), code.replace(" ", ""), row.last_used_step)
        if step is None:
            return None
        # only one request can move the counter forward: the same code sent twice at once is accepted once
        moved = db.execute(update(AccountMfa).where(AccountMfa.account_id == account_id,
                                                    (AccountMfa.last_used_step.is_(None)) | (AccountMfa.last_used_step < step))
                           .values(last_used_step=step).execution_options(synchronize_session=False)).rowcount
        return "totp" if moved == 1 else None
    used = db.execute(update(MfaBackupCode).where(MfaBackupCode.account_id == account_id, MfaBackupCode.used_at.is_(None),
                                                  MfaBackupCode.code_sha256 == _digest(_normalise_backup(code)))
                      .values(used_at=utc_now()).execution_options(synchronize_session=False)).rowcount
    return "backup" if used == 1 else None


def remove(db, account_id: int) -> None:
    db.execute(delete(MfaBackupCode).where(MfaBackupCode.account_id == account_id))
    db.execute(delete(LoginChallenge).where(LoginChallenge.account_id == account_id))
    db.execute(delete(AccountMfa).where(AccountMfa.account_id == account_id))


# --- the step between password and code ---------------------------------------------------------------------------------------------------------

def start_challenge(db, account) -> str:
    now = utc_now()
    token = secrets.token_urlsafe(32)
    db.execute(delete(LoginChallenge).where(LoginChallenge.expires_at < now - timedelta(hours=1)))
    db.add(LoginChallenge(id=str(uuid4()), account_id=account.id, token_sha256=_digest(token), created_at=now,
                          expires_at=now + timedelta(minutes=CHALLENGE_MINUTES), failures=0))
    return token


def challenge_for(db, token: str, account_of) -> tuple[LoginChallenge, object] | None:
    """The live challenge and its account, or None: expired, used, too many wrong codes, account disabled, or password changed since."""
    row = db.scalar(select(LoginChallenge).where(LoginChallenge.token_sha256 == _digest(token or "")))
    if row is None or row.used_at is not None or row.failures >= CHALLENGE_MAX_FAILURES or utc_now() >= as_utc(row.expires_at):
        return None
    account = account_of(row.account_id)
    if account is None or not account.is_active:
        return None
    if account.password_changed_at is not None and as_utc(row.created_at) < as_utc(account.password_changed_at):
        return None
    return row, account
