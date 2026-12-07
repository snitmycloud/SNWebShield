import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import get_db
from app.core.time import as_utc
from app.models.admin import ACCOUNT_ROLES, ADMIN_ROLES, Admin
from app.models.session import AccountSession
from app.services import mfa, sessions


SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# the ONLY signed-in addresses open to a staff account that has not set up two-factor sign-in yet
OPEN_BEFORE_MFA = frozenset(f"/api/v1/auth/{path}" for path in ("session", "me", "logout", "mfa", "mfa/setup", "mfa/enable"))
# the ONLY signed-in addresses open to an account waiting to be deleted
OPEN_WHILE_DELETING = frozenset(f"/api/v1/auth/{path}" for path in ("session", "me", "logout", "deletion", "deletion/cancel"))
password_hasher = PasswordHasher()
# A dummy Argon2 hash helps make unknown-email and wrong-password failures less distinguishable.
_DUMMY_PASSWORD_HASH = password_hasher.hash("SNWebShield-dummy-login-check-" + secrets.token_urlsafe(24))


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return password_hasher.verify(hashed_password, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


COMMON_PASSWORDS = frozenset({
    "password1234", "passwordpassword", "123456789012", "qwertyuiop12", "letmein12345", "administrator",
    "welcome12345", "changeme1234", "iloveyou1234", "snwebshield", "snwebshield123", "cyberssn1234", "cyberssn@123",
})


def validate_password_policy(password: str, email: str = "") -> list[str]:
    """Return the reasons a new password is unacceptable (empty list = acceptable)."""
    problems = []
    if not 12 <= len(password) <= 128:
        problems.append("must be between 12 and 128 characters")
    classes = sum(any(check(c) for c in password) for check in (str.islower, str.isupper, str.isdigit,
                                                               lambda c: not c.isalnum()))
    if classes < 3:
        problems.append("must mix at least three of: lowercase, uppercase, digits, symbols")
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS or len(set(lowered)) < 5:
        problems.append("is too common or repetitive")
    local = email.split("@")[0].strip().lower()
    if len(local) >= 4 and local in lowered:
        problems.append("must not contain the email name")
    return problems


def password_needs_rehash(hashed_password: str) -> bool:
    try:
        return password_hasher.check_needs_rehash(hashed_password)
    except InvalidHashError:
        return False


def verify_unknown_user_password(plain_password: str) -> None:
    verify_password(plain_password, _DUMMY_PASSWORD_HASH)


def get_jwt_signing_key() -> str:
    """The server secret (JWT_SECRET_KEY, kept under its old name so existing .env files work): it now signs the CSRF values."""
    key = settings.jwt_secret_key.get_secret_value()
    if len(key.encode("utf-8")) < 32:
        raise RuntimeError(
            "JWT_SECRET_KEY is not configured. Set a random secret of at least 32 bytes in backend/.env."
        )
    return key


def _unauthorized() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="You are not signed in, or your session has ended. Please sign in again.")


def authenticate(request: Request, db: Session) -> tuple[Admin, AccountSession]:
    """The signed-in account and its session, from the HttpOnly session cookie. Anything that changes data also needs the CSRF token."""
    token = request.cookies.get(sessions.cookie_name())
    row = sessions.find(db, token)
    if row is None:
        raise _unauthorized()
    admin = db.get(Admin, row.account_id)
    if admin is None or not admin.is_active or admin.role not in ACCOUNT_ROLES:
        raise _unauthorized()
    # A session started before a role change must not keep the old privileges.
    if admin.role != row.role:
        raise _unauthorized()
    # A session started before a password change or reset is no longer valid (they also end it explicitly).
    if admin.password_changed_at is not None and as_utc(row.created_at) < as_utc(admin.password_changed_at):
        raise _unauthorized()
    if request.method not in SAFE_METHODS:
        try:
            ok = sessions.csrf_ok(token, request.headers.get(sessions.CSRF_HEADER))
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        if not ok:
            raise HTTPException(status_code=403, detail={"code": "csrf", "message": "This request could not be confirmed as yours. Reload the page and try again."})
    if admin.deletion_requested_at is not None and request.url.path not in OPEN_WHILE_DELETING:
        raise HTTPException(status_code=403, detail={"code": "deletion_pending", "message": "This account is waiting to be deleted. Keep the account to use it again."})
    # Staff must set up two-factor sign-in: until then they can only do that, or sign out.
    if request.url.path not in OPEN_BEFORE_MFA and mfa.setup_required(db, admin):
        raise HTTPException(status_code=403, detail={"code": "mfa_setup_required",
                                                     "message": "Set up two-factor sign-in first. Your role requires it."})
    sessions.touch(db, row, background=request.headers.get(sessions.BACKGROUND_HEADER) == "1")
    return admin, row


def get_current_account(request: Request, db: Session = Depends(get_db)) -> Admin:
    """Any signed-in, active account: a customer or staff."""
    return authenticate(request, db)[0]


def get_current_admin(request: Request, db: Session = Depends(get_db)) -> Admin:
    """Staff only. Customer (`user`) accounts are refused, so internal routes stay closed to them."""
    account = authenticate(request, db)[0]
    if account.role not in ADMIN_ROLES:
        raise HTTPException(status_code=403, detail=f"This page is for {settings.brand_name} staff only")
    return account


def require_platform_admin(account: Admin = Depends(get_current_account)) -> Admin:
    """The `admin` role only: manage users, plans and accounts."""
    if account.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required")
    return account


def get_current_session(request: Request, db: Session = Depends(get_db)) -> tuple[Admin, AccountSession]:
    return authenticate(request, db)
