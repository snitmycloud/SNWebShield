from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import (
    get_current_account,
    get_current_session,
    hash_password,
    password_needs_rehash,
    verify_password,
    verify_unknown_user_password,
)
from app.core.config import settings
from app.core.time import utc_now
from app.db.session import get_db
from app.models.admin import Admin
from app.models.session import AccountSession
from app.schemas.auth import AdminLogin, AdminRead, ChangePassword, EmailOnly, ResetPassword, SessionRead, SignUp, TokenOnly
from app.services import accounts, auth_audit, plans, sessions

router = APIRouter(prefix="/auth", tags=["Authentication"])

CHECK_EMAIL = {"status": "check_email",
               "message": "If the address can receive email, we have sent a link to it. Check your inbox."}


def _bad_credentials() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect email or password",
    )


def _locked_message(wait: int) -> str:
    """The same words whether or not the email has an account."""
    minutes = -(-wait // 60)
    return f"Too many failed attempts. Try again in {minutes} minute{'' if minutes == 1 else 's'}, or reset your password."


def _signed_in(db, admin: Admin, request: Request, response: Response) -> dict:
    """Start a session: the cookie goes on the response; the answer carries only the CSRF value and the limits."""
    try:
        sessions.csrf_for("check")       # the server secret must be set before anyone is signed in
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    row, token = sessions.start(db, admin, auth_audit.client_ip(request), request.headers.get("user-agent", ""))
    db.commit()
    db.refresh(admin)
    sessions.set_cookie(response, token)
    return sessions.answer(row, token, admin)


@router.post("/login", response_model=SessionRead)
def admin_login(payload: AdminLogin, request: Request, response: Response, db: Session = Depends(get_db)):
    email = str(payload.email).strip().lower()
    ip = auth_audit.client_ip(request)

    wait = auth_audit.retry_after_seconds(db, email, ip)
    if wait:
        auth_audit.record(db, "login_throttled", email, ip, reason="too_many_failures", detail={"retry_after": wait})
        db.commit()
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail=_locked_message(wait),
                            headers={"Retry-After": str(wait)})

    admin = db.scalar(select(Admin).where(Admin.email == email))

    if admin is None:
        verify_unknown_user_password(payload.password)
        auth_audit.record(db, "login_failure", email, ip, reason="unknown_account")
        db.commit()
        raise _bad_credentials()

    if not verify_password(payload.password, admin.password_hash):
        auth_audit.record(db, "login_failure", email, ip, admin_id=admin.id, reason="bad_password")
        db.commit()
        raise _bad_credentials()

    if not admin.is_active:
        auth_audit.record(db, "login_inactive", email, ip, admin_id=admin.id, reason="inactive_account")
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been disabled. Contact support if you think this is a mistake.",
        )

    if admin.email_verified_at is None:
        auth_audit.record(db, "login_unverified", email, ip, admin_id=admin.id, reason="email_not_verified")
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail={"code": "email_not_verified",
                                    "message": "Please confirm your email address first. We sent you a link when you signed up."})

    if password_needs_rehash(admin.password_hash):
        admin.password_hash = hash_password(payload.password)
    admin.last_login_at = datetime.now(UTC)
    auth_audit.record(db, "login_success", email, ip, admin_id=admin.id, detail={"role": admin.role})
    return _signed_in(db, admin, request, response)


@router.post("/signup", status_code=status.HTTP_202_ACCEPTED)
def sign_up(payload: SignUp, request: Request, db: Session = Depends(get_db)):
    accounts.sign_up(db, str(payload.email), payload.password, payload.full_name, auth_audit.client_ip(request))
    return CHECK_EMAIL


@router.post("/verify-email")
def verify_email(payload: TokenOnly, request: Request, db: Session = Depends(get_db)):
    accounts.verify_email(db, payload.token, auth_audit.client_ip(request))
    return {"status": "verified", "message": "Your email is confirmed. You can sign in now."}


@router.post("/resend-verification", status_code=status.HTTP_202_ACCEPTED)
def resend_verification(payload: EmailOnly, request: Request, db: Session = Depends(get_db)):
    accounts.resend_verification(db, str(payload.email), auth_audit.client_ip(request))
    return CHECK_EMAIL


@router.post("/forgot-password", status_code=status.HTTP_202_ACCEPTED)
def forgot_password(payload: EmailOnly, request: Request, db: Session = Depends(get_db)):
    accounts.request_reset(db, str(payload.email), auth_audit.client_ip(request))
    return CHECK_EMAIL


@router.post("/reset-password")
def reset_password(payload: ResetPassword, request: Request, db: Session = Depends(get_db)):
    accounts.reset_password(db, payload.token, payload.new_password, auth_audit.client_ip(request))
    return {"status": "password_reset", "message": "Your password has been changed. Sign in with your new password."}


@router.post("/change-password", response_model=SessionRead)
def change_password(payload: ChangePassword, request: Request, response: Response, account: Admin = Depends(get_current_account),
                    db: Session = Depends(get_db)):
    """Changes the password, ends EVERY session of the account (this one too) and starts a new one here."""
    account = db.merge(account)
    accounts.change_password(db, account, payload.current_password, payload.new_password, auth_audit.client_ip(request))
    return _signed_in(db, account, request, response)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def admin_logout(request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)) -> Response:
    """End this session on the server and remove the cookie."""
    admin, row = session
    sessions.end(db, row, "logout")
    auth_audit.record(db, "logout", admin.email, auth_audit.client_ip(request), admin_id=admin.id, reason="logout")
    db.commit()
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    sessions.clear_cookie(response)
    return response


@router.get("/session", response_model=SessionRead)
def current_session(request: Request, session: tuple = Depends(get_current_session)):
    """When the app opens: is this browser signed in? Gives the CSRF value again (it is only ever kept in the page's memory)."""
    admin, row = session
    return sessions.answer(row, request.cookies.get(sessions.cookie_name()), admin)


@router.get("/sessions")
def my_sessions(session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """Settings > Active sessions: where this account is signed in now."""
    admin, row = session
    return {"sessions": sessions.listing(db, admin.id, row.id), "idle_minutes": settings.session_idle_minutes, "max_hours": settings.session_max_hours}


@router.post("/sessions/end-all")
def end_all_sessions(request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """Sign out everywhere: every session of this account ends, this one too."""
    admin, _ = session
    ended = sessions.end_all(db, admin.id, "signed_out_everywhere")
    auth_audit.record(db, "sessions_ended_all", admin.email, auth_audit.client_ip(request), admin_id=admin.id, reason="owner",
                      detail={"sessions_ended": ended})
    db.commit()
    response = JSONResponse({"ended": ended, "signed_out": True})
    sessions.clear_cookie(response)
    return response


@router.post("/sessions/{session_id}/end")
def end_one_session(session_id: str, request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """End one of this account's own sessions (another device, or this one). Someone else's session is "not found"."""
    admin, current = session
    target = db.get(AccountSession, session_id[:36])
    if target is None or target.account_id != admin.id or sessions.why_invalid(target) is not None:
        raise HTTPException(status_code=404, detail="This session was not found, or it has already ended.")
    sessions.end(db, target, "ended_by_owner")
    auth_audit.record(db, "session_ended", admin.email, auth_audit.client_ip(request), admin_id=admin.id, reason="owner",
                      detail={"session_id": target.id, "this_device": target.id == current.id, "device": sessions.device(target.user_agent)})
    db.commit()
    response = JSONResponse({"ended": 1, "signed_out": target.id == current.id})
    if target.id == current.id:
        sessions.clear_cookie(response)
    return response


@router.get("/me", response_model=AdminRead)
def get_admin_profile(current: Admin = Depends(get_current_account)) -> Admin:
    return current


@router.get("/me/plan")
def my_plan(current: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    from sqlalchemy import func
    from app.models.website import Website
    plan = plans.get(current.plan)
    used = db.scalar(select(func.count()).select_from(Website).where(
        Website.owner_id == current.id, Website.removed_at.is_(None))) or 0
    return {**plan, "websites_used": used}
