from datetime import UTC, datetime, timedelta

from fastapi.responses import StreamingResponse
from app.models.security import AuthEvent
from app.core.time import as_utc
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core import environment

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
from app.schemas.auth import AdminLogin, AdminRead, ChangePassword, CodeLogin, EmailChangeRequest, EmailOnly, MfaCode, MfaPassword, Reconfirm, ResetPassword, SessionRead, SignUp, TokenOnly
from app.services import account_deletion, accounts, auth_audit, data_export, email_change, limits, mfa, plans, reconfirm, sessions
from app.services import job_engine as engine

router = APIRouter(prefix="/auth", tags=["Authentication"])

CHECK_EMAIL = {"status": "check_email",
               "message": "If the address can receive email, we have sent a link to it. Check your inbox."}


def _bad_credentials() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect email or password",
    )


def _locked(wait: int) -> HTTPException:
    """The same words whether or not the email has an account."""
    until = (utc_now() + timedelta(seconds=wait, microseconds=59_999_999)).replace(second=0, microsecond=0)   # up to the minute shown, never early
    details = limits.info("sign_in", "Too many failed attempts.", next="Next try", available_at=until,
                          hint="You can also reset your password.")
    return limits.refused(status.HTTP_429_TOO_MANY_REQUESTS, "sign_in_locked", details, retry_after=wait)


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
    return {**sessions.answer(row, token, admin), "mfa_setup_required": mfa.setup_required(db, admin)}


def _finish_login(db, admin: Admin, email: str, ip: str, request: Request, response: Response, method: str) -> dict:
    admin.last_login_at = datetime.now(UTC)
    auth_audit.record(db, "login_success", email, ip, admin_id=admin.id, detail={"role": admin.role, "second_factor": method})
    return _signed_in(db, admin, request, response)


def _throttle(db, email: str, ip: str) -> None:
    wait = auth_audit.retry_after_seconds(db, email, ip)
    if wait:
        auth_audit.record(db, "login_throttled", email, ip, reason="too_many_failures", detail={"retry_after": wait})
        db.commit()
        raise _locked(wait)


def _key_problem(db, error) -> HTTPException:
    db.rollback()
    return HTTPException(status_code=503, detail={"code": "mfa_unavailable", "message": str(error)})


@router.post("/login")
def admin_login(payload: AdminLogin, request: Request, response: Response, db: Session = Depends(get_db)):
    email = str(payload.email).strip().lower()
    ip = auth_audit.client_ip(request)

    _throttle(db, email, ip)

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
    if mfa.enabled(db, admin.id):
        # The password alone signs nobody in, and does not count as a successful sign-in (it must not clear the lockout counter).
        challenge = mfa.start_challenge(db, admin)
        db.commit()
        return {"mfa_required": True, "challenge": challenge, "expires_in": mfa.CHALLENGE_MINUTES * 60}
    return _finish_login(db, admin, email, ip, request, response, "none")


@router.post("/login/mfa")
def login_second_step(payload: CodeLogin, request: Request, response: Response, db: Session = Depends(get_db)):
    """The code from the authenticator app, or a backup code, after the password."""
    ip = auth_audit.client_ip(request)
    found = mfa.challenge_for(db, payload.challenge, lambda account_id: db.get(Admin, account_id))
    if found is None:
        raise HTTPException(status_code=401, detail={"code": "mfa_challenge_expired", "message": "This sign-in step has expired. Enter your email and password again."})
    challenge, admin = found
    _throttle(db, admin.email, ip)
    try:
        method = mfa.check_code(db, admin.id, payload.code)
    except mfa.KeyProblem as error:
        raise _key_problem(db, error) from error
    if method is None:
        challenge.failures += 1
        auth_audit.record(db, "mfa_failure", admin.email, ip, admin_id=admin.id, reason="bad_code")
        db.commit()
        raise HTTPException(status_code=401, detail={"code": "mfa_bad_code", "message": "That code is not right. Use the newest code from your app, or an unused backup code."})
    challenge.used_at = utc_now()
    if method == "backup":
        auth_audit.record(db, "mfa_backup_used", admin.email, ip, admin_id=admin.id, detail={"codes_left": mfa.backup_codes_left(db, admin.id)})
    return _finish_login(db, admin, admin.email, ip, request, response, method)


# --- two-factor settings ----------------------------------------------------------------------------------------------------------------------

def _confirm(db, admin: Admin, request: Request, payload: MfaPassword, *, code_needed: bool) -> str | None:
    """The password again (and a code when a working setup is being changed). Wrong answers count towards the lockout."""
    ip = auth_audit.client_ip(request)
    _throttle(db, admin.email, ip)
    method = None
    ok = verify_password(payload.password, admin.password_hash)
    if ok and code_needed:
        try:
            method = mfa.check_code(db, admin.id, payload.code)
        except mfa.KeyProblem as error:
            raise _key_problem(db, error) from error
        ok = method is not None
    if not ok:
        db.rollback()
        auth_audit.record(db, "mfa_failure", admin.email, ip, admin_id=admin.id, reason="settings_confirmation")
        db.commit()
        raise HTTPException(status_code=400, detail={"code": "mfa_confirmation", "message": "The password or code is not right." if code_needed else "Your password is not right."})
    if method == "backup":
        auth_audit.record(db, "mfa_backup_used", admin.email, ip, admin_id=admin.id, detail={"codes_left": mfa.backup_codes_left(db, admin.id)})
    return method


@router.post("/reconfirm")
def confirm_again(payload: Reconfirm, request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """Needed before webhook changes. With two-factor on it takes a code (the password alone is not enough), otherwise the password."""
    admin, row = session
    ip = auth_audit.client_ip(request)
    _throttle(db, admin.email, ip)
    how = reconfirm.method(db, admin.id)
    used = None
    if how == "code":
        try:
            used = mfa.check_code(db, admin.id, payload.code.replace(" ", ""))
        except mfa.KeyProblem as error:
            raise _key_problem(db, error) from error
        ok = used is not None
    else:
        ok = bool(payload.password) and verify_password(payload.password, admin.password_hash)
    if not ok:
        db.rollback()
        auth_audit.record(db, "mfa_failure", admin.email, ip, admin_id=admin.id, reason="reconfirm")
        db.commit()
        raise HTTPException(status_code=400, detail={"code": "reconfirm_failed", "method": how,
                                                     "message": "That code is not right." if how == "code" else "Your password is not right."})
    if used == "backup":
        auth_audit.record(db, "mfa_backup_used", admin.email, ip, admin_id=admin.id, detail={"codes_left": mfa.backup_codes_left(db, admin.id)})
    engine.event(db, reconfirm.ACTION, actor_id=admin.id, detail={"session": row.id, "method": used or "password"})
    db.commit()
    return {"valid_minutes": reconfirm.VALID_MINUTES}


@router.get("/mfa")
def mfa_status(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    on = mfa.enabled(db, account.id)
    return {"enabled": on, "required": mfa.required_for(account.role), "backup_codes_left": mfa.backup_codes_left(db, account.id) if on else 0,
            "available": mfa.key_ready()}


@router.post("/mfa/setup")
def mfa_setup(payload: MfaPassword, request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """Show a new secret and its QR code. Nothing changes until it is confirmed with a code."""
    admin, _ = session
    _confirm(db, admin, request, payload, code_needed=mfa.enabled(db, admin.id))
    try:
        result = mfa.begin_setup(db, admin)
    except mfa.KeyProblem as error:
        raise _key_problem(db, error) from error
    db.commit()
    return result


@router.post("/mfa/enable")
def mfa_enable(payload: MfaCode, request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """Confirm the new secret with a code. Returns the backup codes (once). Every other session of the account ends."""
    admin, row = session
    ip = auth_audit.client_ip(request)
    _throttle(db, admin.email, ip)
    replaced = mfa.enabled(db, admin.id)
    try:
        codes = mfa.confirm_setup(db, admin, payload.code.replace(" ", ""))
    except mfa.KeyProblem as error:
        raise _key_problem(db, error) from error
    if codes is None:
        db.rollback()
        auth_audit.record(db, "mfa_failure", admin.email, ip, admin_id=admin.id, reason="setup_code")
        db.commit()
        raise HTTPException(status_code=400, detail={"code": "mfa_bad_code", "message": "That code does not match. Scan the QR code again and use the newest code."})
    ended = sessions.end_all(db, admin.id, "mfa_enabled", keep=row.id)
    auth_audit.record(db, "mfa_enabled", admin.email, ip, admin_id=admin.id, detail={"replaced": replaced, "sessions_ended": ended})
    db.commit()
    return {"enabled": True, "backup_codes": codes}


@router.post("/mfa/backup-codes")
def mfa_new_backup_codes(payload: MfaPassword, request: Request, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    if not mfa.enabled(db, account.id):
        raise HTTPException(status_code=409, detail="Two-factor sign-in is not on.")
    _confirm(db, account, request, payload, code_needed=True)
    codes = mfa.new_backup_codes(db, account.id)
    auth_audit.record(db, "mfa_codes_renewed", account.email, auth_audit.client_ip(request), admin_id=account.id)
    db.commit()
    return {"backup_codes": codes}


@router.post("/mfa/disable")
def mfa_disable(payload: MfaPassword, request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    admin, row = session
    if mfa.required_for(admin.role):
        raise HTTPException(status_code=403, detail={"code": "mfa_required_for_role", "message": "Your role requires two-factor sign-in, so it cannot be turned off."})
    if not mfa.enabled(db, admin.id):
        raise HTTPException(status_code=409, detail="Two-factor sign-in is not on.")
    _confirm(db, admin, request, payload, code_needed=True)
    mfa.remove(db, admin.id)
    ended = sessions.end_all(db, admin.id, "mfa_disabled", keep=row.id)
    auth_audit.record(db, "mfa_disabled", admin.email, auth_audit.client_ip(request), admin_id=admin.id, detail={"sessions_ended": ended})
    db.commit()
    return {"enabled": False}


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


@router.get("/email-change")
def my_email_change(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    return email_change.view(db, account.id)


@router.post("/email-change", status_code=status.HTTP_202_ACCEPTED)
def ask_email_change(payload: EmailChangeRequest, request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """Needs the password, and a code when two-factor is on. Wrong answers count towards the lockout."""
    admin, _ = session
    _confirm(db, admin, request, MfaPassword(password=payload.password, code=payload.code), code_needed=mfa.enabled(db, admin.id))
    email_change.request(db, admin, str(payload.new_email), auth_audit.client_ip(request))
    return email_change.view(db, admin.id)


@router.post("/email-change/cancel")
def cancel_email_change(request: Request, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    if email_change.clear(db, account.id):
        auth_audit.record(db, "email_change_cancelled", account.email, auth_audit.client_ip(request), admin_id=account.id, reason="in_settings")
        db.commit()
    return email_change.view(db, account.id)


@router.post("/email-change/confirm")
def confirm_email_change(payload: TokenOnly, request: Request, db: Session = Depends(get_db)):
    return email_change.confirm(db, payload.token, auth_audit.client_ip(request))


@router.post("/email-change/stop")
def stop_email_change(payload: TokenOnly, request: Request, db: Session = Depends(get_db)):
    return email_change.stop(db, payload.token, auth_audit.client_ip(request))


EXPORTS_PER_DAY = 3


@router.post("/export-data")
def export_data(payload: MfaPassword, request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """A ZIP of the account's own data. Needs the password, and a code when two-factor is on; 3 a day."""
    admin, _ = session
    _confirm(db, admin, request, payload, code_needed=mfa.enabled(db, admin.id))
    since = utc_now() - timedelta(hours=24)
    recent = list(db.scalars(select(AuthEvent.occurred_at).where(AuthEvent.admin_id == admin.id, AuthEvent.event_type == "data_exported",
                                                                 AuthEvent.occurred_at > since).order_by(AuthEvent.occurred_at)))
    if len(recent) >= EXPORTS_PER_DAY:
        db.commit()
        details = limits.info("data_export", f"You've downloaded your data {EXPORTS_PER_DAY} times in the last 24 hours.", next="Next download",
                              available_at=as_utc(recent[0]) + timedelta(hours=24))
        raise limits.refused(429, "data_export_limit", details)
    auth_audit.record(db, "data_exported", admin.email, auth_audit.client_ip(request), admin_id=admin.id)
    db.commit()      # counted and logged before the file is built
    archive = data_export.build(db, admin)

    def chunks():
        with archive:
            while block := archive.read(64 * 1024):
                yield block

    name = f"{settings.brand_short.lower()}-data-{utc_now().date().isoformat()}.zip"
    return StreamingResponse(chunks(), media_type="application/zip",
                             headers={"Content-Disposition": f"attachment; filename={name}", "Cache-Control": "private, no-store"})


@router.get("/deletion")
def my_deletion(account: Admin = Depends(get_current_account)):
    return account_deletion.view(account)


@router.post("/deletion")
def ask_deletion(payload: MfaPassword, request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """Password and code: scheduled at once, signed out. Without two-factor: password, then an emailed link."""
    admin, _ = session
    account_deletion.allowed(admin)
    with_code = mfa.enabled(db, admin.id)
    _confirm(db, admin, request, payload, code_needed=with_code)
    ip = auth_audit.client_ip(request)
    if not with_code:
        if auth_audit.recent_count(db, ("deletion_requested",), email=admin.email, minutes=24 * 60) >= 3:
            raise HTTPException(429, {"code": "deletion_limit", "message": "You can ask for this link 3 times a day. Try again tomorrow."})
        account_deletion.send_link(db, admin, ip)
        return {"status": "check_email"}
    account_deletion.schedule(db, admin, ip)
    response = JSONResponse({"status": "scheduled", **account_deletion.view(admin)})
    sessions.clear_cookie(response)
    return response


@router.post("/deletion/confirm")
def confirm_deletion(payload: TokenOnly, request: Request, db: Session = Depends(get_db)):
    return account_deletion.confirm_link(db, payload.token, auth_audit.client_ip(request))


@router.post("/deletion/cancel")
def cancel_deletion(request: Request, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    return account_deletion.cancel(db, account, auth_audit.client_ip(request))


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
def current_session(request: Request, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """When the app opens: is this browser signed in? Gives the CSRF value again (it is only ever kept in the page's memory)."""
    admin, row = session
    return {**sessions.answer(row, request.cookies.get(sessions.cookie_name()), admin), "mfa_setup_required": mfa.setup_required(db, admin)}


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
    return {**plan, "websites_used": used, "unlimited_scans": environment.unlimited_scans()}
