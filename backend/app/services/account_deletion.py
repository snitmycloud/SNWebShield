"""Delete my account (customers only; staff accounts are deactivated by another administrator, so the last administrator can never go).

Asking: password and a two-factor code, or, without two-factor, the password and an emailed link. A paid subscription is cancelled at the end of
the paid period (no refund). Then a grace period: no scans, monitoring or alerts, and signing in only allows cancelling.

After it the account is emptied. Websites' scan data, alerts, settings, sessions and keys are deleted. The account row and website rows stay as
empty shells, because the audit records point at them. Invoices and payments stay for the tax retention period. Audit records stay one year and are
then emptied of personal fields. A ledger outside the database (account ids and dates only) makes a restored backup delete the same accounts again."""
from datetime import timedelta
import json
import logging

from fastapi import HTTPException
from sqlalchemy import delete, select, update

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.admin import AccountToken, Admin, EmailChange
from app.models.billing import Invoice
from app.models.branding import ReportBranding
from app.models.intel import FindingReport, KevAlerted
from app.models.jobs import ExecutionEvent
from app.models.mfa import AccountMfa, LoginChallenge, MfaBackupCode
from app.models.scan import FindingRecheck, FindingState, Scan, ScanFinding, ScanObservation, ScanPort, ScanTechnology
from app.models.security import AuthEvent, RevokedToken
from app.models.session import AccountSession
from app.models.watch import Alert, AlertPreference, ScoreHistory, UptimeCheck, UptimeState
from app.models.webhook import AlertWebhook, AlertWebhookDelivery
from app.models.website import Website
from app.services import accounts, auth_audit, billing, email_change, sessions
from app.services import job_engine as engine

log = logging.getLogger(__name__)
INVALID = "This link is invalid or has expired. Start again in Settings."
AUDIT_DAYS = 365      # the same number is fixed inside the auth_events trigger

BY_SCAN = (ScanFinding, ScanObservation, ScanPort, ScanTechnology)
BY_WEBSITE = (FindingRecheck, FindingState, ScoreHistory, UptimeCheck, UptimeState, KevAlerted)
BY_ACCOUNT = (AlertPreference, EmailChange, ReportBranding, AccountSession, AccountToken, AccountMfa, MfaBackupCode, LoginChallenge)


def allowed(account: Admin) -> None:
    if account.role != "user":
        raise HTTPException(403, {"code": "staff_cannot_self_delete",
                                  "message": "Staff accounts cannot delete themselves. Ask another administrator to deactivate this one."})


def view(account: Admin) -> dict:
    when = account.delete_after
    return {"scheduled_for": as_utc(when).isoformat() if when else None, "grace_days": settings.deletion_grace_days,
            "can_delete": account.role == "user"}


def _tell(address: str, subject: str, body: str) -> None:
    try:
        accounts._deliver(address, subject, body)
    except HTTPException:      # what was done stays done; a mail problem must not report it as failed
        pass


def send_link(db, account: Admin, ip: str) -> None:
    """Without two-factor sign-in the password is not enough: the address has to agree too."""
    token = accounts.issue_token(db, account, "delete_account")
    auth_audit.record(db, "deletion_requested", account.email, ip, admin_id=account.id, reason="link_sent")
    db.flush()
    accounts._deliver(account.email, f"Confirm that you want to delete your {settings.brand_name} account",
                      "Someone signed in to your account asked to delete it.\n\n"
                      f"To go on, open this link and press the button:\n\n{accounts._link('confirm-delete-account', token)}\n\n"
                      "The link works once, for 24 hours. If this was not you, do not open it, and change your password now.\n")
    db.commit()


def confirm_link(db, token: str, ip: str) -> dict:
    try:
        account = accounts.consume_token(db, token, "delete_account")
    except HTTPException:
        raise HTTPException(400, {"code": "link_invalid", "message": INVALID}) from None
    if not account.is_active or account.role != "user":
        db.rollback()
        raise HTTPException(400, {"code": "link_invalid", "message": INVALID})
    return schedule(db, account, ip)


def schedule(db, account: Admin, ip: str) -> dict:
    allowed(account)
    if account.deletion_requested_at is not None:
        return view(account)
    sub = billing._current(db, account)
    if sub is not None and not sub.cancel_at_period_end:
        billing.cancel(db, account)      # refuses (and nothing changes) when the payment service does not answer
    now = utc_now()
    account.deletion_requested_at, account.delete_after = now, now + timedelta(days=settings.deletion_grace_days)
    email_change.clear(db, account.id)
    db.execute(update(Scan).where(Scan.owner_id == account.id, Scan.status == "queued")
               .values(status="cancelled", ended_at=now, message="The account is being deleted, so this scan did not run.",
                       result={"code": "account_deletion"}))
    ended = sessions.end_all(db, account.id, "deletion_requested")
    auth_audit.record(db, "deletion_requested", account.email, ip, admin_id=account.id, reason="scheduled", detail={"sessions_ended": ended})
    db.commit()
    day = as_utc(account.delete_after).strftime("%d %B %Y, %H:%M UTC")
    _tell(account.email, f"Your {settings.brand_name} account will be deleted",
          f"Your account and its data will be deleted on {day}.\n\nScans, monitoring and alerts have stopped. A paid plan will not renew and is not refunded.\n\n"
          "To keep your account, sign in before then and press Keep my account. If you did not ask for this, do that now and change your password.\n")
    return view(account)


def cancel(db, account: Admin, ip: str) -> dict:
    if account.deletion_requested_at is not None:
        account.deletion_requested_at = account.delete_after = None
        auth_audit.record(db, "deletion_cancelled", account.email, ip, admin_id=account.id)
        db.commit()
        _tell(account.email, f"Your {settings.brand_name} account will not be deleted",
              "The deletion was cancelled. Scans, monitoring and alerts run again.\n\n"
              "A paid plan that was cancelled with the request stays cancelled: it ends with the period you paid for. You can subscribe again in Billing.\n")
    return view(account)


# ---- doing it ---------------------------------------------------------------------------------------------------------------------------------

def _ledger_write(account: Admin) -> None:
    path = settings.deletion_ledger_file
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as out:
        out.write(json.dumps({"account_id": account.id, "created_at": as_utc(account.created_at).isoformat(), "deleted_at": utc_now().isoformat()}) + "\n")


def _ledger() -> list[dict]:
    try:
        lines = settings.deletion_ledger_file.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    found = []
    for line in lines:
        try:
            entry = json.loads(line)
            found.append({"account_id": int(entry["account_id"]), "created_at": str(entry["created_at"])})
        except (ValueError, KeyError, TypeError):
            log.warning("A line of the deletion ledger could not be read.")
    return found


def erase(db, account: Admin) -> bool:
    """Empty one customer account. False (nothing changed) while one of its scans is still running. Commits."""
    if account.role != "user" or account.deleted_at is not None:
        return False
    if db.scalar(select(Scan.id).where(Scan.owner_id == account.id, Scan.status == "running").limit(1)):
        return False
    now, me, address = utc_now(), account.id, account.email
    sites = select(Website.id).where(Website.owner_id == me)
    scans = select(Scan.id).where(Scan.owner_id == me)
    _ledger_write(account)      # before the commit: a line too many only repeats a deletion that was due
    for model in BY_WEBSITE:
        db.execute(delete(model).where(model.website_id.in_(sites)))
    db.execute(delete(FindingReport).where(FindingReport.account_id == me))
    db.execute(delete(Alert).where(Alert.owner_id == me))
    for model in BY_SCAN:
        db.execute(delete(model).where(model.scan_id.in_(scans)))
    db.execute(delete(Scan).where(Scan.owner_id == me))
    db.execute(delete(AlertWebhookDelivery).where(AlertWebhookDelivery.webhook_id.in_(select(AlertWebhook.id).where(AlertWebhook.account_id == me))))
    db.execute(delete(AlertWebhook).where(AlertWebhook.account_id == me))
    for model in BY_ACCOUNT:
        db.execute(delete(model).where(model.account_id == me))
    db.execute(delete(RevokedToken).where(RevokedToken.admin_id == me))
    db.execute(update(Website).where(Website.owner_id == me).values(
        name="Deleted website", url="", domain=None, platform=None, hosting_provider=None, hosting_override=None, notes=None,
        verification_token=None, verification_method=None, verification_status="unverified", verification_result=None,
        verified_at=None, verification_checked_at=None, removed_at=now))
    auth_audit.record(db, "account_deleted", address, "", admin_id=me)
    account.email = f"deleted-{me}@deleted.example.com"
    account.full_name, account.password_hash = "Deleted account", "!"
    account.is_active, account.email_verified_at, account.last_login_at = False, None, None
    account.plan, account.plan_choice_deadline = "free", None
    account.deletion_requested_at, account.delete_after, account.deleted_at = account.deletion_requested_at or now, None, now
    engine.event(db, "account_deleted", actor_id=me)
    db.commit()
    _tell(address, f"Your {settings.brand_name} account has been deleted",
          "Your account and its data are deleted. Invoices and a limited audit record are kept for the periods in the Privacy Policy.\n")
    return True


def _reapply(db) -> int:
    """After a database restore: delete again what the ledger says was deleted."""
    done = 0
    for entry in _ledger():
        account = db.get(Admin, entry["account_id"])
        if account is not None and account.deleted_at is None and as_utc(account.created_at).isoformat() == entry["created_at"]:
            done += erase(db, account)
    return done


def _expire_records(db, now) -> int:
    """A year after deletion the audit records lose their personal fields; after the tax period the invoices lose the buyer."""
    changed = 0
    old = list(db.scalars(select(Admin.id).where(Admin.deleted_at.is_not(None), Admin.deleted_at <= min(now, utc_now()) - timedelta(days=AUDIT_DAYS, hours=1))))   # never earlier than the database's own clock allows
    for me in old:
        changed += db.execute(update(AuthEvent.__table__).where(AuthEvent.__table__.c.admin_id == me, AuthEvent.__table__.c.email_sha256 != "")
                              .values(client_ip="", email_sha256="", detail={})).rowcount
        mine = (ExecutionEvent.actor_id == me) | ExecutionEvent.resource_id.in_(select(Website.id).where(Website.owner_id == me))
        changed += db.execute(update(ExecutionEvent).where(mine).values(detail={}).execution_options(synchronize_session=False)).rowcount
    limit = now - timedelta(days=365 * settings.billing_retention_years)
    gone = select(Admin.id).where(Admin.deleted_at.is_not(None), Admin.deleted_at <= limit)
    for invoice in db.scalars(select(Invoice).where(Invoice.account_id.in_(gone))):
        if invoice.details.get("buyer"):
            invoice.details = {**invoice.details, "buyer": {}}
            changed += 1
    db.commit()
    return changed


def tick(db, now=None) -> dict:
    """The monitor role: due deletions, deletions to repeat after a restore, and records past their retention. One failure stops nothing else."""
    now = now or utc_now()
    result = {"deleted": 0, "failed": 0}
    due = list(db.scalars(select(Admin.id).where(Admin.deleted_at.is_(None), Admin.deletion_requested_at.is_not(None), Admin.delete_after <= now)))
    for account_id in due:
        try:
            result["deleted"] += erase(db, db.get(Admin, account_id))
        except Exception as error:      # type only, never details
            db.rollback()
            log.error("Account deletion failed: %s", type(error).__name__)
            result["failed"] += 1
    result["repeated"] = _reapply(db)
    result["expired"] = _expire_records(db, now)
    return result
