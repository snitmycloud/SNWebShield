"""Changing the sign-in email address.

Asking needs the password (and a two-factor code when that is on). Nothing changes until BOTH the old and the new address have
confirmed by a link, within 24 hours. Then every session ends and both addresses are told.

Whether the new address already has an account is never revealed: the answer, the pending view and the email to the old address are the
same. The holder of that address gets a notice without a link, so such a change can never complete."""
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import delete, select, update

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.admin import AccountToken, Admin, EmailChange
from app.services import accounts, auth_audit, sessions

HOURS = 24
PER_DAY = 3
PURPOSES = ("email_change_old", "email_change_new")
INVALID = "This link is invalid or has expired. Start the change again in Settings."


def pending(db, account_id: int) -> EmailChange | None:
    row = db.get(EmailChange, account_id)
    return row if row is not None and as_utc(row.expires_at) > utc_now() else None


def view(db, account_id: int) -> dict:
    row = pending(db, account_id)
    return {"pending": None if row is None else {"new_email": row.new_email, "old_confirmed": row.old_confirmed_at is not None,
                                                  "new_confirmed": row.new_confirmed_at is not None, "expires_at": as_utc(row.expires_at).isoformat()}}


def clear(db, account_id: int) -> bool:
    """Forget a pending change and make its links useless. The caller commits."""
    db.execute(update(AccountToken).where(AccountToken.account_id == account_id, AccountToken.purpose.in_(PURPOSES),
                                          AccountToken.used_at.is_(None)).values(used_at=utc_now()))
    return bool(db.execute(delete(EmailChange).where(EmailChange.account_id == account_id)).rowcount)


def request(db, account: Admin, new_email: str, ip: str) -> None:
    """The caller has already checked the password and code."""
    new_email = new_email.strip().lower()
    if new_email == account.email.lower():
        raise HTTPException(422, {"code": "same_email", "message": "That is already your email address."})
    if auth_audit.recent_count(db, ("email_change_requested",), email=account.email, minutes=24 * 60) >= PER_DAY:
        raise HTTPException(429, {"code": "email_change_limit", "message": f"You can ask for an email change {PER_DAY} times a day. Try again tomorrow."})
    taken = db.scalar(select(Admin.id).where(Admin.email == new_email)) is not None
    clear(db, account.id)
    now = utc_now()
    db.add(EmailChange(account_id=account.id, new_email=new_email, requested_at=now, expires_at=now + timedelta(hours=HOURS)))
    old_token = accounts.issue_token(db, account, "email_change_old")
    new_token = None if taken else accounts.issue_token(db, account, "email_change_new")
    auth_audit.record(db, "email_change_requested", account.email, ip, admin_id=account.id,
                      reason="address_in_use" if taken else "links_sent", detail={"new_sha256": auth_audit.email_digest(new_email)})
    db.flush()
    link = lambda token: accounts._link("confirm-email-change", token)
    accounts._deliver(account.email, f"Confirm the change of your {settings.brand_name} email address",
                      f"Someone signed in to your account asked to change its email address to {new_email}.\n\n"
                      f"To agree, or to stop it, open this link:\n\n{link(old_token)}\n\n"
                      f"Nothing changes unless this address AND the new one both confirm within {HOURS} hours.\n"
                      "If this was not you, open the link, choose Stop, and change your password now.\n")
    if new_token:
        accounts._deliver(new_email, f"Confirm your new {settings.brand_name} email address",
                          f"A {settings.brand_name} account asked to use this address for signing in.\n\n"
                          f"To agree, open this link:\n\n{link(new_token)}\n\n"
                          f"The current address of the account has to agree too, within {HOURS} hours.\n"
                          "If you did not expect this, ignore this email.\n")
    else:
        accounts._deliver(new_email, f"Someone tried to use your email address on {settings.brand_name}",
                          f"Someone asked to move their {settings.brand_name} account to this address, which already has an account.\n"
                          "Nothing was changed and you do not need to do anything.\n")
    db.commit()


def _from_link(db, token: str) -> tuple[Admin, EmailChange, str]:
    for purpose in PURPOSES:
        try:
            account = accounts.consume_token(db, token, purpose)
        except HTTPException:
            continue
        row = pending(db, account.id)
        if row is not None and account.is_active:
            return account, row, "old" if purpose == "email_change_old" else "new"
        break
    db.rollback()
    raise HTTPException(400, {"code": "link_invalid", "message": INVALID})


def confirm(db, token: str, ip: str) -> dict:
    account, row, side = _from_link(db, token)
    if side == "old":
        row.old_confirmed_at = utc_now()
    else:
        row.new_confirmed_at = utc_now()
    auth_audit.record(db, "email_change_confirmed", account.email, ip, admin_id=account.id, reason=f"{side}_address")
    if row.old_confirmed_at is None or row.new_confirmed_at is None:
        db.commit()
        other = "the new address" if side == "old" else "your current address"
        return {"status": "waiting", "message": f"Confirmed. Now open the link we sent to {other}."}
    old_email, new_email = account.email, row.new_email
    if db.scalar(select(Admin.id).where(Admin.email == new_email)) is not None:     # taken since the request
        clear(db, account.id)
        auth_audit.record(db, "email_change_cancelled", old_email, ip, admin_id=account.id, reason="address_in_use")
        db.commit()
        raise HTTPException(409, {"code": "email_change_failed", "message": "The change could not be completed. Your email address is unchanged."})
    account.email = new_email
    account.email_verified_at = utc_now()
    clear(db, account.id)
    db.execute(update(AccountToken).where(AccountToken.account_id == account.id, AccountToken.used_at.is_(None))
               .values(used_at=utc_now()))                                          # reset links sent to the old address stop working
    ended = sessions.end_all(db, account.id, "email_changed")
    auth_audit.record(db, "email_changed", new_email, ip, admin_id=account.id,
                      detail={"old_sha256": auth_audit.email_digest(old_email), "sessions_ended": ended})
    db.commit()
    for address in (old_email, new_email):
        try:
            accounts._deliver(address, f"Your {settings.brand_name} email address was changed",
                              f"The sign-in address of your account is now {new_email}. Every device was signed out.\n\n"
                              "If you did not do this, contact support at once.\n")
        except HTTPException:      # the change is done; a mail problem must not report it as failed
            pass
    return {"status": "changed", "message": "Your email address has been changed. Sign in with the new address."}


def stop(db, token: str, ip: str) -> dict:
    """Either address can stop the change with its own link."""
    account, _, side = _from_link(db, token)
    clear(db, account.id)
    auth_audit.record(db, "email_change_cancelled", account.email, ip, admin_id=account.id, reason=f"{side}_address")
    db.commit()
    return {"status": "cancelled", "message": "The change was stopped. The email address is unchanged. If you did not ask for it, change your password now."}
