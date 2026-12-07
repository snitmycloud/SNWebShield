"""Remove two-factor sign-in from ONE account: the last resort when the phone AND the backup codes are lost.

    python -m app.cli.reset_mfa --email someone@example.com

Only from this computer's command line: there is no web page or API for it. It asks you to type the account's email address again. It
never reads, shows or changes a password and creates no session or code. It ends every session of the account, writes an audit event
and emails all administrators. A staff account must set up two-factor sign-in again at its next sign-in. In production it also refuses
to run unless a person is typing at a terminal.
"""
import argparse
import getpass
import sys

from sqlalchemy import select

from app.core.config import settings
from app.core import environment
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.services import auth_audit, mailer, mfa, sessions

SUBJECT = f"[{settings.brand_short}] Two-factor sign-in was reset for an account"


def reset(db, account: Admin, operator: str) -> int:
    mfa.remove(db, account.id)
    ended = sessions.end_all(db, account.id, "mfa_reset")
    auth_audit.record(db, "mfa_reset", account.email, "command-line", admin_id=account.id, reason="command_line",
                      detail={"sessions_ended": ended, "operator": operator[:60], "environment": "production" if environment.is_production() else "development"})
    db.commit()
    return ended


def tell_admins(db, account: Admin, operator: str) -> tuple[int, int]:
    """(sent, failed). A mail problem never undoes or hides the reset."""
    body = ("Hello,\n\n"
            f"Two-factor sign-in was removed from the account {account.email} using the server's command line "
            f"(operating-system user: {operator}).\n\n"
            f"What to do: if you did not expect this, check who has access to the server, and change that account's password.\n\n{settings.brand_name}")
    sent = failed = 0
    for admin in db.scalars(select(Admin).where(Admin.role == "admin", Admin.is_active.is_(True))):
        try:
            mailer.send(admin.email, SUBJECT, body)
            sent += 1
        except Exception:
            failed += 1
    return sent, failed


def main(argv=None, ask=input, interactive=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--email", required=True)
    args = parser.parse_args(argv)
    email = args.email.strip().lower()
    if environment.is_production() and not (sys.stdin.isatty() if interactive is None else interactive):
        print("Refused: in production this must be typed by a person at the server's terminal.")
        return 3
    with SessionLocal() as db:
        account = db.scalar(select(Admin).where(Admin.email == email))
        if account is None:
            print("Not reset: no account has that email address.")
            return 1
        if mfa.row_for(db, account.id) is None:
            print("Not reset: two-factor sign-in is not set up for that account.")
            return 1
        typed = ask(f"This removes two-factor sign-in from {account.email}. Type that email address to confirm: ")
        if typed.strip().lower() != account.email.lower():
            print("Not reset: the address you typed does not match.")
            return 2
        operator = getpass.getuser()
        ended = reset(db, account, operator)
        sent, failed = tell_admins(db, account, operator)
    print(f"Two-factor sign-in was removed. {ended} session(s) ended. The password was not changed.")
    print(f"Administrators told by email: {sent}" + (f"; {failed} could not be sent." if failed else "."))
    return 0


if __name__ == "__main__":
    sys.exit(main())
