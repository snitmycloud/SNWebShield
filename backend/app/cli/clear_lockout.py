"""Clear the sign-in lockout of ONE account. Development only.

    python -m app.cli.clear_lockout --email demo-admin@example.com

It never reads, shows or changes a password and creates no session or token. Nothing is deleted: the failed attempts stay in the
authentication log, and an audit event records that they no longer count. Refused when ENVIRONMENT=production.
"""
import argparse
import sys

from sqlalchemy import select

from app.core import environment
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.services import auth_audit, job_engine as engine


def clear(db, email: str) -> None:
    email = email.strip().lower()
    account = db.scalar(select(Admin).where(Admin.email == email))
    if account is None:
        raise ValueError("No account has that email address.")
    engine.event(db, auth_audit.LOCKOUT_CLEARED, detail={"account_id": account.id, "email_sha256": auth_audit.email_digest(email),
                                                         "via": "command_line"})
    db.commit()


def main(argv=None) -> int:
    if environment.refuse_in_production("clear_lockout"):
        return 3
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--email", required=True)
    args = parser.parse_args(argv)
    with SessionLocal() as db:
        try:
            clear(db, args.email)
        except ValueError as error:
            print(f"Not cleared: {error}")
            return 1
    print("Sign-in lockout cleared for that account. The password was not changed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
