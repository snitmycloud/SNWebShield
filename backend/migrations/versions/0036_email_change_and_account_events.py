"""Change email: `email_changes`, new token purposes and sign-in audit event types (also those for data download and account deletion).

SQLite cannot change a CHECK constraint in place, so `auth_events` and `account_tokens` are rebuilt with every row kept; the append-only
triggers of `auth_events` are re-created (a rebuild drops them). The lists are written out here so this migration always does the same thing.
Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

from app.models.security import trigger_sql as security_triggers

revision = "0036_email_change_and_account_events"
down_revision = "0035_report_branding"
branch_labels = None
depends_on = None
TZ = sa.DateTime(timezone=True)

EVENT_TYPES = ("login_success", "login_failure", "login_inactive", "login_throttled", "logout",
               "login_unverified", "signup", "signup_throttled", "email_verified", "verification_resent",
               "password_reset_requested", "password_reset", "password_changed", "account_disabled",
               "account_enabled", "plan_changed",
               "session_ended", "sessions_ended_all", "mfa_enabled", "mfa_disabled", "mfa_failure", "mfa_backup_used",
               "mfa_codes_renewed", "mfa_reset",
               "email_change_requested", "email_change_confirmed", "email_change_cancelled", "email_changed",
               "data_exported", "deletion_requested", "deletion_cancelled", "account_deleted")
PURPOSES = ("verify_email", "reset_password", "email_change_old", "email_change_new", "delete_account")


def _in(column, values):
    return f"{column} IN ('" + "','".join(values) + "')"


def upgrade():
    op.create_table("email_changes", sa.Column("account_id", sa.Integer, sa.ForeignKey("admins.id", ondelete="CASCADE"), primary_key=True),
                    sa.Column("new_email", sa.String(320), nullable=False), sa.Column("requested_at", TZ, nullable=False),
                    sa.Column("expires_at", TZ, nullable=False), sa.Column("old_confirmed_at", TZ), sa.Column("new_confirmed_at", TZ))
    with op.batch_alter_table("account_tokens", recreate="always") as batch:
        batch.drop_constraint("ck_account_token_purpose", type_="check")
        batch.create_check_constraint("ck_account_token_purpose", _in("purpose", PURPOSES))
    with op.batch_alter_table("auth_events", recreate="always") as batch:
        batch.drop_constraint("ck_auth_event_type", type_="check")
        batch.create_check_constraint("ck_auth_event_type", _in("event_type", EVENT_TYPES))
    if op.get_bind().dialect.name == "sqlite":
        for statement in security_triggers():
            if " ON auth_events " in statement:
                op.execute(statement)


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
