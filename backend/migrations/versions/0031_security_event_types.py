"""`auth_events` accepts the new security events: sessions ended (one, or everywhere) and two-factor sign-in changes.

SQLite cannot change a CHECK constraint in place, so the table is rebuilt with every row kept, and its append-only triggers are re-created
(a rebuild drops them). The list is written out here, not read from the model, so this migration always does the same thing.
Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op

from app.models.security import trigger_sql as security_triggers

revision = "0031_security_event_types"
down_revision = "0030_account_sessions"
branch_labels = None
depends_on = None

EVENT_TYPES = ("login_success", "login_failure", "login_inactive", "login_throttled", "logout",
               "login_unverified", "signup", "signup_throttled", "email_verified", "verification_resent",
               "password_reset_requested", "password_reset", "password_changed", "account_disabled",
               "account_enabled", "plan_changed",
               "session_ended", "sessions_ended_all", "mfa_enabled", "mfa_disabled", "mfa_failure", "mfa_backup_used",
               "mfa_codes_renewed", "mfa_reset")


def upgrade():
    with op.batch_alter_table("auth_events", recreate="always") as batch:
        batch.drop_constraint("ck_auth_event_type", type_="check")
        batch.create_check_constraint("ck_auth_event_type", "event_type IN ('" + "','".join(EVENT_TYPES) + "')")
    if op.get_bind().dialect.name == "sqlite":
        for statement in security_triggers():
            if " ON auth_events " in statement:
                op.execute(statement)


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
