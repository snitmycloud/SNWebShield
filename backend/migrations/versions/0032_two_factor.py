"""Two-factor sign-in: `account_mfa`, `mfa_backup_codes`, `login_challenges`.

Purely additive: three new tables, nothing existing is changed. Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0032_two_factor"
down_revision = "0031_security_event_types"
branch_labels = None
depends_on = None
TZ = sa.DateTime(timezone=True)


def _account(**kwargs):
    return sa.Column("account_id", sa.Integer, sa.ForeignKey("admins.id", ondelete="CASCADE"), nullable=False, **kwargs)


def upgrade():
    op.create_table("account_mfa", _account(primary_key=True), sa.Column("secret_encrypted", sa.Text), sa.Column("pending_encrypted", sa.Text),
                    sa.Column("enabled_at", TZ), sa.Column("last_used_step", sa.Integer), sa.Column("created_at", TZ, nullable=False))
    op.create_table("mfa_backup_codes", sa.Column("id", sa.Integer, primary_key=True, autoincrement=True), _account(),
                    sa.Column("code_sha256", sa.String(64), nullable=False), sa.Column("created_at", TZ, nullable=False), sa.Column("used_at", TZ))
    op.create_index("ix_mfa_backup_codes_account_id", "mfa_backup_codes", ["account_id"])
    op.create_table("login_challenges", sa.Column("id", sa.String(36), primary_key=True), _account(),
                    sa.Column("token_sha256", sa.String(64), nullable=False, unique=True), sa.Column("created_at", TZ, nullable=False),
                    sa.Column("expires_at", TZ, nullable=False), sa.Column("used_at", TZ), sa.Column("failures", sa.Integer, nullable=False))
    op.create_index("ix_login_challenges_account_id", "login_challenges", ["account_id"])
    op.create_index("ix_login_challenges_expires_at", "login_challenges", ["expires_at"])


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
