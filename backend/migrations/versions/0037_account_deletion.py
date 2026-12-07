"""Delete my account: three dates on `admins`, and the sign-in record trigger learns the one permitted anonymisation.

No table is rebuilt. A later migration that REBUILDS `admins` must drop `trg_auth_events_no_update` first and create it again (it reads that table).
Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

from app.models.security import RETENTION_TRIGGER

revision = "0037_account_deletion"
down_revision = "0036_email_change_and_account_events"
branch_labels = None
depends_on = None


def upgrade():
    for name in ("deletion_requested_at", "delete_after", "deleted_at"):
        op.add_column("admins", sa.Column(name, sa.DateTime(timezone=True), nullable=True))
    if op.get_bind().dialect.name == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS trg_auth_events_no_update")
        op.execute(RETENTION_TRIGGER)


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
