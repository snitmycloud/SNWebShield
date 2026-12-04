"""Notification bell: `alerts` gets `message`, `link` and `read_at`.

Additive: three nullable columns. Alerts that already exist are marked as read at the time they were raised (they were emailed long ago),
so the bell does not start full. No other value is changed. Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0033_notifications"
down_revision = "0032_two_factor"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("alerts", sa.Column("message", sa.Text()))
    op.add_column("alerts", sa.Column("link", sa.String(300)))
    op.add_column("alerts", sa.Column("read_at", sa.DateTime(timezone=True)))
    op.execute("UPDATE alerts SET read_at = created_at")
    op.create_index("ix_alerts_owner_unread", "alerts", ["owner_id", "read_at"])


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
