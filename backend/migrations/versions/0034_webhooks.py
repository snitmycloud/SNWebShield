"""Webhooks: `alert_webhooks`, `alert_webhook_deliveries`.

Purely additive: two new tables. Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0034_webhooks"
down_revision = "0033_notifications"
branch_labels = None
depends_on = None
TZ = sa.DateTime(timezone=True)


def upgrade():
    op.create_table("alert_webhooks", sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
                    sa.Column("account_id", sa.Integer, sa.ForeignKey("admins.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("kind", sa.String(10), nullable=False), sa.Column("label", sa.String(60), nullable=False),
                    sa.Column("url_host", sa.String(255), nullable=False), sa.Column("url_encrypted", sa.Text, nullable=False),
                    sa.Column("secret_encrypted", sa.Text), sa.Column("alert_types", sa.JSON, nullable=False), sa.Column("created_at", TZ, nullable=False))
    op.create_index("ix_alert_webhooks_account_id", "alert_webhooks", ["account_id"])
    op.create_table("alert_webhook_deliveries", sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
                    sa.Column("webhook_id", sa.Integer, sa.ForeignKey("alert_webhooks.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("website_id", sa.Integer), sa.Column("alert_type", sa.String(40), nullable=False), sa.Column("payload", sa.JSON, nullable=False),
                    sa.Column("status", sa.String(10), nullable=False), sa.Column("attempts", sa.Integer, nullable=False), sa.Column("response_status", sa.Integer),
                    sa.Column("error", sa.String(60)), sa.Column("created_at", TZ, nullable=False), sa.Column("next_attempt_at", TZ), sa.Column("finished_at", TZ))
    op.create_index("ix_alert_webhook_deliveries_webhook_id", "alert_webhook_deliveries", ["webhook_id"])
    op.create_index("ix_alert_webhook_deliveries_due", "alert_webhook_deliveries", ["status", "next_attempt_at"])


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
