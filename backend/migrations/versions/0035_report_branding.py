"""White-label reports: `report_branding`.

Purely additive: one new table. Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0035_report_branding"
down_revision = "0034_webhooks"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("report_branding", sa.Column("account_id", sa.Integer, sa.ForeignKey("admins.id", ondelete="CASCADE"), primary_key=True),
                    sa.Column("company_name", sa.String(80), nullable=False), sa.Column("logo", sa.LargeBinary), sa.Column("logo_type", sa.String(20)),
                    sa.Column("powered_by", sa.Boolean, nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
