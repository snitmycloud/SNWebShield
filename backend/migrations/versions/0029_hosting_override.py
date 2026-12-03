"""The owner's answer about shared hosting: `websites.hosting_override`.

Purely additive. Back up first: python -m app.cli.backup_database. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0029_hosting_override"
down_revision = "0028_wordfence_download_facts"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("websites") as table:
        table.add_column(sa.Column("hosting_override", sa.String(12), nullable=True))


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
