"""Official distribution security data (Ubuntu first): `distro_fixes`, `distro_status`, `distro_sources`.

Purely additive. Back up first: python -m app.cli.backup_database. Downgrade is refused (the tables are only a cache, but a downgrade would hide
what findings were decided from).
"""
from alembic import op
import sqlalchemy as sa

revision = "0025_distro_data"
down_revision = "0024_intel_reports"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("distro_fixes",
        sa.Column("distro", sa.String(10), primary_key=True),
        sa.Column("release", sa.String(10), primary_key=True),
        sa.Column("package", sa.String(80), primary_key=True),
        sa.Column("cve_id", sa.String(40), primary_key=True),
        sa.Column("pro", sa.Boolean(), primary_key=True),
        sa.Column("fixed_version", sa.String(120), nullable=True),
        sa.Column("ambiguous", sa.Boolean(), nullable=False, server_default=sa.text("0")))
    op.create_index("ix_distro_fixes_cve", "distro_fixes", ["cve_id"])
    op.create_table("distro_status",
        sa.Column("distro", sa.String(10), primary_key=True),
        sa.Column("release", sa.String(10), primary_key=True),
        sa.Column("package", sa.String(80), primary_key=True),
        sa.Column("cve_id", sa.String(40), primary_key=True),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("fixed_version", sa.String(120), nullable=True),
        sa.Column("pocket", sa.String(30), nullable=True),
        sa.Column("note", sa.String(200), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("distro_sources",
        sa.Column("source", sa.String(20), primary_key=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("records", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("etag", sa.String(200), nullable=True),
        sa.Column("last_modified", sa.String(60), nullable=True),
        sa.Column("last_error", sa.String(60), nullable=True))


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
