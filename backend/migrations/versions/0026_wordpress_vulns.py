"""WordPress vulnerability data (Wordfence Intelligence): `wp_vulnerabilities`, `wp_feed_state`.

Purely additive. Back up first: python -m app.cli.backup_database. Downgrade is refused (the tables are a cache, but a downgrade would hide what
findings were decided from).
"""
from alembic import op
import sqlalchemy as sa

revision = "0026_wordpress_vulns"
down_revision = "0025_distro_data"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("wp_vulnerabilities",
        sa.Column("record_id", sa.String(64), primary_key=True),
        sa.Column("software_type", sa.String(10), primary_key=True),
        sa.Column("slug", sa.String(100), primary_key=True),
        sa.Column("name", sa.String(200), nullable=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("cve_id", sa.String(40), nullable=True),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_rating", sa.String(12), nullable=True),
        sa.Column("cvss_vector", sa.String(120), nullable=True),
        sa.Column("affected", sa.JSON(), nullable=False),
        sa.Column("patched_versions", sa.JSON(), nullable=False),
        sa.Column("remediation", sa.String(300), nullable=True),
        sa.Column("informational", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("published", sa.String(40), nullable=True),
        sa.Column("updated", sa.String(40), nullable=True),
        sa.Column("record_url", sa.String(300), nullable=False),
        sa.Column("attribution", sa.JSON(), nullable=False))
    op.create_index("ix_wp_vulnerabilities_software", "wp_vulnerabilities", ["software_type", "slug"])
    op.create_index("ix_wp_vulnerabilities_cve", "wp_vulnerabilities", ["cve_id"])
    op.create_table("wp_feed_state",
        sa.Column("source", sa.String(20), primary_key=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("records", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("etag", sa.String(200), nullable=True),
        sa.Column("last_modified", sa.String(60), nullable=True),
        sa.Column("last_error", sa.String(60), nullable=True))


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
