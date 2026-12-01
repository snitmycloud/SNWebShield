"""Exploit data (CISA KEV, FIRST EPSS) and wrong-result reports.

Adds `kev_entries`, `epss_scores`, `intel_status`, `kev_alerted`, `finding_reports`. Purely additive: nothing existing changes.
Back up first: python -m app.cli.backup_database. Downgrade is refused (it would delete reports).
"""
from alembic import op
import sqlalchemy as sa

revision = "0024_intel_reports"
down_revision = "0023_payments"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("kev_entries",
        sa.Column("cve_id", sa.String(40), primary_key=True),
        sa.Column("vendor", sa.String(200), nullable=False, server_default=""),
        sa.Column("product", sa.String(200), nullable=False, server_default=""),
        sa.Column("name", sa.String(400), nullable=False, server_default=""),
        sa.Column("date_added", sa.Date(), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("ransomware", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("required_action", sa.String(500), nullable=False, server_default=""))
    op.create_table("epss_scores",
        sa.Column("cve_id", sa.String(40), primary_key=True),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("percentile", sa.Float(), nullable=True),
        sa.Column("score_date", sa.String(10), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("intel_status",
        sa.Column("source", sa.String(10), primary_key=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("records", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("version", sa.String(40), nullable=True),
        sa.Column("last_error", sa.String(60), nullable=True))
    op.create_table("kev_alerted",
        sa.Column("website_id", sa.Integer(), sa.ForeignKey("websites.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("cve_id", sa.String(40), primary_key=True),
        sa.Column("alerted_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("finding_reports",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("account_id", sa.Integer(), sa.ForeignKey("admins.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("website_id", sa.Integer(), sa.ForeignKey("websites.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("scan_id", sa.String(36), nullable=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("check_id", sa.String(120), nullable=False),
        sa.Column("cve_id", sa.String(40), nullable=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("confidence", sa.String(10), nullable=False),
        sa.Column("reason", sa.String(20), nullable=False),
        sa.Column("comment", sa.String(500), nullable=False, server_default=""),
        sa.Column("status", sa.String(20), nullable=False, server_default="open"),
        sa.Column("reviewer_id", sa.Integer(), sa.ForeignKey("admins.id", ondelete="RESTRICT"), nullable=True),
        sa.Column("admin_note", sa.String(500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_finding_reports_account_id", "finding_reports", ["account_id"])
    op.create_index("ix_finding_reports_website_id", "finding_reports", ["website_id"])
    op.create_index("ix_finding_reports_check_id", "finding_reports", ["check_id"])
    op.create_index("ix_finding_reports_cve_id", "finding_reports", ["cve_id"])
    op.create_index("ix_finding_reports_status", "finding_reports", ["status"])
    op.create_index("uq_finding_report_open", "finding_reports", ["account_id", "website_id", "fingerprint"], unique=True,
                    sqlite_where=sa.text("status = 'open'"), postgresql_where=sa.text("status = 'open'"))


def downgrade():
    raise RuntimeError("Downgrade is not supported: it would delete reports. Restore a backup instead.")
