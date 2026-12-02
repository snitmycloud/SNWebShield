"""Wordfence feed: the wait the other side asked for, a cross-process download lease, and a request log (`wp_feed_state` columns, `wp_feed_log`).

Purely additive. Back up first: python -m app.cli.backup_database. A feed state that last failed with HTTP 429 (before the wait was recorded) is given a
conservative one-hour wait from its last attempt, because the Retry-After value was not kept. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0027_wordfence_wait_lock_log"
down_revision = "0026_wordpress_vulns"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("wp_feed_state") as table:
        table.add_column(sa.Column("retry_after_until", sa.DateTime(timezone=True), nullable=True))
        table.add_column(sa.Column("last_retry_after", sa.Integer(), nullable=True))
        table.add_column(sa.Column("consecutive_429", sa.Integer(), nullable=False, server_default="0"))
        table.add_column(sa.Column("lock_token", sa.String(40), nullable=True))
        table.add_column(sa.Column("lock_until", sa.DateTime(timezone=True), nullable=True))
        table.add_column(sa.Column("lock_holder", sa.String(60), nullable=True))
    op.create_table("wp_feed_log",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("trigger", sa.String(12), nullable=False),
        sa.Column("pid", sa.Integer(), nullable=True),
        sa.Column("outcome", sa.String(30), nullable=False),
        sa.Column("retry_after", sa.Integer(), nullable=True),
        sa.Column("seconds", sa.Float(), nullable=True))
    op.create_index("ix_wp_feed_log_at", "wp_feed_log", ["at"])
    if op.get_bind().dialect.name == "sqlite":      # the local database; any other database has no old 429 state to repair
        op.execute("UPDATE wp_feed_state SET consecutive_429 = 1, retry_after_until = datetime(last_attempt_at, '+1 hour') "
                   "WHERE last_error = 'http_429' AND last_attempt_at IS NOT NULL")


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
