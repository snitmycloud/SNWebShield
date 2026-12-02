"""Wordfence feed: what a download really was (bytes, whole duration, records), the date of the last FULL download, and the parser version.

Purely additive. Back up first: python -m app.cli.backup_database. The ETag Wordfence's server sent (the SHA-1 of an empty body, the same for every download) is removed,
so it can never freeze the data; the existing rows were loaded by parser version 1 (it cut patched-version lists at 10 and ranges at 50), which the matching treats with care until
the next download replaces them. Downgrade is refused.
"""
from alembic import op
import sqlalchemy as sa

revision = "0028_wordfence_download_facts"
down_revision = "0027_wordfence_wait_lock_log"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("wp_feed_state") as table:
        table.add_column(sa.Column("loaded_at", sa.DateTime(timezone=True), nullable=True))
        table.add_column(sa.Column("parser_version", sa.Integer(), nullable=False, server_default="1"))
    with op.batch_alter_table("wp_feed_log") as table:
        table.add_column(sa.Column("bytes_read", sa.Integer(), nullable=True))
        table.add_column(sa.Column("total_seconds", sa.Float(), nullable=True))
        table.add_column(sa.Column("records", sa.Integer(), nullable=True))
    # loaded_at stays empty on purpose: the rows were loaded by parser version 1, so the next download must be a FULL one (never a "not modified" answer)
    op.execute("UPDATE wp_feed_state SET etag = NULL WHERE lower(etag) LIKE '%da39a3ee5e6b4b0d3255bfef95601890afd80709%'")


def downgrade():
    raise RuntimeError("Downgrade is not supported. Restore a backup instead.")
