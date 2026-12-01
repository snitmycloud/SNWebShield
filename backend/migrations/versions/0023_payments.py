"""Phase 7: payments (Razorpay).

Adds `billing_plans`, `subscriptions`, `payments`, `invoices`, `webhook_events`, `websites.read_only` (a website above the plan limit is
read-only, never deleted) and `admins.plan_choice_deadline` (when the owner must have chosen which websites stay active).
Purely additive: nothing existing changes. Back up first: python -m app.cli.backup_database. Downgrade is refused to preserve payment history.
"""
from alembic import op
import sqlalchemy as sa

revision = "0023_payments"
down_revision = "0022_legacy_retired"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("billing_plans",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("plan", sa.String(20), nullable=False),
        sa.Column("interval", sa.String(10), nullable=False),
        sa.Column("amount_paise", sa.Integer(), nullable=False),
        sa.Column("currency", sa.String(3), nullable=False, server_default="INR"),
        sa.Column("razorpay_plan_id", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("plan", "interval", "amount_paise", name="uq_billing_plan_price"))
    op.create_table("subscriptions",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("account_id", sa.Integer(), sa.ForeignKey("admins.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("plan", sa.String(20), nullable=False),
        sa.Column("interval", sa.String(10), nullable=False),
        sa.Column("razorpay_subscription_id", sa.String(64), nullable=False, unique=True),
        sa.Column("razorpay_plan_id", sa.String(64), nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="created"),
        sa.Column("current_period_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancel_at_period_end", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("pending_plan", sa.String(20), nullable=True),
        sa.Column("pending_interval", sa.String(10), nullable=True),
        sa.Column("grace_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("grace_reminders", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_subscriptions_account_id", "subscriptions", ["account_id"])
    op.create_table("payments",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("account_id", sa.Integer(), sa.ForeignKey("admins.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("subscription_id", sa.Integer(), sa.ForeignKey("subscriptions.id", ondelete="SET NULL"), nullable=True),
        sa.Column("razorpay_payment_id", sa.String(64), nullable=False, unique=True),
        sa.Column("amount_paise", sa.Integer(), nullable=False),
        sa.Column("currency", sa.String(3), nullable=False, server_default="INR"),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_payments_account_id", "payments", ["account_id"])
    op.create_table("invoices",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("number", sa.String(30), nullable=False, unique=True),
        sa.Column("account_id", sa.Integer(), sa.ForeignKey("admins.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("subscription_id", sa.Integer(), sa.ForeignKey("subscriptions.id", ondelete="SET NULL"), nullable=True),
        sa.Column("payment_id", sa.Integer(), sa.ForeignKey("payments.id", ondelete="RESTRICT"), nullable=False, unique=True),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("amount_paise", sa.Integer(), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False))
    op.create_index("ix_invoices_account_id", "invoices", ["account_id"])
    op.create_table("webhook_events",
        sa.Column("event_id", sa.String(80), primary_key=True),
        sa.Column("event", sa.String(60), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("outcome", sa.String(30), nullable=False))
    with op.batch_alter_table("websites") as batch:
        batch.add_column(sa.Column("read_only", sa.Boolean(), nullable=False, server_default=sa.text("0")))
    with op.batch_alter_table("admins") as batch:
        batch.add_column(sa.Column("plan_choice_deadline", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    raise RuntimeError("Downgrade is not supported: it would delete payment history. Restore a backup instead.")
