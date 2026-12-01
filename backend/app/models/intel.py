"""Exploit data (KEV, EPSS) and wrong-result reports.

* kev_entries    - CISA Known Exploited Vulnerabilities: the whole public list, replaced as a whole on every good refresh.
* epss_scores    - FIRST EPSS (chance of exploitation in the next 30 days) for the CVE ids we hold.
* intel_status   - when each source last worked / was last tried, how many records, the last error word.
* kev_alerted    - which KEV matches of a website were already told to its owner (so a known issue is not announced again every day).
* finding_reports - "Report a wrong result": an owner says a finding does not apply; an administrator reviews it. Never changes scan logic by itself.
"""
from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, Float, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

REPORT_REASONS = ("does_not_apply", "already_fixed", "wrong_version", "something_else")
REPORT_STATUSES = ("open", "confirmed_wrong", "confirmed_right", "needs_info")


class KevEntry(Base):
    __tablename__ = "kev_entries"

    cve_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(200), default="")
    product: Mapped[str] = mapped_column(String(200), default="")
    name: Mapped[str] = mapped_column(String(400), default="")
    date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    ransomware: Mapped[bool] = mapped_column(Boolean, default=False)
    required_action: Mapped[str] = mapped_column(String(500), default="")


class EpssScore(Base):
    __tablename__ = "epss_scores"

    cve_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    score: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    score_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IntelStatus(Base):
    __tablename__ = "intel_status"

    source: Mapped[str] = mapped_column(String(10), primary_key=True)   # kev | epss
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    records: Mapped[int] = mapped_column(Integer, default=0)
    version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(60), nullable=True)


class KevAlerted(Base):
    __tablename__ = "kev_alerted"

    website_id: Mapped[int] = mapped_column(ForeignKey("websites.id", ondelete="CASCADE"), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    alerted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FindingReport(Base):
    __tablename__ = "finding_reports"
    __table_args__ = (Index("uq_finding_report_open", "account_id", "website_id", "fingerprint", unique=True,
                            sqlite_where=text("status = 'open'"), postgresql_where=text("status = 'open'")),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("admins.id", ondelete="RESTRICT"), index=True)
    website_id: Mapped[int] = mapped_column(ForeignKey("websites.id", ondelete="RESTRICT"), index=True)
    scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    check_id: Mapped[str] = mapped_column(String(120), index=True)
    cve_id: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[str] = mapped_column(String(10))
    reason: Mapped[str] = mapped_column(String(20))
    comment: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    reviewer_id: Mapped[int | None] = mapped_column(ForeignKey("admins.id", ondelete="RESTRICT"), nullable=True)
    admin_note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
