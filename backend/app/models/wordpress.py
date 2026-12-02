"""WordPress vulnerability data from Wordfence Intelligence (free for commercial use with attribution; see docs/THIRD_PARTY.md).

* wp_vulnerabilities - one row per (record, software): which plugin / theme / core versions a published vulnerability affects, and the patched versions.
  The attribution Wordfence requires (link to the record, Defiant's copyright and licence, the MITRE copyright where it applies) is stored with the row.
* wp_feed_state      - when the feed was last downloaded, its ETag / Last-Modified, and the last error.
"""
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class WpVulnerability(Base):
    __tablename__ = "wp_vulnerabilities"

    record_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    software_type: Mapped[str] = mapped_column(String(10), primary_key=True)      # plugin | theme | core
    slug: Mapped[str] = mapped_column(String(100), primary_key=True)
    name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    title: Mapped[str] = mapped_column(String(300))
    cve_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_rating: Mapped[str | None] = mapped_column(String(12), nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(120), nullable=True)
    affected: Mapped[list] = mapped_column(JSON)                                   # [{"from": "*"|v, "from_inclusive": bool, "to": "*"|v, "to_inclusive": bool}]
    patched_versions: Mapped[list] = mapped_column(JSON)
    remediation: Mapped[str | None] = mapped_column(String(300), nullable=True)
    informational: Mapped[bool] = mapped_column(Boolean, default=False)           # a note, not an exploitable vulnerability: never scored
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    published: Mapped[str | None] = mapped_column(String(40), nullable=True)
    updated: Mapped[str | None] = mapped_column(String(40), nullable=True)
    record_url: Mapped[str] = mapped_column(String(300))                          # the link to this record that the licence requires us to show
    attribution: Mapped[dict] = mapped_column(JSON)                               # {"defiant": {...}, "mitre": {...}} notices and licence links


class WpFeedState(Base):
    __tablename__ = "wp_feed_state"

    source: Mapped[str] = mapped_column(String(20), primary_key=True)             # wordfence
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    records: Mapped[int] = mapped_column(Integer, default=0)
    etag: Mapped[str | None] = mapped_column(String(200), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(60), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(60), nullable=True)
