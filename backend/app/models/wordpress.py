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
    # The other side asked us to wait (HTTP 429 / 503): no request of any kind is made before this time, by the command line or by the monitor.
    retry_after_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_retry_after: Mapped[int | None] = mapped_column(Integer, nullable=True)       # seconds the other side said, exactly as sent (None: it said nothing)
    consecutive_429: Mapped[int] = mapped_column(Integer, default=0)                    # for the backoff when no Retry-After was sent
    # Only ONE download at a time, across processes: a lease that expires if the holder dies.
    lock_token: Mapped[str | None] = mapped_column(String(40), nullable=True)
    lock_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lock_holder: Mapped[str | None] = mapped_column(String(60), nullable=True)         # "cli:1234" or "monitor:1234"
    loaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)    # the last FULL download (a 304 does not move it)
    parser_version: Mapped[int] = mapped_column(Integer, default=1)                     # which version of the parser loaded the rows


class WpFeedLog(Base):
    """One row per request to the feed (never the key, never a header): so "how many requests, from where" can always be answered."""
    __tablename__ = "wp_feed_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    trigger: Mapped[str] = mapped_column(String(12))        # cli | monitor
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    outcome: Mapped[str] = mapped_column(String(30))        # ok | not_modified | http_429 | http_401 | timeout | ...
    retry_after: Mapped[int | None] = mapped_column(Integer, nullable=True)
    seconds: Mapped[float | None] = mapped_column(Float, nullable=True)                # until the response HEADERS arrived
    bytes_read: Mapped[int | None] = mapped_column(Integer, nullable=True)             # the whole body, to the last byte
    total_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)          # download and parsing and loading, all of it
    records: Mapped[int | None] = mapped_column(Integer, nullable=True)
