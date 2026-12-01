"""Official distribution security data (Ubuntu first), used to decide whether a CVE is fixed in the package a server runs.

* distro_fixes   - from Ubuntu's bulk OSV file: for a CVE, release and source package, the package version that fixed it. Pro (ESM) fixes are marked.
* distro_status  - the fallback: Ubuntu's per-CVE record for a CVE the bulk file does not settle (not-affected, needed, ignored, ...). Cached 7 days.
* distro_sources - when each bulk source was last downloaded, its ETag / Last-Modified, and the last error.
"""
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class DistroFix(Base):
    __tablename__ = "distro_fixes"

    distro: Mapped[str] = mapped_column(String(10), primary_key=True)
    release: Mapped[str] = mapped_column(String(10), primary_key=True)
    package: Mapped[str] = mapped_column(String(80), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    pro: Mapped[bool] = mapped_column(Boolean, primary_key=True, default=False)
    fixed_version: Mapped[str | None] = mapped_column(String(120), nullable=True)   # None: listed as affected with no fixed version
    ambiguous: Mapped[bool] = mapped_column(Boolean, default=False)                  # several different fixed versions: never decided from this row


class DistroStatus(Base):
    __tablename__ = "distro_status"

    distro: Mapped[str] = mapped_column(String(10), primary_key=True)
    release: Mapped[str] = mapped_column(String(10), primary_key=True)
    package: Mapped[str] = mapped_column(String(80), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    status: Mapped[str] = mapped_column(String(20))        # released | not-affected | needed | deferred | pending | ignored | needs-triage | DNE | unknown
    fixed_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    pocket: Mapped[str | None] = mapped_column(String(30), nullable=True)
    note: Mapped[str | None] = mapped_column(String(200), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DistroSource(Base):
    __tablename__ = "distro_sources"

    source: Mapped[str] = mapped_column(String(20), primary_key=True)     # ubuntu_osv
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    records: Mapped[int] = mapped_column(Integer, default=0)
    etag: Mapped[str | None] = mapped_column(String(200), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(60), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(60), nullable=True)
