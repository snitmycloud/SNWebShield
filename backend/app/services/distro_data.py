"""Ubuntu's official security data: the bulk file (fixed package versions) and the per-CVE fallback (not-affected, needed, ignored, ...).

* BULK: `osv-all.tar.xz` (about 66 MB) from Ubuntu. Downloaded only when it changed (ETag / Last-Modified), streamed through the decompressor and the
  tar reader IN MEMORY (nothing is extracted or written to disk), size- and time-limited, and only records named UBUNTU-CVE-*.json up to 24 MB are read.
  It is slow (minutes), so the monitor role runs it in a separate process (`python -m app.cli.distro_refresh`). A failed or partial download changes nothing.
* FALLBACK: for a CVE the bulk file does not settle (a release with no entry means "not affected" OR "no fix yet"), Ubuntu's per-CVE record is asked, by CVE id
  only, at most one request a second, cached 7 days, with the backoff the shared client already has. At most `FALLBACK_BUDGET` requests per scan.
* FAIL SAFE: data never loaded or older than 14 days is "unavailable": nothing is ever called "fixed" without data.
"""
import json
import re
import tarfile
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select

from app.core.time import as_utc, utc_now
from app.models.distro import DistroFix, DistroSource, DistroStatus
from app.services import vuln_sources

SOURCE = "ubuntu_osv"
BULK_PATH = "/osv/osv-all.tar.xz"
MAX_DOWNLOAD_BYTES = 120 * 1024 * 1024
MAX_SECONDS = 45 * 60
MAX_MEMBER_BYTES = 24 * 1024 * 1024        # the real file has records up to about 14 MB (they list every binary package)
MAX_MEMBERS = 400_000
MAX_UNCOMPRESSED_BYTES = 40 * 1024 ** 3     # the real file is 66 MB compressed and about 13 GB uncompressed (it is very repetitive); beyond this is treated as a bomb
STALE_DAYS = 14
STATUS_TTL_DAYS = 7
FALLBACK_BUDGET = 100
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
MEMBER = re.compile(r"(?:^|/)UBUNTU-(CVE-\d{4}-\d{4,7})\.json$")
ECOSYSTEM = re.compile(r"^Ubuntu:(Pro:)?(\d\d\.\d\d)(?::LTS)?$")

CODENAMES = {"14.04": "trusty", "16.04": "xenial", "18.04": "bionic", "20.04": "focal", "22.04": "jammy", "24.04": "noble"}
# product key (cpe_map) -> Ubuntu SOURCE package; php, mysql and mariadb differ by release
PACKAGES = {"openssh": "openssh", "apache": "apache2", "nginx": "nginx", "proftpd": "proftpd-dfsg", "vsftpd": "vsftpd", "exim": "exim4", "postfix": "postfix",
            "dovecot": "dovecot", "lighttpd": "lighttpd", "sendmail": "sendmail"}
PACKAGES_BY_RELEASE = {
    "php": {"14.04": "php5", "16.04": "php7.0", "18.04": "php7.2", "20.04": "php7.4", "22.04": "php8.1", "24.04": "php8.3"},
    "mysql": {"14.04": "mysql-5.5", "16.04": "mysql-5.7", "18.04": "mysql-5.7", "20.04": "mysql-8.0", "22.04": "mysql-8.0", "24.04": "mysql-8.0"},
    "mariadb": {"20.04": "mariadb-10.3", "22.04": "mariadb-10.6", "24.04": "mariadb-10.11"},
}
WANTED = set(PACKAGES.values()) | {name for table in PACKAGES_BY_RELEASE.values() for name in table.values()}


def source_package(product_key: str, release: str) -> str | None:
    if product_key in PACKAGES:
        return PACKAGES[product_key]
    return PACKAGES_BY_RELEASE.get(product_key, {}).get(release)


# ---- bulk -----------------------------------------------------------------------------------------------------------------------------------

def parse_record(record: dict, cve: str) -> list[dict]:
    """Rows (release, pro, package, fixed_version, ambiguous) for the packages and releases we care about from one Ubuntu OSV CVE record. Untrusted data."""
    rows = []
    for entry in record.get("affected") or []:
        if not isinstance(entry, dict):
            continue
        package = entry.get("package") or {}
        eco = ECOSYSTEM.match(str(package.get("ecosystem", "")))
        name = str(package.get("name", ""))
        if not eco or name not in WANTED:
            continue
        fixed = []
        for rng in entry.get("ranges") or []:
            for event in (rng.get("events") if isinstance(rng, dict) else None) or []:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str) and len(event["fixed"]) <= 120:
                    fixed.append(event["fixed"])
        rows.append({"release": eco.group(2), "pro": bool(eco.group(1)), "package": name, "cve_id": cve,
                     "fixed_version": fixed[-1] if len(set(fixed)) == 1 else None, "ambiguous": len(set(fixed)) > 1})
    return rows


def parse_bulk(stream, *, limit_members: int = MAX_MEMBERS) -> list[dict]:
    """Read the tar.xz stream member by member (never extracting). Raises SourceError on a stream that is broken or too big."""
    rows, seen, total = [], 0, 0
    try:
        with tarfile.open(fileobj=stream, mode="r|xz") as tar:
            for member in tar:
                seen += 1
                total += max(member.size, 0)
                if seen > limit_members or total > MAX_UNCOMPRESSED_BYTES:
                    raise vuln_sources.SourceError("too_large")
                suspicious = ".." in member.name.split("/") or member.name.startswith(("/", "\\")) or "\x00" in member.name   # a path-traversal name is skipped, never trusted
                found = MEMBER.search(member.name) if member.isfile() and not suspicious else None
                if not found or member.size > MAX_MEMBER_BYTES:
                    continue
                try:
                    record = json.loads(tar.extractfile(member).read().decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(record, dict):
                    rows += parse_record(record, found.group(1))
    except (tarfile.TarError, EOFError, OSError) as error:
        if isinstance(error, vuln_sources.SourceError):
            raise
        raise vuln_sources.SourceError("malformed") from None
    return rows


def _source(db) -> DistroSource:
    row = db.get(DistroSource, SOURCE)
    if row is None:
        row = DistroSource(source=SOURCE, records=0)
        db.add(row)
        db.flush()
    return row


def refresh_ubuntu(db, now: datetime | None = None, opener=None) -> dict:
    """Download (only if changed) and load the bulk data. All or nothing: a failure leaves the old data exactly as it was."""
    now = now or utc_now()
    opener = opener or vuln_sources.open_stream
    state = _source(db)
    state.last_attempt_at = now
    headers = {}
    if state.etag:
        headers["If-None-Match"] = state.etag
    if state.last_modified:
        headers["If-Modified-Since"] = state.last_modified
    db.commit()
    stream = None
    try:
        stream = opener("ubuntu_meta", BULK_PATH, headers=headers, max_bytes=MAX_DOWNLOAD_BYTES, max_seconds=MAX_SECONDS)
        if stream.status == 304:
            state = _source(db)
            state.last_success_at, state.last_error = now, None   # unchanged on Ubuntu's side: the data we have is current
            db.commit()
            return {"ok": True, "changed": False, "records": state.records}
        rows = parse_bulk(stream)
        if not rows:
            raise vuln_sources.SourceError("implausible")
        previous = db.scalar(select(func.count()).select_from(DistroFix)) or 0
        if previous > 1000 and len(rows) < previous * 0.5:
            raise vuln_sources.SourceError("implausible")   # a file that suddenly shrinks to a fraction is treated as broken
        db.execute(delete(DistroFix))
        seen = set()
        batch = []
        for row in rows:
            key = (row["release"], row["package"], row["cve_id"], row["pro"])
            if key in seen:
                continue
            seen.add(key)
            batch.append(DistroFix(distro="ubuntu", release=row["release"], package=row["package"], cve_id=row["cve_id"], pro=row["pro"],
                                   fixed_version=row["fixed_version"], ambiguous=row["ambiguous"]))
        db.add_all(batch)
        state = _source(db)
        state.last_success_at, state.records, state.last_error = now, len(batch), None
        state.etag, state.last_modified = (stream.headers.get("etag") or None), (stream.headers.get("last-modified") or None)
        db.commit()
        return {"ok": True, "changed": True, "records": len(batch)}
    except vuln_sources.SourceError as error:
        db.rollback()
        state = _source(db)
        state.last_attempt_at, state.last_error = now, error.reason[:60]
        db.commit()
        return {"ok": False, "reason": error.reason}
    finally:
        if stream is not None:
            stream.close()


def due(db, now: datetime | None = None) -> bool:
    """A refresh is due once a day (and a failed one is retried after an hour)."""
    now = now or utc_now()
    state = db.get(DistroSource, SOURCE)
    if state is None or state.last_attempt_at is None:
        return True
    if now - as_utc(state.last_attempt_at) < timedelta(hours=1 if state.last_error else 24):
        return False
    return True


def fresh(db, now: datetime | None = None) -> bool:
    now = now or utc_now()
    state = db.get(DistroSource, SOURCE)
    return bool(state and state.last_success_at and state.records and now - as_utc(state.last_success_at) < timedelta(days=STALE_DAYS))


def state_view(db, now: datetime | None = None) -> dict:
    now = now or utc_now()
    state = db.get(DistroSource, SOURCE)
    ok = fresh(db, now)
    return {"ubuntu": {"fresh": ok, "records": state.records if state else 0, "version": (state.last_modified if state else None),
                       "last_success_at": as_utc(state.last_success_at).isoformat() if state and state.last_success_at else None,
                       "last_attempt_at": as_utc(state.last_attempt_at).isoformat() if state and state.last_attempt_at else None,
                       "last_error": state.last_error if state else None,
                       "age_hours": round((now - as_utc(state.last_success_at)).total_seconds() / 3600) if state and state.last_success_at else None,
                       "statuses_cached": db.scalar(select(func.count()).select_from(DistroStatus)) or 0}}


# ---- lookups --------------------------------------------------------------------------------------------------------------------------------

def fixes_for(db, release: str, package: str, cves) -> dict[str, list[DistroFix]]:
    out: dict[str, list[DistroFix]] = {}
    ids = [c for c in set(cves) if CVE.match(c or "")]
    for start in range(0, len(ids), 400):
        for row in db.scalars(select(DistroFix).where(DistroFix.distro == "ubuntu", DistroFix.release == release, DistroFix.package == package,
                                                       DistroFix.cve_id.in_(ids[start:start + 400]))):
            out.setdefault(row.cve_id, []).append(row)
    return out


def statuses_for(db, release: str, package: str, cves, now: datetime | None = None) -> dict[str, DistroStatus]:
    now = now or utc_now()
    ids = [c for c in set(cves) if CVE.match(c or "")]
    out = {}
    for start in range(0, len(ids), 400):
        for row in db.scalars(select(DistroStatus).where(DistroStatus.distro == "ubuntu", DistroStatus.release == release, DistroStatus.package == package,
                                                          DistroStatus.cve_id.in_(ids[start:start + 400]))):
            if now - as_utc(row.fetched_at) < timedelta(days=STATUS_TTL_DAYS):
                out[row.cve_id] = row
    return out


# ---- fallback: Ubuntu's per-CVE record ----------------------------------------------------------------------------------------------------------

def parse_cve_record(data, codename: str, package: str) -> tuple[str, str | None, str | None, str | None]:
    """(status, fixed_version, pocket, note) for one release and source package from Ubuntu's per-CVE record. Untrusted data: only fields are read.
    "released" in a normal pocket wins; a fix only in an ESM (Ubuntu Pro) pocket is "released-esm"; otherwise the not-fixed statuses in this order:
    needed, deferred, pending, needs-triage, ignored, not-affected, DNE."""
    found = []
    for pkg in (data.get("packages") if isinstance(data, dict) else None) or []:
        if isinstance(pkg, dict) and pkg.get("name") == package:
            found += [s for s in (pkg.get("statuses") or []) if isinstance(s, dict) and s.get("release_codename") == codename]
    if not found:
        return "unknown", None, None, None
    version = lambda s: (str(s.get("description") or "")[:120] if re.match(r"^[0-9]", str(s.get("description") or "")) else None)
    released = [s for s in found if s.get("status") == "released"]
    normal = [s for s in released if "esm" not in str(s.get("pocket") or "")]
    if normal:
        return "released", version(normal[-1]), str(normal[-1].get("pocket") or "")[:30] or None, None
    if released:
        return "released-esm", version(released[-1]), str(released[-1].get("pocket") or "")[:30] or None, None
    for wanted in ("needed", "deferred", "pending", "needs-triage", "ignored", "not-affected", "DNE"):
        for status in found:
            if status.get("status") == wanted:
                return wanted, None, str(status.get("pocket") or "")[:30] or None, (str(status.get("description") or "")[:200] or None)
    return "unknown", None, None, None


def fetch_status(db, release: str, package: str, cve: str, now: datetime | None = None, fetch=None) -> DistroStatus | None:
    """Ask Ubuntu about one CVE (only the id is sent) and cache the answer. None when the answer could not be had (nothing is cached for errors)."""
    now = now or utc_now()
    fetch = fetch or vuln_sources.http_json
    codename = CODENAMES.get(release)
    if codename is None or not CVE.match(cve or ""):
        return None
    try:
        data = fetch("ubuntu_web", "GET", f"/security/cves/{cve}.json")
    except vuln_sources.SourceError:
        return None
    status, fixed, pocket, note = parse_cve_record(data, codename, package)
    row = DistroStatus(distro="ubuntu", release=release, package=package, cve_id=cve, status=status, fixed_version=fixed, pocket=pocket, note=note, fetched_at=now)
    db.merge(row)
    db.flush()
    return row


# ---- the monitor job -------------------------------------------------------------------------------------------------------------------------

_child = {"process": None}


def _spawn():
    """Start the refresh as a separate low-priority process (no shell, fixed arguments, no output kept)."""
    import os
    import subprocess
    import sys
    from pathlib import Path
    flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)) if os.name == "nt" else 0
    return subprocess.Popen([sys.executable, "-m", "app.cli.distro_refresh"], cwd=str(Path(__file__).resolve().parents[2]), stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)


def tick(db, now: datetime | None = None, spawn=None) -> str:
    """Run by the monitor role every ten minutes: start the daily refresh in its own process when due. One at a time."""
    running = _child["process"]
    if running is not None:
        if running.poll() is None:
            return "running"
        _child["process"] = None
    if not due(db, now):
        return "idle"
    _child["process"] = (spawn or _spawn)()
    return "started"

