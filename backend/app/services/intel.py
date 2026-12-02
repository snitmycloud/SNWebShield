"""Exploit data for findings: CISA KEV ("actively exploited") and FIRST EPSS (chance of exploitation in the next 30 days).

* Sources (public, fixed hosts, same pinned/limited client as NVD in `vuln_sources`): the KEV list as one JSON file, and EPSS by CVE id (only CVE ids are
  sent, never a domain, address, account or scan id).
* Cached in our database and refreshed once a day by the monitor role. A failed refresh keeps the old data and records the reason.
* FAIL SAFE: data that was never loaded, or is older than 7 days, is "unavailable", never "not exploited". A CVE missing from EPSS is "missing".
* Findings are annotated when they are READ, so a CVE added to KEV tomorrow shows tomorrow without a rescan. The score and counts never use this.
"""
import re
from datetime import date, datetime, timedelta

from sqlalchemy import delete, func, select

from app.core.time import as_utc, utc_now
from app.models.intel import EpssScore, IntelStatus, KevEntry
from app.models.scan import ScanFinding
from app.services import vuln_sources

KEV_PATH = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_PATH = "/data/v1/epss"
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
STALE_DAYS = 7
REFRESH_HOURS = 24
RETRY_HOURS = 1
EPSS_BATCH = 100
FILL_LIMIT = 500
MIN_KEEP_RATIO = 0.5   # a new KEV list that is less than half the size of the old one is treated as broken and not used


def _status(db, source: str) -> IntelStatus:
    row = db.get(IntelStatus, source)
    if row is None:
        row = IntelStatus(source=source, records=0)
        db.add(row)
        db.flush()
    return row


def _clip(value, limit: int) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()[:limit]


def _day(value) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


# ---- refresh ----------------------------------------------------------------------------------------------------------------------------------

def refresh_kev(db, now: datetime | None = None) -> dict:
    now = now or utc_now()
    status = _status(db, "kev")
    status.last_attempt_at = now
    try:
        data = vuln_sources.http_json("kev", "GET", KEV_PATH)
        items = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise vuln_sources.SourceError("malformed")
        entries = {}
        for item in items:
            if not isinstance(item, dict) or not CVE.fullmatch(str(item.get("cveID", ""))):
                continue
            entries[item["cveID"]] = KevEntry(
                cve_id=item["cveID"], vendor=_clip(item.get("vendorProject"), 200), product=_clip(item.get("product"), 200),
                name=_clip(item.get("vulnerabilityName"), 400), date_added=_day(item.get("dateAdded")), due_date=_day(item.get("dueDate")),
                ransomware=str(item.get("knownRansomwareCampaignUse", "")).lower() == "known", required_action=_clip(item.get("requiredAction"), 500))
        previous = status.records or 0
        if not entries or (previous > 20 and len(entries) < previous * MIN_KEEP_RATIO):
            raise vuln_sources.SourceError("implausible")
        db.execute(delete(KevEntry))
        db.add_all(entries.values())
        status.last_success_at, status.records, status.last_error = now, len(entries), None
        status.version = _clip(data.get("catalogVersion"), 40) or None
        db.commit()
        return {"ok": True, "records": len(entries)}
    except vuln_sources.SourceError as error:
        db.rollback()
        status = _status(db, "kev")
        status.last_attempt_at, status.last_error = now, error.reason[:60]
        db.commit()
        return {"ok": False, "reason": error.reason}


def needed_cves(db, limit: int = 20000) -> list[str]:
    """The CVE ids we hold findings for (what EPSS is asked about)."""
    return [c for c in db.scalars(select(ScanFinding.cve_id).where(ScanFinding.cve_id.is_not(None)).distinct().limit(limit)) if CVE.fullmatch(c or "")]


def refresh_epss(db, now: datetime | None = None, *, only_missing: bool = False) -> dict:
    now = now or utc_now()
    status = _status(db, "epss")
    status.last_attempt_at = now
    ids = needed_cves(db)
    if only_missing:
        have = set(db.scalars(select(EpssScore.cve_id)))
        ids = [i for i in ids if i not in have][:FILL_LIMIT]
    if not ids:
        if not only_missing:
            status.last_success_at, status.last_error = now, None
        db.commit()
        return {"ok": True, "records": 0}
    saved = 0
    try:
        for start in range(0, len(ids), EPSS_BATCH):
            data = vuln_sources.http_json("epss", "GET", EPSS_PATH, params={"cve": ",".join(ids[start:start + EPSS_BATCH])})
            rows = data.get("data") if isinstance(data, dict) else None
            if not isinstance(rows, list):
                raise vuln_sources.SourceError("malformed")
            for row in rows:
                try:
                    cve, score = str(row["cve"]), float(row["epss"])
                    percentile = float(row["percentile"]) if row.get("percentile") not in (None, "") else None
                except (KeyError, TypeError, ValueError):
                    continue
                if not CVE.fullmatch(cve) or not 0 <= score <= 1:
                    continue
                db.merge(EpssScore(cve_id=cve, score=score, percentile=percentile if percentile is not None and 0 <= percentile <= 1 else None,
                                   score_date=_clip(row.get("date"), 10) or None, fetched_at=now))
                saved += 1
            db.flush()
        status.records = db.scalar(select(func.count(EpssScore.cve_id))) or 0
        if not only_missing:
            status.last_success_at = now
        status.last_error = None
        db.commit()
        return {"ok": True, "records": saved}
    except vuln_sources.SourceError as error:
        db.commit()   # what was saved before the failure is kept
        status = _status(db, "epss")
        status.last_attempt_at, status.last_error = now, error.reason[:60]
        db.commit()
        return {"ok": False, "reason": error.reason, "records": saved}


def _due(status: IntelStatus, now: datetime) -> bool:
    if status.last_attempt_at is not None and now - as_utc(status.last_attempt_at) < timedelta(hours=RETRY_HOURS):
        return False   # tried recently (success or failure): not again within the hour
    return status.last_success_at is None or now - as_utc(status.last_success_at) >= timedelta(hours=REFRESH_HOURS)


def tick(db, now: datetime | None = None) -> dict:
    """Run by the monitor role every few minutes: the daily refresh when due, and EPSS for CVEs we have not asked about yet."""
    now = now or utc_now()
    out = {}
    if _due(_status(db, "kev"), now):
        out["kev"] = refresh_kev(db, now)
    if _due(_status(db, "epss"), now):
        out["epss"] = refresh_epss(db, now)
    elif set(needed_cves(db)) - set(db.scalars(select(EpssScore.cve_id))):
        out["epss_fill"] = refresh_epss(db, now, only_missing=True)
    db.commit()
    return out


# ---- reading ----------------------------------------------------------------------------------------------------------------------------------

def fresh(status: IntelStatus | None, now: datetime | None = None) -> bool:
    now = now or utc_now()
    return bool(status and status.last_success_at and now - as_utc(status.last_success_at) < timedelta(days=STALE_DAYS))


def source_states(db, now: datetime | None = None) -> dict:
    """For the Admin page: when each source last worked, how many records, whether it is stale."""
    now = now or utc_now()
    out = {}
    for source in ("kev", "epss"):
        row = db.get(IntelStatus, source)
        out[source] = {"last_success_at": as_utc(row.last_success_at).isoformat() if row and row.last_success_at else None,
                       "last_attempt_at": as_utc(row.last_attempt_at).isoformat() if row and row.last_attempt_at else None,
                       "records": row.records if row else 0, "version": row.version if row else None, "last_error": row.last_error if row else None,
                       "fresh": fresh(row, now), "age_hours": round((now - as_utc(row.last_success_at)).total_seconds() / 3600) if row and row.last_success_at else None}
    return out


def annotate(db, cve_ids, now: datetime | None = None) -> dict:
    """{cve_id: intel} for every CVE id given.
    kev_status: listed | not_listed | unavailable (list never loaded or older than 7 days: never "not exploited").
    epss_status: available | missing (EPSS has no score for it) | unavailable."""
    now = now or utc_now()
    ids = sorted({c for c in cve_ids if c and CVE.fullmatch(c)})
    kev_ok, epss_ok = fresh(db.get(IntelStatus, "kev"), now), fresh(db.get(IntelStatus, "epss"), now)
    kev = {k.cve_id: k for k in db.scalars(select(KevEntry).where(KevEntry.cve_id.in_(ids)))} if ids and kev_ok else {}
    epss = {e.cve_id: e for e in db.scalars(select(EpssScore).where(EpssScore.cve_id.in_(ids)))} if ids and epss_ok else {}
    out = {}
    for cve in ids:
        entry, score = kev.get(cve), epss.get(cve)
        out[cve] = {
            "kev_status": "unavailable" if not kev_ok else "listed" if entry else "not_listed",
            "kev": {"name": entry.name, "vendor": entry.vendor, "product": entry.product, "added": entry.date_added.isoformat() if entry.date_added else None,
                    "due": entry.due_date.isoformat() if entry.due_date else None, "ransomware": entry.ransomware, "action": entry.required_action} if entry else None,
            "epss_status": "unavailable" if not epss_ok else "available" if score else "missing",
            "epss": {"score": score.score, "percentile": score.percentile, "date": score.score_date} if score else None}
    return out


def combine(infos: list[dict]) -> dict | None:
    """One intel summary for a finding that lists several CVEs (a WordPress plugin with several known vulnerabilities): CISA-listed if ANY is, the highest EPSS
    score, and "unavailable" (never "not listed") when the data for any of them is missing. None when there is no CVE at all."""
    infos = [i for i in infos if i]
    if not infos:
        return None
    listed = [i for i in infos if i["kev_status"] == "listed"]
    scored = [i for i in infos if i["epss_status"] == "available" and i.get("epss")]
    best = max(scored, key=lambda i: i["epss"]["score"]) if scored else None
    kev_status = "listed" if listed else "unavailable" if any(i["kev_status"] == "unavailable" for i in infos) else "not_listed"
    epss_status = "available" if best else "unavailable" if any(i["epss_status"] == "unavailable" for i in infos) else "missing"
    return {"kev_status": kev_status, "kev": listed[0]["kev"] if listed else None, "epss_status": epss_status, "epss": best["epss"] if best else None}


def listed_cves(db, cve_ids, now: datetime | None = None) -> set[str]:
    """The CVE ids that are on the KEV list (empty when the list is unavailable: no claim is made without data)."""
    return {cve for cve, info in annotate(db, cve_ids, now).items() if info["kev_status"] == "listed"}
