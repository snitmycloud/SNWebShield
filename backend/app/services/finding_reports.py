"""Report a wrong result: an owner says a finding does not apply; an administrator reviews it.

* Only the website's OWNER can report, on any of its findings (including Information ones). One open report per finding per account; 20 a day.
* A report stores the finding's own fields (check id, CVE, title, severity, confidence) and the reason, never page content or anything the target sent.
* The comment is untrusted text: length-limited, control characters removed, shown escaped, and made safe in the CSV export.
* A report never changes scan logic by itself. It is a list for a person to decide where to fix a check, and an input for the accuracy benchmark.
* Every report and every review is audited (the comment is not written to the audit log).
"""
import csv
import io
import re
from datetime import datetime

from fastapi import HTTPException
from sqlalchemy import func, select

from app.services import limits
from app.core.time import as_utc, utc_now
from app.models.admin import Admin
from app.models.intel import REPORT_REASONS, REPORT_STATUSES, FindingReport
from app.models.scan import Scan, ScanFinding
from app.models.website import Website
from app.services import job_engine as engine

DAILY_CAP = 20
COMMENT_MAX = 500
NOTE_MAX = 500
REASON_WORDS = {"does_not_apply": "This does not apply to my website", "already_fixed": "I already fixed it",
                "wrong_version": "The software version is wrong", "something_else": "Something else"}
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean_text(value, limit: int) -> str:
    return _CONTROL.sub("", str(value or "")).strip()[:limit]


def _day_start(now: datetime) -> datetime:
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def submit(db, account: Admin, website: Website, fingerprint: str, reason: str, comment: str, now: datetime | None = None) -> FindingReport:
    now = now or utc_now()
    if reason not in REPORT_REASONS:
        raise HTTPException(422, {"code": "bad_reason", "message": "Choose one of the reasons."})
    text = clean_text(comment, COMMENT_MAX + 1)
    if len(text) > COMMENT_MAX:
        raise HTTPException(422, {"code": "comment_too_long", "message": f"Please keep the comment under {COMMENT_MAX} characters."})
    if reason == "something_else" and len(text) < 10:
        raise HTTPException(422, {"code": "comment_needed", "message": "Please say in a few words what is wrong."})
    row = db.execute(select(ScanFinding, Scan.id).join(Scan, Scan.id == ScanFinding.scan_id)
                     .where(Scan.website_id == website.id, ScanFinding.fingerprint == fingerprint).order_by(Scan.requested_at.desc()).limit(1)).first()
    if row is None:
        raise HTTPException(404, "Finding not found")
    finding, scan_id = row
    used = db.scalar(select(func.count(FindingReport.id)).where(FindingReport.account_id == account.id, FindingReport.created_at >= _day_start(now))) or 0
    if used >= DAILY_CAP:
        raise limits.refused(429, "report_limit", limits.info(
            "finding_reports", f"You've sent today's {DAILY_CAP} reports.", next="Next report", available_at=limits.next_utc_day(now)))
    if db.scalar(select(FindingReport.id).where(FindingReport.account_id == account.id, FindingReport.website_id == website.id,
                                                FindingReport.fingerprint == fingerprint, FindingReport.status == "open")):
        raise HTTPException(409, {"code": "already_reported", "message": "You have already reported this. We will look at it."})
    report = FindingReport(account_id=account.id, website_id=website.id, scan_id=scan_id, fingerprint=fingerprint, check_id=finding.check_id[:120], cve_id=finding.cve_id,
                           title=finding.title[:300], severity=finding.severity, confidence=finding.confidence, reason=reason, comment=text, status="open", created_at=now)
    db.add(report)
    db.flush()
    engine.event(db, "finding_reported", resource_id=website.id, actor_id=account.id,
                 detail={"report_id": report.id, "check_id": report.check_id, "cve": report.cve_id, "reason": reason})
    return report


def view(report: FindingReport, *, admin: bool = False, domain: str | None = None, email: str | None = None) -> dict:
    out = {"id": report.id, "website_id": report.website_id, "fingerprint": report.fingerprint, "check_id": report.check_id, "cve_id": report.cve_id, "title": report.title,
           "severity": report.severity, "confidence": report.confidence, "reason": report.reason, "reason_text": REASON_WORDS.get(report.reason, report.reason),
           "comment": report.comment, "status": report.status, "created_at": as_utc(report.created_at).isoformat(),
           "reviewed_at": as_utc(report.reviewed_at).isoformat() if report.reviewed_at else None, "admin_note": report.admin_note}
    if admin:
        out.update(domain=domain, reporter=email, reviewer_id=report.reviewer_id, scan_id=report.scan_id)
    return out


def mine(db, account: Admin, website_id: int) -> list[dict]:
    """The latest report of each finding on this website by this account (for the "Reported" mark and the answer)."""
    rows = db.scalars(select(FindingReport).where(FindingReport.account_id == account.id, FindingReport.website_id == website_id).order_by(FindingReport.id.desc()))
    seen, out = set(), []
    for row in rows:
        if row.fingerprint not in seen:
            seen.add(row.fingerprint)
            out.append(view(row))
    return out


def admin_list(db, *, status: str | None = None, check_id: str | None = None, cve: str | None = None, limit: int = 200) -> dict:
    query = select(FindingReport)
    if status in REPORT_STATUSES:
        query = query.where(FindingReport.status == status)
    if check_id:
        query = query.where(FindingReport.check_id == check_id[:120])
    if cve:
        query = query.where(FindingReport.cve_id == cve[:40])
    rows = list(db.scalars(query.order_by(FindingReport.status != "open", FindingReport.id.desc()).limit(max(1, min(limit, 500)))))
    sites = {w.id: w.domain for w in db.scalars(select(Website).where(Website.id.in_({r.website_id for r in rows})))} if rows else {}
    people = {a.id: a.email for a in db.scalars(select(Admin).where(Admin.id.in_({r.account_id for r in rows})))} if rows else {}
    return {"reports": [view(r, admin=True, domain=sites.get(r.website_id), email=people.get(r.account_id)) for r in rows], "by_check": by_check(db)}


def by_check(db) -> list[dict]:
    """Per check: how many reports, how many confirmed wrong / right, how many open. The checks reported most often come first."""
    out = []
    for check_id, total, wrong, right, opened in db.execute(
            select(FindingReport.check_id, func.count(FindingReport.id),
                   func.sum(func.iif(FindingReport.status == "confirmed_wrong", 1, 0)), func.sum(func.iif(FindingReport.status == "confirmed_right", 1, 0)),
                   func.sum(func.iif(FindingReport.status == "open", 1, 0))).group_by(FindingReport.check_id)).all():
        out.append({"check_id": check_id, "reports": total, "confirmed_wrong": int(wrong or 0), "confirmed_right": int(right or 0), "open": int(opened or 0)})
    return sorted(out, key=lambda r: (-r["reports"], r["check_id"]))[:50]


def review(db, admin: Admin, report: FindingReport, status: str, note: str, now: datetime | None = None) -> FindingReport:
    if status not in REPORT_STATUSES or status == "open":
        raise HTTPException(422, {"code": "bad_status", "message": "Choose confirmed wrong, confirmed right or needs info."})
    now = now or utc_now()
    previous = report.status
    report.status, report.reviewer_id, report.reviewed_at, report.admin_note = status, admin.id, now, clean_text(note, NOTE_MAX) or None
    engine.event(db, "finding_report_reviewed", resource_id=report.website_id, actor_id=admin.id,
                 detail={"report_id": report.id, "check_id": report.check_id, "from": previous, "to": status})
    return report


def _safe_cell(value) -> str:
    """CSV injection: a cell that starts with = + - @ (or a tab/CR) would be run as a formula by a spreadsheet; prefix it so it is plain text."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def export_csv(db, status: str | None = None) -> str:
    data = admin_list(db, status=status, limit=500)["reports"]
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "created_at", "website", "check_id", "cve_id", "severity", "confidence", "reason", "status", "title", "comment", "admin_note"])
    for r in data:
        writer.writerow([_safe_cell(x) for x in (r["id"], r["created_at"], r["domain"], r["check_id"], r["cve_id"], r["severity"], r["confidence"], r["reason"],
                                                  r["status"], r["title"], r["comment"], r["admin_note"])])
    return buffer.getvalue()
