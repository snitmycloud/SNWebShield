"""Admin "Scan health": how scans have been going, which checks do not finish and why, and which background operations fail.

Built only from what each scan stored (its step results) and from the failure log. A step that did not finish is counted as that, never as a pass.
"""
from collections import Counter
from datetime import timedelta

from sqlalchemy import select

from app.core import failure_log
from app.core.time import as_utc, utc_now
from app.models.scan import Scan
from app.models.watch import ScoreHistory
from app.models.website import Website
from app.services import coverage, scoring

STATUSES = ("completed", "incomplete", "refused", "running", "queued")
UNFINISHED = ("could_not_check", "stopped", "skipped")
BY_DESIGN = ("test_target", "disabled")      # switched off on purpose: shown on the scan, not a health problem
STUCK_AFTER = timedelta(minutes=10)
TIMELINES = 5      # the newest scans shown step by step


def _median(values):
    ordered = sorted(values)
    if not ordered:
        return None
    middle = len(ordered) // 2
    return ordered[middle] if len(ordered) % 2 else round((ordered[middle - 1] + ordered[middle]) / 2)


def report(db, days: int = 7, now=None, recent_limit: int = 15) -> dict:
    now = now or utc_now()
    since = now - timedelta(days=days)
    rows = [s for s in db.scalars(select(Scan).where(Scan.requested_at >= since).order_by(Scan.requested_at.desc()))]
    full = [s for s in rows if s.scan_type != "recheck"]
    statuses = Counter(s.status for s in full)
    durations = [round((as_utc(s.ended_at) - as_utc(s.started_at)).total_seconds()) for s in full if s.status == "completed" and s.started_at and s.ended_at]
    codes: Counter = Counter()
    checks: dict = {}
    domains = dict(db.execute(select(Website.id, Website.domain).where(Website.id.in_({s.website_id for s in full}))).all()) if full else {}
    scored = set(db.scalars(select(ScoreHistory.scan_id).where(ScoreHistory.scan_id.in_([s.id for s in full])))) if full else set()
    recent, no_point, crawls, timelines = [], [], [], []
    groups: dict = {}
    for scan in full:
        result = scan.result or {}
        unfinished = []
        for group in ((result.get("steps") or {}).get("nuclei") or {}).get("groups") or []:
            item = groups.setdefault(group.get("key"), {"key": group.get("key"), "label": group.get("label"), "runs": 0, "finished": 0, "seconds": []})
            item["runs"] += 1
            item["finished"] += group.get("state") == "finished"
            item["seconds"].append(group.get("seconds") or 0)
        if result.get("timings") and len(timelines) < TIMELINES:
            timelines.append({"scan_id": scan.id, "domain": domains.get(scan.website_id), "requested_at": as_utc(scan.requested_at).isoformat(),
                              "timings": result["timings"], "pace": result.get("pace")})
        zap = (result.get("steps") or {}).get("zap") or {}
        if "pages" in zap and len(crawls) < recent_limit:
            crawls.append({"scan_id": scan.id, "domain": domains.get(scan.website_id), "requested_at": as_utc(scan.requested_at).isoformat(),
                           "pages": zap["pages"], "partial": bool(zap.get("partial")), "finished": zap.get("state") == "ok"})
        for name, step in (result.get("steps") or {}).items():
            if step.get("state") not in UNFINISHED or step.get("reason") in BY_DESIGN:
                continue
            reason = step.get("reason") or (f"could not test: {', '.join(str(x)[:60] for x in step['unchecked'][:4])}" if step.get("unchecked") else "no reason recorded")
            checks.setdefault(name, Counter())[reason] += 1
            unfinished.append(coverage.LABELS.get(name, name))
        if scan.status in ("incomplete", "refused"):
            codes[(scan.status, result.get("code") or "unknown")] += 1
        if scan.status in ("incomplete", "refused") and len(recent) < recent_limit:
            recent.append({"scan_id": scan.id, "domain": domains.get(scan.website_id), "status": scan.status, "code": result.get("code") or "unknown",
                           "message": scan.message, "unfinished": unfinished, "requested_at": as_utc(scan.requested_at).isoformat()})
        if scan.status == "completed" and scan.id not in scored and not scoring.not_scored(result):
            no_point.append(scan.id)
    stuck = [s for s in full if s.status == "queued" and now - as_utc(s.requested_at) > STUCK_AFTER]
    return {
        "days": days, "as_of": now.isoformat(), "scans": len(full), "rechecks": len(rows) - len(full),
        "statuses": {name: statuses.get(name, 0) for name in STATUSES},
        "duration_seconds": {"median": _median(durations), "longest": max(durations, default=None)},
        "outcomes": [{"status": s, "code": c, "count": n} for (s, c), n in codes.most_common()],
        "checks": sorted(({"step": name, "label": coverage.LABELS.get(name, name), "count": sum(reasons.values()),
                           "reasons": [{"code": r, "text": r if " " in r else coverage.reason_words(r), "count": n} for r, n in reasons.most_common(3)]}
                          for name, reasons in checks.items()), key=lambda r: (-r["count"], r["step"])),
        "recent": recent, "crawls": crawls, "timelines": timelines, "stuck_queued": len(stuck), "completed_without_score": no_point,
        "failures": failure_log.summary(days=days, now=now),
        "template_groups": [{"key": g["key"], "label": g["label"], "runs": g["runs"], "finished": g["finished"], "median_seconds": _median(g["seconds"]),
                             "longest_seconds": max(g["seconds"])} for g in groups.values()],
    }
