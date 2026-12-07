"""Scan comparison: what is NEW, FIXED, UNCHANGED (or could not be confirmed) since the previous scan of the same website.

Baseline (owner-approved): the previous full scan, completed or incomplete. A finding counts as FIXED only if the step that produces
it finished OK in the newer scan AND something on the website provably changed (fix_proof); otherwise it is "no longer listed" or "could not confirm". Rechecks are not scans of the whole
website and are never used as a baseline.

A finding that was not in the previous scan is NEW only when the website itself may have changed. It is "checked for the first time" when the previous scan
could not look where it is (the step did not finish, or that port did not answer), and "updated rules" when we already saw the same software there, or the
check itself is newer than the previous scan: then our rules or vulnerability data changed, not the website.
"""
from sqlalchemy import select

from app.core.time import as_utc
from app.models.scan import Scan, ScanFinding
from app.services import finding_states, fix_proof

FINISHED = ("completed", "incomplete")
MAX_LISTED = 100


def previous_scan(db, scan: Scan) -> Scan | None:
    return db.scalar(select(Scan).where(Scan.website_id == scan.website_id, Scan.id != scan.id, Scan.scan_type != "recheck",
                                        Scan.status.in_(FINISHED), Scan.requested_at < scan.requested_at)
                     .order_by(Scan.requested_at.desc()).limit(1))


def _brief(row) -> dict:
    return {"fingerprint": row.fingerprint, "title": row.title, "severity": row.severity, "location": row.location, "check_id": row.check_id,
            "confidence": row.confidence}


def _only_our_side_changed(row, rules_before: int, software_before, software_now) -> bool:
    if finding_states.rules_changed(row.check_id, rules_before):
        return True
    if not row.check_id.startswith(finding_states.FROM_SOFTWARE):
        return False
    names, by_port = software_before
    if fix_proof.you_have(row) in names:
        return True
    # What is on this port did not change at all (for findings that name something else, such as the operating system release).
    return row.port is not None and bool(by_port.get(row.port)) and by_port.get(row.port) == software_now[1].get(row.port)


def compare(db, scan: Scan) -> dict:
    if scan.scan_type == "recheck" or scan.status not in FINISHED:
        return {"previous": None, "counts": {"new": 0, "fixed": 0, "unchanged": 0, "could_not_confirm": 0}, "new": [], "fixed": [], "unchanged": [],
                "could_not_confirm": []}
    before = previous_scan(db, scan)
    now_rows = {r.fingerprint: r for r in db.scalars(select(ScanFinding).where(ScanFinding.scan_id == scan.id))}
    if before is None:
        return {"previous": None, "counts": {"new": 0, "fixed": 0, "unchanged": len(now_rows), "could_not_confirm": 0}, "new": [], "fixed": [],
                "unchanged": [_brief(r) for r in list(now_rows.values())[:MAX_LISTED]], "could_not_confirm": [], "first_scan": True}
    old_rows = {r.fingerprint: r for r in db.scalars(select(ScanFinding).where(ScanFinding.scan_id == before.id))}
    steps = (scan.result or {}).get("steps") or {}
    before_steps = (before.result or {}).get("steps") or {}
    # A finding the earlier scan could not have found (its step did not finish, or that port did not answer then) is not "new": it is first checked now.
    software_before, software_now = fix_proof.seen_in_scan(db, before.id, old_rows.values()), fix_proof.seen_in_scan(db, scan.id, now_rows.values())
    rules_before = (before.result or {}).get("rules_version") or 1
    new, first_checked, updated_rules = [], [], []
    for fp, row in now_rows.items():
        if fp in old_rows:
            continue
        if not finding_states.step_finished_ok(before_steps, row.check_id, row.location):
            first_checked.append(_brief(row))
        elif _only_our_side_changed(row, rules_before, software_before, software_now):
            updated_rules.append(_brief(row))
        else:
            new.append(_brief(row))
    unchanged = [_brief(r) for fp, r in now_rows.items() if fp in old_rows]
    fixed, unsure, blocked, withdrawn = [], [], [], []
    open_ports = fix_proof.open_ports_of(db, scan.id)
    for fp, row in old_rows.items():
        if fp in now_rows or finding_states.merged_away(now_rows.values(), row.check_id, row.location):
            continue
        if finding_states.step_finished_ok(steps, row.check_id, row.location):
            verdict = fix_proof.WITHDRAWN if finding_states.rules_changed(row.check_id, rules_before) else \
                fix_proof.judge(row, old_seen=software_before, new_seen=software_now, new_steps=steps, open_ports=open_ports)
            group = fixed if verdict == fix_proof.FIXED else withdrawn if verdict == fix_proof.WITHDRAWN else unsure
        else:
            group = blocked if finding_states.access_blocked(steps, row.check_id) else unsure
        group.append(_brief(row))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for group in (new, fixed, unchanged, unsure, first_checked, updated_rules, blocked, withdrawn):
        group.sort(key=lambda f: (order.get(f["severity"], 9), f["title"]))
    return {
        "previous": {"scan_id": before.id, "scanned_at": as_utc(before.ended_at or before.requested_at).isoformat(), "status": before.status},
        "counts": {"new": len(new), "fixed": len(fixed), "unchanged": len(unchanged), "could_not_confirm": len(unsure), "first_checked": len(first_checked),
                   "updated_rules": len(updated_rules), "no_longer_listed": len(withdrawn), "access_blocked": len(blocked)},
        "access_blocked": blocked[:MAX_LISTED], "access_blocked_note": finding_states.BLOCKED_NOTE,
        "no_longer_listed": withdrawn[:MAX_LISTED], "updated_rules": updated_rules[:MAX_LISTED], "first_checked": first_checked[:MAX_LISTED], "new": new[:MAX_LISTED], "fixed": fixed[:MAX_LISTED], "unchanged": unchanged[:MAX_LISTED], "could_not_confirm": unsure[:MAX_LISTED],
    }
