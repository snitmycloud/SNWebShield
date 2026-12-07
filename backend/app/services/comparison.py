"""Scan comparison: what is NEW, FIXED, UNCHANGED (or could not be confirmed) since the previous scan of the same website.

Baseline (owner-approved): the previous full scan, completed or incomplete. A finding counts as FIXED only if the step that produces
it finished OK in the newer scan; otherwise it is "could not confirm" and is never called fixed. Rechecks are not scans of the whole
website and are never used as a baseline.

A finding that was not in the previous scan is NEW only when the website itself may have changed. It is "checked for the first time" when the previous scan
could not look where it is (the step did not finish, or that port did not answer), and "updated rules" when we already saw the same software there, or the
check itself is newer than the previous scan: then our rules or vulnerability data changed, not the website.
"""
from sqlalchemy import select

from app.core.time import as_utc
from app.models.scan import Scan, ScanFinding, ScanPort, ScanTechnology
from app.services import finding_states, identify_items

FINISHED = ("completed", "incomplete")
MAX_LISTED = 100


def previous_scan(db, scan: Scan) -> Scan | None:
    return db.scalar(select(Scan).where(Scan.website_id == scan.website_id, Scan.id != scan.id, Scan.scan_type != "recheck",
                                        Scan.status.in_(FINISHED), Scan.requested_at < scan.requested_at)
                     .order_by(Scan.requested_at.desc()).limit(1))


def _brief(row) -> dict:
    return {"fingerprint": row.fingerprint, "title": row.title, "severity": row.severity, "location": row.location, "check_id": row.check_id,
            "confidence": row.confidence}


def _software_name(name: str | None, version: str | None) -> str | None:
    """The same words a finding uses in "you have": "OpenSSH 6.6.1p1"."""
    found = identify_items.entry_for(name, version)
    if found is None:
        return None
    ecosystem, key = ("npm", found[1]) if found[0] == "npm" else found
    label = identify_items._MAP["products" if ecosystem == "cpe" else "npm"][key]["label"]
    clean = identify_items.clean_version(version)
    return f"{label} {clean}" if clean else f"{label} (version not disclosed)"


def _you_have(row) -> str:
    return str(row.you_have or "").split(" (package version")[0]


def _seen_software(db, scan: Scan, rows) -> tuple[set[str], dict]:
    """(every software name and version the scan saw, the same per port)."""
    names, by_port = set(), {}
    seen = [(p.port, p.product, p.version) for p in db.scalars(select(ScanPort).where(ScanPort.scan_id == scan.id))]
    seen += [(t.port, t.name, t.version) for t in db.scalars(select(ScanTechnology).where(ScanTechnology.scan_id == scan.id))]
    for port, name, version in seen:
        text = _software_name(name, version)
        if text:
            names.add(text)
            by_port.setdefault(port, set()).add(text)
    for row in rows:
        if row.check_id.startswith(finding_states.FROM_SOFTWARE):
            names.add(_you_have(row))
        for item in ((row.details or {}).get("wp_inventory") or {}).get("items") or []:     # WordPress plugins, themes and core that were seen
            names.add(f"{item.get('name')} {item.get('version')}" if item.get("version") else f"{item.get('name')} (version not visible)")
    return names, by_port


def _only_our_side_changed(row, rules_before: int, software_before, software_now) -> bool:
    if any(row.check_id.startswith(prefix) and added > rules_before for prefix, added in finding_states.CHECK_ADDED_IN.items()):
        return True
    if not row.check_id.startswith(finding_states.FROM_SOFTWARE):
        return False
    names, by_port = software_before
    if _you_have(row) in names:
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
    software_before, software_now = _seen_software(db, before, old_rows.values()), _seen_software(db, scan, now_rows.values())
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
    fixed, unsure, blocked = [], [], []
    for fp, row in old_rows.items():
        if fp in now_rows or finding_states.merged_away(now_rows.values(), row.check_id, row.location):
            continue
        group = fixed if finding_states.step_finished_ok(steps, row.check_id, row.location) else blocked if finding_states.access_blocked(steps, row.check_id) else unsure
        group.append(_brief(row))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for group in (new, fixed, unchanged, unsure, first_checked, updated_rules, blocked):
        group.sort(key=lambda f: (order.get(f["severity"], 9), f["title"]))
    return {
        "previous": {"scan_id": before.id, "scanned_at": as_utc(before.ended_at or before.requested_at).isoformat(), "status": before.status},
        "counts": {"new": len(new), "fixed": len(fixed), "unchanged": len(unchanged), "could_not_confirm": len(unsure), "first_checked": len(first_checked),
                   "updated_rules": len(updated_rules), "access_blocked": len(blocked)},
        "access_blocked": blocked[:MAX_LISTED], "access_blocked_note": finding_states.BLOCKED_NOTE,
        "updated_rules": updated_rules[:MAX_LISTED], "first_checked": first_checked[:MAX_LISTED], "new": new[:MAX_LISTED], "fixed": fixed[:MAX_LISTED], "unchanged": unchanged[:MAX_LISTED], "could_not_confirm": unsure[:MAX_LISTED],
    }
