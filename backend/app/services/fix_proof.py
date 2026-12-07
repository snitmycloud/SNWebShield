"""May a finding that a later check did not list be called FIXED? Only with proof that something on the website changed.

Not finding it again is not proof. Our vulnerability data or rules may have changed, the server may have stopped showing its version, or the port may simply
not have answered. Each of those would otherwise turn into a false "fixed". This is asked only after the step behind the finding finished (finding_states.step_finished_ok).

* fixed     - proof: another version of the same software is there now, the port now refuses connections, or the distribution's data shows a newer, fixed package.
* withdrawn - the same thing is still there; we no longer list it. Not fixed.
* unsure    - what carried the finding was not seen (version hidden, port silent or gone). Not fixed.
"""
import re

from sqlalchemy import select

from app.models.scan import ScanPort, ScanTechnology
from app.services import identify_items

FIXED, WITHDRAWN, UNSURE = "fixed", "withdrawn", "unsure"
SOFTWARE = ("cve:", "cve-more:", "cve-group:", "eol:", "wp-")
_VERSIONED = re.compile(r"^(?P<label>.+?) (?P<version>\d\S*)$")


def software_name(name: str | None, version: str | None) -> str | None:
    """The same words a finding uses in "you have": "OpenSSH 6.6.1p1"."""
    found = identify_items.entry_for(name, version)
    if found is None:
        return None
    label = identify_items._MAP["products" if found[0] == "cpe" else "npm"][found[1]]["label"]
    clean = identify_items.clean_version(version)
    return f"{label} {clean}" if clean else f"{label} (version not disclosed)"


def you_have(row) -> str:
    return str(row.you_have or "").split(" (package version")[0]


def _label(text: str) -> str:
    match = _VERSIONED.match(text)
    return match["label"] if match else text.split(" (version")[0]


def seen_software(observed, rows=()) -> tuple[set[str], dict]:
    """(every software name and version seen, the same per port). `observed`: (port, product, version); `rows`: that scan's findings."""
    names, by_port = set(), {}

    def add(port, text):
        names.add(text)
        by_port.setdefault(port, set()).add(text)

    for port, name, version in observed:
        text = software_name(name, version)
        if text:
            add(port, text)
    for row in rows:
        if row.check_id.startswith(SOFTWARE + ("disclosure:version-hidden",)) and not row.check_id.startswith("eol:distro:"):
            if you_have(row):
                add(getattr(row, "port", None), you_have(row))
        for item in ((row.details or {}).get("wp_inventory") or {}).get("items") or []:     # WordPress plugins, themes and core that were seen
            add(None, f"{item.get('name')} {item.get('version')}" if item.get("version") else f"{item.get('name')} (version not visible)")
    return names, by_port


def seen_in_scan(db, scan_id: str, rows=()):
    observed = [(p.port, p.product, p.version) for p in db.scalars(select(ScanPort).where(ScanPort.scan_id == scan_id))]
    observed += [(t.port, t.name, t.version) for t in db.scalars(select(ScanTechnology).where(ScanTechnology.scan_id == scan_id))]
    return seen_software(observed, rows)


def open_ports_of(db, scan_id: str) -> set[int]:
    return set(db.scalars(select(ScanPort.port).where(ScanPort.scan_id == scan_id, ScanPort.state == "open")))


def _port_of(row) -> int | None:
    if getattr(row, "port", None):
        return row.port
    tail = str(row.location or "").rsplit(":", 1)[-1]
    return int(tail) if tail.isdigit() else None


def _package_updated(row, steps: dict) -> bool:
    """The distribution's data says the package the server NOW reports has the fix, and it is not the package it reported before."""
    details = row.details or {}
    group = details.get("group") or {}
    before = (details.get("distro") or {}).get("installed")
    if not before:
        match = re.search(r"\(package version ([^)]+)\)", str(row.you_have or ""))
        before = match[1] if match else None
    if not before:
        return False
    for record in ((steps.get("vulnerabilities") or {}).get("resolved_by_distro") or []):
        same = record.get("cve") == getattr(row, "cve_id", None) if getattr(row, "cve_id", None) else record.get("package") == group.get("package")
        if same and record.get("status") == "fixed" and record.get("installed") and record["installed"] != before:
            return True
    return False


def judge(row, *, old_seen, new_seen, new_steps: dict, open_ports: set[int]) -> str:
    """`row`: the finding as it was last listed. `old_seen` / `new_seen`: seen_software() of that scan and of the newer one."""
    check_id = row.check_id
    port = _port_of(row)
    if check_id.startswith("port:"):
        number = port or int(re.sub(r"\D", "", check_id.split(":", 1)[1]) or 0)
        if number in open_ports:
            return WITHDRAWN
        step = new_steps.get("ports") or {}
        closed = step.get("closed_ports")
        if closed is not None:
            return FIXED if number in closed else UNSURE      # refused is closed; silence may be a firewall, a fault or a busy server
        return UNSURE if step.get("filtered") else FIXED
    if port and (port not in open_ports or port in ((new_steps.get("versions") or {}).get("unanswered") or [])):
        return UNSURE      # the port is gone from this scan, or it did not answer: nothing there was looked at
    names, by_port = new_seen
    if check_id.startswith("eol:distro:"):
        before = {n for n in old_seen[0] if _VERSIONED.match(n)}
        now = {n for n in names if _VERSIONED.match(n)}
        if before & now:
            return WITHDRAWN
        return FIXED if before and {_label(n) for n in before} <= {_label(n) for n in now} else UNSURE
    if check_id.startswith(SOFTWARE):
        had = you_have(row)
        if not had:
            return UNSURE
        here = by_port.get(port, set()) | by_port.get(None, set()) if port else names
        if had in here:
            return FIXED if _package_updated(row, new_steps) else WITHDRAWN
        match = _VERSIONED.match(had)
        if match and any((other := _VERSIONED.match(n)) and other["label"] == match["label"] for n in here):
            return FIXED      # the same software, another version
        return UNSURE
    if check_id.startswith("disclosure:version-hidden"):
        label = _label(you_have(row))
        return FIXED if any((m := _VERSIONED.match(n)) and m["label"] == label for n in names) else UNSURE
    return FIXED
