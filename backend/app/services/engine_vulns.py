"""Vulnerability engine: matches the software versions DETECT found against NVD (servers and CMS) and OSV (JavaScript
libraries), with a 24-hour cache.

How false positives are avoided (product spec 5.5):
* A finding is `confirmed` ONLY if (a) the affected range in the database was checked with our own version comparison and
  includes this version, (b) the software is not a Linux-distribution package (Ubuntu/Debian/Red Hat back-port fixes
  without changing the version number), (c) it is not behind a proxy/CDN, (d) the CVE is not marked disputed and does not
  need a second component (an AND-configuration). Otherwise it is `possible`: shown under "Needs checking" with a plain
  explanation and how to check, and it never counts in the score.
* Rejected CVEs are skipped. A CVE with no score is Medium + possible. At most 50 CVEs per item (highest score first).
* No disclosed version -> an Info finding saying we cannot check it. Never "safe".
* If a database cannot be reached the engine says so ("could not check"); old cached data is only ever used to ADD findings.
"""
import re
from datetime import datetime, timezone

from app.core.config import settings
from app.services import conditions, cve_components, cvss, distro, distro_match, engines, identify_items, versions, vuln_cache, vuln_sources
from app.services.finding import Finding
from app.data.severity_rules import RULES

MAX_PER_ITEM = 50
MAX_DESCRIPTION = 400
OSV_ECOSYSTEM = "npm"


# --- Normalizing database answers (pure functions) ------------------------------------------------------------------

# Raise this whenever normalize_nvd or the NVD question changes, so answers cached under the old rules are never reused.
# 2: advisories keep NVD's conditions. 3: only CVEs where the product is the vulnerable one (isVulnerable). 4: NVD's Primary score is preferred.
NVD_CACHE_VERSION = 4


def _score_from_nvd_metrics(metrics: dict):
    """NVD's own (Primary) analysis first: when the vendor or CNA also published a score (Secondary), taking the first entry could show the lower one."""
    def numeric(metric):
        data = metric.get("cvssData") if isinstance(metric, dict) else None
        return data if isinstance(data, dict) and isinstance(data.get("baseScore"), (int, float)) else None
    for name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        rows = [m for m in (metrics.get(name) or []) if numeric(m)]
        rows.sort(key=lambda m: m.get("type") != "Primary")   # stable: Primary first, the rest keep NVD's order
        if rows:
            data = numeric(rows[0])
            return float(data["baseScore"]), data.get("vectorString")
    return None, None


def _ranges_from_nvd(configurations, vendor: str, product: str):
    """(ranges, needs_other_component) for the given vendor:product."""
    ranges, and_config = [], False
    for config in configurations or []:
        nodes = config.get("nodes") or []
        if config.get("operator") == "AND" and len(nodes) > 1:
            and_config = True
        for node in nodes:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                parts = str(match.get("criteria", "")).split(":")
                if len(parts) < 7 or parts[3] != vendor or parts[4] != product:
                    continue
                entry = {k: match.get(v) for k, v in (("start_including", "versionStartIncluding"), ("start_excluding", "versionStartExcluding"),
                                                      ("end_including", "versionEndIncluding"), ("end_excluding", "versionEndExcluding"))}
                version, update = parts[5], parts[6]
                if version not in ("*", "-"):
                    entry["exact"] = version + (update if update not in ("*", "-") else "")
                ranges.append(entry)
    return ranges, and_config


def normalize_nvd(data, vendor: str, product: str) -> dict:
    advisories = []
    not_this_product = 0
    items = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise vuln_sources.SourceError("malformed")
    for wrapper in items:
        cve = wrapper.get("cve") if isinstance(wrapper, dict) else None
        if not isinstance(cve, dict) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(cve.get("id", ""))):
            continue
        status = str(cve.get("vulnStatus", ""))
        if status.lower() == "rejected":
            continue
        text = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        disputed = "** DISPUTED **" in text or any("disputed" in (t.get("tags") or []) for t in cve.get("cveTags", []) if isinstance(t, dict))
        if text.startswith("** REJECT **"):
            continue
        score, vector = _score_from_nvd_metrics(cve.get("metrics") or {})
        ranges, and_config = _ranges_from_nvd(cve.get("configurations"), vendor, product)
        if cve.get("configurations") and not ranges:
            not_this_product += 1   # NVD analysed it and our product is not what is vulnerable (it only "runs on" it, or is not listed): not about this software
            continue
        advisories.append({"id": cve["id"], "aliases": [], "description": text[:MAX_DESCRIPTION], "score": score, "vector": vector,
                           "disputed": disputed, "and_config": and_config, "ranges": ranges, "source": "nvd",
                           "configs": conditions.configs_from_nvd(cve.get("configurations"), vendor, product)})
    total = data.get("totalResults") if isinstance(data, dict) else None
    return {"advisories": advisories, "truncated": isinstance(total, int) and total > len(items), "not_this_product": not_this_product}


def normalize_osv(data) -> dict:
    items = data.get("vulns", []) if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise vuln_sources.SourceError("malformed")
    advisories = []
    for vuln in items:
        if not isinstance(vuln, dict) or vuln.get("withdrawn") or not vuln.get("id"):
            continue
        aliases = [a for a in vuln.get("aliases", []) if isinstance(a, str)]
        cve = next((a for a in aliases if a.startswith("CVE-")), None)
        score = vector = label = None
        for entry in vuln.get("severity", []) or []:
            if isinstance(entry, dict) and str(entry.get("type", "")).startswith("CVSS_V3"):
                score, vector = cvss.base_score(str(entry.get("score", ""))), str(entry.get("score", ""))[:120]
        if score is None:
            label = (vuln.get("database_specific") or {}).get("severity")
        ranges = []
        for affected in vuln.get("affected", []) or []:
            for rng in affected.get("ranges", []) or []:
                if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                    continue
                current = {}
                for event in rng.get("events", []) or []:
                    if "introduced" in event:
                        current = {"start_including": None if event["introduced"] in ("0", 0) else event["introduced"]}
                    elif "fixed" in event:
                        current["end_excluding"] = event["fixed"]
                        ranges.append(current)
                        current = {}
                    elif "last_affected" in event:
                        current["end_including"] = event["last_affected"]
                        ranges.append(current)
                        current = {}
                if current:
                    ranges.append(current)
            for exact in affected.get("versions", []) or []:
                pass  # explicit version lists are long; the ranges above are authoritative
        advisories.append({"id": cve or vuln["id"], "aliases": [vuln["id"]] if cve else [], "description": str(vuln.get("summary") or vuln.get("details") or "")[:MAX_DESCRIPTION],
                           "score": score, "vector": vector, "label": label, "disputed": False, "and_config": False,
                           "ranges": ranges, "source": "osv"})
    return {"advisories": advisories, "truncated": False}


# --- Matching -----------------------------------------------------------------------------------------------------------

def verify(version: str, advisory: dict) -> tuple[bool | None, dict | None]:
    """(True, range) if our own comparison says the version is inside an affected range; (False|None, None) otherwise."""
    result = False
    for rng in advisory.get("ranges") or []:
        if not any(rng.get(k) for k in ("exact", "start_including", "start_excluding", "end_including", "end_excluding")):
            result = None      # "every version", with no first fixed one: usually an old or incomplete record. It cannot confirm anything.
            continue
        if rng.get("exact"):
            answer = versions.compare(version, rng["exact"])
            answer = None if answer is None else answer == 0
        else:
            answer = versions.in_range(version, start_including=rng.get("start_including"), start_excluding=rng.get("start_excluding"),
                                       end_including=rng.get("end_including"), end_excluding=rng.get("end_excluding"))
        if answer is True:
            return True, rng
        if answer is None:
            result = None
    if not advisory.get("ranges"):
        return None, None
    return result, None


def _severity(advisory) -> tuple[str, float | None]:
    score = advisory.get("score")
    band = cvss.severity_from_score(score)
    if band is None:
        band = cvss.severity_from_label(advisory.get("label"))
    return band or "medium", score


def advisory_finding(item: identify_items.Item, advisory: dict, *, stale_at: datetime | None = None) -> Finding | None:
    """The finding, or None when NVD's own conditions clearly do not hold for this server (see conditions.py)."""
    return advisory_outcome(item, advisory, stale_at=stale_at)[0]


def advisory_outcome(item: identify_items.Item, advisory: dict, *, stale_at: datetime | None = None, dv=None) -> tuple[Finding | None, str]:
    """(finding or None, "applies" | "conditional" | "dropped" | "resolved" | "range"): `dropped` when a condition clearly does not hold, `conditional` when it
    cannot be checked, `resolved` when the distribution's own data says it is fixed (or does not affect) the package this server reports.
    `dv` is the distro_match.Verdict for this CVE, when there is one."""
    verdict = conditions.assess(advisory, item.version, conditions.facts_for(item.family, item.context_text))
    if verdict["status"] == "dropped":
        return None, "dropped"
    if dv is not None and dv.status in distro_match.FIXED_KINDS:
        return None, "resolved"
    ok, matched = verify(item.version, advisory)
    severity, score = _severity(advisory)
    reasons = []
    if item.family:
        reasons.append("distro")
    if item.proxy:
        reasons.append("proxy")
    unknown_system = item.ecosystem == "cpe" and item.key in distro.PACKAGES and not item.family
    if unknown_system:
        reasons.append("distro_unknown")
    caveat = distro.caveat(item.family, item.key, item.display, item.version, proxy=item.proxy)
    if ok is not True:
        reasons.append("range_not_verified")
        caveat = caveat or (f"We could not verify against {advisory['source'].upper()}'s data that version {item.version} is inside the "
                            "affected range, so please check the details before acting on this.")
    if unknown_system:
        caveat = ((caveat + " ") if caveat else "") + (f"Your server does not say which operating system build of {item.display} it runs. Linux distributions often fix security "
                                                     "problems without changing the version number, so the version alone cannot confirm these. Ask your host or check the package's change log.")
    if advisory.get("disputed"):
        reasons.append("disputed")
        caveat = (caveat + " " if caveat else "") + "This issue is disputed by the software's maker, so it may not apply."
    setup = None
    if verdict["status"] == "conditional":
        reasons.append("needs_other_component")
        setup = {"label": conditions.LABEL, "conditions": verdict["conditions"]}
        caveat = (caveat + " " if caveat else "") + conditions.conditions_text(verdict["conditions"])
    elif advisory.get("and_config") and verdict["status"] == "no_match":   # an older cached advisory without conditions
        reasons.append("needs_other_component")
        caveat = (caveat + " " if caveat else "") + "It only applies together with another component or setting, which we cannot see."
    if advisory.get("score") is None and not advisory.get("label"):
        reasons.append("unscored")
    if stale_at is not None:
        caveat = (caveat + " " if caveat else "") + f"The vulnerability database could not be reached, so this uses data from {stale_at.date().isoformat()}."
    distro_details = None
    if dv is not None and dv.status != "unknown":
        distro_details = dv.as_details()
        binary = distro.PACKAGES.get(item.key, dv.package)
        if dv.status in distro_match.CONFIRM_KINDS:
            # The distribution's own data settles it: the package IS affected. Backport doubt, an unverifiable NVD range and platform conditions no longer apply.
            reasons = [r for r in reasons if r not in ("distro", "range_not_verified", "needs_other_component")]
            ended = distro_match.ended_text(dv.release)
            caveat = " ".join(part for part in (dv.note, ended if dv.status == "unfixed" else "", "Update the package, or move to a supported release." if dv.status != "unfixed" else
                                                "Upgrade the operating system.") if part)
            setup = None
        elif dv.status == "fix_exists_version_unknown":
            caveat = ((caveat + " ") if caveat else "") + (f"Ubuntu fixed this in package version {dv.fixed_in}" + (" (only for Ubuntu Pro, ESM)" if dv.fixed_by_pro else "") +
                                                          f". Your server does not show its exact package version. On the server run `apt-cache policy {binary}`: "
                                                          f"version {dv.fixed_in} or newer means it is fixed.")
    confident = not any(r in reasons for r in ("distro", "distro_unknown", "proxy", "range_not_verified", "disputed", "needs_other_component", "unscored"))
    first_fixed = (matched or {}).get("end_excluding") or next((r.get("end_excluding") for r in advisory.get("ranges", []) if r.get("end_excluding")), None)
    ranged = versions.describe_range(**{k: (matched or {}).get(k) for k in ("start_including", "start_excluding", "end_including", "end_excluding")},
                                     exact=(matched or {}).get("exact")) if matched else None
    cve = advisory["id"]
    finding = Finding(
        kind="vulnerability", check_id=f"cve:{cve}", title=f"{item.display} {item.version} has a known vulnerability ({cve})",
        location=item.location, severity=severity, confidence="confirmed" if confident else "possible", port=item.port,
        you_have=f"{item.display} {item.version}",
        you_should_have=f"{item.display} {first_fixed} or later" if first_fixed else f"A supported, up-to-date version of {item.display}",
        cve_id=cve, cvss_score=score, cvss_vector=advisory.get("vector"), affected_range=ranged, first_fixed=first_fixed,
        why=advisory.get("description") or "A security problem is publicly known for this version.",
        how_to_fix=(f"Update {item.display} to version {first_fixed} or later." if first_fixed else f"Update {item.display} to the latest supported version.") +
                   " Then run the scan again.",
        evidence=f"Your server reports {item.display} {item.version}.", caveat=caveat, sources=[advisory["source"]],
        details={"reasons": reasons, "aliases": advisory.get("aliases", []), **({"data_date": stale_at.date().isoformat()} if stale_at else {}),
                 **({"setup": setup} if setup else {}), **({"distro": distro_details} if distro_details else {})})
    return finding, verdict["status"] if verdict["status"] in ("conditional", "applies") else "range"


def resolved_record(item: identify_items.Item, advisory: dict, dv) -> dict:
    """One line of "Resolved by Ubuntu": a CVE the distribution's data says is fixed in (or does not affect) the package this server reports."""
    if dv.status == "fixed":
        reason = f"Fixed according to the version your server reports ({dv.installed}): Ubuntu fixed it in {dv.fixed_in}."
    else:
        reason = dv.note
    severity, score = _severity(advisory)
    return {"cve": advisory["id"], "title": f"{item.display} {item.version} ({advisory['id']})", "severity": severity, "cvss_score": score, "status": dv.status, "installed": dv.installed,
            "fixed_in": dv.fixed_in, "release": dv.release, "package": dv.package, "source": dv.source, "reason": reason[:300], "pro_only": dv.fixed_by_pro}



# --- Unpatched CVEs of one product: one grouped finding, scored once ------------------------------------------------------------------------

GROUP_LIMIT = 100
UNCLASSIFIED_CRITICAL_CVSS = 9.0


def fold_into_group(item: identify_items.Item, finding: Finding, dv, decision) -> dict:
    """A CVE that Ubuntu's data says is NOT fixed on this server. It is counted once, in the grouped finding for the product, so the single CVE is
    no longer a scored finding: it stays in "Needs checking" (CISA-listed ones still come first), labelled with the part of the product it is about."""
    group_id = f"cve-group:{item.key}"
    details = finding.details
    details["grouped_into"] = group_id
    reasons = [r for r in details.get("reasons", []) if r != "distro"]
    if decision is not None and decision.component in ("client", "configured"):
        reasons.append("client_side" if decision.component == "client" else "needs_feature_configured")
        text = (f"It is about {decision.feature}, which is installed on the server but is not the service people reach from the internet. " if decision.component == "client"
                else f"It only applies if {decision.feature} is configured, which we cannot see from outside. ")
        details["setup"] = {"label": decision.label, "conditions": [], "text": text.strip()}
        finding.caveat = (text + "Counted once in the grouped finding for " + item.display + ". " + (finding.caveat or "")).strip()
    else:
        reasons.append("counted_in_group")
        details["setup"] = {"label": "Counted once in the grouped finding for " + item.display, "conditions": [], "text": "Not fixed on this server. Counted once in the grouped finding."}
        finding.caveat = ("Counted once in the grouped finding for " + item.display + ". " + (finding.caveat or "")).strip()
    details["reasons"] = reasons
    if decision is not None:
        details["component"] = decision.as_details()
    finding.confidence = "possible"      # not scored on its own: the group carries the score
    return {"cve": finding.cve_id, "severity": finding.severity, "cvss_score": finding.cvss_score, "status": dv.status, "fixed_in": dv.fixed_in, "pro_only": dv.fixed_by_pro,
            "component": decision.component if decision else None, "label": decision.label if decision else "", "feature": decision.feature if decision else "",
            "source": decision.source if decision else "", "reason": decision.reason if decision else "", "matched": decision.matched if decision else ""}


def label_component(item: identify_items.Item, finding: Finding, decision) -> None:
    """A CVE about a client tool, or about a feature that must be configured, is never confirmed from outside: "Needs checking", with the label."""
    text = (f"It is about {decision.feature}, which is installed on the server but is not the service people reach from the internet." if decision.component == "client"
            else f"It only applies if {decision.feature} is configured, which we cannot see from outside.")
    finding.confidence = "possible"
    finding.details["component"] = decision.as_details()
    finding.details["setup"] = {"label": decision.label, "conditions": [], "text": text}
    finding.details["reasons"] = list(finding.details.get("reasons", [])) + ["client_side" if decision.component == "client" else "needs_feature_configured"]
    finding.caveat = (text + " " + (finding.caveat or "")).strip()


def merge_ports(items: list) -> tuple[list, dict]:
    """The same software and version on several ports is ONE thing to fix: keep the lowest port's item and remember the others.
    Returns (items, {(key, version, family): [ports]})."""
    kept, ports = {}, {}
    for item in sorted(items, key=lambda i: (i.port is None, i.port or 0)):
        slot = (item.ecosystem, item.key, item.version, item.family, item.proxy)
        if slot not in kept:
            kept[slot] = item
        if item.port is not None:
            ports.setdefault(slot, []).append(item.port)
    order = {id(i): n for n, i in enumerate(items)}
    result = sorted(kept.values(), key=lambda i: order[id(i)])
    return result, {id(kept[slot]): sorted(set(found)) for slot, found in ports.items()}


def note_ports(finding: Finding, ports: list) -> None:
    if len(ports) < 2:
        return
    listed = ", ".join(str(p) for p in ports)
    finding.details["ports"] = ports
    finding.evidence = f"{(finding.evidence or '').rstrip()} It runs on ports {listed}; this is counted once.".strip()


def group_finding(item: identify_items.Item, entries: list[dict], listed: set, dv) -> Finding:
    """ONE confirmed finding per product with unpatched CVEs. High; Critical if any of them is about the service itself in its default setup, or is
    on the CISA KEV list. The individual CVEs are listed inside it with their labels."""
    n = len(entries)
    for entry in entries:
        entry["kev"] = entry["cve"] in listed
    reasons = [f"{e['cve']}: " + ("on the CISA list of actively exploited vulnerabilities" if e["kev"] else "affects the service itself in its default setup")
               for e in entries if e["kev"] or e["component"] == "server_default"]
    # a CVE nobody has classified yet might be the service itself in its default setup: a critical score is not left at High
    reasons += [f"{e['cve']}: includes a critical vulnerability not yet classified" for e in entries
                if e["component"] is None and not e["kev"] and isinstance(e["cvss_score"], (int, float)) and e["cvss_score"] >= UNCLASSIFIED_CRITICAL_CVSS]
    severity = "critical" if reasons else "high"
    by_part = {name: sum(1 for e in entries if e["component"] == name) for name in ("server_default", "configured", "client")}
    by_part["not_classified"] = sum(1 for e in entries if e["component"] is None)
    many = n != 1
    ended = distro_match.ended_text(dv.release) if dv is not None else ""
    return Finding(
        kind="vulnerability", check_id=f"cve-group:{item.key}", location=item.location, port=item.port, severity=severity, confidence="confirmed",
        title=f"{item.display} has {n} known vulnerabilit{'ies' if many else 'y'} that {'are' if many else 'is'} not fixed on this server – update {item.display} or upgrade the OS",
        you_have=f"{item.display} {item.version}" + (f" (package version {dv.installed})" if dv is not None and dv.installed else ""),
        you_should_have=f"A fixed version of {item.display}: update the package, subscribe to Ubuntu Pro, or move to a supported operating system release",
        why=(f"Ubuntu's own security data says the {item.display} package your server reports has {n} known vulnerabilit{'ies' if many else 'y'} without a fix for your release "
             f"(or with a fix only in Ubuntu Pro). {ended} Some of them affect client tools or only apply if a feature is configured; each one says so below. They are counted once, here.").strip(),
        how_to_fix=f"Update {item.display} (`apt-get update && apt-get upgrade`), or move to a supported Ubuntu release, or subscribe to Ubuntu Pro (ESM) if your release has ended. Then run the scan again.",
        evidence=f"Your server reports {item.display} {item.version}. Source: Ubuntu security data.",
        caveat="The list inside shows which of these are about client tools or need a feature switched on." if by_part["client"] or by_part["configured"] else None,
        sources=["snwebshield"],
        details={"group": {"count": n, "items": entries[:GROUP_LIMIT], "by_part": by_part, "critical_because": reasons, "release": getattr(dv, "release", None), "package": getattr(dv, "package", None)}})


def condition_record(item: identify_items.Item, advisory: dict) -> dict:
    """One line of the resolved list for a CVE whose NVD conditions clearly do not hold for this server (for example Alpine-only, and this is Ubuntu)."""
    verdict = conditions.assess(advisory, item.version, conditions.facts_for(item.family, item.context_text))
    words = [w for w in verdict.get("dropped_because", []) if isinstance(w, str)]
    reason = ("NVD says this applies only " + ("if " + " and ".join(words) if words else "in a setup") + ", which is not the case for this server.")
    severity, score = _severity(advisory)
    return {"cve": advisory["id"], "title": f"{item.display} {item.version} ({advisory['id']})", "severity": severity, "cvss_score": score, "status": "condition_not_met",
            "installed": None, "fixed_in": None, "release": None, "package": None, "source": "NVD conditions", "reason": reason[:300], "pro_only": False}


def not_applicable_record(item: identify_items.Item, advisory: dict, decision, dv) -> dict:
    """One line of the resolved list for a CVE that a reviewed rule says cannot apply to this server (for example Windows-only)."""
    severity, score = _severity(advisory)
    return {"cve": advisory["id"], "title": f"{item.display} {item.version} ({advisory['id']})", "severity": severity, "cvss_score": score, "status": "not_applicable",
            "installed": getattr(dv, "installed", None), "fixed_in": None, "release": getattr(dv, "release", None), "package": getattr(dv, "package", None),
            "source": f"{settings.brand_name} reviewed rule (cve_components.json)", "reason": decision.reason[:300], "pro_only": False}


def hidden_version_finding(item: identify_items.Item) -> Finding:
    severity, title, why, how, should = RULES["disclosure:version-hidden"]
    return Finding(kind="disclosure", check_id=f"disclosure:version-hidden:{item.key}", title=f"The version of {item.display} is hidden, so we cannot check it for known problems",
                   location=item.location, severity=severity, confidence="confirmed", port=item.port, you_have=f"{item.display} (version not disclosed)",
                   you_should_have=should, why=why, how_to_fix=how, evidence=f"{item.display} was identified but did not report a version.",
                   sources=["snwebshield"])


def more_not_shown_finding(item: identify_items.Item, count: int) -> Finding:
    """One Info line saying how many lower-scored issues were left out, so the cut-off is never silent."""
    return Finding(kind="vulnerability", check_id=f"cve-more:{item.key}", title=f"{count} more known issues for {item.display} {item.version} are not listed",
                   location=item.location, severity="info", confidence="confirmed", port=item.port, you_have=f"{item.display} {item.version}",
                   why=f"We list the {MAX_PER_ITEM} highest-scored issues for each piece of software. {count} lower-scored ones are not shown.",
                   how_to_fix=f"Updating {item.display} to a current supported version removes all of them.", sources=["nvd"], details={"not_shown": count})


# --- Look-ups ------------------------------------------------------------------------------------------------------------

def cpe_for(vendor: str, product: str, version: str, split_update: bool) -> str:
    update = "*"
    match = re.fullmatch(r"(\d+(?:\.\d+)*)([a-z]+\d*)", version) if split_update else None
    if match:
        version, update = match.group(1), match.group(2)
    return f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"


def _fetch_nvd(vendor, product, version, split_update, deadline):
    def fetch():
        data = vuln_sources.http_json("nvd", "GET", "/rest/json/cves/2.0",
                                      params={"cpeName": cpe_for(vendor, product, version, split_update), "resultsPerPage": 2000,
                                                                                                        "isVulnerable": ""}, deadline=deadline)   # only CVEs where this product is the VULNERABLE one, not merely what another product "runs on"
        return normalize_nvd(data, vendor, product)
    return fetch


def _fetch_osv(package, version, deadline):
    def fetch():
        data = vuln_sources.http_json("osv", "POST", "/v1/query", body={"package": {"name": package, "ecosystem": OSV_ECOSYSTEM}, "version": version},
                                      deadline=deadline)
        return normalize_osv(data)
    return fetch


class VulnerabilityEngine(engines.Engine):
    name = "vulnerabilities"
    label = "Checking software versions for known vulnerabilities"
    title = "Known vulnerabilities"

    async def run(self, ctx, state, guard) -> engines.EngineResult:
        sessions = _sessions(ctx)
        deadline = vuln_sources._monotonic() + settings.scan_identify_budget_seconds
        items, ports_of = merge_ports(identify_items.collect(ctx.domain, state.probes, state.technologies))
        found: list[Finding] = []
        failed, checked, stale = [], 0, 0
        software_checked: list[dict] = []
        dropped = relabelled = 0   # CVEs left out because their conditions do not hold / kept under "applies only in specific setups"
        components = {"client": 0, "configured": 0, "not_applicable": 0, "grouped_products": {}}
        resolved: list[dict] = []   # fixed (or not affecting) according to the distribution's data: listed under "Resolved by Ubuntu", not as findings
        distro_summary = {"items": 0, "data": "not_ubuntu", "confirmed": 0, "version_unknown": 0, "unknown": 0, "fallback_requests": 0, "fallback_failed": 0, "budget_exhausted": 0}
        for number, item in enumerate(items, 1):
            guard.check()
            if getattr(ctx, "progress", None) and item.version:
                ctx.progress("vulnerabilities", f"Checking {item.display} {item.version} for known vulnerabilities ({number} of {len(items)})…")
            if not item.version:
                if item.ecosystem == "cpe":
                    found.append(hidden_version_finding(item))
                continue
            lookups = []
            if item.ecosystem == "cpe":
                for vendor, product in item.entry["cpes"]:
                    lookups.append(("nvd", f"v{NVD_CACHE_VERSION}:{vendor}:{product}:{item.version}", _fetch_nvd(vendor, product, item.version, item.entry.get("split_update", False), deadline)))
            else:
                lookups.append(("osv", f"{OSV_ECOSYSTEM}:{item.entry['package']}:{item.version}", _fetch_osv(item.entry["package"], item.version, deadline)))
            advisories, stale_at, item_failed = {}, None, False
            for source, key, fetch in lookups:
                guard.check()
                result = await engines.run_blocking(vuln_cache.get, sessions, source, key, fetch, deadline=deadline)
                if result.state == "failed":
                    item_failed = True
                    failed.append({"item": f"{item.display} {item.version}", "source": source, "reason": result.reason})
                    continue
                if result.state == "stale":
                    stale_at = result.fetched_at
                    stale += 1
                    failed.append({"item": f"{item.display} {item.version}", "source": source, "reason": result.reason, "used_old_data": True})
                for advisory in result.advisories:
                    advisories.setdefault(advisory["id"], advisory)
            if not item_failed:
                checked += 1
                software_checked.append({"label": item.display, "version": item.version})
            ordered = sorted(advisories.values(), key=lambda a: -(a.get("score") or 0))
            kept = []
            unpatched: list[dict] = []
            resolution = None
            if item.family == "ubuntu" and ordered:
                listed_first = await engines.run_blocking(_listed_on_kev, sessions, [a["id"] for a in ordered])
                priority = [a["id"] for a in ordered if a["id"] in listed_first] + [a["id"] for a in ordered]
                resolution = await engines.run_blocking(distro_match.resolve_many, sessions, item, [a["id"] for a in ordered], _hints(), priority=priority,
                                                       deadline=distro_deadline())
                if resolution.detected is not None:
                    distro_summary["items"] += 1
                    distro_summary["data"] = resolution.data
                    distro_summary["fallback_requests"] += resolution.fallback_requests
                    distro_summary["fallback_failed"] += resolution.fallback_failed
                    distro_summary["budget_exhausted"] += resolution.budget_exhausted
            for advisory in ordered:
                dv = resolution.verdicts.get(advisory["id"]) if resolution is not None else None
                finding, outcome = advisory_outcome(item, advisory, stale_at=stale_at, dv=dv)
                if finding is None and outcome == "resolved":   # the distribution's own data: fixed in (or not affecting) the package this server reports
                    resolved.append(resolved_record(item, advisory, dv))
                    continue
                if finding is None:   # NVD's own conditions clearly do not hold for this server (for example: Alpine-only, and this is Ubuntu)
                    dropped += 1
                    resolved.append(condition_record(item, advisory))      # listed, with the reason: nothing is silently left out
                    continue
                decision = cve_components.classify(advisory["id"], advisory.get("description"), item.key)
                if decision is not None and decision.component == "not_applicable":   # only a reviewed per-CVE override can do this
                    resolved.append(not_applicable_record(item, advisory, decision, dv))
                    components["not_applicable"] += 1
                    continue
                relabelled += outcome == "conditional"
                if dv is not None and dv.status in distro_match.CONFIRM_KINDS and finding.confidence == "confirmed":
                    distro_summary["confirmed"] += 1
                    unpatched.append(fold_into_group(item, finding, dv, decision))
                    if decision is not None and decision.component in ("client", "configured"):
                        components[decision.component] += 1
                elif decision is not None and decision.component in ("client", "configured"):
                    label_component(item, finding, decision)
                    components[decision.component] += 1
                    if dv is not None and dv.status == "fix_exists_version_unknown":
                        distro_summary["version_unknown"] += 1
                elif dv is not None and dv.status == "fix_exists_version_unknown":
                    distro_summary["version_unknown"] += 1
                elif resolution is not None and resolution.detected is not None and (dv is None or dv.status == "unknown"):
                    distro_summary["unknown"] += 1
                kept.append(finding)
            # CISA-listed (actively exploited) matches are never cut by the per-software limit: they come first and always stay in the list.
            listed = await engines.run_blocking(_listed_on_kev, sessions, [f.cve_id for f in kept])
            kept = [f for f in kept if f.cve_id in listed] + [f for f in kept if f.cve_id not in listed]
            limit = max(MAX_PER_ITEM, len(listed))
            for finding in kept:
                note_ports(finding, ports_of.get(id(item), []))
            found += kept[:limit]
            if len(kept) > limit:
                found.append(more_not_shown_finding(item, len(kept) - limit))
            if unpatched:
                grouped = group_finding(item, unpatched, listed, resolution.detected if resolution is not None else None)
                note_ports(grouped, ports_of.get(id(item), []))
                found.append(grouped)
                components["grouped_products"][item.key] = len(unpatched)
            publish = getattr(state, "publish", None)
            if publish is not None:
                try:
                    publish(found)   # show what we have so far; the next (slow) look-up does not hold it back
                except Exception:
                    pass
        detail = {"items": len(items), "checked": checked, "failed": failed, "findings": len(found), "software_checked": software_checked,
                  "dropped_by_condition": dropped, "applies_only_in_specific_setups": relabelled,
                  "components": components, "distro": {**distro_summary, "resolved": len(resolved)}, "resolved_by_distro": resolved[:RESOLVED_LIMIT]}
        return engines.EngineResult("could_not_check" if failed else "ok", found, detail)


RESOLVED_LIMIT = 400
_HINTS = {}


def _hints() -> dict:
    if not _HINTS:
        from app.services import engine_eol
        _HINTS.update(engine_eol.load()[1])
    return _HINTS


def distro_deadline() -> float:
    """The look-ups of one scan to Ubuntu's website stop after this many seconds (the rest stay "needs checking")."""
    import time
    return time.monotonic() + 150.0


def _listed_on_kev(sessions, cve_ids) -> set:
    """Which of these CVEs are on the CISA KEV list (empty when the list is unavailable or anything goes wrong: this only ever ADDS findings to the list)."""
    try:
        from app.services import intel
        with sessions() as db:
            return intel.listed_cves(db, cve_ids)
    except Exception:
        return set()


def _sessions(ctx):
    if ctx.sessions is None:
        from app.db.session import SessionLocal
        return SessionLocal
    return ctx.sessions
