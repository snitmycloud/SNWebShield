"""Match what wp_detect found against the Wordfence vulnerability records, and turn it into findings.

Rules (the same as everywhere):
  * A vulnerability is CONFIRMED only when the version comes from the software's own file (readme.txt, style.css, the generator tag, the feed, readme.html), it is
    not contradicted by another source, it lies inside a published affected range, and the record carries a score or rating.
  * A number taken only from a file address (?ver=), versions that disagree, a range we cannot read, or a record with no score: "Needs checking", with a plain label.
  * An unknown version with published vulnerabilities for some versions: "Needs checking" (we cannot say it is safe, and cannot say it is affected).
  * One finding per plugin / theme / core, scored ONCE; the vulnerabilities are listed inside it. Severity: the highest of them; Critical if any is on the CISA KEV list.
  * "Update X to version Y or later": Y is the smallest version that fixes ALL the affected records. If one has no fix, the text says so and suggests removing or replacing it.
  * Informational records (not an exploitable vulnerability) are never matched or scored.
"""
from dataclasses import dataclass, field

from app.services import cvss, wp_detect, wpversion
from app.services.finding import Finding

RECORD_LIMIT = 30
OLD_PATCHED_CAP = 10      # parser version 1 cut patched-version lists here: a list of exactly this length may be incomplete
OLD_RANGE_CAP = 50        # and ranges here
KIND_WORDS = {"plugin": "plugin", "theme": "theme", "core": "core"}
SOURCE_WORDS = {"readme_txt": "its readme.txt", "style_css": "its style.css", "generator": "the site's generator tag", "feed": "the site's feed", "readme_html": "readme.html",
                "asset_ver": "a number in a file address"}
LABEL_ADDRESS = "Version taken from a file address"
LABEL_CONFLICT = "Versions disagree"
LABEL_UNKNOWN = "Version not visible"
LABEL_RANGE = "Affected versions not clear"
LABEL_UNSCORED = "No score published"


@dataclass
class Assessment:
    component: wp_detect.Component
    status: str                        # affected | unknown_version | not_affected | no_records
    records: list = field(default_factory=list)      # the records that apply (or may apply)
    confident: bool = False
    labels: list = field(default_factory=list)
    fixed_in: str | None = None
    unpatched: bool = False
    fix_incomplete: bool = False      # the patched-version list may be cut: say "update to the latest", never "no fix"
    informational: int = 0


def _severity(row: dict) -> str:
    return cvss.severity_from_score(row.get("cvss_score")) or cvss.severity_from_label(row.get("cvss_rating")) or "medium"


def _fix_for(row: dict, version: str) -> str | None:
    """The nearest patched version above the installed one for this record, or None when there is none."""
    higher = []
    for patched in row.get("patched_versions") or []:
        try:
            if wpversion.compare(patched, version) > 0:
                higher.append(patched)
        except ValueError:
            continue
    if not higher:
        return None
    best = higher[0]
    for item in higher[1:]:
        if wpversion.compare(item, best) < 0:
            best = item
    return best


def assess(component: wp_detect.Component, rows: list[dict]) -> Assessment:
    """`rows`: this plugin's, theme's or core's records as dicts (see wordfence_data.as_dict)."""
    real = [r for r in rows if not r.get("informational")]
    info = len(rows) - len(real)
    if not real:
        return Assessment(component, "no_records", informational=info)
    version = component.version
    if not version:
        return Assessment(component, "unknown_version", records=real, labels=[LABEL_UNKNOWN], informational=info)
    hit, unreadable = [], False
    for row in real:
        inside = wpversion.in_range(version, row["affected"])
        if inside is False and len(row["affected"]) == OLD_RANGE_CAP:
            inside = None      # a list of exactly the old cap may have lost ranges: "not clear", never "not affected"
        if inside is True:
            hit.append(row)
        elif inside is None:
            unreadable = True
            hit.append(row)
    if not hit:
        return Assessment(component, "not_affected", records=[], informational=info)
    labels = []
    if component.source not in wp_detect.FILE_SOURCES:
        labels.append(LABEL_ADDRESS)
    if component.conflict:
        labels.append(LABEL_CONFLICT)
    if unreadable:
        labels.append(LABEL_RANGE)
    if not any(r.get("cvss_score") is not None or r.get("cvss_rating") for r in hit):
        labels.append(LABEL_UNSCORED)
    fixes, unpatched, incomplete = [], False, False
    for row in hit:
        fix = _fix_for(row, version)
        if fix is not None:
            fixes.append(fix)
        elif len(row.get("patched_versions") or []) == OLD_PATCHED_CAP:
            incomplete = True
        else:
            unpatched = True
    fixed = None
    if fixes and not unpatched and not incomplete:
        fixed = fixes[0]
        for item in fixes[1:]:
            if wpversion.compare(item, fixed) > 0:
                fixed = item
    return Assessment(component, "affected", records=hit, confident=not labels, labels=labels, fixed_in=fixed, unpatched=unpatched, fix_incomplete=incomplete and not unpatched, informational=info)


def attribution(rows: list[dict]) -> dict:
    """The notices the licence asks us to show: the first non-empty Defiant and MITRE entry among the records, plus the terms link."""
    out = {}
    for who in ("defiant", "mitre"):
        for row in rows:
            entry = (row.get("attribution") or {}).get(who)
            if entry and (entry.get("notice") or entry.get("license")):
                out[who] = entry
                break
    return out


def _label_text(label: str, component: wp_detect.Component) -> str:
    return {LABEL_ADDRESS: "We could only see a version number in a file address on your pages, which can differ from the installed version.",
            LABEL_CONFLICT: f"The sources disagree about the version ({component.conflict}).",
            LABEL_UNKNOWN: "Your site does not show this version, so we cannot say whether it is affected.",
            LABEL_RANGE: "We could not read all of the published version ranges.",
            LABEL_UNSCORED: "The published records give no score yet."}.get(label, "")


def build_finding(assessment: Assessment, location: str, port: int | None, listed: set) -> Finding | None:
    """The finding for one component, or None when there is nothing to report (no records, or the version is outside every range)."""
    comp, status = assessment.component, assessment.status
    if status in ("no_records", "not_affected"):
        return None
    name = comp.name or comp.slug
    word = KIND_WORDS[comp.kind]
    what = "WordPress core" if comp.kind == "core" else f"WordPress {word} {name}"
    records = []
    for row in assessment.records[:RECORD_LIMIT]:
        records.append({"id": row["record_id"], "title": row["title"], "cve": row.get("cve_id"), "cvss_score": row.get("cvss_score"), "cvss_rating": row.get("cvss_rating"),
                        "severity": _severity(row), "fixed_in": _fix_for(row, comp.version) if comp.version else None, "patched_versions": row.get("patched_versions") or [],
                        "record_url": row["record_url"], "kev": bool(row.get("cve_id") and row["cve_id"] in listed), "published": row.get("published")})
    order = ["critical", "high", "medium", "low"]
    severity = min((r["severity"] for r in records), key=lambda s: order.index(s) if s in order else 9, default="medium")
    if any(r["kev"] for r in records):
        severity = "critical"
    scores = [r["cvss_score"] for r in records if r["cvss_score"] is not None]
    n = len(assessment.records)
    plural = "ies" if n != 1 else "y"
    details = {"wp": {"component": comp.as_dict(), "count": n, "records": records, "labels": assessment.labels, "fixed_in": assessment.fixed_in, "unpatched": assessment.unpatched,
                      "attribution": attribution(assessment.records), "terms_url": "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/"}}
    if status == "unknown_version":
        worst = severity      # the worst any of these records could be (Critical if one is on the CISA list): shown as a label, the finding itself stays Medium and unscored
        label = f"Version unknown – includes up to {worst.capitalize()} vulnerabilities"
        why_it_matters = (f"{_label_text(LABEL_UNKNOWN, comp)} The worst published problem for some versions of this {word} is {worst.capitalize()}."
                          + (" At least one of them is on CISA's list of actively exploited vulnerabilities." if any(r["kev"] for r in records) else ""))
        details["wp"]["worst_severity"] = worst
        severity = "medium"
        return Finding(
            kind="vulnerability", check_id=f"wp-{word}:{comp.slug}", title=f"{what} is installed, but we could not read its version (it has known vulnerabilities in some versions)",
            location=location, port=port, severity=severity, confidence="possible", you_have=f"{name} (version not visible)",
            you_should_have=f"The latest version of {name}", cvss_score=max(scores) if scores else None,
            why=f"{n} published vulnerabilit{plural} affect some versions of this {word}. Your site does not show which version is installed, so we cannot say whether yours is affected.",
            how_to_fix=(f"In WordPress open Plugins (or Appearance > Themes), check the installed version of {name} and update it to the latest version. Then run the scan again."
                        if comp.kind != "core" else "Update WordPress to the latest version (Dashboard > Updates). Then run the scan again."),
            evidence=f"Your site loads {name}, but no version could be read from it.", caveat=why_it_matters, sources=["wordfence"],
            details={**details, "setup": {"label": label, "conditions": [], "text": why_it_matters}, "reasons": ["version_unknown"]})
    target = what.replace("WordPress ", "") if comp.kind == "core" else name
    if assessment.fixed_in:
        fix_text, how = f"update to version {assessment.fixed_in} or later", f"Update {target} to version {assessment.fixed_in} or later"
    elif assessment.fix_incomplete:      # the stored list of fixed versions may be incomplete: no claim about a fix either way
        fix_text, how = "update to the latest version", f"Update {target} to the latest version"
    else:
        fix_text, how = "no fixed version has been published yet", f"No fixed version of {name} has been published for {'all of' if n > 1 else 'this'} these problems. Remove it, or replace it with a maintained alternative"
    how += (". In WordPress: Dashboard > Updates, or Plugins > Installed Plugins > Update now. Then run the scan again." if comp.kind != "theme"
            else ". In WordPress: Appearance > Themes > Update now. Then run the scan again.")
    caveats = " ".join(_label_text(label, comp) for label in assessment.labels)
    setup = {"label": assessment.labels[0], "conditions": [], "text": caveats} if assessment.labels else None
    return Finding(
        kind="vulnerability", check_id=f"wp-{word}:{comp.slug}", location=location, port=port, severity=severity, confidence="confirmed" if assessment.confident else "possible",
        title=f"{what} {comp.version} has {n} known vulnerabilit{plural} – {fix_text}",
        you_have=f"{name} {comp.version}", you_should_have=(f"{name} {assessment.fixed_in} or later" if assessment.fixed_in else f"The latest version of {name}" if assessment.fix_incomplete else f"A maintained alternative to {name}"),
        cvss_score=max(scores) if scores else None, first_fixed=assessment.fixed_in,
        why=("; ".join(r["title"] for r in records[:3]) + (f"; and {n - 3} more" if n > 3 else "") + ". These problems are published, so attackers know about them."),
        how_to_fix=how, evidence=f"Your site loads {name} {comp.version} (version read from {SOURCE_WORDS.get(comp.source, 'the site')}).",
        caveat=caveats or None, sources=["wordfence"],
        details={**details, **({"setup": setup} if setup else {}), "reasons": [l.lower().replace(" ", "_") for l in assessment.labels]})


def inventory_finding(site: wp_detect.SiteScan, assessments: list[Assessment], location: str, port: int | None) -> Finding:
    """One Info line listing what we found and how each part was checked, so nothing we looked at is silent."""
    status_words = {"affected": "known vulnerabilities", "unknown_version": "version not visible, vulnerabilities exist for some versions", "not_affected": "no published vulnerability affects this version",
                    "no_records": "no published vulnerabilities"}
    items = [{"kind": a.component.kind, "slug": a.component.slug, "name": a.component.name, "version": a.component.version, "source": a.component.source,
              "status": a.status, "status_text": status_words.get(a.status, ""), "conflict": a.component.conflict} for a in assessments]
    plugins = sum(1 for a in assessments if a.component.kind == "plugin")
    themes = sum(1 for a in assessments if a.component.kind == "theme")
    core = site.core.version if site.core and site.core.version else None
    return Finding(
        kind="disclosure", check_id="wp-inventory", location=location, port=port, severity="info", confidence="confirmed",
        title=f"WordPress found: {'version ' + core if core else 'version not visible'}, {plugins} plugin{'s' if plugins != 1 else ''}, {themes} theme{'s' if themes != 1 else ''}",
        you_have="WordPress with the plugins and themes listed below",
        why="Plugins and themes are the most common way WordPress sites are attacked, and your site shows which ones it uses to anyone who looks.",
        how_to_fix="Keep WordPress, plugins and themes up to date and remove the ones you do not use. Hiding the list does not make an old plugin safe.",
        evidence=f"We read {site.requests} public files on your site ({site.failed} did not answer).", sources=["snwebshield"],
        details={"wp_inventory": {"items": items, "requests": site.requests, "failed": site.failed, "capped": site.capped, "notes": site.notes}})
