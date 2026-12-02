"""Independent check of the CVE findings in a scan, straight from NVD.

For every CVE id a scan reported we ask NVD for that exact id (not by product, as the scan does) and check, with a version comparison written
separately from the scan engine's:
  * the id exists and is not rejected;
  * NVD lists the detected product (vendor:product) as affected, and the detected version is inside a listed range or equals a listed version;
  * the score we showed equals NVD's primary CVSS score.
Verdicts: ok | not_found | rejected | no_product_config | range_excludes | analysis_pending (NVD has no configuration yet: cannot verify) | error.
"ok" can still carry hints ("needs_other_component", "platform_hint": the text names a platform or setting that may not apply).
Everything NVD returns is untrusted data; only fields are read. The only thing sent to NVD is a CVE id.
"""
import re

from app.services import conditions

PRODUCTS = {"apache": ("apache", "http_server"), "openssh": ("openbsd", "openssh")}
PLATFORM_HINTS = ("musl", "windows", "macos", "os x", "alpine", "freebsd", "solaris", "android", "ios ", "only when", "when configured", "if configured",
                  "non-default", "non default", "only if", "requires ")
VERSION = re.compile(r"(\d+(?:\.\d+)*)(?:[-_. ]?p(\d+))?", re.I)


def parse_version(text):
    """"6.6.1p1" -> ((6, 6, 1), 1); "2.4.7" -> ((2, 4, 7), 0). None when it is not a plain version."""
    match = VERSION.fullmatch(str(text or "").strip())
    if not match:
        return None
    return tuple(int(n) for n in match.group(1).split(".")), int(match.group(2) or 0)


def _cmp(a, b) -> int:
    (na, pa), (nb, pb) = a, b
    length = max(len(na), len(nb))
    na, nb = na + (0,) * (length - len(na)), nb + (0,) * (length - len(nb))
    return (na > nb) - (na < nb) or (pa > pb) - (pa < pb)


def match_includes(match: dict, version) -> bool | None:
    """Does one NVD cpeMatch entry include `version` (parsed)? None when the entry cannot be compared."""
    parts = str(match.get("criteria", "")).split(":")
    if len(parts) < 7:
        return None
    cpe_version, update = parts[5], parts[6]
    bounds = [(match.get("versionStartIncluding"), ">="), (match.get("versionStartExcluding"), ">"),
              (match.get("versionEndIncluding"), "<="), (match.get("versionEndExcluding"), "<")]
    if cpe_version in ("*", "-"):
        if not any(value for value, _ in bounds):
            return True   # every version of the product
        result = True
        for value, op in bounds:
            if not value:
                continue
            bound = parse_version(value)
            if bound is None:
                return None
            c = _cmp(version, bound)
            result &= {">=": c >= 0, ">": c > 0, "<=": c <= 0, "<": c < 0}[op]
        return result
    exact = parse_version(cpe_version + (update if update not in ("*", "-") else ""))
    if exact is None:
        return None
    return _cmp(version, exact) == 0


def evaluate(record: dict | None, cve_id: str, family: str, detected: str, shown_score, facts: "conditions.Facts | None" = None, product: tuple | None = None) -> dict:
    """`product` = (vendor, product) overrides the built-in family table (the audit command passes what the scan identified)."""
    """`record` is the NVD `vulnerabilities[0]` wrapper, or None when NVD returned nothing for the id."""
    out = {"cve": cve_id, "family": family, "version": detected, "verdict": "error", "hints": [], "nvd_score": None, "shown_score": shown_score}
    if record is None:
        out["verdict"] = "not_found"
        return out
    cve = record.get("cve") or {}
    text = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    out["description"] = text[:300]
    out["nvd_status"] = cve.get("vulnStatus")
    if str(cve.get("vulnStatus", "")).lower() == "rejected" or text.startswith("** REJECT **"):
        out["verdict"] = "rejected"
        return out
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        rows = sorted(metrics.get(key) or [], key=lambda m: m.get("type") != "Primary")
        if rows:
            out["nvd_score"] = (rows[0].get("cvssData") or {}).get("baseScore")
            break
    if shown_score is not None and out["nvd_score"] is not None and abs(float(shown_score) - float(out["nvd_score"])) > 0.05:
        out["hints"].append("score_differs")
    lowered = text.lower()
    out["hints"] += [f"text mentions '{h.strip()}'" for h in PLATFORM_HINTS if h in lowered][:4]
    vendor, product = product or PRODUCTS[family]
    version = parse_version(detected)
    if version is None:
        out["verdict"] = "error"
        out["error"] = "detected version is not a plain version"
        return out
    configs = cve.get("configurations") or []
    if not configs:
        out["verdict"] = "analysis_pending"
        return out
    mine, and_config = [], False
    for config in configs:
        nodes = config.get("nodes") or []
        and_config = and_config or (config.get("operator") == "AND" and len(nodes) > 1)
        for node in nodes:
            for match in node.get("cpeMatch") or []:
                parts = str(match.get("criteria", "")).split(":")
                if len(parts) >= 7 and parts[3] == vendor and parts[4] == product and match.get("vulnerable"):
                    mine.append(match)
    if and_config:
        out["hints"].append("needs_other_component")
    if not mine:
        out["verdict"] = "no_product_config"
        return out
    results = [match_includes(m, version) for m in mine]
    out["ranges"] = [{k: m.get(k) for k in ("criteria", "versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")} for m in mine][:6]
    out["verdict"] = "ok" if any(r is True for r in results) else "range_excludes" if all(r is False for r in results) else "error"
    if out["verdict"] == "ok":   # NVD's own conditions ("running on" / "with") against what the scan could tell about the server
        verdict = conditions.assess({"configs": conditions.configs_from_nvd(configs, vendor, product)}, detected, facts or conditions.Facts())
        out["condition"] = verdict["status"]
        out["conditions"] = verdict["conditions"]
        out["dropped_because"] = verdict["dropped_because"]
    return out


def summarize(rows: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
    hinted = sum(1 for r in rows if r["verdict"] == "ok" and r["hints"])
    dropped = sum(1 for r in rows if r.get("condition") == "dropped")
    relabelled = sum(1 for r in rows if r.get("condition") == "conditional")
    return {"checked": len(rows), "by_verdict": counts, "ok_with_hints": hinted,
            "wrong": sum(counts.get(v, 0) for v in ("not_found", "rejected", "no_product_config", "range_excludes")),
            "could_not_verify": sum(counts.get(v, 0) for v in ("analysis_pending", "error")),
            "dropped_by_condition": dropped, "relabelled_specific_setups": relabelled}


def outcome(row: dict) -> str:
    """One word per audited CVE: valid | conditional | dropped_by_condition | wrong_product | wrong_version | wrong_id | unverified."""
    verdict = row.get("verdict")
    if verdict == "ok":
        return {"dropped": "dropped_by_condition", "conditional": "conditional"}.get(row.get("condition"), "valid")
    return {"no_product_config": "wrong_product", "range_excludes": "wrong_version", "not_found": "wrong_id", "rejected": "wrong_id"}.get(verdict, "unverified")


def final_counts(rows: list[dict]) -> dict:
    """The release check: how the candidates split, and where the scan engine and this independent audit disagree.
    `engine_shows_but_wrong` and `engine_hides_but_valid` must both be 0."""
    counts = {k: 0 for k in ("valid", "conditional", "dropped_by_condition", "wrong_product", "wrong_version", "wrong_id", "unverified")}
    shows_wrong, hides_valid, score_differs = [], [], []
    for row in rows:
        kind = outcome(row)
        counts[kind] += 1
        engine_shows = bool(row.get("engine_shows"))
        if engine_shows and kind in ("wrong_product", "wrong_version", "wrong_id", "dropped_by_condition"):
            shows_wrong.append(row["cve"])
        from app.services import distro_match
        if not engine_shows and kind in ("valid", "conditional") and row.get("distro_engine") not in distro_match.FIXED_KINDS:   # resolved by Ubuntu's data is not "hidden"
            hides_valid.append(row["cve"])
        if "score_differs" in row.get("hints", []):
            score_differs.append(row["cve"])
    result = {"checked": len(rows), **counts, "engine_shows_but_wrong": sorted(shows_wrong), "engine_hides_but_valid": sorted(hides_valid), "score_differs": sorted(score_differs)}
    if any(r.get("distro_engine") is not None for r in rows):
        result["distro"] = distro_counts(rows)
    return result


# ---- distro verdicts against Ubuntu's own per-CVE tracker ----------------------------------------------------------------------------------------

def compare_distro(engine: str, tracker: str) -> str:
    """How the scanner's distro verdict (from the bulk data and the budgeted fallback) compares with the verdict taken from Ubuntu's per-CVE record.
    hard_disagreement is the only failure: the scanner hid something the tracker says is vulnerable, or confirmed something the tracker says is fixed."""
    from app.services import distro_match as dm
    fixed, confirm = dm.FIXED_KINDS, dm.CONFIRM_KINDS
    if tracker == "unreachable":
        return "tracker_unreachable"      # not compared: never counted as agreement
    if (engine in fixed and tracker in confirm) or (engine in confirm and tracker in fixed):
        return "hard_disagreement"
    if engine == tracker:
        return "agree"
    if engine in fixed and tracker not in fixed + confirm:
        return "engine_resolved_tracker_cannot_say"
    if engine not in fixed + confirm and tracker in fixed + confirm:
        return "scanner_left_unresolved"      # a gap in coverage, not a wrong answer
    return "agree"                             # both settled in the same direction or both unsettled


def distro_counts(rows: list[dict]) -> dict:
    out = {"audited": 0, "resolved": 0, "confirmed": 0, "version_unknown": 0, "unknown": 0, "hard_disagreements": [], "engine_resolved_tracker_cannot_say": [], "scanner_left_unresolved": [], "tracker_unreachable": []}
    from app.services import distro_match as dm
    for row in rows:
        verdict = row.get("distro_engine")
        if verdict is None:
            continue
        out["audited"] += 1
        if verdict in dm.FIXED_KINDS:
            out["resolved"] += 1
        elif verdict in dm.CONFIRM_KINDS:
            out["confirmed"] += 1
        elif verdict == "fix_exists_version_unknown":
            out["version_unknown"] += 1
        else:
            out["unknown"] += 1
        key = {"hard_disagreement": "hard_disagreements", "engine_resolved_tracker_cannot_say": "engine_resolved_tracker_cannot_say", "scanner_left_unresolved": "scanner_left_unresolved", "tracker_unreachable": "tracker_unreachable"}.get(row.get("distro_agree"))
        if key:
            out[key].append(row["cve"])
    for key in ("hard_disagreements", "engine_resolved_tracker_cannot_say", "scanner_left_unresolved", "tracker_unreachable"):
        out[key] = sorted(out[key])
    return out

