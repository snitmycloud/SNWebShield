"""Accuracy benchmark: compare what SNwebshield found on a test target with a saved "ground truth" file.

Ground truth comes from tools you run yourself (Nessus Essentials, OpenVAS) and export; `import_ground_truth.py` turns an export into
`data/ground_truth/<target>.json`. A hand-edited entry may be marked "absent" (the tool or the target is known NOT to have it) or "disputed"
(the tools disagree: counted in neither direction).

Per target the report has:
  detected    ground truth says present AND we reported it
  missed      ground truth says present and we did not report it           (false negatives)
  wrong       we reported it and ground truth says it is absent             (false positives)
  unconfirmed we reported it and ground truth says nothing about it         (needs a human decision; some are false positives)
  disputed    the tools disagree about it: left out of every count
Precision is given as a range (lower: unconfirmed counted as wrong; upper: unconfirmed not counted). Nothing here ever says a target is
"clean": a scan that did not finish is reported as "could not benchmark".
Everything read from files is untrusted data: sizes are limited and XML with a DOCTYPE or entities is refused.
"""
import csv
import io
import json
import re
from pathlib import Path
from xml.etree import ElementTree

MAX_FILE_BYTES = 50 * 1024 * 1024
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
STATUSES = ("present", "absent", "disputed")
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
COMPARABLE_MIN = "low"   # informational findings (technology lists, ...) are not compared unless asked


class BenchmarkError(Exception):
    """A file or scan that cannot be used. The message is safe to show."""


# ---- keys -----------------------------------------------------------------------------------------------------------------------------------

def _cves(value) -> list[str]:
    return sorted({m.upper() for m in CVE.findall(str(value or ""))})


def entry_keys(entry: dict) -> set[str]:
    """How an entry is matched: by each CVE id; with no CVE, by check id and port; with neither, by title and port."""
    cves = _cves(entry.get("cve")) or _cves(entry.get("cves"))
    if cves:
        return {f"cve:{c}" for c in cves}
    if entry.get("check_id"):
        return {f"check:{str(entry['check_id']).lower()}|{entry.get('port') or ''}"}
    title = re.sub(r"\s+", " ", str(entry.get("title") or "")).strip().lower()
    return {f"title:{title}|{entry.get('port') or ''}"} if title else set()


def finding_keys(finding: dict) -> set[str]:
    keys = {f"cve:{c}" for c in _cves(finding.get("cve_id"))}
    if finding.get("check_id"):
        keys.add(f"check:{str(finding['check_id']).lower()}|{finding.get('port') or ''}")
    title = re.sub(r"\s+", " ", str(finding.get("title") or "")).strip().lower()
    if title:
        keys.add(f"title:{title}|{finding.get('port') or ''}")
    return keys


# ---- ground truth file -----------------------------------------------------------------------------------------------------------------------

def load_truth(path: Path) -> dict:
    path = Path(path)
    if not path.is_file():
        raise BenchmarkError(f"Ground truth file not found: {path.name}")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise BenchmarkError("Ground truth file is too large.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise BenchmarkError("Ground truth file is not valid JSON.") from error
    return validate_truth(data)


def validate_truth(data) -> dict:
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list) or not isinstance(data.get("target"), str):
        raise BenchmarkError("Ground truth needs a 'target' and a list of 'entries'.")
    entries = []
    for raw in data["entries"]:
        if not isinstance(raw, dict):
            raise BenchmarkError("Every ground truth entry must be an object.")
        status = raw.get("status", "present")
        severity = str(raw.get("severity", "info")).lower()
        if status not in STATUSES or severity not in SEVERITY_RANK:
            raise BenchmarkError(f"Unknown status or severity in entry: {str(raw.get('title') or raw.get('cve'))[:60]}")
        entry = {"cve": raw.get("cve") or (",".join(raw["cves"]) if isinstance(raw.get("cves"), list) else None), "check_id": raw.get("check_id"),
                 "port": raw.get("port") if isinstance(raw.get("port"), int) else None, "title": str(raw.get("title") or "")[:300],
                 "severity": severity, "status": status, "source": str(raw.get("source") or data.get("source") or "")[:40], "note": str(raw.get("note") or "")[:300]}
        if not entry_keys(entry):
            raise BenchmarkError("An entry needs a CVE, a check_id or a title.")
        entries.append(entry)
    return {"target": data["target"].strip().lower(), "source": str(data.get("source") or "")[:40], "generated": str(data.get("generated") or "")[:40], "entries": entries}


# ---- the comparison --------------------------------------------------------------------------------------------------------------------------

def compare(truth: dict, findings: list[dict], *, include_info: bool = False, scan_complete: bool = True) -> dict:
    """`findings` are scan findings as dicts (check_id, title, port, severity, confidence, cve_id)."""
    if not scan_complete:
        return {"target": truth["target"], "status": "could_not_benchmark", "reason": "The scan did not finish, so nothing was compared."}
    floor = 0 if include_info else SEVERITY_RANK[COMPARABLE_MIN]
    ours = [f for f in findings if SEVERITY_RANK.get(f.get("severity"), 0) >= floor]
    used: set[int] = set()
    detected, missed, wrong, disputed = [], [], [], []
    present = [e for e in truth["entries"] if e["status"] == "present" and SEVERITY_RANK[e["severity"]] >= floor]
    for entry in truth["entries"]:
        keys = entry_keys(entry)
        hits = [i for i, f in enumerate(ours) if finding_keys(f) & keys]
        if entry["status"] == "disputed":
            disputed.append({"entry": entry, "found": bool(hits)})
            used.update(hits)
        elif entry["status"] == "absent":
            for i in hits:
                wrong.append({"entry": entry, "finding": _brief(ours[i])})
            used.update(hits)
    for entry in present:
        keys = entry_keys(entry)
        hits = [i for i, f in enumerate(ours) if finding_keys(f) & keys]
        used.update(hits)
        (detected if hits else missed).append({"entry": entry, "finding": _brief(ours[hits[0]]) if hits else None})
    unconfirmed = [_brief(f) for i, f in enumerate(ours) if i not in used]
    tp, fn, fp, un = len(detected), len(missed), len(wrong), len(unconfirmed)
    return {
        "target": truth["target"], "status": "compared", "truth_source": truth["source"], "truth_generated": truth["generated"],
        "counts": {"truth_present": len(present), "detected": tp, "missed": fn, "wrong": fp, "unconfirmed": un, "disputed": len(disputed), "reported": len(ours)},
        "recall": round(tp / (tp + fn), 3) if tp + fn else None,
        "precision_range": [round(tp / (tp + fp + un), 3) if tp + fp + un else None, round(tp / (tp + fp), 3) if tp + fp else None],
        "detected": detected, "missed": missed, "wrong": wrong, "unconfirmed": unconfirmed, "disputed": disputed,
        "by_severity": _by_severity(detected, missed),
    }


def _brief(f: dict) -> dict:
    return {k: f.get(k) for k in ("check_id", "title", "port", "severity", "confidence", "cve_id")}


def _by_severity(detected, missed) -> dict:
    out = {}
    for name, rows in (("detected", detected), ("missed", missed)):
        for row in rows:
            level = row["entry"]["severity"]
            out.setdefault(level, {"detected": 0, "missed": 0})[name] += 1
    return out


def summary_text(report: dict) -> str:
    if report["status"] != "compared":
        return f"{report['target']}: COULD NOT BENCHMARK. {report['reason']}"
    c, low, high = report["counts"], *report["precision_range"]
    pct = lambda v: "n/a" if v is None else f"{v * 100:.0f}%"
    lines = [f"{report['target']} (truth: {report['truth_source'] or 'unknown'} {report['truth_generated']})",
             f"  ground truth present {c['truth_present']}: detected {c['detected']}, MISSED {c['missed']} (recall {pct(report['recall'])})",
             f"  we reported {c['reported']}: wrong {c['wrong']}, unconfirmed {c['unconfirmed']} (precision {pct(low)} to {pct(high)}), disputed {c['disputed']} left out"]
    for label, rows in (("missed", report["missed"]), ("wrong", report["wrong"])):
        for row in rows[:15]:
            e = row["entry"]
            lines.append(f"    {label}: [{e['severity']}] {e['cve'] or e['check_id'] or e['title']}  port {e['port'] or '-'}")
    return "\n".join(lines)


# ---- ground truth import (Nessus, OpenVAS) ----------------------------------------------------------------------------------------------------

def _read_text(path: Path) -> str:
    path = Path(path)
    if not path.is_file():
        raise BenchmarkError(f"File not found: {path.name}")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise BenchmarkError("File is too large.")
    return path.read_bytes().decode("utf-8", errors="replace")


def _xml_root(text: str):
    head = text[:4096].upper()
    if "<!DOCTYPE" in head or "<!ENTITY" in text.upper():
        raise BenchmarkError("XML with a DOCTYPE or entities is refused for safety. Export a plain report.")
    try:
        return ElementTree.fromstring(text)
    except ElementTree.ParseError as error:
        raise BenchmarkError("The file is not valid XML.") from error


def _port(value) -> int | None:
    found = re.match(r"\s*(\d{1,5})", str(value or ""))
    number = int(found.group(1)) if found else 0
    return number if 0 < number < 65536 else None


NESSUS_SEVERITY = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}


def _from_nessus_xml(text: str, source: str) -> list[dict]:
    out = []
    for item in _xml_root(text).iter("ReportItem"):
        severity = NESSUS_SEVERITY.get(item.get("severity", "0"), "info")
        cves = [c.text for c in item.findall("cve") if c.text]
        out.append({"cve": ",".join(cves) or None, "check_id": None, "port": _port(item.get("port")), "title": item.get("pluginName", ""), "severity": severity,
                    "status": "present", "source": source, "note": f"plugin {item.get('pluginID', '')}"})
    return out


def _from_openvas_xml(text: str, source: str) -> list[dict]:
    out = []
    for result in _xml_root(text).iter("result"):
        nvt = result.find("nvt")
        if nvt is None:
            continue
        try:
            score = float(result.findtext("severity") or nvt.findtext("cvss_base") or 0)
        except ValueError:
            score = 0.0
        severity = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"
        refs = " ".join(r.get("id", "") for r in nvt.iter("ref") if r.get("type", "").lower() == "cve") + " " + (nvt.findtext("cve") or "")
        out.append({"cve": ",".join(_cves(refs)) or None, "check_id": None, "port": _port(result.findtext("port")), "title": (nvt.findtext("name") or "")[:300],
                    "severity": severity, "status": "present", "source": source, "note": f"oid {nvt.get('oid', '')}"})
    return out


def _from_csv(text: str, source: str) -> list[dict]:
    rows = list(csv.DictReader(io.StringIO(text)))
    out = []
    for row in rows:
        low = {str(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        title = low.get("name") or low.get("nvt name") or ""
        cves = _cves(low.get("cve") or low.get("cves"))
        raw_severity = (low.get("risk") or low.get("severity") or "").lower()
        if raw_severity in SEVERITY_RANK:
            severity = raw_severity
        elif raw_severity == "none":
            severity = "info"
        else:
            try:
                score = float(raw_severity)
                severity = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"
            except ValueError:
                severity = "info"
        if title or cves:
            out.append({"cve": ",".join(cves) or None, "check_id": None, "port": _port(low.get("port")), "title": title[:300], "severity": severity,
                        "status": "present", "source": source, "note": ""})
    return out


def import_export(path: Path, kind: str | None = None) -> list[dict]:
    """Entries from a .nessus (XML), an OpenVAS XML report, or a Nessus/OpenVAS CSV export."""
    path = Path(path)
    text = _read_text(path)
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return _from_csv(text, kind or "csv")
    if "<NessusClientData" in text[:2000]:
        return _from_nessus_xml(text, kind or "nessus")
    if suffix in (".xml", ".nessus"):
        return _from_openvas_xml(text, kind or "openvas") if "<result" in text else _from_nessus_xml(text, kind or "nessus")
    raise BenchmarkError("Unknown file type. Use .nessus, .xml or .csv.")


def merge_entries(entries: list[dict]) -> list[dict]:
    """The same finding from two tools becomes one entry (sources joined). A finding only one tool reports stays 'present'."""
    merged: dict[frozenset, dict] = {}
    for entry in entries:
        key = frozenset(entry_keys(entry))
        if not key:
            continue
        found = next((k for k in merged if k & key), None)
        if found is None:
            merged[key] = dict(entry)
            continue
        base = merged.pop(found)
        sources = sorted(set(filter(None, f"{base['source']}+{entry['source']}".split("+"))))
        base["source"] = "+".join(sources)
        if SEVERITY_RANK[entry["severity"]] > SEVERITY_RANK[base["severity"]]:
            base["severity"] = entry["severity"]
        merged[found | key] = base
    return list(merged.values())


def write_truth(path: Path, target: str, entries: list[dict], source: str, generated: str) -> dict:
    data = validate_truth({"target": target, "source": source, "generated": generated, "entries": merge_entries(entries)})
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data
