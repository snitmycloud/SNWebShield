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
        # Hand-written files may have comment lines that start with // (the template does). Nothing else is stripped.
        text = "\n".join(line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("//"))
        data = json.loads(text)
    except (ValueError, UnicodeDecodeError) as error:
        raise BenchmarkError("Ground truth file is not valid JSON (comment lines must start with //).") from error
    return validate_truth(data)


def validate_truth(data) -> dict:
    if (not isinstance(data, dict) or not isinstance(data.get("target"), str) or not isinstance(data.get("entries", []), list)
            or not isinstance(data.get("ports", []), list)):
        raise BenchmarkError("Ground truth needs a 'target' and lists of 'entries' and/or 'ports'.")
    entries = []
    for raw in data.get("entries", []):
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
    ports = []
    for raw in data.get("ports", []):
        port = raw.get("port") if isinstance(raw, dict) else None
        if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
            raise BenchmarkError("Every ports entry needs a port number from 1 to 65535.")
        ports.append({"port": port, "protocol": str(raw.get("protocol") or "tcp")[:4], "state": str(raw.get("state") or "open")[:15],
                      "service": str(raw.get("service") or "")[:60], "product": str(raw.get("product") or "")[:120], "version": str(raw.get("version") or "")[:120]})
    return {"target": data["target"].strip().lower(), "source": str(data.get("source") or "")[:40], "generated": str(data.get("generated") or "")[:40],
            "scanned_ports": str(data.get("scanned_ports") or "")[:4000], "entries": entries, "ports": ports}


# ---- the comparison --------------------------------------------------------------------------------------------------------------------------

def compare(truth: dict, findings: list[dict], *, include_info: bool = False, scan_complete: bool = True, ports: list[dict] | None = None) -> dict:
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
    result = {
        "target": truth["target"], "status": "compared", "truth_source": truth["source"], "truth_generated": truth["generated"],
        "counts": {"truth_present": len(present), "detected": tp, "missed": fn, "wrong": fp, "unconfirmed": un, "disputed": len(disputed), "reported": len(ours)},
        "recall": round(tp / (tp + fn), 3) if tp + fn else None,
        "precision_range": [round(tp / (tp + fp + un), 3) if tp + fp + un else None, round(tp / (tp + fp), 3) if tp + fp else None],
        "detected": detected, "missed": missed, "wrong": wrong, "unconfirmed": unconfirmed, "disputed": disputed,
        "by_severity": _by_severity(detected, missed),
    }
    if truth.get("ports"):
        result["ports"] = compare_ports(truth, ports or [])
    return result


def _in_ranges(port: int, spec: str) -> bool:
    """Was this port inside what the ground truth tool scanned? `spec` is Nmap's "1-1024,3306,8080" form. Empty means unknown: treat as inside."""
    if not spec:
        return True
    for part in spec.split(","):
        low, _, high = part.strip().partition("-")
        if low.isdigit() and int(low) <= port <= int(high if high.isdigit() else low):
            return True
    return False


def _first_token(value) -> str:
    parts = re.sub(r"\s+", " ", str(value or "")).strip().lower().split(" ")
    return parts[0] if parts and parts[0] else ""


def version_verdict(truth_version: str, our_version) -> str:
    """match | mismatch | not_disclosed (we reported no version) | no_truth (the ground truth has none)."""
    want, have = _first_token(truth_version), _first_token(our_version)
    if not want:
        return "no_truth"
    if not have:
        return "not_disclosed"
    return "match" if want == have or want in have or have in want else "mismatch"


def compare_ports(truth: dict, ours: list[dict]) -> dict:
    """Open TCP ports and their versions. detected / missed / extra (we say open, the truth tool did not list it) / outside (we found it
    where the truth tool did not scan). Versions of the detected ports: match / mismatch / not_disclosed / no_truth."""
    ours_by_port = {int(p["port"]): p for p in ours if p.get("state", "open") == "open"}
    detected, missed, versions = [], [], {"match": 0, "mismatch": 0, "not_disclosed": 0, "no_truth": 0}
    wanted = {p["port"]: p for p in truth["ports"] if p["state"] == "open" and p["protocol"] == "tcp"}
    for number, want in sorted(wanted.items()):
        mine = ours_by_port.get(number)
        if mine is None:
            missed.append({"port": number, "service": want["service"], "product": want["product"], "version": want["version"]})
            continue
        verdict = version_verdict(want["version"], mine.get("version"))
        versions[verdict] += 1
        detected.append({"port": number, "truth": {"product": want["product"], "version": want["version"]},
                         "ours": {"product": mine.get("product"), "version": mine.get("version")}, "version_verdict": verdict})
    extra, outside = [], []
    for number, mine in sorted(ours_by_port.items()):
        if number in wanted:
            continue
        row = {"port": number, "service": mine.get("service"), "product": mine.get("product"), "version": mine.get("version")}
        (extra if _in_ranges(number, truth.get("scanned_ports", "")) else outside).append(row)
    tp, fn = len(detected), len(missed)
    return {"truth_open": len(wanted), "detected": tp, "missed": fn, "extra": len(extra), "outside_truth_scan": len(outside),
            "recall": round(tp / (tp + fn), 3) if tp + fn else None, "versions": versions,
            "detected_ports": detected, "missed_ports": missed, "extra_ports": extra, "outside_ports": outside}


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
    if "ports" in report:
        p = report["ports"]
        v = p["versions"]
        lines.append(f"  open ports (truth {p['truth_open']}): detected {p['detected']}, MISSED {p['missed']}, extra {p['extra']}, "
                     f"outside the truth scan {p['outside_truth_scan']} (recall {pct(p['recall'])})")
        lines.append(f"  versions of detected ports: match {v['match']}, mismatch {v['mismatch']}, not disclosed {v['not_disclosed']}, no truth {v['no_truth']}")
        for row in p["missed_ports"][:15]:
            lines.append(f"    missed port: {row['port']} {row['product'] or row['service']} {row['version']}".rstrip())
        for row in p["detected_ports"]:
            if row["version_verdict"] in ("mismatch", "not_disclosed"):
                lines.append(f"    version {row['version_verdict']}: port {row['port']} truth '{row['truth']['version']}' ours '{row['ours']['version'] or ''}'")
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
    # Nmap writes a bare "<!DOCTYPE nmaprun>", which is harmless. Entities and a DOCTYPE with an internal subset ("[ ... ]") are refused.
    upper = text.upper()
    start = upper.find("<!DOCTYPE")
    end = upper.find(">", start) if start >= 0 else -1
    if "<!ENTITY" in upper or (start >= 0 and (end < 0 or "[" in upper[start:end])):
        raise BenchmarkError("XML with entities or a DOCTYPE internal subset is refused for safety. Export a plain report.")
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


def import_nmap_xml(path: Path) -> dict:
    """Open ports and versions from `nmap -sV -oX file.xml` of ONE host: {"ports": [...], "scanned_ports": "1-1000,...", "address": ...}."""
    root = _xml_root(_read_text(path))
    if root.tag != "nmaprun":
        raise BenchmarkError("This is not an Nmap XML file (made with -oX).")
    hosts = [h for h in root.findall("host") if h.find("status") is None or h.find("status").get("state", "up") == "up"]
    if len(hosts) != 1:
        raise BenchmarkError(f"The Nmap file has {len(hosts)} hosts that are up. Scan only the one target, so the comparison is about that target alone.")
    host = hosts[0]
    address = next((a.get("addr", "") for a in host.findall("address") if a.get("addrtype", "").startswith("ipv")), "")
    ports = []
    for node in host.iter("port"):
        number = _port(node.get("portid"))
        state = node.find("state")
        if number is None or state is None:
            continue
        service = node.find("service")
        get = (lambda key: service.get(key, "")) if service is not None else (lambda key: "")
        ports.append({"port": number, "protocol": node.get("protocol", "tcp"), "state": state.get("state", ""),
                      "service": get("name"), "product": get("product"), "version": get("version")})
    spec = ",".join(i.get("services", "") for i in root.findall("scaninfo") if i.get("protocol", "tcp") == "tcp" and i.get("services"))
    return {"ports": [p for p in ports if p["state"] == "open"], "scanned_ports": spec, "address": address, "nmap_version": str(root.get("version", ""))[:20]}


TEMPLATE = """// Ground truth for __TARGET__, written by hand. Lines that start with // are comments; everything else is JSON.
// Fill in what you KNOW to be true about the site. Save as data/ground_truth/__TARGET__.json.
// Compare:  python -m app.cli.benchmark --admin-email you@example.com --target __TARGET__
{
  "target": "__TARGET__",
  "source": "manual",
  "generated": "__DATE__",
  // Optional: the ports your own tool scanned (Nmap's list, for example "1-1000"). Our open ports outside this are not counted as extra.
  "scanned_ports": "",
  // OPEN PORTS and versions. Easiest: python -m app.cli.import_ground_truth --target __TARGET__ --nmap scan.xml   (from nmap -sV -oX scan.xml)
  "ports": [
    // {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH", "version": "6.6.1p1"}
  ],
  // WEB AND OTHER FINDINGS. status: "present" (it is really there), "absent" (it is really NOT there, so reporting it is a false positive),
  // "disputed" (you are not sure; it counts nowhere). severity: critical | high | medium | low | info.
  // Match by a CVE id, or by our check id + port, or by a title. Our check ids look like these:
  //   header:hsts-missing  header:csp-missing  header:xfo-missing  header:xcto-missing  header:referrer-policy-missing  header:permissions-policy-missing
  //   cookie:no-secure  cookie:no-httponly  cookie:no-samesite  http:no-https  http:no-redirect  http:mixed-content
  //   tls:self-signed  tls:untrusted  tls:hostname-mismatch  tls:certificate-expired  tls:legacy-protocols  tls:weak-ciphers
  //   cors:wildcard  cors:credentials-any-origin  disclosure:version  port:<number>  cve:CVE-YYYY-NNNN
  "entries": [
    // {"check_id": "header:hsts-missing", "port": 443, "severity": "low", "status": "present", "note": "checked in the browser dev tools"},
    // {"cve": "CVE-2016-10009", "port": 22, "severity": "high", "status": "present", "note": "OpenSSH 6.6.1 is in the affected range"},
    // {"title": "Directory listing enabled", "port": 80, "severity": "medium", "status": "present"},
    // {"check_id": "tls:self-signed", "port": 443, "severity": "medium", "status": "absent", "note": "the certificate is from a public CA"}
  ]
}
"""


def template_text(target: str, date: str) -> str:
    return TEMPLATE.replace("__TARGET__", target.strip().lower()).replace("__DATE__", date)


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
