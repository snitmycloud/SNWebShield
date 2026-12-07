"""ZAP alerts -> the common finding format. Every alert field is untrusted data.

* Wording and meaning come from our own app/data/zap/rules.json, never from ZAP's text. A rule we have not mapped is shown
  under "Needs checking" with a generic title and counted, so it can be added to the map.
* One finding per rule per host and port (cookie rules: per cookie), not one per page.
* "confirmed" only for header and cookie rules that have a built-in equivalent (and are not marked "confirm": false), with ZAP
  confidence Medium or higher and seen on a page that answered normally (2xx). Everything else is "possible" (Needs checking).
* A finding with a built-in equivalent carries that check's wording and severity, so merging never raises a rating.
* Evidence is the request line (method, path, parameter, status) with values removed, plus a short matched snippet only for
  rules the map allows. Headers, cookie values and bodies are never stored.
"""
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from app.data.severity_rules import RULES
from app.services import identify_items, netio
from app.services.finding import Finding

RULES_PATH = Path(__file__).resolve().parent.parent / "data" / "zap" / "rules.json"
EQUIVALENTS_PATH = RULES_PATH.with_name("equivalents.json")
SOFTWARE_NAMES = ("nginx", "apache http server", "php")
_VERSION = re.compile(r"\b\d+(?:\.\d+)+[0-9A-Za-z\-+~_]{0,20}")
_PRODUCT_VERSION = re.compile(r"([A-Za-z][A-Za-z\- ]{0,30})/(\d+(?:\.\d+)+)")
SEVERITY = {"high": "high", "medium": "medium", "low": "low", "informational": "info"}
CONFIDENCE_OK = ("medium", "high", "confirmed", "user confirmed")
RULE_ID = re.compile(r"^\d{1,7}$")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_EMAIL = re.compile(r"[\w.+\-]+@[\w\-]+\.[\w.\-]+")
_JWT = re.compile(r"eyJ[\w\-]+\.[\w\-]+\.[\w\-]*")
_SECRET_PAIR = re.compile(r"(?i)\b((?:pass(?:word|wd)?|pwd|secret|token|api[_\-]?key|auth|session(?:id)?|sid|csrf)\w*)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"'&;<>]+)")
_VALUE_ATTR = re.compile(r"(?i)\b(value|content)(\s*=\s*)(\"[^\"]*\"|'[^']*')")
_LONG = re.compile(r"\b(?=[A-Za-z0-9_\-+=]*\d)(?=[A-Za-z0-9_\-+=]*[A-Za-z])[A-Za-z0-9_\-+=]{24,}\b")
_COOKIE_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,80}$")
SNIPPET_MAX = 300


def load_rules(path: Path = RULES_PATH, equivalents: Path = EQUIVALENTS_PATH) -> dict:
    """Our wording (rules.json) with the duplicates of our own checks (equivalents.json) laid over it."""
    rules = json.loads(path.read_text(encoding="utf-8"))["rules"]
    for plugin, extra in json.loads(equivalents.read_text(encoding="utf-8"))["rules"].items():
        rules[plugin] = {**rules.get(plugin, {}), **extra}
    return rules


def software_of(alert: dict) -> dict | None:
    """{"key", "label", "version"} for a version-based vulnerability alert about a product we know, else None."""
    name = str(alert.get("name") or alert.get("alert") or "").strip().lower()
    evidence = netio.clean_text(alert.get("evidence") or "", 200)
    product = next((p for p in SOFTWARE_NAMES if name.startswith(p)), None)
    found = _VERSION.search(evidence)
    if product is None:                                  # "Server Side Technology ...": the product is in the evidence
        match = _PRODUCT_VERSION.search(evidence)
        product, version = (match.group(1), match.group(2)) if match else (None, None)
    else:
        version = found.group(0) if found else None
    entry = identify_items.entry_for(product, version) if product else None
    version = identify_items.clean_version(version)
    if entry is None or entry[0] != "cpe" or not version:
        return None
    item = identify_items.Item(entry[0], entry[1], "", version, None, "")
    return {"key": entry[1], "label": item.entry["label"], "version": version}


def redact(text: str) -> str:
    text = _JWT.sub("[removed]", text)
    text = _EMAIL.sub("[e-mail removed]", text)
    text = _SECRET_PAIR.sub(lambda m: f"{m.group(1)}{m.group(2)}[removed]", text)
    text = _VALUE_ATTR.sub(lambda m: f'{m.group(1)}{m.group(2)}"[removed]"', text)
    return _LONG.sub("[removed]", text)


def safe_path(url: str) -> str:
    """Path plus parameter NAMES only: query values and token-like path parts never leave this function."""
    parts = urlsplit(url)
    path = (parts.path or "/").split(";", 1)[0]          # drops ;jsessionid=...
    path = "/".join("[removed]" if _LONG.search(p) or _EMAIL.search(p) or _JWT.search(p) else p for p in path.split("/"))
    names = [netio.clean_text(name, 40) for name, _ in parse_qsl(parts.query, keep_blank_values=True)][:10]
    if names:
        path += "?" + "&".join(f"{n}=…" for n in names)
    return netio.clean_text(path, 200)


def _port_of(url: str, domain: str) -> int | None:
    """The port, or None when the alert is not about our verified host."""
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or (parts.hostname or "").lower().rstrip(".") != domain.lower():
            return None
        return parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None


def _evidence(alert: dict, rule: dict, status) -> str:
    method = netio.clean_text(alert.get("method") or "GET", 10)
    text = f"{method} {safe_path(str(alert.get('url') or ''))}"
    if status:
        text += f" → HTTP {status}"
    param = netio.clean_text(alert.get("param") or "", 60)
    if param:
        text += f"; field or name: {redact(param)}"
    snippet = netio.clean_text(alert.get("evidence") or "", SNIPPET_MAX * 2)
    if rule.get("snippet") and snippet:
        text += f"; seen: {redact(snippet)[:SNIPPET_MAX]}"
    return text


def group_key(alert: dict, domain: str, rules: dict):
    """(rule id, port, cookie name or '') or None when the alert is not usable."""
    plugin = str(alert.get("pluginId") or "")
    port = _port_of(str(alert.get("url") or ""), domain)
    if not RULE_ID.match(plugin) or port is None:
        return None
    cookie = ""
    if (rules.get(plugin) or {}).get("software"):         # one rule id covers several products: keep them apart
        found = software_of(alert)
        cookie = found["key"] if found else ""
    elif (rules.get(plugin) or {}).get("cookie"):
        name = str(alert.get("param") or "")
        cookie = name if _COOKIE_NAME.match(name) else ""
    return plugin, port, cookie


def group_alerts(alerts: list, domain: str, rules: dict) -> tuple[dict, int]:
    """Usable alerts grouped; ZAP's own "False Positive" ones and alerts about other hosts are dropped (and counted)."""
    groups, dropped = {}, 0
    for alert in alerts:
        key = group_key(alert, domain, rules) if isinstance(alert, dict) else None
        if key is None or str(alert.get("confidence", "")).lower() == "false positive":
            dropped += 1
            continue
        groups.setdefault(key, []).append(alert)
    return groups, dropped


def to_finding(key, alerts: list, domain: str, rules: dict, status) -> Finding | None:
    """`alerts[0]` is the representative instance; `status` is the HTTP status of its response (None if unknown)."""
    plugin, port, cookie = key
    rule = rules.get(plugin)
    if rule and rule.get("ignore"):
        return None
    first = alerts[0]
    name = netio.clean_text(first.get("name") or first.get("alert") or "", 200)
    zap_confidence = netio.clean_text(first.get("confidence") or "", 20) or "unknown"
    pages = len({safe_path(str(a.get("url") or "")) for a in alerts})
    reference = netio.clean_text(str(first.get("reference") or ""), 400)
    tags = first.get("tags") if isinstance(first.get("tags"), dict) else {}
    cve = CVE_RE.search(name + " " + " ".join(str(k) for k in tags))
    location = f"{domain}:{port}"
    details = {"zap_rule": plugin, "zap_confidence": zap_confidence, "zap_name": name, "pages": pages}
    if reference:
        details["zap_reference"] = reference

    equivalent = rule.get("equivalent") if rule else None
    if equivalent and rule.get("name_has", "").lower() not in name.lower():
        equivalent = None                               # a different variant of the rule (for example "report-only")
    if equivalent and rule.get("needs_version") and not re.search(r"\d+\.\d+", str(first.get("evidence") or "")):
        equivalent = None
    if equivalent and rule.get("cookie"):
        if not cookie:
            equivalent = None
        else:
            location = f"{location} cookie {cookie}"
    if equivalent and rule.get("header"):
        location = f"{location} {rule['header']} header"

    if equivalent:
        severity, title, why, fix, should = RULES[equivalent]
        confirmed = rule.get("confirm", True) and zap_confidence.lower() in CONFIDENCE_OK and str(status).startswith("2")
        details["equivalent_to"] = equivalent
    else:
        severity = (rule or {}).get("severity") or SEVERITY.get(str(first.get("risk", "")).lower(), "info")
        should = None
        confirmed = False
        if rule and rule.get("title"):
            title, why, fix = rule["title"], rule["why"], rule["fix"]
        else:
            title = f"A web check found something to look at (ZAP rule {plugin})"
            why = f"ZAP reported “{name or 'an unnamed rule'}”. We have not written a plain explanation for this rule yet."
            fix = "Look at the page named in the evidence, or ask your developer to."
            details["unmapped"] = True

    check_id = f"zap:{plugin}"
    software = software_of(first) if rule and rule.get("software") else None
    if software:
        check_id = f"zap:{plugin}:{software['key']}"
        details["software"] = software
        title = f"{software['label']} {software['version']} may have known vulnerabilities"
        cve = None                                        # one alert names no single issue: it is matched by product and version

    caveat = None if confirmed else (f"Found by an automated page check (ZAP's confidence: {zap_confidence}). "
                                     "Please confirm it before acting.")
    return Finding(kind="config" if equivalent else "exposure", check_id=check_id, title=title, location=location,
                   severity=severity, confidence="confirmed" if confirmed else "possible", port=port,
                   you_have=f"Seen on {pages} page{'' if pages == 1 else 's'}", you_should_have=should, why=why, how_to_fix=fix,
                   evidence=_evidence(first, {**(rule or {}), "snippet": True} if software else rule or {}, status), caveat=caveat,
                   cve_id=cve.group(0).upper() if cve else None, sources=["zap"], details=details)


def _same_software(text: str | None, software: dict) -> bool:
    wanted = f"{software['label']} {software['version']}"
    return str(text or "") == wanted or str(text or "").startswith(wanted + " ")


def _absorb(target: Finding, item: Finding) -> None:
    target.sources = sorted(set(target.sources) | {"zap"})
    pair = [item.check_id, item.location]
    absorbed = target.details.get("absorbed") or []
    if pair not in absorbed:
        target.details = {**target.details, "absorbed": absorbed + [pair]}


def reconcile(findings: list, steps: dict) -> list:
    """A ZAP "this version has known vulnerabilities" alert is never listed next to our own result for the same software:

    * our vulnerability findings for that product and version exist: ZAP becomes a second source of them;
    * the vulnerability step looked that version up and found nothing open (fixed by the distribution, for example): ZAP
      becomes a second source of the "your server shows its version" finding, which says that ZAP flags it;
    * we did not look it up (failed, not finished, unknown product): ZAP's own finding stays.
    Safe to call again and again; engines finish in any order.
    """
    checked = (steps.get("vulnerabilities") or {}).get("software_checked") or []
    kept = []
    for item in findings:
        software = item.details.get("software") if item.sources == ["zap"] else None
        if not software:
            kept.append(item)
            continue
        ours = [f for f in findings if f.check_id.startswith(("cve:", "cve-group:", "cve-more:")) and _same_software(f.you_have, software)]
        if not ours and {"label": software["label"], "version": software["version"]} in checked:
            ours = [f for f in findings if f.check_id == "disclosure:version" and software["version"] in str(f.you_have or "")
                    and software["key"] in str(f.you_have or "").lower()][:1]
            for finding in ours:
                note = (f"ZAP also flags {software['label']} {software['version']} as having known problems. Our vulnerability check "
                        "looked this version up and lists nothing open for it.")
                if note not in (finding.caveat or ""):
                    finding.caveat = f"{finding.caveat} {note}" if finding.caveat else note
        if not ours:
            kept.append(item)
        for finding in ours:
            _absorb(finding, item)
    return kept
