"""ZAP alerts -> the common finding format. Every alert field is untrusted data.

* Wording and meaning come from our own app/data/zap/rules.json, never from ZAP's text. A rule we have not mapped is shown
  under "Needs checking" with a generic title and counted, so it can be added to the map.
* One finding per rule per host and port (cookie rules: per cookie), not one per page.
* "confirmed" only for header and cookie rules that have a built-in equivalent, with ZAP confidence Medium or higher and seen
  on a page that answered normally (2xx). Everything else is "possible" (Needs checking).
* A finding with a built-in equivalent carries that check's wording and severity, so merging never raises a rating.
* Evidence is the request line (method, path, parameter, status) with values removed, plus a short matched snippet only for
  rules the map allows. Headers, cookie values and bodies are never stored.
"""
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from app.data.severity_rules import RULES
from app.services import netio
from app.services.finding import Finding

RULES_PATH = Path(__file__).resolve().parent.parent / "data" / "zap" / "rules.json"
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


def load_rules(path: Path = RULES_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))["rules"]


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
    if (rules.get(plugin) or {}).get("cookie"):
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
        confirmed = zap_confidence.lower() in CONFIDENCE_OK and str(status).startswith("2")
        details["equivalent_to"] = equivalent
    else:
        severity = SEVERITY.get(str(first.get("risk", "")).lower(), "info")
        should = None
        confirmed = False
        if rule and rule.get("title"):
            title, why, fix = rule["title"], rule["why"], rule["fix"]
        else:
            title = f"A web check found something to look at (ZAP rule {plugin})"
            why = f"ZAP reported “{name or 'an unnamed rule'}”. We have not written a plain explanation for this rule yet."
            fix = "Look at the page named in the evidence, or ask your developer to."
            details["unmapped"] = True

    caveat = None if confirmed else (f"Found by an automated page check (ZAP's confidence: {zap_confidence}). "
                                     "Please confirm it before acting.")
    return Finding(kind="config" if equivalent else "exposure", check_id=f"zap:{plugin}", title=title, location=location,
                   severity=severity, confidence="confirmed" if confirmed else "possible", port=port,
                   you_have=f"Seen on {pages} page{'' if pages == 1 else 's'}", you_should_have=should, why=why, how_to_fix=fix,
                   evidence=_evidence(first, rule or {}, status), caveat=caveat,
                   cve_id=cve.group(0).upper() if cve else None, sources=["zap"], details=details)
