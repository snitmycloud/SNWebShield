"""Which PART of a product a CVE is about, and what that means for a remote scan. The rules live in `backend/data/cve_components.json` (editable).

Components:
  server_default  the network service itself, in its default setup (reviewed override only)
  configured      the service, but only if a feature is switched on / configured (we cannot see that from outside)
  client          a client-side tool that also sits on the server (ssh-agent, scp, sftp, ssh ...), not the service
  not_applicable  cannot apply to this server (for example Windows-only); reviewed override only

Safety rules (enforced here, and tested):
  * A keyword rule can only produce `client` or `configured`: it MOVES a CVE to "Needs checking" with a label. It can never drop or hide a CVE.
  * Dropping (`not_applicable`) only comes from an explicit, reviewed per-CVE override (or from NVD / distribution data elsewhere).
  * Every decision keeps its reason and the text that matched. A client rule whose description also names the service (`server_patterns`, for example sshd) decides nothing.
  * The description is untrusted data: it is only matched against fixed patterns, never executed or shown as HTML.
"""
import json
import re
from dataclasses import dataclass
from pathlib import Path

RULES_PATH = Path(__file__).resolve().parents[2] / "data" / "cve_components.json"
COMPONENTS = ("server_default", "configured", "client", "not_applicable")
KEYWORD_COMPONENTS = ("client", "configured")      # keyword rules may only move to Needs checking
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
_cache: dict = {}


class RulesError(ValueError):
    pass


@dataclass(frozen=True)
class Decision:
    component: str
    label: str
    feature: str
    source: str          # "override" (reviewed, per CVE) or "keyword" (rule id)
    reason: str
    matched: str         # the text that matched ("" for an override without text)

    def as_details(self) -> dict:
        return {"component": self.component, "label": self.label, "feature": self.feature, "source": self.source, "reason": self.reason, "matched": self.matched}


def validate(data: dict) -> dict:
    if not isinstance(data, dict) or not isinstance(data.get("labels"), dict):
        raise RulesError("labels missing")
    for name in COMPONENTS:
        if not isinstance(data["labels"].get(name), str) or not data["labels"][name].strip():
            raise RulesError(f"label for {name} missing")
    seen = set()
    for row in data.get("overrides", []):
        if not CVE_ID.match(str(row.get("cve", ""))) or row.get("component") not in COMPONENTS:
            raise RulesError(f"bad override {row.get('cve')}")
        if not str(row.get("reason", "")).strip() or not str(row.get("reviewed", "")).strip() or not str(row.get("product", "")).strip():
            raise RulesError(f"override {row['cve']} needs product, reason and reviewed date")
        if (row["cve"], row["product"]) in seen:
            raise RulesError(f"duplicate override {row['cve']}")
        seen.add((row["cve"], row["product"]))
        if row["component"] in ("client", "configured") and not str(row.get("feature", "")).strip():
            raise RulesError(f"override {row['cve']} needs the feature in plain words")
    ids = set()
    for rule in data.get("keyword_rules", []):
        if rule.get("component") not in KEYWORD_COMPONENTS:      # the safety rule: keywords never drop or hide
            raise RulesError(f"keyword rule {rule.get('id')} may only use {KEYWORD_COMPONENTS}")
        if not rule.get("id") or rule["id"] in ids or not rule.get("product") or not rule.get("patterns") or not str(rule.get("feature", "")).strip():
            raise RulesError(f"bad keyword rule {rule.get('id')}")
        ids.add(rule["id"])
        for pattern in rule["patterns"]:
            if any(ord(ch) < 32 for ch in pattern):
                raise RulesError(f"pattern in {rule['id']} has a control character (a lone backslash in the JSON?)")
            try:
                re.compile(pattern, re.IGNORECASE)
            except re.error as error:
                raise RulesError(f"bad pattern in {rule['id']}: {error}") from None
    return data


def load(path: Path | None = None) -> dict:
    """The rules, validated. A missing or broken file means NO rules (nothing is moved or dropped), never a crash."""
    path = path or RULES_PATH
    key = str(path)
    stamp = path.stat().st_mtime if path.exists() else None
    if _cache.get("key") == (key, stamp):
        return _cache["data"]
    try:
        data = validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        data = {"labels": {}, "overrides": [], "keyword_rules": [], "broken": True}
    _cache.update(key=(key, stamp), data=data)
    return data


def classify(cve: str, description: str, product: str, rules: dict | None = None) -> Decision | None:
    """The reviewed override for this CVE and product if there is one, otherwise a keyword rule on the NVD description, otherwise None."""
    rules = rules if rules is not None else load()
    labels = rules.get("labels", {})
    for row in rules.get("overrides", []):
        if row["cve"] == cve and row["product"] == product:
            return Decision(row["component"], labels.get(row["component"], ""), row.get("feature", ""), "override", row["reason"], "")
    text = str(description or "")[:4000]
    for rule in rules.get("keyword_rules", []):
        if rule["product"] != product:
            continue
        hit = next((m for m in (re.search(p, text, re.IGNORECASE) for p in rule["patterns"]) if m), None)
        if hit is None:
            continue
        if rule["component"] == "client" and any(re.search(p, text, re.IGNORECASE) for p in rule.get("server_patterns", [])):
            continue      # the description also names the service itself (for example sshd): a client keyword alone decides nothing
        return Decision(rule["component"], labels.get(rule["component"], ""), rule["feature"], f"keyword:{rule['id']}", rule.get("reason", "The NVD description names this feature."),
                        text[max(0, hit.start() - 40):hit.end() + 40].strip())
    return None
