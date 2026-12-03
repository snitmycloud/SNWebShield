"""Shared hosting: which findings the website owner cannot fix themselves because the hosting provider runs that part.

Cautious on purpose (never a false clean report): a server is treated as shared only on strong evidence - its reverse DNS name belongs to a known hosting
provider (data/hosting_providers.json) AND it runs hosting services besides the web ports, or it answers on cPanel's control ports. A mail-and-FTP mix alone is
not enough. The owner can override either way (audited). Host-managed findings keep their severity, are listed under "Ask your hosting provider", and are
not counted in the score. The database port stays scored: the owner can usually restrict it in the control panel.
"""
import ipaddress
import json
from pathlib import Path

from app.services import scoring

PROVIDERS_FILE = Path(__file__).resolve().parents[2] / "data" / "hosting_providers.json"
OVERRIDES = ("auto", "own_server", "shared")
PANEL_PORTS = {2082, 2083, 2086, 2087}
HOST_PORTS = {21, 22, 25, 26, 53, 110, 143, 465, 587, 993, 995, 2077, 2078, 2082, 2083, 2086, 2087, 2095, 2096, 2222}
# software the provider installs and patches on a shared server. PHP and WordPress are chosen and updated by the owner, so they stay theirs.
HOST_SOFTWARE = {"openssh", "apache", "nginx", "lighttpd", "exim", "postfix", "sendmail", "dovecot", "proftpd", "pure-ftpd", "vsftpd", "mysql", "mariadb",
                 "ubuntu", "debian", "centos", "almalinux", "rhel", "cloudlinux"}
JS_LIBRARIES = {"jquery", "bootstrap", "lodash", "moment", "moment.js", "react", "angular", "vue", "next.js"}      # chosen by the site owner, wherever it is hosted
ASK = ("This is part of the server your hosting provider runs, so you cannot change it yourself. Send them this item and ask: is it patched or can it be switched off, "
       "and when will it be updated?")


def providers() -> list[dict]:
    try:
        data = json.loads(PROVIDERS_FILE.read_text(encoding="utf-8"))
        return [p for p in data.get("providers", []) if isinstance(p, dict) and p.get("name") and p.get("ptr")]
    except (OSError, ValueError):
        return []      # no list: nothing is recognised, so nothing is moved out of the score


# Platforms that run the whole server. Only their own response headers count as evidence (a link to their files in a page does not).
PLATFORMS = ("Shopify", "Wix", "Squarespace", "WordPress.com")
PLATFORM_MANAGED = ("port:", "cve:", "cve-more:", "cve-group:", "eol:", "header:", "cookie:", "cors:", "disclosure:")


def platform_of(technologies) -> str | None:
    return next((t["name"] for t in technologies or [] if t.get("name") in PLATFORMS and t.get("source") == "header"), None)


def on_platform(hosting: dict | None, technologies) -> dict | None:
    """Adds the hosted platform to the detection. The owner saying "my own server" still wins."""
    name = platform_of(technologies)
    if not name or (hosting or {}).get("override") == "own_server":
        return hosting
    return {**(hosting or {"override": "auto"}), "shared": True, "provider": name, "platform": True, "evidence": [f"your website runs on {name}, which operates the server for you"]}


def reverse_name(ip: str) -> str | None:
    try:
        return ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        return None


def provider_for(names) -> str | None:
    for name in names or []:
        host = str(name).lower().rstrip(".")
        for provider in providers():
            if any(host == suffix or host.endswith("." + suffix) for suffix in provider["ptr"]):
                return provider["name"]
    return None


def detect(ptr_names, open_ports, override: str | None = None) -> dict:
    """{"shared": bool, "provider": name or None, "evidence": [plain words], "override": ...}."""
    open_ports = set(open_ports or [])
    provider = provider_for(ptr_names)
    evidence = []
    if provider:
        evidence.append(f"the server's name belongs to {provider}")
    if open_ports & PANEL_PORTS:
        evidence.append("a hosting control panel answers on this server")
    shared = bool((provider and (open_ports - {80, 443}) & (HOST_PORTS | {3306})) or open_ports & PANEL_PORTS)
    if override == "own_server":
        shared, evidence = False, ["you told us this is your own server"]
    elif override == "shared":
        shared, evidence = True, ["you told us this is shared hosting"]
    return {"shared": shared, "provider": provider, "evidence": evidence, "override": override or "auto"}


def _software(finding) -> str | None:
    check = finding.check_id
    if check.startswith("cve-group:") or check.startswith("disclosure:version-hidden:"):
        return check.rsplit(":", 1)[-1].lower()
    if check.startswith("eol:distro:"):
        return "ubuntu"      # any operating system is the provider's part
    if check.startswith("eol:"):
        return scoring.eol_name(check)
    if check.startswith(("cve:", "cve-more:")):
        words = str(finding.you_have or finding.title or "").split()
        return words[0].lower() if words else None
    return None


def is_host_managed(finding) -> bool:
    check = finding.check_id
    if check.startswith("port:"):
        port = check.split(":", 1)[1]
        return port.isdigit() and int(port) in HOST_PORTS
    return _software(finding) in HOST_SOFTWARE


def apply(findings, hosting: dict | None) -> list:
    """Mark what the provider manages (in place). Severity and confidence stay; the finding is only moved out of the score and into its own list."""
    if not hosting or not hosting.get("shared"):
        return findings
    for finding in findings:
        platform = hosting.get("platform") and finding.check_id.startswith(PLATFORM_MANAGED) and _software(finding) not in JS_LIBRARIES
        if (platform or is_host_managed(finding)) and not (finding.details or {}).get("hosting"):
            finding.details = {**(finding.details or {}), "hosting": {"managed": True, "provider": hosting.get("provider"), "ask": ASK}}
    return findings
