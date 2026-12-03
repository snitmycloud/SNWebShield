"""Plain-language notes about what a scan could and could not see on THIS website (shown above the results).

Built only from what the scan already collected. A note explains a limitation; it never says anything is safe.
"""
from app.services import cdn as cdn_module, pacer as pacing, scanner_identity, web_page


def build(domain: str, *, ports_ok: bool, open_ports, probes, cdn: dict | None, steps: dict | None = None, technologies=(), hosting: dict | None = None) -> list[dict]:
    steps = steps or {}
    notes = []
    if cdn:
        notes.append({"kind": "cdn", "tone": "warn", "text": cdn_module.message(cdn)})
    page = steps.get("page") or {}
    reasons = {(steps.get(name) or {}).get("reason") for name in ("ports", "page", "exposed", "wordpress")}
    if page.get("redirects"):
        notes.append({"kind": "redirect", "tone": "info", "text": f"{domain} redirects to {page['redirects'][-1]}. We followed it and checked that page."})
    gate = page.get("reason") if page.get("state") == "could_not_check" else None
    if gate == "redirects_elsewhere":
        target = page.get("not_followed") or "another address"
        notes.append({"kind": "redirect", "tone": "warn", "text": (
            f"{domain} redirects to {target}, which we do not follow (we only follow redirects on the same site, to addresses your verification covers). "
            "So the page visitors see was not checked. Add that address as a website to check it.")})
    elif gate == "no_answer" and page.get("not_followed"):
        notes.append({"kind": "redirect", "tone": "warn", "text": (
            f"{domain} redirects to {page['not_followed']}, which did not answer, so the page visitors see was not checked. That is not the same as being secure.")})
    elif gate and gate != pacing.BLOCKED_REASON:
        notes.append({"kind": "gate", "tone": "warn", "text": (
            f"We did not see your website: {web_page.GATE_WORDS.get(gate, 'it did not show its page')}. The checks of that page were not done. "
            "That is not the same as being secure.")})
    if pacing.BLOCKED_REASON in reasons:
        answered = f"Your website answered with “HTTP {page['status']}”. " if gate == pacing.BLOCKED_REASON and page.get("status") else ""
        notes.append({"kind": "blocked", "tone": "warn", "text": (
            answered + "Some checks were blocked by the site's firewall, so they could not run. That is not the same as being secure. " + scanner_identity.allow_advice())})
    exposed = steps.get("exposed") or {}
    if exposed.get("refused") and exposed.get("state") == "ok":
        notes.append({"kind": "refused", "tone": "info", "text": (
            f"Your server refused {exposed['refused']} of the addresses we tried (403 or 401). We could not look at them, so they are not counted as checked.")})
    if page.get("login_page"):
        notes.append({"kind": "login", "tone": "info", "text": "Your website shows a login page first. That page was checked; pages behind the login were not checked."})
    if (hosting or {}).get("lookup_failed") and not hosting.get("shared"):
        notes.append({"kind": "hosting", "tone": "info", "text": (
            "We could not look up who runs your server, so nothing was moved to your hosting provider's list. If you use shared hosting, say so on the findings page.")})
    names = [t.get("name") for t in technologies or []]
    framework = next((n for n in ("Next.js", "React", "Angular", "Vue") if n in names), None)
    if framework:
        notes.append({"kind": "browser_built", "tone": "info", "text": (
            f"Your website uses {framework}, which can build pages in the visitor's browser. We checked what your server sends (its answers and files); "
            "what the browser builds afterwards, and the data it loads, was not checked.")})
    if any(getattr(getattr(p, "web", None), "truncated", False) for p in probes or []):
        notes.append({"kind": "cut", "tone": "info", "text": "Your home page is very large, so only its first part was read. Anything further down was not checked."})
    if any("probe_time_limit" in (getattr(p, "notes", None) or []) for p in probes or []):
        notes.append({"kind": "cut", "tone": "warn", "text": (
            "Your server answered slowly, so we stopped identifying the software on some ports. Those were not checked, which is not the same as being secure.")})
    if ports_ok and not list(open_ports):
        notes.append({"kind": "no_ports", "tone": "warn", "text": (
            "None of the ports we checked answered. The website may be offline, or a firewall may be blocking our scanner. "
            "That is not the same as being secure.")})
    return notes
