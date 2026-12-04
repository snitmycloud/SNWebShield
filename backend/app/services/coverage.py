"""The "What we checked" box: what a scan looked at, what it could not look at (with the reason), and what did not apply.

Built from the step results every scan stores (so older scans have it too). The one rule: something is listed as CHECKED only when its step actually finished,
and never for the part of it that was refused, silent or skipped. Pure functions; texts may contain addresses from the scanned site, which are untrusted and
shown as plain text.
"""
from app.services import web_page

CHECKED, NOT_CHECKED, NOT_APPLICABLE = "checked", "not_checked", "not_applicable"

REASONS = {
    **web_page.GATE_WORDS,
    "too_many_connection_errors": "too many connections from our side failed",
    "some_requests_failed": "some requests got no answer",
    "ports_not_checked": "the port check did not finish",
    "maintenance_page": "the site answered with a temporarily-unavailable page",
    "wordpress_data_unavailable": "our WordPress vulnerability data was not available",
    "wordpress_limit_reached": "the site loads more plugins or themes than we check in one scan",
    "eol_data_unavailable": "our end-of-life data could not be read",
    "timed_out": "the check took too long",
    "unexpected_error": "the check failed unexpectedly",
    "no_web_server": "no web server was found",
    "no_web_page": "no web page was found",
    "no_open_ports": "no open ports were found",
    "not_wordpress": "this is not a WordPress site",
    "disabled": "this extra check is switched off",
    "test_target": "extra template checks are not run on test targets",
    "not_installed": "this extra check is not installed",
    "selftest_starting": "this extra check was still testing itself when the scan ran",
    "selftest_failed": "this extra check failed its self-test, so it was not used",
    "no_web_server_on_80_or_443": "no web server was found on port 80 or 443",
    "budget": "not enough of the scan's time was left for it",
    "zap_busy": "another page-by-page check was running, so this one did not get a turn",
    "requests_not_counted": "we could not confirm which requests it sent",
    "unexpected_request_method": "it sent a kind of request this passive check must never send, so its result is not trusted",
    "crawl_time_limit": "your site has more pages than we could visit in the time allowed",
    "passive_rules_time_limit": "not every page was examined in the time allowed",
    "crawl_connection_limit": "your site needed more connections than we allow in one scan",
    "site_stopped_answering": "your site stopped answering while its pages were being read",
    "bad_engine_result": "the check failed unexpectedly",
}
# step -> what the owner reads
LABELS = {"ports": "Open ports", "versions": "Software and versions", "page": "Your website's page", "technologies": "Technologies the site uses",
          "exposed": "Exposed files and admin pages", "configuration": "HTTPS, certificates, security headers and cookies", "dns": "Email and DNS records",
          "subdomains": "Subdomain list", "vulnerabilities": "Known vulnerabilities", "lifecycle": "End-of-life software", "wordpress": "WordPress, plugins and themes",
          "nuclei": "Extra template checks", "zap": "Page-by-page web checks"}
ORDER = tuple(LABELS)
NEEDS_PAGE = ("exposed", "configuration", "technologies", "wordpress")
NEVER = "We never log in, send forms or try passwords, so anything behind a login is not checked."


def reason_words(code) -> str:
    return REASONS.get(code, "the check did not finish")


def _clip(value, limit=200) -> str:
    return str(value)[:limit]


def _list(values, limit=8) -> str:
    values = [_clip(v, 100) for v in values]
    return ", ".join(values[:limit]) + (f" and {len(values) - limit} more" if len(values) > limit else "")


def _plural(n, word) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def build(result: dict | None, *, status: str = "completed", scan_type: str = "standard") -> dict | None:
    """{"checked": [...], "not_checked": [...], "not_applicable": [...], "note": ...}, or None for a single-finding recheck or a scan that has not run."""
    result = result or {}
    steps = result.get("steps") or {}
    if scan_type == "recheck" or (not steps and status not in ("incomplete", "completed")):
        return None
    out = {CHECKED: [], NOT_CHECKED: [], NOT_APPLICABLE: []}

    def add(group, key, detail="", label=None):
        out[group].append({"key": key, "label": label or LABELS[key], "detail": _clip(detail, 600)})

    if not steps:      # refused or stopped before any check
        add(NOT_CHECKED, "ports", "the scan ended before any check ran", "The whole website")
        return {**out, "older_scan": False, "note": NEVER}

    page = steps.get("page") or {}
    page_unseen = page.get("state") == "could_not_check"
    older = "page" not in steps and status == "completed"
    for key in ORDER:
        step = steps.get(key)
        if step is None:
            # a completed scan without this step is older than the check; a scan that ended early never got to it
            if status != "completed" and key not in ("subdomains", "nuclei", "zap", "wordpress"):
                add(NOT_CHECKED, key, "the scan ended before this check")
            continue
        state, reason = step.get("state"), step.get("reason")
        if state == "not_applicable" or (state == "skipped" and reason == "test_target"):      # off on purpose: not something that failed
            add(NOT_APPLICABLE, key, reason_words(reason) if reason else "does not apply to this website")
            continue
        if state != "ok":
            if state == "stopped":
                text = "the scan was stopped before it finished"
            elif key == "exposed" and step.get("checked"):
                text = f"{reason_words(reason)} (addresses that answered normally: {step.get('checked', 0)})"
            elif key == "configuration" and step.get("unchecked"):
                text = f"could not test: {_list(step['unchecked'])}"
            elif key == "dns" and step.get("unchecked"):
                text = f"no answer for: {_list(step['unchecked'])}"
            elif key == "vulnerabilities" and step.get("failed"):
                text = "could not look up: " + _list([f.get("item", "?") for f in step["failed"] if isinstance(f, dict)])
            else:
                text = reason_words(reason)
            groups = [g for g in step.get("groups") or [] if isinstance(g, dict)] if key == "nuclei" else []
            done = [g.get("label", "?") for g in groups if g.get("state") == "finished"]
            if groups:
                text = f"could not check: {_list([g.get('label', '?') for g in groups if g.get('state') != 'finished'])} ({text})"
            add(NOT_CHECKED, key, text)
            if done:
                add(CHECKED, key, f"finished: {_list(done)} (the others are listed under could not check)")
            if key == "vulnerabilities" and step.get("checked"):
                add(CHECKED, key, f"{_plural(step['checked'], 'product')} with a visible version looked up (the others are listed under could not check)")
            continue

        # ---- the step finished ----
        if page_unseen and key in ("configuration", "technologies"):
            if key == "configuration":
                add(CHECKED, key, "certificates and open services only", "HTTPS, certificates and risky open ports")
                add(NOT_CHECKED, key, f"your page was not seen: {reason_words(page.get('reason'))}", "Security headers, cookies and cross-site access")
            else:
                add(NOT_CHECKED, key, f"your page was not seen: {reason_words(page.get('reason'))}")
            continue
        if key == "ports":
            detail = f"{_plural(step.get('scanned', 0), 'port')} tried, {step.get('open', 0)} open"
            if result.get("cdn"):
                detail += f" (this site is behind {_clip(result['cdn'].get('name'), 60)}: these are the CDN's ports, not your server's)"
            add(CHECKED, key, detail)
        elif key == "versions":
            silent = step.get("unanswered") or []
            add(CHECKED, key, f"{_plural(step.get('probed', 0) - len(silent), 'open service')} answered and were read")
            if silent:
                add(NOT_CHECKED, key, f"these ports accepted a connection but did not answer: {_list(silent)}", "Services that stayed silent")
        elif key == "page":
            hops = step.get("redirects") or []
            detail = f"read from {_clip(step.get('host'), 120)}" + (f" after {_plural(len(hops), 'redirect')}" if hops else "")
            add(CHECKED, key, detail)
            if step.get("login_page"):
                add(NOT_CHECKED, key, "pages behind the login were not checked", "Pages behind the login")
        elif key == "technologies":
            found = step.get("found", 0)
            add(CHECKED, key, f"{found} {'technology' if found == 1 else 'technologies'} recognised from what your server sends; content built in the visitor's browser is not seen")
        elif key == "exposed":
            add(CHECKED, key, f"{step.get('checked', 0)} well-known addresses looked at")
            unseen = step.get("not_seen") or []
            if unseen:
                add(NOT_CHECKED, key, f"your server refused or did not answer: {_list(unseen)}", "Addresses we could not look at")
        elif key == "configuration":
            add(CHECKED, key, "checked")
            if step.get("not_available"):
                add(NOT_CHECKED, key, f"the computer that scans cannot test: {_list(step['not_available'])}", "Old protocols or ciphers")
        elif key == "dns":
            add(CHECKED, key, "SPF, DMARC and related records read")
        elif key == "subdomains":
            saved = f", from {_clip(step['from_date'], 10)} (the outside service did not answer this time)" if step.get("from_date") else ""
            add(CHECKED, key, f"{_plural(step.get('found', 0), 'name')} listed from public certificate records{saved} (listed only, not scanned)")
        elif key == "vulnerabilities":
            checked = step.get("checked", 0)
            if checked:
                add(CHECKED, key, f"{_plural(checked, 'product')} with a visible version looked up")
            else:
                add(NOT_CHECKED, key, "no software showed a version, so nothing could be looked up")
        elif key == "lifecycle":
            add(CHECKED, key, "software with a visible version compared with end-of-life dates")
        elif key == "wordpress":
            wp = step.get("wordpress") or {}
            add(CHECKED, key, f"{_plural(wp.get('plugins', 0), 'plugin')} and {_plural(wp.get('themes', 0), 'theme')} seen on the home page; others are not visible from outside")
        elif key == "zap" and isinstance(step.get("pages"), int):
            partial = " (partial \u2013 crawl time limit reached)" if step.get("partial") else ""
            add(CHECKED, key, f"Checked {_plural(step['pages'], 'page')}{partial}")
        else:
            add(CHECKED, key, "ran")
    if older:      # scans from before the "page" step never recorded whether the page was really seen, or which addresses were refused: say so
        add(NOT_CHECKED, "page", "this older scan did not record whether your real page was seen (a maintenance or block page would look the same); scan again to find out",
            "Whether your page was really seen")
    return {**out, "older_scan": older, "note": NEVER}
