"""WordPress plugins, themes and core (engine "wordpress"): detection (wp_detect, passive and safe), matching against the Wordfence Intelligence records (wp_match).

* Not a WordPress site, or no web page: "not applicable". Nothing is requested beyond what the scan already has.
* WordPress, but the vulnerability data is missing or older than 14 days: "could not check" (never "no known problems"); the list of what was found is still shown.
* Only the one pinned IP of the scan is contacted, with GET, through the same fetcher as the exposed-files step.
"""
from app.core.config import settings
from app.services import detect_exposed, engines, intel, pacer as pacing, wordfence_data, wp_detect, wp_match

DATA_UNAVAILABLE = "wordpress_data_unavailable"
LIMIT_REACHED = "wordpress_limit_reached"


def _sessions(ctx):
    if ctx.sessions is None:
        from app.db.session import SessionLocal
        return SessionLocal
    return ctx.sessions


def _records_for(sessions, components):
    """({(kind, slug): [record dicts]}, listed CVE ids) or None when the vulnerability data is missing or stale. Blocking: run off the event loop."""
    with sessions() as db:
        if not wordfence_data.fresh(db):
            return None
        rows = {(c.kind, c.slug): [wordfence_data.row_dict(r) for r in wordfence_data.lookup(db, c.kind, c.slug)] for c in components}
        cves = {r["cve_id"] for items in rows.values() for r in items if r.get("cve_id")}
        return rows, intel.listed_cves(db, cves)


class WordPressEngine(engines.Engine):
    name = "wordpress"
    label = "Checking WordPress plugins and themes"
    title = "WordPress plugins and themes"

    async def run(self, ctx, state, guard) -> engines.EngineResult:
        gate = getattr(state, "gate", None)
        if gate is not None:      # we did not see the real page (the "page" step says why): nothing can be said about WordPress either way
            return engines.EngineResult("skipped", [], {"reason": gate})
        pages = sorted(((p.port, bool(p.web.tls), p.web.body) for p in state.probes if p.web is not None and p.web.body), key=lambda x: (not x[1], x[0]))
        if not pages:
            return engines.EngineResult("not_applicable", [], {"reason": "no_web_page"})
        if not any(wp_detect.parse_page(body, ctx.domain)["wordpress"] for _, _, body in pages):
            return engines.EngineResult("not_applicable", [], {"reason": "not_wordpress"})
        port, tls, _ = pages[0]
        target = getattr(state, "target", None)
        ip, host = (ctx.ip, ctx.domain)
        if target is not None:
            ip, port, tls, host = target
        fetch = detect_exposed.make_fetcher(ip, port, tls, host, timeout=settings.scan_http_request_timeout_seconds)
        pace = getattr(state, "pacer", None)
        if pace is not None:
            fetch = pace.wrap(fetch)
        site = await wp_detect.detect([body for _, _, body in pages[:3]], host, fetch, guard=guard)
        components = [site.core] + [site.plugins[k] for k in sorted(site.plugins)] + [site.themes[k] for k in sorted(site.themes)]
        summary = {"core": site.core.as_dict() if site.core else None, "plugins": len(site.plugins), "themes": len(site.themes), "requests": site.requests, "failed": site.failed,
                   "capped": site.capped}
        loaded = await engines.run_blocking(_records_for, _sessions(ctx), components)
        location = ctx.domain
        if loaded is None:
            empty = [wp_match.Assessment(c, "no_records") for c in components]
            return engines.EngineResult("could_not_check", [wp_match.inventory_finding(site, empty, location, port)], {"reason": DATA_UNAVAILABLE, "wordpress": summary})
        rows, listed = loaded
        assessments = [wp_match.assess(c, rows[(c.kind, c.slug)]) for c in components]
        findings = [f for f in (wp_match.build_finding(a, location, port, listed) for a in assessments) if f is not None]
        findings.append(wp_match.inventory_finding(site, assessments, location, port))
        detail = {"wordpress": summary, "findings": len(findings) - 1, "affected": sum(1 for a in assessments if a.status == "affected"),
                  "unknown_version": sum(1 for a in assessments if a.status == "unknown_version")}
        if pace is not None and pace.tripped:
            return engines.EngineResult("could_not_check", findings, {**detail, "reason": pacing.BLOCKED_REASON})
        if site.capped:      # we did not look at everything on this site: say so, never report a partial check as complete
            return engines.EngineResult("could_not_check", findings, {**detail, "reason": LIMIT_REACHED})
        return engines.EngineResult("ok", findings, detail)
