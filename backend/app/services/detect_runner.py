"""Runs the DETECT steps of one scan against the ONE pinned IP, in order, saving results as it goes:

  1. ports        2. versions        3. technologies        4. exposed files        5. DNS / email        6. subdomains

then the IDENTIFY engines (Phase 3), each a plug-in with the same interface (see engines.py):

  7. configuration (TLS, headers, cookies, CORS, risky ports)     8. vulnerabilities (NVD / OSV)     9. lifecycle (end of life)

Every step records a state: ok | could_not_check | not_applicable | skipped | stopped. A step that fails or times
out is "could not check", never "clean". Results found so far are saved when a step finishes AND when it is stopped, so
a scan that must stop keeps its partial results (the scan itself is then marked incomplete with the reason).
The guard is checked before every step and inside every step's loop; the watcher also cancels the running step.
"""
import asyncio
import time
from urllib.parse import urlsplit
from dataclasses import dataclass, field

from app.core import failure_log
from app.core.config import settings
from app.data.ports import SERVICE_NAMES, ports_for
from app.services import zap_findings
from app.services import scan_pace
from app.services import (cdn as cdn_module, scan_notes, detect_dns, detect_exposed, detect_ports, detect_subdomains, detect_tech, detect_versions, engines,
                          netio, pacer as pacing, shared_hosting, web_page,
                          finding as finding_format, identify)
from app.services.scan_guard import ScanStopped

STEP_LABELS = {
    "ports": "Scanning ports",
    "versions": "Identifying services and versions",
    "page": "Visiting your website",
    "technologies": "Detecting technologies",
    "exposed": "Checking for exposed files",
    "dns": "Checking email and DNS security",
    "subdomains": "Looking up subdomains",
}
STEP_NAMES = {
    "ports": "Open ports", "versions": "Service versions", "page": "Website page", "technologies": "Technologies",
    "exposed": "Exposed files", "dns": "Email and DNS records", "subdomains": "Subdomain list",
}
# OPTIONAL steps depend on an outside service that is not part of the security results. If one cannot check, the scan
# still ends "completed" with this note. Every other step is CORE: any failure there makes the scan "incomplete".
OPTIONAL_STEPS = {
    "subdomains": "Subdomain list unavailable right now (outside service didn't answer). This does not affect your security results.",
    "nuclei": "The extra template checks (Nuclei) did not finish this time. Your built-in security results are not affected.",
    "zap": "The page-by-page web checks (ZAP) did not finish this time. Your built-in security results are not affected.",
}
identify.register_builtin()


def _engine_names() -> None:
    """Every registered engine is a step with its own label, so a new engine (Nuclei) needs no change here."""
    for item in engines.registered():
        STEP_LABELS.setdefault(item.name, item.label)
        STEP_NAMES.setdefault(item.name, item.title)


_engine_names()


@dataclass
class ScanContext:
    scan_id: str
    domain: str
    ip: str
    scan_type: str = "standard"
    progress: callable = None          # progress(step, message)
    sessions: callable = None          # SessionLocal
    ports: tuple | None = None         # tests only: scan these ports instead of the fixed lists
    hosting_override: str | None = None   # the owner's own answer: own_server | shared (None: detect)
    resolve: callable = None           # resolve a redirect target (default: ip_policy.resolve_public); the main host is already pinned in `ip`


@dataclass
class ScanState:
    steps: dict = field(default_factory=dict)
    began: float = field(default_factory=time.monotonic)     # when the scan started: step start times count from here
    timings: dict = field(default_factory=dict)              # step -> {"start", "seconds"} (scan_pace.py)
    answer_times: list = field(default_factory=list)         # how long the exposed-file requests took (slow-site rule)
    pace: dict | None = None
    ports: detect_ports.PortResults = field(default_factory=detect_ports.PortResults)
    probes: list = field(default_factory=list)
    technologies: list = field(default_factory=list)
    observations: dict = field(default_factory=lambda: {"exposed_file": 0, "subdomain": 0})
    exposed_rows: list = field(default_factory=list)    # exposed-file observations, read by the configuration engine
    findings: list = field(default_factory=list)        # merged findings of all engines (finding.Finding)
    cdn: dict | None = None                             # {"name", "evidence"} when the site is behind a CDN / WAF
    notes: list = field(default_factory=list)           # plain-language limitations of this scan (scan_notes.py)
    publish: object = None                              # set by the runner: engines call it to show partial findings at once
    current: str | None = None
    pacer: pacing.Pacer = field(default_factory=pacing.Pacer)
    target: tuple | None = None          # (ip, port, tls, host) of the page visitors see, after safe redirects
    gate: str | None = None              # why we did not see the website's real page (web_page.GATE_WORDS)
    followed: object = None              # web_page.Followed
    hosting: dict | None = None          # shared_hosting.detect()

    def incomplete_steps(self) -> list[str]:
        """CORE steps that did not finish. Optional steps never count here (see `optional_notes`)."""
        return [name for name, step in self.steps.items()
                if step["state"] in ("could_not_check", "stopped") and name not in OPTIONAL_STEPS]

    def optional_notes(self) -> list[str]:
        return [OPTIONAL_STEPS[name] for name, step in self.steps.items()
                if name in OPTIONAL_STEPS and step["state"] == "could_not_check"]

    def counts(self) -> dict:
        found = finding_format.counts(self.findings)
        return {"open_ports": len(self.ports.open), "technologies": len(self.technologies),
                "exposed_files": self.observations["exposed_file"], "subdomains": self.observations["subdomain"],
                "findings": found}


# --- Saving ---------------------------------------------------------------------------------------------

def _sessions(ctx):
    if ctx.sessions is None:
        from app.db.session import SessionLocal
        return SessionLocal
    return ctx.sessions


def save_probe(ctx: ScanContext, probe: detect_versions.PortProbe) -> None:
    from app.models.scan import ScanPort
    row = probe.row()
    with _sessions(ctx)() as db:
        existing = db.query(ScanPort).filter_by(scan_id=ctx.scan_id, port=probe.port).one_or_none()
        if existing is None:
            existing = ScanPort(scan_id=ctx.scan_id, port=probe.port, state="open")
            db.add(existing)
        existing.service, existing.product, existing.version = row["service"], row["product"], row["version"]
        existing.banner, existing.details = row["banner"], row["details"]
        db.commit()


def save_open_ports(ctx: ScanContext, ports: list[int]) -> None:
    """Record the open ports straight away, with the port-number name as a guess until the version step knows better."""
    from app.models.scan import ScanPort
    with _sessions(ctx)() as db:
        have = {p for (p,) in db.query(ScanPort.port).filter_by(scan_id=ctx.scan_id)}
        for port in ports:
            if port not in have:
                name = SERVICE_NAMES.get(port)
                db.add(ScanPort(scan_id=ctx.scan_id, port=port, state="open", service=name,
                                details={"service_guess": name is not None, "tls": None, "http": None, "notes": []}))
        db.commit()


def save_technologies(ctx: ScanContext, techs: list[dict]) -> None:
    from app.models.scan import ScanTechnology
    with _sessions(ctx)() as db:
        db.query(ScanTechnology).filter_by(scan_id=ctx.scan_id).delete()
        for item in techs:
            db.add(ScanTechnology(scan_id=ctx.scan_id, name=item["name"], category=item["category"], version=item["version"],
                                  source=item["source"], evidence=item["evidence"], port=item.get("port")))
        db.commit()


def save_findings(ctx: ScanContext, findings: list) -> None:
    """Replace the saved findings of this scan with the merged list (called after every engine, so a stop keeps them)."""
    from app.models.scan import ScanFinding
    with _sessions(ctx)() as db:
        db.query(ScanFinding).filter_by(scan_id=ctx.scan_id).delete()
        for item in findings:
            data = item.as_dict()
            db.add(ScanFinding(scan_id=ctx.scan_id, fingerprint=data["fingerprint"], kind=data["kind"], check_id=data["check_id"][:120],
                               title=data["title"], location=data["location"][:300], port=data["port"], severity=data["severity"],
                               confidence=data["confidence"], group=data["group"], you_have=data["you_have"],
                               you_should_have=data["you_should_have"], cve_id=data["cve_id"], cvss_score=data["cvss_score"],
                               cvss_vector=data["cvss_vector"], affected_range=data["affected_range"], first_fixed=data["first_fixed"],
                               why=data["why"], how_to_fix=data["how_to_fix"], evidence=data["evidence"], caveat=data["caveat"],
                               sources=data["sources"], details=data["details"]))
        db.commit()


def save_observations(ctx: ScanContext, kind: str, rows: list[dict]) -> None:
    from app.models.scan import ScanObservation
    with _sessions(ctx)() as db:
        db.query(ScanObservation).filter_by(scan_id=ctx.scan_id, kind=kind).delete()
        for row in rows:
            db.add(ScanObservation(scan_id=ctx.scan_id, kind=kind, key=row["key"][:253], status=row["status"], data=row.get("data")))
        db.commit()


# --- Steps ------------------------------------------------------------------------------------------------

def _web_endpoint(probes):
    """The one web endpoint used for the exposed-file checks: https on 443, else any https, else http on 80, else any."""
    webs = [p for p in probes if p.http]
    for pick in (lambda p: p.port == 443 and p.http["over_tls"], lambda p: p.http["over_tls"],
                 lambda p: p.port == 80, lambda p: True):
        for probe in webs:
            if pick(probe):
                return probe.port, probe.http["over_tls"]
    return None


def web_target(ctx: ScanContext, state: ScanState) -> tuple | None:
    """(ip, port, tls, host) that the web checks talk to."""
    if state.target is not None:
        return state.target
    endpoint = _web_endpoint(state.probes)
    return None if endpoint is None else (ctx.ip, endpoint[0], endpoint[1], ctx.domain)


# gates after which asking for more pages would only produce false "not found"
NO_FURTHER_REQUESTS = ("no_answer", "redirects_elsewhere", "too_many_redirects")


async def visit_site(ctx: ScanContext, state: ScanState, guard) -> None:
    """Look at the page visitors see: follow safe same-site redirects, and record whether we really saw it (step "page")."""
    endpoint = _web_endpoint(state.probes)
    if endpoint is None:
        state.steps["page"] = {"state": "not_applicable", "reason": "no_web_server"}
        return
    probe = next(p for p in state.probes if p.port == endpoint[0] and p.http)
    page = probe.web
    if page is not None:
        kind = await state.pacer.observe(page.status, page.headers, page.body)
        if kind == pacing.RATE_LIMITED and not state.pacer.tripped:      # asked to slow down: wait (done) and ask once more
            guard.check()
            page = await detect_versions.fetch_page(ctx.ip, probe.port, ctx.domain, endpoint[1]) or page
            probe.web = page
    followed = None
    if page is not None:
        followed = await web_page.follow(page, host=ctx.domain, ip=ctx.ip, port=probe.port, tls=endpoint[1], verified=ctx.domain, fetch_page=detect_versions.fetch_page,
                                         resolve=ctx.resolve, open_ports=state.ports.open, guard=guard)
        state.followed = followed
        state.target = (followed.ip, followed.port, followed.tls, followed.host)
        if followed.hops:
            probe.redirected_from, probe.web = probe.web, followed.page
    state.gate = web_page.gate(followed.page if followed else None, followed.stopped if followed else None)
    detail = {"host": followed.host if followed else ctx.domain, "redirects": followed.hops if followed else [], "status": followed.page.status if followed else None}
    if followed is not None and followed.target:
        detail["not_followed"] = followed.target
    if state.gate is None:
        # a login page that loads normally IS what visitors see: it is checked, and we say that what is behind it was not
        detail["login_page"] = web_page.looks_like_login(followed.page) or bool(followed.hops and web_page.LOGIN_PATH.search(urlsplit(followed.hops[-1]).path))
        state.steps["page"] = {"state": "ok", **detail}
    else:
        state.steps["page"] = {"state": "could_not_check", "reason": state.gate, **detail}


async def still_answers(ip: str, port: int) -> bool:
    """After the port scan: can we still connect to a port that was open a moment ago? If not, something started to block us."""
    for _ in range(2):
        try:
            _, writer = await netio.open_connection(ip, port, timeout=2.0)
        except (asyncio.TimeoutError, OSError):
            await asyncio.sleep(1.0)
            continue
        await netio.close(writer)
        return True
    return False


async def run(ctx: ScanContext, state: ScanState, guard) -> None:
    ports = tuple(ctx.ports) if ctx.ports else ports_for(ctx.scan_type)
    rules = detect_tech.load_rules()

    async def stage(name: str, work):
        """Run one step: label it, check the guard, and turn a failure into 'could not check'."""
        state.current = name
        guard.check()
        ctx.progress(name, f"{STEP_LABELS[name]}…")
        try:
            with scan_pace.timed(state.timings, name, state.began):
                return await work()
        except (ScanStopped, asyncio.CancelledError):
            state.steps[name] = {"state": "stopped"}
            raise
        except Exception as error:
            failure_log.record("scan-worker", f"scan_step:{name}", error, scan_id=ctx.scan_id)
            state.steps[name] = {"state": "could_not_check", "reason": "unexpected_error"}
            return None

    # 1. ports
    last_text = [0.0]

    def port_progress(results):
        if time.monotonic() - last_text[0] >= 1.0:
            last_text[0] = time.monotonic()
            ctx.progress("ports", f"Scanning ports… {results.done} / {results.total}")

    async def ports_step():
        try:
            await detect_ports.scan_ports(ctx.ip, ports, state.ports, guard=guard, progress=port_progress)
        finally:
            if state.ports.open:
                save_open_ports(ctx, state.ports.open)  # kept even if the step is stopped
        found = state.ports
        if found.could_not_check:
            step = {"state": "could_not_check", "reason": "too_many_connection_errors"}
        elif not found.open and found.filtered > found.closed:
            step = {"state": "could_not_check", "reason": "no_answer"}      # nothing answered at all: down, or a firewall dropping us
        elif found.open and not await still_answers(ctx.ip, 443 if 443 in found.open else found.open[0]):
            step = {"state": "could_not_check", "reason": pacing.BLOCKED_REASON}      # open a moment ago, silent now: "closed" counts cannot be trusted
        else:
            step = {"state": "ok"}
        state.steps["ports"] = {**step, **found.summary(), "closed_ports": sorted(found.closed_ports)}

    await stage("ports", ports_step)
    ports_step_result = state.steps.get("ports", {})
    ports_ok = ports_step_result.get("state") == "ok" or bool(state.ports.open and ports_step_result.get("reason") == pacing.BLOCKED_REASON)

    # 2. versions (needs the open ports)
    async def versions_step():
        await detect_versions.probe_ports(ctx.ip, state.ports.open, ctx.domain,
                                          store=lambda probe: (state.probes.append(probe), save_probe(ctx, probe)), guard=guard)
        state.steps["versions"] = {"state": "ok", "probed": len(state.probes),
                                   "unanswered": sorted(p.port for p in state.probes if not detect_versions.answered(p))}

    if not ports_ok:
        state.steps["versions"] = {"state": "skipped", "reason": "ports_not_checked"}
    elif not state.ports.open:
        state.steps["versions"] = {"state": "not_applicable", "reason": "no_open_ports"}
    else:
        await stage("versions", versions_step)
        if state.steps.get("versions", {}).get("state") != "ok" and state.probes:
            state.steps["versions"]["probed"] = len(state.probes)

    state.cdn = cdn_module.detect(state.probes)      # from this site's own first answers (before following redirects)
    if not ports_ok:
        state.steps["page"] = {"state": "skipped", "reason": "ports_not_checked"}
    else:
        await stage("page", lambda: visit_site(ctx, state, guard))
    state.cdn = state.cdn or cdn_module.detect(state.probes)
    ptr: list = []
    ptr_failed = False
    name = shared_hosting.reverse_name(ctx.ip)
    if ports_ok and name:
        try:
            ptr = await detect_dns.lookup(name, "PTR")
        except Exception:
            ptr_failed = True      # no answer: nothing is assumed about the hosting
    state.hosting = {**shared_hosting.detect(ptr, state.ports.open, ctx.hosting_override), "reverse_names": [netio.clean_text(n, 200) for n in ptr[:4]], "lookup_failed": ptr_failed}

    # 3. technologies (from the pages already fetched, plus a few known files)
    pages = [p.web for p in state.probes if p.web]

    async def tech_step():
        if not pages:
            state.steps["technologies"] = {"state": "not_applicable", "reason": "no_web_page"}
            return
        found_all = [detect_tech.detect(rules, page, port=page.port) for page in pages]
        endpoint = web_target(ctx, state)
        wanted = detect_tech.file_paths_needed(rules, {item["name"] for items in found_all for item in items if item["version"]})
        if wanted and endpoint and state.gate not in NO_FURTHER_REQUESTS:
            fetch = state.pacer.wrap(detect_exposed.make_fetcher(*endpoint, timeout=settings.scan_http_request_timeout_seconds))
            files = {}
            for path in wanted:
                guard.check()
                response = await fetch(path)
                if response is not None and response.status == 200:
                    files[path] = response.body.decode("utf-8", "replace")
            if files:
                found_all = [detect_tech.detect(rules, page, files=files, port=page.port) for page in pages]
        state.technologies = detect_tech.merge(*found_all)
        save_technologies(ctx, state.technologies)
        state.steps["technologies"] = {"state": "ok", "found": len(state.technologies), "rules_skipped": rules.skipped}
        state.hosting = shared_hosting.on_platform(state.hosting, state.technologies)

    if not ports_ok:
        state.steps["technologies"] = {"state": "skipped", "reason": "ports_not_checked"}
    else:
        await stage("technologies", tech_step)

    # 4. exposed files
    async def exposed_step():
        endpoint = web_target(ctx, state)
        if endpoint is None:
            state.steps["exposed"] = {"state": "not_applicable", "reason": "no_web_server"}
            return
        if state.gate in NO_FURTHER_REQUESTS or state.pacer.tripped:
            state.steps["exposed"] = {"state": "could_not_check", "reason": pacing.BLOCKED_REASON if state.pacer.tripped else state.gate, "checked": 0}
            return
        fetch = state.pacer.wrap(scan_pace.sampled(detect_exposed.make_fetcher(*endpoint, timeout=settings.scan_http_request_timeout_seconds), state.answer_times))
        result = await detect_exposed.check_exposed(fetch, guard=guard)
        save_observations(ctx, "exposed_file", result.observations)
        state.exposed_rows = list(result.observations)
        state.observations["exposed_file"] = len(result.observations)
        reason = pacing.BLOCKED_REASON if state.pacer.tripped else result.reason()
        state.steps["exposed"] = {"state": "could_not_check", "reason": reason} if reason else {"state": "ok"}
        state.steps["exposed"].update(checked=result.checked, failed=result.failed, exposed=len(result.observations), refused=result.refused,
                                      blocked=result.blocked, unavailable=result.unavailable,
                                      not_seen=sorted(result.not_seen), refused_paths=sorted(result.refused_paths))

    if not ports_ok:
        state.steps["exposed"] = {"state": "skipped", "reason": "ports_not_checked"}
    else:
        await stage("exposed", exposed_step)

    state.notes = scan_notes.build(ctx.domain, ports_ok=ports_ok, open_ports=state.ports.open, probes=state.probes, cdn=state.cdn, steps=state.steps,
                                    technologies=state.technologies, hosting=state.hosting)

    # 5. DNS / email
    async def dns_step():
        rows = await detect_dns.check_dns(ctx.domain, guard=guard)
        save_observations(ctx, "dns", rows)
        unchecked = [r["key"] for r in rows if r["status"] == "could_not_check"]
        state.steps["dns"] = ({"state": "could_not_check", "unchecked": unchecked} if unchecked else {"state": "ok"})

    await stage("dns", dns_step)

    # 6. subdomains (list only)
    async def subdomains_step():
        result = await detect_subdomains.list_subdomains(ctx.domain, _sessions(ctx))
        if result.get("error") is not None:      # crt.sh failed twice, even when a saved answer can be shown: kept visible in Scan health
            failure_log.record("scan-worker", "subdomain_lookup", result["error"], scan_id=ctx.scan_id)
        if result["status"] == "listed":
            save_observations(ctx, "subdomain", [{"key": n, "status": "listed", "data": None} for n in result["names"]])
            state.observations["subdomain"] = len(result["names"])
            state.steps["subdomains"] = {"state": "ok", "found": len(result["names"]), **({"from_date": result["from_date"]} if result.get("from_date") else {})}
        else:
            state.steps["subdomains"] = {"state": "could_not_check", "reason": result.get("reason")}

    await stage("subdomains", subdomains_step)

    # 7+. IDENTIFY engines: they use only what the steps above found, and only the one pinned IP.
    # An engine marked `parallel` (Nuclei) starts first and runs at the same time as the others, so a slow database or a long
    # template run never adds up. Its results are merged when it finishes; a stop cancels it with everything else.
    _engine_names()

    def publish(items):
        """Partial results: shown on the page as soon as an engine has them, before it finishes (a slow database never blocks)."""
        save_findings(ctx, finding_format.merge(state.findings + shared_hosting.apply(list(items), state.hosting)))

    async def run_engine_step(item):
        result = await engines.run_engine(item, ctx, state, guard)
        state.steps[item.name] = {"state": result.state, **result.detail}
        state.findings = zap_findings.reconcile(finding_format.merge(state.findings + shared_hosting.apply(result.findings, state.hosting)), state.steps)
        save_findings(ctx, state.findings)

    async def run_beside(item, wait_for):
        """A parallel engine; on a slow site it first waits for `wait_for` to end (however that ends)."""
        if wait_for is not None:
            await asyncio.wait([wait_for])
        with scan_pace.timed(state.timings, item.name, state.began):
            await run_engine_step(item)

    state.publish = publish
    state.pace = scan_pace.judge(state.answer_times, state.pacer.pushbacks)
    background: dict[str, asyncio.Task] = {}
    try:
        for item in sorted(engines.registered(), key=lambda e: e.waits_when_slow is not None):      # the waited-for ones start first
            if not ports_ok:
                state.steps[item.name] = {"state": "skipped", "reason": "ports_not_checked"}
            elif getattr(item, "parallel", False):
                wait_for = background.get(item.waits_when_slow) if state.pace["slow"] else None
                background[item.name] = asyncio.create_task(run_beside(item, wait_for))
        for item in engines.registered():
            if ports_ok and not getattr(item, "parallel", False):
                await stage(item.name, lambda item=item: run_engine_step(item))
        for name, task in background.items():
            if not task.done():
                state.current = name
                ctx.progress(name, f"{STEP_LABELS[name]}\u2026")
            try:
                await task
            except (ScanStopped, asyncio.CancelledError):
                state.steps[name] = {"state": "stopped"}
                raise
            except Exception:
                state.steps[name] = {"state": "could_not_check", "reason": "unexpected_error"}
    except BaseException:
        for name, task in background.items():
            task.cancel()
        await asyncio.gather(*background.values(), return_exceptions=True)
        for name, task in background.items():
            if name not in state.steps:
                state.steps[name] = {"state": "stopped"}
        raise
    state.current = None
