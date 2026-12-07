"""The ZAP baseline engine: spider plus PASSIVE rules only. No attack requests, no form submission.

It refuses to run unless the pinned ZAP and Java verify and the self-test passed (zap_selftest.py), runs one ZAP at a time,
reaches only the scan's verified host at its pinned IP through a per-scan egress proxy (GET/HEAD for plain HTTP), and is
killed with its process tree when the scan guard stops the scan. Not running, or not finishing, is never "safe": the step is
`skipped` or `could_not_check`, and its findings are only ever called fixed after a step that finished `ok`. A crawl that only
ran out of time is `ok` but marked `partial`: its findings count, and nothing is called fixed because of it.
"""
import asyncio
import json
import math
import re
import time
from pathlib import Path

from app.core.config import settings
from app.services import egress_proxy, engine_nuclei, engines, netio, zap_findings, zap_lock, zap_runner, zap_selftest
from app.services.zap_slot import ZapSlot

NEVER_SCAN = ("scanme.nmap.org",)          # its owners permit port scanning only
# Addresses the spider never requests: following such a link can sign someone out, delete, pay or change something.
DEFAULT_EXCLUDED = ("logout", "log-out", "logoff", "signout", "sign-out", "delete", "remove", "destroy", "unsubscribe",
                    "checkout", "payment", "reset-password", "password-reset")
SAFETY_MARGIN_SECONDS = 60                  # ZAP must be finished well before the scan's own time limit
MIN_BUDGET_SECONDS = 90
MAX_ALERTS = 2000
MAX_STATUS_LOOKUPS = 150
HISTORY_PAGE = 20                           # messages per request: each carries its whole page, so the answers are large
HISTORY_ANSWER_BYTES = 32 * 1024 * 1024     # above the egress proxy's per-connection cap, so one message always fits
MAX_HISTORY = 5000


def host_regex(domain: str) -> str:
    return rf"^https?://{re.escape(domain)}(:\d+)?(/.*)?$"


def excluded_regex(domain: str, words=DEFAULT_EXCLUDED) -> str:
    return rf"(?i)^https?://{re.escape(domain)}(:\d+)?/.*({'|'.join(re.escape(w) for w in words)}).*$"


def budget_seconds(guard, wanted: float) -> float:
    """The time ZAP may use: its own limit, or less when the scan's time limit is closer."""
    deadline, clock = getattr(guard, "deadline", None), getattr(guard, "_clock", None)
    if deadline is None or clock is None:
        return wanted
    return min(wanted, deadline - clock() - SAFETY_MARGIN_SECONDS)


async def configure(api: zap_runner.ZapApi, domain: str, spider_minutes: int) -> None:
    """Scope, exclusions, passive-only spider settings and the request rate. Form settings are read back before crawling."""
    await api.acall("context", "action", "newContext", contextName="scan")
    await api.acall("context", "action", "includeInContext", contextName="scan", regex=host_regex(domain))
    await api.acall("context", "action", "excludeFromContext", contextName="scan", regex=excluded_regex(domain))
    await api.acall("spider", "action", "excludeFromScan", regex=excluded_regex(domain))
    await api.acall("pscan", "action", "setScanOnlyInScope", onlyInScope="true")
    await api.acall("pscan", "action", "setMaxAlertsPerRule", maxAlerts=settings.zap_max_alerts_per_rule)
    for name, value in (("setOptionPostForm", ("Boolean", "false")), ("setOptionProcessForm", ("Boolean", "false")),
                        ("setOptionThreadCount", ("Integer", 2)), ("setOptionMaxDepth", ("Integer", 5)),
                        ("setOptionMaxChildren", ("Integer", settings.zap_spider_max_children)),
                        ("setOptionMaxDuration", ("Integer", spider_minutes))):
        await api.acall("spider", "action", name, **{value[0]: value[1]})
    await api.acall("network", "action", "addRateLimitRule", description="snwebshield", enabled="true", matchRegex="true",
                    matchString=".*", requestsPerSecond=settings.zap_requests_per_second, groupBy="rule")
    for view in ("optionPostForm", "optionProcessForm"):
        answer = await api.acall("spider", "view", view)
        if [str(v).lower() for v in answer.values()] != ["false"]:
            raise zap_runner.ZapError("form_submission_not_off")


async def crawl(api: zap_runner.ZapApi, targets: list[str], guard, deadline: float, spider_seconds: float) -> dict:
    """Spider each target, then let the passive rules finish. Says whether anything was cut short."""
    urls, cut = set(), []
    for target in targets:
        started = time.monotonic()
        limit = min(deadline, started + spider_seconds)
        scan_id = (await api.acall("spider", "action", "scan", url=target + "/", contextName="scan", recurse="true",
                                   maxChildren=settings.zap_spider_max_children)).get("scan")
        while str((await api.acall("spider", "view", "status", scanId=scan_id)).get("status")) != "100":
            if guard is not None:
                guard.check()
            if time.monotonic() >= limit:
                await api.acall("spider", "action", "stop", scanId=scan_id)
                cut.append("crawl_time_limit")
                break
            await asyncio.sleep(1)
        if time.monotonic() - started >= spider_seconds - 3:      # ZAP's own maxDuration also reports 100 when it cuts off
            cut.append("crawl_time_limit")
        found = (await api.acall("spider", "view", "results", scanId=scan_id)).get("results")
        urls.update(str(u) for u in (found if isinstance(found, list) else []))
    while int((await api.acall("pscan", "view", "recordsToScan")).get("recordsToScan", 0)) > 0:
        if guard is not None:
            guard.check()
        if time.monotonic() >= deadline:
            cut.append("passive_rules_time_limit")
            break
        await asyncio.sleep(1)
    return {"urls": len(urls), "cut": sorted(set(cut))}


def page_address(message: dict) -> str | None:
    """The address, when this message is a page that was really read: a GET answered 2xx with HTML."""
    request = str(message.get("requestHeader") or "").split("\r\n", 1)[0].split(" ")
    response = str(message.get("responseHeader") or "")
    if len(request) < 2 or request[0] != "GET" or not re.match(r"HTTP/[\d.]+ 2\d\d", response):
        return None
    if not re.search(r"(?im)^content-type:\s*(text/html|application/xhtml\+xml)", response):
        return None
    return request[1].split("#", 1)[0]


async def request_methods(api: zap_runner.ZapApi, guard=None, pages: set | None = None) -> dict:
    """{"GET": n, ...} for every request in ZAP's own history (this run's private session: http and https alike).

    Read a few messages at a time because each one includes its page; a still-too-large answer halves the page size."""
    counts: dict = {}
    start, size = 0, HISTORY_PAGE
    while start < MAX_HISTORY:
        if guard is not None:
            guard.check()
        try:
            messages = (await api.acall("core", "view", "messages", start=start, count=size, max_bytes=HISTORY_ANSWER_BYTES)).get("messages")
        except zap_runner.ZapError as error:
            if error.code == "api_answer_too_large" and size > 1:
                size //= 2
                continue
            raise
        if not isinstance(messages, list) or not messages:
            return counts
        for message in messages:
            method = netio.clean_text(str(message.get("requestHeader") or "").split(" ", 1)[0], 12) or "?"
            counts[method] = counts.get(method, 0) + 1
            address = page_address(message)
            if pages is not None and address:
                pages.add(address)
        start += len(messages)
    raise zap_runner.ZapError("history_too_long")          # not all of it was read: never claim "GET only"


async def collect(api: zap_runner.ZapApi, domain: str, rules: dict) -> dict:
    """Alerts for our targets, turned into findings. The status of the representative response is looked up per finding."""
    page = (await api.acall("alert", "view", "alerts", start=0, count=MAX_ALERTS)).get("alerts")   # http and https; filtered to our host below
    alerts = page if isinstance(page, list) else []
    groups, dropped = zap_findings.group_alerts(alerts, domain, rules)
    findings, lookups = [], 0
    for key, instances in groups.items():
        status = None
        if not (rules.get(key[0]) or {}).get("ignore"):
            for index, alert in enumerate(instances[:3]):       # prefer an instance seen on a page that answered normally
                if lookups >= MAX_STATUS_LOOKUPS:
                    break
                lookups += 1
                found = await response_status(api, alert.get("messageId"))
                if index == 0:
                    status = found
                if str(found).startswith("2"):
                    status = found
                    instances = [alert] + [a for a in instances if a is not alert]
                    break
        finding = zap_findings.to_finding(key, instances, domain, rules, status)
        if finding is not None:
            findings.append(finding)
    unmapped = sorted({f.details["zap_rule"] for f in findings if f.details.get("unmapped")})
    return {"findings": findings, "alerts": len(alerts), "dropped": dropped, "unmapped_rules": unmapped}


async def response_status(api: zap_runner.ZapApi, message_id) -> int | None:
    if not str(message_id or "").isdigit():
        return None
    try:
        message = (await api.acall("core", "view", "message", id=message_id)).get("message") or {}
    except zap_runner.ZapError:
        return None
    match = re.match(r"HTTP/[\d.]+ (\d{3})", str(message.get("responseHeader") or ""))
    return int(match.group(1)) if match else None


class ZapBaselineEngine(engines.Engine):
    name = "zap"
    parallel = True
    waits_when_slow = "nuclei"
    label = "Checking your pages one by one"
    title = "Page-by-page web checks (ZAP)"
    proxy_factory = staticmethod(egress_proxy.EgressProxy)      # tests replace this to reach a loopback fixture

    async def collect(self, api, domain: str, rules: dict) -> dict:
        return await collect(api, domain, rules)                # the dev-only study tool also keeps the raw alerts

    async def run(self, ctx, state, guard) -> engines.EngineResult:
        if not settings.zap_enabled:
            return engines.EngineResult("skipped", [], {"reason": "disabled"})
        domain = ctx.domain
        if domain in NEVER_SCAN or domain in settings.approved_test_targets or settings.test_target_disabled(domain):
            return engines.EngineResult("skipped", [], {"reason": "test_target"})
        targets = engine_nuclei.web_targets(domain, state.probes)
        if not targets:
            return engines.EngineResult("not_applicable", [], {"reason": "no_web_server_on_80_or_443"})
        try:
            await asyncio.to_thread(zap_lock.verified_install)
        except zap_lock.LockError as error:
            if error.code in ("java_not_installed", "zap_not_installed"):
                return engines.EngineResult("skipped", [], {"reason": "not_installed"})
            return engines.EngineResult("could_not_check", [], {"reason": error.code})
        slot = ZapSlot()
        wait = min(settings.zap_slot_wait_seconds, max(0, budget_seconds(guard, 10_000) - MIN_BUDGET_SECONDS))
        if not await slot.acquire(wait, guard):
            return engines.EngineResult("could_not_check", [], {"reason": "zap_busy"})
        try:
            check = await engine_nuclei.wait_for_selftest(guard, ensure=zap_selftest.ensure)
            if check["failed"] == ["selftest_running"]:
                return engines.EngineResult("skipped", [], {"reason": "selftest_starting"})
            if not check["ok"]:
                return engines.EngineResult("could_not_check", [], {"reason": "selftest_failed", "selftest": check["failed"]})
            return await self._scan(ctx, targets, guard, check)
        finally:
            slot.release()

    async def _scan(self, ctx, targets: list[str], guard, check: dict) -> engines.EngineResult:
        budget = budget_seconds(guard, settings.zap_spider_minutes * 60 + settings.zap_passive_seconds + settings.zap_start_seconds)
        if budget < MIN_BUDGET_SECONDS:
            return engines.EngineResult("could_not_check", [], {"reason": "budget"})
        started = time.monotonic()
        deadline = started + budget
        log_path = Path(settings.zap_log_dir) / f"{ctx.scan_id}.jsonl"
        proxy = self.proxy_factory(host=ctx.domain, ip=ctx.ip, scan_id=ctx.scan_id, log_path=log_path)
        await proxy.start()
        detail: dict = {"mode": "baseline", "targets": targets, "proxy_log": str(log_path), "selftest_at": check.get("at")}
        try:
            uncounted, pages = None, set()
            try:
                async with zap_runner.ZapDaemon(proxy.url, guard) as zap:
                    detail["zap_version"] = zap.version
                    spider_seconds = min(settings.zap_spider_minutes * 60,
                                         max(30, deadline - time.monotonic() - settings.zap_passive_seconds)) / len(targets)
                    # ZAP's own limit is in whole minutes: rounded UP, so that our timer is the one that cuts and the cut is never missed
                    await configure(zap.api, ctx.domain, max(1, math.ceil(spider_seconds / 60)))
                    crawled = await crawl(zap.api, targets, guard, deadline, spider_seconds)
                    found = await self.collect(zap.api, ctx.domain, zap_findings.load_rules())
                    try:
                        methods = await request_methods(zap.api, guard, pages)
                    except zap_runner.ZapError as error:      # the findings are kept; the run is just not trusted as complete
                        methods, uncounted = {}, error.code
            except zap_runner.ZapError as error:
                detail.update(reason=error.code, proxy=proxy.summary())
                return engines.EngineResult("could_not_check", [], detail)
        finally:
            await proxy.stop()
        summary = proxy.summary()
        detail.update(requests_by_method=methods, urls=crawled["urls"], alerts=found["alerts"], findings=len(found["findings"]), dropped_results=found["dropped"],
                      unmapped_rules=found["unmapped_rules"], requests=summary["allowed"], proxy=summary,
                      seconds=round(time.monotonic() - started, 1))
        if not uncounted:
            detail["pages"] = len(pages)
        refused = summary["refused_reasons"]
        reason = None
        if uncounted:
            reason = "requests_not_counted"
            detail["count_error"] = uncounted
        elif set(methods) - {"GET", "HEAD"}:
            reason = "unexpected_request_method"          # the passive baseline must never send anything else
        elif not summary["allowed"] or not crawled["urls"]:
            reason = "no_answer"
        elif refused.get("too_many_connections"):
            reason = "crawl_connection_limit"
        elif refused.get("upstream_unreachable"):
            reason = "site_stopped_answering"
        elif crawled["cut"] == ["crawl_time_limit"] and pages:
            detail["partial"] = "crawl_time_limit"        # what was read was fully examined; the rest was never visited
        elif crawled["cut"]:
            reason = crawled["cut"][0]
        if reason:
            detail["reason"] = reason
            return engines.EngineResult("could_not_check", found["findings"], detail)
        return engines.EngineResult("ok", found["findings"], detail)
