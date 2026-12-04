"""The ZAP baseline engine without a real ZAP: alert mapping, redaction, dedupe with built-in findings, the "never fixed unless it
looked" rule, the one-at-a-time slot, and every way the engine refuses or reports "could not check"."""
import asyncio
import json
import time
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services import coverage, engine_config, engine_nuclei, engine_zap_baseline as eng, finding as fmt, finding_states, zap_findings, zap_lock, zap_runner
from app.services.scan_guard import ScanStopped
from app.services.zap_slot import ZapSlot

RULES = zap_findings.load_rules()


def alert(plugin="10038", name="Content Security Policy (CSP) Header Not Set", url="http://shop.example/", confidence="High",
          risk="Medium", param="", evidence="", method="GET", message="1"):
    return {"pluginId": plugin, "name": name, "url": url, "confidence": confidence, "risk": risk, "param": param,
            "evidence": evidence, "method": method, "messageId": message}


def one(a, status=200):
    groups, _ = zap_findings.group_alerts([a], "shop.example", RULES)
    (key, items), = groups.items()
    return zap_findings.to_finding(key, items, "shop.example", RULES, status)


# --- mapping ---------------------------------------------------------------------------------------------------------------------------
def test_a_header_rule_takes_the_built_in_wording_and_severity_and_is_confirmed():
    found = one(alert())
    assert (found.confidence, found.severity, found.location) == ("confirmed", "low", "shop.example:80")   # not ZAP's "Medium"
    assert found.details["equivalent_to"] == "header:csp-missing" and found.check_id == "zap:10038"
    assert found.title == "No Content Security Policy"


@pytest.mark.parametrize("confidence, status", [("Low", 200), ("High", 404), ("High", None)])
def test_low_confidence_or_an_error_page_needs_checking(confidence, status):
    found = one(alert(confidence=confidence), status)
    assert found.confidence == "possible" and found.group == "needs_checking" and "ZAP's confidence" in found.caveat


def test_every_other_rule_needs_checking_even_with_high_confidence():
    found = one(alert("10202", "Absence of Anti-CSRF Tokens", confidence="High"))
    assert found.confidence == "possible" and not found.scored


def test_a_different_variant_of_a_rule_is_not_treated_as_the_built_in_check():
    found = one(alert(name="Content Security Policy (CSP) Report-Only Header Found"))
    assert "equivalent_to" not in found.details and found.confidence == "possible"


def test_an_unmapped_rule_gets_a_generic_title_and_is_marked():
    found = one(alert("99999", "Something new", risk="High"))
    assert found.details["unmapped"] and found.confidence == "possible" and "99999" in found.title and found.severity == "high"


def test_rules_that_only_describe_the_site_are_not_findings():
    assert one(alert("10109", "Modern Web Application")) is None


def test_cookie_and_server_findings_use_the_built_in_locations():
    cookie = one(alert("10054", "Cookie without SameSite Attribute", param="sid"))
    assert cookie.location == "shop.example:80 cookie sid"
    server = one(alert("10036", 'Server Leaks Version Information via "Server" HTTP Response Header Field', evidence="nginx/1.18.0"))
    assert server.location == "shop.example:80 server header" and server.details["equivalent_to"] == "disclosure:version"
    plain = one(alert("10036", "Server Leaks Information", evidence="nginx"))
    assert "equivalent_to" not in plain.details


def test_alerts_about_other_hosts_and_zaps_false_positives_are_dropped():
    groups, dropped = zap_findings.group_alerts([alert(url="http://evil.example/"), alert(confidence="False Positive"),
                                                 alert(plugin="x"), "junk"], "shop.example", RULES)
    assert groups == {} and dropped == 4


def test_many_pages_become_one_finding():
    alerts = [alert(url=f"http://shop.example/p{i}") for i in range(7)]
    groups, _ = zap_findings.group_alerts(alerts, "shop.example", RULES)
    (key, items), = groups.items()
    assert zap_findings.to_finding(key, items, "shop.example", RULES, 200).you_have == "Seen on 7 pages"


def test_the_built_in_finding_and_zap_merge_into_one_with_both_sources():
    built_in = engine_config.build("header:csp-missing", "shop.example:80", port=80)
    merged = fmt.merge([one(alert()), built_in])
    assert len(merged) == 1 and merged[0].check_id == "header:csp-missing"
    assert merged[0].sources == ["snwebshield", "zap"] and merged[0].severity == "low" and merged[0].confidence == "confirmed"
    assert merged[0].evidence.startswith("GET /")


# --- safe evidence -----------------------------------------------------------------------------------------------------------------------
SECRETS = ("hunter2", "abcdef1234567890abcdef1234567890", "bob@example.com", "eyJhbGciOi.eyJzdWIiOi.c2ln", "s3ss10nValue")


def test_evidence_never_carries_values_tokens_or_addresses():
    found = one(alert("10202", "Absence of Anti-CSRF Tokens",
                      url="http://shop.example/reset/abcdef1234567890abcdef1234567890;jsessionid=s3ss10nValue?token=hunter2&u=bob@example.com",
                      evidence='<form action="/x"><input value="hunter2">password=hunter2 eyJhbGciOi.eyJzdWIiOi.c2ln bob@example.com'))
    text = json.dumps(found.as_dict())
    assert not any(secret in text for secret in SECRETS)
    assert "token=…" in found.evidence and "[removed]" in found.evidence


def test_rules_not_marked_for_a_snippet_store_only_the_request_line():
    for plugin in ("10027", "10062", "10097", "99999"):
        found = one(alert(plugin, "x", evidence="4111 1111 1111 1111 secret words"))
        assert "secret words" not in found.evidence and found.evidence.startswith("GET / → HTTP 200")


# --- fixed / recheck rules ----------------------------------------------------------------------------------------------------------------
def test_a_zap_finding_is_only_fixed_when_the_zap_step_finished_and_cannot_be_rechecked_alone():
    done = {"zap": {"state": "ok"}, "page": {"state": "ok"}, "ports": {"state": "ok"}}
    assert finding_states.step_finished_ok(done, "zap:10202", "shop.example:80")
    for state in ("could_not_check", "skipped", "stopped"):
        assert not finding_states.step_finished_ok({**done, "zap": {"state": state}}, "zap:10202", "shop.example:80")
    assert not finding_states.step_finished_ok({**done, "page": {"state": "could_not_check"}}, "zap:10202", "shop.example:80")
    assert not finding_states.recheckable("zap:10202")


# --- scope -----------------------------------------------------------------------------------------------------------------------------------
def test_scope_is_the_one_host_and_dangerous_links_are_excluded():
    import re
    scope, excluded = re.compile(eng.host_regex("shop.example")), re.compile(eng.excluded_regex("shop.example"))
    assert scope.match("https://shop.example/a") and not scope.match("https://shop.example.evil.test/a")
    assert not scope.match("https://sub.shop.example/")
    for path in ("/logout", "/account/Delete?id=1", "/sign-out", "/cart/checkout", "/pay/payment", "/unsubscribe"):
        assert excluded.match("https://shop.example" + path), path
    assert not excluded.match("https://shop.example/products")


class RecordingApi:
    def __init__(self, post_form="false"):
        self.calls, self.post_form = [], post_form

    async def acall(self, component, kind, name, **params):
        self.calls.append((component, kind, name, params))
        if kind == "view" and name.startswith("option"):
            return {name: self.post_form if name == "optionPostForm" else "false"}
        return {"Result": "OK"}


def test_configuration_turns_form_submission_off_and_limits_the_rate():
    api = RecordingApi()
    asyncio.run(eng.configure(api, "shop.example", 5))
    names = {c[2]: c[3] for c in api.calls}
    assert names["setOptionPostForm"] == {"Boolean": "false"} and names["setOptionProcessForm"] == {"Boolean": "false"}
    assert names["addRateLimitRule"]["requestsPerSecond"] == settings.zap_requests_per_second
    assert not any(c[0] == "ascan" for c in api.calls)      # passive only: nothing from the attack API is ever called


def test_if_form_submission_cannot_be_confirmed_off_nothing_is_crawled():
    with pytest.raises(zap_runner.ZapError) as error:
        asyncio.run(eng.configure(RecordingApi(post_form="true"), "shop.example", 5))
    assert error.value.code == "form_submission_not_off"


# --- the one slot ---------------------------------------------------------------------------------------------------------------------------
def test_only_one_zap_at_a_time_and_the_slot_is_freed(tmp_path):
    first, second = ZapSlot(tmp_path / "slot"), ZapSlot(tmp_path / "slot")
    assert first.try_acquire() and not second.try_acquire()
    assert asyncio.run(second.acquire(0.2, pause=0.05)) is False
    first.release()
    assert second.try_acquire()
    second.release()


def test_waiting_for_the_slot_stops_with_the_scan_guard(tmp_path):
    first = ZapSlot(tmp_path / "slot")
    first.try_acquire()

    class Guard:
        def check(self):
            raise ScanStopped("verification_lost")
    with pytest.raises(ScanStopped):
        asyncio.run(ZapSlot(tmp_path / "slot").acquire(30, Guard()))
    first.release()


# --- the engine's refusals ---------------------------------------------------------------------------------------------------------------------
PROBE = SimpleNamespace(port=80, http={"over_tls": False, "status": 200, "headers": {}})


def run(domain="shop.example", probes=(PROBE,), guard=None):
    ctx = SimpleNamespace(domain=domain, ip="93.184.216.34", scan_id="t")
    return asyncio.run(eng.ZapBaselineEngine().run(ctx, SimpleNamespace(probes=list(probes)), guard))


@pytest.fixture
def ready(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "zap_enabled", True)
    monkeypatch.setattr(settings, "zap_work_dir", tmp_path / "runs")
    monkeypatch.setattr(settings, "zap_log_dir", tmp_path / "logs")
    monkeypatch.setattr(zap_lock, "verified_install", lambda: None)

    async def passing(guard=None, **kwargs):
        return {"ok": True, "failed": [], "at": 1.0}
    monkeypatch.setattr(engine_nuclei, "wait_for_selftest", passing)

    def no_zap(*a, **k):
        raise AssertionError("ZAP must not be started")
    monkeypatch.setattr(zap_runner, "ZapDaemon", no_zap)
    return monkeypatch


def test_switched_off_means_skipped(monkeypatch):
    monkeypatch.setattr(settings, "zap_enabled", False)
    assert (run().state, run().detail["reason"]) == ("skipped", "disabled")


def test_scanme_and_configured_test_targets_are_never_scanned(ready):
    for domain in ("scanme.nmap.org", *settings.approved_test_targets):
        assert run(domain).detail["reason"] == "test_target"


def test_no_web_server_is_not_applicable(ready):
    assert run(probes=()).state == "not_applicable"


@pytest.mark.parametrize("code, state, reason", [("zap_not_installed", "skipped", "not_installed"),
                                                 ("zap_hash_mismatch", "could_not_check", "zap_hash_mismatch")])
def test_an_absent_install_is_skipped_and_a_changed_one_is_refused(ready, code, state, reason):
    def bad():
        raise zap_lock.LockError(code)
    ready.setattr(zap_lock, "verified_install", bad)
    result = run()
    assert (result.state, result.detail["reason"]) == (state, reason)


def test_a_failed_selftest_keeps_zap_off(ready):
    async def failing(guard=None, **kwargs):
        return {"ok": False, "failed": ["firewall"], "at": 1.0}
    ready.setattr(engine_nuclei, "wait_for_selftest", failing)
    result = run()
    assert result.state == "could_not_check" and result.detail["selftest"] == ["firewall"]


def test_a_busy_slot_is_could_not_check(ready):
    ready.setattr(settings, "zap_slot_wait_seconds", 0)
    holder = ZapSlot()
    assert holder.try_acquire()
    try:
        assert run().detail["reason"] == "zap_busy"
    finally:
        holder.release()


def test_too_little_scan_time_left_means_zap_is_not_started(ready):
    guard = SimpleNamespace(deadline=time.monotonic() + 80, _clock=time.monotonic, check=lambda: None)
    result = run(guard=guard)
    assert (result.state, result.detail["reason"]) == ("could_not_check", "budget")


# --- results of a run -----------------------------------------------------------------------------------------------------------------------------
class FakeProxy:
    summary_value: dict = {}

    def __init__(self, **kwargs):
        self.url = "http://127.0.0.1:1"

    async def start(self):
        pass

    async def stop(self):
        pass

    def summary(self):
        return FakeProxy.summary_value


class FakeDaemon:
    stopped = 0

    def __init__(self, *a, **k):
        self.api, self.version = object(), "2.17.1"

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        FakeDaemon.stopped += 1
        return False


def scan(ready, *, urls=3, cut=(), allowed=3, refused=None, crawl_error=None, methods=None, count_error=None, pages=2):
    ready.setattr(zap_runner, "ZapDaemon", FakeDaemon)
    ready.setattr(eng.ZapBaselineEngine, "proxy_factory", staticmethod(FakeProxy))
    FakeProxy.summary_value = {"allowed": allowed, "refused": 0, "refused_reasons": refused or {}}

    async def nothing(*a, **k):
        pass

    async def crawl(*a, **k):
        if crawl_error:
            raise crawl_error
        return {"urls": urls, "cut": list(cut)}

    async def collect(*a, **k):
        return {"findings": [one(alert())], "alerts": 1, "dropped": 0, "unmapped_rules": []}
    async def sent(api, guard=None, seen=None):
        if count_error:
            raise count_error
        seen.update(f"http://shop.example/{n}" for n in range(pages))
        return methods or {"GET": 3}
    ready.setattr(eng, "request_methods", sent)
    ready.setattr(eng, "configure", nothing)
    ready.setattr(eng, "crawl", crawl)
    ready.setattr(eng, "collect", collect)
    return run()


def test_a_finished_crawl_is_ok(ready):
    result = scan(ready)
    assert result.state == "ok" and len(result.findings) == 1


@pytest.mark.parametrize("kwargs, reason", [
    ({"cut": ["crawl_time_limit"], "pages": 0}, "crawl_time_limit"),
    ({"cut": ["crawl_time_limit", "passive_rules_time_limit"]}, "crawl_time_limit"),
    ({"cut": ["passive_rules_time_limit"]}, "passive_rules_time_limit"),
    ({"cut": ["crawl_time_limit"], "refused": {"too_many_connections": 1}}, "crawl_connection_limit"),
    ({"methods": {"GET": 3, "POST": 1}}, "unexpected_request_method"),
    ({"urls": 0}, "no_answer"),
    ({"allowed": 0}, "no_answer"),
    ({"refused": {"too_many_connections": 4}}, "crawl_connection_limit"),
    ({"refused": {"upstream_unreachable": 1}}, "site_stopped_answering"),
    ({"crawl_error": zap_runner.ZapError("api_unreachable")}, "api_unreachable"),
])
def test_anything_unfinished_is_could_not_check_never_ok(ready, kwargs, reason):
    result = scan(ready, **kwargs)
    assert (result.state, result.detail["reason"]) == ("could_not_check", reason)


def test_a_stop_from_the_guard_ends_zap_and_propagates(ready):
    FakeDaemon.stopped = 0
    with pytest.raises(ScanStopped):
        scan(ready, crawl_error=ScanStopped("verification_lost"))
    assert FakeDaemon.stopped == 1


# --- version alerts never show twice ----------------------------------------------------------------------------------------------------------
from app.services.finding import Finding


def version_alert(name="nginx Version with Known Vulnerabilities", evidence="nginx/1.18.0"):
    return one(alert("20020", name, evidence=evidence, risk="High", confidence="Medium"))


def cve(number="CVE-2021-23017", have="nginx 1.18.0", check=None):
    return Finding(kind="vulnerability", check_id=check or f"cve:{number}", title="t", location="shop.example:80", severity="high",
                   cve_id=None if check else number, you_have=have, port=80, sources=["nvd"])


def disclosure():
    return engine_config.build("disclosure:version", "shop.example:80 server header", port=80, you_have="nginx/1.18.0")


CHECKED = {"vulnerabilities": {"state": "ok", "software_checked": [{"label": "nginx", "version": "1.18.0"}]}}


def test_a_version_alert_merges_into_our_vulnerability_findings_as_a_second_source():
    for ours in ([cve(), cve("CVE-2022-41741")], [cve(check="cve-group:nginx", have="nginx 1.18.0 (package version 1.18.0-6ubuntu14)")]):
        result = zap_findings.reconcile(ours + [version_alert()], CHECKED)
        assert len(result) == len(ours) and all("zap" in f.sources for f in result)
        assert zap_findings.reconcile(result, CHECKED) == result                      # safe to run again


def test_when_we_checked_and_found_nothing_open_it_joins_the_version_disclosure_and_says_so():
    result = zap_findings.reconcile([disclosure(), version_alert()], CHECKED)
    assert [f.check_id for f in result] == ["disclosure:version"] and result[0].sources == ["snwebshield", "zap"]
    assert "ZAP also flags nginx 1.18.0" in result[0].caveat


def test_when_we_did_not_check_that_version_zaps_finding_stays():
    for steps in ({}, {"vulnerabilities": {"state": "could_not_check", "software_checked": []}},
                  {"vulnerabilities": {"software_checked": [{"label": "nginx", "version": "1.20.0"}]}}):
        result = zap_findings.reconcile([disclosure(), version_alert()], steps)
        assert [f.check_id for f in result] == ["disclosure:version", "zap:20020:nginx"]
    assert zap_findings.reconcile([cve(have="nginx 1.18.1"), version_alert()], {})[1].check_id == "zap:20020:nginx"


def test_two_products_on_one_port_stay_two_findings():
    alerts = [alert("20020", "nginx Version with Known Vulnerabilities", evidence="nginx/1.18.0"),
              alert("20020", "PHP Version with Possible Known Vulnerabilities", evidence="PHP/7.4.3")]
    groups, _ = zap_findings.group_alerts(alerts, "shop.example", RULES)
    ids = sorted(zap_findings.to_finding(k, v, "shop.example", RULES, 200).check_id for k, v in groups.items())
    assert ids == ["zap:20020:nginx", "zap:20020:php"]


def test_a_zap_finding_folded_into_another_is_never_called_fixed():
    folded = zap_findings.reconcile([cve(), version_alert()], CHECKED)
    assert finding_states.merged_away(folded, "zap:20020:nginx", "shop.example:80")
    merged = fmt.merge([one(alert()), engine_config.build("header:csp-missing", "shop.example:80", port=80)])
    assert finding_states.merged_away(merged, "zap:10038", "shop.example:80")
    assert not finding_states.merged_away(merged, "zap:10202", "shop.example:80")


class HistoryApi:
    """core/view/messages over a fixed history; answers with more than `fits` messages are "too large"."""

    def __init__(self, methods, fits=1000):
        self.methods, self.fits, self.asked = methods, fits, []

    async def acall(self, component, kind, name, *, start, count, max_bytes=None):
        self.asked.append((start, count))
        page = self.methods[start:start + count]
        if len(page) > self.fits:
            raise zap_runner.ZapError("api_answer_too_large")
        return {"messages": [{"requestHeader": f"{m} http://shop.example/ HTTP/1.1"} for m in page]}


def test_a_large_history_is_counted_completely_in_smaller_pieces():
    api = HistoryApi(["GET"] * 45 + ["HEAD"] * 3 + ["POST"], fits=5)
    assert asyncio.run(eng.request_methods(api)) == {"GET": 45, "HEAD": 3, "POST": 1}
    assert max(count for _, count in api.asked) == eng.HISTORY_PAGE and min(count for _, count in api.asked) <= 5


def test_a_history_that_cannot_be_read_is_never_reported_as_counted(monkeypatch):
    with pytest.raises(zap_runner.ZapError):
        asyncio.run(eng.request_methods(HistoryApi(["GET"], fits=0)))
    monkeypatch.setattr(eng, "MAX_HISTORY", 40)
    with pytest.raises(zap_runner.ZapError) as error:
        asyncio.run(eng.request_methods(HistoryApi(["GET"] * 100)))
    assert error.value.code == "history_too_long"


def test_findings_survive_when_the_requests_cannot_be_counted(ready):
    result = scan(ready, count_error=zap_runner.ZapError("api_answer_too_large"))
    assert (result.state, result.detail["reason"]) == ("could_not_check", "requests_not_counted") and len(result.findings) == 1


def test_a_crawl_that_only_ran_out_of_time_is_partial_keeps_findings_and_fixes_nothing(ready):
    result = scan(ready, cut=["crawl_time_limit"], pages=7)
    assert result.state == "ok" and len(result.findings) == 1 and "reason" not in result.detail
    assert (result.detail["pages"], result.detail["partial"]) == (7, "crawl_time_limit")
    steps = {"zap": {"state": result.state, **result.detail}, "page": {"state": "ok"}, "ports": {"state": "ok"}}
    assert not finding_states.step_finished_ok(steps, "zap:10202", "shop.example:80")
    box = coverage.build({"steps": {**steps, "ports": {"state": "ok", "scanned": 1}, "page": {"state": "ok", "host": "shop.example"}}})
    assert [x["detail"] for x in box["checked"] if x["key"] == "zap"] == ["Checked 7 pages (partial \u2013 crawl time limit reached)"]
    assert not [x for x in box["not_checked"] if x["key"] == "zap"]


def test_a_complete_crawl_says_how_many_pages(ready):
    result = scan(ready, pages=1)
    assert "partial" not in result.detail
    box = coverage.build({"steps": {"ports": {"state": "ok", "scanned": 1}, "zap": {"state": "ok", **result.detail}}})
    assert [x["detail"] for x in box["checked"] if x["key"] == "zap"] == ["Checked 1 page"]


def test_only_html_pages_that_answered_count_as_pages_read():
    def message(line, status="200 OK", kind="text/html; charset=utf-8"):
        return {"requestHeader": line + "\r\nHost: x", "responseHeader": f"HTTP/1.1 {status}\r\nContent-Type: {kind}\r\n"}
    assert eng.page_address(message("GET https://shop.example/a#x HTTP/1.1")) == "https://shop.example/a"
    for other in (message("HEAD https://shop.example/ HTTP/1.1"), message("GET https://shop.example/ HTTP/1.1", "404 Not Found"),
                  message("GET https://shop.example/s.js HTTP/1.1", kind="application/javascript"), {}):
        assert eng.page_address(other) is None


def test_zaps_own_crawl_limit_is_never_shorter_than_ours(ready):
    """ZAP reports 100% when its own limit stops it, so a shorter limit there would pass off a cut crawl as complete."""
    given = {}

    async def configure(api, domain, minutes):
        given["minutes"] = minutes

    async def crawl(api, targets, guard, deadline, spider_seconds):
        given["seconds"] = spider_seconds
        return {"urls": 1, "cut": []}

    ready.setattr(settings, "zap_spider_minutes", 5)
    ready.setattr(eng, "budget_seconds", lambda guard, wanted: 280.0)      # the scan's own limit is closer than ZAP's
    scan(ready)
    ready.setattr(eng, "configure", configure)
    ready.setattr(eng, "crawl", crawl)
    assert run().state == "ok"
    assert given["seconds"] % 60 and given["minutes"] * 60 >= given["seconds"]


def test_zap_is_off_unless_it_is_switched_on():
    """Paused until the live HTTPS proof is done."""
    assert type(settings).model_fields["zap_enabled"].default is False
