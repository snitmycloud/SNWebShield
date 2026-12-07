"""The dev-only ZAP study tool: it may reach one local target and nothing else, never in production, and always leaves an audit entry."""
import asyncio
import ipaddress

import pytest

from app.cli import zap_study
from app.core.config import settings
from app.services import egress_proxy, engine_zap_baseline, ip_policy


def test_refused_in_production(monkeypatch, capsys):
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(zap_study, "study", lambda *a: pytest.fail("it must not run"))
    assert zap_study.main([]) == 3
    assert "refuses to run" in capsys.readouterr().out


def test_target_cannot_be_chosen(monkeypatch):
    monkeypatch.setattr(zap_study, "study", lambda *a: pytest.fail("it must not run"))
    assert zap_study.main(["--host", "example.com"]) == 2
    assert (zap_study.HOST, zap_study.IP, zap_study.PORT) == ("localhost", "127.0.0.1", 3000)


@pytest.mark.parametrize("host,ip", [("example.com", "127.0.0.1"), ("localhost", "10.0.0.5"), ("localhost", "93.184.216.34")])
def test_proxy_serves_only_the_local_target(host, ip):
    with pytest.raises(zap_study.Refused):
        zap_study.loopback_proxy(host=host, ip=ip, scan_id="x")


def test_proxy_rules():
    proxy = zap_study.loopback_proxy(host="localhost", ip="127.0.0.1", scan_id="x")
    assert proxy.port_map == {80: 3000}
    assert [ip for ip in ("127.0.0.1", "127.0.0.2", "10.0.0.5", "169.254.169.254", "93.184.216.34") if proxy.allow_ip(ip)] == ["127.0.0.1"]
    assert proxy._refusal("example.com", 80, allowed_port=80) == "other_host"
    assert proxy._refusal("localhost", 3000, allowed_port=80) == "port_not_allowed"


def test_product_loopback_protection_is_unchanged():
    assert engine_zap_baseline.ZapBaselineEngine.proxy_factory is egress_proxy.EgressProxy
    assert not egress_proxy.EgressProxy(host="localhost", ip="127.0.0.1", scan_id="x").allow_ip("127.0.0.1")
    assert ip_policy.refusal_reason(ipaddress.ip_address("127.0.0.1"), set())


class _Slot:
    async def acquire(self, *a):
        return True

    def release(self):
        pass


def _ready(monkeypatch, *, selftest_ok=True):
    from app.services.detect_versions import PortProbe, WebPage

    async def probe(*a, **k):
        item = PortProbe(port=3000)
        item.web = WebPage(port=3000, tls=False, status=200, headers={}, cookies=[], body="<title>OWASP Juice Shop</title>")
        return item

    async def ensure(*a):
        return {"ok": selftest_ok, "failed": [] if selftest_ok else ["firewall"], "at": 0}

    async def cors(*a):
        return None

    monkeypatch.setattr(zap_study, "probe_open_port", probe)
    monkeypatch.setattr(zap_study.zap_selftest, "ensure", ensure)
    monkeypatch.setattr(zap_study.zap_lock, "verified_install", lambda: None)
    monkeypatch.setattr(zap_study.engine_config, "cors_probe", cors)
    monkeypatch.setattr(zap_study, "ZapSlot", _Slot)


def test_nothing_runs_when_the_self_test_fails(monkeypatch, tmp_path):
    _ready(monkeypatch, selftest_ok=False)
    monkeypatch.setattr(zap_study.StudyEngine, "_scan", lambda *a: pytest.fail("ZAP must not start"))
    with pytest.raises(zap_study.Refused):
        asyncio.run(zap_study.study(tmp_path))


def test_nothing_runs_when_something_else_answers(monkeypatch, tmp_path):
    from app.services.detect_versions import PortProbe, WebPage

    async def probe(*a, **k):
        item = PortProbe(port=3000)
        item.web = WebPage(port=3000, tls=False, status=200, headers={}, cookies=[], body="<title>Another app</title>")
        return item

    monkeypatch.setattr(zap_study, "probe_open_port", probe)
    with pytest.raises(zap_study.Refused):
        asyncio.run(zap_study.study(tmp_path))


def test_nothing_runs_without_an_audit_entry(monkeypatch, tmp_path):
    _ready(monkeypatch)

    def broken(*a):
        raise OSError("database not writable")

    monkeypatch.setattr(zap_study, "audit", broken)
    monkeypatch.setattr(zap_study.StudyEngine, "_scan", lambda *a: pytest.fail("ZAP must not start"))
    with pytest.raises(OSError):
        asyncio.run(zap_study.study(tmp_path))


def test_run_is_audited_and_reported(monkeypatch, tmp_path):
    from app.services import engines

    _ready(monkeypatch)
    events = []

    async def scan(self, ctx, targets, guard, check):
        assert (ctx.domain, ctx.ip, targets) == ("localhost", "127.0.0.1", ["http://localhost"])
        return engines.EngineResult("ok", [], {"requests": 4})

    monkeypatch.setattr(zap_study, "audit", lambda action, detail: events.append((action, detail)))
    monkeypatch.setattr(zap_study.StudyEngine, "_scan", scan)
    report = asyncio.run(zap_study.study(tmp_path))
    assert [action for action, _ in events] == ["zap_study_started", "zap_study_finished"]
    assert events[1][1]["requests"] == 4
    assert "header:csp-missing" in report.read_text(encoding="utf-8")


def test_audit_writes_an_event(db_session_factory=None):
    from sqlalchemy import select

    from app.models.jobs import ExecutionEvent

    zap_study.audit("zap_study_started", {"study_id": "study-test"})
    with zap_study.SessionLocal() as db:
        row = db.scalars(select(ExecutionEvent).where(ExecutionEvent.action == "zap_study_started")).first()
        assert row.detail["target"] == "127.0.0.1:3000"


# --- what the study found: duplicates, severities and what ZAP alone may call Confirmed ---------------------

def _finding(plugin, name, risk="Medium", status=200, url="http://shop.example/"):
    from app.services import zap_findings

    rules = zap_findings.load_rules()
    alert = {"pluginId": plugin, "name": name, "risk": risk, "confidence": "High", "url": url, "method": "GET"}
    key = zap_findings.group_key(alert, "shop.example", rules)
    return zap_findings.to_finding(key, [alert], "shop.example", rules, status)


def test_cors_is_listed_once_with_our_rating():
    from app.services import engine_config, finding

    ours = engine_config.cors_findings("shop.example", 80, {"allow_origin": "*", "allow_credentials": False})
    theirs = _finding("10098", "Cross-Domain Misconfiguration")
    ours = ours or [engine_config.build("cors:wildcard", "shop.example:80", port=80)]
    shown = finding.merge(ours + [theirs])
    assert [(f.check_id, f.severity, f.confidence, f.sources) for f in shown] == [("cors:wildcard", "low", "confirmed", ["snwebshield", "zap"])]


def test_mixed_content_is_listed_once():
    from app.services import engine_config, finding

    ours = engine_config.build("http:mixed-content", "shop.example:443", port=443)
    shown = finding.merge([ours, _finding("10040", "Secure Pages Include Mixed Content", url="https://shop.example/")])
    assert [(f.check_id, f.sources) for f in shown] == [("http:mixed-content", ["snwebshield", "zap"])]


@pytest.mark.parametrize("plugin,name", [("10035", "Strict-Transport-Security Header Not Set"), ("10063", "Permissions Policy Header Not Set"),
                                         ("10098", "Cross-Domain Misconfiguration"), ("10040", "Secure Pages Include Mixed Content")])
def test_zap_alone_does_not_confirm_these(plugin, name):
    item = _finding(plugin, name, url="https://shop.example/static/app.js")
    assert item.confidence == "possible" and item.group == "needs_checking" and item.caveat


def test_zap_alone_still_confirms_a_missing_page_header():
    assert _finding("10038", "Content Security Policy (CSP) Header Not Set").confidence == "confirmed"


@pytest.mark.parametrize("plugin", ["10055", "90003"])
def test_a_loose_setting_never_outranks_a_missing_one(plugin):
    assert _finding(plugin, "Something", risk="Medium").severity == "low"
