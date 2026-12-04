"""ZAP runner and self-test decisions without a real ZAP: the command line, the private config, the API client, the upstream-proxy
read-back, the Windows job object (with a harmless real process), the firewall rule name and the self-test cache."""
import asyncio
import json
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services import nuclei_selftest, zap_lock, zap_runner, zap_selftest as st

PATHS = zap_lock.InstallPaths(java=Path(r"C:\e\temurin\bin\java.exe"), zap_dir=Path(r"C:\e\zap-2.17.1"),
                              zap_jar=Path(r"C:\e\zap-2.17.1\zap-2.17.1.jar"))


# --- command line and config -------------------------------------------------------------------------------------------------------
def test_the_command_is_a_fixed_list_on_loopback_with_the_pinned_java_and_no_key():
    command = zap_runner.build_command(PATHS, Path("home"), 50123, Path("run.properties"), heap_mb=1024, cpu_count=2)
    assert command[0] == str(PATHS.java)
    assert command[command.index("-host") + 1] == "127.0.0.1"
    assert command[command.index("-port") + 1] == "50123"
    for flag in ("-daemon", "-silent", "-Xmx1024m", "-XX:ActiveProcessorCount=2", "-Djava.net.useSystemProxies=false"):
        assert flag in command
    assert command[command.index("-configfile") + 1] == "run.properties"
    assert not any("api.key" in part for part in command)


def test_the_config_requires_the_key_turns_updates_off_and_sets_the_egress_proxy():
    lines = zap_runner.config_lines("k" * 48, "127.0.0.1", 40001)
    assert "api.key=" + "k" * 48 in lines
    assert "api.disablekey=false" in lines
    assert "callhome.tel.enabled=false" in lines
    for name in ("checkForUpdates", "checkAddonUpdates", "installAddonUpdates", "installScannerRules", "downloadNewRelease"):
        assert f"start.{name}=false" in lines
    assert "network.connection.httpProxy.enabled=true" in lines
    assert "network.connection.httpProxy.host=127.0.0.1" in lines
    assert "network.connection.httpProxy.port=40001" in lines


def test_the_environment_carries_no_secrets_or_proxy_variables(tmp_path, monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "do-not-pass")
    monkeypatch.setenv("HTTPS_PROXY", "http://elsewhere:1")
    env = zap_runner.minimal_env(tmp_path)
    assert "JWT_SECRET" not in env and "HTTPS_PROXY" not in env and "HTTP_PROXY" not in env
    assert "JAVA_TOOL_OPTIONS" not in env


def test_a_non_local_egress_proxy_is_refused_before_anything_starts(monkeypatch):
    started = []
    monkeypatch.setattr(zap_runner.asyncio, "create_subprocess_exec", lambda *a, **k: started.append(a))
    daemon = zap_runner.ZapDaemon("http://10.0.0.5:3128", paths=PATHS)
    with pytest.raises(zap_runner.ZapError) as error:
        asyncio.run(daemon.start())
    assert error.value.code == "proxy_not_local"
    assert started == []


def test_an_untrusted_install_is_refused_before_anything_starts(monkeypatch):
    def bad():
        raise zap_lock.LockError("zap_hash_mismatch")
    monkeypatch.setattr(zap_lock, "verified_install", bad)
    with pytest.raises(zap_lock.LockError):
        asyncio.run(zap_runner.ZapDaemon("http://127.0.0.1:1").start())


# --- API client ------------------------------------------------------------------------------------------------------------------------
class FakeZap(BaseHTTPRequestHandler):
    seen: list = []
    answer = (200, b'{"version": "2.17.1"}')

    def do_GET(self):
        FakeZap.seen.append((self.path, self.headers.get("X-ZAP-API-Key")))
        status, body = FakeZap.answer
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def fake_zap():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeZap)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    FakeZap.seen = []
    FakeZap.answer = (200, b'{"version": "2.17.1"}')
    yield zap_runner.ZapApi(server.server_address[1], "secret-key")
    server.shutdown()


def test_the_api_sends_the_key_in_a_header_never_in_the_url(fake_zap):
    assert fake_zap.call("core", "view", "version") == {"version": "2.17.1"}
    path, key = FakeZap.seen[-1]
    assert path == "/JSON/core/view/version/" and key == "secret-key"
    fake_zap.call("core", "action", "accessUrl", url="http://localhost/a b")
    assert "secret-key" not in FakeZap.seen[-1][0] and "url=http%3A%2F%2Flocalhost%2Fa+b" in FakeZap.seen[-1][0]
    fake_zap.call("core", "view", "version", key=False)
    assert FakeZap.seen[-1][1] is None


@pytest.mark.parametrize("answer, code", [
    ((400, b'{"code": "bad_api_key", "message": "x"}'), "api_refused:bad_api_key"),
    ((500, b"<html>oops</html>"), "api_answer_not_json"),
    ((200, b"[1, 2]"), "api_status_200"),
    ((200, b"x" * (zap_runner.MAX_API_BYTES + 10)), "api_answer_too_large"),
])
def test_bad_answers_become_short_error_codes(fake_zap, answer, code):
    FakeZap.answer = answer
    with pytest.raises(zap_runner.ZapError) as error:
        fake_zap.call("core", "view", "version")
    assert error.value.code == code


def test_an_unreachable_api_is_an_error():
    with pytest.raises(zap_runner.ZapError) as error:
        zap_runner.ZapApi(zap_runner.free_port(), "k").call("core", "view", "version", timeout=2)
    assert error.value.code == "api_unreachable"


# --- upstream proxy read-back --------------------------------------------------------------------------------------------------------
class StubApi:
    def __init__(self, enabled="true", host="127.0.0.1", port="40001", exclusions=None):
        # the shapes ZAP 2.17.1 really returns (each answer is keyed by the view's own name)
        self.answers = {"isHttpProxyEnabled": {"isHttpProxyEnabled": enabled},
                        "getHttpProxy": {"getHttpProxy": {"host": host, "port": int(port), "realm": "", "username": "", "password": ""}},
                        "getHttpProxyExclusions": {"getHttpProxyExclusions": exclusions or []}}

    async def acall(self, component, kind, name, **params):
        return self.answers[name]


class MissingAnswerApi(StubApi):
    async def acall(self, component, kind, name, **params):
        return {}


@pytest.mark.parametrize("api", [StubApi(enabled="false"), StubApi(host="127.0.0.2"), StubApi(port="40002"),
                                 StubApi(exclusions=[{"host": "localhost"}]), MissingAnswerApi()])
def test_zap_must_report_exactly_our_egress_proxy(api):
    daemon = zap_runner.ZapDaemon("http://127.0.0.1:40001", paths=PATHS)
    daemon.api = api
    with pytest.raises(zap_runner.ZapError) as error:
        asyncio.run(daemon._check_upstream("127.0.0.1", 40001))
    assert error.value.code == "upstream_proxy_not_set"


def test_the_right_upstream_proxy_passes():
    daemon = zap_runner.ZapDaemon("http://127.0.0.1:40001", paths=PATHS)
    daemon.api = StubApi()
    asyncio.run(daemon._check_upstream("127.0.0.1", 40001))


# --- Windows job object -------------------------------------------------------------------------------------------------------------
@pytest.mark.skipif(sys.platform != "win32", reason="job objects are Windows-only")
def test_the_job_object_caps_memory_and_kills_on_close():
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], creationflags=subprocess.CREATE_NO_WINDOW)
    job = zap_runner.JobLimits(memory_mb=900, cpu_count=1)
    try:
        job.assign(process.pid)
        described = job.describe(process.pid)
        assert described["in_job"] and described["kill_on_close"] and described["memory_limit_mb"] == 900
    finally:
        job.close()
    assert process.wait(timeout=10) is not None   # closing the job ended the process


# --- self-test ------------------------------------------------------------------------------------------------------------------------
def test_the_selftest_reads_the_zap_rule_not_the_nuclei_rule(monkeypatch):
    seen = []
    monkeypatch.setattr(nuclei_selftest.sys, "platform", "win32")
    monkeypatch.setattr(nuclei_selftest.subprocess, "run", lambda command, **k: seen.append(command) or SimpleNamespace(stdout="", returncode=0))
    assert st.firewall_rule_state(PATHS.java) == (False, "rule_missing")
    assert f"name={st.RULE_NAME}" in seen[0] and st.RULE_NAME == "SNWebShield-ZAP-dev-block"


def test_an_untrusted_install_fails_the_selftest_without_starting_zap(monkeypatch):
    def bad():
        raise zap_lock.LockError("zap_file_set_changed")
    monkeypatch.setattr(zap_lock, "verified_install", bad)
    result = asyncio.run(st.run_all())
    assert result["ok"] is False and result["failed"] == ["install"]
    assert result["checks"]["install"]["detail"] == "zap_file_set_changed"


@pytest.fixture
def counting(monkeypatch):
    st.reset()
    runs = []
    outcome = {"ok": True}

    async def fake_run(guard=None):
        runs.append(1)
        return st._finish({}, [] if outcome["ok"] else ["proxy"])
    monkeypatch.setattr(st, "run_all", fake_run)
    monkeypatch.setattr(zap_lock, "java_path", lambda: PATHS.java)
    yield runs, outcome
    st.reset()


def test_a_pass_is_reused_while_the_rule_is_active(counting, monkeypatch):
    runs, _ = counting
    monkeypatch.setattr(st, "firewall_rule_state", lambda java: (True, "active"))
    asyncio.run(st.ensure())
    assert asyncio.run(st.ensure())["ok"] and len(runs) == 1


def test_a_removed_rule_forces_a_new_run(counting, monkeypatch):
    runs, _ = counting
    asyncio.run(st.ensure())
    monkeypatch.setattr(st, "firewall_rule_state", lambda java: (False, "rule_missing"))
    asyncio.run(st.ensure())
    assert len(runs) == 2


def test_a_failure_is_never_reused_as_a_pass(counting, monkeypatch):
    runs, outcome = counting
    outcome["ok"] = False
    monkeypatch.setattr(st, "firewall_rule_state", lambda java: (True, "active"))
    assert asyncio.run(st.ensure())["ok"] is False
    assert asyncio.run(st.ensure())["ok"] is False and len(runs) == 2


def test_the_test_run_never_starts_a_real_zap_by_accident():
    assert settings.zap_enabled is False      # conftest sets ZAP_ENABLED=false
