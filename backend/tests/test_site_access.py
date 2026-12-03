"""Phase 1 of compatibility: the redirect rules, the pacer, what counts as "we did not see the site", the port step, rechecks, and the matrix's open questions."""
import asyncio
import hashlib
import shutil
import ssl
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.data.severity_rules import PORT_RULES
from app.db.session import SessionLocal
from app.services import detect_exposed, detect_ports, detect_runner, detect_tech, engine_config, pacer as pacing, probe_tls, recheck, scanner_identity, web_page
from app.services.detect_versions import WebPage
from netfixtures import BackgroundServer, free_port, http_handler
from test_robustness_report import fake_databases, scan_site


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    async def nothing(seconds):
        pass
    monkeypatch.setattr(pacing, "SLEEP", nothing)


def page(status=200, headers=None, body=""):
    return WebPage(port=443, tls=True, status=status, headers=headers or {}, cookies=[], body=body)


# ---- redirect rules ---------------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("host, tls, location, verified, followed", [
    ("example.com", False, "https://example.com/", "example.com", True),                   # http to https, same host
    ("example.com", True, "/home", "example.com", True),                                   # a relative address
    ("example.com", True, "https://www.example.com/en", "example.com", True),              # bare to www, covered by the verified bare domain
    ("www.example.com", True, "https://example.com/", "example.com", True),               # www to bare, when the bare domain is what was verified
    ("www.example.com", True, "https://example.com/", "www.example.com", False),          # verifying www does not cover the bare domain
    ("example.com", True, "http://example.com/", "example.com", False),                    # never down to http
    ("example.com", True, "https://shop.example.com/", "example.com", False),              # another subdomain is not the same site
    ("example.com", True, "https://example.com.evil.net/", "example.com", False),
    ("example.com", True, "https://evil.net/https://example.com/", "example.com", False),
    ("example.com", True, "//evil.net/", "example.com", False),
    ("example.com", True, "https://user:pass@example.com/", "example.com", False),
    ("example.com", True, "https://example.com:8443/", "example.com", False),             # an unusual port the scan did not find open
    ("example.com", True, "ftp://example.com/", "example.com", False),
    ("example.com", True, "javascript:alert(1)", "example.com", False),
    ("example.com", True, "https://example.com/a b", "example.com", False),
    ("example.com", True, "https://example.com/" + "x" * 600, "example.com", False),
    ("example.com", True, "https://example.com:99999/", "example.com", False),
])
def test_which_redirects_may_be_followed(host, tls, location, verified, followed):
    step, refused = web_page.next_hop(host, 443 if tls else 80, tls, "/", location, verified)
    assert (step is not None) is followed, (step, refused)


def test_an_unusual_port_is_followed_only_when_the_scan_found_it_open():
    assert web_page.next_hop("example.com", 443, True, "/", "https://example.com:8443/", "example.com", open_ports=[8443])[0] == ("example.com", 8443, True, "/")


def test_each_new_host_is_resolved_once_pinned_and_a_forbidden_address_is_never_contacted():
    from app.services import ip_policy
    contacted, resolved = [], []

    async def fetch(ip, port, host, tls, path):
        contacted.append((ip, host))
        return page(302, {"location": "https://www.example.com/b" if path == "/a" else "https://example.com/c"}) if path != "/c" else page()

    def resolve(host):
        resolved.append(host)
        return ["93.184.216.34"]
    first = page(301, {"location": "https://www.example.com/a"})
    out = asyncio.run(web_page.follow(first, host="example.com", ip="203.0.113.9", port=443, tls=True, verified="example.com", fetch_page=fetch, resolve=resolve))
    assert resolved == ["www.example.com"] and out.stopped is None and len(out.hops) == 3
    assert contacted == [("93.184.216.34", "www.example.com"), ("93.184.216.34", "www.example.com"), ("203.0.113.9", "example.com")]      # the first host keeps the scan's pinned address

    def blocked(host):
        raise ip_policy.Blocked("private_address")
    contacted.clear()
    out = asyncio.run(web_page.follow(first, host="example.com", ip="203.0.113.9", port=443, tls=True, verified="example.com", fetch_page=fetch, resolve=blocked))
    assert out.stopped == "redirects_elsewhere" and contacted == []


# ---- what counts as "we did not see the website" ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("the_page, gate", [
    (page(200, body="<html>hello</html>"), None),
    (page(503), "maintenance_page"),
    (page(503, {"cf-mitigated": "challenge"}), "blocked_by_firewall"),
    (page(200, body="<title>We'll be back soon</title>"), "maintenance_page"),
    (page(200, body="<title>Our maintenance guide</title>" + "x" * 30000), None),        # a long article about maintenance is a real page
    (page(401), "login_required"),
    (page(403), "blocked_by_firewall"),
    (page(429), "blocked_by_firewall"),
    (page(302, {"location": "https://idp.example.net/sso/login"}), "login_required"),
    (page(302, {"location": "https://other.example.net/"}), "redirects_elsewhere"),
    (page(404), "no_home_page"),
    (page(410), "no_home_page"),
    (page(500), "server_error"),
    (page(502), "server_error"),
    (None, "no_answer"),
])
def test_the_page_gate(the_page, gate):
    assert web_page.gate(the_page) == gate
    if gate:
        assert gate in web_page.GATE_WORDS


# ---- the pacer --------------------------------------------------------------------------------------------------------------------------------

def test_a_429_waits_as_asked_slows_down_asks_again_once_and_three_in_a_row_stop_everything():
    waits, sent = [], []

    async def sleep(seconds):
        waits.append(seconds)

    async def go():
        pace = pacing.Pacer(sleep=sleep)
        answers = [SimpleNamespace(status=429, headers={"retry-after": ["7"]}, body=b"")]

        async def fetch(path):
            sent.append(path)
            return answers[0]
        paced = pace.wrap(fetch)
        await paced("/a")
        assert sent == ["/a", "/a"] and waits[0] == 7 and pace.interval >= 0.25 and not pace.tripped      # asked again once after waiting
        await paced("/b")
        assert pace.tripped and await paced("/c") is None and "/c" not in sent                              # nothing more is sent
        return pace
    pace = asyncio.run(go())
    assert pace.waited <= pacing.TOTAL_WAIT_CAP and max(waits) <= pacing.MAX_SINGLE_WAIT


def test_a_huge_retry_after_is_capped_and_a_normal_answer_resets_the_strikes():
    waits = []

    async def sleep(seconds):
        waits.append(seconds)

    async def go():
        pace = pacing.Pacer(sleep=sleep)
        await pace.observe(429, {"retry-after": "999999"})
        assert waits == [pacing.MAX_SINGLE_WAIT]
        await pace.observe(200)
        assert pace.strikes == 0 and not pace.tripped
    asyncio.run(go())


@pytest.mark.parametrize("status, headers, body, kind", [
    (200, {}, "", pacing.OK), (404, {}, "", pacing.OK), (403, {}, "Forbidden", pacing.REFUSED), (401, {}, "", pacing.AUTH), (429, {}, "", pacing.RATE_LIMITED),
    (503, {}, "", pacing.UNAVAILABLE), (403, {}, "Access Denied by firewall", pacing.BLOCKED), (200, {"cf-mitigated": ["challenge"]}, "", pacing.BLOCKED),
    (503, {}, "<title>Just a moment...</title>", pacing.BLOCKED),
])
def test_what_one_answer_means(status, headers, body, kind):
    assert pacing.classify(status, headers, body) == kind
    if kind != pacing.OK:
        assert kind in pacing.NOT_CLEAN


# ---- exposed files: nothing refused or limited is counted as clean ----------------------------------------------------------------------------

def check(statuses, default=404):
    async def fetch(path):
        status = statuses.get(path, default)
        return detect_exposed.Response(status, {}, b"x")
    return asyncio.run(detect_exposed.check_exposed(fetch))


def test_refused_limited_and_unavailable_paths_are_counted_apart_and_never_as_checked():
    total = len(detect_exposed.CHECKS)
    fine = check({})
    assert (fine.checked, fine.refused, fine.blocked, fine.reason()) == (total, 0, 0, None)
    some = check({"/.git/HEAD": 403, "/.env": 403})
    assert (some.checked, some.refused, some.reason()) == (total - 2, 2, None)
    assert check({}, default=403).reason() == pacing.BLOCKED_REASON
    assert check({"/.env": 429}).reason() == pacing.BLOCKED_REASON                       # even one rate-limited path: we did not look
    assert check({"/.env": 503}).reason() == "maintenance_page"
    assert check({}, default=401).reason() == pacing.BLOCKED_REASON and check({}, default=401).checked == 0


# ---- the port step -----------------------------------------------------------------------------------------------------------------------------

@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c


def test_ports_that_stop_answering_after_the_scan_are_blocked_not_closed(client, monkeypatch):
    fake_databases(monkeypatch)

    async def silent(ip, port):
        return False
    monkeypatch.setattr(detect_runner, "still_answers", silent)
    with BackgroundServer(http_handler({"/": (200, {"Content-Type": "text/html"}, b"<html>hi</html>")})) as server:
        status, body, _, _, _ = scan_site(client, monkeypatch, [server.port])
    steps = body["scan"]["result"]["steps"]
    assert status == "incomplete" and steps["ports"]["state"] == "could_not_check" and steps["ports"]["reason"] == "blocked_by_firewall"
    assert steps["page"]["state"] == "ok" and body["scan"]["result"]["code"] == "blocked_by_firewall"      # what we could still see is still checked


def test_a_site_where_nothing_answers_is_incomplete_never_clean(client, monkeypatch):
    fake_databases(monkeypatch)

    async def filtered(ip, port, timeout):
        return "filtered"
    monkeypatch.setattr(detect_ports, "probe_port", filtered)
    status, body, _, _, _ = scan_site(client, monkeypatch, [80, 443])
    assert status == "incomplete" and body["scan"]["result"]["steps"]["ports"]["reason"] == "no_answer"
    assert any(n["kind"] == "no_ports" or "firewall" in n["text"] for n in body["scan"]["result"]["notes"]) or "not mean your website is safe" in body["scan"]["message"]


def test_refused_connections_are_a_real_answer_not_an_incomplete_port_check(client, monkeypatch):
    fake_databases(monkeypatch)

    async def closed(ip, port, timeout):
        return "closed"
    monkeypatch.setattr(detect_ports, "probe_port", closed)
    status, body, _, _, _ = scan_site(client, monkeypatch, [80, 443])
    assert body["scan"]["result"]["steps"]["ports"]["state"] == "ok"


# ---- rechecks: a finding is never "fixed" because we could not see the page ---------------------------------------------------------------------

def run_recheck(monkeypatch, pages, check_id, default=(404, {}, b"x")):
    with BackgroundServer(http_handler(pages, default=default)) as server:
        where = f"example.com:{server.port}"
        fingerprint = hashlib.sha256(f"{check_id}|{where}".encode()).hexdigest()
        monkeypatch.setattr(recheck, "load_target", lambda ctx: {"fingerprint": fingerprint, "check_id": check_id, "location": where, "ports": [server.port],
                                                                "web_ports": {server.port: False}, "finding_port": server.port})
        state = detect_runner.ScanState()
        ctx = detect_runner.ScanContext(scan_id="r", domain="example.com", ip="127.0.0.1", sessions=SessionLocal, progress=lambda *a: None, resolve=lambda h: ["127.0.0.1"])
        asyncio.run(recheck.run(ctx, state, SimpleNamespace(check=lambda: None)))
    return state.recheck["outcome"]


@pytest.mark.parametrize("answer", [
    (503, {}, b"maintenance"), (429, {}, b"slow down"), (403, {}, b"Forbidden"), (401, {}, b"auth"), (500, {}, b"error"),
    (301, {"Location": "https://elsewhere.example.net/"}, b""),
])
@pytest.mark.parametrize("check_id", ["header:csp-missing", "exposed:git-head:/.git/HEAD"])
def test_a_recheck_of_a_site_we_cannot_see_is_could_not_check_never_fixed(monkeypatch, answer, check_id):
    assert run_recheck(monkeypatch, {}, check_id, default=answer) == "could_not_check"


def test_a_recheck_of_a_site_we_can_see_still_says_fixed_or_present(monkeypatch):
    headers = {"Content-Type": "text/html", "Content-Security-Policy": "default-src 'self'"}
    assert run_recheck(monkeypatch, {"/": (200, headers, b"<html>ok</html>")}, "header:csp-missing") == "absent"
    assert run_recheck(monkeypatch, {"/": (200, {"Content-Type": "text/html"}, b"<html>ok</html>")}, "header:csp-missing") == "present"
    assert run_recheck(monkeypatch, {"/": (200, headers, b"<html>ok</html>"), "/.git/HEAD": (200, {}, b"ref: refs/heads/main\n")}, "exposed:git-head:/.git/HEAD") == "present"
    assert run_recheck(monkeypatch, {"/": (200, headers, b"<html>ok</html>")}, "exposed:git-head:/.git/HEAD") == "absent"


# ---- identity --------------------------------------------------------------------------------------------------------------------------------

def test_the_user_agent_and_the_allow_advice_name_the_scanner_and_only_configured_public_addresses(monkeypatch):
    assert scanner_identity.USER_AGENT == f"SNwebshield-Scanner/{settings.app_version} (+https://{settings.site_domain}/scanner)"
    monkeypatch.setattr(settings, "server_public_ips", "")
    assert "and the address" not in scanner_identity.allow_advice() and scanner_identity.USER_AGENT in scanner_identity.allow_advice()
    monkeypatch.setattr(settings, "server_public_ips", "93.184.216.34, 10.0.0.5, 127.0.0.1, not-an-ip, 93.184.216.34")
    assert scanner_identity.public_ips() == ["93.184.216.34"] and "93.184.216.34" in scanner_identity.allow_advice()      # private or broken values are never published


def test_nuclei_sends_the_same_user_agent():
    from app.services import nuclei_runner
    command = nuclei_runner.build_command(Path("n.exe"), Path("t"), ["http://example.com"], "http://127.0.0.1:1", rate=1, concurrency=1)
    assert command[command.index("-H") + 1] == f"User-Agent: {scanner_identity.USER_AGENT}"


# ---- the matrix's "(?)" questions, answered by test --------------------------------------------------------------------------------------------

def test_question_cdn_edge_ports_produce_no_port_findings():
    cloudflare_edge = [80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880]
    assert not set(cloudflare_edge) & set(PORT_RULES) and engine_config.port_findings("example.com", cloudflare_edge) == []


def test_question_a_catch_all_page_that_changes_every_time_creates_no_exposed_finding():
    counter = iter(range(10_000))
    for body in (b"<html><title>Oops</title>nonce=%d</html>", b"<html><input type='password'>login nonce=%d</html>"):
        async def fetch(path, body=body):
            return detect_exposed.Response(200, {"content-type": ["text/html"]}, body % next(counter))
        assert asyncio.run(detect_exposed.check_exposed(fetch)).observations == []


def make_chain(folder: Path):
    exe = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    if not Path(exe).exists():
        pytest.skip("openssl is not available to create a throwaway certificate chain")
    import os
    env = {**os.environ, "MSYS2_ARG_CONV_EXCL": "*"}
    run = lambda *args: subprocess.run([exe, *args], cwd=folder, check=True, capture_output=True, env=env)
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "30", "-subj", "/CN=Unknown Test CA")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=example.com")
    (folder / "ext.cnf").write_text("subjectAltName=DNS:example.com\n", encoding="ascii")
    run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "leaf.pem", "-days", "30", "-extfile", "ext.cnf")
    return folder / "leaf.pem", folder / "leaf.key"


def test_question_a_chain_from_an_unknown_or_missing_issuer_is_reported_as_untrusted(tmp_path):
    cert, key = make_chain(tmp_path)

    def context():
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, key)      # the leaf only: the issuer is not sent (an incomplete chain) and is unknown anyway
        return server
    with BackgroundServer(http_handler({}), tls_context=context) as server:
        answer = asyncio.run(probe_tls.trust("127.0.0.1", server.port, "example.com", timeout=3))
    assert answer["state"] == "untrusted" and answer["reason"]


def test_question_javascript_frameworks_react_and_angular_are_recognised():
    rules = detect_tech.load_rules()
    names = lambda body, headers=None: {f["name"] for f in detect_tech.detect(rules, page(200, headers or {}, body), port=443)}
    assert "Angular" in names('<app-root ng-version="17.2.1"></app-root>')
    assert "React" in names('<div id="root" data-reactroot=""></div><script src="/js/react.production.min.js"></script>')


@pytest.mark.xfail(strict=True, reason="COMPATIBILITY.md row 7, phase 3: Next.js is not recognised yet")
def test_question_next_js_is_recognised():
    rules = detect_tech.load_rules()
    found = detect_tech.detect(rules, page(200, {"x-powered-by": "Next.js"}, '<div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{}</script>'), port=443)
    assert any(f["name"] == "Next.js" for f in found)


# ---- "fixed" only when we really looked ---------------------------------------------------------------------------------------------------------

def steps(**changes):
    base = {name: {"state": "ok"} for name in ("ports", "page", "exposed", "configuration", "vulnerabilities", "lifecycle", "wordpress")}
    for name, value in changes.items():
        base[name] = {**base[name], **value}
    return base


WEB_FINDINGS = ["header:csp-missing", "cookie:secure", "cors:any", "http:no-https", "exposed:git-head:/.git/HEAD", "cve:CVE-2020-0001", "eol:ubuntu:14.04", "cve-group:openssh", "wp-plugin:elementor", "disclosure:server"]


@pytest.mark.parametrize("check_id", WEB_FINDINGS)
def test_a_finding_is_only_called_fixed_when_the_page_was_seen(check_id):
    from app.services import finding_states
    assert finding_states.step_finished_ok(steps(), check_id)
    for broken in (steps(page={"state": "could_not_check", "reason": "maintenance_page"}), steps(page={"state": "not_applicable"}), steps(ports={"state": "could_not_check"})):
        assert not finding_states.step_finished_ok(broken, check_id)


def test_port_and_tls_findings_depend_on_the_connection_not_on_the_page():
    from app.services import finding_states
    gated = steps(page={"state": "could_not_check"})
    assert finding_states.step_finished_ok(gated, "port:3306") and finding_states.step_finished_ok(gated, "tls:certificate-expired")
    assert not finding_states.step_finished_ok(steps(ports={"state": "could_not_check"}), "port:3306")


def test_an_exposed_address_that_was_refused_is_not_called_fixed_and_older_scans_keep_working():
    from app.services import finding_states
    refused = steps(exposed={"not_seen": ["/.env"]})
    assert not finding_states.step_finished_ok(refused, "exposed:env-file:/.env") and finding_states.step_finished_ok(refused, "exposed:git-head:/.git/HEAD")
    assert finding_states.step_finished_ok({"configuration": {"state": "ok"}}, "header:csp-missing")      # a scan from before there was a "page" step
    assert not finding_states.recheckable("wp-plugin:x") and not finding_states.recheckable("cve-group:openssh")


# ---- "Access now blocked – likely fixed" ---------------------------------------------------------------------------------------------------------

GIT = (200, {}, b"ref: refs/heads/main\n")
PAGE = (200, {"Content-Type": "text/html"}, b"<html>hi</html>")


class Site:
    """One verified website, scanned several times against one local server whose answers the test changes between scans."""

    def __init__(self, client, monkeypatch, server):
        from account_helpers import account_headers
        from app.core.time import utc_now
        from app.models.website import Website
        from test_robustness_report import W, fake_crtsh, fake_dns
        fake_databases(monkeypatch)
        fake_dns(monkeypatch)
        fake_crtsh(monkeypatch)
        self.client, self.server, self.w = client, server, W
        _, _, self.headers = account_headers(client)
        self.id = client.post(W, headers=self.headers, json={"domain": "example.com"}).json()["id"]
        with SessionLocal() as db:
            row = db.get(Website, self.id)
            row.verification_status, row.verification_method = "verified", "dns"
            row.verified_at = row.verification_checked_at = utc_now()
            from app.models.scan import Scan
            db.query(Scan).filter_by(website_id=row.id).delete()
            db.commit()

    def execute(self, scan_id):
        from app.services import scans

        async def detect(ctx, state, guard):
            if ctx.scan_type == "recheck":
                await recheck.run(ctx, state, guard)
            else:
                ctx.ports = (self.server.port,)
                await detect_runner.run(ctx, state, guard)
        with SessionLocal() as db:
            claimed = scans.claim(db)
        scans.execute(*claimed, resolve=lambda d: ["127.0.0.1"], verify=lambda db, w: (True, "cached"), detect=detect)
        return self.client.get(f"{self.w}/{self.id}/scans/{scan_id}", headers=self.headers).json()

    def scan(self):
        from app.models.website import Website
        from app.services import scans
        with SessionLocal() as db:
            scan = scans.request_scan(db, db.get(Website, self.id), "manual")
            db.commit()
            scan_id = scan.id
        return self.execute(scan_id)

    def state(self, check_id="exposed:git-head:/.git/HEAD"):
        from sqlalchemy import select
        from app.models.scan import FindingState
        with SessionLocal() as db:
            return db.scalar(select(FindingState).where(FindingState.website_id == self.id, FindingState.check_id == check_id))


def test_a_403_after_a_fix_is_access_now_blocked_not_open_not_fixed_then_404_is_fixed_and_200_reopens(client, monkeypatch):
    pages = {"/": PAGE, "/.git/HEAD": GIT}
    with BackgroundServer(http_handler(pages)) as server:
        site = Site(client, monkeypatch, server)
        first = site.scan()
        assert site.state().status == "open"
        score_open, penalty_open = first["summary"]["score"], first["summary"]["penalty"]
        pages["/.git/HEAD"] = (403, {}, b"Forbidden")
        second = site.scan()
        state = site.state()
        assert second["scan"]["status"] == "completed" and (state.status, state.fixed_how) == ("blocked", "full_scan")
        assert second["summary"]["penalty"] < penalty_open and second["summary"]["score"] >= score_open                                  # not counted in the score
        assert not [f for f in second["findings"] if f["check_id"] == "exposed:git-head:/.git/HEAD"]      # not shown as open
        changes = second["summary"]["changes"]
        assert changes["access_blocked"] == 1 and changes["fixed"] == 0 and changes["could_not_confirm"] == 0
        compare = client.get(f"{site.w}/{site.id}/scans/{second['scan']['id']}/comparison", headers=site.headers).json()
        assert "firewall could also cause this" in compare["access_blocked_note"] and [f["title"] for f in compare["access_blocked"]]
        site.scan()
        assert site.state().status == "blocked"                                         # still refused: unchanged
        pages["/.git/HEAD"] = (404, {}, b"gone")
        site.scan()
        assert site.state().status == "fixed"                                           # a 404 is fixed
        pages["/.git/HEAD"] = GIT
        site.scan()
        assert site.state().status == "open" and site.state().reopened_count == 1


def test_a_blocked_finding_that_answers_again_reopens_and_a_blanket_block_concludes_nothing(client, monkeypatch):
    pages = {"/": PAGE, "/.git/HEAD": GIT}
    handler_default = [(404, {}, b"x")]
    with BackgroundServer(http_handler(pages)) as server:
        site = Site(client, monkeypatch, server)
        site.scan()
        pages["/.git/HEAD"] = (403, {}, b"Forbidden")
        site.scan()
        pages["/.git/HEAD"] = GIT
        site.scan()
        assert site.state().status == "open" and site.state().reopened_count == 1
        pages.clear()
        pages.update({"/": (403, {}, b"Access Denied"), "/.git/HEAD": (403, {}, b"Forbidden")})
        blocked = site.scan()
        assert blocked["scan"]["status"] == "incomplete" and site.state().status == "open"      # the whole site refuses us: nothing is concluded


@pytest.mark.parametrize("answer, outcome, state", [
    ((403, {}, b"Forbidden"), "access_blocked", "blocked"),
    ((401, {}, b"auth"), "access_blocked", "blocked"),
    ((404, {}, b"gone"), "fixed", "fixed"),
    ((429, {}, b"slow down"), "could_not_check", "open"),
    ((503, {}, b"busy"), "could_not_check", "open"),
])
def test_a_single_recheck_of_an_exposed_file(client, monkeypatch, answer, outcome, state):
    from app.models.website import Website
    from app.models.admin import Admin
    from app.services import scans
    pages = {"/": PAGE, "/.git/HEAD": GIT}
    with BackgroundServer(http_handler(pages)) as server:
        site = Site(client, monkeypatch, server)
        site.scan()
        fingerprint = site.state().fingerprint
        pages["/.git/HEAD"] = answer
        with SessionLocal() as db:
            website = db.get(Website, site.id)
            scan = scans.request_recheck(db, website, db.get(Admin, website.owner_id), fingerprint)
            db.commit()
            scan_id = (scan[0] if isinstance(scan, tuple) else scan).id
        body = site.execute(scan_id)
    assert body["scan"]["result"]["recheck"]["outcome"] == outcome and site.state().status == state
    if outcome == "access_blocked":
        assert "likely fixed" in body["scan"]["message"] and "firewall could also cause this" in body["scan"]["message"]


# ---- found by the fresh-clone check: an unreachable server must never read as "fixed" -------------------------------------------------------------

def test_a_software_finding_on_a_port_that_stayed_silent_is_not_called_fixed():
    from app.services import finding_states
    silent = steps()
    silent["versions"] = {"state": "ok", "unanswered": [22]}
    for check_id in ("cve:CVE-2020-0001", "eol:ubuntu:14.04", "cve-group:openssh", "disclosure:server"):
        assert not finding_states.step_finished_ok(silent, check_id, "example.com:22")
        assert finding_states.step_finished_ok(silent, check_id, "example.com:443")
    assert finding_states.step_finished_ok(silent, "port:22", "example.com:22")      # the port finding is about the connection itself
    silent["versions"] = {"state": "could_not_check"}
    assert not finding_states.step_finished_ok(silent, "cve:CVE-2020-0001", "example.com:443")


def test_a_probe_with_only_a_guessed_name_did_not_answer():
    from app.services.detect_versions import PortProbe, answered
    assert not answered(PortProbe(port=443, service="https", service_guess=True)) and not answered(PortProbe(port=9999))
    assert answered(PortProbe(port=22, service="ssh", banner="SSH-2.0-x")) and answered(PortProbe(port=443, tls={"version": "TLSv1.3"}))


@pytest.mark.parametrize("probe_result, others_open, outcome", [("filtered", False, "could_not_check"), ("filtered", True, "absent"), ("closed", False, "absent")])
def test_a_port_recheck_needs_a_reachable_server_before_it_says_the_port_is_closed(monkeypatch, probe_result, others_open, outcome):
    async def probe(ip, port, timeout):
        return probe_result if port == 3306 else ("open" if others_open else "filtered")
    monkeypatch.setattr(detect_ports, "probe_port", probe)
    monkeypatch.setattr(recheck, "load_target", lambda ctx: {"fingerprint": "f" * 64, "check_id": "port:3306", "location": "example.com:3306", "ports": [443, 3306],
                                                            "web_ports": {443: True}, "finding_port": 3306})
    state = detect_runner.ScanState()
    ctx = detect_runner.ScanContext(scan_id="r", domain="example.com", ip="127.0.0.1", sessions=SessionLocal, progress=lambda *a: None)
    asyncio.run(recheck.run(ctx, state, SimpleNamespace(check=lambda: None)))
    assert state.recheck["outcome"] == outcome
