"""Compatibility phase 3: hosted platforms, browser-built sites, cut-off checks, bare domains, international names."""
from types import SimpleNamespace

from app.services import ip_policy, ownership, scan_notes, shared_hosting
from app.services.domains import readable
from app.services.finding import Finding


def tech(name, source="header"):
    return {"name": name, "source": source}


def finding(check_id, you_have=None):
    return Finding(kind="x", check_id=check_id, title=check_id, location="x", severity="high", confidence="confirmed", you_have=you_have)


def test_a_platform_is_only_believed_from_its_own_response_headers():
    assert shared_hosting.platform_of([tech("Shopify")]) == "Shopify"
    assert shared_hosting.platform_of([tech("Shopify", "html")]) is None
    assert shared_hosting.on_platform({"shared": False, "override": "own_server"}, [tech("Wix")])["shared"] is False


def test_on_a_hosted_platform_server_findings_go_to_the_provider_and_the_owners_own_parts_stay():
    hosting = shared_hosting.on_platform({"shared": False, "override": "auto"}, [tech("Shopify")])
    rows = [finding("header:csp-missing"), finding("port:8080"), finding("cve:CVE-1", "nginx 1.0"), finding("cve:CVE-2", "jQuery 1.0"), finding("exposed:env:/.env")]
    shared_hosting.apply(rows, hosting)
    assert [r.group for r in rows] == ["host", "host", "host", "findings", "findings"]


def notes(probes=(), technologies=()):
    return {n["kind"]: n["text"] for n in scan_notes.build("example.com", ports_ok=True, open_ports=[443], probes=list(probes), cdn=None, technologies=technologies)}


def test_a_browser_built_site_and_cut_off_checks_are_said():
    assert "Next.js" in notes(technologies=[tech("React"), tech("Next.js")])["browser_built"]
    assert "first part" in notes([SimpleNamespace(web=SimpleNamespace(truncated=True), notes=[], http=None, port=443)])["cut"]
    assert "slowly" in notes([SimpleNamespace(web=None, notes=["probe_time_limit"], http=None, port=443)])["cut"]
    assert notes() == {}


def test_a_bare_domain_without_an_address_gets_a_www_hint():
    def refuse(host, path):
        raise ip_policy.Blocked("dns_lookup_failed")
    assert "www.example.org" in ownership._check_file_at("example.org", "a" * 32, refuse).hint
    assert "www.example.org" in ownership._check_meta_at("example.org", "a" * 32, refuse).hint
    assert "www." not in ownership._check_file_at("www.example.org", "a" * 32, refuse).hint


def test_international_names_have_a_readable_form_and_plain_ones_do_not():
    assert readable("xn--mnchen-3ya.de") == "münchen.de" and readable("example.com") is None and readable("xn--zzzzzzzz-.de") is None
