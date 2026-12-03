"""Shared hosting: what counts as shared, what moves to "Ask your hosting provider", and that it is never scored."""
from app.services import scoring, shared_hosting
from app.services.finding import Finding
from tests.test_monitor import W, account_headers, client, verified_site  # noqa: F401  (client is a fixture)


def finding(check_id, severity="high", you_have=None):
    return Finding(kind="vulnerability", check_id=check_id, title=check_id, location="x", severity=severity, confidence="confirmed", you_have=you_have)


def test_a_known_providers_name_with_hosting_services_or_a_control_panel_is_shared():
    assert shared_hosting.detect(["md-in-40.webhostbox.net."], {80, 443, 21, 3306})["shared"]
    assert shared_hosting.detect([], {80, 443, 2083})["shared"]


def test_weak_evidence_is_not_enough():
    assert not shared_hosting.detect([], {80, 443, 21, 25, 110, 143})["shared"]                    # a mail and FTP mix alone
    assert not shared_hosting.detect(["md-in-40.webhostbox.net"], {80, 443})["shared"]             # a provider's name but only a website
    assert not shared_hosting.detect(["webhostbox.net.attacker.example"], {21, 25})["shared"]      # the name must END with it


def test_the_owner_can_override_either_way():
    assert not shared_hosting.detect(["a.webhostbox.net"], {21, 2083}, "own_server")["shared"]
    assert shared_hosting.detect([], {80}, "shared")["shared"]


def test_host_parts_move_out_of_the_score_but_the_database_port_and_php_stay():
    rows = [finding("port:21"), finding("port:22"), finding("cve:CVE-1", "critical", "OpenSSH 8.0"), finding("eol:product:mysql-5.7"),
            finding("port:3306"), finding("cve:CVE-2", "medium", "PHP 8.0"), finding("headers:hsts", "low")]
    shared_hosting.apply(rows, {"shared": True, "provider": "Webhostbox"})
    assert [r.group for r in rows] == ["host"] * 4 + ["findings"] * 3
    assert rows[2].severity == "critical" and not rows[2].scored and rows[4].scored
    summary = scoring.summarize([r.as_dict() for r in rows])
    assert summary["host"] == {"count": 4, "worst": "critical", "confirmed": 4, "worst_confirmed": "critical", "may_apply": 0} and summary["counts"]["critical"] == 0 and summary["problems"]["total"] == 3


def test_nothing_moves_on_a_server_that_is_not_shared():
    rows = [finding("port:21")]
    shared_hosting.apply(rows, {"shared": False})
    assert rows[0].group == "findings" and rows[0].scored


def test_only_the_owner_can_say_what_kind_of_server_it_is(client):
    _, _, headers, site, _ = verified_site(client, plan="pro")
    _, _, other = account_headers(client)
    assert client.post(f"{W}/{site}/hosting", headers=other, json={"override": "shared"}).status_code == 404
    assert client.post(f"{W}/{site}/hosting", headers=headers, json={"override": "nonsense"}).status_code == 422
    assert client.post(f"{W}/{site}/hosting", headers=headers, json={"override": "own_server"}).json() == {"override": "own_server"}


def test_end_of_life_findings_name_their_product_and_unconfirmed_host_items_are_still_counted_on_the_hosting_list():
    assert scoring.problem_key({"check_id": "eol:product:mysql-5.7"}) == "update:mysql" and scoring.problem_key({"check_id": "eol:distro:ubuntu-14.04"}) == "update:ubuntu"
    rows = [finding("eol:distro:debian-9"), finding("cve:CVE-3", "critical", "OpenSSH 9.9")]
    rows[1].confidence = "possible"
    shared_hosting.apply(rows, {"shared": True})
    summary = scoring.summarize([r.as_dict() for r in rows])
    assert summary["host"] == {"count": 2, "worst": "critical", "confirmed": 1, "worst_confirmed": "high", "may_apply": 1} and summary["score"] == 100


def test_the_scan_looks_up_the_servers_reverse_name_itself(client, monkeypatch):
    from app.services import detect_dns
    from tests.test_findings_lifecycle import Site
    from tests.test_site_access import BackgroundServer, http_handler
    asked = []

    async def lookup(name, rdtype):
        if rdtype == "PTR":
            asked.append(name)
            return ["md-in-40.webhostbox.net."]
        return []
    pages = {"/": (200, {}, b"<html><body>hello</body></html>")}
    with BackgroundServer(http_handler(pages)) as server:
        site = Site(client, monkeypatch, pages)
        monkeypatch.setattr(detect_dns, "lookup", lookup)
        status, scan_id = site.full_scan(server.port)
    from app.db.session import SessionLocal
    from app.models.scan import Scan
    with SessionLocal() as db:
        hosting = db.get(Scan, scan_id).result["hosting"]
    assert asked and asked[0].endswith(".in-addr.arpa")
    assert hosting["provider"] == "Webhostbox" and hosting["reverse_names"] == ["md-in-40.webhostbox.net."] and hosting["lookup_failed"] is False
