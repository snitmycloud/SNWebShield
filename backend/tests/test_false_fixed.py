"""A false "fixed" must never happen: a finding that is gone is fixed only with proof that something on the website changed."""
import uuid
from datetime import timedelta

from sqlalchemy import select

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.scan import FindingState, Scan, ScanFinding, ScanPort
from app.services import comparison, finding_states, fix_proof
from test_monitor import add_scan, client, verified_site  # noqa: F401 (client is a fixture)

APACHE = "Apache HTTP Server 2.4.7"


def steps(**extra):
    base = {"ports": {"state": "ok", "filtered": 0, "closed_ports": []}, "page": {"state": "ok"}, "versions": {"state": "ok", "unanswered": []},
            "configuration": {"state": "ok"}, "vulnerabilities": {"state": "ok", "checked": 1}, "lifecycle": {"state": "ok"}, "wordpress": {"state": "ok"}}
    return {**base, **extra}


def scan_with(site, owner, domain, when, *, found=(), ports=((80, "Apache", "2.4.7"),), result=None):
    scan_id = add_scan(site, owner, when=when, steps=result or steps())
    with SessionLocal() as db:
        for port, product, version in ports:
            db.add(ScanPort(scan_id=scan_id, port=port, state="open", product=product, version=version))
        for item in found:
            check_id, port, has = item[:3]
            db.add(ScanFinding(scan_id=scan_id, fingerprint=uuid.uuid5(uuid.NAMESPACE_URL, f"{check_id}{domain}{port}").hex, kind="vulnerability", check_id=check_id,
                               title=check_id, location=f"{domain}:{port}", port=port, severity="high", confidence="possible", group="needs_checking", you_have=has,
                               cve_id=check_id[4:] if check_id.startswith("cve:") else None, details=item[3] if len(item) > 3 else None))
        db.commit()
        finding_states.refresh_from_scan(db, db.get(Scan, scan_id))
        db.commit()
    return scan_id


def run(client, first: dict, second: dict):
    owner, _, _, site, domain = verified_site(client)
    now = utc_now()
    scan_with(site, owner, domain, now - timedelta(hours=2), **first)
    last = scan_with(site, owner, domain, now - timedelta(hours=1), **second)
    with SessionLocal() as db:
        statuses = [s.status for s in db.scalars(select(FindingState).where(FindingState.website_id == site))]
        counts = comparison.compare(db, db.get(Scan, last))["counts"]
    return statuses, counts


CVE = ("cve:CVE-2024-38473", 80, APACHE)


def test_the_scanme_case_same_software_and_a_different_answer_from_our_data_is_not_fixed(client):
    """Five Apache findings were listed once, then the Ubuntu data again said "not affected". Apache never changed, so nothing was fixed."""
    found = [(f"cve:CVE-{n}", 80, APACHE) for n in ("2026-44631", "2026-57941", "2021-40438", "2024-38473", "2024-38472")]
    resolved = steps(vulnerabilities={"state": "ok", "checked": 1, "resolved_by_distro": [{"cve": "CVE-2021-40438", "status": "not_affected"}]})
    statuses, counts = run(client, {"found": found}, {"result": resolved})
    assert statuses == ["open"] * 5
    assert counts["fixed"] == 0 and counts["no_longer_listed"] == 5


def test_another_version_of_the_software_is_proof(client):
    statuses, counts = run(client, {"found": [CVE]}, {"ports": ((80, "Apache", "2.4.62"),)})
    assert statuses == ["fixed"] and counts["fixed"] == 1


def test_hiding_the_version_is_not_a_fix(client):
    for ports in (((80, "Apache", None),), ((80, None, None),)):
        statuses, counts = run(client, {"found": [CVE, ("eol:product:apache_http_server-2.4", 80, APACHE)]}, {"ports": ports})
        assert statuses == ["open", "open"] and counts["fixed"] == 0


def test_a_port_that_is_gone_or_silent_is_not_a_fix(client):
    header = ("header:csp-missing", 80, "No header")
    assert run(client, {"found": [CVE, header]}, {"ports": ()})[0] == ["open", "open"]
    assert run(client, {"found": [header]}, {"result": steps(versions={"state": "ok", "unanswered": [80]})})[0] == ["open"]


def test_a_header_that_was_added_is_fixed(client):
    assert run(client, {"found": [("header:csp-missing", 80, "No header")]}, {})[0] == ["fixed"]


def test_an_open_port_is_fixed_only_when_it_actively_refuses(client):
    found = {"found": [("port:redis", 6379, "Port 6379 open")], "ports": ((80, "Apache", "2.4.7"), (6379, None, None))}
    silent = steps(ports={"state": "ok", "filtered": 1, "closed_ports": []})
    refused = steps(ports={"state": "ok", "filtered": 0, "closed_ports": [6379]})
    assert run(client, found, {"result": silent})[0] == ["open"]
    assert run(client, found, {"result": refused})[0] == ["fixed"]


def test_a_newer_fixed_distribution_package_is_proof_the_same_package_is_not(client):
    ssh = ((22, "OpenSSH", "6.6.1p1"),)
    found = [("cve:CVE-2016-0777", 22, "OpenSSH 6.6.1p1", {"distro": {"installed": "1:6.6p1-2ubuntu1"}})]
    for installed, expected in (("1:6.6p1-2ubuntu2.13", "fixed"), ("1:6.6p1-2ubuntu1", "open")):
        result = steps(vulnerabilities={"state": "ok", "checked": 1, "resolved_by_distro": [{"cve": "CVE-2016-0777", "status": "fixed", "installed": installed}]})
        assert run(client, {"found": found, "ports": ssh}, {"ports": ssh, "result": result})[0] == [expected]


def test_a_wordpress_plugin_that_is_no_longer_seen_is_not_fixed(client):
    found = {"found": [("wp-plugin:forms", 80, "Forms 1.0")]}
    assert run(client, found, {})[0] == ["open"]


def test_a_recheck_that_sees_the_same_version_does_not_mark_it_fixed():
    row = ScanFinding(check_id="cve:CVE-2024-38473", location="a.example:80", port=80, you_have=APACHE, details=None, cve_id="CVE-2024-38473")
    same = fix_proof.seen_software([(80, "Apache", "2.4.7")])
    for seen, expected in ((same, "withdrawn"), (fix_proof.seen_software([(80, "Apache", None)]), "unsure"), (fix_proof.seen_software([(80, "Apache", "2.4.62")]), "fixed")):
        assert fix_proof.judge(row, old_seen=same, new_seen=seen, new_steps={}, open_ports={80}) == expected
