"""WordPress findings through the results API: CISA/EPSS for a plugin's CVEs, the counts, the stored details with the licence attribution, and owner-only access."""
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.db.session import SessionLocal
from app.main import app
from app.models.scan import ScanFinding
from app.services import intel
from account_helpers import make_account
from test_intel import login_as, seed_intel, site_with_scan

ATTR = {"defiant": {"notice": "Copyright 2012-2026 Defiant Inc.", "license": "Defiant hereby grants you a perpetual license.", "license_url": "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/"},
        "mitre": {"notice": "Copyright 1999-2026 The MITRE Corporation", "license": "CVE Usage: MITRE hereby grants you a perpetual license.", "license_url": "https://www.cve.org/Legal/TermsOfUse"}}


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def add_wp_finding(scan_id, slug, cves, *, confidence="confirmed", severity="high"):
    records = [{"id": f"{n:08d}-aaaa-bbbb-cccc-000000000001", "title": f"{slug} bug {n}", "cve": cve, "cvss_score": 6.0, "severity": "medium", "fixed_in": "2.0.0", "patched_versions": ["2.0.0"],
                "record_url": f"https://www.wordfence.com/threat-intel/vulnerabilities/id/{n:08d}-aaaa-bbbb-cccc-000000000001", "kev": False} for n, cve in enumerate(cves)]
    with SessionLocal() as db:
        db.add(ScanFinding(scan_id=scan_id, fingerprint=uuid4().hex + uuid4().hex, kind="vulnerability", check_id=f"wp-plugin:{slug}", title=f"WordPress plugin {slug} 1.0.0 has {len(cves)} known vulnerabilities",
                           location="x:443", port=443, severity=severity, confidence=confidence, group="findings" if confidence == "confirmed" else "needs_checking", cve_id=None,
                           sources=["wordfence"], details={"wp": {"component": {"kind": "plugin", "slug": slug, "version": "1.0.0"}, "count": len(cves), "records": records, "attribution": ATTR,
                                                                  "terms_url": "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/"}}))
        db.commit()


def test_a_plugin_with_a_cisa_listed_cve_gets_the_chip_the_highest_epss_and_is_counted(client):
    owner, site, scan = site_with_scan([])
    add_wp_finding(scan, "elementor", ["CVE-2021-0001", "CVE-2021-0002"])
    add_wp_finding(scan, "quiet-plugin", ["CVE-2022-0003"], confidence="possible", severity="medium")
    add_wp_finding(scan, "no-cve-plugin", [None])
    seed_intel(kev=["CVE-2021-0002"], epss={"CVE-2021-0001": 0.2, "CVE-2021-0002": 0.9, "CVE-2022-0003": 0.01})
    h = login_as(client, owner)
    body = client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=h).json()
    by = {f["check_id"]: f for f in body["findings"]}
    e = by["wp-plugin:elementor"]
    assert e["intel"]["kev_status"] == "listed" and e["intel"]["epss"]["score"] == 0.9 and e["details"]["wp"]["attribution"]["defiant"]["notice"].startswith("Copyright 2012-2026 Defiant")
    assert by["wp-plugin:quiet-plugin"]["intel"]["kev_status"] == "not_listed"
    assert by["wp-plugin:no-cve-plugin"]["intel"] is None                              # no CVE id: no exploit data, and nothing is claimed
    assert body["findings"][0]["check_id"] == "wp-plugin:elementor"                    # CISA-listed first
    assert body["summary"]["kev"] == {"confirmed": 1, "possible": 0}


def test_without_exploit_data_a_plugin_says_unavailable_never_not_exploited(client):
    owner, site, scan = site_with_scan([])
    add_wp_finding(scan, "elementor", ["CVE-2021-0001"])
    h = login_as(client, owner)
    f = next(f for f in client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=h).json()["findings"] if f["check_id"] == "wp-plugin:elementor")
    assert f["intel"]["kev_status"] == "unavailable" and f["intel"]["epss_status"] == "unavailable"


def test_another_account_cannot_read_the_wordpress_findings(client):
    owner, site, scan = site_with_scan([])
    add_wp_finding(scan, "elementor", ["CVE-2021-0001"])
    other = login_as(client, make_account("user")[0])
    assert client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=other).status_code in (403, 404)


def test_combining_exploit_data_is_conservative():
    listed = {"kev_status": "listed", "kev": {"name": "x"}, "epss_status": "available", "epss": {"score": 0.4}}
    other = {"kev_status": "not_listed", "kev": None, "epss_status": "available", "epss": {"score": 0.8}}
    missing = {"kev_status": "unavailable", "kev": None, "epss_status": "unavailable", "epss": None}
    assert intel.combine([listed, other])["kev_status"] == "listed" and intel.combine([listed, other])["epss"]["score"] == 0.8
    assert intel.combine([other, missing])["kev_status"] == "unavailable" and intel.combine([other, missing])["epss"]["score"] == 0.8     # never "not listed" when any data is missing
    assert intel.combine([missing])["epss_status"] == "unavailable" and intel.combine([None, None]) is None and intel.combine([]) is None
