"""Phase 3 matching: unbounded ranges, unknown systems, component rules for every version-only match, and one finding per CVE across ports."""
import asyncio
import copy

import pytest

from app.db.session import SessionLocal
from app.services import engine_vulns as ev, identify_items, vuln_sources
from app.services.detect_runner import ScanContext, ScanState
from app.services.detect_versions import PortProbe
from test_conditions import metric, openssh_normal

NO_BOUNDS = {"cve": {"id": "CVE-2007-2627", "vulnStatus": "Modified", "descriptions": [{"lang": "en", "value": "XSS in sidebar.php in WordPress."}],
                     "metrics": {}, "configurations": [{"nodes": [{"operator": "OR", "negate": False,
                                                                   "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*"}]}]}]}}


def test_a_record_with_no_version_bounds_at_all_verifies_nothing_so_wordpress_7_is_not_confirmed_by_a_2007_cve():
    [adv] = ev.normalize_nvd({"totalResults": 1, "vulnerabilities": [NO_BOUNDS]}, "wordpress", "wordpress")["advisories"]
    assert ev.verify("7.0.9", adv) == (None, None)
    item = identify_items.Item("cpe", "wordpress", "WordPress", "7.0.9", 443, "example.com:443")
    finding, _ = ev.advisory_outcome(item, adv)
    assert finding.confidence == "possible" and not finding.scored and "range_not_verified" in finding.details["reasons"]      # listed, never confirmed, never dropped


def test_a_bounded_range_beside_an_unbounded_one_still_verifies():
    bounded = {"start_including": None, "start_excluding": None, "end_including": None, "end_excluding": "6.0", "exact": None}
    empty = {"start_including": None, "start_excluding": None, "end_including": None, "end_excluding": None}
    assert ev.verify("5.0", {"ranges": [empty, bounded]})[0] is True and ev.verify("7.0", {"ranges": [empty, bounded]})[0] is None
    assert ev.verify("7.0", {"ranges": [bounded]})[0] is False


def record(cve, text, score=8.1):
    r = copy.deepcopy(openssh_normal(cve))
    r["cve"]["descriptions"] = [{"lang": "en", "value": text}]
    r["cve"]["metrics"] = {"cvssMetricV31": [metric(score, "Primary", "nvd@nist.gov")]}
    return r


def run(monkeypatch, records, probes):
    def fake(source, method, path, *, params=None, **kw):
        assert source == "nvd"
        return {"totalResults": len(records), "vulnerabilities": records}
    monkeypatch.setattr(vuln_sources, "http_json", fake)
    state = ScanState()
    state.probes = probes
    ctx = ScanContext(scan_id="s", domain="example.com", ip="203.0.113.7", sessions=SessionLocal)

    class Guard:
        def check(self):
            pass
    return asyncio.run(ev.VulnerabilityEngine().run(ctx, state, Guard()))


def ssh(port, banner="SSH-2.0-OpenSSH_6.6.1p1"):
    return PortProbe(port=port, service="ssh", product="OpenSSH", version="6.6.1p1", banner=banner)


def test_the_same_cve_on_two_ports_is_one_finding_that_names_both(monkeypatch):
    result = run(monkeypatch, [record("CVE-2016-0001", "A flaw in sshd.")], [ssh(22), ssh(2222)])
    [f] = [f for f in result.findings if f.cve_id]
    assert f.location == "example.com:22" and f.port == 22 and f.details["ports"] == [22, 2222] and "ports 22, 2222" in f.evidence and "counted once" in f.evidence


def test_different_versions_on_two_ports_stay_two_findings(monkeypatch):
    other = PortProbe(port=2222, service="ssh", product="OpenSSH", version="6.5", banner="SSH-2.0-OpenSSH_6.5")
    result = run(monkeypatch, [record("CVE-2016-0001", "A flaw in sshd.")], [ssh(22), other])
    assert len([f for f in result.findings if f.cve_id]) == 2


@pytest.mark.parametrize("cve, text, label", [
    ("CVE-2026-35385", "In OpenSSH before 10.3, a file downloaded by scp may be installed setuid or setgid.", "Affects client tools on the server, not the SSH service itself"),
    ("CVE-2026-35414", "OpenSSH before 10.3 mishandles the authorized_keys principals option.", "Applies only if this feature is configured"),
])
def test_component_rules_apply_to_a_version_only_match_too_on_a_known_or_unknown_system(monkeypatch, cve, text, label):
    for banner in ("SSH-2.0-OpenSSH_6.6.1p1", "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13"):
        result = run(monkeypatch, [record(cve, text)], [ssh(22, banner)])
        [f] = [f for f in result.findings if f.cve_id == cve]
        assert f.confidence == "possible" and f.details["setup"]["label"] == label and f.details["component"]["reason"], banner
        assert not [x for x in result.findings if x.scored]


def test_a_reviewed_not_applicable_cve_is_listed_as_resolved_for_any_system(monkeypatch):
    result = run(monkeypatch, [record("CVE-2026-59998", "GSSAPIStrictAcceptorCheck has no value if the server is in Windows Active Directory.")], [ssh(22)])
    assert not [f for f in result.findings if f.cve_id] and [r["cve"] for r in result.detail["resolved_by_distro"]] == ["CVE-2026-59998"]


def test_the_duplicate_on_the_second_port_is_neither_fixed_nor_could_not_confirm():
    from types import SimpleNamespace
    from app.services import finding_states
    rows = [SimpleNamespace(check_id="cve:CVE-1", details={"ports": [22, 2222]})]
    assert finding_states.merged_away(rows, "cve:CVE-1", "example.com:2222")
    assert not finding_states.merged_away(rows, "cve:CVE-1", "example.com:80") and not finding_states.merged_away(rows, "cve:CVE-2", "example.com:2222")
    assert not finding_states.merged_away([], "cve:CVE-1", "example.com:2222") and not finding_states.merged_away(rows, "cve:CVE-1", "example.com")
