"""Independent CVE check against NVD records: existence, rejected, product and version range, score, hints."""
import json
from uuid import uuid4

import pytest

from app.cli import verify_cves
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.scan import Scan, ScanFinding
from app.models.website import Website
from app.services import cve_audit as ca, vuln_sources
from account_helpers import make_account


def v(text):
    return ca.parse_version(text)


def match(criteria, **bounds):
    return {"vulnerable": True, "criteria": criteria, **bounds}


SSH = "cpe:2.3:a:openbsd:openssh:{}:{}:*:*:*:*:*:*"
APACHE = "cpe:2.3:a:apache:http_server:{}:*:*:*:*:*:*:*"


def record(*matches, status="Analyzed", text="A flaw.", score=7.5, and_config=False, configs=True):
    nodes = [{"operator": "OR", "cpeMatch": list(matches)}]
    if and_config:
        nodes.append({"operator": "OR", "cpeMatch": [match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*")]})
    cve = {"id": "CVE-2020-0001", "vulnStatus": status, "descriptions": [{"lang": "en", "value": text}],
           "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score}}]}}
    if configs:
        cve["configurations"] = [{"operator": "AND" if and_config else None, "nodes": nodes}]
    return {"cve": cve}


# ---- versions --------------------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text,parsed", [("6.6.1p1", ((6, 6, 1), 1)), ("2.4.7", ((2, 4, 7), 0)), ("7.4", ((7, 4), 0)), ("8.9p2", ((8, 9), 2)), (" 2.4.7 ", ((2, 4, 7), 0))])
def test_versions_are_parsed_with_the_openssh_patch_level(text, parsed):
    assert v(text) == parsed


@pytest.mark.parametrize("text", ["", None, "abc", "2.4.x", "2.4.7-ubuntu", "p1"])
def test_odd_versions_are_not_parsed(text):
    assert v(text) is None


@pytest.mark.parametrize("m,version,expected", [
    (match(APACHE.format("*"), versionEndExcluding="2.4.10"), "2.4.7", True),
    (match(APACHE.format("*"), versionEndExcluding="2.4.7"), "2.4.7", False),          # the end is excluded
    (match(APACHE.format("*"), versionEndIncluding="2.4.7"), "2.4.7", True),
    (match(APACHE.format("*"), versionStartIncluding="2.4.8", versionEndExcluding="2.4.60"), "2.4.7", False),   # starts after our version
    (match(APACHE.format("*"), versionStartExcluding="2.4.7", versionEndExcluding="2.4.60"), "2.4.7", False),
    (match(APACHE.format("*"), versionStartIncluding="2.4.0", versionEndIncluding="2.4.7"), "2.4.7", True),
    (match(APACHE.format("*")), "2.4.7", True),                                           # every version
    (match(APACHE.format("2.4.7")), "2.4.7", True),                                       # exactly this version
    (match(APACHE.format("2.4.6")), "2.4.7", False),
    (match(SSH.format("6.6.1", "p1")), "6.6.1p1", True),
    (match(SSH.format("6.6.1", "p2")), "6.6.1p1", False),
    (match(SSH.format("*", "*"), versionEndExcluding="7.4"), "6.6.1p1", True),
    (match(SSH.format("*", "*"), versionEndExcluding="6.6.1"), "6.6.1p1", False),         # 6.6.1p1 is after 6.6.1
    (match(SSH.format("*", "*"), versionEndIncluding="6.6.1p1"), "6.6.1p1", True),
    (match(SSH.format("*", "*"), versionEndExcluding="10.6"), "6.6.1p1", True),           # an old version is below a new fix
    (match(SSH.format("*", "*"), versionEndExcluding="bad"), "6.6.1p1", None),            # cannot compare: never a silent yes
    (match("cpe:short"), "6.6.1p1", None),
])
def test_ranges_and_exact_versions(m, version, expected):
    assert ca.match_includes(m, v(version)) is expected


# ---- verdicts --------------------------------------------------------------------------------------------------------------------------------

def check(rec, family="apache", version="2.4.7", shown=7.5):
    return ca.evaluate(rec, "CVE-2020-0001", family, version, shown)


def test_a_cve_in_range_for_the_detected_product_is_ok():
    row = check(record(match(APACHE.format("*"), versionEndExcluding="2.4.10")))
    assert row["verdict"] == "ok" and row["hints"] == [] and row["nvd_score"] == 7.5


def test_a_cve_that_nvd_does_not_have_is_not_found():
    assert check(None)["verdict"] == "not_found"


def test_a_rejected_cve_is_rejected_by_status_or_by_text():
    assert check(record(match(APACHE.format("*")), status="Rejected"))["verdict"] == "rejected"
    assert check(record(match(APACHE.format("*")), text="** REJECT ** DO NOT USE THIS CVE"))["verdict"] == "rejected"


def test_a_cve_about_another_product_is_no_product_config():
    other = match("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", versionEndExcluding="9")
    assert check(record(other))["verdict"] == "no_product_config"
    assert check(record({**match(APACHE.format("*")), "vulnerable": False}))["verdict"] == "no_product_config"   # listed but not as vulnerable


def test_a_version_outside_every_range_is_wrong():
    rec = record(match(APACHE.format("*"), versionStartIncluding="2.4.10", versionEndExcluding="2.4.30"), match(APACHE.format("2.2.0")))
    assert check(rec)["verdict"] == "range_excludes"


def test_a_cve_with_no_configuration_cannot_be_verified_and_is_not_called_ok():
    row = check(record(match(APACHE.format("*")), configs=False))
    assert row["verdict"] == "analysis_pending"
    assert ca.summarize([row])["could_not_verify"] == 1 and ca.summarize([row])["wrong"] == 0


def test_hints_when_it_needs_another_component_or_names_a_platform_or_the_score_differs():
    rec = record(match(SSH.format("*", "*"), versionEndExcluding="10.6"), text="sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround", and_config=True)
    row = check(rec, "openssh", "6.6.1p1", shown=8.1)
    assert row["verdict"] == "ok"
    assert "needs_other_component" in row["hints"] and any("musl" in h for h in row["hints"]) and "score_differs" in row["hints"]


def test_an_undetectable_version_is_an_error_not_a_pass():
    assert check(record(match(APACHE.format("*"))), version="weird")["verdict"] == "error"


def test_the_summary_counts_wrong_separately_from_could_not_verify():
    rows = [{"verdict": "ok", "hints": ["x"]}, {"verdict": "ok", "hints": []}, {"verdict": "range_excludes", "hints": []}, {"verdict": "rejected", "hints": []},
            {"verdict": "analysis_pending", "hints": []}, {"verdict": "error", "hints": []}]
    s = ca.summarize(rows)
    assert (s["checked"], s["wrong"], s["could_not_verify"], s["ok_with_hints"]) == (6, 2, 2, 1)


# ---- the command -----------------------------------------------------------------------------------------------------------------------------

def scan_with(cves):
    account_id, _ = make_account("admin")
    with SessionLocal() as db:
        site = Website(owner_id=account_id, client_id=None, domain="scanme.nmap.org", name="s", url="https://scanme.nmap.org/", environment="production",
                       verification_method="test_target", verification_status="verified", verified_at=utc_now())
        db.add(site)
        db.flush()
        scan = Scan(id=str(uuid4()), website_id=site.id, owner_id=account_id, scan_type="standard", trigger="manual", status="completed", requested_at=utc_now())
        db.add(scan)
        db.flush()
        for i, (cve, product, version, score) in enumerate(cves):
            db.add(ScanFinding(scan_id=scan.id, fingerprint=f"{i:064d}", kind="vuln", check_id=f"cve:{cve}", title=f"{product} {version} has a known vulnerability ({cve})",
                               location="x", port=80, severity="high", confidence="possible", group="needs_checking", cve_id=cve, cvss_score=score,
                               evidence=f"Your server reports {product} {version}."))
        db.add(ScanFinding(scan_id=scan.id, fingerprint="f" * 64, kind="config", check_id="header:csp-missing", title="No CSP", location="x", severity="low",
                           confidence="confirmed", group="findings"))
        db.commit()
        return scan.id


def test_the_command_checks_each_cve_only_by_id_saves_progress_and_reports_the_wrong_ones(tmp_path, monkeypatch, capsys):
    scan_id = scan_with([("CVE-2020-0001", "Apache HTTP Server", "2.4.7", 7.5), ("CVE-2020-0002", "OpenSSH", "6.6.1p1", 5.0), ("CVE-2020-0003", "Apache HTTP Server", "2.4.7", 9.0)])
    sent = []

    def fake(source, method, path, *, params=None, **kw):
        sent.append((source, path, params))
        cve = params["cveId"]
        if cve == "CVE-2020-0002":
            return {"vulnerabilities": [record(match(SSH.format("*", "*"), versionEndExcluding="6.0"), score=5.0)]}
        if cve == "CVE-2020-0003":
            return {"vulnerabilities": []}
        return {"vulnerabilities": [record(match(APACHE.format("*"), versionEndExcluding="2.4.10"))]}
    monkeypatch.setattr(vuln_sources, "http_json", fake)
    out = tmp_path / "audit.json"
    assert verify_cves.main(["--scan-id", scan_id, "--out", str(out)]) == 4   # exit code 4: some CVE ids are wrong
    rows = {r["cve"]: r["verdict"] for r in json.loads(out.read_text(encoding="utf-8"))["rows"]}
    assert rows == {"CVE-2020-0001": "ok", "CVE-2020-0002": "range_excludes", "CVE-2020-0003": "not_found"}
    assert [p[2] for p in sent] == [{"cveId": "CVE-2020-0001"}, {"cveId": "CVE-2020-0002"}, {"cveId": "CVE-2020-0003"}]   # only CVE ids are sent
    sent.clear()
    assert verify_cves.main(["--scan-id", scan_id, "--out", str(out)]) == 4
    assert sent == []   # a rerun continues from the saved progress and asks NVD nothing
    assert '"wrong": 2' in capsys.readouterr().out


def test_an_nvd_failure_is_recorded_as_could_not_verify_never_ok(tmp_path, monkeypatch):
    scan_id = scan_with([("CVE-2020-0001", "Apache HTTP Server", "2.4.7", 7.5)])

    def down(*a, **k):
        raise vuln_sources.SourceError("unreachable")
    monkeypatch.setattr(vuln_sources, "http_json", down)
    out = tmp_path / "a.json"
    assert verify_cves.main(["--scan-id", scan_id, "--out", str(out)]) == 0   # nothing proved wrong, but nothing proved right either
    row = json.loads(out.read_text(encoding="utf-8"))["rows"][0]
    assert row["verdict"] == "error" and row["error"] == "unreachable"
