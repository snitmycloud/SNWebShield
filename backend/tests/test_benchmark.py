"""Accuracy benchmark: matching, the three buckets, ground truth import (Nessus, OpenVAS, CSV), the fixed test target list and the CLI."""
import json
import threading
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.cli import benchmark as cli
from app.cli import import_ground_truth
from app.core.config import LISTED_BUT_DISABLED_TARGETS, TEST_TARGETS, settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.main import app
from app.models.scan import Scan, ScanFinding
from app.models.website import Website
from app.services import benchmark as bm
from account_helpers import account_headers, make_account


def entry(**kw):
    base = {"cve": None, "check_id": None, "port": None, "title": "", "severity": "high", "status": "present", "source": "nessus", "note": ""}
    base.update(kw)
    return base


def truth(*entries, target="scanme.nmap.org"):
    return bm.validate_truth({"target": target, "source": "nessus", "generated": "2026-11-29", "entries": list(entries)})


def finding(**kw):
    base = {"check_id": "x", "title": "t", "port": None, "severity": "high", "confidence": "confirmed", "cve_id": None}
    base.update(kw)
    return base


# ---- comparison ------------------------------------------------------------------------------------------------------------------------------

def test_detected_missed_wrong_unconfirmed_and_disputed_are_counted_separately():
    t = truth(entry(cve="CVE-2020-0001", port=22), entry(cve="CVE-2020-0002", port=80), entry(cve="CVE-2020-0003", status="absent"),
              entry(cve="CVE-2020-0004", status="disputed"))
    found = [finding(cve_id="CVE-2020-0001", port=22), finding(cve_id="CVE-2020-0003"), finding(cve_id="CVE-2020-0004"), finding(check_id="other", title="Something else")]
    report = bm.compare(t, found)
    c = report["counts"]
    assert (c["truth_present"], c["detected"], c["missed"], c["wrong"], c["unconfirmed"], c["disputed"]) == (2, 1, 1, 1, 1, 1)
    assert report["recall"] == 0.5
    assert report["precision_range"] == [round(1 / 3, 3), 0.5]
    assert [m["entry"]["cve"] for m in report["missed"]] == ["CVE-2020-0002"]
    assert [w["entry"]["cve"] for w in report["wrong"]] == ["CVE-2020-0003"]
    assert report["disputed"][0]["found"] is True   # a disputed finding is in no count
    assert report["by_severity"]["high"] == {"detected": 1, "missed": 1}


def test_matching_uses_the_cve_then_check_id_and_port_then_the_title():
    t = truth(entry(cve="CVE-2019-0001, CVE-2019-0002"), entry(check_id="http-missing-hsts", port=443), entry(title="Weak SSH algorithms", port=22))
    found = [finding(cve_id="CVE-2019-0002"), finding(check_id="HTTP-MISSING-HSTS", port=443), finding(check_id="a", title="weak  ssh algorithms", port=22)]
    assert bm.compare(t, found)["counts"]["detected"] == 3
    assert bm.compare(t, [finding(check_id="http-missing-hsts", port=80)])["counts"]["missed"] == 3   # the port is part of the key


def test_informational_findings_are_not_compared_unless_asked():
    t = truth(entry(title="Technology: nginx", severity="info"))
    found = [finding(title="Technology: nginx", severity="info"), finding(cve_id="CVE-2021-0001", severity="medium")]
    default = bm.compare(t, found)
    assert default["counts"]["truth_present"] == 0 and default["counts"]["unconfirmed"] == 1
    assert bm.compare(t, found, include_info=True)["counts"]["detected"] == 1


def test_a_scan_that_did_not_finish_is_could_not_benchmark_never_a_score():
    report = bm.compare(truth(entry(cve="CVE-2020-0001")), [], scan_complete=False)
    assert report["status"] == "could_not_benchmark" and "counts" not in report
    assert "COULD NOT BENCHMARK" in bm.summary_text(report)


def test_an_empty_truth_and_an_empty_scan_give_no_percentages_instead_of_a_division_error():
    report = bm.compare(truth(), [])
    assert report["recall"] is None and report["precision_range"] == [None, None]
    assert "n/a" in bm.summary_text(report)


def test_the_summary_names_the_misses_and_the_wrong_ones():
    report = bm.compare(truth(entry(cve="CVE-2020-0002", port=80), entry(cve="CVE-2020-0003", status="absent")), [finding(cve_id="CVE-2020-0003")])
    text = bm.summary_text(report)
    assert "MISSED 1" in text and "missed: [high] CVE-2020-0002" in text and "wrong: [high] CVE-2020-0003" in text


# ---- ground truth validation -----------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [
    [], {"entries": []}, {"target": "x", "entries": "no"}, {"target": "x", "entries": [5]}, {"target": "x", "entries": [{"title": "a", "status": "maybe"}]},
    {"target": "x", "entries": [{"title": "a", "severity": "huge"}]}, {"target": "x", "entries": [{"port": 22}]},
])
def test_bad_ground_truth_is_refused_with_a_clear_error(bad):
    with pytest.raises(bm.BenchmarkError):
        bm.validate_truth(bad)


def test_missing_oversize_and_broken_files_are_refused(tmp_path, monkeypatch):
    with pytest.raises(bm.BenchmarkError):
        bm.load_truth(tmp_path / "nope.json")
    broken = tmp_path / "broken.json"
    broken.write_text("{oops", encoding="utf-8")
    with pytest.raises(bm.BenchmarkError):
        bm.load_truth(broken)
    monkeypatch.setattr(bm, "MAX_FILE_BYTES", 10)
    big = tmp_path / "big.json"
    big.write_text(json.dumps({"target": "x", "entries": []}), encoding="utf-8")
    with pytest.raises(bm.BenchmarkError):
        bm.load_truth(big)


# ---- importers -------------------------------------------------------------------------------------------------------------------------------

NESSUS = """<?xml version="1.0"?><NessusClientData_v2><Report name="r"><ReportHost name="h">
<ReportItem port="22" svc_name="ssh" protocol="tcp" severity="3" pluginID="1" pluginName="OpenSSH &lt; 7.4 Multiple Vulnerabilities"><cve>CVE-2016-10009</cve><cve>CVE-2016-10010</cve></ReportItem>
<ReportItem port="80" svc_name="www" protocol="tcp" severity="2" pluginID="2" pluginName="Missing HSTS"></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="3" pluginName="OS identification"></ReportItem>
</ReportHost></Report></NessusClientData_v2>"""

OPENVAS = """<report><results><result><name>x</name><port>22/tcp</port><severity>7.8</severity>
<nvt oid="1.2.3"><name>OpenSSH Vulnerability</name><refs><ref type="cve" id="CVE-2016-10009"/></refs></nvt></result>
<result><port>general/tcp</port><severity>0.0</severity><nvt oid="9"><name>Info only</name></nvt></result></results></report>"""

CSV = "CVE,Risk,Host,Protocol,Port,Name\nCVE-2018-15473,Medium,1.2.3.4,tcp,22,OpenSSH User Enumeration\n,None,1.2.3.4,tcp,0,Ping\n"


def test_a_nessus_export_becomes_entries_with_severities_cves_and_ports(tmp_path):
    f = tmp_path / "a.nessus"
    f.write_text(NESSUS, encoding="utf-8")
    entries = bm.import_export(f)
    by_title = {e["title"]: e for e in entries}
    assert by_title["OpenSSH < 7.4 Multiple Vulnerabilities"]["cve"] == "CVE-2016-10009,CVE-2016-10010" and by_title["Missing HSTS"]["severity"] == "medium"
    assert by_title["OpenSSH < 7.4 Multiple Vulnerabilities"]["port"] == 22 and by_title["OS identification"]["severity"] == "info"


def test_an_openvas_xml_and_a_csv_export_are_read_and_merged_without_duplicates(tmp_path):
    a, b, c = tmp_path / "a.nessus", tmp_path / "b.xml", tmp_path / "c.csv"
    a.write_text(NESSUS, encoding="utf-8")
    b.write_text(OPENVAS, encoding="utf-8")
    c.write_text(CSV, encoding="utf-8")
    entries = bm.import_export(a) + bm.import_export(b, "openvas") + bm.import_export(c)
    merged = bm.merge_entries([e for e in entries if e["severity"] != "info"])
    ssh = [e for e in merged if "CVE-2016-10009" in (e["cve"] or "")]
    assert len(ssh) == 1 and set(ssh[0]["source"].split("+")) == {"nessus", "openvas"}
    assert any(e["cve"] == "CVE-2018-15473" and e["severity"] == "medium" for e in merged)


@pytest.mark.parametrize("payload", [
    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><NessusClientData_v2>&a;</NessusClientData_v2>',
    '<NessusClientData_v2><!ENTITY x "y"></NessusClientData_v2>',
])
def test_xml_with_a_doctype_or_entities_is_refused(tmp_path, payload):
    f = tmp_path / "evil.nessus"
    f.write_text(payload, encoding="utf-8")
    with pytest.raises(bm.BenchmarkError):
        bm.import_export(f)


def test_unknown_and_broken_exports_are_refused(tmp_path):
    for name, text in (("x.txt", "hello"), ("y.xml", "<a><b></a>")):
        f = tmp_path / name
        f.write_text(text, encoding="utf-8")
        with pytest.raises(bm.BenchmarkError):
            bm.import_export(f)


def test_the_import_command_writes_a_ground_truth_file_that_the_benchmark_can_read(tmp_path, capsys):
    a = tmp_path / "a.nessus"
    a.write_text(NESSUS, encoding="utf-8")
    assert import_ground_truth.main(["--target", "scanme.nmap.org", "--nessus", str(a), "--out-dir", str(tmp_path)]) == 0
    loaded = bm.load_truth(tmp_path / "scanme.nmap.org.json")
    assert loaded["target"] == "scanme.nmap.org" and len(loaded["entries"]) == 2 and all(e["status"] == "present" for e in loaded["entries"])   # the info entry is dropped
    assert import_ground_truth.main(["--target", "x", "--nessus", str(tmp_path / "missing.nessus"), "--out-dir", str(tmp_path)]) == 2
    assert "Could not import" in capsys.readouterr().out


# ---- the fixed test target list --------------------------------------------------------------------------------------------------------------

def test_the_three_public_targets_are_listed_but_only_the_one_with_written_permission_is_enabled():
    assert set(TEST_TARGETS) == {"scanme.nmap.org", "testphp.vulnweb.com", "demo.testfire.net"}
    assert settings.approved_test_targets == ("scanme.nmap.org",)
    assert set(LISTED_BUT_DISABLED_TARGETS) == {"testphp.vulnweb.com", "demo.testfire.net"}
    assert all(rule["permission"] == "not_stated" for name, rule in TEST_TARGETS.items() if not rule["enabled"])
    assert settings.test_target_limit("scanme.nmap.org") == 10
    assert settings.test_target_limit("testphp.vulnweb.com") == 2 and settings.test_target_limit("demo.testfire.net") == 2
    assert settings.test_target_limit("example.com") == 10   # the default, never used for a non-target


def test_a_listed_but_disabled_target_cannot_be_added_by_anyone_not_even_an_admin():
    with TestClient(app) as client:
        for role in ("admin", "user"):
            _, _, headers = account_headers(client, role)
            for typed in ("testphp.vulnweb.com", "https://DEMO.testfire.net/"):
                response = client.post("/api/v1/websites", json={"domain": typed}, headers=headers)
                assert response.status_code == 403 and "not enabled" in response.text
    from app.services import scans
    site = Website(owner_id=1, domain="testphp.vulnweb.com", verification_method="test_target", verification_status="verified")
    assert scans.is_test_target(site) is False   # a row that somehow exists is still not treated as an approved target


def test_the_target_rules_cannot_be_changed_from_the_environment_or_the_api(monkeypatch):
    monkeypatch.setenv("TEST_TARGETS", '{"evil.example.com": {"enabled": true}}')
    monkeypatch.setenv("APPROVED_TEST_TARGETS", "evil.example.com")
    from app.core.config import Settings
    assert Settings().approved_test_targets == ("scanme.nmap.org",)
    with TestClient(app) as client:
        assert "test_targets" not in str(client.get("/openapi.json").json()).lower()


# ---- the command -----------------------------------------------------------------------------------------------------------------------------

def make_scan(status="completed", findings=()):
    account_id, email = make_account("admin")
    with SessionLocal() as db:
        site = Website(owner_id=account_id, client_id=None, domain="scanme.nmap.org", name="scanme.nmap.org", url="https://scanme.nmap.org/", environment="production",
                       verification_method="test_target", verification_status="verified", verified_at=utc_now())
        db.add(site)
        db.flush()
        scan = Scan(id=str(uuid4()), website_id=site.id, owner_id=account_id, scan_type="standard", trigger="manual", status=status, requested_at=utc_now(),
                    started_at=utc_now(), ended_at=utc_now())
        db.add(scan)
        db.flush()
        for i, f in enumerate(findings):
            db.add(ScanFinding(scan_id=scan.id, fingerprint=f"{i:064d}", kind="vuln", check_id=f.get("check_id", f"c{i}"), title=f.get("title", "t"), location=f"l{i}",
                               port=f.get("port"), severity=f.get("severity", "high"), confidence=f.get("confidence", "confirmed"), group="findings", cve_id=f.get("cve_id")))
        db.commit()
        return scan.id, email


def test_the_command_refuses_targets_that_are_not_on_the_enabled_list(capsys):
    assert cli.main(["--target", "example.com", "--admin-email", "a@b.c"]) == 1
    assert "not on the fixed test target list" in capsys.readouterr().out
    for disabled in ("testphp.vulnweb.com", "demo.testfire.net"):
        assert cli.main(["--target", disabled, "--admin-email", "a@b.c"]) == 1
        assert "NOT ENABLED" in capsys.readouterr().out
    assert cli.main([]) == 1
    assert cli.main(["--target", "scanme.nmap.org"]) == 1   # starting a scan needs an administrator


def test_the_command_needs_the_website_added_by_an_active_administrator(capsys):
    assert cli.main(["--target", "scanme.nmap.org", "--admin-email", "nobody@example.com"]) == 1
    _, email = make_account("user")
    assert cli.main(["--target", "scanme.nmap.org", "--admin-email", email]) == 1   # a normal user is not an administrator
    capsys.readouterr()


def test_comparing_an_existing_scan_scores_it_and_saves_a_report_without_contacting_anything(tmp_path, monkeypatch, capsys):
    scan_id, _ = make_scan(findings=[{"cve_id": "CVE-2020-0001", "port": 22}, {"cve_id": "CVE-2020-0009", "port": 80}])
    truth_dir = tmp_path / "truth"
    truth_dir.mkdir()
    (truth_dir / "scanme.nmap.org.json").write_text(json.dumps({"target": "scanme.nmap.org", "source": "nessus", "generated": "2026-11-29", "entries": [
        {"cve": "CVE-2020-0001", "port": 22, "severity": "high"}, {"cve": "CVE-2020-0002", "port": 80, "severity": "high"}]}), encoding="utf-8")
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
    assert cli.main(["--target", "scanme.nmap.org", "--scan-id", scan_id, "--truth-dir", str(truth_dir), "--out", str(tmp_path / "out")]) == 0
    out = capsys.readouterr().out
    assert "detected 1, MISSED 1" in out and "unconfirmed 1" in out
    saved = list((tmp_path / "out").glob("*-scanme.nmap.org.json"))
    assert len(saved) == 1 and json.loads(saved[0].read_text(encoding="utf-8"))["counts"]["missed"] == 1


def test_an_unfinished_scan_is_could_not_benchmark_and_the_exit_code_says_so(tmp_path, capsys):
    scan_id, _ = make_scan(status="incomplete", findings=[{"cve_id": "CVE-2020-0001"}])
    truth_dir = tmp_path / "truth"
    truth_dir.mkdir()
    (truth_dir / "scanme.nmap.org.json").write_text(json.dumps({"target": "scanme.nmap.org", "entries": [{"cve": "CVE-2020-0001"}]}), encoding="utf-8")
    assert cli.main(["--target", "scanme.nmap.org", "--scan-id", scan_id, "--truth-dir", str(truth_dir), "--out", str(tmp_path / "o")]) == 2
    assert "COULD NOT BENCHMARK" in capsys.readouterr().out


def test_without_a_ground_truth_file_the_findings_are_listed_not_scored(tmp_path, capsys):
    scan_id, _ = make_scan(findings=[{"cve_id": "CVE-2020-0001"}])
    assert cli.main(["--target", "scanme.nmap.org", "--scan-id", scan_id, "--truth-dir", str(tmp_path / "none"), "--out", str(tmp_path / "o")]) == 0
    assert "1 findings" in capsys.readouterr().out and "No ground truth" in json.loads(next((tmp_path / "o").glob("*.json")).read_text(encoding="utf-8"))["reason"]


def test_a_bad_ground_truth_file_is_reported_not_a_crash(tmp_path, capsys):
    scan_id, _ = make_scan()
    truth_dir = tmp_path / "t"
    truth_dir.mkdir()
    (truth_dir / "scanme.nmap.org.json").write_text("{nope", encoding="utf-8")
    assert cli.main(["--target", "scanme.nmap.org", "--scan-id", scan_id, "--truth-dir", str(truth_dir), "--out", str(tmp_path / "o")]) == 2
    assert "COULD NOT BENCHMARK" in capsys.readouterr().out
