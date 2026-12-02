"""The repeatable CVE audit command (python -m app.cli.cve_audit) and its release check."""
import json
from uuid import uuid4

from app.cli import cve_audit as cli
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.scan import Scan, ScanPort
from app.models.website import Website
from app.services import cve_audit as ca, vuln_sources
from account_helpers import make_account

SSH = "cpe:2.3:a:openbsd:openssh:{}:{}:*:*:*:*:*:*"
UBUNTU_BANNER = "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13\n"


def match(criteria, **bounds):
    return {"vulnerable": True, "criteria": criteria, **bounds}


def cve(cve_id, nodes, status="Analyzed", text="A flaw."):
    return {"cve": {"id": cve_id, "vulnStatus": status, "descriptions": [{"lang": "en", "value": text}], "metrics": {},
                    "configurations": [{"operator": "AND" if len(nodes) > 1 else None, "nodes": nodes}]}}


def node(*matches):
    return {"operator": "OR", "cpeMatch": list(matches)}


NORMAL = cve("CVE-2016-0001", [node(match(SSH.format("*", "*"), versionEndExcluding="7.0"))])
ALPINE_ONLY = cve("CVE-2026-0002", [node(match(SSH.format("*", "*"), versionEndExcluding="10.6")),
                                    node({"vulnerable": False, "criteria": "cpe:2.3:o:alpinelinux:alpine_linux:*:*:*:*:*:*:*:*"})])
OTHER_PRODUCT = cve("CVE-2013-0003", [node(match("cpe:2.3:a:vendor:thing:*:*:*:*:*:*:*:*")),
                                      node({"vulnerable": False, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"})])


def row(verdict, condition=None, engine_shows=False, cve_id="CVE-2020-1000"):
    return {"cve": cve_id, "verdict": verdict, "condition": condition, "engine_shows": engine_shows, "hints": []}


def test_each_candidate_gets_one_outcome():
    assert ca.outcome(row("ok", "applies")) == "valid" and ca.outcome(row("ok", "conditional")) == "conditional" and ca.outcome(row("ok", "dropped")) == "dropped_by_condition"
    assert ca.outcome(row("no_product_config")) == "wrong_product" and ca.outcome(row("range_excludes")) == "wrong_version"
    assert ca.outcome(row("not_found")) == "wrong_id" and ca.outcome(row("rejected")) == "wrong_id"
    assert ca.outcome(row("analysis_pending")) == "unverified" and ca.outcome(row("error")) == "unverified"


def test_the_release_check_fails_when_the_scanner_shows_something_wrong_or_hides_something_valid():
    clean = [row("ok", "applies", True, "CVE-2020-1"), row("ok", "dropped", False, "CVE-2020-2"), row("no_product_config", None, False, "CVE-2020-3"),
             row("analysis_pending", None, True, "CVE-2020-4")]
    counts = ca.final_counts(clean)
    assert counts["checked"] == 4 and counts["valid"] == 1 and counts["wrong_product"] == 1 and counts["unverified"] == 1
    assert counts["engine_shows_but_wrong"] == [] and counts["engine_hides_but_valid"] == []
    bad = ca.final_counts([row("no_product_config", None, True, "CVE-2020-5"), row("ok", "dropped", True, "CVE-2020-6"),
                           row("ok", "applies", False, "CVE-2020-7"), row("ok", "conditional", False, "CVE-2020-8")])
    assert len(bad["engine_shows_but_wrong"]) == 2 and len(bad["engine_hides_but_valid"]) == 2


def scan_of_an_ubuntu_openssh(status="completed"):
    account_id, _ = make_account("admin")
    with SessionLocal() as db:
        site = Website(owner_id=account_id, client_id=None, domain="scanme.nmap.org", name="s", url="https://scanme.nmap.org/", environment="production",
                       verification_method="test_target", verification_status="verified", verified_at=utc_now())
        db.add(site)
        db.flush()
        scan = Scan(id=str(uuid4()), website_id=site.id, owner_id=account_id, scan_type="standard", trigger="manual", status=status, requested_at=utc_now())
        db.add(scan)
        db.flush()
        db.add(ScanPort(scan_id=scan.id, port=22, state="open", service="ssh", product="OpenSSH", version="6.6.1p1", banner=UBUNTU_BANNER, details={}))
        db.commit()
        return scan.id


def fake_nvd(monkeypatch, records, narrow, sent, tracker=None):
    by_id = {r["cve"]["id"]: r for r in records}

    def fake(source, method, path, *, params=None, **kw):
        if source == "ubuntu_web":   # Ubuntu's per-CVE record (the distro audit); nothing known unless the test says so
            return (tracker or {}).get(path.rsplit("/", 1)[-1][:-5], {"packages": []})
        sent.append(dict(params))
        if "cveId" in params:
            found = by_id.get(params["cveId"])
            return {"vulnerabilities": [found] if found else []}
        ids = narrow if "isVulnerable" in params else list(by_id)
        return {"totalResults": len(ids), "vulnerabilities": [by_id[i] for i in ids]}
    monkeypatch.setattr(vuln_sources, "http_json", fake)


def test_the_audit_command_sorts_every_candidate_and_finds_no_disagreement_with_the_fixed_scanner(tmp_path, monkeypatch, capsys):
    scan_id = scan_of_an_ubuntu_openssh()
    sent = []
    # NVD's wide answer has three CVEs; the scanner's own question (isVulnerable) returns the two where OpenSSH is the vulnerable one.
    fake_nvd(monkeypatch, [NORMAL, ALPINE_ONLY, OTHER_PRODUCT], ["CVE-2016-0001", "CVE-2026-0002"], sent)
    out = tmp_path / "audit.json"
    assert cli.main(["--scan-id", scan_id, "--out", str(out)]) == 0
    saved = json.loads(out.read_text(encoding="utf-8"))
    counts = saved["final_counts"]
    assert (counts["checked"], counts["valid"], counts["dropped_by_condition"], counts["wrong_product"]) == (3, 1, 1, 1)
    assert counts["engine_shows_but_wrong"] == [] and counts["engine_hides_but_valid"] == []
    rows = {r["cve"]: r for r in saved["rows"]}
    assert rows["CVE-2016-0001"]["engine_shows"] is True and rows["CVE-2026-0002"]["engine_shows"] is False and rows["CVE-2013-0003"]["engine_shows"] is False
    assert rows["CVE-2026-0002"]["facts"]["distro"] == "ubuntu"    # known from the stored banner
    assert all(set(p) <= {"cpeName", "resultsPerPage", "isVulnerable", "cveId"} for p in sent)   # only a product name with a version, and CVE ids, ever leave
    sent.clear()
    assert cli.main(["--scan-id", scan_id, "--out", str(out)]) == 0
    assert sent == []   # a rerun continues from the saved file and asks NVD nothing
    assert '"checked": 3' in capsys.readouterr().out


def test_the_audit_command_fails_when_the_scanner_shows_a_wrong_product(tmp_path, monkeypatch):
    scan_id = scan_of_an_ubuntu_openssh()
    fake_nvd(monkeypatch, [NORMAL, OTHER_PRODUCT], ["CVE-2016-0001", "CVE-2013-0003"], [])
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "a.json")]) == 0   # the fixed scanner does not use the other-product CVE even if NVD returned it
    # a scanner bug is simulated: its parsing keeps the CVE although NVD does not list OpenSSH as vulnerable
    monkeypatch.setattr(cli.engine_vulns, "normalize_nvd", lambda data, vendor, product: {"advisories": [{"id": data["vulnerabilities"][0]["cve"]["id"], "score": None, "configs": [], "ranges": []}]})
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "b.json")]) == 4
    assert "CVE-2013-0003" in json.loads((tmp_path / "b.json").read_text(encoding="utf-8"))["final_counts"]["engine_shows_but_wrong"]


def test_an_nvd_failure_stops_the_audit_cleanly_and_a_rerun_continues(tmp_path, monkeypatch, capsys):
    scan_id = scan_of_an_ubuntu_openssh()

    def down(*a, **k):
        raise vuln_sources.SourceError("unreachable")
    monkeypatch.setattr(vuln_sources, "http_json", down)
    out = tmp_path / "a.json"
    assert cli.main(["--scan-id", scan_id, "--out", str(out)]) == 2
    assert "Run the same command again" in capsys.readouterr().out
    fake_nvd(monkeypatch, [NORMAL], ["CVE-2016-0001"], [])
    assert cli.main(["--scan-id", scan_id, "--out", str(out)]) == 0


def test_an_unfinished_or_missing_scan_is_refused(tmp_path):
    assert cli.main(["--scan-id", "no-such-scan", "--out", str(tmp_path / "x.json")]) == 2
    assert cli.main(["--scan-id", scan_of_an_ubuntu_openssh("queued"), "--out", str(tmp_path / "y.json")]) == 2


# ---- distro verdicts against Ubuntu's own tracker ---------------------------------------------------------------------------------------------

from datetime import timedelta
from app.models.distro import DistroFix, DistroSource


def seed_ubuntu_data(*rows, fresh=True):
    with SessionLocal() as db:
        db.add_all(rows)
        if fresh:
            db.merge(DistroSource(source="ubuntu_osv", last_success_at=utc_now(), last_attempt_at=utc_now(), records=len(rows) or 1))
        db.commit()


def ubuntu_fix(cve, version, pro=False):
    return DistroFix(distro="ubuntu", release="14.04", package="openssh", cve_id=cve, pro=pro, fixed_version=version, ambiguous=False)


def tracker_says(status, description="", pocket="security"):
    return {"packages": [{"name": "openssh", "statuses": [{"release_codename": "trusty", "status": status, "description": description, "pocket": pocket}]}]}


def test_the_scanner_and_ubuntus_tracker_agree_so_the_distro_audit_passes(tmp_path, monkeypatch, capsys):
    scan_id = scan_of_an_ubuntu_openssh()
    seed_ubuntu_data(ubuntu_fix("CVE-2016-0001", "1:6.6p1-2ubuntu2.11"), ubuntu_fix("CVE-2016-0009", "1:6.6p1-2ubuntu2.10"))   # the second only helps rebuild the package version
    record = NORMAL
    fake_nvd(monkeypatch, [record], ["CVE-2016-0001"], [], tracker={"CVE-2016-0001": tracker_says("released", "1:6.6p1-2ubuntu2.11")})
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "a.json")]) == 0
    saved = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    row = saved["rows"][0]
    assert (row["distro_engine"], row["distro_tracker"], row["distro_agree"]) == ("fixed", "fixed", "agree") and row["distro_installed"] == "1:6.6p1-2ubuntu2.13"
    d = saved["final_counts"]["distro"]
    assert d["audited"] == 1 and d["resolved"] == 1 and d["hard_disagreements"] == []
    assert saved["final_counts"]["engine_hides_but_valid"] == []      # resolved by Ubuntu's data is not "hidden"
    assert row["engine_shows"] is False


def test_a_hard_disagreement_fails_the_audit_when_the_scanner_hides_what_the_tracker_says_is_vulnerable(tmp_path, monkeypatch):
    scan_id = scan_of_an_ubuntu_openssh()
    seed_ubuntu_data(ubuntu_fix("CVE-2016-0001", "1:6.6p1-2ubuntu2.11"), ubuntu_fix("CVE-2016-0009", "1:6.6p1-2ubuntu2.10"))
    record = NORMAL
    fake_nvd(monkeypatch, [record], ["CVE-2016-0001"], [], tracker={"CVE-2016-0001": tracker_says("needed")})     # bulk says fixed, the tracker says not fixed
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "b.json")]) == 4
    assert json.loads((tmp_path / "b.json").read_text(encoding="utf-8"))["final_counts"]["distro"]["hard_disagreements"] == ["CVE-2016-0001"]


def test_a_gap_in_coverage_is_reported_but_does_not_fail_the_audit(tmp_path, monkeypatch):
    scan_id = scan_of_an_ubuntu_openssh()
    seed_ubuntu_data(fresh=False)      # no fresh Ubuntu data: the scanner cannot resolve anything
    record = NORMAL
    fake_nvd(monkeypatch, [record], ["CVE-2016-0001"], [], tracker={"CVE-2016-0001": tracker_says("not-affected", "code not present")})
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "c.json")]) == 0
    d = json.loads((tmp_path / "c.json").read_text(encoding="utf-8"))["final_counts"]
    assert d["distro"]["scanner_left_unresolved"] == ["CVE-2016-0001"] and d["distro"]["hard_disagreements"] == [] and d["engine_hides_but_valid"] == []


def test_the_comparison_rules():
    from app.services import cve_audit as ca
    assert ca.compare_distro("fixed", "fixed") == "agree" and ca.compare_distro("not_affected", "fixed") == "agree"      # both settled: the same direction
    assert ca.compare_distro("fixed", "unfixed") == "hard_disagreement" and ca.compare_distro("not_affected", "vulnerable_fix_exists") == "hard_disagreement"
    assert ca.compare_distro("unfixed", "fixed") == "hard_disagreement" and ca.compare_distro("esm_only", "not_affected") == "hard_disagreement"
    assert ca.compare_distro("unfixed", "esm_only") == "agree" and ca.compare_distro("unknown", "unknown") == "agree"
    assert ca.compare_distro("fixed", "unknown") == "engine_resolved_tracker_cannot_say" and ca.compare_distro("unknown", "fixed") == "scanner_left_unresolved"
    assert ca.compare_distro("fix_exists_version_unknown", "unfixed") == "scanner_left_unresolved"


def test_a_tracker_that_does_not_answer_is_listed_as_not_compared_never_as_agreement(tmp_path, monkeypatch, capsys):
    scan_id = scan_of_an_ubuntu_openssh()
    seed_ubuntu_data(ubuntu_fix("CVE-2016-0001", "1:6.6p1-2ubuntu2.11"), ubuntu_fix("CVE-2016-0009", "1:6.6p1-2ubuntu2.10"))
    fake_nvd(monkeypatch, [NORMAL], ["CVE-2016-0001"], [], tracker={})
    plain = vuln_sources.http_json
    def down_for_ubuntu(source, method, path, **kw):
        if source == "ubuntu_web":
            raise vuln_sources.SourceError("http_503")
        return plain(source, method, path, **kw)
    monkeypatch.setattr(vuln_sources, "http_json", down_for_ubuntu)
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "d.json")]) == 0
    assert "could NOT be compared" in capsys.readouterr().out
    d = json.loads((tmp_path / "d.json").read_text(encoding="utf-8"))["final_counts"]["distro"]
    assert d["tracker_unreachable"] == ["CVE-2016-0001"] and d["hard_disagreements"] == []
    monkeypatch.setattr(vuln_sources, "http_json", plain)      # Ubuntu is back
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "d.json")]) == 0      # a plain resume does not ask again
    assert json.loads((tmp_path / "d.json").read_text(encoding="utf-8"))["final_counts"]["distro"]["tracker_unreachable"] == ["CVE-2016-0001"]
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "d.json"), "--retry-unreachable"]) == 0
    assert json.loads((tmp_path / "d.json").read_text(encoding="utf-8"))["final_counts"]["distro"]["tracker_unreachable"] == []


def test_every_run_writes_its_own_log_and_an_atomic_summary_with_the_exit_reason(tmp_path, monkeypatch):
    scan_id = scan_of_an_ubuntu_openssh()
    seed_ubuntu_data(ubuntu_fix("CVE-2016-0001", "1:6.6p1-2ubuntu2.11"), ubuntu_fix("CVE-2016-0009", "1:6.6p1-2ubuntu2.10"))
    fake_nvd(monkeypatch, [NORMAL], ["CVE-2016-0001"], [], tracker={"CVE-2016-0001": tracker_says("released", "1:6.6p1-2ubuntu2.11")})
    monkeypatch.setattr(cli, "datetime", type("D", (), {"now": staticmethod(lambda tz=None: __import__("datetime").datetime(2026, 12, 2, 10, 0, int(next(clock)), tzinfo=tz))}))
    clock = iter(range(10, 50))
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "a.json")]) == 0
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "a.json")]) == 0
    summaries = sorted((tmp_path / "runs").glob("*.summary.json"))
    logs = sorted((tmp_path / "runs").glob("*.log"))
    assert len(summaries) == 2 and len(logs) == 2 and not list((tmp_path / "runs").glob("*.tmp"))      # a new file each run, no temp file left behind
    s = json.loads(summaries[-1].read_text(encoding="utf-8"))
    assert s["exit_code"] == 0 and s["reason"] == "completed_clean" and s["counts"]["distro"]["hard_disagreements"] == [] and s["log_file"] == logs[-1].name
    assert "products with a version to audit" in logs[-1].read_text(encoding="utf-8")


def test_a_disagreement_a_missing_scan_and_a_crash_are_each_named_in_the_summary(tmp_path, monkeypatch):
    scan_id = scan_of_an_ubuntu_openssh()
    seed_ubuntu_data(ubuntu_fix("CVE-2016-0001", "1:6.6p1-2ubuntu2.11"), ubuntu_fix("CVE-2016-0009", "1:6.6p1-2ubuntu2.10"))
    fake_nvd(monkeypatch, [NORMAL], ["CVE-2016-0001"], [], tracker={"CVE-2016-0001": tracker_says("needed")})
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "x" / "a.json")]) == 4
    assert cli.main(["--scan-id", "no-such-scan", "--out", str(tmp_path / "y" / "a.json")]) == 2
    def boom(*a, **k):
        raise RuntimeError("secret internals")
    monkeypatch.setattr(cli, "items_from_scan", boom)
    assert cli.main(["--scan-id", scan_id, "--out", str(tmp_path / "z" / "a.json")]) == 1
    reasons = [json.loads(next((tmp_path / d / "runs").glob("*.summary.json")).read_text(encoding="utf-8"))["reason"] for d in ("x", "y", "z")]
    assert reasons == ["disagreements_found", "scan_not_found_or_not_finished", "crashed:RuntimeError"]
