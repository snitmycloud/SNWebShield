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


def fake_nvd(monkeypatch, records, narrow, sent):
    by_id = {r["cve"]["id"]: r for r in records}

    def fake(source, method, path, *, params=None, **kw):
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
