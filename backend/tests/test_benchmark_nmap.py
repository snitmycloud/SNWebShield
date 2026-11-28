"""Benchmark: Nmap XML (ports and versions) as ground truth, port comparison, and the hand-written template."""
import json

import pytest

from app.cli import benchmark as cli
from app.cli import import_ground_truth
from app.db.session import SessionLocal
from app.models.scan import ScanPort
from app.services import benchmark as bm
from test_benchmark import make_scan

NMAP = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sV -oX scan.xml scanme.nmap.org" version="7.94">
<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1024,9929,31337"/>
<host><status state="up"/><address addr="45.33.32.156" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="6.6.1p1 Ubuntu 2ubuntu2.13" extrainfo="Ubuntu Linux; protocol 2.0"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.7"/></port>
<port protocol="tcp" portid="9929"><state state="open"/><service name="nping-echo"/></port>
<port protocol="tcp" portid="25"><state state="filtered"/></port>
</ports></host></nmaprun>"""


def nmap_file(tmp_path, text=NMAP):
    f = tmp_path / "scan.xml"
    f.write_text(text, encoding="utf-8")
    return f


def test_a_real_looking_nmap_file_with_its_bare_doctype_is_read_for_open_ports_and_versions(tmp_path):
    parsed = bm.import_nmap_xml(nmap_file(tmp_path))
    assert [p["port"] for p in parsed["ports"]] == [22, 80, 9929]   # the filtered port is not "open"
    ssh = parsed["ports"][0]
    assert (ssh["service"], ssh["product"], ssh["version"]) == ("ssh", "OpenSSH", "6.6.1p1 Ubuntu 2ubuntu2.13")
    assert parsed["scanned_ports"] == "1-1024,9929,31337" and parsed["address"] == "45.33.32.156" and parsed["nmap_version"] == "7.94"


@pytest.mark.parametrize("text", [
    NMAP.replace("<!DOCTYPE nmaprun>", '<!DOCTYPE nmaprun [<!ENTITY a "b">]>'),
    NMAP.replace("<nmaprun ", '<!ENTITY x "y"><nmaprun '),
    "<notnmap/>",
    '<nmaprun><host><status state="up"/></host><host><status state="up"/></host></nmaprun>',
    "<nmaprun>",
    "",
])
def test_unsafe_wrong_or_multi_host_nmap_files_are_refused(tmp_path, text):
    with pytest.raises(bm.BenchmarkError):
        bm.import_nmap_xml(nmap_file(tmp_path, text))


def test_a_host_that_is_down_is_not_counted_as_a_second_host(tmp_path):
    two = NMAP.replace("</nmaprun>", '<host><status state="down"/></host></nmaprun>')
    assert len(bm.import_nmap_xml(nmap_file(tmp_path, two))["ports"]) == 3


def port_truth(ports, scanned=""):
    return bm.validate_truth({"target": "scanme.nmap.org", "source": "nmap", "scanned_ports": scanned, "ports": ports})


def test_ports_are_detected_missed_extra_and_outside_the_truth_scan_and_versions_are_judged():
    t = port_truth([{"port": 22, "service": "ssh", "product": "OpenSSH", "version": "6.6.1p1 Ubuntu 2ubuntu2.13"}, {"port": 80, "product": "Apache httpd", "version": "2.4.7"},
                    {"port": 443, "product": "nginx", "version": ""}, {"port": 9929, "service": "nping-echo"}, {"port": 25, "state": "filtered"}], scanned="1-1024,9929")
    ours = [{"port": 22, "version": "6.6.1p1"}, {"port": 80, "version": "2.2.22"}, {"port": 443, "version": None}, {"port": 8080, "service": "http-proxy"}, {"port": 31337}]
    p = bm.compare(t, [], ports=ours)["ports"]
    assert (p["truth_open"], p["detected"], p["missed"]) == (4, 3, 1)   # 22, 80, 443 found; 9929 missed; the filtered 25 is not "open"
    assert [r["port"] for r in p["missed_ports"]] == [9929]
    assert p["versions"] == {"match": 1, "mismatch": 1, "not_disclosed": 0, "no_truth": 1}
    assert p["extra_ports"] == [] and [r["port"] for r in p["outside_ports"]] == [8080, 31337]   # outside 1-1024,9929
    assert p["recall"] == 0.75


def test_a_port_we_report_inside_the_truth_scan_but_nmap_did_not_list_is_extra():
    p = bm.compare(port_truth([{"port": 22}], scanned="1-1024"), [], ports=[{"port": 22}, {"port": 1000}])["ports"]
    assert [r["port"] for r in p["extra_ports"]] == [1000] and p["detected"] == 1


@pytest.mark.parametrize("truth_version,ours,verdict", [
    ("6.6.1p1 Ubuntu 2ubuntu2.13", "6.6.1p1", "match"), ("2.4.7", "2.4.7 (Ubuntu)", "match"), ("2.4.7", "2.2.22", "mismatch"),
    ("2.4.7", None, "not_disclosed"), ("2.4.7", "  ", "not_disclosed"), ("", "1.0", "no_truth"), (" ", None, "no_truth"),
])
def test_version_verdicts(truth_version, ours, verdict):
    assert bm.version_verdict(truth_version, ours) == verdict


def test_ground_truth_with_only_ports_is_valid_and_bad_ports_are_refused():
    assert bm.validate_truth({"target": "x", "ports": [{"port": 22}]})["entries"] == []
    for bad in ({"port": 0}, {"port": 70000}, {"port": "22"}, {"port": True}, {}, 5):
        with pytest.raises(bm.BenchmarkError):
            bm.validate_truth({"target": "x", "ports": [bad]})


def test_the_summary_lists_missed_ports_and_version_problems():
    t = port_truth([{"port": 22, "version": "6.6.1p1"}, {"port": 80, "version": "2.4.7"}, {"port": 53}])
    text = bm.summary_text(bm.compare(t, [], ports=[{"port": 22, "version": "7.0"}, {"port": 80}]))
    assert "MISSED 1" in text and "missed port: 53" in text and "version mismatch: port 22" in text and "version not_disclosed: port 80" in text


def test_the_nmap_command_writes_the_ports_and_keeps_hand_written_entries(tmp_path, capsys):
    out_dir = tmp_path / "gt"
    out_dir.mkdir()
    (out_dir / "scanme.nmap.org.json").write_text(json.dumps({"target": "scanme.nmap.org", "source": "manual", "entries": [
        {"check_id": "header:hsts-missing", "port": 443, "severity": "low"}]}), encoding="utf-8")
    assert import_ground_truth.main(["--target", "scanme.nmap.org", "--nmap", str(nmap_file(tmp_path)), "--out-dir", str(out_dir)]) == 0
    loaded = bm.load_truth(out_dir / "scanme.nmap.org.json")
    assert [p["port"] for p in loaded["ports"]] == [22, 80, 9929] and len(loaded["entries"]) == 1 and loaded["source"] == "manual"
    assert loaded["scanned_ports"] == "1-1024,9929,31337"
    assert "3 open ports" in capsys.readouterr().out
    assert import_ground_truth.main(["--target", "scanme.nmap.org", "--nmap", str(tmp_path / "missing.xml"), "--out-dir", str(out_dir)]) == 2


def test_the_template_is_valid_commented_and_never_overwrites(tmp_path, capsys):
    assert import_ground_truth.main(["--target", "Scanme.Nmap.Org", "--template", "--out-dir", str(tmp_path)]) == 0
    path = tmp_path / "scanme.nmap.org.json"
    text = path.read_text(encoding="utf-8")
    assert text.count("//") > 15 and "header:hsts-missing" in text and "tls:self-signed" in text and "nmap -sV -oX" in text
    loaded = bm.load_truth(path)   # the comment lines are skipped; an unfilled template is valid and empty
    assert loaded["target"] == "scanme.nmap.org" and loaded["entries"] == [] and loaded["ports"] == [] and loaded["source"] == "manual"
    uncommented = text.replace('    // {"check_id": "header:hsts-missing", "port": 443, "severity": "low", "status": "present", "note": "checked in the browser dev tools"},',
                               '    {"check_id": "header:hsts-missing", "port": 443, "severity": "low", "status": "present"}')
    path.write_text(uncommented, encoding="utf-8")
    assert bm.load_truth(path)["entries"][0]["check_id"] == "header:hsts-missing"   # un-commenting an example works
    before = path.read_text(encoding="utf-8")
    assert import_ground_truth.main(["--target", "scanme.nmap.org", "--template", "--out-dir", str(tmp_path)]) == 1
    assert path.read_text(encoding="utf-8") == before and "already exists" in capsys.readouterr().out


def test_comment_stripping_only_removes_whole_comment_lines(tmp_path):
    f = tmp_path / "t.json"
    f.write_text('// a comment\n{"target": "x", "entries": [{"title": "see http://example.com // not a comment", "severity": "low"}]}\n', encoding="utf-8")
    assert "// not a comment" in bm.load_truth(f)["entries"][0]["title"]


def test_the_benchmark_command_scores_ports_from_the_scan_and_prints_them(tmp_path, capsys):
    scan_id, _ = make_scan(findings=[])
    with SessionLocal() as db:
        for number, version in ((22, "6.6.1p1"), (80, None), (8080, None)):
            db.add(ScanPort(scan_id=scan_id, port=number, state="open", service="x", version=version))
        db.commit()
    truth_dir = tmp_path / "t"
    truth_dir.mkdir()
    (truth_dir / "scanme.nmap.org.json").write_text(json.dumps({"target": "scanme.nmap.org", "scanned_ports": "1-1024", "ports": [
        {"port": 22, "version": "6.6.1p1"}, {"port": 80, "version": "2.4.7"}, {"port": 9929}]}), encoding="utf-8")
    assert cli.main(["--target", "scanme.nmap.org", "--scan-id", scan_id, "--truth-dir", str(truth_dir), "--out", str(tmp_path / "o")]) == 0
    out = capsys.readouterr().out
    assert "open ports (truth 3): detected 2, MISSED 1, extra 0, outside the truth scan 1" in out and "version not_disclosed: port 80" in out
    report = json.loads(next((tmp_path / "o").glob("*.json")).read_text(encoding="utf-8"))
    assert report["ports"]["versions"]["match"] == 1


def test_the_report_records_how_our_own_port_scan_went(tmp_path, capsys):
    from app.models.scan import Scan
    scan_id, _ = make_scan(findings=[])
    with SessionLocal() as db:
        db.get(Scan, scan_id).result = {"ports": {"scanned": 1011, "open": 3, "closed": 0, "filtered": 1008}}
        db.commit()
    assert cli.main(["--target", "scanme.nmap.org", "--scan-id", scan_id, "--truth-dir", str(tmp_path / "none"), "--out", str(tmp_path / "o")]) == 0
    assert "1011 scanned, 3 open, 0 closed, 1008 filtered" in capsys.readouterr().out
    assert json.loads(next((tmp_path / "o").glob("*.json")).read_text(encoding="utf-8"))["port_scan"]["filtered"] == 1008
