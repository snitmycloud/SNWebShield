"""Distro-aware matching: detecting the release and exact package from banners, the verdict table, the budgeted fallback, and the engine end to end."""
import asyncio
import copy
from datetime import timedelta
from types import SimpleNamespace

import pytest

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.distro import DistroFix, DistroSource, DistroStatus
from app.models.intel import IntelStatus, KevEntry
from app.services import distro_data as dd, distro_match as dm, engine_eol, engine_vulns as ev, identify_items, vuln_sources
from test_conditions import metric, openssh_normal

HINTS = engine_eol.load()[1]
SSH_BANNER = "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13\n"


def item(key="openssh", version="6.6.1p1", text=SSH_BANNER, family="ubuntu", headers=None):
    found = identify_items.Item("cpe", key, ev.identify_items._MAP["products"][key]["label"], version, 22, "example.com:22", context_text=text, headers=headers or {})
    found.family = family
    return found


def fix(cve, version, *, pro=False, release="14.04", package="openssh", ambiguous=False):
    return DistroFix(distro="ubuntu", release=release, package=package, cve_id=cve, pro=pro, fixed_version=version, ambiguous=ambiguous)


def seed(*rows, fresh=True):
    with SessionLocal() as db:
        db.add_all(rows)
        if fresh:
            db.merge(DistroSource(source=dd.SOURCE, last_success_at=utc_now(), last_attempt_at=utc_now(), records=len(rows) or 1))
        db.commit()


def seed_base():
    """What Ubuntu's data holds for 14.04 OpenSSH: enough versions to rebuild "1:6.6p1-2ubuntu2.13" from the banner revision."""
    seed(fix("CVE-2018-15473", "1:6.6p1-2ubuntu2.11"), fix("CVE-2016-10009", "1:6.6p1-2ubuntu2.10"))


def S(status, version=None, note=None, pocket=None):
    return SimpleNamespace(status=status, fixed_version=version, note=note, pocket=pocket)


def F(version, pro=False, ambiguous=False):
    return SimpleNamespace(fixed_version=version, pro=pro, ambiguous=ambiguous)


DET = dm.Detected(release="14.04", package="openssh", binary="openssh-server", installed="1:6.6p1-2ubuntu2.13")
DET_UNKNOWN = dm.Detected(release="14.04", package="apache2", binary="apache2", installed=None)
DET_ESM = dm.Detected(release="14.04", package="openssh", binary="openssh-server", installed="1:6.6p1-2ubuntu2.13+esm1", esm=True)


# ---- detection -------------------------------------------------------------------------------------------------------------------------------

def test_the_ssh_banner_gives_the_release_and_the_exact_package_version_rebuilt_from_ubuntus_own_list():
    seed_base()
    with SessionLocal() as db:
        det = dm.detect(db, item(), HINTS)
    assert (det.release, det.package, det.binary, det.installed, det.esm) == ("14.04", "openssh", "openssh-server", "1:6.6p1-2ubuntu2.13", False)


def test_an_esm_revision_is_recognised_and_kept_in_the_version():
    seed_base()
    with SessionLocal() as db:
        det = dm.detect(db, item(text="SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13+esm1\n"), HINTS)
    assert det.esm is True and det.installed == "1:6.6p1-2ubuntu2.13+esm1"


def test_apache_on_ubuntu_gives_the_release_and_no_package_version():
    with SessionLocal() as db:
        det = dm.detect(db, item("apache", "2.4.7", "Apache/2.4.7 (Ubuntu)", headers={"server": "Apache/2.4.7 (Ubuntu)"}), HINTS)
    assert (det.release, det.package, det.binary, det.installed) == ("14.04", "apache2", "apache2", None)


def test_php_shows_its_package_revision_in_the_header():
    seed(fix("CVE-2015-0001", "5.5.9+dfsg-1ubuntu4.5", package="php5"))
    with SessionLocal() as db:
        det = dm.detect(db, item("php", "5.5.9", "PHP/5.5.9-1ubuntu4.5", headers={"x-powered-by": "PHP/5.5.9-1ubuntu4.5"}), HINTS)
    assert (det.package, det.installed) == ("php5", "5.5.9+dfsg-1ubuntu4.5")


@pytest.mark.parametrize("kwargs", [
    dict(family=None), dict(family="debian"), dict(key="nginx", version="1.18.0", text="nginx/1.18.0 (Ubuntu)"),          # 1.18.0 is in two releases: ambiguous
    dict(version="9.99"), dict(key="tomcat", version="9.0.1", text="Apache Tomcat (Ubuntu)")])
def test_when_the_release_or_package_cannot_be_told_nothing_is_decided(kwargs):
    seed_base()
    with SessionLocal() as db:
        try:
            found = item(**kwargs)
        except KeyError:
            return   # a product we do not map at all
        assert dm.detect(db, found, HINTS) is None


def test_a_banner_revision_that_ubuntus_data_does_not_settle_leaves_the_version_unknown():
    seed(fix("CVE-2018-15473", "1:6.6p1-2ubuntu2.11"), fix("CVE-2019-1", "1:6.6p1-3ubuntu9.9"))
    with SessionLocal() as db:
        assert dm.detect(db, item(text="SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-7ubuntu7.7\n"), HINTS).installed is None        # no listed version has this revision base
    seed(fix("CVE-2020-1", "2:6.6p1-2ubuntu2.3"))
    with SessionLocal() as db:
        assert dm.detect(db, item(), HINTS).installed is None                                                               # two different epochs/upstreams: not guessed


# ---- the verdict table -----------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("det,fixes,status,expected", [
    # the banner shows the exact package
    (DET, [F("1:6.6p1-2ubuntu2.11")], None, "fixed"),                              # installed .13 >= .11
    (DET, [F("1:6.6p1-2ubuntu2.13")], None, "fixed"),                              # equal counts as fixed
    (DET, [F("1:6.6p1-2ubuntu2.15")], None, "vulnerable_fix_exists"),              # older than the fix
    (DET, [F("1:6.6p1-2ubuntu2.13+esm1", pro=True)], None, "esm_only"),            # fixed only for Ubuntu Pro, banner has no +esm
    (DET_ESM, [F("1:6.6p1-2ubuntu2.13+esm1", pro=True)], None, "fixed"),           # Pro server with the ESM fix
    (DET_ESM, [F("1:6.6p1-2ubuntu2.13+esm5", pro=True)], None, "vulnerable_fix_exists"),
    (DET, [F("1:6.6p1-2ubuntu2.11"), F("1:6.6p1-2ubuntu2.20+esm1", pro=True)], None, "fixed"),   # a normal fix wins over a Pro one
    # the package version is not visible (Apache): never "probably fixed"
    (DET_UNKNOWN, [F("2.4.7-1ubuntu4.16")], None, "fix_exists_version_unknown"),
    (DET_UNKNOWN, [F("2.4.7-1ubuntu4.22+esm10", pro=True)], None, "fix_exists_version_unknown"),
    # no bulk entry: Ubuntu's per-CVE record decides
    (DET, [], S("not-affected", note="code not present"), "not_affected"), (DET_UNKNOWN, [], S("DNE"), "not_affected"),
    (DET, [], S("needed"), "unfixed"), (DET, [], S("deferred"), "unfixed"), (DET, [], S("pending"), "unfixed"), (DET, [], S("needs-triage"), "unfixed"),
    (DET_UNKNOWN, [], S("ignored", note="end of standard support"), "unfixed"),       # affected whatever the exact version
    (DET, [], S("released", "1:6.6p1-2ubuntu2.11", pocket="security"), "fixed"), (DET, [], S("released", "1:6.6p1-2ubuntu2.16", pocket="security"), "vulnerable_fix_exists"),
    (DET_UNKNOWN, [], S("released", "2.4.7-1ubuntu4.9"), "fix_exists_version_unknown"), (DET, [], S("released-esm", "1:6.6p1-2ubuntu2.13+esm1"), "esm_only"),
    # no data, odd data: stay unknown
    (DET, [], None, "unknown"), (DET, [], S("unknown"), "unknown"), (DET, [], S("something-new"), "unknown"), (DET, [], S("released", None), "unknown"),
    (DET, [F(None, ambiguous=True)], None, "unknown"), (DET, [F("not a version")], None, "unknown"),
    (dm.Detected("14.04", "openssh", "openssh-server", "garbage!"), [F("1:6.6p1-2ubuntu2.11")], None, "unknown")])
def test_the_verdict_table(det, fixes, status, expected):
    assert dm.decide(det, fixes, status).status == expected


def test_the_wording_says_fixed_according_to_the_version_the_server_reports_and_explains_the_end_of_support():
    fixed = dm.decide(DET, [F("1:6.6p1-2ubuntu2.11")], None)
    assert fixed.note == "Fixed in the package version your server reports." and fixed.installed == "1:6.6p1-2ubuntu2.13" and fixed.fixed_in == "1:6.6p1-2ubuntu2.11" and fixed.source == dm.OSV_SOURCE
    unfixed = dm.decide(DET, [], S("ignored"), today=None)
    assert "stopped receiving free security updates in April 2019" in unfixed.note and "Ubuntu Pro (ESM)" in unfixed.note and unfixed.source == dm.TRACKER_SOURCE
    assert "not affected" in dm.decide(DET, [], S("not-affected", note="code not present")).note and "code not present" in dm.decide(DET, [], S("not-affected", note="code not present")).note
    esm = dm.decide(DET, [F("1:6.6p1-2ubuntu2.13+esm1", pro=True)], None)
    assert "only for Ubuntu Pro" in esm.note and esm.fixed_by_pro is True
    assert dm.ended_text("22.04") == "" and "May 2023" in dm.ended_text("18.04")


# ---- resolving a whole list: budget, priority, no data -----------------------------------------------------------------------------------------

def tracker_reply(status, codename="trusty"):
    return {"packages": [{"name": "openssh", "statuses": [{"release_codename": codename, "status": status, "description": "", "pocket": "security"}]}]}


def test_without_fresh_ubuntu_data_nothing_is_decided():
    seed(fix("CVE-2018-15473", "1:6.6p1-2ubuntu2.11"), fresh=False)
    out = dm.resolve_many(SessionLocal, item(), ["CVE-2018-15473"], HINTS)
    assert out.data == "unavailable" and out.verdicts == {} and out.detected is not None
    with SessionLocal() as db:
        db.merge(DistroSource(source=dd.SOURCE, last_success_at=utc_now() - timedelta(days=15), last_attempt_at=utc_now(), records=1))
        db.commit()
    assert dm.resolve_many(SessionLocal, item(), ["CVE-2018-15473"], HINTS).data == "unavailable"       # data older than 14 days


def test_a_server_that_is_not_ubuntu_is_not_touched():
    assert dm.resolve_many(SessionLocal, item(family=None), ["CVE-2018-15473"], HINTS).data == "not_ubuntu"


def test_the_bulk_data_settles_most_and_the_fallback_settles_the_rest_within_the_budget():
    seed_base()
    asked = []

    def fetch(source, method, path, **kw):
        asked.append(path)
        return tracker_reply("not-affected" if "0002" in path else "needed")
    ids = ["CVE-2018-15473", "CVE-2019-0001", "CVE-2019-0002", "CVE-2019-0003"]
    out = dm.resolve_many(SessionLocal, item(), ids, HINTS, fetch=fetch)
    assert out.data == "ok" and out.fallback_requests == 3 and out.budget_exhausted == 0
    assert [out.verdicts[c].status for c in ids] == ["fixed", "unfixed", "not_affected", "unfixed"]
    assert sorted(asked) == ["/security/cves/CVE-2019-0001.json", "/security/cves/CVE-2019-0002.json", "/security/cves/CVE-2019-0003.json"]     # only CVE ids
    asked.clear()
    again = dm.resolve_many(SessionLocal, item(), ids, HINTS, fetch=fetch)
    assert asked == [] and again.fallback_requests == 0 and [again.verdicts[c].status for c in ids] == ["fixed", "unfixed", "not_affected", "unfixed"]   # cached for 7 days


def test_the_budget_is_spent_on_the_priority_cves_first_and_the_rest_stay_unknown():
    seed_base()
    asked = []
    out = dm.resolve_many(SessionLocal, item(), ["CVE-2019-0001", "CVE-2019-0002", "CVE-2019-0003", "CVE-2019-0004"], HINTS, priority=["CVE-2019-0004", "CVE-2019-0003"], budget=2,
                          fetch=lambda s, m, path, **k: asked.append(path) or tracker_reply("needed"))
    assert asked == ["/security/cves/CVE-2019-0004.json", "/security/cves/CVE-2019-0003.json"] and out.fallback_requests == 2 and out.budget_exhausted == 2
    assert out.verdicts["CVE-2019-0004"].status == "unfixed" and out.verdicts["CVE-2019-0001"].status == "unknown" and "no entry" in out.verdicts["CVE-2019-0001"].note


def test_the_time_limit_stops_the_look_ups_too():
    seed_base()
    ticks = iter([0, 100, 100, 100])   # the clock is read once per CVE: the first is in time, the rest are late
    out = dm.resolve_many(SessionLocal, item(), ["CVE-2019-0001", "CVE-2019-0002", "CVE-2019-0003"], HINTS, deadline=50, clock=lambda: next(ticks),
                          fetch=lambda *a, **k: tracker_reply("needed"))
    assert out.fallback_requests == 1 and out.budget_exhausted == 2


def test_a_failed_look_up_leaves_that_cve_unknown_and_does_not_stop_the_others():
    seed_base()

    def fetch(source, method, path, **kw):
        if "0001" in path:
            raise vuln_sources.SourceError("http_429")
        return tracker_reply("needed")
    out = dm.resolve_many(SessionLocal, item(), ["CVE-2019-0001", "CVE-2019-0002"], HINTS, fetch=fetch)
    assert out.verdicts["CVE-2019-0001"].status == "unknown" and out.verdicts["CVE-2019-0002"].status == "unfixed"


# ---- the engine end to end ---------------------------------------------------------------------------------------------------------------------

def run_engine(monkeypatch, records, tracker=None, banner=SSH_BANNER, max_per_item=None, kev=()):
    from app.services.detect_runner import ScanContext, ScanState
    from app.services.detect_versions import PortProbe

    def fake(source, method, path, *, params=None, **kw):
        if source == "nvd":
            return {"totalResults": len(records), "vulnerabilities": records}
        if source == "ubuntu_web":
            cve = path.rsplit("/", 1)[-1][:-5]
            if tracker is None:
                raise vuln_sources.SourceError("http_503")
            return tracker(cve)
        raise AssertionError(source)
    monkeypatch.setattr(vuln_sources, "http_json", fake)
    if max_per_item:
        monkeypatch.setattr(ev, "MAX_PER_ITEM", max_per_item)
    state = ScanState()
    state.probes = [PortProbe(port=22, service="ssh", product="OpenSSH", version="6.6.1p1", banner=banner)]

    class Guard:
        def check(self):
            pass
    ctx = ScanContext(scan_id="s", domain="example.com", ip="203.0.113.7", sessions=SessionLocal)
    return asyncio.run(ev.VulnerabilityEngine().run(ctx, state, Guard()))


def nvd(cve, score=9.0):
    record = openssh_normal(cve)
    record["cve"]["metrics"] = {"cvssMetricV31": [metric(score, "Primary", "nvd@nist.gov")]}
    return record


def test_on_an_ubuntu_banner_fixed_cves_are_resolved_unfixed_ones_are_confirmed_and_unknown_ones_stay_possible(monkeypatch):
    seed(fix("CVE-2016-0001", "1:6.6p1-2ubuntu2.11"),                              # fixed before the installed .13: resolved
         fix("CVE-2016-0002", "1:6.6p1-2ubuntu2.20"),                              # fix newer than the installed package: confirmed
         fix("CVE-2016-0003", "1:6.6p1-2ubuntu2.13+esm1", pro=True))               # Pro only, banner without +esm: confirmed
    records = [nvd(f"CVE-2016-000{n}") for n in range(1, 7)]
    replies = {"CVE-2016-0004": tracker_reply("needed"), "CVE-2016-0005": tracker_reply("not-affected")}

    def tracker(cve):
        if cve in replies:
            return replies[cve]
        raise vuln_sources.SourceError("http_503")          # CVE-2016-0006: Ubuntu cannot be reached
    result = run_engine(monkeypatch, records, tracker=tracker)
    by_id = {f.cve_id: f for f in result.findings if f.cve_id}
    assert set(by_id) == {"CVE-2016-0002", "CVE-2016-0003", "CVE-2016-0004", "CVE-2016-0006"}            # 0001 fixed and 0005 not affected are resolved
    for cve in ("CVE-2016-0002", "CVE-2016-0003", "CVE-2016-0004"):      # unpatched according to Ubuntu: counted ONCE, in the grouped finding; each one stays listed, unscored
        assert by_id[cve].confidence == "possible" and by_id[cve].details["grouped_into"] == "cve-group:openssh" and by_id[cve].details["distro"]["source"]
    group = next(f for f in result.findings if f.check_id == "cve-group:openssh")
    assert group.confidence == "confirmed" and group.severity == "critical" and group.cve_id is None and group.details["group"]["count"] == 3      # the default test score is 9.0 and no rule classifies these CVEs
    assert sorted(i["cve"] for i in group.details["group"]["items"]) == ["CVE-2016-0002", "CVE-2016-0003", "CVE-2016-0004"]
    assert by_id["CVE-2016-0006"].confidence == "possible" and "details" in by_id["CVE-2016-0006"].__dict__ and "distro" not in by_id["CVE-2016-0006"].details
    assert "older" in by_id["CVE-2016-0002"].caveat and "Ubuntu Pro" in by_id["CVE-2016-0003"].caveat and "has not fixed this yet" in by_id["CVE-2016-0004"].caveat
    assert "April 2019" in by_id["CVE-2016-0004"].caveat or "Upgrade the operating system" in by_id["CVE-2016-0004"].caveat
    assert by_id["CVE-2016-0002"].details["distro"]["installed"] == "1:6.6p1-2ubuntu2.13" and by_id["CVE-2016-0002"].details["distro"]["fixed_in"] == "1:6.6p1-2ubuntu2.20"
    resolved = {r["cve"]: r for r in result.detail["resolved_by_distro"]}
    assert set(resolved) == {"CVE-2016-0001", "CVE-2016-0005"}
    assert resolved["CVE-2016-0001"]["status"] == "fixed" and "Fixed according to the version your server reports (1:6.6p1-2ubuntu2.13)" in resolved["CVE-2016-0001"]["reason"]
    assert resolved["CVE-2016-0001"]["source"] == "Ubuntu security data" and resolved["CVE-2016-0005"]["status"] == "not_affected" and resolved["CVE-2016-0005"]["source"] == "Ubuntu security tracker"
    summary = result.detail["distro"]
    assert (summary["resolved"], summary["confirmed"], summary["unknown"], summary["fallback_requests"], summary["data"]) == (2, 3, 1, 3, "ok")


def test_a_cisa_listed_cve_that_ubuntu_says_is_not_affected_leaves_the_findings_but_stays_in_the_resolved_list(monkeypatch):
    seed_base()
    with SessionLocal() as db:
        db.add(KevEntry(cve_id="CVE-2021-40438", name="Apache SSRF", vendor="Apache", product="HTTP Server", date_added=None, due_date=None, ransomware=False, required_action=""))
        db.add(IntelStatus(source="kev", last_success_at=utc_now(), last_attempt_at=utc_now(), records=1))
        db.commit()
    result = run_engine(monkeypatch, [nvd("CVE-2021-40438")], tracker=lambda cve: tracker_reply("not-affected"))
    assert [f for f in result.findings if f.cve_id] == []
    assert [r["cve"] for r in result.detail["resolved_by_distro"]] == ["CVE-2021-40438"] and result.detail["resolved_by_distro"][0]["status"] == "not_affected"


def test_apache_without_a_package_version_stays_possible_with_the_exact_check_command(monkeypatch):
    from app.services.detect_runner import ScanContext, ScanState
    from app.services.detect_versions import PortProbe, WebPage
    seed(fix("CVE-2017-3167", "2.4.7-1ubuntu4.16", package="apache2"))
    record = openssh_normal("CVE-2017-3167")
    record["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0].update(criteria="cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", versionStartIncluding="2.4.0", versionEndIncluding="2.4.25")
    monkeypatch.setattr(vuln_sources, "http_json", lambda source, *a, **k: {"totalResults": 1, "vulnerabilities": [record]})
    state = ScanState()
    web = PortProbe(port=80, service="http", product="Apache", version="2.4.7")
    web.web = WebPage(port=80, tls=False, status=200, headers={"server": "Apache/2.4.7 (Ubuntu)"}, cookies=[], body="")
    state.probes = [web]

    class Guard:
        def check(self):
            pass
    result = asyncio.run(ev.VulnerabilityEngine().run(ScanContext(scan_id="s", domain="example.com", ip="203.0.113.7", sessions=SessionLocal), state, Guard()))
    finding = [f for f in result.findings if f.cve_id][0]
    assert finding.confidence == "possible" and finding.group == "needs_checking"
    assert "Ubuntu fixed this in package version 2.4.7-1ubuntu4.16" in finding.caveat and "apt-cache policy apache2" in finding.caveat and "or newer means it is fixed" in finding.caveat
    assert "probably" not in finding.caveat.lower()
    assert finding.details["distro"]["status"] == "fix_exists_version_unknown" and result.detail["distro"]["version_unknown"] == 1 and result.detail["resolved_by_distro"] == []


def test_without_fresh_ubuntu_data_the_findings_are_exactly_as_before(monkeypatch):
    seed(fix("CVE-2016-0001", "1:6.6p1-2ubuntu2.11"), fresh=False)
    result = run_engine(monkeypatch, [nvd("CVE-2016-0001")], tracker=None)
    finding = [f for f in result.findings if f.cve_id][0]
    assert finding.confidence == "possible" and "distro" not in finding.details and result.detail["resolved_by_distro"] == [] and result.detail["distro"]["data"] == "unavailable"


def test_a_server_that_is_not_ubuntu_gets_no_distro_step(monkeypatch):
    result = run_engine(monkeypatch, [nvd("CVE-2016-0001")], banner="SSH-2.0-OpenSSH_6.6.1p1\n")
    assert result.detail["distro"]["data"] == "not_ubuntu" and result.detail["distro"]["items"] == 0 and result.detail["resolved_by_distro"] == []


def test_confirmed_findings_from_distro_data_count_in_the_score(monkeypatch):
    from app.services import scoring
    seed(fix("CVE-2016-0002", "1:6.6p1-2ubuntu2.20"), fix("CVE-2016-0009", "1:6.6p1-2ubuntu2.10"))
    result = run_engine(monkeypatch, [nvd("CVE-2016-0002", 9.8), nvd("CVE-2016-0009", 9.8)], tracker=None)
    assert [f.cve_id for f in result.findings if f.cve_id] == ["CVE-2016-0002"]                         # the fixed one is resolved, the older-than-fix one is unpatched
    summary = scoring.summarize([f.as_dict() for f in result.findings])
    assert summary["counts"] == {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0} and summary["score"] == 75      # ONE grouped finding, scored once (Critical: an unclassified 9.8)
