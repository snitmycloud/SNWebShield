"""Exploit data: CISA KEV and FIRST EPSS (refresh, fail safe, annotation, API, admin), and the KEV alerts (own alert for confirmed, one grouped alert a day)."""
import re
from datetime import date, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.main import app
from app.models.intel import EpssScore, IntelStatus, KevAlerted, KevEntry
from app.models.jobs import ExecutionEvent
from app.models.scan import Scan, ScanFinding
from app.models.watch import Alert
from app.models.website import Website
from app.services import alerts, intel, monitor_role, scoring, vuln_sources
from account_helpers import account_headers, make_account, outbox_messages


def kev_json(*cves, version="2026.11.30"):
    return {"title": "CISA KEV", "catalogVersion": version, "count": len(cves), "vulnerabilities": [
        {"cveID": c, "vendorProject": "Apache", "product": "HTTP Server", "vulnerabilityName": f"Apache flaw {c}", "dateAdded": "2024-01-02", "dueDate": "2024-01-23",
         "shortDescription": "x", "requiredAction": "Apply updates.", "knownRansomwareCampaignUse": "Known" if i == 0 else "Unknown"} for i, c in enumerate(cves)]}


def epss_json(scores):
    return {"status": "OK", "total": len(scores), "data": [{"cve": c, "epss": str(s), "percentile": "0.9", "date": "2026-11-30"} for c, s in scores.items()]}


class FakeSources:
    """Replaces the network. `kev` and `epss` are what the two public services would answer (or an exception to raise)."""

    def __init__(self, kev=None, epss=None):
        self.kev, self.epss, self.calls = kev, epss, []

    def __call__(self, source, method, path, *, params=None, **kw):
        self.calls.append((source, path, dict(params or {})))
        answer = self.kev if source == "kev" else self.epss
        if isinstance(answer, Exception):
            raise answer
        if callable(answer):
            return answer(params)
        return answer


@pytest.fixture
def net(monkeypatch):
    fake = FakeSources()
    monkeypatch.setattr(vuln_sources, "http_json", fake)
    return fake


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def site_with_scan(findings, *, status="completed", owner=None, domain=None, scan_type="standard", when=None):
    """A verified website with one finished scan holding `findings` (dicts: cve, confidence, severity, title)."""
    owner_id = owner or make_account("user")[0]
    with SessionLocal() as db:
        site = Website(owner_id=owner_id, client_id=None, domain=domain or f"s{uuid4().hex[:8]}.example.com", name="site", url="https://x/", environment="production",
                       verification_method="dns", verification_status="verified", verified_at=utc_now())
        db.add(site)
        db.flush()
        scan = add_scan(db, site, findings, status=status, scan_type=scan_type, when=when)
        scan_id = scan.id
        db.commit()
        return owner_id, site.id, scan_id


def add_scan(db, site, findings, *, status="completed", scan_type="standard", when=None):
    when = when or utc_now()
    scan = Scan(id=str(uuid4()), website_id=site.id, owner_id=site.owner_id, scan_type=scan_type, trigger="manual", status=status, requested_at=when, started_at=when, ended_at=when)
    db.add(scan)
    db.flush()
    for i, f in enumerate(findings):
        cve = f.get("cve")
        db.add(ScanFinding(scan_id=scan.id, fingerprint=f.get("fingerprint") or f"{abs(hash((scan.id, cve, i))):064d}"[:64], kind="vulnerability" if cve else "config",
                           check_id=f"cve:{cve}" if cve else f.get("check_id", "header:csp-missing"), title=f.get("title", f"Apache HTTP Server 2.4.7 has a known vulnerability ({cve})"),
                           location="x:80", port=80, severity=f.get("severity", "high"), confidence=f.get("confidence", "possible"),
                           group="findings" if f.get("confidence") == "confirmed" else "needs_checking", cve_id=cve, cvss_score=f.get("cvss", 7.5)))
    return scan


def load_kev(*cves):
    with SessionLocal() as db:
        fake = FakeSources(kev=kev_json(*cves))
        import app.services.vuln_sources as vs
        original = vs.http_json
        vs.http_json = fake
        try:
            assert intel.refresh_kev(db)["ok"]
        finally:
            vs.http_json = original


# ---- KEV refresh -----------------------------------------------------------------------------------------------------------------------------

def test_the_kev_list_is_read_stored_and_replaced_as_a_whole(net):
    net.kev = kev_json("CVE-2017-3167", "CVE-2021-41773", "CVE-2014-0160")
    with SessionLocal() as db:
        assert intel.refresh_kev(db) == {"ok": True, "records": 3}
        entry = db.get(KevEntry, "CVE-2017-3167")
        assert entry.ransomware is True and entry.due_date == date(2024, 1, 23) and entry.name == "Apache flaw CVE-2017-3167"
        status = db.get(IntelStatus, "kev")
        assert status.records == 3 and status.version == "2026.11.30" and status.last_error is None and status.last_success_at is not None
        net.kev = kev_json("CVE-2021-41773", "CVE-2022-0001", "CVE-2014-0160", version="2026.12.01")
        intel.refresh_kev(db)
        assert {k.cve_id for k in db.scalars(select(KevEntry))} == {"CVE-2021-41773", "CVE-2022-0001", "CVE-2014-0160"}   # replaced, not merged
    assert net.calls[0] == ("kev", intel.KEV_PATH, {})   # nothing is sent: it is one public file


def test_broken_entries_are_skipped_and_nothing_can_inject_a_bad_id(net):
    data = kev_json("CVE-2017-3167")
    data["vulnerabilities"] += [{"cveID": "not-a-cve"}, {"cveID": "CVE-2020-1"}, "text", None, {"cveID": "CVE-2022-0002", "dateAdded": "junk", "vendorProject": "x" * 900}]
    net.kev = data
    with SessionLocal() as db:
        assert intel.refresh_kev(db)["records"] == 2
        odd = db.get(KevEntry, "CVE-2022-0002")
        assert odd.date_added is None and len(odd.vendor) == 200


@pytest.mark.parametrize("answer", [vuln_sources.SourceError("timeout"), vuln_sources.SourceError("malformed"), {"vulnerabilities": "no"}, {"vulnerabilities": []}, {"nothing": 1}])
def test_a_failed_or_broken_refresh_keeps_the_old_list_and_records_why(net, answer):
    with SessionLocal() as db:
        net.kev = kev_json("CVE-2017-3167", "CVE-2021-41773")
        intel.refresh_kev(db)
        before = db.get(IntelStatus, "kev").last_success_at
        net.kev = answer
        result = intel.refresh_kev(db, utc_now() + timedelta(hours=30))
        assert result["ok"] is False
        assert {k.cve_id for k in db.scalars(select(KevEntry))} == {"CVE-2017-3167", "CVE-2021-41773"}
        status = db.get(IntelStatus, "kev")
        assert status.last_success_at == before and status.last_error and status.last_attempt_at is not None


def test_a_list_that_suddenly_shrinks_to_a_fraction_is_treated_as_broken(net):
    with SessionLocal() as db:
        net.kev = kev_json(*[f"CVE-2020-{n:04d}" for n in range(1000, 1100)])
        intel.refresh_kev(db)
        net.kev = kev_json("CVE-2020-1000", "CVE-2020-1001")
        assert intel.refresh_kev(db, utc_now() + timedelta(days=1)) == {"ok": False, "reason": "implausible"}
        assert db.scalar(select(func.count(KevEntry.cve_id))) == 100


# ---- EPSS refresh ----------------------------------------------------------------------------------------------------------------------------

def hold(cves):
    site_with_scan([{"cve": c} for c in cves])


def test_epss_asks_only_for_cve_ids_in_batches_of_100_and_stores_valid_scores(net):
    cves = [f"CVE-2019-{n:04d}" for n in range(1000, 1250)]
    hold(cves)
    net.epss = lambda params: epss_json({c: 0.25 for c in params["cve"].split(",")})
    with SessionLocal() as db:
        result = intel.refresh_epss(db)
        assert result["ok"] and db.scalar(select(func.count(EpssScore.cve_id))) >= 250
        assert db.get(EpssScore, "CVE-2019-1000").score == 0.25
    batches = [c for c in net.calls if c[0] == "epss"]
    assert len(batches) >= 3 and all(set(p) == {"cve"} for _, _, p in batches)
    assert all(re.fullmatch(r"CVE-\d{4}-\d{4,7}", c) for _, _, p in batches for c in p["cve"].split(","))   # nothing but CVE ids ever leaves
    assert all(len(p["cve"].split(",")) <= 100 for _, _, p in batches)


def test_bad_epss_values_are_skipped(net):
    hold(["CVE-2019-2000", "CVE-2019-2001", "CVE-2019-2002", "CVE-2019-2003"])
    net.epss = {"status": "OK", "data": [{"cve": "CVE-2019-2000", "epss": "0.5", "percentile": "0.7", "date": "2026-11-30"}, {"cve": "CVE-2019-2001", "epss": "7"},
                                         {"cve": "CVE-2019-2002", "epss": "abc"}, {"cve": "nope", "epss": "0.1"}, {"epss": "0.1"}, {"cve": "CVE-2019-2003", "epss": "0.2", "percentile": "9"}]}
    with SessionLocal() as db:
        intel.refresh_epss(db)
        rows = {e.cve_id: e for e in db.scalars(select(EpssScore))}
    assert rows["CVE-2019-2000"].score == 0.5 and rows["CVE-2019-2003"].percentile is None and "CVE-2019-2001" not in rows and "CVE-2019-2002" not in rows and "nope" not in rows


def test_an_epss_failure_in_the_second_batch_keeps_the_first_and_records_the_error(net):
    hold([f"CVE-2018-{n:04d}" for n in range(1000, 1150)])
    state = {"n": 0}

    def answer(params):
        state["n"] += 1
        if state["n"] == 2:
            raise vuln_sources.SourceError("timeout")
        return epss_json({c: 0.1 for c in params["cve"].split(",")})
    net.epss = answer
    with SessionLocal() as db:
        result = intel.refresh_epss(db)
        assert result["ok"] is False and result["records"] >= 100
        assert db.scalar(select(func.count(EpssScore.cve_id))) >= 100 and db.get(IntelStatus, "epss").last_error == "timeout"
        assert db.get(IntelStatus, "epss").last_success_at is None   # a partial refresh is not a success


# ---- never "not exploited" without data ------------------------------------------------------------------------------------------------------

def test_without_data_or_with_old_data_exploit_status_is_unavailable_never_not_exploited(net):
    with SessionLocal() as db:
        info = intel.annotate(db, ["CVE-2017-3167"])["CVE-2017-3167"]
        assert info["kev_status"] == "unavailable" and info["epss_status"] == "unavailable" and info["kev"] is None
        net.kev = kev_json("CVE-2017-3167")
        intel.refresh_kev(db)
        assert intel.annotate(db, ["CVE-2017-3167", "CVE-2020-9999"])["CVE-2017-3167"]["kev_status"] == "listed"
        assert intel.annotate(db, ["CVE-2020-9999"])["CVE-2020-9999"]["kev_status"] == "not_listed"
        eight_days = utc_now() + timedelta(days=8)
        assert intel.annotate(db, ["CVE-2017-3167"], eight_days)["CVE-2017-3167"]["kev_status"] == "unavailable"
        assert intel.listed_cves(db, ["CVE-2017-3167"], eight_days) == set()


def test_epss_available_missing_and_unavailable(net):
    hold(["CVE-2017-3167", "CVE-2099-0001"])
    net.epss = epss_json({"CVE-2017-3167": 0.91})
    with SessionLocal() as db:
        intel.refresh_epss(db)
        info = intel.annotate(db, ["CVE-2017-3167", "CVE-2099-0001"])
        assert info["CVE-2017-3167"]["epss_status"] == "available" and info["CVE-2017-3167"]["epss"]["score"] == 0.91
        assert info["CVE-2099-0001"]["epss_status"] == "missing" and info["CVE-2099-0001"]["epss"] is None
        assert intel.annotate(db, ["CVE-2017-3167"], utc_now() + timedelta(days=9))["CVE-2017-3167"]["epss_status"] == "unavailable"


def test_non_cve_ids_are_ignored_by_the_lookup():
    with SessionLocal() as db:
        assert intel.annotate(db, [None, "", "GHSA-xxxx", "CVE-bad"]) == {}


# ---- the monitor job -------------------------------------------------------------------------------------------------------------------------

def test_the_monitor_runs_an_intel_job_every_ten_minutes():
    assert [(n, e) for n, e, _ in monitor_role.JOBS if n == "intel"] == [("intel", 600)]


def test_the_daily_refresh_runs_when_due_not_twice_within_an_hour_and_retries_after_a_failure(net):
    hold(["CVE-2017-3167"])
    net.kev, net.epss = kev_json("CVE-2017-3167"), epss_json({"CVE-2017-3167": 0.5})
    now = utc_now()
    with SessionLocal() as db:
        first = intel.tick(db, now)
        assert first["kev"]["ok"] and first["epss"]["ok"]
        calls = len(net.calls)
        assert intel.tick(db, now + timedelta(hours=2)) == {}               # fresh: nothing to do
        assert len(net.calls) == calls
        net.kev = vuln_sources.SourceError("timeout")
        failed = intel.tick(db, now + timedelta(hours=25))
        assert failed["kev"]["ok"] is False
        calls = len(net.calls)
        assert "kev" not in intel.tick(db, now + timedelta(hours=25, minutes=30))     # not again within the hour
        net.kev = kev_json("CVE-2017-3167")
        assert intel.tick(db, now + timedelta(hours=26, minutes=5))["kev"]["ok"]      # retried after the hour


def test_cves_not_asked_about_yet_get_their_epss_score_at_the_next_tick(net):
    hold(["CVE-2017-3167"])
    net.kev, net.epss = kev_json("CVE-2017-3167"), epss_json({"CVE-2017-3167": 0.5})
    now = utc_now()
    with SessionLocal() as db:
        intel.tick(db, now)
    hold(["CVE-2022-0001"])   # a new scan brings a new CVE
    net.epss = lambda p: epss_json({c: 0.3 for c in p["cve"].split(",")})
    with SessionLocal() as db:
        result = intel.tick(db, now + timedelta(minutes=11))
        assert result["epss_fill"]["ok"] and db.get(EpssScore, "CVE-2022-0001").score == 0.3
        assert [c for _, _, p in net.calls[-1:] for c in p["cve"].split(",")] == ["CVE-2022-0001"]   # only the missing one is asked


def test_the_two_sources_are_on_the_fixed_host_list_with_the_same_safeguards():
    assert vuln_sources.HOSTS["kev"] == "www.cisa.gov" and vuln_sources.HOSTS["epss"] == "api.first.org"
    assert set(vuln_sources._windows) >= {"kev", "epss"} and set(vuln_sources._breaker) >= {"kev", "epss"}
    with pytest.raises(vuln_sources.SourceError):
        vuln_sources._http_json_impl("evil", "GET", "/x")


# ---- the findings API ------------------------------------------------------------------------------------------------------------------------

def seed_intel(kev=(), epss=None, net_fake=None):
    with SessionLocal() as db:
        db.add_all([KevEntry(cve_id=c, name=f"Apache flaw {c}", vendor="Apache", product="HTTP Server", date_added=date(2024, 1, 2), due_date=date(2024, 1, 23), ransomware=False, required_action="Apply updates.") for c in kev])
        now = utc_now()
        for cve, score in (epss or {}).items():
            db.add(EpssScore(cve_id=cve, score=score, percentile=0.95, score_date="2026-11-30", fetched_at=now))
        db.add(IntelStatus(source="kev", last_success_at=now, last_attempt_at=now, records=len(kev)))
        db.add(IntelStatus(source="epss", last_success_at=now, last_attempt_at=now, records=len(epss or {})))
        db.commit()


def login_as(client, account_id):
    from account_helpers import login
    from app.models.admin import Admin
    with SessionLocal() as db:
        email = db.get(Admin, account_id).email
    return login(client, email)


def test_findings_carry_kev_and_epss_and_kev_findings_come_first_without_changing_the_score(client):
    findings = [{"cve": "CVE-2020-0001", "severity": "critical", "confidence": "possible", "cvss": 9.8}, {"cve": "CVE-2017-3167", "severity": "medium", "confidence": "possible", "cvss": 5.0},
                {"check_id": "header:csp-missing", "severity": "low", "confidence": "confirmed"}]
    owner, site, scan = site_with_scan(findings)
    h = login_as(client, owner)
    response = client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=h)
    assert response.status_code == 200, response.text[:400]
    before = response.json()
    assert before["findings"][0]["cve_id"] == "CVE-2020-0001" and before["findings"][0]["intel"]["kev_status"] == "unavailable"   # no data yet: not "not exploited"
    score_before = before["summary"]["score"]
    seed_intel(kev=["CVE-2017-3167"], epss={"CVE-2017-3167": 0.97, "CVE-2020-0001": 0.01})
    after = client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=h).json()
    first = after["findings"][0]
    assert first["cve_id"] == "CVE-2017-3167" and first["intel"]["kev_status"] == "listed" and first["intel"]["kev"]["due"] == "2024-01-23"      # KEV first, above a Critical
    assert first["intel"]["epss"]["score"] == 0.97 and after["findings"][1]["intel"]["kev_status"] == "not_listed" and after["findings"][2]["intel"] is None
    assert after["summary"]["score"] == score_before and after["summary"]["counts"] == before["summary"]["counts"]   # shown, never scored
    assert after["summary"]["kev"] == {"confirmed": 0, "possible": 1}


def test_kev_counts_leave_out_fixed_and_accepted_findings_and_a_stale_list_claims_nothing(client):
    owner, site, scan = site_with_scan([{"cve": "CVE-2017-3167", "confidence": "confirmed"}, {"cve": "CVE-2021-41773"}])
    seed_intel(kev=["CVE-2017-3167", "CVE-2021-41773"])
    h = login_as(client, owner)
    assert client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=h).json()["summary"]["kev"] == {"confirmed": 1, "possible": 1}
    with SessionLocal() as db:
        for status in db.scalars(select(IntelStatus)):
            status.last_success_at = utc_now() - timedelta(days=9)
        db.commit()
    stale = client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=h).json()
    assert stale["summary"]["kev"] == {"confirmed": 0, "possible": 0} and all(f["intel"]["kev_status"] == "unavailable" for f in stale["findings"])


def test_the_admin_exploit_data_view_is_admin_only_and_shows_staleness(client):
    _, _, user = account_headers(client)
    _, _, admin = account_headers(client, "admin")
    assert client.get("/api/v1/admin/intel", headers=user).status_code == 403 and client.get("/api/v1/admin/intel").status_code in (401, 403)
    never = client.get("/api/v1/admin/intel", headers=admin).json()
    assert never["kev"]["fresh"] is False and never["kev"]["last_success_at"] is None and never["epss"]["records"] == 0
    seed_intel(kev=["CVE-2017-3167"], epss={"CVE-2017-3167": 0.5})
    now = client.get("/api/v1/admin/intel", headers=admin).json()
    assert now["kev"]["fresh"] is True and now["kev"]["records"] == 1 and now["epss"]["records"] == 1 and now["kev"]["age_hours"] == 0


# ---- the alerts ------------------------------------------------------------------------------------------------------------------------------

def owner_email(owner):
    from app.models.admin import Admin
    with SessionLocal() as db:
        return db.get(Admin, owner).email


def run_alert(site, scan, now=None):
    with SessionLocal() as db:
        result = alerts.kev_after_scan(db, db.get(Scan, scan), now)
        db.commit()
        return result


def kev_mails(owner):
    return [m for m in outbox_messages(owner_email(owner)) if "actively exploited" in (m["Subject"] or "").lower()]


def test_a_confirmed_kev_match_gets_its_own_alert(client):
    owner, site, scan = site_with_scan([{"cve": "CVE-2017-3167", "confidence": "confirmed", "severity": "critical"}, {"cve": "CVE-2021-41773", "confidence": "confirmed", "severity": "high"}])
    seed_intel(kev=["CVE-2017-3167", "CVE-2021-41773"])
    assert run_alert(site, scan) == {"confirmed": 2, "grouped": 0}                       # one email for each confirmed match
    mails = kev_mails(owner)
    assert len(mails) == 2 and all("Actively exploited problem" in m["Subject"] for m in mails)
    body = mails[0].get_body(preferencelist=("plain",)).get_content()
    assert "What to do:" in body and "CISA" in body and "CVE-20" in body
    assert run_alert(site, scan) == {"confirmed": 0, "grouped": 0}                      # announced once


def test_many_matches_under_needs_checking_become_one_grouped_alert_a_day(client):
    cves = [f"CVE-2019-{n:04d}" for n in range(1000, 1031)]
    owner, site, scan = site_with_scan([{"cve": c} for c in cves])
    seed_intel(kev=cves)
    assert run_alert(site, scan) == {"confirmed": 0, "grouped": 1}
    mails = kev_mails(owner)
    assert len(mails) == 1                                                              # 31 matches, ONE email
    assert "31 actively exploited issues may apply to your server" in mails[0]["Subject"]
    body = mails[0].get_body(preferencelist=("plain",)).get_content()
    assert "Check whether they apply" in body and "- and 26 more" in body and len([l for l in body.splitlines() if l.startswith("- CVE-")]) == 5   # five named, the rest counted
    with SessionLocal() as db:
        assert db.scalar(select(func.count(KevAlerted.cve_id)).where(KevAlerted.website_id == site)) == 31
    assert run_alert(site, scan) == {"confirmed": 0, "grouped": 0} and len(kev_mails(owner)) == 1


def test_a_new_kev_match_the_next_day_gets_a_new_grouped_alert_with_only_the_new_ones(client):
    owner, site, scan = site_with_scan([{"cve": "CVE-2019-1000"}, {"cve": "CVE-2019-1001"}])
    seed_intel(kev=["CVE-2019-1000", "CVE-2019-1001", "CVE-2019-1002"])
    today = utc_now()
    run_alert(site, scan, today)
    with SessionLocal() as db:
        second = add_scan(db, db.get(Website, site), [{"cve": "CVE-2019-1000"}, {"cve": "CVE-2019-1001"}, {"cve": "CVE-2019-1002"}], when=today + timedelta(days=1))
        db.commit()
        second_id = second.id
    assert run_alert(site, second_id, today + timedelta(days=1)) == {"confirmed": 0, "grouped": 1}
    last = kev_mails(owner)[-1]
    body = last.get_body(preferencelist=("plain",)).get_content()
    assert "1 actively exploited issue may apply" in last["Subject"] and "CVE-2019-1002" in body and "CVE-2019-1000" not in body


def test_confirmed_and_possible_matches_are_told_separately(client):
    owner, site, scan = site_with_scan([{"cve": "CVE-2017-3167", "confidence": "confirmed"}, {"cve": "CVE-2019-1000"}, {"cve": "CVE-2019-1001"}])
    seed_intel(kev=["CVE-2017-3167", "CVE-2019-1000", "CVE-2019-1001"])
    assert run_alert(site, scan) == {"confirmed": 1, "grouped": 1}
    subjects = sorted(m["Subject"] for m in kev_mails(owner))
    assert any("Actively exploited problem" in s for s in subjects) and any("2 actively exploited issues may apply" in s for s in subjects)


def test_fixed_and_accepted_findings_are_not_announced(client):
    from app.models.scan import FindingState
    owner, site, scan = site_with_scan([{"cve": "CVE-2019-1000", "fingerprint": "a" * 64}, {"cve": "CVE-2019-1001", "fingerprint": "b" * 64}])
    seed_intel(kev=["CVE-2019-1000", "CVE-2019-1001"])
    with SessionLocal() as db:
        db.add(FindingState(website_id=site, fingerprint="a" * 64, check_id="cve:CVE-2019-1000", title="t", location="x", severity="high", status="fixed", fixed_at=utc_now()))
        db.commit()
    assert run_alert(site, scan) == {"confirmed": 0, "grouped": 1}
    assert "1 actively exploited issue may apply" in kev_mails(owner)[0]["Subject"]


def test_with_the_email_switched_off_it_goes_to_the_bell_only_and_is_announced_once(client):
    owner, site, scan = site_with_scan([{"cve": "CVE-2019-1000"}])
    seed_intel(kev=["CVE-2019-1000"])
    h = login_as(client, owner)
    assert client.put("/api/v1/alerts/preferences/known_exploited_may_apply", json={"enabled": False}, headers=h).status_code == 200
    assert run_alert(site, scan) == {"confirmed": 0, "grouped": 1} and kev_mails(owner) == []
    assert client.get("/api/v1/notifications", headers=h).json()["unread"] == 1
    with SessionLocal() as db:
        assert db.scalar(select(func.count(KevAlerted.cve_id))) == 1
    client.put("/api/v1/alerts/preferences/known_exploited_may_apply", json={"enabled": True}, headers=h)
    assert run_alert(site, scan) == {"confirmed": 0, "grouped": 0} and kev_mails(owner) == []


def test_without_fresh_kev_data_no_kev_alert_is_sent(client):
    owner, site, scan = site_with_scan([{"cve": "CVE-2019-1000", "confidence": "confirmed"}])
    assert run_alert(site, scan) == {"confirmed": 0, "grouped": 0}      # never loaded
    seed_intel(kev=["CVE-2019-1000"])
    with SessionLocal() as db:
        for status in db.scalars(select(IntelStatus)):
            status.last_success_at = utc_now() - timedelta(days=8)
        db.commit()
    assert run_alert(site, scan) == {"confirmed": 0, "grouped": 0} and kev_mails(owner) == []


def test_rechecks_and_unfinished_scans_raise_nothing_and_the_first_scan_does_alert(client):
    owner, site, scan = site_with_scan([{"cve": "CVE-2019-1000"}], scan_type="recheck")
    seed_intel(kev=["CVE-2019-1000"])
    assert run_alert(site, scan) == {"confirmed": 0, "grouped": 0}
    owner2, site2, scan2 = site_with_scan([{"cve": "CVE-2019-1000"}], status="running")
    assert run_alert(site2, scan2) == {"confirmed": 0, "grouped": 0}
    owner3, site3, scan3 = site_with_scan([{"cve": "CVE-2019-1000"}])   # the website's first scan: alerts, because the grouped mail cannot flood
    assert run_alert(site3, scan3) == {"confirmed": 0, "grouped": 1}


def test_the_two_new_alert_types_are_in_the_account_settings_and_on_by_default(client):
    _, _, h = account_headers(client)
    types = {a["type"]: a for a in client.get("/api/v1/alerts/preferences", headers=h).json()["alerts"]}
    assert types["known_exploited_finding"]["enabled"] and types["known_exploited_may_apply"]["enabled"]
    assert "once" in types["known_exploited_finding"]["help"].lower() or "one email" in types["known_exploited_finding"]["help"].lower()
