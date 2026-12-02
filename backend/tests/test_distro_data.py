"""Ubuntu's bulk security data: parsing a hostile or broken tar.xz, conditional download, all-or-nothing refresh, staleness, the monitor job, the per-CVE fallback."""
import io
import json
import tarfile
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.distro import DistroFix, DistroSource, DistroStatus
from app.services import distro_data as dd, vuln_sources


def osv(cve, *entries):
    return {"id": f"UBUNTU-{cve}", "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]} for eco, name, events in entries]}


def fixed(version):
    return [{"introduced": "0"}, {"fixed": version}]


def tar_xz(members: dict[str, bytes | dict]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:xz") as tar:
        for name, content in members.items():
            data = content if isinstance(content, bytes) else json.dumps(content).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class FakeStream(io.BytesIO):
    def __init__(self, data=b"", status=200, headers=None):
        super().__init__(data)
        self.status, self.headers = status, headers or {}


def opener_for(stream_or_error, seen=None):
    def open_(source, path, *, headers=None, max_bytes=0, max_seconds=0):
        if seen is not None:
            seen.append((source, path, dict(headers or {}), max_bytes))
        if isinstance(stream_or_error, Exception):
            raise stream_or_error
        return stream_or_error
    return open_


GOOD = {
    "osv/cve/2018/UBUNTU-CVE-2018-15473.json": osv("CVE-2018-15473", ("Ubuntu:14.04:LTS", "openssh", fixed("1:6.6p1-2ubuntu2.11")), ("Ubuntu:16.04:LTS", "openssh", fixed("1:7.2p2-4ubuntu2.6"))),
    "osv/cve/2017/UBUNTU-CVE-2017-3167.json": osv("CVE-2017-3167", ("Ubuntu:14.04:LTS", "apache2", fixed("2.4.7-1ubuntu4.16"))),
    "osv/cve/2024/UBUNTU-CVE-2024-38475.json": osv("CVE-2024-38475", ("Ubuntu:Pro:14.04:LTS", "apache2", fixed("2.4.7-1ubuntu4.22+esm10"))),
    "osv/usn/USN-1234-1.json": {"id": "USN-1234-1"},                                            # a notice, not a CVE record: ignored
    "osv/cve/2020/UBUNTU-CVE-2020-0001.json": osv("CVE-2020-0001", ("Ubuntu:14.04:LTS", "some-other-package", fixed("1.0-1"))),   # not a package we match
}


# ---- parsing ---------------------------------------------------------------------------------------------------------------------------------

def test_the_bulk_file_gives_fixed_versions_per_release_package_and_pro_flag():
    rows = dd.parse_bulk(io.BytesIO(tar_xz(GOOD)))
    by = {(r["cve_id"], r["release"], r["pro"]): r for r in rows}
    assert by[("CVE-2018-15473", "14.04", False)]["fixed_version"] == "1:6.6p1-2ubuntu2.11" and by[("CVE-2018-15473", "16.04", False)]["package"] == "openssh"
    assert by[("CVE-2017-3167", "14.04", False)]["fixed_version"] == "2.4.7-1ubuntu4.16"
    assert by[("CVE-2024-38475", "14.04", True)]["fixed_version"] == "2.4.7-1ubuntu4.22+esm10" and ("CVE-2024-38475", "14.04", False) not in by    # Pro only
    assert not any(r["cve_id"] == "CVE-2020-0001" for r in rows) and len(rows) == 4


def test_several_different_fixed_versions_are_ambiguous_and_an_entry_without_a_fix_has_none():
    rows = dd.parse_record(osv("CVE-2019-0001", ("Ubuntu:14.04:LTS", "apache2", [{"introduced": "0"}, {"fixed": "2.4.7-1ubuntu4.1"}, {"introduced": "2.4.8"}, {"fixed": "2.4.7-1ubuntu4.9"}])), "CVE-2019-0001")
    assert rows[0]["ambiguous"] is True and rows[0]["fixed_version"] is None
    none = dd.parse_record(osv("CVE-2019-0002", ("Ubuntu:14.04:LTS", "apache2", [{"introduced": "0"}])), "CVE-2019-0002")
    assert none[0]["fixed_version"] is None and none[0]["ambiguous"] is False


@pytest.mark.parametrize("record", [
    {"affected": "no"}, {"affected": [None, 5, "x"]}, {"affected": [{"package": None}]}, {"affected": [{"package": {"ecosystem": "Debian:12", "name": "apache2"}}]},
    {"affected": [{"package": {"ecosystem": "Ubuntu:14.04:LTS", "name": "apache2"}, "ranges": "bad"}]}, {"affected": [{"package": {"ecosystem": "Ubuntu:14.04:LTS", "name": "apache2"}, "ranges": [{"events": [1, None, {"fixed": 5}, {"fixed": "x" * 500}]}]}]}, {}])
def test_odd_records_never_crash_and_never_invent_a_fix(record):
    rows = dd.parse_record(record, "CVE-2019-0003")
    assert all(r["fixed_version"] is None for r in rows)


def test_hostile_members_are_ignored_and_never_written_anywhere(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(dd, "MAX_MEMBER_BYTES", 5000)
    hostile = dict(GOOD)
    hostile["../../../../evil/UBUNTU-CVE-2019-0009.json"] = osv("CVE-2019-0009", ("Ubuntu:14.04:LTS", "apache2", fixed("2.4.7-1ubuntu4.99")))
    hostile["osv/cve/UBUNTU-CVE-2019-0010.json"] = b"{this is not json"
    hostile["osv/cve/UBUNTU-CVE-2019-0011.json"] = b"x" * (dd.MAX_MEMBER_BYTES + 10)     # too big to read
    hostile["osv/cve/UBUNTU-CVE-1.json"] = osv("CVE-1", ("Ubuntu:14.04:LTS", "apache2", fixed("1")))   # not a CVE id
    rows = dd.parse_bulk(io.BytesIO(tar_xz(hostile)))
    assert {r["cve_id"] for r in rows} == {"CVE-2018-15473", "CVE-2017-3167", "CVE-2024-38475"}   # a member named with ../ is skipped, and nothing is ever extracted
    assert list(tmp_path.iterdir()) == [] and not (tmp_path.parent / "evil").exists()


def test_a_broken_or_truncated_stream_is_malformed_and_too_many_members_is_too_large():
    good = tar_xz(GOOD)
    for bad in (good[:len(good) // 2], b"not an archive at all", b""):
        with pytest.raises(vuln_sources.SourceError) as caught:
            dd.parse_bulk(io.BytesIO(bad))
        assert caught.value.reason == "malformed"
    with pytest.raises(vuln_sources.SourceError) as caught:
        dd.parse_bulk(io.BytesIO(good), limit_members=2)
    assert caught.value.reason == "too_large"


# ---- refresh ---------------------------------------------------------------------------------------------------------------------------------

def count(db):
    return db.scalar(select(func.count()).select_from(DistroFix))


def test_a_refresh_loads_the_rows_records_the_etag_and_asks_with_the_right_limits():
    seen = []
    stream = FakeStream(tar_xz(GOOD), headers={"etag": '"abc"', "last-modified": "Mon, 30 Nov 2026 15:12:39 GMT"})
    with SessionLocal() as db:
        result = dd.refresh_ubuntu(db, opener=opener_for(stream, seen))
        assert result == {"ok": True, "changed": True, "records": 4} and count(db) == 4
        state = db.get(DistroSource, dd.SOURCE)
        assert state.etag == '"abc"' and state.last_modified.startswith("Mon, 30 Nov") and state.last_error is None and state.records == 4
    assert seen[0][:2] == ("ubuntu_meta", "/osv/osv-all.tar.xz") and seen[0][3] == dd.MAX_DOWNLOAD_BYTES and seen[0][2] == {}


def test_the_next_refresh_is_conditional_and_an_unchanged_file_downloads_nothing():
    with SessionLocal() as db:
        dd.refresh_ubuntu(db, opener=opener_for(FakeStream(tar_xz(GOOD), headers={"etag": '"abc"', "last-modified": "Mon, 30 Nov 2026 15:12:39 GMT"})))
        seen = []
        later = utc_now() + timedelta(days=1)
        result = dd.refresh_ubuntu(db, later, opener=opener_for(FakeStream(b"", status=304), seen))
        assert result == {"ok": True, "changed": False, "records": 4} and count(db) == 4
        assert seen[0][2] == {"If-None-Match": '"abc"', "If-Modified-Since": "Mon, 30 Nov 2026 15:12:39 GMT"}
        assert db.get(DistroSource, dd.SOURCE).last_success_at.replace(tzinfo=None) >= later.replace(tzinfo=None) - timedelta(seconds=1)


@pytest.mark.parametrize("failure", [vuln_sources.SourceError("timeout"), vuln_sources.SourceError("too_large"), vuln_sources.SourceError("redirect"), vuln_sources.SourceError("blocked")])
def test_a_failed_download_changes_nothing_and_records_why(failure):
    with SessionLocal() as db:
        dd.refresh_ubuntu(db, opener=opener_for(FakeStream(tar_xz(GOOD))))
        before = db.get(DistroSource, dd.SOURCE).last_success_at
        result = dd.refresh_ubuntu(db, utc_now() + timedelta(days=2), opener=opener_for(failure))
        assert result["ok"] is False and count(db) == 4
        state = db.get(DistroSource, dd.SOURCE)
        assert state.last_success_at == before and state.last_error == failure.reason


def test_a_broken_archive_in_the_middle_changes_nothing():
    good = tar_xz(GOOD)
    with SessionLocal() as db:
        dd.refresh_ubuntu(db, opener=opener_for(FakeStream(good)))
        result = dd.refresh_ubuntu(db, utc_now() + timedelta(days=2), opener=opener_for(FakeStream(good[:len(good) // 2])))
        assert result == {"ok": False, "reason": "malformed"} and count(db) == 4


def test_an_empty_or_collapsed_file_is_not_used():
    with SessionLocal() as db:
        assert dd.refresh_ubuntu(db, opener=opener_for(FakeStream(tar_xz({"osv/usn/USN-1-1.json": {"id": "x"}}))))["reason"] == "implausible"
        for n in range(1100):
            db.add(DistroFix(distro="ubuntu", release="14.04", package="apache2", cve_id=f"CVE-2015-{n:04d}", pro=False, fixed_version="1", ambiguous=False))
        db.commit()
        assert dd.refresh_ubuntu(db, utc_now() + timedelta(days=2), opener=opener_for(FakeStream(tar_xz(GOOD))))["reason"] == "implausible"
        assert count(db) == 1100


def test_data_that_was_never_loaded_or_is_old_is_not_fresh():
    with SessionLocal() as db:
        assert dd.fresh(db) is False and dd.state_view(db)["ubuntu"]["fresh"] is False
        dd.refresh_ubuntu(db, opener=opener_for(FakeStream(tar_xz(GOOD))))
        assert dd.fresh(db) is True and dd.fresh(db, utc_now() + timedelta(days=13)) is True and dd.fresh(db, utc_now() + timedelta(days=15)) is False
        view = dd.state_view(db, utc_now() + timedelta(days=15))["ubuntu"]
        assert view["fresh"] is False and view["records"] == 4 and view["age_hours"] == 360


# ---- the monitor job -------------------------------------------------------------------------------------------------------------------------

class Proc:
    def __init__(self, code=None):
        self.code = code

    def poll(self):
        return self.code


def test_the_job_starts_one_refresh_a_day_in_its_own_process_and_not_two_at_once(monkeypatch):
    monkeypatch.setitem(dd._child, "process", None)
    started = []
    with SessionLocal() as db:
        assert dd.tick(db, spawn=lambda: started.append(1) or Proc()) == "started"
        assert dd.tick(db, spawn=lambda: started.append(1) or Proc()) == "running"      # still running: never a second one
        dd._child["process"] = Proc(0)                                                     # finished
        dd.refresh_ubuntu(db, opener=opener_for(FakeStream(tar_xz(GOOD))))
        assert dd.tick(db, spawn=lambda: started.append(1) or Proc()) == "idle"           # tried today
        assert dd.tick(db, utc_now() + timedelta(days=1, minutes=1), spawn=lambda: started.append(1) or Proc()) == "started"
    assert len(started) == 2
    dd._child["process"] = None


def test_a_failed_refresh_is_retried_after_an_hour_not_a_day():
    with SessionLocal() as db:
        dd.refresh_ubuntu(db, opener=opener_for(vuln_sources.SourceError("timeout")))
        assert dd.due(db) is False and dd.due(db, utc_now() + timedelta(minutes=61)) is True


def test_the_job_is_in_the_monitor_role():
    from app.services import monitor_role
    assert [(n, e) for n, e, _ in monitor_role.JOBS if n == "distro_data"] == [("distro_data", 600)]


# ---- the per-CVE fallback --------------------------------------------------------------------------------------------------------------------

def tracker(cve, **statuses):
    """Ubuntu's per-CVE record: {codename: [(package, status, description, pocket), ...]}."""
    packages = {}
    for codename, rows in statuses.items():
        for package, status, description, pocket in rows:
            packages.setdefault(package, []).append({"release_codename": codename, "status": status, "description": description, "pocket": pocket, "component": None})
    return {"id": cve, "packages": [{"name": n, "statuses": s} for n, s in packages.items()]}


@pytest.mark.parametrize("record,codename,package,expected", [
    (tracker("CVE-2021-40438", trusty=[("apache2", "not-affected", "code not present", "security")]), "trusty", "apache2", ("not-affected", None, "security", "code not present")),
    (tracker("CVE-2021-40438", xenial=[("apache2", "released", "2.4.18-2ubuntu3.17+esm3", "esm-infra")]), "xenial", "apache2", ("released-esm", "2.4.18-2ubuntu3.17+esm3", "esm-infra", None)),
    (tracker("CVE-2021-40438", focal=[("apache2", "released", "2.4.41-4ubuntu3.6", "security")]), "focal", "apache2", ("released", "2.4.41-4ubuntu3.6", "security", None)),
    (tracker("CVE-2019-1", trusty=[("apache2", "needed", "", None)]), "trusty", "apache2", ("needed", None, None, None)),
    (tracker("CVE-2019-2", trusty=[("apache2", "ignored", "end of standard support", "security")]), "trusty", "apache2", ("ignored", None, "security", "end of standard support")),
    (tracker("CVE-2019-3", trusty=[("apache2", "released", "2.4.7-1ubuntu4.9", "security"), ("apache2", "released", "2.4.7-1ubuntu4.22+esm1", "esm-infra")]), "trusty", "apache2", ("released", "2.4.7-1ubuntu4.9", "security", None)),
    (tracker("CVE-2019-4", trusty=[("apache2", "needed", "", None), ("apache2", "not-affected", "x", None)]), "trusty", "apache2", ("needed", None, None, None)),
    (tracker("CVE-2019-5", trusty=[("other", "needed", "", None)]), "trusty", "apache2", ("unknown", None, None, None)),
    ({}, "trusty", "apache2", ("unknown", None, None, None)), (None, "trusty", "apache2", ("unknown", None, None, None)), ({"packages": "no"}, "trusty", "apache2", ("unknown", None, None, None)),
    ({"packages": [None, 5, {"name": "apache2", "statuses": [None, "x", {"release_codename": "trusty"}]}]}, "trusty", "apache2", ("unknown", None, None, None))])
def test_ubuntus_per_cve_record_is_read_for_one_release_and_package(record, codename, package, expected):
    assert dd.parse_cve_record(record, codename, package) == expected


def test_a_fallback_answer_is_cached_for_seven_days_and_only_the_cve_id_is_sent():
    calls = []

    def fetch(source, method, path, **kw):
        calls.append((source, method, path, kw))
        return tracker("CVE-2021-40438", trusty=[("apache2", "not-affected", "code not present", "security")])
    with SessionLocal() as db:
        row = dd.fetch_status(db, "14.04", "apache2", "CVE-2021-40438", fetch=fetch)
        db.commit()
        assert row.status == "not-affected" and calls == [("ubuntu_web", "GET", "/security/cves/CVE-2021-40438.json", {})]
        assert dd.statuses_for(db, "14.04", "apache2", ["CVE-2021-40438"])["CVE-2021-40438"].note == "code not present"
        assert dd.statuses_for(db, "14.04", "apache2", ["CVE-2021-40438"], utc_now() + timedelta(days=8)) == {}      # expired: asked again


@pytest.mark.parametrize("release,cve", [("99.99", "CVE-2021-40438"), ("14.04", "not-a-cve"), ("14.04", "CVE-2021-40438/../x")])
def test_a_bad_release_or_id_is_never_sent(release, cve):
    with SessionLocal() as db:
        assert dd.fetch_status(db, release, "apache2", cve, fetch=lambda *a, **k: pytest.fail("must not be called")) is None


def test_a_failed_fallback_request_is_not_cached():
    def down(*a, **k):
        raise vuln_sources.SourceError("http_429")
    with SessionLocal() as db:
        assert dd.fetch_status(db, "14.04", "apache2", "CVE-2021-40438", fetch=down) is None
        assert db.scalar(select(func.count()).select_from(DistroStatus)) == 0


def test_the_two_hosts_are_on_the_fixed_list_and_the_website_is_limited_to_about_one_request_a_second():
    assert vuln_sources.HOSTS["ubuntu_meta"] == "security-metadata.canonical.com" and vuln_sources.HOSTS["ubuntu_web"] == "ubuntu.com"
    assert vuln_sources._limit_for("ubuntu_web") * 1.0 <= vuln_sources.WINDOW_SECONDS            # at most about one request per second
    with pytest.raises(vuln_sources.SourceError):
        vuln_sources.open_stream("evil", "/x", max_bytes=10)
    with pytest.raises(vuln_sources.SourceError):
        vuln_sources.open_stream("ubuntu_meta", "no-slash", max_bytes=10)
