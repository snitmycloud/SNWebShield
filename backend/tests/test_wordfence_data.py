"""Wordfence Intelligence feed: stream parsing (chunk borders, hostile input), record validation, conditional download, 429 backoff, all-or-nothing refresh,
the once-a-day rule, staleness, the monitor job, and that the API key never leaks."""
import io
import json
import logging
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.wordpress import WpFeedState, WpVulnerability
from app.services import vuln_sources, wordfence_data as wd

KEY = "wf-test-key-should-never-appear-anywhere"


def record(rid="11111111-aaaa-bbbb-cccc-000000000001", slug="elementor", **over):
    base = {"id": rid, "title": "Elementor <= 3.1.0 - Stored Cross-Site Scripting", "software": [{"type": "plugin", "name": "Elementor", "slug": slug,
            "affected_versions": {"* - 3.1.0": {"from_version": "*", "from_inclusive": True, "to_version": "3.1.0", "to_inclusive": True}},
            "patched": True, "patched_versions": ["3.1.1"], "remediation": "Update to version 3.1.1, or a newer patched version"}],
            "informational": False, "description": "The plugin allows stored XSS.", "references": ["https://example.com/x"], "cwe": {"id": 79},
            "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", "score": 6.4, "rating": "Medium"}, "cve": "CVE-2021-24891", "published": "2021-11-01", "updated": "2022-01-01",
            "copyrights": {"message": "x", "defiant": {"notice": "Copyright 2012-2026 Defiant Inc.", "license": "Defiant hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license.",
                                                      "license_url": "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/"},
                           "mitre": {"notice": "Copyright 1999-2026 The MITRE Corporation", "license": "CVE Usage: MITRE hereby grants you a perpetual license.", "license_url": "https://www.cve.org/Legal/TermsOfUse"}}}
    base.update(over)
    return base


def feed(*records):
    return {r["id"]: r for r in records}


class Reader:
    """A read(size) that hands out the bytes in small pieces (so a record, a string or a multi-byte character can be cut anywhere)."""
    def __init__(self, data: bytes, piece=7):
        self.data, self.pos, self.piece = data, 0, piece

    def __call__(self, size=-1):
        chunk = self.data[self.pos:self.pos + self.piece]
        self.pos += len(chunk)
        return chunk


class FakeStream(io.BytesIO):
    def __init__(self, data=b"", status=200, headers=None):
        super().__init__(data)
        self.status, self.headers = status, headers or {}


def opener_for(*outcomes, seen=None):
    queue = list(outcomes)

    def open_(source, path, *, headers=None, max_bytes=0, max_seconds=0):
        if seen is not None:
            seen.append((source, path, dict(headers or {}), max_bytes, max_seconds))
        outcome = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome
    return open_


@pytest.fixture(autouse=True)
def with_key(monkeypatch):
    from pydantic import SecretStr
    monkeypatch.setattr(settings, "wordfence_api_key", SecretStr(KEY))


# ---- the stream parser ------------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("piece", [1, 2, 3, 7, 64, 100000])
def test_the_stream_parser_gives_every_record_however_the_bytes_are_cut_including_multibyte_characters(piece):
    a = record("11111111-aaaa-bbbb-cccc-000000000001", title="Plugin } \" , { tricky string with braces and é中文\U0001f600")
    b = record("22222222-aaaa-bbbb-cccc-000000000002", slug="woocommerce")
    data = json.dumps(feed(a, b), ensure_ascii=False, indent=2).encode("utf-8")
    items = list(wd.iter_feed(Reader(data, piece)))
    assert [k for k, _ in items] == [a["id"], b["id"]] and items[0][1]["title"] == a["title"]


def test_a_top_level_array_works_too_and_an_empty_feed_gives_nothing():
    data = json.dumps([record()]).encode()
    assert [k for k, _ in wd.iter_feed(Reader(data, 5))] == [None]
    assert list(wd.iter_feed(Reader(b"{}", 1))) == [] and list(wd.iter_feed(Reader(b"  [ ]  ", 1))) == []


@pytest.mark.parametrize("data", [b"", b"not json", b"[1, 2", b'{"a": {"id": 1}', b'{"a" {"x": 1}}', b'{"a": {"x": 1}', b"\xff\xfe\x00", b'{"a": {"x": "\xc3"}}'])
def test_a_cut_off_or_broken_feed_is_an_error_never_a_partial_success(data):
    with pytest.raises(vuln_sources.SourceError) as error:
        list(wd.iter_feed(Reader(data, 3)))
    assert error.value.reason == "malformed"


def test_one_oversized_record_is_refused_and_memory_stays_bounded():
    huge = json.dumps({"k": {"title": "x" * 5000}}).encode()
    with pytest.raises(vuln_sources.SourceError) as error:
        list(wd.iter_feed(Reader(huge, 100), max_record_bytes=1000))
    assert error.value.reason == "too_large"
    held = []
    data = json.dumps(feed(*[record(f"{n:08d}-aaaa-bbbb-cccc-000000000001") for n in range(300)])).encode()
    count = 0
    for _ in wd.iter_feed(Reader(data, 4096), max_record_bytes=50_000):
        count += 1
    assert count == 300 and not held


# ---- one record -------------------------------------------------------------------------------------------------------------------------------

def test_a_record_becomes_a_row_per_affected_software_with_ranges_patched_versions_and_attribution():
    rows = wd.normalize(None, record())
    assert len(rows) == 1
    r = rows[0]
    assert (r["software_type"], r["slug"], r["cve_id"], r["cvss_score"], r["cvss_rating"], r["informational"]) == ("plugin", "elementor", "CVE-2021-24891", 6.4, "Medium", False)
    assert r["affected"] == [{"from": "*", "from_inclusive": True, "to": "3.1.0", "to_inclusive": True}] and r["patched_versions"] == ["3.1.1"]
    assert r["record_url"] == "https://www.wordfence.com/threat-intel/vulnerabilities/id/11111111-aaaa-bbbb-cccc-000000000001"
    assert r["attribution"]["defiant"]["notice"].startswith("Copyright 2012-2026 Defiant") and r["attribution"]["defiant"]["license_url"].startswith("https://www.wordfence.com/")
    assert r["attribution"]["mitre"]["license_url"] == "https://www.cve.org/Legal/TermsOfUse"


def test_a_record_with_two_plugins_and_a_theme_and_core_gives_one_row_each():
    r = record()
    r["software"] = [r["software"][0], {**r["software"][0], "slug": "elementor-pro", "name": "Pro"}, {**r["software"][0], "type": "theme", "slug": "hello"}, {**r["software"][0], "type": "core", "slug": "wordpress"}]
    assert sorted((x["software_type"], x["slug"]) for x in wd.normalize(None, r)) == [("core", "wordpress"), ("plugin", "elementor"), ("plugin", "elementor-pro"), ("theme", "hello")]


@pytest.mark.parametrize("change", [
    {"id": "short"}, {"id": "../../etc/passwd-aaaaaaaa"}, {"title": ""}, {"title": None}, {"software": "x"}, {"software": [None, 5]}, {"software": [{"type": "other", "slug": "a", "affected_versions": {}}]},
])
def test_unreadable_records_give_no_row(change):
    assert wd.normalize(None, record(**change)) == []


def test_unreadable_parts_never_guess_and_hostile_values_are_validated_and_clipped():
    r = record(cve="not-a-cve", link="https://evil.example/x", copyrights={"defiant": {"notice": "n" * 5000, "license": "l", "license_url": "javascript:alert(1)"}, "mitre": "x"},
               cvss={"score": 99, "rating": "Apocalyptic", "vector": "v" * 500}, description="d" * 5000, informational="yes")
    r["software"][0]["slug"] = "Bad Slug!"
    assert wd.normalize(None, r) == []
    r["software"][0]["slug"] = "ElemenTor"
    r["software"][0]["affected_versions"]["bad"] = {"from_version": "<script>", "to_version": "1", "from_inclusive": True, "to_inclusive": True}
    r["software"][0]["patched_versions"] = ["3.1.1", "$(rm -rf)", "*", 5]
    row = wd.normalize(None, r)[0]
    assert row["slug"] == "elementor" and row["cve_id"] is None and row["cvss_score"] is None and row["cvss_rating"] is None and len(row["cvss_vector"]) == 120
    assert row["record_url"].startswith("https://www.wordfence.com/threat-intel/") and row["informational"] is False and len(row["description"]) == 600
    assert row["attribution"] == {"defiant": {"notice": "n" * 400, "license": "l", "license_url": ""}}
    assert row["affected"] == [{"from": "*", "from_inclusive": True, "to": "3.1.0", "to_inclusive": True}] and row["patched_versions"] == ["3.1.1", "5"]


def test_a_software_entry_with_no_readable_range_is_dropped_so_it_can_never_match_everything():
    r = record()
    r["software"][0]["affected_versions"] = {}
    assert wd.normalize(None, r) == []


# ---- the download -----------------------------------------------------------------------------------------------------------------------------

def good_feed(n=3):
    return json.dumps(feed(*[record(f"{i:08d}-aaaa-bbbb-cccc-000000000001", slug=f"plugin-{i}") for i in range(n)])).encode()


def test_a_refresh_loads_rows_records_the_etag_and_sends_only_the_key_in_the_header_to_the_fixed_feed_path():
    seen = []
    with SessionLocal() as db:
        result = wd.refresh(db, opener=opener_for(FakeStream(good_feed(), headers={"etag": '"abc"', "last-modified": "Mon, 30 Nov 2026 15:12:39 GMT"}), seen=seen))
        assert result == {"ok": True, "changed": True, "records": 3}
        assert db.scalar(select(func.count()).select_from(WpVulnerability)) == 3
        state = db.get(WpFeedState, "wordfence")
        assert (state.records, state.etag, state.last_error) == (3, '"abc"', None) and wd.fresh(db)
    source, path, headers, max_bytes, max_seconds = seen[0]
    assert (source, path) == ("wordfence", "/api/intelligence/v3/vulnerabilities/production") and headers["Authorization"] == f"Bearer {KEY}" and max_bytes >= 100 * 1024 * 1024 and max_seconds > 0
    assert "wordfence" in vuln_sources.HOSTS and vuln_sources.HOSTS["wordfence"] == "www.wordfence.com"


def test_the_next_refresh_is_conditional_and_an_unchanged_feed_downloads_nothing():
    with SessionLocal() as db:
        wd.refresh(db, opener=opener_for(FakeStream(good_feed(), headers={"etag": '"abc"', "last-modified": "Mon, 30 Nov 2026 15:12:39 GMT"})))
        seen = []
        later = utc_now() + timedelta(days=1, minutes=1)
        result = wd.refresh(db, later, opener=opener_for(FakeStream(b"", status=304), seen=seen))
        assert result == {"ok": True, "changed": False, "records": 3}
        headers = seen[0][2]
        assert headers["If-None-Match"] == '"abc"' and headers["If-Modified-Since"] == "Mon, 30 Nov 2026 15:12:39 GMT"
        assert db.scalar(select(func.count()).select_from(WpVulnerability)) == 3


def test_a_failed_or_cut_off_download_changes_nothing_and_is_recorded():
    good = good_feed()
    for failure in (FakeStream(good[:len(good) // 2]), vuln_sources.SourceError("timeout"), vuln_sources.SourceError("http_401"), FakeStream(b"{}")):
        with SessionLocal() as db:
            db.execute(WpVulnerability.__table__.delete())
            db.query(WpFeedState).delete()
            db.commit()
            wd.refresh(db, opener=opener_for(FakeStream(good)))
            result = wd.refresh(db, utc_now() + timedelta(days=2), opener=opener_for(failure))
            assert result["ok"] is False
            assert db.scalar(select(func.count()).select_from(WpVulnerability)) == 3      # the old data is exactly as it was
            assert db.get(WpFeedState, "wordfence").last_error == result["reason"]


def test_a_feed_that_suddenly_shrinks_to_a_fraction_is_refused():
    with SessionLocal() as db:
        wd.refresh(db, opener=opener_for(FakeStream(good_feed(2000))))
        result = wd.refresh(db, utc_now() + timedelta(days=2), opener=opener_for(FakeStream(good_feed(10))))
        assert result == {"ok": False, "reason": "implausible"} and db.scalar(select(func.count()).select_from(WpVulnerability)) == 2000


def test_http_429_backs_off_honouring_retry_after_then_succeeds_and_gives_up_after_three_tries():
    pauses = []
    with SessionLocal() as db:
        result = wd.refresh(db, opener=opener_for(vuln_sources.SourceError("http_429", retry_after=30), vuln_sources.SourceError("http_429"), FakeStream(good_feed())), sleep=pauses.append)
        assert result["ok"] is True and pauses == [30, 120]      # Retry-After when given, otherwise 1 minute then 2 minutes
    pauses.clear()
    with SessionLocal() as db:
        result = wd.refresh(db, utc_now() + timedelta(days=2), opener=opener_for(vuln_sources.SourceError("http_429", retry_after=5000)), sleep=pauses.append)
        assert result == {"ok": False, "reason": "http_429"} and pauses == [900, 900] and db.get(WpFeedState, "wordfence").last_error == "http_429"      # capped at 15 minutes


def test_other_errors_are_not_retried():
    pauses = []
    with SessionLocal() as db:
        result = wd.refresh(db, opener=opener_for(vuln_sources.SourceError("http_401")), sleep=pauses.append)
        assert result == {"ok": False, "reason": "http_401"} and pauses == []


def test_without_a_key_nothing_is_requested(monkeypatch):
    from pydantic import SecretStr
    monkeypatch.setattr(settings, "wordfence_api_key", SecretStr(""))
    seen = []
    with SessionLocal() as db:
        assert wd.refresh(db, opener=opener_for(FakeStream(good_feed()), seen=seen)) == {"ok": False, "reason": "no_api_key"} and seen == []
        assert wd.tick(db, spawn=lambda: pytest.fail("must not start")) == "no_key"
        assert wd.state_view(db)["wordfence"]["key_set"] is False and not wd.fresh(db)


def test_the_key_never_appears_in_state_errors_logs_or_output(caplog, capsys):
    caplog.set_level(logging.DEBUG)
    with SessionLocal() as db:
        wd.refresh(db, opener=opener_for(vuln_sources.SourceError("http_401")))
        wd.refresh(db, utc_now() + timedelta(days=2), opener=opener_for(FakeStream(good_feed())))
        view = json.dumps(wd.state_view(db))
        rows = json.dumps([[getattr(r, c.name) for c in WpVulnerability.__table__.columns] for r in db.scalars(select(WpVulnerability))], default=str)
        state = json.dumps([(s.last_error, s.etag, s.last_modified) for s in db.scalars(select(WpFeedState))])
    from app.cli import wordfence_refresh
    wordfence_refresh.main(["--status"])
    output = capsys.readouterr().out
    for text in (view, rows, state, output, caplog.text):
        assert KEY not in text


def test_a_download_is_due_once_a_day_and_a_failure_is_retried_after_six_hours():
    with SessionLocal() as db:
        now = utc_now()
        assert wd.due(db, now) is True                                       # never tried
        wd.refresh(db, now, opener=opener_for(FakeStream(good_feed())))
        assert wd.due(db, now + timedelta(hours=23, minutes=59)) is False and wd.due(db, now + timedelta(hours=24, minutes=1)) is True
        wd.refresh(db, now + timedelta(days=2), opener=opener_for(vuln_sources.SourceError("timeout")))
        assert wd.due(db, now + timedelta(days=2, hours=5)) is False and wd.due(db, now + timedelta(days=2, hours=6, minutes=1)) is True


def test_data_older_than_fourteen_days_or_never_loaded_is_unavailable():
    with SessionLocal() as db:
        now = utc_now()
        assert wd.fresh(db, now) is False
        wd.refresh(db, now, opener=opener_for(FakeStream(good_feed())))
        assert wd.fresh(db, now + timedelta(days=13)) is True and wd.fresh(db, now + timedelta(days=15)) is False


def test_the_monitor_job_starts_one_refresh_process_at_a_time_and_only_when_due():
    started = []

    class Child:
        def poll(self):
            return None
    wd._child["process"] = None
    with SessionLocal() as db:
        assert wd.tick(db, spawn=lambda: started.append(1) or Child()) == "started"
        assert wd.tick(db, spawn=lambda: started.append(1) or Child()) == "running" and started == [1]
        wd._child["process"] = None
        wd.refresh(db, opener=opener_for(FakeStream(good_feed())))
        assert wd.tick(db, spawn=lambda: started.append(1) or Child()) == "idle"
    wd._child["process"] = None
    from app.services import monitor_role
    assert "wordfence_data" in [name for name, _, _ in monitor_role.JOBS]


def test_lookup_finds_a_plugin_by_slug_case_insensitively():
    with SessionLocal() as db:
        wd.refresh(db, opener=opener_for(FakeStream(good_feed())))
        assert [r.slug for r in wd.lookup(db, "plugin", "PLUGIN-1")] == ["plugin-1"] and wd.lookup(db, "theme", "plugin-1") == [] and wd.lookup(db, "plugin", "nope") == []
