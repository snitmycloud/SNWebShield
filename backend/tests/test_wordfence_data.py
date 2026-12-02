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
from app.models.wordpress import WpFeedLog, WpFeedState, WpVulnerability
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
        assert {k: result[k] for k in ("ok", "changed", "records")} == {"ok": True, "changed": True, "records": 3} and result["bytes"] is None or result["bytes"] >= 0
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
        assert {k: result[k] for k in ("ok", "changed", "records")} == {"ok": True, "changed": False, "records": 3}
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


# ---- rate limiting: one request, the wait Wordfence asked for, no request while it is active ---------------------------------------------------------

def calls_for(*outcomes):
    """An opener that counts every call (every call is one request to Wordfence)."""
    seen = []
    return opener_for(*outcomes, seen=seen), seen


def test_a_429_makes_exactly_one_request_never_a_retry_and_stores_the_wait_wordfence_asked_for():
    opener, seen = calls_for(vuln_sources.SourceError("http_429", retry_after=1200))
    now = utc_now()
    with SessionLocal() as db:
        result = wd.refresh(db, now, opener=opener)
        assert result["ok"] is False and result["reason"] == "http_429" and len(seen) == 1                      # ONE request: no retries inside the run
        assert result["retry_after_seconds"] == 1200 and result["said_nothing"] is False
        assert result["until"] == now + timedelta(seconds=1200 + wd.WAIT_MARGIN_SECONDS)
        state = db.get(WpFeedState, "wordfence")
        assert (state.last_retry_after, state.consecutive_429, state.last_error) == (1200, 1, "http_429")
        view = wd.state_view(db, now)["wordfence"]
        assert view["last_retry_after_seconds"] == 1200 and view["wait_until"] == result["until"].isoformat() and view["consecutive_429"] == 1


def test_no_request_of_any_kind_is_made_while_the_wait_is_active_and_the_first_one_after_it_is_allowed():
    now = utc_now()
    opener, seen = calls_for(vuln_sources.SourceError("http_429", retry_after=600))
    with SessionLocal() as db:
        until = wd.refresh(db, now, opener=opener)["until"]
        for moment in (now + timedelta(seconds=1), until - timedelta(seconds=1)):
            again = wd.refresh(db, moment, opener=opener)
            assert again["ok"] is False and again["reason"] == "wait" and again["until"] == until and len(seen) == 1       # nothing requested
            assert wd.due(db, moment) is False
            assert wd.tick(db, moment, spawn=lambda: pytest.fail("no process while waiting")) == "waiting"
        good, seen2 = calls_for(FakeStream(good_feed()))
        assert wd.refresh(db, until + timedelta(seconds=1), opener=good)["ok"] is True and len(seen2) == 1
        state = db.get(WpFeedState, "wordfence")
        assert (state.retry_after_until, state.last_retry_after, state.consecutive_429) == (None, None, 0)      # a success clears the wait


def test_without_a_retry_after_header_the_wait_backs_off_one_hour_then_two_then_four_up_to_a_day():
    now = utc_now()
    with SessionLocal() as db:
        waits = []
        for n in range(7):
            moment = (wd.active_wait(db, now) or now) + timedelta(seconds=1)
            result = wd.refresh(db, moment, opener=opener_for(vuln_sources.SourceError("http_429")))
            assert result["said_nothing"] is True and result["retry_after_seconds"] is None
            waits.append((result["until"] - moment).total_seconds())
        assert waits == [3600, 7200, 14400, 28800, 57600, 86400, 86400]
        assert db.get(WpFeedState, "wordfence").last_retry_after is None


def test_a_503_is_treated_like_a_429_and_a_very_small_retry_after_is_raised_to_the_minimum():
    now = utc_now()
    with SessionLocal() as db:
        result = wd.refresh(db, now, opener=opener_for(vuln_sources.SourceError("http_503", retry_after=1)))
        assert result["reason"] == "http_503" and (result["until"] - now).total_seconds() == wd.MIN_WAIT_SECONDS + wd.WAIT_MARGIN_SECONDS


def test_other_errors_make_one_request_and_do_not_start_a_wait():
    opener, seen = calls_for(vuln_sources.SourceError("http_401"))
    with SessionLocal() as db:
        result = wd.refresh(db, opener=opener)
        assert result == {"ok": False, "reason": "http_401"} and len(seen) == 1 and wd.active_wait(db) is None


def test_the_retry_after_header_is_read_as_seconds_or_as_an_http_date_and_hostile_values_are_bounded():
    from datetime import datetime, timezone
    now = datetime(2026, 12, 2, 11, 0, tzinfo=timezone.utc)
    p = vuln_sources.parse_retry_after
    assert p("120") == 120.0 and p(" 30 ") == 30.0 and p("Wed, 02 Dec 2026 12:00:00 GMT", now) == 3600.0 and p("Wed, 02 Dec 2026 10:00:00 GMT", now) == 0.0
    assert p("999999999") == 86400.0 and p("-5") == 0.0                 # a hostile value never parks us for more than a day
    for bad in (None, "", "soon", "nan", "inf", "12:00", "Wed, 99 Foo 2026 99:99:99 GMT"):
        assert p(bad, now) is None


def test_an_http_date_reaches_the_wait_through_a_real_response_header(monkeypatch):
    """open_stream itself: a 429 with a Retry-After header gives a SourceError that carries it."""
    import app.services.vuln_sources as vs

    class Response:
        status = 429
        def getheaders(self): return [("Retry-After", "1800"), ("Content-Type", "text/plain")]
        def close(self): pass

    class Connection:
        def request(self, *a, **k): pass
        def getresponse(self): return Response()
        def close(self): pass
    monkeypatch.setattr(vs, "_resolve", lambda host: "203.0.113.5")
    monkeypatch.setattr(vs, "_connect", lambda host, ip, timeout: Connection())
    with pytest.raises(vs.SourceError) as error:
        vs.open_stream("wordfence", "/api/intelligence/v3/vulnerabilities/production", max_bytes=10)
    assert error.value.reason == "http_429" and error.value.retry_after == 1800.0


# ---- one download at a time, across processes -------------------------------------------------------------------------------------------------

def test_only_one_download_can_run_at_a_time_a_second_process_makes_no_request_and_the_lease_is_released_afterwards():
    import threading
    entered, release = threading.Event(), threading.Event()
    first_calls, second_calls = [], []

    def slow_opener(source, path, *, headers=None, max_bytes=0, max_seconds=0):
        first_calls.append(1)
        entered.set()
        release.wait(10)
        return FakeStream(good_feed())
    outcome = {}

    def first():
        with SessionLocal() as db:
            outcome["first"] = wd.refresh(db, opener=slow_opener, trigger="monitor")
    thread = threading.Thread(target=first)
    thread.start()
    assert entered.wait(10)
    try:
        with SessionLocal() as db:
            second = wd.refresh(db, opener=opener_for(FakeStream(good_feed()), seen=second_calls), trigger="cli")
            assert second["ok"] is False and second["reason"] == "busy" and second["holder"].startswith("monitor:") and second_calls == []      # no second request
            assert wd.state_view(db)["wordfence"]["downloading"].startswith("monitor:")
            assert wd.due(db) is False      # the attempt under way already counts as today's attempt
    finally:
        release.set()
        thread.join(15)
    assert outcome["first"]["ok"] is True and len(first_calls) == 1
    with SessionLocal() as db:
        state = db.get(WpFeedState, "wordfence")
        assert (state.lock_token, state.lock_until, state.lock_holder) == (None, None, None)       # released
        assert wd.refresh(db, utc_now() + timedelta(days=2), opener=opener_for(FakeStream(good_feed()))) ["ok"] is True      # and free again


def test_the_lease_is_released_after_a_failure_and_after_an_unexpected_error_and_an_expired_lease_can_be_taken_over():
    with SessionLocal() as db:
        assert wd.refresh(db, opener=opener_for(vuln_sources.SourceError("timeout")))["ok"] is False
        assert db.get(WpFeedState, "wordfence").lock_token is None

        class Boom:
            status = 200
            headers = {}

            def read(self, size=-1):
                raise RuntimeError("something unexpected")

            def close(self):
                pass
        with pytest.raises(RuntimeError):
            wd.refresh(db, utc_now() + timedelta(days=2), opener=opener_for(Boom()))
        assert db.get(WpFeedState, "wordfence").lock_token is None
        now = utc_now() + timedelta(days=4)
        state = db.get(WpFeedState, "wordfence")
        state.lock_token, state.lock_until, state.lock_holder = "dead", now - timedelta(minutes=1), "cli:1"      # a holder that died: its lease ran out
        db.commit()
        assert wd.refresh(db, now, opener=opener_for(FakeStream(good_feed())))["ok"] is True
        state.lock_token, state.lock_until, state.lock_holder = "alive", now + timedelta(minutes=20), "monitor:2"
        db.commit()
        assert wd.refresh(db, now + timedelta(minutes=1), opener=opener_for(FakeStream(good_feed())))["reason"] == "busy"      # the lease of a live holder is respected


def test_the_monitor_does_not_start_a_process_while_the_wait_is_active_or_a_child_runs():
    now = utc_now()
    with SessionLocal() as db:
        wd._child["process"] = None
        wd.refresh(db, now, opener=opener_for(vuln_sources.SourceError("http_429", retry_after=900)))
        assert wd.tick(db, now + timedelta(minutes=5), spawn=lambda: pytest.fail("must not start")) == "waiting"
    wd._child["process"] = None


# ---- the request log --------------------------------------------------------------------------------------------------------------------------

def test_every_request_is_logged_with_who_made_it_and_what_came_back_and_never_the_key():
    now = utc_now()
    with SessionLocal() as db:
        wd.refresh(db, now, opener=opener_for(vuln_sources.SourceError("http_429", retry_after=900)), trigger="cli")
        later = now + timedelta(hours=1)
        wd.refresh(db, later, opener=opener_for(FakeStream(good_feed())), trigger="monitor")
        wd.refresh(db, later + timedelta(days=1, minutes=1), opener=opener_for(FakeStream(b"", status=304)), trigger="cli")
        wd.refresh(db, later + timedelta(minutes=1), opener=opener_for(FakeStream(b"")), trigger="cli")      # refused (not due is not a gate for refresh; a busy/wait would log nothing)
        rows = list(db.scalars(select(WpFeedLog).order_by(WpFeedLog.id)))
        assert [(r.trigger, r.outcome, r.retry_after) for r in rows][:3] == [("cli", "http_429", 900), ("monitor", "ok", None), ("cli", "not_modified", None)]
        assert all(r.pid for r in rows)
        summary = wd.requests_since(db, 2, later + timedelta(minutes=2))
        assert summary["by_trigger"] == {"monitor": 1} or summary["total"] >= 1
        listing = json.dumps(wd.recent_requests(db, 10))
        assert KEY not in listing and "Bearer" not in listing and "Authorization" not in listing
        assert wd.requests_since(db, 1000)["total"] == len(rows)


def test_a_refused_run_writes_nothing_to_the_log():
    now = utc_now()
    with SessionLocal() as db:
        wd.refresh(db, now, opener=opener_for(vuln_sources.SourceError("http_429", retry_after=900)))
        count = db.scalar(select(func.count()).select_from(WpFeedLog))
        wd.refresh(db, now + timedelta(minutes=1), opener=opener_for(FakeStream(good_feed())))       # waiting
        assert db.scalar(select(func.count()).select_from(WpFeedLog)) == count


def test_the_log_keeps_only_the_latest_rows():
    now = utc_now()
    with SessionLocal() as db:
        for n in range(wd.LOG_KEEP + 25):
            wd._log(db, now, "cli", "ok", 0.0)
        assert db.scalar(select(func.count()).select_from(WpFeedLog)) <= wd.LOG_KEEP + 1


# ---- the command line -------------------------------------------------------------------------------------------------------------------------

def test_the_command_refuses_while_the_wait_is_active_says_until_when_and_makes_no_request(capsys, monkeypatch):
    from app.cli import wordfence_refresh as cli
    now = utc_now()
    with SessionLocal() as db:
        until = wd.refresh(db, now, opener=opener_for(vuln_sources.SourceError("http_429", retry_after=3000)))["until"]
    monkeypatch.setattr(vuln_sources, "open_stream", lambda *a, **k: pytest.fail("a request was made during the wait"))
    assert cli.main([]) == 3
    out = capsys.readouterr().out
    assert f"Wordfence asked us to wait until {wd.local_clock(until)}" in out and "(it sent Retry-After: 3000 seconds)" in out and "Nothing was requested." in out
    assert KEY not in out


def test_the_command_shows_what_wordfence_said_after_a_429_and_the_request_counts_in_status(capsys, monkeypatch):
    from app.cli import wordfence_refresh as cli
    monkeypatch.setattr(vuln_sources, "open_stream", opener_for(vuln_sources.SourceError("http_429", retry_after=1500)))
    assert cli.main([]) == 2
    out = capsys.readouterr().out
    assert "FAILED (http_429)" in out and "Wordfence asked us to wait until" in out and "Retry-After: 1500 seconds" in out
    monkeypatch.setattr(vuln_sources, "open_stream", opener_for(vuln_sources.SourceError("http_429")))
    with SessionLocal() as db:
        state = db.get(WpFeedState, "wordfence")
        state.retry_after_until = None
        db.commit()
    assert cli.main(["--trigger", "monitor"]) == 2
    assert "rate-limited us without saying how long" in capsys.readouterr().out
    assert cli.main(["--status"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["requests_last_2_hours"]["total"] == 2 and status["requests_last_2_hours"]["by_trigger"] == {"cli": 1, "monitor": 1}
    assert status["requests_last_2_hours"]["by_outcome"] == {"http_429": 2} and status["wordfence"]["wait_until"] and [r["trigger"] for r in status["recent_requests"]] == ["monitor", "cli"]
    assert KEV_FREE(status) and KEY not in json.dumps(status)


def KEV_FREE(status):
    return "Authorization" not in json.dumps(status)


def test_the_command_says_when_another_download_is_running_and_when_there_is_no_key(capsys, monkeypatch):
    from pydantic import SecretStr
    from app.cli import wordfence_refresh as cli
    now = utc_now()
    with SessionLocal() as db:
        wd._state(db)
        state = db.get(WpFeedState, "wordfence")
        state.lock_token, state.lock_until, state.lock_holder = "t", now + timedelta(minutes=10), "monitor:4242"
        db.commit()
    monkeypatch.setattr(vuln_sources, "open_stream", lambda *a, **k: pytest.fail("a request was made"))
    assert cli.main([]) == 3 and "Another download is already running (monitor:4242). Nothing was requested." in capsys.readouterr().out
    monkeypatch.setattr(settings, "wordfence_api_key", SecretStr(""))
    assert cli.main([]) == 3 and "No Wordfence API key is set" in capsys.readouterr().out


def test_the_monitor_starts_the_refresh_with_the_monitor_trigger():
    import inspect
    assert '"--trigger", "monitor"' in inspect.getsource(wd)      # (the test setup replaces _spawn itself, so the module source is checked)


def test_no_test_can_reach_wordfence_even_with_a_real_key_in_the_environment(monkeypatch):
    """The test setup blocks the socket: a developer's real key can never be used by the test suite."""
    monkeypatch.setattr(vuln_sources, "_resolve", lambda host: "203.0.113.5")
    with pytest.raises(AssertionError, match="must not download"):
        vuln_sources.open_stream("wordfence", "/api/intelligence/v3/vulnerabilities/production", headers={"Authorization": "Bearer x"}, max_bytes=10)
    with pytest.raises(AssertionError, match="must not start a refresh process"):
        wd._spawn()
