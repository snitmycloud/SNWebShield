"""The parser and the matching against records in the shape of the REAL Wordfence feed (first real download, 2026-12-02: 48,861 rows from 45,452 records).
The samples below are invented records modelled on the real ones (same fields, same shapes: a core record with one range and one patched version per branch, "* to X"
and "A to B" ranges, "v"-prefixed bounds, a null CVE, a core record with only Defiant's notice). No key and no network are used."""
import io
import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.wordpress import WpFeedLog, WpFeedState, WpVulnerability
from app.services import vuln_sources, wordfence_data as wd, wp_detect, wp_match, wpversion

DEFIANT = {"notice": "Copyright 2012-2026 Defiant Inc.", "license": "Defiant hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license, subject to the following.",
           "license_url": "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/"}
MITRE = {"notice": "Copyright 1999-2026 The MITRE Corporation", "license": "CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license.",
         "license_url": "https://www.cve.org/Legal/TermsOfUse"}

# WordPress core: one range and one patched version per branch (the real record has 25 of each)
BRANCHES = [("4.7.0", "4.7.39"), ("4.8.0", "4.8.34"), ("4.9.0", "4.9.35"), ("5.0.0", "5.0.31"), ("5.1.0", "5.1.28"), ("5.2.0", "5.2.30"), ("5.3.0", "5.3.27"), ("5.4.0", "5.4.25"),
            ("5.5.0", "5.5.24"), ("5.6.0", "5.6.23"), ("5.7.0", "5.7.21"), ("5.8.0", "5.8.19"), ("5.9.0", "5.9.20"), ("6.0.0", "6.0.18"), ("6.1.0", "6.1.16"), ("6.2.0", "6.2.15"),
            ("6.3.0", "6.3.14"), ("6.4.0", "6.4.14"), ("6.5.0", "6.5.14"), ("6.6.0", "6.6.11"), ("6.7.0", "6.7.11"), ("6.8.0", "6.8.12"), ("6.9.0", "6.9.11"), ("7.0.0", "7.0.8"), ("7.1.0", "7.1.4")]


def bump(version):
    parts = version.split(".")
    parts[-1] = str(int(parts[-1]) + 1)
    return ".".join(parts)


def software(type_, slug, name, ranges, patched):
    return {"type": type_, "name": name, "slug": slug, "affected_versions": {f"{lo} - {hi}": {"from_version": lo, "from_inclusive": inc_lo, "to_version": hi, "to_inclusive": inc_hi}
                                                                       for lo, hi, inc_lo, inc_hi in ranges},
            "patched": bool(patched), "patched_versions": patched, "remediation": ("Update to version " + patched[0] + ", or a newer patched version") if patched else "No known patch available. Please review the vulnerability's details in depth and employ mitigations that are not provided by the plugin."}


def record(rid, title, softwares, *, cve="CVE-2026-1111", score=6.5, rating="Medium", mitre=True):
    return {"id": rid, "title": title, "software": softwares, "informational": False, "description": "x" * 50, "references": ["https://example.com/a"], "cwe": {"id": 79, "name": "XSS", "description": "x"},
            "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "score": score, "rating": rating}, "cve": cve, "cve_link": f"https://www.cve.org/CVERecord?id={cve}" if cve else None,
            "researchers": ["Someone"], "published": "2026-11-18 13:57:10", "updated": "2026-11-19 02:27:48", "link": f"https://www.wordfence.com/threat-intel/vulnerabilities/id/{rid}",
            "copyrights": {"message": "This record contains material that is subject to copyright", "defiant": DEFIANT, **({"mitre": MITRE} if mitre else {})}}


CORE = record("1976680b-c49a-4239-8dc7-d9d46530f385", "WordPress Core 4.7.0 - 7.1.4 - Authenticated (Administrator+) Privilege Escalation via Customizer Menu Preview",
              [software("core", "wordpress", "WordPress", [(lo, hi, True, True) for lo, hi in BRANCHES], [bump(hi) for _, hi in BRANCHES])], cve=None, score=9.1, rating="Critical", mitre=False)
STAR = record("2a2a2a2a-0000-4000-8000-000000000001", "Starplugin <= 5.2.3 - Stored XSS", [software("plugin", "starplugin", "Starplugin", [("*", "5.2.3", True, True)], ["5.2.4"])])
SIX = record("2a2a2a2a-0000-4000-8000-000000000002", "Sixplugin 6.0 - 6.0.2 - SQL Injection", [software("plugin", "sixplugin", "Sixplugin", [("6.0", "6.0.2", True, True)], ["6.0.3"])], score=8.8, rating="High")
BELOW = record("2a2a2a2a-0000-4000-8000-000000000003", "Belowplugin < 3.0.0 - Open redirect", [software("plugin", "belowplugin", "Belowplugin", [("*", "3.0.0", True, False)], ["3.0.0"])], cve=None)
VEE = record("2a2a2a2a-0000-4000-8000-000000000004", "Veeplugin v1.00 - v2.2.0 - CSRF", [software("plugin", "veeplugin", "Veeplugin", [("v1.00", "v2.2.0", True, True), ("v.3.0", "v10.2.2", True, True)], ["v10.2.3"])])
THEME = record("4d1fb73d-dd3b-4e35-aeae-4dcdcd66787b", "Astra <= 4.13.0 - Authenticated (Custom+) Stored CSS Injection", [software("theme", "astra", "Astra", [("*", "4.13.0", True, True)], ["4.14.0"])], cve="CVE-2026-136214")
NOFIX = record("2a2a2a2a-0000-4000-8000-000000000005", "Abandoned <= 1.0 - XSS", [software("plugin", "abandoned", "Abandoned", [("*", "1.0", True, True)], [])], cve=None)
ALL = [CORE, STAR, SIX, BELOW, VEE, THEME, NOFIX]


def rows_of(*records):
    out = []
    for r in records:
        for row in wd.normalize(r["id"], r):
            out.append(row)
    return out


def by(slug, kind="plugin"):
    return [r for r in rows_of(*ALL) if r["slug"] == slug and r["software_type"] == kind]


def comp(slug, version, kind="plugin", source="readme_txt"):
    return wp_detect.Component(kind, slug, slug.title(), version, source)


# ---- parsing ----------------------------------------------------------------------------------------------------------------------------------

def test_a_core_plugin_and_theme_record_are_parsed_slug_ranges_patched_versions_cve_score_and_attribution():
    core = rows_of(CORE)
    assert len(core) == 1
    c = core[0]
    assert (c["software_type"], c["slug"], c["name"], c["cve_id"], c["cvss_score"], c["cvss_rating"]) == ("core", "wordpress", "WordPress", None, 9.1, "Critical")
    assert len(c["affected"]) == 25 and len(c["patched_versions"]) == 25                                  # the old caps (50 ranges, 10 patched versions) cut real records
    assert c["affected"][0] == {"from": "4.7.0", "from_inclusive": True, "to": "4.7.39", "to_inclusive": True} and c["patched_versions"][-1] == "7.1.5"
    assert set(c["attribution"]) == {"defiant"} and c["attribution"]["defiant"]["notice"] == "Copyright 2012-2026 Defiant Inc."      # no CVE, so no MITRE notice
    assert c["record_url"] == "https://www.wordfence.com/threat-intel/vulnerabilities/id/1976680b-c49a-4239-8dc7-d9d46530f385"
    p = by("starplugin")[0]
    assert (p["cve_id"], p["cvss_score"], p["affected"], p["patched_versions"]) == ("CVE-2026-1111", 6.5, [{"from": "*", "from_inclusive": True, "to": "5.2.3", "to_inclusive": True}], ["5.2.4"])
    assert set(p["attribution"]) == {"defiant", "mitre"} and p["attribution"]["mitre"]["license_url"] == "https://www.cve.org/Legal/TermsOfUse"
    t = by("astra", "theme")[0]
    assert (t["software_type"], t["cve_id"], t["patched_versions"], t["name"]) == ("theme", "CVE-2026-136214", ["4.14.0"], "Astra")


def test_the_whole_sample_feed_streams_through_in_any_chunking_and_every_record_comes_out():
    data = json.dumps({r["id"]: r for r in ALL}, indent=1).encode()
    for piece in (1, 13, 4096):
        out, pos = [], 0

        def read(size=-1):
            nonlocal pos
            chunk = data[pos:pos + piece]
            pos += len(chunk)
            return chunk
        rows = wd.parse_feed(read)
        assert len(rows) == 7 and sorted(r["slug"] for r in rows)[:2] == ["abandoned", "astra"]


# ---- the ranges the real data uses compare correctly ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("version, expected", [("0.1", True), ("5.2.2", True), ("5.2.3", True), ("5.2.4", False), ("5.3", False), ("5.2.3-beta", True), ("10.0", False)])
def test_a_star_to_5_2_3_range(version, expected):
    assert wpversion.in_range(version, by("starplugin")[0]["affected"]) is expected


@pytest.mark.parametrize("version, expected", [("5.9.9", False), ("6.0", True), ("6", True), ("6.0.0", True), ("6.0.1", True), ("6.0.2", True), ("6.0.3", False), ("6.1", False)])
def test_a_6_0_to_6_0_2_range(version, expected):
    assert wpversion.in_range(version, by("sixplugin")[0]["affected"]) is expected


@pytest.mark.parametrize("version, expected", [("2.9.9", True), ("3.0.0", False), ("3", False), ("3.0.0-rc1", True)])
def test_a_star_to_but_not_including_3_0_0_range(version, expected):
    assert wpversion.in_range(version, by("belowplugin")[0]["affected"]) is expected


@pytest.mark.parametrize("version, expected", [("0.9", False), ("1.0", True), ("1.00", True), ("2.2.0", True), ("2.2.1", False), ("2.9", False), ("3.0", True), ("10.2.2", True), ("10.2.3", False), ("9.9", True)])
def test_ranges_written_with_a_leading_v_compare_like_plain_versions(version, expected):
    assert wpversion.in_range(version, by("veeplugin")[0]["affected"]) is expected
    assert wpversion.compare("v10.2.2", "10.2.2") == 0 and wpversion.compare("v.1.1", "1.1") == 0 and wpversion.compare("v2.2.0", "v10.9.4") == -1


@pytest.mark.parametrize("a, b, expected", [("1.0-revision-3", "1.0", -1), ("1.0.0.decaf", "1.0.0", -1), ("1-2-3", "1.2.3", 0), ("2.0b", "2.0", -1), ("2.0a", "2.0b", -1), ("1.2.3.4.5", "1.2.3.4", 1)])
def test_the_odd_version_shapes_seen_in_the_real_data_compare_without_error(a, b, expected):
    assert wpversion.compare(a, b) == expected


# ---- matching against the real shapes ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("installed, fixed", [("4.7.0", "4.7.40"), ("6.4.2", "6.4.15"), ("6.4.14", "6.4.15"), ("6.9.0", "6.9.12"), ("7.1.4", "7.1.5"), ("5.2.30", "5.2.31")])
def test_wordpress_core_gets_the_fix_of_its_own_branch_not_a_made_up_no_fix(installed, fixed):
    a = wp_match.assess(comp("wordpress", installed, "core", "generator"), rows_of(CORE))
    assert a.status == "affected" and a.confident and a.fixed_in == fixed and not a.unpatched
    f = wp_match.build_finding(a, "example.com", 443, set())
    assert f.title == f"WordPress core {installed} has 1 known vulnerability – update to version {fixed} or later" and f.severity == "critical"      # CVSS 9.1


def test_core_versions_outside_every_branch_range_are_not_affected():
    assert wp_match.assess(comp("wordpress", "7.1.5", "core", "generator"), rows_of(CORE)).status == "not_affected"
    assert wp_match.assess(comp("wordpress", "4.6.5", "core", "generator"), rows_of(CORE)).status == "not_affected"      # below this record's first branch


def test_a_record_with_no_patch_says_no_fix_exists_and_one_with_an_exclusive_bound_is_fixed_by_that_version():
    a = wp_match.assess(comp("abandoned", "1.0"), by("abandoned"))
    assert a.unpatched and "no fixed version has been published yet" in wp_match.build_finding(a, "example.com", 443, set()).title
    assert wp_match.assess(comp("belowplugin", "2.9"), by("belowplugin")).fixed_in == "3.0.0"
    assert wp_match.assess(comp("veeplugin", "10.2.2"), by("veeplugin")).fixed_in == "v10.2.3"


# ---- caps: nothing real is cut, nothing is cut silently ---------------------------------------------------------------------------------------

def test_many_ranges_and_many_patched_versions_are_kept_in_full():
    ranges = [(f"{n}.0", f"{n}.9", True, True) for n in range(1, 121)]
    patched = [f"{n}.10" for n in range(1, 61)]
    row = wd.normalize(None, record("3b3b3b3b-0000-4000-8000-000000000001", "Big", [software("plugin", "big", "Big", ranges, patched)]))[0]
    assert len(row["affected"]) == 120 and len(row["patched_versions"]) == 60


def test_a_record_with_more_ranges_than_the_cap_gets_an_unreadable_last_range_so_an_unlisted_version_is_not_clear_never_not_affected(monkeypatch):
    monkeypatch.setattr(wd, "MAX_RANGES", 5)
    ranges = [(f"{n}.0", f"{n}.9", True, True) for n in range(1, 9)]
    row = wd.normalize(None, record("3b3b3b3b-0000-4000-8000-000000000002", "Huge", [software("plugin", "huge", "Huge", ranges, ["9.9"])]))[0]
    assert len(row["affected"]) == 6 and row["affected"][-1]["to"] == "?"
    assert wpversion.in_range("3.5", row["affected"]) is True and wpversion.in_range("7.5", row["affected"]) is None      # a range that was cut: undecided
    a = wp_match.assess(comp("huge", "7.5"), [row])
    assert a.status == "affected" and not a.confident and a.labels == [wp_match.LABEL_RANGE]


def test_rows_loaded_by_the_old_parser_are_never_read_as_no_fix_or_not_affected():
    base = {**by("starplugin")[0], "affected": [{"from": "*", "from_inclusive": True, "to": "99.0", "to_inclusive": True}]}
    cut = {**base, "patched_versions": [f"1.{n}" for n in range(10)]}            # exactly the old cap, and none of them above the installed 9.9: the list may have been cut
    a = wp_match.assess(comp("starplugin", "9.9"), [cut])
    assert a.fix_incomplete and not a.unpatched and a.fixed_in is None
    f = wp_match.build_finding(a, "example.com", 443, set())
    assert "update to the latest version" in f.title and "no fixed version" not in f.title and f.you_should_have == "The latest version of Starplugin"
    assert wp_match.assess(comp("starplugin", "0.5"), [cut]).fixed_in == "1.0"      # a fix above the installed version is still used
    short = {**base, "patched_versions": ["1.0", "1.1"]}
    assert wp_match.assess(comp("starplugin", "9.9"), [short]).unpatched is True        # a short list with nothing above is a real "no fix"
    fifty = {**base, "affected": [{"from": f"{n}.0", "from_inclusive": True, "to": f"{n}.5", "to_inclusive": True} for n in range(1, 51)]}
    c = wp_match.assess(comp("starplugin", "99.0"), [fifty])
    assert c.status == "affected" and c.labels == [wp_match.LABEL_RANGE]                # exactly the old range cap: a missing range is "possible", never "not affected"


# ---- the download: validators, completeness -----------------------------------------------------------------------------------------------------

class CountingStream(io.BytesIO):
    def __init__(self, data, status=200, headers=None):
        super().__init__(data)
        self.status, self.headers, self.bytes_read = status, headers or {}, 0

    def read(self, size=-1):
        chunk = super().read(size)
        self.bytes_read += len(chunk)
        return chunk


def feed_bytes(*records):
    return json.dumps({r["id"]: r for r in records}, indent=1).encode()


def opener_for(stream):
    return lambda source, path, *, headers=None, max_bytes=0, max_seconds=0: stream


@pytest.fixture(autouse=True)
def with_key(monkeypatch):
    from pydantic import SecretStr
    monkeypatch.setattr(settings, "wordfence_api_key", SecretStr("wf-test-key-never-in-output"))


def test_the_etag_of_an_empty_body_is_never_kept_or_sent_and_a_full_download_is_made_at_least_every_three_days():
    now = utc_now()
    data = feed_bytes(*ALL)
    with SessionLocal() as db:
        sent = []

        def spy(source, path, *, headers=None, max_bytes=0, max_seconds=0):
            sent.append(dict(headers or {}))
            return CountingStream(data, headers={"etag": f'"{wd.EMPTY_SHA1}"', "last-modified": "Wed, 02 Dec 2026 11:40:00 GMT", "content-length": str(len(data))})
        assert wd.refresh(db, now, opener=spy)["ok"] is True
        state = db.get(WpFeedState, "wordfence")
        assert state.etag is None and state.last_modified and state.loaded_at is not None and state.parser_version == wd.PARSER_VERSION
        wd.refresh(db, now + timedelta(days=1, minutes=1), opener=spy)
        assert "If-None-Match" not in sent[1] and sent[1]["If-Modified-Since"] == "Wed, 02 Dec 2026 11:40:00 GMT"      # the empty-body ETag is never sent back
        wd.refresh(db, now + timedelta(days=5), opener=spy)
        assert "If-Modified-Since" not in sent[2] and "If-None-Match" not in sent[2]                                  # a full download at least every 3 days
        good = CountingStream(data, headers={"etag": '"abc123"', "last-modified": "Thu, 03 Dec 2026 11:40:00 GMT"})
        wd.refresh(db, now + timedelta(days=10), opener=opener_for(good))
        seen = []
        wd.refresh(db, now + timedelta(days=11, minutes=1), opener=lambda *a, headers=None, **k: seen.append(dict(headers)) or CountingStream(b"", status=304))
        assert seen[0]["If-None-Match"] == '"abc123"'                                                                  # a real ETag is used while the full download is recent


def test_the_log_records_the_bytes_the_whole_duration_and_the_records_not_only_the_wait_for_the_headers():
    data = feed_bytes(*ALL)
    with SessionLocal() as db:
        result = wd.refresh(db, opener=opener_for(CountingStream(data, headers={"content-length": str(len(data))})))
        assert result["ok"] is True and result["bytes"] == len(data) and result["seconds"] >= 0
        row = db.scalars(select(WpFeedLog).order_by(WpFeedLog.id.desc())).first()
        assert row.outcome == "ok" and row.bytes_read == len(data) and row.records == 7 and row.total_seconds is not None and row.total_seconds >= row.seconds


def test_a_body_shorter_or_longer_than_announced_is_never_loaded_and_trailing_white_space_is_fine():
    data = feed_bytes(*ALL)
    with SessionLocal() as db:
        wd.refresh(db, opener=opener_for(CountingStream(data + b"\n\n", headers={"content-length": str(len(data) + 2)})))      # trailing white space after the closing bracket: complete
        assert db.scalar(select(__import__("sqlalchemy").func.count()).select_from(WpVulnerability)) == 7
        for announced in (len(data) + 500, len(data) - 5):
            result = wd.refresh(db, utc_now() + timedelta(days=2 + announced % 7), opener=opener_for(CountingStream(data, headers={"content-length": str(announced)})))
            assert result == {"ok": False, "reason": "truncated"} or result["reason"] == "truncated"
        assert db.scalar(select(__import__("sqlalchemy").func.count()).select_from(WpVulnerability)) == 7      # the data is exactly as it was
        cut = data[:len(data) // 2]
        assert wd.refresh(db, utc_now() + timedelta(days=20), opener=opener_for(CountingStream(cut)))["reason"] == "malformed"      # no length announced: the missing closing bracket tells


def test_the_real_format_sample_loads_through_the_download_and_the_core_record_matches_a_real_site():
    data = feed_bytes(*ALL)
    with SessionLocal() as db:
        wd.refresh(db, opener=opener_for(CountingStream(data)))
        rows = [wd.row_dict(r) for r in wd.lookup(db, "core", "wordpress")]
    a = wp_match.assess(comp("wordpress", "6.4.2", "core", "generator"), rows)
    assert a.fixed_in == "6.4.15" and a.confident


def test_status_facts_tell_a_version_2_load_from_an_old_one_and_say_when_the_next_download_is_due():
    from datetime import timezone
    data = feed_bytes(*ALL)
    now = utc_now()
    with SessionLocal() as db:
        wd._state(db)
        old = db.get(WpFeedState, "wordfence")
        old.parser_version, old.last_attempt_at = 1, now - timedelta(hours=3)
        db.commit()
        before = wd.data_facts(db)
        assert before["parser_version"] == 1 and before["expected_parser_version"] == 2 and before["loaded_at"] is None and before["longest_patched_list_stored"] == 0
        assert before["next_download_due_at"] == (now - timedelta(hours=3) + timedelta(hours=24)).isoformat()
        wd.refresh(db, now, opener=opener_for(CountingStream(data, headers={"content-length": str(len(data))})))
        after = wd.data_facts(db)
        assert after["parser_version"] == 2 and after["loaded_at"] == now.astimezone(timezone.utc).isoformat() and after["longest_patched_list_stored"] == 25 and after["longest_range_list_stored"] == 25
        assert after["next_download_due_at"] == (now + timedelta(hours=24)).isoformat()


def test_the_status_command_shows_the_data_facts_and_the_download_numbers(capsys):
    from app.cli import wordfence_refresh as cli
    data = feed_bytes(*ALL)
    with SessionLocal() as db:
        wd.refresh(db, opener=opener_for(CountingStream(data, headers={"content-length": str(len(data))})))
    assert cli.main(["--status"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["data"]["parser_version"] == 2 and status["data"]["longest_patched_list_stored"] == 25 and status["wordfence"]["records"] == 7
    last = status["recent_requests"][0]
    assert last["bytes"] == len(data) and last["total_seconds"] is not None and last["records"] == 7 and last["outcome"] == "ok" and last["seconds_to_headers"] is not None
