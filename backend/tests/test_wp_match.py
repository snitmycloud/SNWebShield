"""Matching WordPress components against Wordfence records, the findings built from them, and the engine (not applicable / could not check / findings / limits)."""
import asyncio
import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import delete

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.intel import IntelStatus, KevEntry
from app.models.wordpress import WpFeedState, WpVulnerability
from app.services import detect_exposed, engine_wordpress, scoring, wp_detect, wp_match, wpversion
from app.services.detect_runner import ScanContext, ScanState
from app.services.detect_versions import PortProbe, WebPage

ATTR = {"defiant": {"notice": "Copyright 2012-2026 Defiant Inc.", "license": "Defiant hereby grants you a perpetual license.", "license_url": "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/"},
        "mitre": {"notice": "Copyright 1999-2026 The MITRE Corporation", "license": "CVE Usage: MITRE hereby grants you a perpetual license.", "license_url": "https://www.cve.org/Legal/TermsOfUse"}}


def row(rid, title, to, patched, *, slug="elementor", kind="plugin", cve=None, score=6.4, rating="Medium", frm="*", informational=False, to_inclusive=True, frm_inclusive=True):
    return {"record_id": rid, "software_type": kind, "slug": slug, "name": slug.title(), "title": title, "cve_id": cve, "cvss_score": score, "cvss_rating": rating, "cvss_vector": None,
            "affected": [{"from": frm, "from_inclusive": frm_inclusive, "to": to, "to_inclusive": to_inclusive}], "patched_versions": patched, "remediation": None, "informational": informational,
            "description": None, "published": "2024-01-01", "updated": None, "record_url": f"https://www.wordfence.com/threat-intel/vulnerabilities/id/{rid}", "attribution": ATTR}


def comp(version="3.1.0", source="readme_txt", slug="elementor", kind="plugin", conflict=None, name="Elementor Website Builder"):
    return wp_detect.Component(kind, slug, name, version, source, conflict=conflict)


R1 = row("aaaaaaaa-0000-0000-0000-000000000001", "Elementor <= 3.1.0 - Stored XSS", "3.1.0", ["3.1.1"], cve="CVE-2021-24891", score=6.4)
R2 = row("aaaaaaaa-0000-0000-0000-000000000002", "Elementor <= 3.5.5 - Authenticated Privilege Escalation", "3.5.5", ["3.5.6"], cve="CVE-2022-1329", score=8.8, rating="High")
R3 = row("aaaaaaaa-0000-0000-0000-000000000003", "Elementor < 3.0.0 - Old problem", "3.0.0", ["3.0.0"], cve=None, score=5.0, to_inclusive=False)


# ---- version comparison -----------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("a, b, expected", [("1.0", "1.0.0", 0), ("1.0.1", "1.0", 1), ("1.0-beta", "1.0", -1), ("3.18.3", "3.9.0", 1), ("2.0.0-rc1", "2.0.0", -1), ("5.8.4", "5.8.10", -1),
                                           ("1.0.0-alpha", "1.0.0-beta", -1), ("1.2", "1.2.0.0", 0), ("1.0pl1", "1.0", 1)])
def test_versions_compare_the_way_wordpress_plugins_use_them(a, b, expected):
    assert wpversion.compare(a, b) == expected and wpversion.compare(b, a) == -expected


@pytest.mark.parametrize("bad", ["", "abc", "trunk", None, "x" * 80])
def test_a_text_without_a_number_is_not_a_version(bad):
    with pytest.raises(ValueError):
        wpversion.compare(bad, "1.0")
    assert wpversion.in_range(bad, [{"from": "*", "from_inclusive": True, "to": "9", "to_inclusive": True}]) is None


def test_ranges_include_and_exclude_their_bounds_and_an_unreadable_bound_is_undecided_not_false():
    inc = [{"from": "1.0", "from_inclusive": True, "to": "2.0", "to_inclusive": True}]
    exc = [{"from": "1.0", "from_inclusive": False, "to": "2.0", "to_inclusive": False}]
    assert [wpversion.in_range(v, inc) for v in ("0.9", "1.0", "1.5", "2.0", "2.1")] == [False, True, True, True, False]
    assert [wpversion.in_range(v, exc) for v in ("1.0", "1.5", "2.0")] == [False, True, False]
    assert wpversion.in_range("5", [{"from": "*", "from_inclusive": True, "to": "weird", "to_inclusive": True}]) is None
    assert wpversion.in_range("5", [{"from": "*", "from_inclusive": True, "to": "weird", "to_inclusive": True}, {"from": "*", "from_inclusive": True, "to": "9", "to_inclusive": True}]) is True


# ---- assessing one component ------------------------------------------------------------------------------------------------------------------

def test_an_affected_version_read_from_the_plugins_own_file_is_confirmed_and_the_fix_covers_all_records():
    a = wp_match.assess(comp("3.1.0"), [R1, R2, R3])
    assert a.status == "affected" and a.confident and a.labels == [] and a.fixed_in == "3.5.6" and not a.unpatched
    assert sorted(r["record_id"][-1] for r in a.records) == ["1", "2"]            # R3 (below 3.0.0) does not apply to 3.1.0


def test_a_version_outside_every_range_gives_nothing_and_a_plugin_without_records_gives_nothing():
    assert wp_match.assess(comp("3.6.0"), [R1, R2, R3]).status == "not_affected"
    assert wp_match.assess(comp("3.6.0"), []).status == "no_records"
    assert wp_match.build_finding(wp_match.assess(comp("3.6.0"), [R1, R2]), "example.com", 443, set()) is None
    assert wp_match.build_finding(wp_match.assess(comp("3.6.0"), []), "example.com", 443, set()) is None


def test_the_fix_is_the_nearest_patched_version_above_the_installed_one_and_no_fix_is_reported_as_such():
    multi = row("bbbbbbbb-0000-0000-0000-000000000001", "x", "3.4.0", ["2.9.5", "3.4.1", "3.5.0"], frm="3.0.0")
    assert wp_match.assess(comp("3.2.0"), [multi]).fixed_in == "3.4.1"
    nofix = row("bbbbbbbb-0000-0000-0000-000000000002", "abandoned", "9.9.9", [])
    a = wp_match.assess(comp("1.0.0"), [R1, nofix])
    assert a.unpatched is True and a.fixed_in is None
    f = wp_match.build_finding(a, "example.com", 443, set())
    assert "no fixed version has been published yet" in f.title and "Remove it, or replace it" in f.how_to_fix and f.first_fixed is None


def test_a_version_from_a_file_address_or_a_conflict_or_an_unscored_record_is_needs_checking_with_a_label():
    a = wp_match.assess(comp("3.1.0", source="asset_ver"), [R1])
    assert a.status == "affected" and not a.confident and a.labels == [wp_match.LABEL_ADDRESS]
    f = wp_match.build_finding(a, "example.com", 443, set())
    assert f.confidence == "possible" and f.group == "needs_checking" and not f.scored and f.details["setup"]["label"] == "Version taken from a file address"
    b = wp_match.assess(comp("3.1.0", conflict="the file addresses say 3.18.3"), [R1])
    assert not b.confident and b.labels == [wp_match.LABEL_CONFLICT] and "3.18.3" in wp_match.build_finding(b, "example.com", 443, set()).caveat
    unscored = row("cccccccc-0000-0000-0000-000000000001", "Some bug", "3.1.0", ["3.1.1"], score=None, rating=None)
    c = wp_match.assess(comp("3.1.0"), [unscored])
    assert not c.confident and c.labels == [wp_match.LABEL_UNSCORED]
    d = wp_match.assess(comp("3.1.0"), [{**R1, "affected": [{"from": "*", "from_inclusive": True, "to": "weird!", "to_inclusive": True}]}])
    assert d.status == "affected" and not d.confident and d.labels == [wp_match.LABEL_RANGE]       # a range we cannot read is never treated as "not affected"


def test_an_unknown_version_with_published_vulnerabilities_is_needs_checking_never_safe_and_never_confirmed():
    a = wp_match.assess(comp(None, source=None), [R1, R2])
    assert a.status == "unknown_version" and not a.confident
    f = wp_match.build_finding(a, "example.com", 443, set())
    assert f.confidence == "possible" and f.severity == "medium" and "could not read its version" in f.title and not f.scored
    assert f.details["setup"]["label"] == "Version unknown – includes up to High vulnerabilities" and "check the installed version" in f.how_to_fix      # R1 is 6.4, R2 is 8.8
    assert f.details["wp"]["worst_severity"] == "high" and "The worst published problem for some versions of this plugin is High." in f.caveat


def test_informational_records_are_never_matched_or_scored():
    note = row("dddddddd-0000-0000-0000-000000000001", "Just a note", "9.9.9", [], informational=True)
    a = wp_match.assess(comp("1.0.0"), [note])
    assert a.status == "no_records" and a.informational == 1


# ---- the finding ------------------------------------------------------------------------------------------------------------------------------

def test_the_confirmed_finding_names_the_fix_lists_the_records_with_links_and_carries_the_attribution():
    a = wp_match.assess(comp("3.1.0"), [R1, R2])
    f = wp_match.build_finding(a, "example.com", 443, set())
    assert f.confidence == "confirmed" and f.scored and f.severity == "high" and f.cvss_score == 8.8 and f.first_fixed == "3.5.6"
    assert f.title == "WordPress plugin Elementor Website Builder 3.1.0 has 2 known vulnerabilities – update to version 3.5.6 or later"
    assert f.you_have == "Elementor Website Builder 3.1.0" and f.you_should_have == "Elementor Website Builder 3.5.6 or later"
    assert f.how_to_fix.startswith("Update Elementor Website Builder to version 3.5.6 or later") and "run the scan again" in f.how_to_fix
    assert f.sources == ["wordfence"] and f.cve_id is None and f.check_id == "wp-plugin:elementor"
    wp = f.details["wp"]
    assert [r["record_url"] for r in wp["records"]] == [f"https://www.wordfence.com/threat-intel/vulnerabilities/id/{r['record_id']}" for r in (R1, R2)]
    assert wp["attribution"]["defiant"]["notice"].startswith("Copyright 2012-2026 Defiant") and wp["attribution"]["mitre"]["notice"].startswith("Copyright 1999-2026 The MITRE")
    assert wp["terms_url"].startswith("https://www.wordfence.com/") and "version read from its readme.txt" in f.evidence


def test_a_cisa_listed_cve_makes_the_finding_critical_and_a_critical_score_does_too():
    f = wp_match.build_finding(wp_match.assess(comp("3.1.0"), [R1]), "example.com", 443, {"CVE-2021-24891"})
    assert f.severity == "critical" and f.details["wp"]["records"][0]["kev"] is True
    crit = row("eeeeeeee-0000-0000-0000-000000000001", "RCE", "3.1.0", ["3.1.1"], score=9.8, rating="Critical")
    assert wp_match.build_finding(wp_match.assess(comp("3.1.0"), [crit]), "example.com", 443, set()).severity == "critical"
    low = row("eeeeeeee-0000-0000-0000-000000000002", "minor", "3.1.0", ["3.1.1"], score=3.1, rating="Low")
    assert wp_match.build_finding(wp_match.assess(comp("3.1.0"), [low]), "example.com", 443, set()).severity == "low"


def test_a_theme_and_core_get_their_own_wording_and_check_ids():
    t = row("ffffffff-0000-0000-0000-000000000001", "Astra <= 4.0 - XSS", "4.0.0", ["4.0.1"], slug="astra", kind="theme")
    f = wp_match.build_finding(wp_match.assess(comp("4.0.0", source="style_css", slug="astra", kind="theme", name="Astra"), [t]), "example.com", 443, set())
    assert f.check_id == "wp-theme:astra" and f.title.startswith("WordPress theme Astra 4.0.0 has 1 known vulnerability – update to version 4.0.1") and "Appearance > Themes" in f.how_to_fix
    c = row("ffffffff-0000-0000-0000-000000000002", "WordPress < 6.4.3 - Bug", "6.4.3", ["6.4.3"], slug="wordpress", kind="core", to_inclusive=False)
    g = wp_match.build_finding(wp_match.assess(comp("6.4.2", source="generator", slug="wordpress", kind="core", name="WordPress"), [c]), "example.com", 443, set())
    assert g.check_id == "wp-core:wordpress" and g.title.startswith("WordPress core 6.4.2 has 1 known vulnerability") and "Dashboard > Updates" in g.how_to_fix


def test_the_inventory_line_lists_what_was_found_and_how_each_part_was_checked_and_is_info_never_scored():
    site = wp_detect.SiteScan(is_wordpress=True, core=comp("6.4.2", source="generator", slug="wordpress", kind="core", name="WordPress"), requests=9, failed=1)
    site.plugins["elementor"] = comp("3.1.0")
    assessments = [wp_match.Assessment(site.core, "no_records"), wp_match.assess(site.plugins["elementor"], [R1])]
    f = wp_match.inventory_finding(site, assessments, "example.com", 443)
    assert f.severity == "info" and not f.scored and f.title == "WordPress found: version 6.4.2, 1 plugin, 0 themes" and "9 public files" in f.evidence and "1 did not answer" in f.evidence
    assert [i["status"] for i in f.details["wp_inventory"]["items"]] == ["no_records", "affected"]


# ---- the engine -------------------------------------------------------------------------------------------------------------------------------

HOME = ("<html><head><meta name='generator' content='WordPress 6.4.2'>"
        "<link rel='stylesheet' href='https://example.com/wp-content/plugins/elementor/assets/css/frontend.min.css?ver=3.1.0'></head><body>Hi</body></html>")
README = "=== Elementor Website Builder ===\nStable tag: 3.1.0\n"


class FakeFetch:
    def __init__(self, files):
        self.files, self.paths = files, []

    async def __call__(self, path):
        self.paths.append(path)
        outcome = self.files.get(path, (404, b""))
        if outcome is None:      # the request failed (no answer at all)
            return None
        status, body = outcome
        return SimpleNamespace(status=status, headers={}, body=body.encode() if isinstance(body, str) else body)


def seed(rows=(R1, R2), *, fresh=True, kev=()):
    with SessionLocal() as db:
        db.execute(delete(WpVulnerability))
        for r in rows:
            db.add(WpVulnerability(**r))
        if fresh:
            db.merge(WpFeedState(source="wordfence", last_success_at=utc_now(), last_attempt_at=utc_now(), records=len(rows)))
        for cve in kev:
            db.add(KevEntry(cve_id=cve, name="x", vendor="Elementor", product="Elementor", date_added=None, due_date=None, ransomware=False, required_action=""))
        if kev:
            db.add(IntelStatus(source="kev", last_success_at=utc_now(), last_attempt_at=utc_now(), records=1))
        db.commit()


def run_engine(monkeypatch, body=HOME, files=None, *, probes=True):
    fetch = FakeFetch(files if files is not None else {"/wp-content/plugins/elementor/readme.txt": (200, README)})
    seen = []
    monkeypatch.setattr(detect_exposed, "make_fetcher", lambda ip, port, tls, domain, timeout: seen.append((ip, port, tls, domain)) or fetch)
    state = ScanState()
    state.probes = [PortProbe(port=443, service="https", web=WebPage(port=443, tls=True, status=200, headers={}, cookies=[], body=body))] if probes else []

    class Guard:
        def check(self):
            pass
    ctx = ScanContext(scan_id="s", domain="example.com", ip="203.0.113.7", sessions=SessionLocal)
    result = asyncio.run(engine_wordpress.WordPressEngine().run(ctx, state, Guard()))
    return result, fetch, seen


def test_the_engine_finds_the_affected_plugin_confirms_it_and_adds_the_inventory(monkeypatch):
    seed()
    result, fetch, seen = run_engine(monkeypatch)
    assert result.state == "ok" and seen == [("203.0.113.7", 443, True, "example.com")]       # only the scan's pinned IP, on the page's own port
    by_id = {f.check_id: f for f in result.findings}
    assert set(by_id) == {"wp-plugin:elementor", "wp-inventory"}
    f = by_id["wp-plugin:elementor"]
    assert f.confidence == "confirmed" and f.severity == "high" and "update to version 3.5.6 or later" in f.title
    assert result.detail["affected"] == 1 and result.detail["wordpress"]["plugins"] == 1 and result.detail["wordpress"]["core"]["version"] == "6.4.2"


def test_scanme_style_numbers_for_a_wordpress_site_one_scored_finding_per_plugin(monkeypatch):
    seed()
    result, *_ = run_engine(monkeypatch)
    other = [{"severity": "high", "confidence": "confirmed"}, {"severity": "low", "confidence": "confirmed"}]
    summary = scoring.summarize(other + [f.as_dict() for f in result.findings])
    assert summary["counts"]["high"] == 2 and summary["counts"]["low"] == 1 and summary["score"] == 100 - 20 - 1 and summary["confirmed"] == 3      # the inventory line is Info: not counted


def test_without_fresh_vulnerability_data_the_engine_says_could_not_check_and_still_lists_what_it_found(monkeypatch):
    seed(fresh=False)
    result, *_ = run_engine(monkeypatch)
    assert result.state == "could_not_check" and result.detail["reason"] == "wordpress_data_unavailable"
    assert [f.check_id for f in result.findings] == ["wp-inventory"]                      # never "no known problems"
    seed(fresh=True)
    with SessionLocal() as db:
        db.merge(WpFeedState(source="wordfence", last_success_at=utc_now() - timedelta(days=15), last_attempt_at=utc_now(), records=2))
        db.commit()
    assert run_engine(monkeypatch)[0].state == "could_not_check"


def test_a_site_that_is_not_wordpress_or_has_no_page_is_not_applicable_and_makes_no_request(monkeypatch):
    seed()
    result, fetch, seen = run_engine(monkeypatch, body="<html><body>Hello</body></html>")
    assert result.state == "not_applicable" and result.detail == {"reason": "not_wordpress"} and fetch.paths == [] and seen == []
    result, fetch, seen = run_engine(monkeypatch, probes=False)
    assert result.state == "not_applicable" and result.detail == {"reason": "no_web_page"} and seen == []


def test_a_cisa_listed_cve_in_a_plugin_makes_the_finding_critical_in_the_engine(monkeypatch):
    seed(kev=["CVE-2021-24891"])
    result, *_ = run_engine(monkeypatch)
    f = next(f for f in result.findings if f.check_id == "wp-plugin:elementor")
    assert f.severity == "critical" and any(r["kev"] for r in f.details["wp"]["records"])


def test_a_hidden_version_is_needs_checking_and_the_scan_limit_is_reported_not_hidden(monkeypatch):
    seed()
    result, *_ = run_engine(monkeypatch, files={})                          # no readme, and only one file address: version unknown
    f = next(f for f in result.findings if f.check_id == "wp-plugin:elementor")
    assert f.confidence == "possible" and "could not read its version" in f.title
    many = "<meta name='generator' content='WordPress 6.4.2'>" + "".join(f"<link href='/wp-content/plugins/p{i:03d}/a.css'>" for i in range(wp_detect.MAX_PLUGINS + 5))
    result, *_ = run_engine(monkeypatch, body=many, files={})
    assert result.state == "could_not_check" and result.detail["reason"] == "wordpress_limit_reached"


def test_a_failed_request_never_turns_into_no_vulnerabilities(monkeypatch):
    seed()
    result, fetch, _ = run_engine(monkeypatch, files={"/wp-content/plugins/elementor/readme.txt": None})
    inventory = next(f for f in result.findings if f.check_id == "wp-inventory")
    assert inventory.details["wp_inventory"]["failed"] == 1 and "1 did not answer" in inventory.evidence
    item = next(i for i in inventory.details["wp_inventory"]["items"] if i["slug"] == "elementor")
    assert item["status"] == "unknown_version"                     # the file could not be read: unknown, with a finding that says so
    assert any(f.check_id == "wp-plugin:elementor" and f.confidence == "possible" for f in result.findings)


# ---- severity: Critical if any record is on the CISA KEV list OR has CVSS 9.0 or higher ---------------------------------------------------------

def rec(n, score, rating=None, cve=None, slug="elementor"):
    return row(f"abcdefab-0000-0000-0000-{n:012d}", f"bug {n}", "3.1.0", ["3.1.1"], slug=slug, cve=cve, score=score, rating=rating)


@pytest.mark.parametrize("records, kev, expected", [
    ([rec(1, 9.0)], set(), "critical"),
    ([rec(1, 9.8, "Critical")], set(), "critical"),
    ([rec(1, 8.9, "High")], set(), "high"),
    ([rec(1, 7.0)], set(), "high"),
    ([rec(1, 6.9)], set(), "medium"),
    ([rec(1, 3.9)], set(), "low"),
    ([rec(1, 3.1, "Low", cve="CVE-2026-0001")], {"CVE-2026-0001"}, "critical"),                      # on the CISA list, whatever its score
    ([rec(1, 3.1), rec(2, 5.0), rec(3, 9.1)], set(), "critical"),                                       # ONE record at 9.0 or more is enough
    ([rec(1, 3.1), rec(2, 5.0, cve="CVE-2026-0002")], {"CVE-2026-0002"}, "critical"),
    ([rec(1, 8.9), rec(2, 8.9)], set(), "high"),                                                        # two highs do not add up to critical
    ([rec(1, None, "Critical")], set(), "critical"),                                                   # a rating without a score is read too
])
def test_the_finding_is_critical_if_any_record_is_on_the_cisa_list_or_has_cvss_9_or_more(records, kev, expected):
    a = wp_match.assess(comp("3.1.0"), records)
    f = wp_match.build_finding(a, "example.com", 443, kev)
    assert f.severity == expected


def test_the_critical_rule_holds_for_needs_checking_findings_too_and_a_critical_one_is_scored_25_when_confirmed():
    a = wp_match.assess(comp("3.1.0", source="asset_ver"), [rec(1, 9.8, "Critical")])
    f = wp_match.build_finding(a, "example.com", 443, set())
    assert f.severity == "critical" and f.confidence == "possible" and not f.scored          # a number from a file address: shown as Critical, not scored
    g = wp_match.build_finding(wp_match.assess(comp("3.1.0"), [rec(1, 9.8, "Critical")]), "example.com", 443, set())
    assert g.scored and scoring.summarize([g.as_dict()])["score"] == 75


def test_an_unknown_version_stays_medium_even_when_a_record_is_critical_because_we_cannot_say_it_applies():
    a = wp_match.assess(comp(None, source=None), [rec(1, 9.8, "Critical", cve="CVE-2026-0001")])
    f = wp_match.build_finding(a, "example.com", 443, {"CVE-2026-0001"})
    assert f.severity == "medium" and f.confidence == "possible" and not f.scored and f.details["wp"]["records"][0]["kev"] is True


# ---- a site without WordPress is never made incomplete by the WordPress step -------------------------------------------------------------------

def test_a_page_that_is_not_wordpress_is_not_applicable_with_no_feed_data_no_key_and_no_request(monkeypatch):
    from pydantic import SecretStr
    from app.core.config import settings
    monkeypatch.setattr(settings, "wordfence_api_key", SecretStr(""))
    seed(fresh=False)
    for body in ("<html><body>Hello <a href='/about'>About</a></body></html>", "<html><head><meta name='generator' content='Hugo 0.120'></head><body>x</body></html>",
                 "<html><body>We wrote about wp-content in a blog post, but this is plain text.</body></html>", "<html>" + "<script src='/static/app.js'></script>" * 500 + "</html>"):
        result, fetch, seen = run_engine(monkeypatch, body=body)
        assert result.state == "not_applicable" and fetch.paths == [] and seen == [] and result.findings == [], body[:40]


def test_not_applicable_never_counts_as_an_incomplete_step():
    state = ScanState()
    state.steps["wordpress"] = {"state": "not_applicable", "reason": "not_wordpress"}
    assert state.incomplete_steps() == [] and state.optional_notes() == []
    state.steps["wordpress"] = {"state": "could_not_check", "reason": "wordpress_data_unavailable"}
    assert state.incomplete_steps() == ["wordpress"]       # only a real WordPress site with no data is incomplete


def test_a_hostile_page_cannot_make_the_wordpress_check_slow():
    import time
    hostile = ["a=\"" + "x" * 299 + " " for _ in range(2000)]
    pages = ["".join(hostile) + "/wp-content/plugins/x/a.css", "\"" * 600_000, "'" + "/wp-content/" * 50_000, "<meta name='generator' content='x'>" + ("(" * 300 + "/wp-includes/") * 3000]
    started = time.process_time()
    for page in pages:
        wp_detect.parse_page(page, "example.com")
    assert time.process_time() - started < 5      # bounded work: the two markers are looked for, and at most 300 characters are read each way


@pytest.mark.parametrize("records, kev, worst", [
    ([rec(1, 9.8, "Critical")], set(), "Critical"),
    ([rec(1, 3.1), rec(2, 9.0)], set(), "Critical"),
    ([rec(1, 7.5), rec(2, 5.0)], set(), "High"),
    ([rec(1, 5.5), rec(2, 3.0)], set(), "Medium"),
    ([rec(1, 3.0)], set(), "Low"),
    ([rec(1, 3.1, cve="CVE-2026-0001")], {"CVE-2026-0001"}, "Critical"),      # a CISA-listed record makes the worst Critical
])
def test_an_unknown_version_finding_shows_the_worst_possible_severity_as_a_label_but_stays_medium_and_unscored(records, kev, worst):
    f = wp_match.build_finding(wp_match.assess(comp(None, source=None), records), "example.com", 443, kev)
    assert f.details["setup"]["label"] == f"Version unknown – includes up to {worst} vulnerabilities"
    assert f.details["wp"]["worst_severity"] == worst.lower()
    assert f.severity == "medium" and f.confidence == "possible" and not f.scored and f.group == "needs_checking"
    assert f"is {worst}." in f.caveat and f.details["setup"]["text"] == f.caveat
    assert ("actively exploited" in f.caveat) == bool(kev)


def test_a_known_version_finding_does_not_get_that_label():
    f = wp_match.build_finding(wp_match.assess(comp("3.1.0"), [rec(1, 9.8, "Critical")]), "example.com", 443, set())
    assert "Version unknown" not in json.dumps(f.details) and f.severity == "critical"
