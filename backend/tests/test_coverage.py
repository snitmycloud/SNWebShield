"""The "What we checked" box: nothing is listed as checked unless it was; every compatibility recording gives a box that agrees with its steps."""
import json
from pathlib import Path

import pytest

from app.services import coverage
from test_compat_recordings import RECORDINGS, client, run_recording  # noqa: F401  (client is a fixture)

GROUPS = (coverage.CHECKED, coverage.NOT_CHECKED, coverage.NOT_APPLICABLE)


def keys(box, group):
    return [row["key"] for row in box[group]]


def full(**changes):
    steps = {"ports": {"state": "ok", "scanned": 1000, "open": 2}, "versions": {"state": "ok", "probed": 2, "unanswered": []},
             "page": {"state": "ok", "host": "example.com", "redirects": [], "login_page": False}, "technologies": {"state": "ok", "found": 3},
             "exposed": {"state": "ok", "checked": 21, "not_seen": []}, "configuration": {"state": "ok"}, "dns": {"state": "ok"}, "subdomains": {"state": "ok", "found": 2},
             "vulnerabilities": {"state": "ok", "checked": 2, "items": 2, "failed": []}, "lifecycle": {"state": "ok"}, "wordpress": {"state": "not_applicable", "reason": "not_wordpress"},
             "nuclei": {"state": "skipped", "reason": "disabled"}}
    steps.update(changes)
    return {"steps": steps}


def test_a_clean_run_lists_every_check_once_with_what_it_did():
    box = coverage.build(full())
    assert keys(box, "checked") == ["ports", "versions", "page", "technologies", "exposed", "configuration", "dns", "subdomains", "vulnerabilities", "lifecycle"]
    assert keys(box, "not_applicable") == ["wordpress"] and keys(box, "not_checked") == ["nuclei"]
    assert "switched off" in box["not_checked"][0]["detail"] and "1000 ports tried, 2 open" in box["checked"][0]["detail"] and "never log in" in box["note"]


@pytest.mark.parametrize("step", [k for k in coverage.ORDER])
@pytest.mark.parametrize("state", ["could_not_check", "stopped", "skipped"])
def test_a_step_that_did_not_finish_is_never_listed_as_checked(step, state):
    box = coverage.build(full(**{step: {"state": state, "reason": "timed_out"}}), status="incomplete")
    assert step in keys(box, "not_checked")
    if step != "vulnerabilities":      # (a partly finished look-up also says what it did look up)
        assert step not in keys(box, "checked")


def test_a_page_we_did_not_see_leaves_headers_and_cookies_unchecked_even_though_their_step_finished():
    box = coverage.build(full(page={"state": "could_not_check", "reason": "maintenance_page"}, technologies={"state": "ok", "found": 0}), status="incomplete")
    unchecked = {row["label"]: row["detail"] for row in box["not_checked"]}
    assert "Security headers, cookies and cross-site access" in unchecked and "temporarily-unavailable" in unchecked["Security headers, cookies and cross-site access"]
    assert "Technologies the site uses" in unchecked
    assert [r["label"] for r in box["checked"] if r["key"] == "configuration"] == ["HTTPS, certificates and risky open ports"]


def test_partial_results_are_split_refused_paths_silent_ports_login_pages_and_untestable_protocols():
    box = coverage.build(full(exposed={"state": "ok", "checked": 19, "not_seen": ["/.env", "/.git/HEAD"]}, versions={"state": "ok", "probed": 3, "unanswered": [8080]},
                              page={"state": "ok", "host": "www.example.com", "redirects": ["https://www.example.com/login"], "login_page": True},
                              configuration={"state": "ok", "not_available": ["TLS 1.0"]}, vulnerabilities={"state": "ok", "checked": 0, "failed": []}))
    unchecked = " | ".join(f"{r['label']}: {r['detail']}" for r in box["not_checked"])
    for words in ("/.env, /.git/HEAD", "8080", "pages behind the login were not checked", "TLS 1.0", "no software showed a version"):
        assert words in unchecked, words
    assert "after 1 redirect" in str(box["checked"]) and "2 open services answered" in str(box["checked"])


def test_a_blocked_site_says_blocked_and_a_scan_that_ended_early_says_what_never_ran():
    blocked = coverage.build({"steps": {"ports": {"state": "ok", "scanned": 5, "open": 1}, "page": {"state": "could_not_check", "reason": "blocked_by_firewall"}}}, status="incomplete")
    assert "blocked by the site's firewall" in str(blocked["not_checked"])
    assert {"exposed", "configuration", "dns", "vulnerabilities"} <= set(keys(blocked, "not_checked")) and keys(blocked, "checked") == ["ports"]
    nothing = coverage.build({}, status="incomplete")
    assert nothing["checked"] == [] and nothing["not_checked"][0]["label"] == "The whole website"


def test_older_scans_are_not_accused_of_skipping_checks_that_did_not_exist_and_rechecks_have_no_box():
    old = coverage.build({"steps": {"ports": {"state": "ok", "scanned": 5, "open": 1}, "configuration": {"state": "ok"}}})
    assert old["older_scan"] is True and [r["label"] for r in old["not_checked"]] == ["Whether your page was really seen"]      # never presented as fully checked
    assert coverage.build(full(), scan_type="recheck") is None and coverage.build({}, status="queued") is None


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: p.stem)
def test_every_compatibility_recording_gives_a_box_that_matches_its_result(path, client, monkeypatch):
    recording = json.loads(path.read_text(encoding="utf-8"))
    status, body, *_ = run_recording(client, monkeypatch, recording)
    box, steps = body["coverage"], body["scan"]["result"]["steps"]
    assert box and any(box[g] for g in GROUPS)
    for name, step in steps.items():
        if step["state"] in ("could_not_check", "stopped"):
            assert name in keys(box, "not_checked") and (name == "vulnerabilities" or name not in keys(box, "checked")), (name, step)
    if status == "incomplete":
        assert box["not_checked"], steps      # an incomplete scan always says what it could not check
    if steps["page"]["state"] == "could_not_check":
        assert not any(r["label"] == "HTTPS, certificates, security headers and cookies" for r in box["checked"])
