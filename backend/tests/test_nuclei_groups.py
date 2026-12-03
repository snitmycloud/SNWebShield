"""Nuclei in three groups inside one time limit, and https only when http just redirects there."""
import asyncio
from types import SimpleNamespace

import pytest

from app.services import coverage, engine_nuclei as en, nuclei_runner as nr


def probe(port, tls, status=200, location=None):
    return SimpleNamespace(port=port, http={"over_tls": tls, "status": status, "headers": {"location": location} if location else {}})


@pytest.mark.parametrize("location, only_https", [
    ("https://example.com/", True), ("https://EXAMPLE.com:443/start", True), ("https://www.example.com/", False), ("https://other.net/", False),
    ("https://example.com:8443/", False), ("http://example.com/new", False), ("/relative", False), ("https://user@example.com/", False), ("https://example.com:bad/", False)])
def test_https_alone_only_when_http_redirects_to_https_on_the_same_host(location, only_https):
    targets = en.web_targets("example.com", [probe(80, False, 301, location), probe(443, True)])
    assert targets == (["https://example.com"] if only_https else ["http://example.com", "https://example.com"])


def test_http_is_still_scanned_when_there_is_no_https_or_it_serves_a_page():
    assert en.web_targets("example.com", [probe(80, False, 301, "https://example.com/")]) == ["http://example.com"]
    assert len(en.web_targets("example.com", [probe(80, False, 200), probe(443, True)])) == 2


INDEX = {"a": {"category": "misconfiguration"}, "b": {"category": "cves"}, "c": {"category": "exposures"}, "d": {"category": "exposed-panels"}, "e": {"category": "technologies"}}


def test_the_groups_run_in_order():
    assert [(g[0], g[3]) for g in en.group_templates(list(INDEX), INDEX)] == [("exposed", ["c", "d"]), ("cves", ["b"]), ("misconfiguration", ["a", "e"])]
    assert [g[0] for g in en.group_templates(["a"], INDEX)] == ["misconfiguration"]


def drive(monkeypatch, durations, total=180):
    now, budgets = [0.0], []

    async def fake(binary, templates, targets, proxy_url, guard=None, *, timeout_seconds=None):
        budgets.append(round(timeout_seconds, 1))
        took = durations[len(budgets) - 1]
        now[0] += min(took, timeout_seconds)
        return nr.RunResult(results=[{"n": len(budgets)}], exit_code=0, timed_out=took > timeout_seconds)
    monkeypatch.setattr(nr, "run", fake)
    results, rows, _ = asyncio.run(en.run_groups("bin", en.group_templates(list(INDEX), INDEX), [], "p", None, total, clock=lambda: now[0]))
    return budgets, [r["state"] for r in rows], results, now[0]


def test_each_group_has_a_budget_a_slow_one_does_not_take_the_next_ones_and_the_total_holds(monkeypatch):
    budgets, states, results, used = drive(monkeypatch, [999, 5, 999])
    assert budgets == [63.0, 36.0, 112.0] and states == ["timed_out", "finished", "timed_out"] and used <= 180 and len(results) == 3


def test_time_not_used_passes_to_the_later_groups(monkeypatch):
    budgets, states, _, _ = drive(monkeypatch, [3, 3, 3])
    assert budgets[1] > 36 and budgets[2] == 174.0 and states == ["finished"] * 3


def test_the_coverage_box_lists_finished_groups_and_the_rest_as_could_not_check():
    step = {"state": "could_not_check", "reason": "timed_out", "groups": [{"label": "exposed files and sensitive panels", "state": "finished"}, {"label": "misconfigurations", "state": "timed_out"}]}
    box = coverage.build({"steps": {"page": {"state": "ok", "host": "x"}, "nuclei": step}})
    assert "finished: exposed files" in next(x["detail"] for x in box["checked"] if x["key"] == "nuclei")
    assert next(x["detail"] for x in box["not_checked"] if x["key"] == "nuclei").startswith("could not check: misconfigurations")
