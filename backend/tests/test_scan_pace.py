"""Per-step timing and the slow-site rule: ZAP waits for Nuclei only on a slow site."""
import asyncio

import pytest

from app.services import engines, scan_pace
from app.services.engine_zap_baseline import ZapBaselineEngine
from app.services.finding import Finding
from app.services.scan_guard import ScanStopped
from test_parallel_engines import Timed, client, fakes, scan  # noqa: F401


@pytest.mark.parametrize("samples, pushbacks, reason", [
    ([0.2] * 22, 0, None), ([0.8] * 22, 0, None), ([0.81] * 22, 0, "slow_answers"),
    ([0.1] * 9, 0, "few_samples"), ([], 0, "few_samples"), ([0.1] * 22, 1, "rate_limited"),
])
def test_the_slow_site_rule(samples, pushbacks, reason):
    found = scan_pace.judge(samples, pushbacks)
    assert (found["slow"], found["reason"]) == (reason is not None, reason)
    assert found["engines"] == ("one_after_the_other" if reason else "together")


def test_a_request_without_an_answer_counts_as_slow():
    samples: list = []

    async def silent(path):
        return None
    asyncio.run(scan_pace.sampled(silent, samples)("/x"))
    assert samples[0] >= scan_pace.NO_ANSWER_SECONDS > scan_pace.SLOW_MEDIAN_SECONDS


def test_zap_is_the_engine_that_waits_for_nuclei():
    assert ZapBaselineEngine.waits_when_slow == "nuclei" and ZapBaselineEngine.parallel


def pair(fakes, **first):
    waiting = Timed("fake-waits", 0.5, "test:waits", parallel=True)
    waiting.waits_when_slow = "fake-first"
    fakes(waiting)      # registered first on purpose: the order of registration must not matter
    return fakes(Timed("fake-first", 1.0, "test:first", parallel=True, **first)), waiting


def slow(monkeypatch, value):
    real = scan_pace.judge
    monkeypatch.setattr(scan_pace, "judge", lambda samples, pushbacks: real([2.0 if value else 0.1] * 22, 0))


@pytest.mark.parametrize("fail", [False, True])
def test_on_a_slow_site_the_second_engine_starts_after_the_first_ended_however_it_ended(client, monkeypatch, fakes, fail):
    slow(monkeypatch, True)
    first, waiting = pair(fakes, fail=fail)
    status, body, _, _, _ = scan(client, monkeypatch)
    assert status == "completed" or fail
    assert waiting.window[0] >= first.window[1] - 0.05
    result = body["scan"]["result"]
    assert result["pace"]["engines"] == "one_after_the_other" and result["steps"]["fake-waits"]["state"] == "ok"
    times = {t["step"]: t for t in result["timings"]}
    assert times["fake-waits"]["start"] >= times["fake-first"]["start"] + times["fake-first"]["seconds"] - 0.2
    assert times["fake-waits"]["seconds"] < 1.0      # the waiting is not counted as its running time


def test_on_a_fast_site_they_run_together_and_every_step_has_a_time(client, monkeypatch, fakes):
    slow(monkeypatch, False)
    first, waiting = pair(fakes)
    status, body, _, _, _ = scan(client, monkeypatch)
    assert status == "completed" and waiting.window[0] < first.window[1]
    result = body["scan"]["result"]
    rows = {t["step"]: t for t in result["timings"]}
    assert set(result["steps"]) | {"prepare"} == set(rows)
    assert all(rows[name]["outcome"] == step["state"] for name, step in result["steps"].items())
    ran = {name for name, step in result["steps"].items() if step["state"] == "ok"}
    assert all(rows[name]["start"] is not None for name in ran)


def test_a_stop_while_the_second_engine_waits_records_it_as_stopped(client, monkeypatch, fakes):
    slow(monkeypatch, True)
    first, waiting = pair(fakes, stop=True)
    status, body, _, _, _ = scan(client, monkeypatch)
    assert status == "incomplete"
    steps = body["scan"]["result"]["steps"]
    assert steps["fake-first"]["state"] == "stopped" and waiting.window is None and steps["fake-waits"]["state"] == "stopped"
