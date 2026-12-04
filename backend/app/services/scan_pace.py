"""Per-step timing, and the slow-site rule.

Timing: for every step, when it started (seconds after the scan started), how long it ran and how it ended.

Slow site (owner-approved): measured on the answers to the exposed-files step (our own deliberate pauses are not counted; a request that got
no answer counts as slow). Slow when the median is above 0.8 s (under 5 requests a second at 4 at a time), when there are fewer than 10
samples, or when the site rate-limited us: when unsure, go gently. On a slow site ZAP starts only after Nuclei has ended.
"""
import statistics
import time
from contextlib import contextmanager

SLOW_MEDIAN_SECONDS = 0.8
MIN_SAMPLES = 10
NO_ANSWER_SECONDS = 3.0


def sampled(fetch, samples: list, clock=time.monotonic):
    """`fetch`, noting how long each answer took."""
    async def timed(path: str):
        started = clock()
        response = await fetch(path)
        took = clock() - started
        samples.append(took if response is not None else max(took, NO_ANSWER_SECONDS))
        return response
    return timed


def judge(samples: list, pushbacks: int) -> dict:
    median = round(statistics.median(samples), 3) if samples else None
    reason = ("rate_limited" if pushbacks else "few_samples" if len(samples) < MIN_SAMPLES
              else "slow_answers" if median > SLOW_MEDIAN_SECONDS else None)
    return {"slow": reason is not None, "reason": reason, "median_seconds": median, "samples": len(samples),
            "engines": "one_after_the_other" if reason else "together"}


@contextmanager
def timed(timings: dict, name: str, began: float, clock=time.monotonic):
    started = clock()
    try:
        yield
    finally:
        timings[name] = {"start": round(started - began, 1), "seconds": round(clock() - started, 1)}


def report(timings: dict, steps: dict) -> list[dict]:
    """In the order the steps started; a step that never ran has no start."""
    rows = [{"step": name, **(timings.get(name) or {"start": None, "seconds": 0.0}), "outcome": (steps.get(name) or {}).get("state", "stopped")}
            for name in {**steps, **timings}]
    return sorted(rows, key=lambda row: (row["start"] is None, row["start"] or 0))
