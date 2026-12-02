"""Gentle scanning: notice when a site's firewall or rate limiter pushes back, slow down, and stop instead of pretending.

One `Pacer` per scan watches every web response of the scan:
  * 429 (rate limited): wait (Retry-After, capped), space requests further apart, ask that one thing once more;
  * a challenge / "access denied" page (WAF): counts against us the same way;
  * after STRIKES_TO_STOP such answers in a row, or TOTAL_WAIT_CAP of waiting, it is `tripped`: no more requests are sent, and the steps report
    "could not check: blocked by the site's firewall".
A 403 / 429 / 401 / 503 is NEVER counted as a clean check (see `classify` and detect_exposed).
"""
import asyncio

from app.services import cdn

BLOCKED_REASON = "blocked_by_firewall"
STRIKES_TO_STOP = 3
MAX_SINGLE_WAIT = 30.0
TOTAL_WAIT_CAP = 90.0
SLOWEST_INTERVAL = 2.0

SLEEP = asyncio.sleep      # tests replace this so that no test really waits

OK, RATE_LIMITED, BLOCKED, REFUSED, AUTH, UNAVAILABLE = "ok", "rate_limited", "blocked", "refused", "login_required", "unavailable"
NOT_CLEAN = (RATE_LIMITED, BLOCKED, REFUSED, AUTH, UNAVAILABLE)


def _header(headers, name) -> str:
    value = (headers or {}).get(name)
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    return str(value or "")


def classify(status, headers=None, body="") -> str:
    """What one answer means for us. Anything but OK means we did not get to look."""
    if isinstance(body, bytes):
        body = body[:20000].decode("utf-8", "replace")
    if _header(headers, "cf-mitigated") or (status in (403, 429, 503) and cdn.CHALLENGE.search((body or "")[:20000])):
        return BLOCKED if status != 429 else RATE_LIMITED
    return {429: RATE_LIMITED, 403: REFUSED, 401: AUTH, 503: UNAVAILABLE}.get(status, OK)


def retry_after(headers) -> float | None:
    try:
        seconds = float(_header(headers, "retry-after").strip())
    except ValueError:
        return None
    return max(0.0, seconds) if seconds == seconds else None


class Pacer:
    def __init__(self, *, sleep=None):
        self._sleep = sleep
        self.interval = 0.0        # extra space between requests; grows each time the site pushes back
        self.strikes = 0
        self.waited = 0.0
        self.pushbacks = 0         # how often the site pushed back at all (shown to the owner)

    @property
    def tripped(self) -> bool:
        return self.strikes >= STRIKES_TO_STOP or self.waited >= TOTAL_WAIT_CAP

    async def _pause(self, seconds: float) -> None:
        if seconds > 0:
            await (self._sleep or SLEEP)(seconds)

    async def before(self) -> None:
        await self._pause(self.interval)

    async def observe(self, status, headers=None, body="") -> str:
        """Classify one answer and, if the site pushed back, wait and slow down."""
        kind = classify(status, headers, body)
        if kind in (RATE_LIMITED, BLOCKED):
            self.strikes += 1
            self.pushbacks += 1
            self.interval = min(SLOWEST_INTERVAL, max(0.25, self.interval * 2))
            if not self.tripped:
                asked = retry_after(headers)
                wait = min(asked if asked is not None else 2.0 * self.strikes, MAX_SINGLE_WAIT, TOTAL_WAIT_CAP - self.waited)
                self.waited += wait
                await self._pause(wait)
        elif kind == OK:
            self.strikes = 0
        return kind

    def wrap(self, fetch):
        """A paced `fetch(path)`: slows down, retries a rate-limited request once, and sends nothing more once tripped (returns None)."""
        async def paced(path: str):
            if self.tripped:
                return None
            await self.before()
            response = await fetch(path)
            if response is None:
                return None
            kind = await self.observe(response.status, response.headers, response.body)
            if kind in (RATE_LIMITED, BLOCKED) and not self.tripped:
                await self.before()
                again = await fetch(path)
                if again is not None:
                    await self.observe(again.status, again.headers, again.body)
                    return again
            return response
        return paced
