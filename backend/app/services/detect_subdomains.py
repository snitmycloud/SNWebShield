"""Subdomain LIST from public certificate-transparency logs (crt.sh). List only: nothing listed here is ever scanned.

A failed lookup is tried once more. If that fails too, the last good answer for the domain (at most `subdomain_cache_days` old) is shown WITH ITS DATE.

This sends the scanned domain NAME (nothing else) to crt.sh, as the product spec requires. It has a short timeout and
a size cap, so a slow or unavailable crt.sh gives "could not check" and never holds the scan up. The answer is
untrusted: only names that end with the scanned domain and look like host names are kept.
"""
import asyncio
import http.client
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from app.core.config import settings
from app.models.scan import VulnCache
from app.services import ip_policy
from app.services.netio import clean_text
from app.services.ownership import _PinnedHTTPS

MAX_BYTES = 2 * 1024 * 1024
MAX_NAMES = 500
HOST = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="crtsh")


def _fetch(domain: str) -> str:
    """Blocking GET of crt.sh's JSON for `%.domain`. Raises on any failure."""
    ip = ip_policy.resolve_public("crt.sh")[0]
    connection = _PinnedHTTPS("crt.sh", ip, settings.crtsh_timeout_seconds)
    try:
        connection.request("GET", f"/?q={quote('%.' + domain)}&output=json",
                           headers={"Host": "crt.sh", "User-Agent": f"{settings.brand_short}/1.0", "Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise http.client.HTTPException("status")
        return response.read(MAX_BYTES).decode("utf-8", "replace")
    finally:
        connection.close()


# The seam tests replace, so no test ever reaches crt.sh.
fetch = _fetch


def parse_names(text: str, domain: str) -> list[str]:
    try:
        rows = json.loads(text)
    except ValueError:
        raise ValueError("not json")
    names: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        for raw in str(row.get("name_value", "")).splitlines() if isinstance(row, dict) else []:
            raw = raw.strip()
            if len(raw) > 255 or any(ord(c) < 33 or ord(c) == 127 for c in raw):
                continue  # reject, never "clean" a hostile name into a different valid-looking one
            name = raw.lower().lstrip("*.")
            if (name == domain or name.endswith("." + domain)) and HOST.match(name):
                names.add(name)
            if len(names) >= MAX_NAMES:
                return sorted(names)
    return sorted(names)


CACHE_SOURCE = "crtsh"


async def _ask(base: str) -> list[str]:
    loop = asyncio.get_running_loop()
    text = await asyncio.wait_for(loop.run_in_executor(_executor, fetch, base), settings.crtsh_timeout_seconds + 1)
    return parse_names(text, base)


def _remember(sessions, base: str, names: list[str], now: datetime) -> None:
    with sessions() as db:
        row = db.query(VulnCache).filter_by(source=CACHE_SOURCE, key=base).one_or_none()
        if row is None:
            row = VulnCache(source=CACHE_SOURCE, key=base, error_count=0)
            db.add(row)
        row.payload, row.fetched_at, row.last_used_at, row.expires_at = names, now, now, now + timedelta(days=settings.subdomain_cache_days)
        db.commit()


def _recall(sessions, base: str, now: datetime):
    with sessions() as db:
        row = db.query(VulnCache).filter_by(source=CACHE_SOURCE, key=base).one_or_none()
        if row is None or row.fetched_at is None or not isinstance(row.payload, list):
            return None
        at = row.fetched_at if row.fetched_at.tzinfo else row.fetched_at.replace(tzinfo=timezone.utc)
        if now - at > timedelta(days=settings.subdomain_cache_days):
            return None
        return [str(n) for n in row.payload][:MAX_NAMES], at


async def list_subdomains(domain: str, sessions=None) -> dict:
    """{status: listed | could_not_check, names, reason, from_date (only for a saved answer), error}. Never raises for a slow or failing crt.sh."""
    from app.services.detect_dns import email_domain
    base = email_domain(domain)  # for www.example.com, ask about example.com
    failure = None
    for attempt in (1, 2):
        try:
            names = await _ask(base)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            failure = error
            if attempt == 1:
                await asyncio.sleep(settings.crtsh_retry_seconds)
            continue
        if sessions is not None:
            try:
                _remember(sessions, base, names, datetime.now(timezone.utc))
            except Exception:
                pass      # not being able to save it does not spoil this answer
        return {"status": "listed", "names": [n for n in names if n != domain], "domain": base}
    saved = None
    if sessions is not None:
        try:
            saved = _recall(sessions, base, datetime.now(timezone.utc))
        except Exception:
            saved = None
    if saved:
        return {"status": "listed", "names": [n for n in saved[0] if n != domain], "domain": base, "from_date": saved[1].date().isoformat(), "error": failure}
    return {"status": "could_not_check", "names": [], "domain": base, "error": failure,
            "reason": "crt.sh did not answer in time or is unavailable"}
