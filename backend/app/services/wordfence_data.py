"""WordPress plugin, theme and core vulnerabilities from Wordfence Intelligence v3 (free for commercial use with an API key and attribution).

* The whole public "production" feed (over 100 MB of JSON) is downloaded ONCE A DAY at most (a failed attempt is retried after 6 hours), only when it changed
  (ETag / Last-Modified), and STREAM-PARSED in memory: the JSON is never held as one document and never written to disk. Size, time and per-record limits apply,
  a broken or partial download changes nothing, and a feed that suddenly shrinks to a fraction is refused.
* HTTP 429 (and 503) are answered by STOPPING: one request per run, never a retry. The wait Wordfence asked for (Retry-After, seconds or a date; without it 1 hour,
  doubling to a day) is stored, and until then NO request is made, by the command line or by the monitor.
* Only ONE download at a time, across processes (a lease in the database that expires if its holder dies). Every request is written to `wp_feed_log`
  (time, who, process, outcome, Retry-After; never the key), so "how many requests, from where" can always be answered.
* NOTHING about any website is sent: the request is a plain download of the public feed. The API key goes only in the Authorization header to www.wordfence.com
  (a fixed host in `vuln_sources`), is never logged, never stored and never part of an error text.
* Attribution (licence): each record keeps its link, Defiant's copyright and licence and, where it applies, the MITRE copyright. The pages, the report and the PDF show them.
* FAIL SAFE: data never loaded, or older than 14 days, is "unavailable": a plugin is then "could not check", never "no known problems".
* Everything in the feed is untrusted data: every field is validated and clipped before it is stored.
"""
import codecs
import json
import os
import re
import secrets
import time
from datetime import datetime, timedelta
from urllib.parse import urlparse

from sqlalchemy import delete, func, insert, or_, select, update

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.wordpress import WpFeedLog, WpFeedState, WpVulnerability
from app.services import vuln_sources

SOURCE = "wordfence"
FEED_PATH = "/api/intelligence/v3/vulnerabilities/production"
MAX_DOWNLOAD_BYTES = 600 * 1024 * 1024
MAX_SECONDS = 30 * 60
MAX_RECORD_BYTES = 4 * 1024 * 1024           # one record; a real one is a few kilobytes
MAX_RANGES = 1000                             # real records: up to ~60 ranges (WordPress core: one per branch). The old cap of 50 cut real records
MAX_PATCHED = 500                             # real records: up to 25 patched versions (core). The old cap of 10 cut 187 real rows
PARSER_VERSION = 2
FULL_DOWNLOAD_DAYS = 3                        # validators (ETag / Last-Modified) are not trusted for longer than this: a full download at least every 3 days
EMPTY_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"      # Wordfence's server answered every download with the ETag of an EMPTY body: a validator that never changes
MAX_RECORDS = 400_000
STALE_DAYS = 14
RETRY_AFTER_FAILURE_HOURS = 6
RATE_LIMITED = ("http_429", "http_503")        # "slow down": ONE request is made, never a retry inside the same run
MIN_WAIT_SECONDS = 60                          # whatever Retry-After says, never less than this, plus a small margin
WAIT_MARGIN_SECONDS = 30
DEFAULT_BACKOFF_SECONDS = 3600                 # no Retry-After sent: 1 hour, then 2, 4, ... at most a day
MAX_BACKOFF_SECONDS = 86400
LOCK_SECONDS = MAX_SECONDS + 300               # the download lease; it expires if its holder dies
LOG_KEEP = 300
IMPLAUSIBLE_SHRINK = 0.5

RECORD_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+~-]{0,40}$")
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
RATINGS = ("None", "Low", "Medium", "High", "Critical")
TYPES = ("plugin", "theme", "core")
LINK_HOSTS = ("wordfence.com", "mitre.org", "cve.org")
UNREADABLE = "?"                              # a bound that is not a version (see _ranges)
RECORD_URL = "https://www.wordfence.com/threat-intel/vulnerabilities/id/{}"
TERMS_URL = "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/"


# ---- streaming JSON -------------------------------------------------------------------------------------------------------------------------

def iter_feed(read, max_record_bytes: int = MAX_RECORD_BYTES):
    """Yield (key, value) for every entry of the feed's top-level JSON object (key = record id) or (None, value) for every element of a top-level array.
    `read(size) -> bytes` (b"" at the end). Only one record at a time is in memory; a record bigger than `max_record_bytes` is an error ("too_large"),
    malformed JSON is an error ("malformed"). Multi-byte characters cut by a chunk border are handled."""
    decoder = json.JSONDecoder()
    utf8 = codecs.getincrementaldecoder("utf-8")(errors="strict")
    state = {"buf": "", "eof": False}

    def fill():
        try:
            chunk = read(1 << 20)
            state["buf"] += utf8.decode(chunk, final=not chunk)
        except UnicodeDecodeError:
            raise vuln_sources.SourceError("malformed") from None
        if not chunk:
            state["eof"] = True

    def peek(pos):
        """The first non-space character at or after pos (and its position), reading more when needed; "" at the end."""
        while True:
            buf = state["buf"]
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos < len(buf):
                return buf[pos], pos
            if state["eof"]:
                return "", pos
            state["buf"], pos = buf[pos:], 0      # everything before pos is consumed
            fill()

    def value(pos):
        """Decode one JSON value starting at pos; read more until it is complete."""
        while True:
            try:
                return decoder.raw_decode(state["buf"], pos)
            except json.JSONDecodeError:
                if state["eof"]:
                    raise vuln_sources.SourceError("malformed") from None
                if len(state["buf"]) - pos > max_record_bytes:
                    raise vuln_sources.SourceError("too_large") from None
                fill()

    first, pos = peek(0)
    if first not in ("{", "["):
        raise vuln_sources.SourceError("malformed")
    keyed = first == "{"
    pos += 1
    count = 0
    while True:
        char, pos = peek(pos)
        if char == "":
            raise vuln_sources.SourceError("malformed")      # the closing bracket never came: a cut-off download
        if char in "}]":
            return
        key = None
        if keyed:
            key, pos = value(pos)
            if not isinstance(key, str):
                raise vuln_sources.SourceError("malformed")
            char, pos = peek(pos)
            if char != ":":
                raise vuln_sources.SourceError("malformed")
            _, pos = peek(pos + 1)
        item, pos = value(pos)
        count += 1
        if count > MAX_RECORDS:
            raise vuln_sources.SourceError("too_large")
        yield key, item
        state["buf"], pos = state["buf"][pos:], 0


# ---- one record -----------------------------------------------------------------------------------------------------------------------------

def _text(value, limit) -> str | None:
    return str(value).strip()[:limit] if isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value).strip() else None


def _link(value, allowed=LINK_HOSTS) -> str:
    """An https link on a host we expect, else "". Links come from the feed and are only ever shown as links, never followed by us."""
    try:
        parsed = urlparse(str(value or ""))
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not any(host == h or host.endswith("." + h) for h in allowed) or len(str(value)) > 300:
        return ""
    return str(value)


def _attribution(copyrights) -> dict:
    out = {}
    if isinstance(copyrights, dict):
        for who in ("defiant", "mitre"):
            entry = copyrights.get(who)
            if isinstance(entry, dict):
                out[who] = {"notice": _text(entry.get("notice"), 400) or "", "license": _text(entry.get("license"), 800) or "", "license_url": _link(entry.get("license_url"))}
    return out


def _version(value) -> str | None:
    text = str(value).strip() if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""
    return text if text == "*" or VERSION.match(text) else None


def _ranges(affected) -> list[dict]:
    out = []
    for item in (affected.values() if isinstance(affected, dict) else affected if isinstance(affected, list) else []):
        if not isinstance(item, dict):
            continue
        low, high = _version(item.get("from_version")), _version(item.get("to_version"))
        if low is None or high is None:
            continue      # a range we cannot read is never guessed at
        out.append({"from": low, "from_inclusive": bool(item.get("from_inclusive", True)), "to": high, "to_inclusive": bool(item.get("to_inclusive", True))})
    if len(out) > MAX_RANGES:      # never silently cut: the last range is one nobody can read, so a version outside the kept ranges is "not clear", never "not affected"
        out = out[:MAX_RANGES] + [{"from": "*", "from_inclusive": True, "to": UNREADABLE, "to_inclusive": True}]
    return out


def normalize(key, record) -> list[dict]:
    """Rows (one per affected plugin, theme or core entry) for one feed record. Untrusted data: anything unreadable gives no row, never a guess."""
    if not isinstance(record, dict):
        return []
    rid = str(record.get("id") or key or "")
    title = _text(record.get("title"), 300)
    if not RECORD_ID.match(rid) or not title:
        return []
    cvss = record.get("cvss") if isinstance(record.get("cvss"), dict) else {}
    score = cvss.get("score")
    score = float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10 else None
    rating = cvss.get("rating") if cvss.get("rating") in RATINGS else None
    cve = record.get("cve") if isinstance(record.get("cve"), str) and CVE.match(record.get("cve")) else None
    link = _link(record.get("link"), ("wordfence.com",)) or RECORD_URL.format(rid)
    base = {"record_id": rid, "title": title, "cve_id": cve, "cvss_score": score, "cvss_rating": rating, "cvss_vector": _text(cvss.get("vector"), 120),
            "informational": record.get("informational") is True, "description": _text(record.get("description"), 600), "published": _text(record.get("published"), 40),
            "updated": _text(record.get("updated"), 40), "record_url": link, "attribution": _attribution(record.get("copyrights"))}
    rows, seen = [], set()
    for software in record.get("software") if isinstance(record.get("software"), list) else []:
        if not isinstance(software, dict) or software.get("type") not in TYPES:
            continue
        slug = str(software.get("slug") or "").strip().lower()
        ranges = _ranges(software.get("affected_versions"))
        if not SLUG.match(slug) or not ranges or (software["type"], slug) in seen:
            continue
        seen.add((software["type"], slug))
        patched = [v for v in (_version(p) for p in (software.get("patched_versions") if isinstance(software.get("patched_versions"), list) else [])[:MAX_PATCHED]) if v and v != "*"]
        rows.append({**base, "software_type": software["type"], "slug": slug, "name": _text(software.get("name"), 200), "affected": ranges, "patched_versions": patched,
                     "remediation": _text(software.get("remediation"), 300)})
    return rows


def parse_feed(read) -> list[dict]:
    rows = []
    for key, record in iter_feed(read):
        rows += normalize(key, record)
    return rows


# ---- the download ---------------------------------------------------------------------------------------------------------------------------

def _state(db) -> WpFeedState:
    row = db.get(WpFeedState, SOURCE)
    if row is None:
        row = WpFeedState(source=SOURCE, records=0, consecutive_429=0)
        db.add(row)
        db.commit()
    return row


def local_clock(moment: datetime) -> str:
    """HH:MM on this computer's clock (with the date when it is not today), for messages to the person running the command."""
    local = as_utc(moment).astimezone()
    return local.strftime("%H:%M") if local.date() == datetime.now().astimezone().date() else local.strftime("%d %b %H:%M")


def active_wait(db, now: datetime | None = None) -> datetime | None:
    """The time before which no request may be made (Wordfence asked us to wait), or None."""
    now = now or utc_now()
    state = db.get(WpFeedState, SOURCE)
    if state is not None and state.retry_after_until is not None and as_utc(state.retry_after_until) > now:
        return as_utc(state.retry_after_until)
    return None


def _log(db, now, trigger: str, outcome: str, started: float, retry_after=None) -> int:
    """One row per request: who, when, what came back. Never the key or any header."""
    row = WpFeedLog(at=now, trigger=trigger[:12], pid=os.getpid(), outcome=outcome[:30], retry_after=int(retry_after) if retry_after is not None else None,
                    seconds=round(time.monotonic() - started, 2))      # seconds = until the response HEADERS arrived; total_seconds and bytes_read are filled when the download ends
    db.add(row)
    db.commit()
    log_id = row.id
    keep = db.scalars(select(WpFeedLog.id).order_by(WpFeedLog.id.desc()).offset(LOG_KEEP).limit(1)).first()
    if keep is not None:
        db.execute(delete(WpFeedLog).where(WpFeedLog.id <= keep))
        db.commit()
    return log_id


def _acquire(db, now: datetime, trigger: str) -> str | None:
    """The download lease. Atomic (one UPDATE): whoever changes the row owns it; a lease that ran out (its holder died) can be taken over."""
    _state(db)
    token = secrets.token_hex(16)
    result = db.execute(update(WpFeedState).where(WpFeedState.source == SOURCE, or_(WpFeedState.lock_until.is_(None), WpFeedState.lock_until < now))
                        .values(lock_token=token, lock_until=now + timedelta(seconds=LOCK_SECONDS), lock_holder=f"{trigger}:{os.getpid()}")
                        .execution_options(synchronize_session=False))      # the database decides (atomic), not Python's copy of the row
    db.commit()
    return token if result.rowcount == 1 else None


def _release(db, token: str) -> None:
    db.rollback()
    db.execute(update(WpFeedState).where(WpFeedState.source == SOURCE, WpFeedState.lock_token == token).values(lock_token=None, lock_until=None, lock_holder=None)
               .execution_options(synchronize_session=False))
    db.commit()


def trusted_etag(value) -> str | None:
    """The ETag to keep and send back, or None: the ETag of an empty body (Wordfence's server sends it with every download) would make every later conditional
    request look "unchanged" and freeze the data, so it is never kept."""
    text = str(value or "").strip()
    return None if not text or EMPTY_SHA1 in text.lower() else text[:200]


def conditional_headers(state, now) -> dict:
    """If-None-Match / If-Modified-Since for the next download, but only while the last FULL download is recent: at least every FULL_DOWNLOAD_DAYS days the whole
    feed is fetched again whatever the validators say, so a validator that is wrong can never freeze the data."""
    if state.loaded_at is None or now - as_utc(state.loaded_at) >= timedelta(days=FULL_DOWNLOAD_DAYS):
        return {}
    headers = {}
    if trusted_etag(state.etag):
        headers["If-None-Match"] = state.etag
    if state.last_modified:
        headers["If-Modified-Since"] = state.last_modified
    return headers


def _finish_log(db, log_id, stream, started, records=None) -> None:
    """The size and the whole duration of the download (the first `seconds` is only the wait for the response headers)."""
    if log_id is None:
        return
    try:
        db.rollback()
        db.execute(update(WpFeedLog).where(WpFeedLog.id == log_id).values(bytes_read=getattr(stream, "bytes_read", None), total_seconds=round(time.monotonic() - started, 2), records=records)
                   .execution_options(synchronize_session=False))
        db.commit()
    except Exception:
        db.rollback()


def _fail(db, now, reason: str, **extra) -> dict:
    db.rollback()
    state = _state(db)
    state.last_attempt_at, state.last_error = now, reason[:60]
    db.commit()
    return {"ok": False, "reason": reason, **extra}


def _rate_limited(db, now, error) -> dict:
    """Wordfence said "slow down". Stop, remember how long, and do not ask again before then."""
    db.rollback()
    state = _state(db)
    count = (state.consecutive_429 or 0) + 1
    asked = error.retry_after
    if asked is not None:
        wait = max(asked, MIN_WAIT_SECONDS) + WAIT_MARGIN_SECONDS
    else:
        wait = min(DEFAULT_BACKOFF_SECONDS * 2 ** (count - 1), MAX_BACKOFF_SECONDS)
    until = now + timedelta(seconds=wait)
    state.last_attempt_at, state.last_error = now, error.reason[:60]
    state.consecutive_429, state.retry_after_until = count, until
    state.last_retry_after = int(asked) if asked is not None else None
    db.commit()
    return {"ok": False, "reason": error.reason, "until": until, "retry_after_seconds": state.last_retry_after, "said_nothing": asked is None}


def refresh(db, now: datetime | None = None, opener=None, trigger: str = "cli") -> dict:
    """Download (only if changed) and load the feed, with ONE request. All or nothing: a failure leaves the old data exactly as it was.
    Nothing is requested when there is no key, while Wordfence's wait is active ("wait"), or while another process is downloading ("busy")."""
    now = now or utc_now()
    opener = opener or vuln_sources.open_stream
    key = settings.wordfence_api_key.get_secret_value()
    state = _state(db)
    if not key:
        state.last_error = "no_api_key"      # nothing is requested without a key
        db.commit()
        return {"ok": False, "reason": "no_api_key"}
    until = active_wait(db, now)
    if until is not None:
        return {"ok": False, "reason": "wait", "until": until, "retry_after_seconds": state.last_retry_after, "said_nothing": state.last_retry_after is None}
    token = _acquire(db, now, trigger)
    if token is None:
        return {"ok": False, "reason": "busy", "holder": _state(db).lock_holder}
    stream = None
    log_id, records, started = None, None, time.monotonic()
    try:
        state = _state(db)
        state.last_attempt_at = now
        headers = {"Authorization": f"Bearer {key}", "Accept": "application/json", **conditional_headers(state, now)}
        db.commit()
        started = time.monotonic()
        try:
            stream = opener(SOURCE, FEED_PATH, headers=headers, max_bytes=MAX_DOWNLOAD_BYTES, max_seconds=MAX_SECONDS)
        except vuln_sources.SourceError as error:
            log_id = _log(db, now, trigger, error.reason, started, error.retry_after)
            if error.reason in RATE_LIMITED:
                return _rate_limited(db, now, error)
            return _fail(db, now, error.reason)
        log_id = _log(db, now, trigger, "not_modified" if stream.status == 304 else "ok", started)
        try:
            if stream.status == 304:
                state = _state(db)
                state.last_success_at, state.last_error = now, None      # unchanged on Wordfence's side: what we have is current
                state.consecutive_429, state.retry_after_until, state.last_retry_after = 0, None, None
                db.commit()
                return {"ok": True, "changed": False, "records": state.records, "bytes": 0}
            rows = parse_feed(stream.read)
            while stream.read(65536):      # the rest after the closing bracket (white space): read to the end so the byte count is the whole body
                pass
            declared = int(stream.headers.get("content-length") or 0) if str(stream.headers.get("content-length") or "").isdigit() else 0
            if declared and getattr(stream, "bytes_read", declared) != declared:
                raise vuln_sources.SourceError("truncated")      # fewer (or more) bytes than the server announced: never loaded
            if not rows:
                raise vuln_sources.SourceError("implausible")
            previous = db.scalar(select(func.count()).select_from(WpVulnerability)) or 0
            if previous > 1000 and len(rows) < previous * IMPLAUSIBLE_SHRINK:
                raise vuln_sources.SourceError("implausible")      # a feed that suddenly shrinks to a fraction is treated as broken
            unique = {}
            for row in rows:
                unique[(row["record_id"], row["software_type"], row["slug"])] = row
            db.execute(delete(WpVulnerability))
            values = list(unique.values())
            for start in range(0, len(values), 1000):
                db.execute(insert(WpVulnerability), values[start:start + 1000])
            state = _state(db)
            state.last_success_at, state.records, state.last_error = now, len(values), None
            state.consecutive_429, state.retry_after_until, state.last_retry_after = 0, None, None
            state.etag, state.last_modified = trusted_etag(stream.headers.get("etag")), (stream.headers.get("last-modified") or None)
            state.loaded_at, state.parser_version = now, PARSER_VERSION
            db.commit()
            records = len(values)
            return {"ok": True, "changed": True, "records": len(values), "bytes": getattr(stream, "bytes_read", None), "seconds": round(time.monotonic() - started, 2)}
        except vuln_sources.SourceError as error:      # the download itself broke half way (cut off, too slow, malformed)
            return _fail(db, now, error.reason)
    finally:
        _finish_log(db, log_id, stream, started, records)
        if stream is not None:
            stream.close()
        _release(db, token)


def due(db, now: datetime | None = None) -> bool:
    """A download is due once a day; a failed one is retried after six hours; never while Wordfence's wait is active."""
    now = now or utc_now()
    if active_wait(db, now) is not None:
        return False
    state = db.get(WpFeedState, SOURCE)
    if state is None or state.last_attempt_at is None:
        return True
    return now - as_utc(state.last_attempt_at) >= timedelta(hours=RETRY_AFTER_FAILURE_HOURS if state.last_error else 24)


def fresh(db, now: datetime | None = None) -> bool:
    now = now or utc_now()
    state = db.get(WpFeedState, SOURCE)
    return bool(state and state.last_success_at and state.records and now - as_utc(state.last_success_at) < timedelta(days=STALE_DAYS))


def next_download_at(db, now: datetime | None = None) -> datetime | None:
    """When the monitor will start the next download: after the wait Wordfence asked for, otherwise a day after the last attempt (6 hours after a failed one)."""
    state = db.get(WpFeedState, SOURCE)
    wait = active_wait(db, now)
    if wait is not None:
        return wait
    if state is None or state.last_attempt_at is None:
        return None
    return as_utc(state.last_attempt_at) + timedelta(hours=RETRY_AFTER_FAILURE_HOURS if state.last_error else 24)


def data_facts(db) -> dict:
    """What tells which parser loaded the rows: its version, when the last FULL download was, and the longest patched-version and range lists stored (the old parser cut
    them at 10 and 50; real core records have 25 patched versions)."""
    state = db.get(WpFeedState, SOURCE)
    longest = lambda column: max((len(v or []) for v in db.scalars(select(column))), default=0)
    next_at = next_download_at(db)
    return {"parser_version": (state.parser_version if state else None), "expected_parser_version": PARSER_VERSION,
            "loaded_at": as_utc(state.loaded_at).isoformat() if state and state.loaded_at else None,
            "longest_patched_list_stored": longest(WpVulnerability.patched_versions), "longest_range_list_stored": longest(WpVulnerability.affected),
            "next_download_due_at": next_at.isoformat() if next_at else None, "next_download_due_at_local": local_clock(next_at) if next_at else None}


def recent_requests(db, limit: int = 10) -> list[dict]:
    return [{"at": as_utc(r.at).isoformat(), "trigger": r.trigger, "pid": r.pid, "outcome": r.outcome, "retry_after": r.retry_after, "seconds_to_headers": r.seconds,
             "bytes": r.bytes_read, "total_seconds": r.total_seconds, "records": r.records}
            for r in db.scalars(select(WpFeedLog).order_by(WpFeedLog.id.desc()).limit(limit))]


def requests_since(db, hours: float, now: datetime | None = None) -> dict:
    """{"total": n, "by_trigger": {"cli": n, "monitor": m}, "by_outcome": {...}} for the last `hours`."""
    since = (now or utc_now()) - timedelta(hours=hours)
    rows = list(db.scalars(select(WpFeedLog).where(WpFeedLog.at >= since)))
    count = lambda key: {k: sum(1 for r in rows if getattr(r, key) == k) for k in sorted({getattr(r, key) for r in rows})}
    return {"hours": hours, "total": len(rows), "by_trigger": count("trigger"), "by_outcome": count("outcome")}


def state_view(db, now: datetime | None = None) -> dict:
    now = now or utc_now()
    state = db.get(WpFeedState, SOURCE)
    until = active_wait(db, now)
    held = state is not None and state.lock_until is not None and as_utc(state.lock_until) > now
    return {"wordfence": {"fresh": fresh(db, now), "records": state.records if state else 0, "key_set": bool(settings.wordfence_api_key.get_secret_value()),
                          "last_success_at": as_utc(state.last_success_at).isoformat() if state and state.last_success_at else None,
                          "last_attempt_at": as_utc(state.last_attempt_at).isoformat() if state and state.last_attempt_at else None,
                          "last_error": state.last_error if state else None,
                          "age_hours": round((now - as_utc(state.last_success_at)).total_seconds() / 3600) if state and state.last_success_at else None,
                          "wait_until": until.isoformat() if until else None, "last_retry_after_seconds": state.last_retry_after if state else None,
                          "consecutive_429": (state.consecutive_429 or 0) if state else 0, "downloading": state.lock_holder if held else None}}


def lookup(db, software_type: str, slug: str) -> list[WpVulnerability]:
    """Every record for this plugin, theme or core (the slug is matched as given, lower-case)."""
    return list(db.scalars(select(WpVulnerability).where(WpVulnerability.software_type == software_type, WpVulnerability.slug == slug.lower())))


def row_dict(row: WpVulnerability) -> dict:
    """A plain dict of one stored record (safe to use after the database session is closed)."""
    return {c.name: getattr(row, c.name) for c in WpVulnerability.__table__.columns}


# ---- the monitor job ------------------------------------------------------------------------------------------------------------------------

_child = {"process": None}


def _spawn():
    """Start the refresh as a separate low-priority process (no shell, fixed arguments, no output kept)."""
    import os
    import subprocess
    import sys
    from pathlib import Path
    flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)) if os.name == "nt" else 0
    return subprocess.Popen([sys.executable, "-m", "app.cli.wordfence_refresh", "--trigger", "monitor"], cwd=str(Path(__file__).resolve().parents[2]), stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)


def tick(db, now: datetime | None = None, spawn=None) -> str:
    """Run by the monitor role every ten minutes: start the daily download in its own process when due and a key is set. One at a time."""
    running = _child["process"]
    if running is not None:
        if running.poll() is None:
            return "running"
        _child["process"] = None
    if not settings.wordfence_api_key.get_secret_value():
        return "no_key"
    if active_wait(db, now) is not None:
        return "waiting"      # Wordfence asked us to wait: not even a process is started
    if not due(db, now):
        return "idle"
    _child["process"] = (spawn or _spawn)()
    return "started"
