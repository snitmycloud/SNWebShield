"""WordPress plugin, theme and core vulnerabilities from Wordfence Intelligence v3 (free for commercial use with an API key and attribution).

* The whole public "production" feed (over 100 MB of JSON) is downloaded ONCE A DAY at most (a failed attempt is retried after 6 hours), only when it changed
  (ETag / Last-Modified), and STREAM-PARSED in memory: the JSON is never held as one document and never written to disk. Size, time and per-record limits apply,
  a broken or partial download changes nothing, and a feed that suddenly shrinks to a fraction is refused.
* HTTP 429 (and 503) are answered with a backoff that honours Retry-After (capped).
* NOTHING about any website is sent: the request is a plain download of the public feed. The API key goes only in the Authorization header to www.wordfence.com
  (a fixed host in `vuln_sources`), is never logged, never stored and never part of an error text.
* Attribution (licence): each record keeps its link, Defiant's copyright and licence and, where it applies, the MITRE copyright. The pages, the report and the PDF show them.
* FAIL SAFE: data never loaded, or older than 14 days, is "unavailable": a plugin is then "could not check", never "no known problems".
* Everything in the feed is untrusted data: every field is validated and clipped before it is stored.
"""
import codecs
import json
import re
from datetime import datetime, timedelta
from urllib.parse import urlparse

from sqlalchemy import delete, func, insert, select

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.wordpress import WpFeedState, WpVulnerability
from app.services import vuln_sources

SOURCE = "wordfence"
FEED_PATH = "/api/intelligence/v3/vulnerabilities/production"
MAX_DOWNLOAD_BYTES = 600 * 1024 * 1024
MAX_SECONDS = 30 * 60
MAX_RECORD_BYTES = 4 * 1024 * 1024           # one record; a real one is a few kilobytes
MAX_RECORDS = 400_000
STALE_DAYS = 14
RETRY_AFTER_FAILURE_HOURS = 6
MAX_ATTEMPTS = 3                              # inside one refresh, for HTTP 429 / 503 only
BACKOFF_CAP_SECONDS = 900
IMPLAUSIBLE_SHRINK = 0.5

RECORD_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+~-]{0,40}$")
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
RATINGS = ("None", "Low", "Medium", "High", "Critical")
TYPES = ("plugin", "theme", "core")
LINK_HOSTS = ("wordfence.com", "mitre.org", "cve.org")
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
    return out[:50]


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
        patched = [v for v in (_version(p) for p in (software.get("patched_versions") if isinstance(software.get("patched_versions"), list) else [])[:10]) if v and v != "*"]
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
        row = WpFeedState(source=SOURCE, records=0)
        db.add(row)
        db.flush()
    return row


def _fail(db, now, reason: str) -> dict:
    db.rollback()
    state = _state(db)
    state.last_attempt_at, state.last_error = now, reason[:60]
    db.commit()
    return {"ok": False, "reason": reason}


def refresh(db, now: datetime | None = None, opener=None, sleep=None) -> dict:
    """Download (only if changed) and load the feed. All or nothing: a failure leaves the old data exactly as it was."""
    import time
    now = now or utc_now()
    opener = opener or vuln_sources.open_stream
    sleep = sleep or time.sleep
    key = settings.wordfence_api_key.get_secret_value()
    state = _state(db)
    if not key:
        state.last_error = "no_api_key"      # nothing is requested without a key
        db.commit()
        return {"ok": False, "reason": "no_api_key"}
    state.last_attempt_at = now
    headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
    if state.etag:
        headers["If-None-Match"] = state.etag
    if state.last_modified:
        headers["If-Modified-Since"] = state.last_modified
    db.commit()
    stream = None
    try:
        for attempt in range(MAX_ATTEMPTS):
            try:
                stream = opener(SOURCE, FEED_PATH, headers=headers, max_bytes=MAX_DOWNLOAD_BYTES, max_seconds=MAX_SECONDS)
                break
            except vuln_sources.SourceError as error:
                if error.reason in ("http_429", "http_503") and attempt < MAX_ATTEMPTS - 1:
                    sleep(min(error.retry_after or 60 * 2 ** attempt, BACKOFF_CAP_SECONDS))      # honour Retry-After, otherwise 1 and 2 minutes
                    continue
                raise
        if stream.status == 304:
            state = _state(db)
            state.last_success_at, state.last_error = now, None      # unchanged on Wordfence's side: what we have is current
            db.commit()
            return {"ok": True, "changed": False, "records": state.records}
        rows = parse_feed(stream.read)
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
        state.etag, state.last_modified = (stream.headers.get("etag") or None), (stream.headers.get("last-modified") or None)
        db.commit()
        return {"ok": True, "changed": True, "records": len(values)}
    except vuln_sources.SourceError as error:
        return _fail(db, now, error.reason)
    finally:
        if stream is not None:
            stream.close()


def due(db, now: datetime | None = None) -> bool:
    """A download is due once a day; a failed one is retried after six hours."""
    now = now or utc_now()
    state = db.get(WpFeedState, SOURCE)
    if state is None or state.last_attempt_at is None:
        return True
    return now - as_utc(state.last_attempt_at) >= timedelta(hours=RETRY_AFTER_FAILURE_HOURS if state.last_error else 24)


def fresh(db, now: datetime | None = None) -> bool:
    now = now or utc_now()
    state = db.get(WpFeedState, SOURCE)
    return bool(state and state.last_success_at and state.records and now - as_utc(state.last_success_at) < timedelta(days=STALE_DAYS))


def state_view(db, now: datetime | None = None) -> dict:
    now = now or utc_now()
    state = db.get(WpFeedState, SOURCE)
    return {"wordfence": {"fresh": fresh(db, now), "records": state.records if state else 0, "key_set": bool(settings.wordfence_api_key.get_secret_value()),
                          "last_success_at": as_utc(state.last_success_at).isoformat() if state and state.last_success_at else None,
                          "last_attempt_at": as_utc(state.last_attempt_at).isoformat() if state and state.last_attempt_at else None,
                          "last_error": state.last_error if state else None,
                          "age_hours": round((now - as_utc(state.last_success_at)).total_seconds() / 3600) if state and state.last_success_at else None}}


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
    return subprocess.Popen([sys.executable, "-m", "app.cli.wordfence_refresh"], cwd=str(Path(__file__).resolve().parents[2]), stdin=subprocess.DEVNULL,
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
    if not due(db, now):
        return "idle"
    _child["process"] = (spawn or _spawn)()
    return "started"
