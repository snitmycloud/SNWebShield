"""One line for every background operation that failed: time, role, operation, website id, scan id and the error's TYPE. Never the error's message, a URL, a
response body or any other value that came from outside - the type name and our own identifiers only.

Each role has its own file, failures-<role>.log, in the private log folder, rotated by size (so two processes never rotate the same file). The line is also
printed, so it appears in the role's ordinary log. Writing a failure line can never itself fail the caller.
"""
import logging
import re
import threading
from collections import Counter
from datetime import UTC, datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path

from app.core.config import settings

_NAME = re.compile(r"[^A-Za-z0-9_.:-]")
_LINE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) operation failed role=([\w.-]+) operation=([\w.:-]+) website=([\w-]+) scan=([\w-]+) error=([\w.]+)$")
_handlers: dict = {}
_lock = threading.Lock()


def folder() -> Path:
    return Path(settings.log_folder) if settings.log_folder else Path.home() / "SNWebShield-Private" / "logs"


def _safe(value, limit=60) -> str:
    return _NAME.sub("", str(value))[:limit] or "-"


def _handler(role: str):
    path = folder() / f"failures-{role}.log"
    with _lock:
        handler = _handlers.get(path)
        if handler is None:
            path.parent.mkdir(parents=True, exist_ok=True)
            handler = _handlers[path] = RotatingFileHandler(path, maxBytes=settings.failure_log_max_bytes, backupCount=settings.failure_log_backups, encoding="utf-8", delay=True)
    return handler


def record(role: str, operation: str, error: BaseException, *, website_id=None, scan_id=None) -> str:
    line = (f"{datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')} operation failed role={_safe(role)} operation={_safe(operation)} "
            f"website={_safe(website_id) if website_id is not None else '-'} scan={_safe(scan_id) if scan_id else '-'} error={_safe(type(error).__name__)}")
    try:
        print(line, flush=True)
        _handler(_safe(role)).emit(logging.LogRecord("failures", logging.ERROR, "", 0, line, None, None))
    except Exception:
        pass      # logging must never make a failure worse
    return line


def entries(since: datetime):
    """Every failure line since `since`, from all roles and their rotated files. Lines that do not have exactly our shape are ignored."""
    try:
        files = sorted(folder().glob("failures-*.log*"))
    except OSError:
        return
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for text in handle:
                    match = _LINE.match(text.strip())
                    if not match:
                        continue
                    try:
                        at = datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                    except ValueError:
                        continue
                    if at >= since:
                        yield {"at": at, "role": match[2], "operation": match[3], "website": match[4], "scan": match[5], "error": match[6]}
        except OSError:
            continue


def summary(days: int = 7, per_operation: int = 3, now: datetime | None = None) -> list[dict]:
    """Per operation, the most frequent error types in the last `days` days, busiest operation first."""
    found: dict = {}
    for entry in entries((now or datetime.now(UTC)) - timedelta(days=days)):
        item = found.setdefault((entry["role"], entry["operation"]), {"count": 0, "errors": Counter(), "last": entry["at"], "scan": None})
        item["count"] += 1
        item["errors"][entry["error"]] += 1
        if entry["at"] >= item["last"]:
            item["last"] = entry["at"]
            item["scan"] = entry["scan"] if entry["scan"] != "-" else item["scan"]
    rows = [{"role": role, "operation": operation, "count": v["count"], "last_at": v["last"].isoformat(), "last_scan_id": v["scan"],
             "errors": [{"error": e, "count": n} for e, n in v["errors"].most_common(per_operation)]} for (role, operation), v in found.items()]
    return sorted(rows, key=lambda r: (-r["count"], r["operation"]))
