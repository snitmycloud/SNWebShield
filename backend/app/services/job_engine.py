"""Audit events and worker heartbeats shared by the scan worker, the monitor, the supervisor and the API.

(The earlier durable job queue of the removed analyst pipeline lived here too; its tables are kept, unused, in the database.)
"""
from datetime import timedelta
from threading import Lock
from uuid import uuid4

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError

from app.core.time import utc_now
from app.models.jobs import ExecutionEvent, WorkerHeartbeat


_ONE_SECOND = timedelta(seconds=1)
_last_event_time = None
_event_time_lock = Lock()


def _event_time():
    """The time to record for an audit event: now, but always later than this process's previous event.

    The audit history is ordered by this time, and the Windows clock can give two events the same value (the database may then return
    them in either order). Such a tie, or a step back of under a second, moves the event one microsecond after the previous one.
    A larger step back is a real clock change and is recorded as the clock reads.
    """
    global _last_event_time
    with _event_time_lock:
        now = utc_now()
        if _last_event_time is not None and timedelta(0) <= _last_event_time - now < _ONE_SECOND:
            now = _last_event_time + timedelta(microseconds=1)
        _last_event_time = now
        return now


def event(db, action, job=None, resource_id=None, actor_id=None, detail=None):
    db.add(ExecutionEvent(id=str(uuid4()), job_id=job.id if job else None,
        resource_id=job.resource_id if job else resource_id, actor_id=actor_id,
        action=action, detail=detail or {}, occurred_at=_event_time()))


def heartbeat(db, name, detail=None):
    # Savepoint isolates a concurrent first heartbeat without losing queued work.
    values = {"seen_at": utc_now(), **({"detail": detail} if detail is not None else {})}
    changed = db.execute(update(WorkerHeartbeat).where(WorkerHeartbeat.name == name).values(**values))
    if changed.rowcount == 0:
        try:
            with db.begin_nested():
                db.add(WorkerHeartbeat(name=name, seen_at=utc_now(), detail=detail)); db.flush()
        except IntegrityError:
            db.execute(update(WorkerHeartbeat).where(WorkerHeartbeat.name == name).values(**values))
