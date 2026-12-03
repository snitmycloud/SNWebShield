"""The failure log (what it records and what it never does), the rotating role logs, the heartbeat cleanup and the command-line test scan."""
import io
from datetime import UTC, datetime, timedelta

import pytest

from app.cli import cleanup_heartbeats, queue_scan, supervisor
from app.core import failure_log
from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.jobs import ExecutionEvent, WorkerHeartbeat
from app.services import job_engine, monitor_role

SECRET = "https://user:hunter2@internal.example/path?token=abc"


def text():
    return "".join(p.read_text(encoding="utf-8") for p in failure_log.folder().glob("failures-*.log*"))


def test_a_line_has_time_operation_ids_and_the_error_type_and_never_the_message(capsys):
    line = failure_log.record("scan-worker", "record_score", ValueError(SECRET), website_id=5, scan_id="abc-123")
    assert line.endswith("operation failed role=scan-worker operation=record_score website=5 scan=abc-123 error=ValueError")
    assert datetime.strptime(line.split()[0], "%Y-%m-%dT%H:%M:%SZ")
    for out in (text(), capsys.readouterr().out):
        assert line in out and "hunter2" not in out and "http" not in out
    assert "?" not in failure_log.record("x", SECRET, KeyError(), website_id=SECRET).split("operation=")[1]      # even our own fields are filtered


def test_the_files_rotate_by_size(monkeypatch):
    monkeypatch.setattr(settings, "failure_log_max_bytes", 400)
    monkeypatch.setattr(settings, "failure_log_backups", 2)
    for _ in range(40):
        failure_log.record("rotating", "claim_scan", OSError())
    files = sorted(failure_log.folder().glob("failures-rotating.log*"))
    assert len(files) == 3 and all(f.stat().st_size <= 400 for f in files)


def test_the_summary_counts_per_operation_for_the_last_seven_days_only():
    for _ in range(3):
        failure_log.record("monitor", "uptime", TimeoutError())
    failure_log.record("monitor", "uptime", OSError())
    failure_log.record("scan-worker", "run_scan", KeyError(), scan_id="s1")
    with open(failure_log.folder() / "failures-monitor.log", "a", encoding="utf-8") as handle:
        handle.write("2020-01-01T00:00:00Z operation failed role=monitor operation=uptime website=- scan=- error=OSError\nsomething else entirely\n")
    rows = failure_log.summary()
    assert [(r["operation"], r["count"]) for r in rows] == [("uptime", 4), ("run_scan", 1)]
    assert rows[0]["errors"] == [{"error": "TimeoutError", "count": 3}, {"error": "OSError", "count": 1}] and rows[1]["last_scan_id"] == "s1"
    assert failure_log.summary(now=datetime.now(UTC) + timedelta(days=8)) == []


def test_a_failing_monitor_job_is_logged_by_name():
    def broken(db):
        raise RuntimeError(SECRET)
    monitor_role.Monitor(jobs=(("alert_sweeps", 1, broken),)).tick()
    assert "role=monitor operation=alert_sweeps website=- scan=- error=RuntimeError" in text() and "hunter2" not in text()


def test_a_role_log_rotates_while_the_role_is_running(tmp_path):
    writer = supervisor.RotatingWriter(tmp_path / "api.log", limit=100, backups=2)
    supervisor.pump(io.BytesIO(b"x" * 39 + b"\n" + (b"y" * 39 + b"\n") * 20), writer)
    files = sorted(tmp_path.glob("api*.log"))
    assert [f.name for f in files] == ["api.1.log", "api.2.log", "api.log"] and all(f.stat().st_size <= 100 for f in files)


def test_only_retired_and_silent_heartbeats_are_removed_and_it_is_audit_logged():
    old = utc_now() - timedelta(days=5)
    with SessionLocal() as db:
        db.query(WorkerHeartbeat).delete()
        db.add_all([WorkerHeartbeat(name="scheduler", seen_at=old), WorkerHeartbeat(name="assessment-worker", seen_at=utc_now()), WorkerHeartbeat(name="scan-worker", seen_at=old)])
        db.commit()
        assert cleanup_heartbeats.cleanup(db, False) == ["scheduler"] and db.query(WorkerHeartbeat).count() == 3
        assert cleanup_heartbeats.cleanup(db, True) == ["scheduler"]
        assert sorted(h.name for h in db.query(WorkerHeartbeat)) == ["assessment-worker", "scan-worker"]
        assert db.query(ExecutionEvent).filter_by(action="retired_heartbeats_removed").count() >= 1


def test_the_command_line_scan_refuses_anything_but_a_test_target_and_refuses_production(monkeypatch, capsys):
    with SessionLocal() as db, pytest.raises(ValueError, match="not an approved test target"):
        queue_scan.queue(db, "customer.example.org")
    monkeypatch.setattr(settings, "environment", "production")
    assert queue_scan.main(["--domain", "scanme.nmap.org"]) == 3 and "development-only" in capsys.readouterr().out


def test_a_real_child_process_writes_into_its_log_through_the_supervisor(tmp_path):
    import sys
    import time
    runner = supervisor.Supervisor([], logs=tmp_path)
    process = runner._spawn(supervisor.Spec("child", [sys.executable, "-c", "print('hello from the role')"], tmp_path))
    process.wait(30)
    path, deadline = tmp_path / "child.log", time.monotonic() + 10
    while b"hello from the role" not in path.read_bytes() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert b"hello from the role" in path.read_bytes()
