"""The one-off correction of old "fixed" records: only those without proof go back to Open, with a backup and an audit entry."""
from datetime import timedelta

from sqlalchemy import select

from app.cli import reopen_unproven_fixed as tool
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.jobs import ExecutionEvent
from app.models.scan import FindingState
from test_false_fixed import APACHE, CVE, scan_with
from test_monitor import client, verified_site  # noqa: F401 (client is a fixture)


def old_fixed(client, new_version):
    """A finding listed once, gone in the next scan, and (as the old code did) marked fixed whatever the evidence."""
    owner, _, _, site, domain = verified_site(client)
    now = utc_now()
    scan_with(site, owner, domain, now - timedelta(hours=2), found=[CVE])
    second = scan_with(site, owner, domain, now - timedelta(hours=1), ports=((80, "Apache", new_version),))
    with SessionLocal() as db:
        state = db.scalar(select(FindingState).where(FindingState.website_id == site))
        state.status, state.fixed_at, state.fixed_scan_id, state.fixed_how = "fixed", now, second, "full_scan"
        db.commit()
    return site, domain


def state_of(site):
    with SessionLocal() as db:
        return db.scalar(select(FindingState).where(FindingState.website_id == site))


def events(site, action):
    with SessionLocal() as db:
        return list(db.scalars(select(ExecutionEvent).where(ExecutionEvent.resource_id == site, ExecutionEvent.action == action)))


def apply(do=True):
    with SessionLocal() as db:
        result = tool.correct(db, do)
        db.commit() if do else db.rollback()
    return result


def test_a_dry_run_changes_nothing(client):
    site, domain = old_fixed(client, "2.4.7")
    result = apply(False)
    assert result["by_website"][(domain, "reopen: no longer listed")] == 1
    assert state_of(site).status == "fixed" and not events(site, tool.ACTION)


def test_without_proof_it_goes_back_to_open_and_is_audited(client):
    site, _ = old_fixed(client, "2.4.7")      # the same Apache: nothing changed on the website
    result = apply()
    state = state_of(site)
    assert (state.status, state.fixed_at, state.fixed_how, state.reopened_count) == ("open", None, None, 0)     # not "came back"
    [event] = events(site, tool.ACTION)
    assert event.detail["reason"] == "no longer listed" and event.detail["fixed_scan_id"]
    assert result["after"].get("fixed", 0) == result["before"]["fixed"] - result["to_reopen"]
    assert apply()["by_website"].get((_, "reopen: no longer listed"), 0) == 0 and len(events(site, tool.ACTION)) == 1


def test_with_proof_it_stays_fixed(client):
    site, domain = old_fixed(client, "2.4.62")      # a different Apache: something really changed
    assert apply()["by_website"][(domain, "stays fixed")] == 1
    assert state_of(site).status == "fixed" and not events(site, tool.ACTION)


def test_a_recheck_result_is_left_alone(client):
    site, domain = old_fixed(client, "2.4.7")
    with SessionLocal() as db:
        db.scalar(select(FindingState).where(FindingState.website_id == site)).fixed_how = "recheck"
        db.commit()
    assert apply()["by_website"][(domain, "not judged")] == 1 and state_of(site).status == "fixed"


def test_it_refuses_while_a_scan_is_running_and_makes_no_backup(client, monkeypatch, capsys, tmp_path):
    from app.models.scan import Scan

    site, _ = old_fixed(client, "2.4.7")
    monkeypatch.setattr(tool, "database_path", lambda: tmp_path / "none.db")
    monkeypatch.setattr(tool.db_guard, "copy_verified", lambda *a: (_ for _ in ()).throw(AssertionError("no backup")))
    with SessionLocal() as db:
        scan = db.scalar(select(Scan).where(Scan.website_id == site))
        scan.status, running = "running", scan.id
        db.commit()
    try:
        assert tool.main(["--apply"]) == 1 and "Nothing was changed" in capsys.readouterr().out
        assert state_of(site).status == "fixed"
    finally:
        with SessionLocal() as db:
            db.get(Scan, running).status = "completed"
            db.commit()


def test_a_failed_backup_stops_everything(client, monkeypatch, capsys, tmp_path):
    site, _ = old_fixed(client, "2.4.7")

    def broken(*a):
        raise RuntimeError("The copy does not match")

    monkeypatch.setattr(tool, "database_path", lambda: tmp_path / "none.db")
    monkeypatch.setattr(tool.db_guard, "copy_verified", broken)
    assert tool.main(["--apply"]) == 1
    assert state_of(site).status == "fixed" and "Nothing was changed" in capsys.readouterr().out
