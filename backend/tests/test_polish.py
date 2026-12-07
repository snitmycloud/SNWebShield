"""1.0 polish: what counts as "new" between two scans, grades only for what was looked at, plural wording, and no development banner in production."""
import uuid
from datetime import timedelta

from sqlalchemy import select

from app.core.config import settings
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.scan import ScanFinding, ScanPort
from app.models.watch import Alert
from app.services import alerts, comparison, finding_states, scoring
from test_monitor import add_scan, client, verified_site  # noqa: F401 (client is a fixture)

OK = {"ports": {"state": "ok"}, "page": {"state": "ok"}, "versions": {"state": "ok", "unanswered": []},
      "configuration": {"state": "ok"}, "vulnerabilities": {"state": "ok", "checked": 1}, "lifecycle": {"state": "ok"}}


def silent(*ports):
    return {**OK, "versions": {"state": "ok", "unanswered": list(ports)}}


def add_rows(scan_id, rows, software=()):
    with SessionLocal() as db:
        for check_id, location, you_have, severity in rows:
            port = location.rsplit(":", 1)[-1]
            db.add(ScanFinding(scan_id=scan_id, fingerprint=uuid.uuid5(uuid.NAMESPACE_URL, check_id + location).hex, kind="vulnerability", check_id=check_id,
                               title=check_id, location=location, port=int(port) if port.isdigit() else None, severity=severity, confidence="confirmed",
                               group="findings", you_have=you_have))
        for port, product, version in software:
            db.add(ScanPort(scan_id=scan_id, port=port, product=product, version=version))
        db.commit()


def two_scans(client, before_steps, before_rows, after_rows, before_software=(), after_software=(), after_steps=OK):
    owner, _, _, site, domain = verified_site(client)
    now = utc_now()
    first = add_scan(site, owner, when=now - timedelta(hours=2), steps=before_steps)
    second = add_scan(site, owner, when=now - timedelta(hours=1), steps=after_steps)
    add_rows(first, [(c, f"{domain}:{p}", h, s) for c, p, h, s in before_rows], before_software)
    add_rows(second, [(c, f"{domain}:{p}", h, s) for c, p, h, s in after_rows], after_software)
    return site, first, second


def compare(scan_id):
    from app.models.scan import Scan
    with SessionLocal() as db:
        return comparison.compare(db, db.get(Scan, scan_id))


SSH = "OpenSSH 6.6.1p1"
CVE = [("cve:CVE-2016-0001", 22, SSH, "high"), ("cve-group:openssh", 22, SSH, "high")]
TLS = [("tls:self-signed", 31337, "A self-signed certificate", "medium")]


def test_the_scanme_case_ports_that_did_not_answer_last_time_are_not_new(client):
    """The earlier scan got no answer on ports 22 and 31337, so it could not list what is there. Nothing on the website changed."""
    _, _, second = two_scans(client, silent(22, 31337), [], CVE + TLS, after_software=[(22, "openssh", "6.6.1p1")])
    data = compare(second)
    assert data["counts"]["new"] == 0 and data["counts"]["first_checked"] == 3 and data["counts"]["updated_rules"] == 0


def test_a_silent_port_is_never_called_fixed_either(client):
    _, _, second = two_scans(client, OK, TLS + CVE, [], after_steps=silent(22, 31337))
    data = compare(second)
    assert data["counts"]["fixed"] == 0 and data["counts"]["could_not_confirm"] == 3


def test_newly_published_data_about_the_same_software_is_updated_rules(client):
    software = [(22, "openssh", "6.6.1p1")]
    _, _, second = two_scans(client, OK, CVE[:1], CVE + [("cve:CVE-2026-9999", 22, SSH, "critical"), ("eol:distro:ubuntu-14.04", 22, "Ubuntu 14.04", "high")],
                             before_software=software, after_software=software)
    data = compare(second)
    assert data["counts"]["new"] == 0 and data["counts"]["updated_rules"] == 3 and data["counts"]["unchanged"] == 1


def test_different_software_or_a_new_setting_is_still_new(client):
    _, _, second = two_scans(client, OK, [], [("cve:CVE-2026-9999", 22, "OpenSSH 7.0", "high"), ("header:csp", 443, "No policy", "low")],
                             before_software=[(22, "openssh", "9.9")], after_software=[(22, "openssh", "7.0")])
    data = compare(second)
    assert data["counts"]["new"] == 2 and data["counts"]["updated_rules"] == 0


def test_a_check_added_after_the_earlier_scan_is_updated_rules(client, monkeypatch):
    monkeypatch.setattr(finding_states, "CHECK_ADDED_IN", {"header:brand-new": 2})
    _, _, second = two_scans(client, OK, [], [("header:brand-new", 443, "Missing", "low")])
    data = compare(second)
    assert data["counts"]["new"] == 0 and data["counts"]["updated_rules"] == 1


def test_the_alert_for_newly_published_data_does_not_say_the_website_changed(client):
    software = [(22, "openssh", "6.6.1p1")]
    site, _, second = two_scans(client, OK, [], [("cve:CVE-2026-9999", 22, SSH, "critical")], before_software=software, after_software=software)
    from app.models.scan import Scan
    with SessionLocal() as db:
        assert alerts.after_scan(db, db.get(Scan, second))["findings"] == 1
        db.commit()
        row = db.scalar(select(Alert).where(Alert.website_id == site, Alert.alert_type == "new_serious_finding"))
        text = " ".join(str(getattr(row, c.name)) for c in Alert.__table__.columns)
    assert "may not have changed" in text and "were not there before" not in text


def categories(steps, problems=()):
    findings = [{"severity": "high", "confidence": "confirmed", "group": "findings", "check_id": c, "title": c, "you_have": "x"} for c in problems]
    return {c["key"]: c for c in scoring.apply_coverage(scoring.summarize(findings), {"steps": steps})["categories"]}


def test_a_category_with_nothing_applicable_has_no_grade():
    found = categories({**OK, "wordpress": {"state": "not_applicable", "reason": "not_wordpress"}})
    assert found["wordpress"]["status"] == "not_applicable" and found["wordpress"]["grade"] is None and found["wordpress"]["score"] is None
    assert found["web"]["status"] == "checked" and found["web"]["grade"] == "A"


def test_a_category_we_could_not_look_at_has_no_grade():
    found = categories({**OK, "ports": {"state": "could_not_check"}, "page": {"state": "could_not_check"}, "vulnerabilities": {"state": "ok", "checked": 0},
                        "wordpress": {"state": "not_applicable", "reason": "no_web_page"}})
    assert {c["status"] for c in found.values()} == {"not_checked"}
    assert all(c["grade"] is None for c in found.values())


def test_a_category_with_problems_keeps_its_grade():
    found = categories({**OK, "ports": {"state": "could_not_check"}}, problems=["port:3306"])
    assert found["services"]["status"] == "checked" and found["services"]["grade"]


def test_the_plan_never_reports_limits_off_in_production(client, monkeypatch):
    """The page shows the "limits are off" banner only when this answer says so."""
    from app.api.routes.auth import my_plan
    from app.models.admin import Admin
    owner, _, _, _, _ = verified_site(client, plan="free")
    monkeypatch.setattr(settings, "dev_unlimited_scans", True)
    with SessionLocal() as db:
        monkeypatch.setattr(settings, "environment", "development")
        assert my_plan(db.get(Admin, owner), db)["unlimited_scans"] is True
        monkeypatch.setattr(settings, "environment", "production")
        assert my_plan(db.get(Admin, owner), db)["unlimited_scans"] is False
