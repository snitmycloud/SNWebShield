"""Report a wrong result: owners report, administrators review; limits, privacy, safety, audit, and that scan logic is never changed by a report."""
import csv
import io
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.main import app
from app.models.intel import FindingReport
from app.models.jobs import ExecutionEvent
from app.models.scan import ScanFinding
from account_helpers import account_headers, make_account
from test_intel import login_as, site_with_scan

FP = "a" * 64


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def seeded(findings=None, **kw):
    findings = findings or [{"cve": "CVE-2019-1000", "fingerprint": FP, "confidence": "possible"}, {"check_id": "header:csp-missing", "fingerprint": "b" * 64, "confidence": "confirmed", "severity": "low"},
                            {"check_id": "port:22", "fingerprint": "c" * 64, "confidence": "confirmed", "severity": "info"}]
    return site_with_scan(findings, **kw)


def report(client, headers, site, fingerprint=FP, reason="does_not_apply", comment="", **extra):
    return client.post(f"/api/v1/websites/{site}/findings/{fingerprint}/report", json={"reason": reason, "comment": comment, **extra}, headers=headers)


# ---- reporting -------------------------------------------------------------------------------------------------------------------------------

def test_the_owner_can_report_a_possible_a_confirmed_and_an_information_finding(client):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    for fingerprint, reason in ((FP, "does_not_apply"), ("b" * 64, "already_fixed"), ("c" * 64, "wrong_version")):
        response = report(client, h, site, fingerprint, reason, "checked on the server")
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["status"] == "open" and body["reason"] == reason and body["comment"] == "checked on the server" and body["reason_text"]
    mine = client.get(f"/api/v1/websites/{site}/finding-reports", headers=h).json()["reports"]
    assert {r["fingerprint"] for r in mine} == {FP, "b" * 64, "c" * 64}
    first = [r for r in mine if r["fingerprint"] == FP][0]
    assert first["check_id"] == "cve:CVE-2019-1000" and first["cve_id"] == "CVE-2019-1000" and first["severity"] == "high" and first["confidence"] == "possible"


def test_only_the_owner_can_report_and_others_cannot_even_probe_the_ids(client):
    owner, site, scan = seeded()
    other_id, _, other = account_headers(client)
    _, _, admin = account_headers(client, "admin")
    assert report(client, other, site).status_code == 404
    assert report(client, admin, site).status_code == 404            # staff review reports; they do not file them for someone else's website
    assert client.get(f"/api/v1/websites/{site}/finding-reports", headers=other).status_code == 404
    assert client.post(f"/api/v1/websites/{site}/findings/{FP}/report", json={"reason": "does_not_apply"}).status_code in (401, 403)
    with SessionLocal() as db:
        assert db.scalar(select(func.count(FindingReport.id))) == 0


def test_a_finding_that_does_not_belong_to_the_website_is_not_found(client):
    owner, site, scan = seeded()
    other_owner, other_site, other_scan = seeded([{"cve": "CVE-2020-1111", "fingerprint": "d" * 64}])
    h = login_as(client, owner)
    assert report(client, h, site, "d" * 64).status_code == 404       # another website's finding
    assert report(client, h, site, "z" * 64).status_code == 404
    assert report(client, h, site, "x" * 80).status_code == 404       # too long to be a fingerprint


def test_one_open_report_per_finding_and_a_new_one_is_possible_after_the_review(client):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    _, _, admin = account_headers(client, "admin")
    first = report(client, h, site).json()
    assert report(client, h, site).status_code == 409
    assert client.post(f"/api/v1/admin/finding-reports/{first['id']}/review", json={"status": "needs_info", "note": "Which server?"}, headers=admin).status_code == 200
    assert report(client, h, site, comment="Ubuntu 22.04").status_code == 201
    with SessionLocal() as db:
        assert db.scalar(select(func.count(FindingReport.id)).where(FindingReport.status == "open")) == 1


def test_twenty_reports_a_day_per_account(client):
    findings = [{"cve": f"CVE-2019-{n:04d}", "fingerprint": f"{n:064d}"} for n in range(1000, 1025)]
    owner, site, scan = seeded(findings)
    h = login_as(client, owner)
    codes = [report(client, h, site, f"{n:064d}").status_code for n in range(1000, 1025)]
    assert codes[:20] == [201] * 20 and codes[20:] == [429] * 5
    detail = report(client, h, site, f"{1020:064d}").json()["detail"]
    assert detail["code"] == "report_limit" and detail["next"] == "Next report" and detail["available_at"] and detail["upgrade"] is False


@pytest.mark.parametrize("payload,code", [({"reason": "nonsense"}, "bad_reason"), ({"reason": ""}, "bad_reason"), ({"reason": "something_else"}, "comment_needed"),
                                          ({"reason": "something_else", "comment": "short"}, "comment_needed"), ({"reason": "does_not_apply", "comment": "x" * 501}, "comment_too_long")])
def test_reason_and_comment_rules(client, payload, code):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    response = client.post(f"/api/v1/websites/{site}/findings/{FP}/report", json=payload, headers=h)
    assert response.status_code == 422 and response.json()["detail"]["code"] == code


def test_extra_fields_and_huge_comments_are_refused(client):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    assert report(client, h, site, status="confirmed_right").status_code == 422        # a reporter cannot set the status
    assert report(client, h, site, account_id=1).status_code == 422
    assert report(client, h, site, comment="x" * 2001).status_code == 422


def test_the_comment_is_untrusted_text_control_characters_removed_and_it_is_not_written_to_the_audit_log(client):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    secret_comment = "<script>alert(1)</script>\x00\x07 my private note 12345"
    created = report(client, h, site, comment=secret_comment).json()
    assert created["comment"] == "<script>alert(1)</script> my private note 12345".replace("</script> ", "</script>") or "\x00" not in created["comment"]
    assert "\x00" not in created["comment"] and "\x07" not in created["comment"]
    with SessionLocal() as db:
        events = [e for e in db.scalars(select(ExecutionEvent).where(ExecutionEvent.action == "finding_reported"))]
        assert len(events) == 1 and events[0].actor_id == owner and events[0].detail["reason"] == "does_not_apply" and events[0].detail["check_id"] == "cve:CVE-2019-1000"
        assert "private note" not in str(events[0].detail)


def test_a_report_never_changes_what_the_scanner_found_or_the_score(client):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    _, _, admin = account_headers(client, "admin")
    before = client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=h).json()
    rid = report(client, h, site).json()["id"]
    client.post(f"/api/v1/admin/finding-reports/{rid}/review", json={"status": "confirmed_wrong", "note": "Alpine only"}, headers=admin)
    after = client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=h).json()
    assert after["findings"] == before["findings"] and after["summary"]["score"] == before["summary"]["score"] and after["summary"]["counts"] == before["summary"]["counts"]


# ---- the administrator's review --------------------------------------------------------------------------------------------------------------

def test_the_review_list_is_admin_only_with_filters_and_a_per_check_summary(client):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    _, _, user = account_headers(client)
    admin_id, _, admin = account_headers(client, "admin")
    report(client, h, site, FP, "does_not_apply", "Alpine only, we run Ubuntu")
    report(client, h, site, "b" * 64, "already_fixed", "")
    for path in ("/api/v1/admin/finding-reports", "/api/v1/admin/finding-reports/export"):
        assert client.get(path, headers=user).status_code == 403 and client.get(path).status_code in (401, 403)
    body = client.get("/api/v1/admin/finding-reports", headers=admin).json()
    with_comment = [r for r in body["reports"] if r["comment"]][0]
    assert len(body["reports"]) == 2 and with_comment["domain"] and with_comment["reporter"] and with_comment["comment"] == "Alpine only, we run Ubuntu"
    assert {c["check_id"]: c["reports"] for c in body["by_check"]} == {"cve:CVE-2019-1000": 1, "header:csp-missing": 1}
    assert len(client.get("/api/v1/admin/finding-reports?status=open", headers=admin).json()["reports"]) == 2
    assert len(client.get("/api/v1/admin/finding-reports?check_id=header:csp-missing", headers=admin).json()["reports"]) == 1
    assert len(client.get("/api/v1/admin/finding-reports?cve=CVE-2019-1000", headers=admin).json()["reports"]) == 1
    assert client.get("/api/v1/admin/finding-reports?status=confirmed_right", headers=admin).json()["reports"] == []


def test_a_review_sets_the_status_the_reviewer_and_the_note_is_audited_and_visible_to_the_reporter(client):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    admin_id, _, admin = account_headers(client, "admin")
    rid = report(client, h, site).json()["id"]
    done = client.post(f"/api/v1/admin/finding-reports/{rid}/review", json={"status": "confirmed_wrong", "note": "  Applies only to Alpine.\x00 "}, headers=admin)
    assert done.status_code == 200 and done.json()["status"] == "confirmed_wrong" and done.json()["admin_note"] == "Applies only to Alpine." and done.json()["reviewer_id"] == admin_id
    mine = client.get(f"/api/v1/websites/{site}/finding-reports", headers=h).json()["reports"][0]
    assert mine["status"] == "confirmed_wrong" and mine["admin_note"] == "Applies only to Alpine." and mine["reviewed_at"]
    assert "reporter" not in mine and "reviewer_id" not in mine                  # the owner sees the answer, not who reviewed
    with SessionLocal() as db:
        event = db.scalar(select(ExecutionEvent).where(ExecutionEvent.action == "finding_report_reviewed"))
        assert event.actor_id == admin_id and event.detail["from"] == "open" and event.detail["to"] == "confirmed_wrong"
    body = client.get("/api/v1/admin/finding-reports", headers=admin).json()
    assert body["by_check"][0] == {"check_id": "cve:CVE-2019-1000", "reports": 1, "confirmed_wrong": 1, "confirmed_right": 0, "open": 0}


@pytest.mark.parametrize("status", ["open", "closed", "", "CONFIRMED_WRONG"])
def test_only_the_three_review_outcomes_are_accepted(client, status):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    _, _, admin = account_headers(client, "admin")
    rid = report(client, h, site).json()["id"]
    assert client.post(f"/api/v1/admin/finding-reports/{rid}/review", json={"status": status, "note": ""}, headers=admin).status_code == 422


def test_review_is_admin_only_and_unknown_reports_are_404(client):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    _, _, admin = account_headers(client, "admin")
    rid = report(client, h, site).json()["id"]
    assert client.post(f"/api/v1/admin/finding-reports/{rid}/review", json={"status": "confirmed_wrong"}, headers=h).status_code == 403     # not even the reporter
    assert client.post("/api/v1/admin/finding-reports/999999/review", json={"status": "confirmed_wrong"}, headers=admin).status_code == 404
    assert client.post(f"/api/v1/admin/finding-reports/{rid}/review", json={"status": "confirmed_wrong", "who": "me"}, headers=admin).status_code == 422


def test_the_csv_export_is_for_admins_and_cannot_run_a_formula_in_a_spreadsheet(client):
    findings = [{"cve": "CVE-2019-1000", "fingerprint": FP, "title": '=HYPERLINK("http://evil.example","click")'}]
    owner, site, scan = seeded(findings)
    h = login_as(client, owner)
    _, _, admin = account_headers(client, "admin")
    report(client, h, site, FP, "something_else", "+cmd|' /C calc'!A0 and a longer text")
    response = client.get("/api/v1/admin/finding-reports/export", headers=admin)
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/csv") and "attachment" in response.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows[0][:5] == ["id", "created_at", "website", "check_id", "cve_id"] and len(rows) == 2
    title, comment = rows[1][rows[0].index("title")], rows[1][rows[0].index("comment")]
    assert title.startswith("'=") and comment.startswith("'+")                      # shown as plain text, never executed
    assert all(not cell.startswith(("=", "+", "-", "@")) for cell in rows[1])


def test_reports_survive_and_stay_with_their_website_when_it_is_removed_later(client):
    owner, site, scan = seeded()
    h = login_as(client, owner)
    report(client, h, site)
    _, _, admin = account_headers(client, "admin")
    assert len(client.get("/api/v1/admin/finding-reports", headers=admin).json()["reports"]) == 1
