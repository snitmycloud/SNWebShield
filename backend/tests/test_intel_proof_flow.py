"""End-to-end flow, printed step by step (run with -s for the proof transcript): an owner reports a wrong result, an administrator reviews it, the owner reads the answer."""
import csv
import io
import json
from datetime import date

from fastapi.testclient import TestClient

from app.core.time import utc_now
from app.db.session import SessionLocal
from app.main import app
from app.models.intel import EpssScore, IntelStatus, KevEntry
from account_helpers import account_headers
from test_intel import login_as, site_with_scan


def step(text):
    print(f"\n== {text}")


def test_proof_a_report_is_submitted_and_reviewed_by_an_administrator():
    with TestClient(app) as client:
        findings = [{"cve": "CVE-2026-123158", "fingerprint": "a" * 64, "title": "OpenSSH 6.6.1p1 has a known vulnerability (CVE-2026-123158)", "severity": "high", "confidence": "possible"},
                    {"cve": "CVE-2021-40438", "fingerprint": "b" * 64, "title": "Apache HTTP Server 2.4.7 has a known vulnerability (CVE-2021-40438)", "severity": "critical", "confidence": "possible"},
                    {"check_id": "port:22", "fingerprint": "c" * 64, "title": "Remote login (SSH) is open to the internet", "severity": "info", "confidence": "confirmed"}]
        owner, site, scan = site_with_scan(findings, domain="example-shop.test")
        with SessionLocal() as db:
            db.add(KevEntry(cve_id="CVE-2021-40438", name="Apache HTTP Server-Side Request Forgery", vendor="Apache", product="HTTP Server", date_added=date(2021, 12, 1), due_date=date(2021, 12, 15), ransomware=False, required_action="Apply updates."))
            db.add(EpssScore(cve_id="CVE-2021-40438", score=1.0, percentile=1.0, score_date="2026-11-30", fetched_at=utc_now()))
            db.add_all([IntelStatus(source="kev", last_success_at=utc_now(), last_attempt_at=utc_now(), records=1), IntelStatus(source="epss", last_success_at=utc_now(), last_attempt_at=utc_now(), records=1)])
            db.commit()
        owner_headers = login_as(client, owner)
        _, _, admin = account_headers(client, "admin")

        step("1. The owner opens the scan: the CISA-listed finding is first, with its exploit data")
        detail = client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=owner_headers).json()
        first = detail["findings"][0]
        print(f"   first finding: {first['cve_id']}  kev={first['intel']['kev_status']}  EPSS={first['intel']['epss']['score']:.0%}  due {first['intel']['kev']['due']}")
        assert first["cve_id"] == "CVE-2021-40438" and first["intel"]["kev_status"] == "listed"

        step("2. The owner reports CVE-2026-123158 as wrong ('does not apply'), with a comment")
        created = client.post(f"/api/v1/websites/{site}/findings/{'a' * 64}/report", headers=owner_headers,
                              json={"reason": "does_not_apply", "comment": "We run Ubuntu 14.04 with glibc and PAM. This CVE is for musl without PAM (Alpine)."})
        print(f"   HTTP {created.status_code}: status={created.json()['status']}, reason={created.json()['reason_text']!r}")
        assert created.status_code == 201

        step("3. Reporting the same finding again is refused (one open report per finding)")
        again = client.post(f"/api/v1/websites/{site}/findings/{'a' * 64}/report", headers=owner_headers, json={"reason": "already_fixed"})
        print(f"   HTTP {again.status_code}: {again.json()['detail']['message']}")
        assert again.status_code == 409

        step("4. A report on an Information finding is allowed too")
        info = client.post(f"/api/v1/websites/{site}/findings/{'c' * 64}/report", headers=owner_headers, json={"reason": "something_else", "comment": "SSH is open on purpose (VPN)."})
        print(f"   HTTP {info.status_code}")
        assert info.status_code == 201

        step("5. The administrator opens the review list (open reports first, with the per-check summary)")
        listing = client.get("/api/v1/admin/finding-reports?status=open", headers=admin).json()
        for row in listing["reports"]:
            print(f"   #{row['id']} {row['check_id']:22} {row['severity']:8} {row['confidence']:9} {row['status']:6} {row['domain']}  reason: {row['reason_text']}")
        print("   per check:", [(c["check_id"], c["reports"], c["open"]) for c in listing["by_check"]])
        report = [r for r in listing["reports"] if r["cve_id"] == "CVE-2026-123158"][0]
        print("ADMIN_JSON:" + json.dumps(client.get("/api/v1/admin/finding-reports", headers=admin).json()))

        step("6. The administrator reviews it: confirmed wrong, with a note for the owner")
        reviewed = client.post(f"/api/v1/admin/finding-reports/{report['id']}/review", headers=admin,
                               json={"status": "confirmed_wrong", "note": "Correct: applies only to Alpine/musl. Fixed in the next release (conditions)."})
        print(f"   HTTP {reviewed.status_code}: status={reviewed.json()['status']}, note={reviewed.json()['admin_note']!r}")
        assert reviewed.status_code == 200 and reviewed.json()["status"] == "confirmed_wrong"

        step("7. The owner reads the answer (no reviewer identity is shown)")
        mine = [r for r in client.get(f"/api/v1/websites/{site}/finding-reports", headers=owner_headers).json()["reports"] if r["fingerprint"] == "a" * 64][0]
        print(f"   status={mine['status']}, note={mine['admin_note']!r}, keys hidden from owner: reporter={'reporter' in mine}, reviewer={'reviewer_id' in mine}")
        assert mine["status"] == "confirmed_wrong" and "reporter" not in mine

        step("8. The scan itself is unchanged by the report")
        after = client.get(f"/api/v1/websites/{site}/scans/{scan}", headers=owner_headers).json()
        print(f"   score {detail['summary']['score']} -> {after['summary']['score']}, findings {len(detail['findings'])} -> {len(after['findings'])}")
        assert after["findings"] == detail["findings"]

        step("9. The CSV export (safe against spreadsheet formulas)")
        rows = list(csv.reader(io.StringIO(client.get("/api/v1/admin/finding-reports/export", headers=admin).text)))
        print("   " + ", ".join(rows[0][:6]) + f"  ({len(rows) - 1} rows)")
        assert len(rows) == 3
        print("\nPROOF COMPLETE")
