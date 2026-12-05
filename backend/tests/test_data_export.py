"""Download my data: only the account's own records, no secrets, password and two-factor, three a day."""
import io
import json
import zipfile

from sqlalchemy import select

from app.core.time import utc_now
from app.db.base import Base
from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.mfa import AccountMfa
from app.models.security import AuthEvent
from app.models.website import Website
from app.services import data_export
from account_helpers import PASSWORD, account_headers, enroll_mfa, totp_now
from test_monitor import add_finding, add_scan, client, verified_site  # noqa: F401  (client is a fixture)
from test_webhooks import URL, business, public_dns  # noqa: F401  (public_dns fakes the DNS lookup)

X = "/api/v1/auth/export-data"
OWNING = {"owner_id", "account_id", "actor_id", "admin_id", "website_id", "scan_id", "webhook_id"}
STAFF_ONLY = {   # the retired client / assessment records: written by staff, not owned by a self-service account
    "website_authorizations", "assessment_requests", "authorization_audit_events", "authorization_evidence", "monitoring_incidents", "evidence_events",
    "monitoring_consents", "port_watch_changes", "port_watches", "vapt_reports", "vapt_report_events", "monitoring_configs", "vulnerabilities",
    "vulnerability_ingestions", "remediation_events", "vulnerability_events", "notification_deliveries"}


def download(client, headers, password=PASSWORD, code=""):
    return client.post(X, headers=headers, json={"password": password, "code": code})


def unzip(response):
    archive = zipfile.ZipFile(io.BytesIO(response.content))
    return {name: archive.read(name) for name in archive.namelist()}


def test_it_holds_the_accounts_own_records_and_no_secrets(client):
    owner, email, headers, site, domain, made = business(client)
    scan = add_scan(site, owner, when=utc_now())
    add_finding(scan, severity="high", check_id="exposed:a:/a")
    other, other_email, other_headers, other_site, other_domain = verified_site(client)
    add_finding(add_scan(other_site, other, when=utc_now()), severity="low", check_id="exposed:b:/b")
    client.put("/api/v1/branding", headers=headers, json={"company_name": "Acme Security"})
    got = download(client, headers)
    assert got.status_code == 200 and got.headers["content-type"] == "application/zip"
    assert got.headers["content-disposition"].startswith("attachment; filename=snwebshield-data-") and "no-store" in got.headers["cache-control"]
    files = unzip(got)
    assert json.loads(files["account.json"])["email"] == email
    assert [w["domain"] for w in json.loads(files["websites.json"])] == [domain]
    [name] = [n for n in files if n.startswith(f"websites/{site}/scans/")]
    assert [f["check_id"] for f in json.loads(files[name])["findings"]] == ["exposed:a:/a"]
    assert json.loads(files["alert_webhooks.json"])[0]["url_host"] == "hooks.customer.example.com"
    assert json.loads(files["report_branding.json"])[0]["company_name"] == "Acme Security"
    everything = b"\n".join(files.values()).decode()
    with SessionLocal() as db:
        account = db.get(Admin, owner)
        secret_values = [account.password_hash, db.get(Website, site).verification_token, made["secret"], URL, "abc123token", headers["X-CSRF-Token"],
                         headers["Cookie"].split("=", 1)[1]]
    for value in [v for v in secret_values if v] + [other_domain, other_email]:
        assert value not in everything, value[:12]
    for word in ("password_hash", "token_sha256", "secret_encrypted", "url_encrypted", "claim_token", "verification_token", "code_sha256"):
        assert f'"{word}"' not in everything, word


def test_two_factor_secrets_stay_out_and_a_code_is_needed(client):
    owner, _, headers = account_headers(client)
    with SessionLocal() as db:
        enroll_mfa(db, owner)
        db.commit()
        encrypted = db.get(AccountMfa, owner).secret_encrypted
    assert download(client, headers).status_code == 400
    got = download(client, headers, code=totp_now())
    assert got.status_code == 200 and encrypted not in b"".join(unzip(got).values()).decode()


def test_the_password_is_needed_and_it_is_limited_and_audited(client):
    owner, _, headers = account_headers(client)
    assert download(client, headers, password="wrong-password-123!").status_code == 400
    for _ in range(3):
        assert download(client, headers).status_code == 200
    limited = download(client, headers)
    assert limited.status_code == 429 and limited.json()["detail"]["available_at"]
    with SessionLocal() as db:
        assert len(list(db.scalars(select(AuthEvent.id).where(AuthEvent.admin_id == owner, AuthEvent.event_type == "data_exported")))) == 3


def test_it_needs_a_session_and_csrf(client):
    _, _, headers = account_headers(client)
    client.cookies.clear()
    assert download(client, {"Cookie": headers["Cookie"]}).status_code == 403
    assert download(client, {}).status_code in (401, 403)


def test_every_table_that_belongs_to_an_account_or_website_is_exported_or_left_out_on_purpose():
    owned = {t.name for t in Base.metadata.sorted_tables if OWNING & {c.name for c in t.columns}}
    missing = owned - set(data_export.EXPORTED) - set(data_export.LEFT_OUT) - STAFF_ONLY
    assert missing == set()
    forbidden = ("hash", "sha256", "secret", "encrypted", "claim_token", "verification_token", "verification_result")
    for table, (model, columns) in data_export.EXPORTED.items():
        assert model.__tablename__ == table
        assert not [c for c in columns.split() if any(word in c for word in forbidden)], table
