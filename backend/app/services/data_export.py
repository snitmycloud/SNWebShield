""""Download my data": a ZIP of JSON files with everything stored about one account and its websites.

Only the columns named here are exported. Password and token hashes, two-factor secrets and backup codes, encryption keys, webhook addresses
and signing secrets, website verification codes and internal claim tokens are never selected. Every table that belongs to an account or a
website is either in EXPORTED or in LEFT_OUT with the reason (a test fails when a new one is in neither)."""
from datetime import date, datetime
import json
import tempfile
import zipfile

from sqlalchemy import select

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.admin import Admin, EmailChange
from app.models.billing import Invoice, Payment, Subscription
from app.models.branding import ReportBranding
from app.models.intel import FindingReport, KevAlerted
from app.models.jobs import ExecutionEvent
from app.models.mfa import AccountMfa
from app.models.scan import FindingRecheck, FindingState, Scan, ScanFinding, ScanObservation, ScanPort, ScanTechnology
from app.models.security import AuthEvent
from app.models.session import AccountSession
from app.models.watch import Alert, AlertPreference, ScoreHistory, UptimeCheck, UptimeState
from app.models.webhook import AlertWebhook, AlertWebhookDelivery
from app.models.website import Website
from app.services import branding

# table -> (model, columns)
ACCOUNT = "id email full_name role plan is_active created_at email_verified_at last_login_at password_changed_at plan_choice_deadline"
EXPORTED = {
    "websites": (Website, "id name url domain platform environment hosting_provider hosting_override notes verification_method verification_status "
                          "verified_at verification_checked_at removed_at read_only created_at"),
    "scans": (Scan, "id website_id scan_type trigger status requested_at started_at ended_at resolved_ip result message"),
    "scan_findings": (ScanFinding, "fingerprint kind check_id title location port severity confidence group you_have you_should_have cve_id cvss_score "
                                   "cvss_vector affected_range first_fixed why how_to_fix evidence caveat sources details"),
    "scan_ports": (ScanPort, "port state service product version banner details"),
    "scan_technologies": (ScanTechnology, "name category version source evidence port"),
    "scan_observations": (ScanObservation, "kind key status data"),
    "finding_states": (FindingState, "website_id fingerprint check_id title location severity status first_seen_at last_seen_at fixed_at fixed_how "
                                     "reopened_at reopened_count accepted_reason accepted_at accepted_days accepted_until"),
    "finding_rechecks": (FindingRecheck, "scan_id website_id fingerprint check_id requested_at outcome detail"),
    "finding_reports": (FindingReport, "website_id scan_id fingerprint check_id cve_id title severity confidence reason comment status created_at reviewed_at"),
    "score_history": (ScoreHistory, "website_id scan_id scored_at score grade counts incomplete"),
    "uptime_checks": (UptimeCheck, "website_id checked_at ok status_code response_ms scheme error"),
    "uptime_states": (UptimeState, "website_id consecutive_failures is_down down_since last_checked_at last_ok_at cert_checked_at cert_not_after cert_subject"),
    "kev_alerted": (KevAlerted, "website_id cve_id alerted_at"),
    "alerts": (Alert, "website_id alert_type created_at channel subject message link read_at delivered"),
    "alert_preferences": (AlertPreference, "alert_type enabled"),
    "alert_webhooks": (AlertWebhook, "id kind label url_host alert_types created_at"),
    "alert_webhook_deliveries": (AlertWebhookDelivery, "webhook_id website_id alert_type payload status attempts response_status error created_at finished_at"),
    "report_branding": (ReportBranding, "company_name logo_type powered_by updated_at"),
    "subscriptions": (Subscription, "plan interval razorpay_subscription_id status current_period_end cancel_at_period_end pending_plan pending_interval "
                                    "grace_until created_at updated_at ended_at"),
    "payments": (Payment, "razorpay_payment_id amount_paise currency status created_at"),
    "invoices": (Invoice, "number issued_at amount_paise details"),
    "email_changes": (EmailChange, "new_email requested_at expires_at old_confirmed_at new_confirmed_at"),
    "account_sessions": (AccountSession, "created_at last_seen_at expires_at ended_at end_reason client_ip user_agent"),
    "auth_events": (AuthEvent, "occurred_at event_type client_ip reason"),
    "execution_events": (ExecutionEvent, "occurred_at action resource_id"),
    "account_mfa": (AccountMfa, "enabled_at created_at"),
}
LEFT_OUT = {
    "account_tokens": "single-use email links (only their hashes are stored)",
    "login_challenges": "half-finished sign-ins (hashes only)",
    "mfa_backup_codes": "hashes of backup codes",
    "revoked_tokens": "ids of ended sign-ins from before cookie sessions",
}
README = f"""{settings.brand_name}: your data

One JSON file per kind of record. Times are UTC. Scan details are under websites/<website id>/scans/.
Not included, on purpose: passwords, sign-in and email-link tokens, two-factor secrets and backup codes, webhook addresses and signing
secrets (only the host name is listed), website verification codes and server keys.
"""


def _plain(value):
    if isinstance(value, datetime):
        return as_utc(value).isoformat()
    return value.isoformat() if isinstance(value, date) else str(value)


def _rows(db, table: str, *where) -> list[dict]:
    model, columns = EXPORTED[table]
    names = columns.split()
    query = select(*(getattr(model, name) for name in names)).where(*where)
    return [dict(zip(names, row)) for row in db.execute(query)]


def build(db, account: Admin):
    """A file object, positioned at the start, holding the ZIP."""
    out = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        def put(name, data):
            archive.writestr(name, json.dumps(data, indent=1, ensure_ascii=False, default=_plain))

        me = account.id
        sites = select(Website.id).where(Website.owner_id == me)
        archive.writestr("README.txt", README)
        put("account.json", {**{name: getattr(account, name) for name in ACCOUNT.split()}, "exported_at": utc_now(),
                             "two_factor": _rows(db, "account_mfa", AccountMfa.account_id == me, AccountMfa.enabled_at.is_not(None))})
        for table, model in (("alert_preferences", AlertPreference), ("alert_webhooks", AlertWebhook), ("subscriptions", Subscription),
                             ("payments", Payment), ("invoices", Invoice), ("email_changes", EmailChange), ("account_sessions", AccountSession)):
            put(f"{table}.json", _rows(db, table, model.account_id == me))
        put("alert_webhook_deliveries.json", _rows(db, "alert_webhook_deliveries",
                                                    AlertWebhookDelivery.webhook_id.in_(select(AlertWebhook.id).where(AlertWebhook.account_id == me))))
        put("sign_in_history.json", _rows(db, "auth_events", AuthEvent.admin_id == me))
        put("activity.json", _rows(db, "execution_events", ExecutionEvent.actor_id == me))
        put("alerts.json", _rows(db, "alerts", Alert.owner_id == me))
        put("finding_reports.json", _rows(db, "finding_reports", FindingReport.account_id == me))
        put("report_branding.json", _rows(db, "report_branding", ReportBranding.account_id == me))
        logo = branding.stored_logo(db.get(ReportBranding, me))
        if logo:
            archive.writestr("report_logo." + ("png" if logo[1] == "image/png" else "jpg"), logo[0])
        put("websites.json", _rows(db, "websites", Website.owner_id == me))
        for table, model in (("finding_states", FindingState), ("finding_rechecks", FindingRecheck), ("score_history", ScoreHistory),
                             ("uptime_checks", UptimeCheck), ("uptime_states", UptimeState), ("kev_alerted", KevAlerted)):
            put(f"{table}.json", _rows(db, table, model.website_id.in_(sites)))
        for scan in _rows(db, "scans", Scan.owner_id == me):      # one file per scan, so the whole history is never held in memory at once
            for table, model in (("scan_findings", ScanFinding), ("scan_ports", ScanPort), ("scan_technologies", ScanTechnology), ("scan_observations", ScanObservation)):
                scan[table.removeprefix("scan_")] = _rows(db, table, model.scan_id == scan["id"])
            put(f"websites/{scan['website_id']}/scans/{scan['id']}.json", scan)
    out.seek(0)
    return out
