"""Email alerts (spec section 7), in plain language.

Every alert has the website name in the subject, one clear "What to do" line, a link to the place in the app, and a link to turn
that alert type off in Settings. The same alert (same website, type and key) is raised at most once per ALERT_REPEAT_HOURS (24 h).
Every alert is recorded for the notification bell in the app. An account can turn the EMAIL of each type on or off. Until SMTP is configured the
mailer writes each email to the outbox folder (see mailer.py).

Types (the on/off switches in Settings):
  new_open_port         a port is open that the last scan did not find
  new_serious_finding   a new Critical or High finding
  certificate_expiring  the certificate ends within 14 days
  site_down_up          the website is down (2 checks in a row) and when it is back
  verification_lost     ownership could no longer be proved, so scans are paused
  risk_expiring         an accepted risk ends within 7 days
"""
from datetime import timedelta
import hashlib

from sqlalchemy import select

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.admin import Admin
from app.models.watch import Alert, AlertPreference
from app.models.website import Website
from app.services import job_engine as engine
from app.services import mailer, plans, webhooks

ALERT_TYPES = {
    "new_open_port": {"label": "A new open port", "help": "A port is open that the last scan did not find."},
    "new_serious_finding": {"label": "A new Critical or High finding", "help": "A scan found a serious problem that was not there before."},
    "certificate_expiring": {"label": "Certificate ending soon", "help": "Your website's certificate ends within 14 days."},
    "site_down_up": {"label": "Website down, and back up", "help": "Your website did not answer 2 checks in a row, and when it answers again."},
    "verification_lost": {"label": "Ownership no longer proved", "help": "We could not prove you still own the website, so scans are paused."},
    "risk_expiring": {"label": "Accepted risk ending soon", "help": "A risk you accepted ends within 7 days."},
    "known_exploited_finding": {"label": "An actively exploited problem was found", "help": "A scan confirmed a problem that attackers are using in the real world (CISA list). One email for each."},
    "known_exploited_may_apply": {"label": "Actively exploited issues may apply", "help": "One email a day per website when software versions match issues attackers are using in the real world. Check whether they apply."},
}


SEVERITIES = ("critical", "high", "medium", "low", "info")      # worst first


def worst(values) -> str:
    return min((v for v in values if v in SEVERITIES), key=SEVERITIES.index, default="medium")


def website_name(website: Website) -> str:
    return website.name or website.domain or f"website {website.id}"


def settings_link(alert_type: str) -> str:
    return f"{settings.public_app_url.rstrip('/')}/#/settings/alerts/{alert_type}"


def website_link(website: Website, finding: str | None = None) -> str:
    base = f"{settings.public_app_url.rstrip('/')}/#/websites/{website.id}"
    return f"{base}/findings/{finding}" if finding else base


def key_for(*parts) -> str:
    """A short stable key for 'the same alert' (for example the set of new ports)."""
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:32]


def enabled(db, account_id: int, alert_type: str) -> bool:
    row = db.scalar(select(AlertPreference).where(AlertPreference.account_id == account_id, AlertPreference.alert_type == alert_type))
    return True if row is None else bool(row.enabled)


def preferences(db, account: Admin) -> list[dict]:
    chosen = {p.alert_type: p.enabled for p in db.scalars(select(AlertPreference).where(AlertPreference.account_id == account.id))}
    return [{"type": key, "label": meta["label"], "help": meta["help"], "enabled": chosen.get(key, True)} for key, meta in ALERT_TYPES.items()]


def set_preference(db, account: Admin, alert_type: str, on: bool) -> None:
    if alert_type not in ALERT_TYPES:
        raise ValueError("unknown_alert_type")
    row = db.scalar(select(AlertPreference).where(AlertPreference.account_id == account.id, AlertPreference.alert_type == alert_type))
    if row is None:
        db.add(AlertPreference(account_id=account.id, alert_type=alert_type, enabled=bool(on)))
    else:
        row.enabled = bool(on)
    engine.event(db, "alert_preference_changed", actor_id=account.id, detail={"alert_type": alert_type, "enabled": bool(on)})


def compose(website: Website, alert_type: str, headline: str, what: str, do: str, link: str, extra: list[str] | None = None) -> tuple[str, str]:
    name = website_name(website)
    subject = f"[{name}] {headline}"[:200]
    lines = [f"Hello,", "", f"About your website {name}:", "", what, ""]
    lines += list(extra or []) + ([""] if extra else [])
    lines += [f"What to do: {do}", "", f"See it in {settings.brand_name}: {link}", "",
              "You get this email because alerts are on for your account.",
              f"Turn off this kind of alert: {settings_link(alert_type)}", "", f"{settings.brand_name}"]
    return subject, "\n".join(lines)


def raise_alert(db, website: Website, alert_type: str, key: str, *, headline: str, what: str, do: str, link: str | None = None,
                extra: list[str] | None = None, window_hours: int | None = None, now=None, severity: str = "medium") -> Alert | None:
    """Record one alert for the bell, and email it unless email is off for this type or plan. None when the same alert was already
    raised inside the window (or there is nobody to tell)."""
    if alert_type not in ALERT_TYPES:
        raise ValueError("unknown_alert_type")
    now = now or utc_now()
    owner = db.get(Admin, website.owner_id) if website.owner_id else None
    if owner is None or not owner.running or website.removed_at is not None:
        return None
    window = timedelta(hours=window_hours or settings.alert_repeat_hours)
    seen = db.scalar(select(Alert.id).where(Alert.website_id == website.id, Alert.alert_type == alert_type, Alert.alert_key == key,
                                            Alert.created_at >= now - window).limit(1))
    if seen is not None:
        return None
    target = link or website_link(website)
    subject, body = compose(website, alert_type, headline, what, do, target, extra)
    email = "email" in plans.get(owner.plan).get("alerts", ["email"]) and enabled(db, owner.id, alert_type)
    record = Alert(website_id=website.id, owner_id=owner.id, alert_type=alert_type, alert_key=key, created_at=now,
                   channel=mailer.channel() if email else "off", subject=subject, delivered=False,
                   message="\n".join([what, *(extra or []), f"What to do: {do}"]), link=target[target.find("#"):][:300] if "#" in target else None)
    if email:
        try:
            mailer.send(owner.email, subject, body)
            record.delivered = True
        except Exception as error:   # a mail problem must never stop the scan or the monitor; it is recorded and the alert is not retried for 24 h
            record.error = type(error).__name__[:80]
    db.add(record)
    if email:
        engine.event(db, "alert_sent" if record.delivered else "alert_failed", resource_id=website.id, actor_id=None,
                     detail={"alert_type": alert_type, "channel": record.channel, "domain": website.domain})
    db.flush()
    webhooks.queue(db, owner, website, alert_type, headline, target, now, severity)      # sent by the monitor role; the email switch does not matter
    return record


def send_test(db, account: Admin) -> str:
    """A test email to the account's own address (Settings: 'Send me a test alert'). Goes to the outbox until SMTP is set up."""
    subject = f"[{settings.brand_short}] Test alert"
    body = (f"Hello,\n\nThis is a test alert from {settings.brand_name}. Real alerts look like this one: the website name in the subject, "
            "what happened, one line saying what to do, and a link.\n\nWhat to do: nothing. This is only a test.\n\n"
            f"See {settings.brand_name}: {settings.public_app_url}\n\nChange which alerts you get: {settings.public_app_url.rstrip('/')}/#/settings\n\n{settings.brand_name}")
    channel = mailer.send(account.email, subject, body)
    engine.event(db, "alert_test_sent", actor_id=account.id, detail={"channel": channel})
    return channel


# --- alerts raised from a finished scan --------------------------------------------------------------------------------------------------------

def after_scan(db, scan, now=None) -> dict:
    """New open port and new Critical/High finding, compared with the website's previous scan. The first scan raises nothing."""
    from app.models.scan import ScanPort
    from app.services import comparison, finding_states
    website = db.get(Website, scan.website_id)
    sent = {"ports": 0, "findings": 0}
    if website is None or scan.scan_type == "recheck" or scan.status not in ("completed", "incomplete"):
        return sent
    before = comparison.previous_scan(db, scan)
    if before is None:
        return sent
    now_steps, old_steps = (scan.result or {}).get("steps") or {}, (before.result or {}).get("steps") or {}
    if now_steps.get("ports", {}).get("state") == "ok" and old_steps.get("ports", {}).get("state") == "ok":
        opened = lambda s: {p.port for p in db.scalars(select(ScanPort).where(ScanPort.scan_id == s.id, ScanPort.state == "open"))}
        new_ports = sorted(opened(scan) - opened(before))
        if new_ports:
            names = ", ".join(str(p) for p in new_ports[:10])
            if raise_alert(db, website, "new_open_port", key_for("ports", *new_ports), headline=f"New open port: {names}",
                           what=f"The latest scan found {'a port' if len(new_ports) == 1 else 'ports'} open that the scan before did not: {names}.",
                           do="If you did not expect this, close the port in your firewall or stop the service that uses it. If you did, no action is needed.",
                           severity="medium", now=now):
                sent["ports"] = 1
    data = comparison.compare(db, scan)
    is_serious = lambda f: f["severity"] in ("critical", "high") and f["confidence"] == "confirmed"
    changed = [f for f in data["new"] if is_serious(f)]
    # Newly published vulnerability data still deserves an email, but it is not described as a change on the website.
    serious = changed + [f for f in data.get("updated_rules", []) if is_serious(f)]
    if serious:
        top = serious[0]
        extra = [f"- {f['severity'].capitalize()}: {f['title']}" for f in serious[:5]]
        if raise_alert(db, website, "new_serious_finding", key_for("findings", *sorted(f["fingerprint"] for f in serious)),
                       headline=f"{len(serious)} new serious finding{'s' if len(serious) != 1 else ''}",
                       what=("The latest scan found serious problems that were not there before:" if changed else
                             "Our rules or vulnerability data were updated and now report serious problems that earlier scans did not list. Your website itself may not have changed:"), extra=extra,
                       do="Open the finding, read how to fix it, fix it, then use \"Re-scan to confirm fix\".",
                       link=website_link(website, top["fingerprint"]), severity=worst(f["severity"] for f in serious), now=now):
            sent["findings"] = 1
    return sent


def kev_after_scan(db, scan, now=None) -> dict:
    """Actively exploited issues (CISA KEV) among the open findings of a finished scan.
    A CONFIRMED match gets its own alert. Matches still under "Needs checking" (an old server can match many) are ONE grouped alert per website per day.
    A match is announced once (kev_alerted): the same known issue is not mailed again every day. Without fresh KEV data nothing is claimed."""
    from app.models.intel import KevAlerted
    from app.models.scan import ScanFinding
    from app.services import finding_states, intel
    now = now or utc_now()
    sent = {"confirmed": 0, "grouped": 0}
    website = db.get(Website, scan.website_id)
    if website is None or scan.scan_type == "recheck" or scan.status not in ("completed", "incomplete"):
        return sent
    rows = list(db.scalars(select(ScanFinding).where(ScanFinding.scan_id == scan.id, ScanFinding.cve_id.is_not(None))))
    states = finding_states.states_for(db, website.id)
    rows = [r for r in rows if not (states.get(r.fingerprint) and (states[r.fingerprint].status in finding_states.SET_ASIDE or finding_states.accepted_active(states[r.fingerprint], now)))]
    info = intel.annotate(db, [r.cve_id for r in rows], now)
    matches = [r for r in rows if info.get(r.cve_id, {}).get("kev_status") == "listed"]
    if not matches:
        return sent
    told = set(db.scalars(select(KevAlerted.cve_id).where(KevAlerted.website_id == website.id)))
    fresh = {r.cve_id: r for r in matches if r.cve_id not in told}.values()
    confirmed = [r for r in fresh if r.confidence == "confirmed"]
    possible = [r for r in fresh if r.confidence != "confirmed"]

    def mark(cves):
        for cve in cves:
            db.merge(KevAlerted(website_id=website.id, cve_id=cve, alerted_at=now))

    for row in confirmed:
        kev = info[row.cve_id]["kev"] or {}
        extra = [f"Reference: {row.cve_id}"] + ([f"CISA asks to fix it by {kev['due']}."] if kev.get("due") else []) + (["It has been used in ransomware attacks."] if kev.get("ransomware") else [])
        if raise_alert(db, website, "known_exploited_finding", key_for("kev", row.cve_id), headline=f"Actively exploited problem: {row.title}"[:120],
                       what=f"A scan found a problem that attackers are using in the real world (it is on the US cybersecurity agency CISA's list): {row.title}.",
                       extra=extra, do="Fix this one first: open the finding, follow how to fix it, then use \"Re-scan to confirm fix\".",
                       link=website_link(website, row.fingerprint), severity=row.severity, now=now):
            mark([row.cve_id])
            sent["confirmed"] += 1
    if possible:
        names = [f"- {r.cve_id}: {(info[r.cve_id]['kev'] or {}).get('name') or r.title}" for r in possible[:5]]
        names += [f"- and {len(possible) - 5} more"] if len(possible) > 5 else []
        count = len(possible)
        if raise_alert(db, website, "known_exploited_may_apply", key_for("kev-group", now.date().isoformat()),
                       headline=f"{count} actively exploited issue{'s' if count != 1 else ''} may apply to your server",
                       what="The latest scan found software versions that match issues attackers are using in the real world (CISA's list). We cannot be sure they apply to your server, "
                            "for example because your system may have fixed them without changing the version number.",
                       extra=names, do="Check whether they apply (each finding says how), and fix the ones that do. Fix these first.",
                       link=website_link(website), severity=worst(r.severity for r in possible), now=now):
            mark([r.cve_id for r in possible])
            sent["grouped"] = 1
    return sent


# --- sweeps (run by the monitor role) -----------------------------------------------------------------------------------------------------------

def sweep_verification_lost(db, now=None) -> int:
    count = 0
    for website in db.scalars(select(Website).where(Website.verification_status == "lost", Website.removed_at.is_(None), Website.owner_id.is_not(None))):
        if raise_alert(db, website, "verification_lost", "lost", headline="We can no longer prove you own this website",
                       what="We checked again and could not find your ownership proof, so scans of this website are paused.",
                       do="Put the verification record or file back (or add it again), then press \"Check now\" on the website page.", severity="medium", now=now):
            count += 1
    return count


def sweep_risk_expiring(db, now=None) -> int:
    from app.models.scan import FindingState
    from app.services import finding_states
    now = now or utc_now()
    count = 0
    limit = now + timedelta(days=finding_states.REVIEW_SOON_DAYS)
    for state in db.scalars(select(FindingState).where(FindingState.status == "open", FindingState.accepted_until.is_not(None),
                                                      FindingState.accepted_until > now, FindingState.accepted_until <= limit)):
        website = db.get(Website, state.website_id)
        until = as_utc(state.accepted_until)
        if website and raise_alert(db, website, "risk_expiring", key_for(state.fingerprint, until.date()), window_hours=24 * 8,
                                   headline="An accepted risk ends soon",
                                   what=f"You accepted the risk \"{state.title}\" and it ends on {until.date().isoformat()}. After that it counts in your score again.",
                                   do="Fix it, or open it and accept the risk again with a new reason.",
                                   link=website_link(website, state.fingerprint), severity=state.severity, now=now):
            count += 1
    return count
