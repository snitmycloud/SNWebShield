"""Alert settings (per account) and the admin worker-health page."""
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import get_current_account, require_platform_admin
from app.core.time import utc_now
from app.db.session import get_db
from app.models.admin import Admin
from app.models.jobs import ExecutionEvent
from app.services import alerts, notifications, plans, scan_health, worker_health
from app.services import limits
from app.services.scans import _day_start

router = APIRouter(tags=["Alerts"])
TEST_ALERTS_PER_DAY = 5


class PreferenceChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


@router.get("/alerts/preferences")
def read_preferences(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    from app.services import mailer
    return {"alerts": alerts.preferences(db, account), "email_included": "email" in plans.get(account.plan).get("alerts", ["email"]),
            "delivery": mailer.channel(), "email": account.email}


@router.put("/alerts/preferences/{alert_type}")
def change_preference(alert_type: str, payload: PreferenceChange, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    try:
        alerts.set_preference(db, account, alert_type, payload.enabled)
    except ValueError:
        raise HTTPException(404, "Unknown alert type")
    db.commit()
    return {"alerts": alerts.preferences(db, account)}


@router.post("/alerts/test")
def send_test_alert(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    """'Send me a test alert': one email to the account's own address (the outbox folder until SMTP is set up)."""
    used = db.scalar(select(func.count()).select_from(ExecutionEvent).where(
        ExecutionEvent.action == "alert_test_sent", ExecutionEvent.actor_id == account.id, ExecutionEvent.occurred_at >= _day_start(utc_now()))) or 0
    if used >= TEST_ALERTS_PER_DAY:
        raise limits.refused(429, "test_alert_limit", limits.info(
            "test_alerts", f"You've sent today's {TEST_ALERTS_PER_DAY} test alerts.", next="Next test alert", available_at=limits.next_utc_day()))
    channel = alerts.send_test(db, account)
    db.commit()
    return {"sent": True, "channel": channel}


class ReadUpTo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    up_to: int


@router.get("/notifications")
def my_notifications(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    return notifications.listing(db, account.id)


@router.post("/notifications/read-all")
def read_all_notifications(payload: ReadUpTo, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    notifications.mark_all_read(db, account.id, payload.up_to)
    db.commit()
    return notifications.listing(db, account.id)


@router.post("/notifications/{notification_id}/read")
def read_notification(notification_id: int, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    if not notifications.mark_read(db, account.id, notification_id):
        raise HTTPException(404, "Notification not found")
    db.commit()
    return notifications.listing(db, account.id)


@router.get("/admin/workers")
def worker_status(admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    """Administrator only: is each background role running (judged by the server clock)."""
    return worker_health.status(db)


@router.get("/admin/scan-health")
def scan_health_report(days: int = Query(default=7, ge=1, le=30), admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    """Administrator only: scan outcomes, checks that did not finish, and failed background operations."""
    return scan_health.report(db, days=days)


@router.get("/admin/site-check")
def site_prices_check(admin: Admin = Depends(require_platform_admin)):
    """Administrator only: do the prices on the built landing page match plans.json? (Checkout always uses plans.json.)"""
    from app.services import site_check
    return site_check.check()
