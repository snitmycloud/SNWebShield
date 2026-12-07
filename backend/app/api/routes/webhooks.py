"""Settings > Webhooks. Own webhooks only (someone else's id is "not found"). The address and the secret are never returned again."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import get_current_account, get_current_session
from app.core.time import utc_now
from app.db.session import get_db
from app.models.admin import Admin
from app.models.jobs import ExecutionEvent
from app.models.webhook import AlertWebhook, AlertWebhookDelivery
from app.services import alerts, limits, reconfirm, webhooks
from app.services import job_engine as engine
from app.services.scans import _day_start

router = APIRouter(prefix="/webhooks", tags=["Webhooks"])
TESTS_PER_DAY = 5


class NewWebhook(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str = Field(max_length=10)
    label: str = Field(default="", max_length=60)
    url: str = Field(max_length=500)
    alert_types: list[str] = Field(max_length=20)


class Types(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_types: list[str] = Field(max_length=20)


def _require(account: Admin) -> None:
    if not webhooks.included(account):
        details = limits.info("webhooks", "Webhooks are part of the Business plan.", upgrade=True)
        raise limits.refused(402, "plan_feature", details)
    if not webhooks.key_ready():
        raise HTTPException(503, {"code": "webhooks_unavailable", "message": webhooks.KEY_MISSING})


def _own(db, account: Admin, webhook_id: int) -> AlertWebhook:
    hook = webhooks.mine(db, account.id, webhook_id)
    if hook is None:
        raise HTTPException(404, "Webhook not found")
    return hook


def _listing(db, account: Admin) -> dict:
    rows = db.scalars(select(AlertWebhook).where(AlertWebhook.account_id == account.id).order_by(AlertWebhook.id))
    return {"included": webhooks.included(account), "available": webhooks.key_ready(), "max": webhooks.MAX_PER_ACCOUNT,
            "types": [{"type": k, "label": v["label"]} for k, v in alerts.ALERT_TYPES.items()], "webhooks": [webhooks.view(h) for h in rows]}


@router.get("")
def my_webhooks(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    return _listing(db, account)


@router.post("", status_code=201)
def add_webhook(payload: NewWebhook, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    account, signed_in = session
    _require(account)
    reconfirm.require(db, account.id, signed_in.id)
    try:
        hook, secret = webhooks.add(db, account, payload.kind, payload.label, payload.url, payload.alert_types)
    except webhooks.WebhookError as error:
        raise HTTPException(422, {"code": "webhook_not_accepted", "message": str(error)}) from None
    engine.event(db, "webhook_added", actor_id=account.id, detail={"webhook": hook.id, "kind": hook.kind, "host": hook.url_host})
    db.commit()
    return {**_listing(db, account), "created": hook.id, "secret": secret}


@router.put("/{webhook_id}/types")
def change_types(webhook_id: int, payload: Types, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    account, signed_in = session
    _require(account)
    hook = _own(db, account, webhook_id)
    reconfirm.require(db, account.id, signed_in.id)
    chosen = set(payload.alert_types)
    if not chosen or chosen - set(alerts.ALERT_TYPES):
        raise HTTPException(422, {"code": "webhook_not_accepted", "message": "Choose at least one alert type from the list."})
    hook.alert_types = [t for t in alerts.ALERT_TYPES if t in chosen]
    engine.event(db, "webhook_changed", actor_id=account.id, detail={"webhook": hook.id, "alert_types": hook.alert_types})
    db.commit()
    return _listing(db, account)


@router.post("/{webhook_id}/remove")
def remove_webhook(webhook_id: int, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    account, signed_in = session
    hook = _own(db, account, webhook_id)      # removing is always allowed, also after a downgrade
    reconfirm.require(db, account.id, signed_in.id)
    engine.event(db, "webhook_removed", actor_id=account.id, detail={"webhook": hook.id, "host": hook.url_host})
    webhooks.remove(db, hook)
    db.commit()
    return _listing(db, account)


@router.post("/{webhook_id}/secret")
def new_secret(webhook_id: int, session: tuple = Depends(get_current_session), db: Session = Depends(get_db)):
    """Replace a generic webhook's signing secret. The new one is in this answer only; the old one stops working at once."""
    account, signed_in = session
    _require(account)
    hook = _own(db, account, webhook_id)
    reconfirm.require(db, account.id, signed_in.id)
    if hook.kind != "generic":
        raise HTTPException(422, {"code": "webhook_not_accepted", "message": "Only generic webhooks have a signing secret."})
    secret = webhooks.new_secret(hook)
    engine.event(db, "webhook_secret_replaced", actor_id=account.id, detail={"webhook": hook.id})
    db.commit()
    return {**_listing(db, account), "secret": secret}


@router.post("/{webhook_id}/test")
def test_webhook(webhook_id: int, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    _require(account)
    hook = _own(db, account, webhook_id)
    now = utc_now()
    used = db.scalar(select(func.count()).select_from(ExecutionEvent).where(
        ExecutionEvent.action == "webhook_test_sent", ExecutionEvent.actor_id == account.id, ExecutionEvent.occurred_at >= _day_start(now))) or 0
    if used >= TESTS_PER_DAY:
        raise limits.refused(429, "webhook_test_limit", limits.info(
            "webhook_tests", f"You've sent today's {TESTS_PER_DAY} webhook tests.", next="Next test", available_at=limits.next_utc_day()))
    payload = {"event": "test", "website": f"{settings.brand_name}", "severity": "info", "title": "Test message: your webhook works", "link": webhooks.settings.public_app_url, "occurred_at": now.isoformat()}
    row = AlertWebhookDelivery(webhook_id=hook.id, website_id=None, alert_type="test", payload=payload, status="failed", attempts=0, created_at=now)
    db.add(row)
    engine.event(db, "webhook_test_sent", actor_id=account.id, detail={"webhook": hook.id})
    db.commit()      # counted and logged before anything goes out
    try:
        outcome = webhooks.send_once(hook, row, now)
    except webhooks.KeyProblem as error:
        raise HTTPException(503, {"code": "webhooks_unavailable", "message": str(error)}) from None
    webhooks.record_result(row, outcome, utc_now(), retry=False)
    db.commit()
    return webhooks.delivery_view(row)


@router.get("/{webhook_id}/deliveries")
def deliveries(webhook_id: int, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    hook = _own(db, account, webhook_id)
    rows = db.scalars(select(AlertWebhookDelivery).where(AlertWebhookDelivery.webhook_id == hook.id).order_by(AlertWebhookDelivery.id.desc()).limit(50))
    return {"deliveries": [webhooks.delivery_view(r) for r in rows]}
