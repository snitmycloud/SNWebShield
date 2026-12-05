"""Phase 7: billing. The browser may ask for things (start a checkout, cancel, choose websites) but it never tells us a payment happened:
payment facts come from Razorpay (signed webhook, or our own server-side fetch). Prices come from plans.json only."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import get_current_account, require_platform_admin
from app.db.session import get_db
from app.models.admin import Admin
from app.models.billing import Invoice, Payment, Subscription
from app.services import billing, razorpay_client
from app.services import job_engine as engine

router = APIRouter(tags=["Billing"])


class Checkout(BaseModel):
    model_config = ConfigDict(extra="forbid")   # no amount, price or currency can be sent: only the plan and the interval
    plan: str = Field(max_length=20)
    interval: str = Field(max_length=10)


class ActiveWebsites(BaseModel):
    model_config = ConfigDict(extra="forbid")
    website_ids: list[int] = Field(max_length=500)


@router.get("/billing")
def read_billing(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    return billing.state(db, account)


@router.post("/billing/checkout")
def checkout(payload: Checkout, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    result = billing.start_checkout(db, account, payload.plan, payload.interval)
    db.commit()
    return result


@router.post("/billing/refresh")
def refresh(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    """Called after the browser's checkout closes. The body is ignored: we go and ask Razorpay what really happened."""
    result = billing.refresh_account(db, account)
    db.commit()
    return {**result, **billing.state(db, account)}


@router.post("/billing/cancel")
def cancel(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    billing.cancel(db, account)
    db.commit()
    return billing.state(db, account)


@router.post("/billing/change")
def change(payload: Checkout, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    billing.change_plan(db, account, payload.plan, payload.interval)
    db.commit()
    return billing.state(db, account)


@router.post("/billing/active-websites")
def choose_active(payload: ActiveWebsites, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    billing.choose_active(db, account, payload.website_ids)
    db.commit()
    return billing.state(db, account)


@router.get("/billing/invoices")
def invoices(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    rows = db.scalars(select(Invoice).where(Invoice.account_id == account.id).order_by(Invoice.id.desc()).limit(200))
    return {"invoices": [billing.invoice_view(i) for i in rows]}


@router.get("/billing/invoices/{invoice_id}")
def invoice(invoice_id: int, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    row = db.get(Invoice, invoice_id)
    if row is None or (row.account_id != account.id and not account.is_staff):
        raise HTTPException(404, "Invoice not found")
    return billing.invoice_view(row)


@router.post("/billing/webhook")
async def webhook(request: Request, db: Session = Depends(get_db)):
    """Razorpay calls this. No login: the signature is the proof. The raw body is verified before it is read."""
    raw = await request.body()
    if len(raw) > 256 * 1024:
        raise HTTPException(413, "Too large")
    code, body = billing.handle_webhook(db, raw, request.headers.get("x-razorpay-signature"))
    db.commit()
    from fastapi.responses import JSONResponse
    return JSONResponse(body, status_code=code)


# ---- administrator ---------------------------------------------------------------------------------------------------------------------------

@router.get("/admin/subscriptions")
def admin_subscriptions(admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    rows = db.scalars(select(Subscription).order_by(Subscription.id.desc()).limit(300))
    out = []
    for sub in rows:
        account = db.get(Admin, sub.account_id)
        last = db.scalar(select(Payment).where(Payment.subscription_id == sub.id).order_by(Payment.id.desc()))
        count = len(list(db.scalars(select(Invoice.id).where(Invoice.subscription_id == sub.id))))
        out.append({**billing.sub_view(sub), "email": account.email if account else None, "account_id": sub.account_id,
                    "razorpay_subscription_id": sub.razorpay_subscription_id,
                    "last_payment": {"status": last.status, "amount_paise": last.amount_paise, "at": last.created_at.isoformat()} if last else None,
                    "invoices": count})
    return {"subscriptions": out, "refund_reviews": billing.refund_reviews(db), "billing_enabled": settings.billing_enabled, "payments_ready": settings.billing_enabled and razorpay_client.configured(), "mode": razorpay_client.mode(), "webhook_ready": razorpay_client.webhook_configured()}


@router.post("/admin/billing/refund-reviews/{payment_id}/reviewed")
def refund_reviewed(payment_id: str, admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    """Record that an administrator has decided about a late charge. Nothing is refunded here."""
    if payment_id not in {r["payment"] for r in billing.refund_reviews(db)}:
        raise HTTPException(404, "Nothing is waiting for review with that payment")
    engine.event(db, "refund_reviewed", actor_id=admin.id, detail={"payment": payment_id})
    db.commit()
    return {"refund_reviews": billing.refund_reviews(db)}


@router.post("/admin/subscriptions/{subscription_id}/refresh")
def admin_refresh(subscription_id: int, admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    sub = db.get(Subscription, subscription_id)
    if sub is None:
        raise HTTPException(404, "Subscription not found")
    billing.require_enabled()
    if not razorpay_client.configured():
        raise HTTPException(503, {"code": "payments_not_configured", "message": "Payments are not switched on."})
    try:
        billing.sync_from_razorpay(db, sub, razorpay_client.Client())
    except razorpay_client.RazorpayError as error:
        raise HTTPException(502, {"code": "payment_provider_error", "message": "Razorpay did not answer."}) from None
    engine.event(db, "admin_subscription_refreshed", actor_id=admin.id, detail={"subscription": sub.razorpay_subscription_id, "account_id": sub.account_id})
    db.commit()
    return billing.sub_view(sub)
