"""Phase 7: subscriptions, payments, invoices and plan limits.

Rules this module enforces:
* PRICES COME ONLY FROM plans.json (read at the moment of checkout). Nothing the browser sends, and nothing on the landing page, sets an amount.
* PAYMENT STATUS COMES ONLY FROM RAZORPAY, never from the browser: a signed webhook, or our own server-side fetch of the subscription.
  A webhook is verified (HMAC) before anything is read; it is then confirmed against Razorpay when keys are set, and each event is applied once.
* A paid plan applies the moment Razorpay says the subscription is active. A failed payment starts a grace period (reminders on days 1, 4 and 7);
  when it ends, or the paid period ends after a cancellation, the account returns to Free.
* When a grace period (or the wait for an approval) runs out, the subscription is also CANCELLED at Razorpay (retried until it is). A charge
  that still arrives never brings the plan back: it is recorded and flagged for an administrator to decide about a refund (never automatic).
* Nothing is ever deleted. Websites above the Free limit become READ-ONLY (history kept; no new scans, uptime checks or alerts); the owner
  chooses which stay active, and if they do not choose in 7 days the oldest ones stay active.
Everything here is audited (job_engine.event) and never records keys or card data.
"""
import hashlib
import json
import logging
import time
from datetime import datetime, timedelta, UTC

from fastapi import HTTPException
from sqlalchemy import func, select

from app.core.config import settings
from app.core.time import as_utc, utc_now
from app.models.admin import Admin
from app.models.billing import BillingPlan, Invoice, Payment, Subscription, WebhookEvent
from app.models.jobs import ExecutionEvent
from app.models.website import Website
from app.services import job_engine as engine
from app.services import mailer, plans, razorpay_client

log = logging.getLogger("snwebshield.billing")
INTERVALS = ("monthly", "yearly")
ENTITLING = ("active", "pending", "halted")        # statuses that keep a paid plan switched on
OPEN = ("created", "authenticated", "active", "pending", "halted")
REMINDER_DAYS = (1, 4, 7)
TOTAL_COUNT = {"monthly": 120, "yearly": 10}       # Razorpay needs a number of billing cycles
UNPAID_SHOWN_HOURS = 1          # an unfinished checkout is shown as "being confirmed" only this long
LATE_CHARGE_WATCH_DAYS = 14     # how long a subscription ended by the grace period is still checked for a late charge
OVER = ("cancelled", "completed", "expired")       # Razorpay statuses after which nothing more is charged


# ---- prices (plans.json only) --------------------------------------------------------------------------------------------------------------

def paid_plans() -> list[str]:
    data = plans.load()["plans"]
    return [name for name, plan in data.items() if (plan.get("price") or {}).get("monthly", 0) > 0]


def rank(name: str) -> int:
    return list(plans.load()["plans"]).index(name)


def base_price_rupees(plan: str, interval: str) -> int:
    if plan not in paid_plans() or interval not in INTERVALS:
        raise HTTPException(422, "Choose Pro or Business, monthly or yearly.")
    return int(plans.load()["plans"][plan]["price"][interval])


def charge_paise(plan: str, interval: str) -> int:
    """What is charged: the plans.json price, plus GST when GST_MODE is "exclusive" (otherwise the price already is the charge)."""
    paise = base_price_rupees(plan, interval) * 100
    if settings.gst_mode == "exclusive":
        paise = round(paise * (1 + settings.gst_percent / 100))
    return paise


def gst_split(amount_paise: int) -> dict:
    """The GST part of an amount actually paid, for the invoice."""
    if settings.gst_mode == "none" or settings.gst_percent <= 0:
        return {"mode": "none", "percent": 0, "base_paise": amount_paise, "gst_paise": 0}
    base = round(amount_paise / (1 + settings.gst_percent / 100))
    return {"mode": settings.gst_mode, "percent": settings.gst_percent, "base_paise": base, "gst_paise": amount_paise - base}


def offers() -> list[dict]:
    """The paid plans with their prices, for the Billing page (the same numbers checkout will use)."""
    out = []
    for name in paid_plans():
        plan = plans.load()["plans"][name]
        price = plan["price"]
        months_free = max(0, round(12 - price["yearly"] / price["monthly"])) if price.get("monthly") and price.get("yearly") else 0
        out.append({"plan": name, "label": plan["label"], "max_websites": plan["max_websites"], "monthly": price["monthly"], "yearly": price["yearly"],
                    "months_free": months_free, "charge_monthly_paise": charge_paise(name, "monthly"), "charge_yearly_paise": charge_paise(name, "yearly")})
    return out


# ---- ending at Razorpay, and money that arrives afterwards --------------------------------------------------------------------------------------
# No new columns: both are read from the audit events.

def _event_subs(db, action: str) -> set[str]:
    return {str((d or {}).get("subscription")) for d in db.scalars(select(ExecutionEvent.detail).where(ExecutionEvent.action == action))}


def ended_by_grace(db, sub: Subscription) -> bool:
    return sub.razorpay_subscription_id in _event_subs(db, "provider_cancel_needed")


def cancel_at_provider(db, sub: Subscription, client) -> bool:
    """Cancel at once at Razorpay. False (recorded, tried again later) when it could not be confirmed."""
    sid = sub.razorpay_subscription_id
    try:
        client.cancel_subscription(sid, at_cycle_end=False)
    except razorpay_client.RazorpayError as error:
        try:
            already = client.fetch_subscription(sid).get("status") in OVER
        except razorpay_client.RazorpayError:
            already = False
        if not already:
            engine.event(db, "provider_cancel_failed", actor_id=sub.account_id, detail={"subscription": sid, "code": error.code})
            return False
    engine.event(db, "provider_subscription_cancelled", actor_id=sub.account_id, detail={"subscription": sid})
    db.flush()
    return True


def flag_for_refund_review(db, sub: Subscription, payment: Payment) -> None:
    detail = {"subscription": sub.razorpay_subscription_id, "payment": payment.razorpay_payment_id, "amount_paise": payment.amount_paise, "account_id": sub.account_id}
    engine.event(db, "refund_review_needed", actor_id=sub.account_id, detail=detail)
    body = ("Hello,\n\nA charge arrived for a subscription that had already ended because its payment was not approved or made in time.\n\n"
            f"Account number: {sub.account_id}\nAmount: {_money(payment.amount_paise)}\nRazorpay payment: {payment.razorpay_payment_id}\n\n"
            "Nothing was refunded automatically and the plan was not switched back on. What to do: open Admin > Subscriptions, decide about a refund "
            "in the Razorpay Dashboard, then mark it reviewed.\n\nSNwebshield")
    for admin in db.scalars(select(Admin).where(Admin.role == "admin", Admin.is_active.is_(True))):
        _mail(db, admin, "[SNwebshield] A late charge needs a refund review", body, "refund_review")


def refund_reviews(db) -> list[dict]:
    """The charges still waiting for an administrator, oldest first."""
    done = {str((d or {}).get("payment")) for d in db.scalars(select(ExecutionEvent.detail).where(ExecutionEvent.action == "refund_reviewed"))}
    rows = db.execute(select(ExecutionEvent.detail, ExecutionEvent.occurred_at).where(ExecutionEvent.action == "refund_review_needed")
                      .order_by(ExecutionEvent.occurred_at)).all()
    return [{**d, "at": as_utc(at).isoformat()} for d, at in rows if str(d.get("payment")) not in done]


def _cancel_pending(db, client) -> int:
    waiting = _event_subs(db, "provider_cancel_needed") - _event_subs(db, "provider_subscription_cancelled")
    if not waiting:
        return 0
    return sum(cancel_at_provider(db, sub, client) for sub in list(db.scalars(select(Subscription).where(Subscription.razorpay_subscription_id.in_(waiting)))))


# ---- helpers --------------------------------------------------------------------------------------------------------------------------------

def _when(epoch) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(epoch), UTC) if epoch else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _link() -> str:
    return f"{settings.public_app_url.rstrip('/')}/#/settings/billing"


def _mail(db, account: Admin, subject: str, body: str, kind: str) -> None:
    """Billing emails never block billing: a mail problem is recorded and the work carries on."""
    try:
        channel = mailer.send(account.email, subject, body)
        engine.event(db, "billing_email_sent", actor_id=account.id, detail={"kind": kind, "channel": channel})
    except Exception as error:
        engine.event(db, "billing_email_failed", actor_id=account.id, detail={"kind": kind, "error": type(error).__name__[:60]})


def _label(plan: str) -> str:
    return plans.load()["plans"].get(plan, {}).get("label", plan)


def _money(paise: int) -> str:
    return f"₹{paise / 100:,.2f}".replace(".00", "")


# ---- plan limits and read-only websites -----------------------------------------------------------------------------------------------------

def _sites(db, account: Admin) -> list[Website]:
    return list(db.scalars(select(Website).where(Website.owner_id == account.id, Website.removed_at.is_(None)).order_by(Website.id)))


def apply_limits(db, account: Admin, now: datetime | None = None) -> None:
    """Call after every plan change. Fewer websites than the plan allows: everything is active. More: the owner gets plan_choice_days to choose
    which stay active (nothing changes until then). Websites that were read-only are switched back on, oldest first, as far as the plan allows."""
    now = now or utc_now()
    limit = plans.get(account.plan)["max_websites"]
    sites = _sites(db, account)
    if len(sites) <= limit:
        for site in sites:
            site.read_only = False
        account.plan_choice_deadline = None
        return
    active = [s for s in sites if not s.read_only]
    spare = limit - len(active)
    for site in [s for s in sites if s.read_only][:max(0, spare)]:
        site.read_only = False
    active = [s for s in sites if not s.read_only]
    if len(active) > limit and account.plan_choice_deadline is None:
        account.plan_choice_deadline = now + timedelta(days=settings.plan_choice_days)
        engine.event(db, "plan_choice_started", actor_id=account.id, detail={"plan": account.plan, "limit": limit, "websites": len(sites),
                                                                          "deadline": account.plan_choice_deadline.isoformat()})
    elif len(active) <= limit:
        account.plan_choice_deadline = None


def choose_active(db, account: Admin, keep_ids: list[int] | None, *, automatic: bool = False) -> list[int]:
    """Make exactly these websites active (at most the plan allows) and the rest read-only. With no list, the oldest stay active."""
    limit = plans.get(account.plan)["max_websites"]
    sites = _sites(db, account)
    owned = {s.id for s in sites}
    if keep_ids is None:
        keep = [s.id for s in sites][:limit]
    else:
        keep = list(dict.fromkeys(keep_ids))
        if not set(keep) <= owned:
            raise HTTPException(404, "Website not found")
        if len(keep) > limit:
            raise HTTPException(422, f"Your plan keeps {limit} website{'s' if limit != 1 else ''} active. Choose {limit} or fewer.")
        if len(keep) < min(limit, len(sites)):
            raise HTTPException(422, f"Choose {min(limit, len(sites))} websites to keep active.")
    for site in sites:
        site.read_only = site.id not in keep
    account.plan_choice_deadline = None
    engine.event(db, "plan_choice_applied", actor_id=account.id, detail={"keep": keep, "read_only": [s.id for s in sites if s.id not in keep],
                                                                      "automatic": automatic})
    return keep


def set_plan(db, account: Admin, plan: str, reason: str, now: datetime | None = None) -> None:
    previous, account.plan = account.plan, plan
    engine.event(db, "plan_changed", actor_id=account.id, detail={"from": previous, "to": plan, "reason": reason})
    apply_limits(db, account, now)


# ---- checkout -------------------------------------------------------------------------------------------------------------------------------

def ensure_billing_plan(db, client: razorpay_client.Client, plan: str, interval: str) -> str:
    """The Razorpay plan for this price. A price change in plans.json makes a new Razorpay plan; old subscriptions keep theirs."""
    amount = charge_paise(plan, interval)
    row = db.scalar(select(BillingPlan).where(BillingPlan.plan == plan, BillingPlan.interval == interval, BillingPlan.amount_paise == amount))
    if row:
        return row.razorpay_plan_id
    made = client.create_plan(name=f"SNwebshield {_label(plan)} ({interval})", interval=interval, amount_paise=amount)
    db.add(BillingPlan(plan=plan, interval=interval, amount_paise=amount, razorpay_plan_id=made["id"], created_at=utc_now()))
    db.flush()
    return made["id"]


BILLING_OFF_MESSAGE = "Paid plans are coming soon. You can keep using your current plan."


def require_enabled() -> None:
    """Every action that talks to Razorpay (checkout, check payment, cancel, change) is refused while BILLING_ENABLED is false."""
    if not settings.billing_enabled:
        raise HTTPException(503, {"code": "billing_off", "message": BILLING_OFF_MESSAGE})


def start_checkout(db, account: Admin, plan: str, interval: str, client: razorpay_client.Client | None = None) -> dict:
    require_enabled()
    if not razorpay_client.configured():
        raise HTTPException(503, {"code": "payments_not_configured", "message": "Payments are not switched on yet. Please try again later."})
    amount = charge_paise(plan, interval)   # also validates plan and interval
    current = _current(db, account)
    if current and current.status in ENTITLING and rank(plan) <= rank(current.plan) and not (plan == current.plan and interval != current.interval):
        raise HTTPException(409, {"code": "not_an_upgrade", "message": "Use Change plan to move down, or Cancel to stop at the end of the period."})
    client = client or razorpay_client.Client()
    # A checkout that was started but not paid (window closed, card refused) is reused for the same plan and price instead of piling up new ones.
    now = utc_now()
    for old in db.scalars(select(Subscription).where(Subscription.account_id == account.id, Subscription.plan == plan, Subscription.interval == interval,
                                                     Subscription.status == "created", Subscription.created_at >= now - timedelta(days=2)).order_by(Subscription.id.desc())):
        try:
            rz = client.fetch_subscription(old.razorpay_subscription_id)
        except razorpay_client.RazorpayError:
            break
        if rz.get("status") == "created" and amount == _amount_of(db, rz.get("plan_id")):
            old.created_at = now            # it is being tried again now
            engine.event(db, "checkout_resumed", actor_id=account.id, detail={"plan": plan, "interval": interval, "subscription": old.razorpay_subscription_id})
            return {"subscription_id": old.razorpay_subscription_id, "key_id": razorpay_client.public_key(), "amount_paise": amount, "plan": plan, "interval": interval,
                    "name": "SNwebshield", "description": f"{_label(plan)} plan, {interval}", "email": account.email, "mode": razorpay_client.mode()}
        break
    try:
        plan_id = ensure_billing_plan(db, client, plan, interval)
        made = client.create_subscription(plan_id=plan_id, total_count=TOTAL_COUNT[interval],
                                          notes={"account_id": str(account.id), "plan": plan, "interval": interval})
    except razorpay_client.RazorpayError as error:
        engine.event(db, "checkout_failed", actor_id=account.id, detail={"plan": plan, "interval": interval, "code": error.code})
        raise HTTPException(502, {"code": "payment_provider_error", "message": "The payment service did not answer. Nothing was charged. Please try again."}) from None
    now = utc_now()
    sub = Subscription(account_id=account.id, plan=plan, interval=interval, razorpay_subscription_id=made["id"], razorpay_plan_id=plan_id,
                       status="created", created_at=now, updated_at=now)
    db.add(sub)
    engine.event(db, "checkout_started", actor_id=account.id, detail={"plan": plan, "interval": interval, "amount_paise": amount, "subscription": made["id"]})
    db.flush()
    return {"subscription_id": made["id"], "key_id": razorpay_client.public_key(), "amount_paise": amount, "plan": plan, "interval": interval,
            "name": "SNwebshield", "description": f"{_label(plan)} plan, {interval}", "email": account.email, "mode": razorpay_client.mode()}


def _amount_of(db, razorpay_plan_id: str | None) -> int | None:
    return db.scalar(select(BillingPlan.amount_paise).where(BillingPlan.razorpay_plan_id == razorpay_plan_id)) if razorpay_plan_id else None


def _current(db, account: Admin) -> Subscription | None:
    return db.scalar(select(Subscription).where(Subscription.account_id == account.id, Subscription.status.in_(ENTITLING)).order_by(Subscription.id.desc()))


# ---- applying what Razorpay says ------------------------------------------------------------------------------------------------------------

def _plan_of(db, razorpay_plan_id: str | None):
    row = db.scalar(select(BillingPlan).where(BillingPlan.razorpay_plan_id == razorpay_plan_id)) if razorpay_plan_id else None
    return (row.plan, row.interval) if row else None


# RBI e-mandate rule: a card renewal ABOVE Rs 15,000 is not debited automatically; the customer approves each one, with a link sent by their
# bank. Razorpay documents no status for that wait, so it is recognised from what Razorpay does report (see _awaiting_approval).
APPROVAL_LIMIT_PAISE = 15_000 * 100
APPROVAL_WAIT_HOURS = 6      # a paid period that ended this long ago, with no new charge, is waiting


def needs_approval(amount_paise: int | None) -> bool:
    return (amount_paise or 0) > APPROVAL_LIMIT_PAISE


def _approval_plan(db, sub: Subscription) -> bool:
    amount = _amount_of(db, sub.razorpay_plan_id)
    return needs_approval(amount if amount is not None else charge_paise(sub.plan, sub.interval))


def _awaiting_approval(db, sub: Subscription, invoices: list[dict], now: datetime) -> bool:
    """A paying customer on a plan above the limit whose renewal is due and not paid: an open invoice for a period that has begun, or a
    paid period that ended without a new one."""
    if sub.status != "active" or sub.cancel_at_period_end or not _approval_plan(db, sub):
        return False
    if not any(item.get("status") == "paid" for item in invoices):
        return False   # the first payment is the checkout itself, not a renewal
    unpaid = any(item.get("status") == "issued" and (start := _when(item.get("billing_start"))) and as_utc(start) <= now for item in invoices)
    ended = sub.current_period_end is not None and as_utc(sub.current_period_end) <= now - timedelta(hours=APPROVAL_WAIT_HOURS)
    return unpaid or ended


def _start_grace(db, sub: Subscription, account: Admin, now: datetime) -> None:
    if sub.grace_until is not None:
        return
    sub.grace_until = now + timedelta(days=settings.billing_grace_days)
    sub.grace_reminders = []
    engine.event(db, "payment_grace_started", actor_id=account.id, detail={"subscription": sub.razorpay_subscription_id, "until": sub.grace_until.isoformat()})


def end_subscription(db, sub: Subscription, status: str, now: datetime | None = None) -> None:
    """The paid period is over (cancelled, expired, or the grace ran out). Back to Free unless another paid subscription is still active."""
    now = now or utc_now()
    sub.status, sub.ended_at, sub.updated_at, sub.grace_until = status, now, now, None
    account = db.get(Admin, sub.account_id)
    other = db.scalar(select(Subscription).where(Subscription.account_id == sub.account_id, Subscription.id != sub.id,
                                                 Subscription.status.in_(ENTITLING)))
    engine.event(db, "subscription_ended", actor_id=sub.account_id, detail={"subscription": sub.razorpay_subscription_id, "status": status, "plan": sub.plan})
    if account is not None and other is None and account.plan == sub.plan:
        set_plan(db, account, plans.default_plan(), f"subscription {status}", now)
        _mail(db, account, "[SNwebshield] Your plan has ended: you are on Free",
              f"Hello,\n\nYour {_label(sub.plan)} plan has ended and your account is now on the Free plan.\n\nNothing was deleted. Your scans and reports are kept. "
              f"If you have more websites than Free allows, you can choose which ones stay active (the others become read-only).\n\nWhat to do: open Billing to choose websites or upgrade again.\n\n"
              f"Billing: {_link()}\n\nSNwebshield", "plan_ended")


def _replace_older(db, new: Subscription, client) -> None:
    """The new plan is paid: stop the older subscriptions of the account so the customer is not charged twice."""
    for old in db.scalars(select(Subscription).where(Subscription.account_id == new.account_id, Subscription.id != new.id, Subscription.status.in_(OPEN))):
        if old.status in ("created", "authenticated"):
            continue   # an unfinished checkout, not a paid plan
        try:
            if client is not None:
                client.cancel_subscription(old.razorpay_subscription_id, at_cycle_end=False)
        except razorpay_client.RazorpayError:
            pass   # recorded below; the reconcile job tries again
        old.status, old.ended_at, old.updated_at = "replaced", utc_now(), utc_now()
        engine.event(db, "subscription_replaced", actor_id=old.account_id, detail={"old": old.razorpay_subscription_id, "new": new.razorpay_subscription_id})


def apply_subscription(db, rz: dict, client=None, now: datetime | None = None) -> Subscription | None:
    """Apply one Razorpay subscription object (from a webhook or a server-side fetch). Unknown subscriptions are ignored."""
    now = now or utc_now()
    sub = db.scalar(select(Subscription).where(Subscription.razorpay_subscription_id == str(rz.get("id", ""))))
    if sub is None or sub.status == "replaced":
        return None
    if sub.ended_at is not None and ended_by_grace(db, sub):
        return sub      # over for good: a late approval or retry never switches the plan back on
    account = db.get(Admin, sub.account_id)
    if account is None:
        return None
    status = str(rz.get("status", ""))
    mapped = _plan_of(db, rz.get("plan_id"))
    if mapped and mapped != (sub.plan, sub.interval) and status in ("active", "pending", "halted"):
        engine.event(db, "subscription_plan_changed", actor_id=account.id, detail={"from": [sub.plan, sub.interval], "to": list(mapped)})
        sub.plan, sub.interval, sub.pending_plan, sub.pending_interval = mapped[0], mapped[1], None, None
        if account.plan != sub.plan and sub.status in ENTITLING:
            set_plan(db, account, sub.plan, "scheduled plan change", now)
    sub.razorpay_plan_id = rz.get("plan_id") or sub.razorpay_plan_id
    end = _when(rz.get("current_end"))
    if end:
        sub.current_period_end = end
    previous = sub.status
    if status == "active":
        sub.status = "active"
        if not (sub.grace_until and _approval_plan(db, sub)):   # waiting for an approval ends with the PAYMENT (record_payment), not with this word
            sub.grace_until, sub.grace_reminders = None, None
        if previous != "active":
            _replace_older(db, sub, client)
            set_plan(db, account, sub.plan, "payment confirmed", now)
            engine.event(db, "subscription_activated", actor_id=account.id, detail={"subscription": sub.razorpay_subscription_id, "plan": sub.plan, "interval": sub.interval})
        elif account.plan != sub.plan:
            set_plan(db, account, sub.plan, "payment confirmed", now)
    elif status in ("pending", "halted"):
        if previous in ENTITLING:   # a paying customer whose charge failed: keep the plan for the grace period
            sub.status = status
            _start_grace(db, sub, account, now)
        else:
            sub.status = status
    elif status in ("cancelled", "completed", "expired"):
        still_paid = sub.cancel_at_period_end and sub.current_period_end and as_utc(sub.current_period_end) > now and previous in ENTITLING
        if still_paid:
            sub.status = previous   # a cancellation at the end of the period: the plan runs to the end of what was paid
        elif previous in ENTITLING:
            end_subscription(db, sub, status, now)
        elif previous in ("created", "authenticated"):
            sub.status, sub.ended_at = status, now      # never paid: there is no plan to take away and nothing to tell the person
    elif status in ("created", "authenticated"):
        sub.status = status
    sub.updated_at = now
    db.flush()
    return sub


def record_payment(db, sub: Subscription, payment_id: str, amount_paise: int, paid: bool, period: tuple[datetime | None, datetime | None] = (None, None),
                   now: datetime | None = None) -> Payment | None:
    """One row per Razorpay payment id (a replay changes nothing). A captured payment gets a numbered invoice and a receipt email."""
    now = now or utc_now()
    existing = db.scalar(select(Payment).where(Payment.razorpay_payment_id == payment_id))
    if existing:
        return existing
    payment = Payment(account_id=sub.account_id, subscription_id=sub.id, razorpay_payment_id=payment_id, amount_paise=int(amount_paise), currency="INR",
                      status="captured" if paid else "failed", created_at=now)
    db.add(payment)
    db.flush()
    account = db.get(Admin, sub.account_id)
    engine.event(db, "payment_recorded", actor_id=sub.account_id, detail={"payment": payment_id, "status": payment.status, "amount_paise": payment.amount_paise})
    if paid:
        sub.grace_until, sub.grace_reminders = None, None
    if paid and sub.ended_at is not None and ended_by_grace(db, sub):
        flag_for_refund_review(db, sub, payment)        # no invoice or "your plan is active" receipt: nothing was given for it
    elif paid and account is not None:
        make_invoice(db, account, sub, payment, period, now)
    return payment


def make_invoice(db, account: Admin, sub: Subscription, payment: Payment, period, now: datetime) -> Invoice:
    number = f"SNW-{now.year}-{(db.scalar(select(func.count(Invoice.id))) or 0) + 1:06d}"
    start, end = period
    details = {"seller": {"name": settings.billing_seller_name, "address": settings.billing_seller_address, "gstin": settings.billing_seller_gstin},
               "buyer": {"name": account.full_name, "email": account.email}, "plan": sub.plan, "plan_label": _label(sub.plan), "interval": sub.interval,
               "period_start": start.isoformat() if start else None, "period_end": end.isoformat() if end else None,
               "gst": gst_split(payment.amount_paise), "currency": "INR", "razorpay_payment_id": payment.razorpay_payment_id}
    invoice = Invoice(number=number, account_id=account.id, subscription_id=sub.id, payment_id=payment.id, issued_at=now, amount_paise=payment.amount_paise, details=details)
    db.add(invoice)
    db.flush()
    engine.event(db, "invoice_issued", actor_id=account.id, detail={"number": number, "amount_paise": payment.amount_paise})
    gst = details["gst"]
    gst_line = f"\nOf which GST ({gst['percent']:g}%): {_money(gst['gst_paise'])}" if gst["gst_paise"] else ""
    _mail(db, account, f"[SNwebshield] Receipt {number}: {_label(sub.plan)} plan",
          f"Hello,\n\nThank you. We received your payment.\n\nReceipt: {number}\nPlan: {_label(sub.plan)} ({sub.interval})\nAmount paid: {_money(payment.amount_paise)}{gst_line}\n"
          f"Paid by: {details['seller']['name']}, {details['seller']['address']}\n\nYour {_label(sub.plan)} plan is active now. You can open or print the invoice in Billing.\n\n"
          f"Billing: {_link()}\n\nSNwebshield", "receipt")
    return invoice


def sync_from_razorpay(db, sub: Subscription, client: razorpay_client.Client, now: datetime | None = None) -> Subscription | None:
    """Ask Razorpay (server to server) for the subscription and its paid invoices, then apply them. The browser is never the source."""
    now = now or utc_now()
    rz = client.fetch_subscription(sub.razorpay_subscription_id)
    applied = apply_subscription(db, rz, client, now)
    if applied is not None and rz.get("status") in ("active", "pending", "halted", "cancelled", "completed", "expired", "authenticated"):
        try:
            invoices = client.subscription_invoices(sub.razorpay_subscription_id)
        except (razorpay_client.RazorpayError, AttributeError):
            invoices = []
        for item in invoices:
            if item.get("status") == "paid" and item.get("payment_id"):
                paid = record_payment(db, applied, str(item["payment_id"]), int(item.get("amount_paid") or item.get("amount") or 0), True,
                                      (_when(item.get("billing_start")), _when(item.get("billing_end"))), now)
                _ = paid
        account = db.get(Admin, applied.account_id)
        if applied.grace_until is None and account is not None and _awaiting_approval(db, applied, invoices, now):
            _start_grace(db, applied, account, now)
            engine.event(db, "renewal_approval_needed", actor_id=account.id, detail={"subscription": applied.razorpay_subscription_id})
    return applied


def refresh_account(db, account: Admin, client: razorpay_client.Client | None = None) -> dict:
    """The browser says 'I paid': we only go and ask Razorpay."""
    require_enabled()
    if not razorpay_client.configured():
        raise HTTPException(503, {"code": "payments_not_configured", "message": "Payments are not switched on yet."})
    client = client or razorpay_client.Client()
    found = 0
    for sub in list(db.scalars(select(Subscription).where(Subscription.account_id == account.id, Subscription.status.in_(OPEN)).order_by(Subscription.id.desc()).limit(5))):
        try:
            sync_from_razorpay(db, sub, client)
            found += 1
        except razorpay_client.RazorpayError:
            continue
    engine.event(db, "billing_refreshed", actor_id=account.id, detail={"subscriptions": found})
    return {"checked": found}


# ---- cancel and downgrade -------------------------------------------------------------------------------------------------------------------

def cancel(db, account: Admin, client: razorpay_client.Client | None = None) -> Subscription:
    require_enabled()
    sub = _current(db, account)
    if sub is None:
        raise HTTPException(409, {"code": "no_subscription", "message": "You have no paid plan to cancel."})
    if razorpay_client.configured():
        try:
            (client or razorpay_client.Client()).cancel_subscription(sub.razorpay_subscription_id, at_cycle_end=True)
        except razorpay_client.RazorpayError as error:
            raise HTTPException(502, {"code": "payment_provider_error", "message": "The payment service did not answer. Your plan was not changed. Please try again."}) from None
    sub.cancel_at_period_end, sub.pending_plan, sub.pending_interval, sub.updated_at = True, None, None, utc_now()
    engine.event(db, "subscription_cancel_requested", actor_id=account.id, detail={"subscription": sub.razorpay_subscription_id, "ends": sub.current_period_end.isoformat() if sub.current_period_end else None})
    return sub


def change_plan(db, account: Admin, plan: str, interval: str, client: razorpay_client.Client | None = None) -> Subscription:
    """A move DOWN (or a billing-period change) that starts at the end of the paid period, so the customer keeps what was paid for."""
    require_enabled()
    sub = _current(db, account)
    if sub is None:
        raise HTTPException(409, {"code": "no_subscription", "message": "You have no paid plan to change."})
    base_price_rupees(plan, interval)
    if rank(plan) > rank(sub.plan):
        raise HTTPException(409, {"code": "use_checkout", "message": "To move up, use Upgrade."})
    if (plan, interval) == (sub.plan, sub.interval):
        raise HTTPException(409, {"code": "same_plan", "message": "You are already on that plan."})
    if not razorpay_client.configured():
        raise HTTPException(503, {"code": "payments_not_configured", "message": "Payments are not switched on yet."})
    client = client or razorpay_client.Client()
    try:
        plan_id = ensure_billing_plan(db, client, plan, interval)
        client.change_plan_at_cycle_end(sub.razorpay_subscription_id, plan_id)
    except razorpay_client.RazorpayError:
        raise HTTPException(502, {"code": "payment_provider_error", "message": "The payment service did not answer. Your plan was not changed. Please try again."}) from None
    sub.pending_plan, sub.pending_interval, sub.cancel_at_period_end, sub.updated_at = plan, interval, False, utc_now()
    engine.event(db, "subscription_change_scheduled", actor_id=account.id, detail={"to": [plan, interval], "at": sub.current_period_end.isoformat() if sub.current_period_end else None})
    return sub


# ---- webhooks --------------------------------------------------------------------------------------------------------------------------------

def handle_webhook(db, raw: bytes, signature: str | None, client: razorpay_client.Client | None = None, now: datetime | None = None) -> tuple[int, dict]:
    """The signature is checked BEFORE anything in the body is read. Each distinct event is applied once."""
    now = now or utc_now()
    if not settings.billing_enabled:
        return 503, {"status": "billing_off"}   # nothing is read or applied while billing is off
    if not razorpay_client.webhook_configured():
        return 503, {"status": "webhook_not_configured"}
    if not razorpay_client.verify_webhook_signature(raw, signature):
        engine.event(db, "webhook_rejected", detail={"reason": "bad_signature", "bytes": len(raw)})
        return 400, {"status": "bad_signature"}
    key = hashlib.sha256(raw).hexdigest()
    if db.get(WebhookEvent, key) is not None:
        return 200, {"status": "duplicate"}
    try:
        body = json.loads(raw.decode("utf-8"))
        event = str(body.get("event", ""))[:60]
    except Exception:
        engine.event(db, "webhook_rejected", detail={"reason": "not_json"})
        return 400, {"status": "bad_body"}
    outcome = "ignored"
    try:
        if event.startswith("subscription."):
            entity = (body.get("payload") or {}).get("subscription", {}).get("entity") or {}
            sub = db.scalar(select(Subscription).where(Subscription.razorpay_subscription_id == str(entity.get("id", ""))))
            if sub is not None:
                if razorpay_client.configured():   # confirm with Razorpay itself when we can (the signed body is the fallback)
                    try:
                        sync_from_razorpay(db, sub, client or razorpay_client.Client(), now)
                    except razorpay_client.RazorpayError:
                        apply_subscription(db, entity, client, now)
                else:
                    apply_subscription(db, entity, client, now)
                payment = (body.get("payload") or {}).get("payment", {}).get("entity") or {}
                if event == "subscription.charged" and payment.get("id"):
                    record_payment(db, sub, str(payment["id"]), int(payment.get("amount") or 0), payment.get("status") in ("captured", "authorized"),
                                   (_when(entity.get("current_start")), _when(entity.get("current_end"))), now)
                outcome = "applied"
    except Exception as error:
        db.rollback()
        log.error("webhook processing failed: %s", type(error).__name__)
        db.add(WebhookEvent(event_id=key, event=event, received_at=now, outcome="failed"))
        engine.event(db, "webhook_failed", detail={"event": event, "error": type(error).__name__[:60]})
        return 500, {"status": "failed"}
    db.add(WebhookEvent(event_id=key, event=event, received_at=now, outcome=outcome))
    engine.event(db, "webhook_received", detail={"event": event, "outcome": outcome})
    return 200, {"status": outcome}


# ---- the clock: grace reminders, period ends, choice deadlines, reconcile ---------------------------------------------------------------------------

_last_reconcile = {"at": 0.0}


def tick(db, now: datetime | None = None, *, client: razorpay_client.Client | None = None, reconcile: bool | None = None) -> dict:
    now = now or utc_now()
    result = {"reminders": 0, "ended": 0, "chosen": 0, "reconciled": 0, "errors": 0}
    provider = (client or razorpay_client.Client()) if settings.billing_enabled and razorpay_client.configured() else None
    for sub in list(db.scalars(select(Subscription).where(Subscription.grace_until.is_not(None), Subscription.status.in_(ENTITLING)))):
        account = db.get(Admin, sub.account_id)
        until = as_utc(sub.grace_until)
        started = until - timedelta(days=settings.billing_grace_days)
        if now >= until:
            if provider is not None:      # look once more first: a payment made at the last moment must not be missed
                try:
                    sync_from_razorpay(db, sub, provider, now)
                except razorpay_client.RazorpayError:
                    result["errors"] += 1
                    continue              # cannot see: do not take the plan away or cancel on a guess; try again next time
                if sub.grace_until is None or sub.status not in ENTITLING:
                    continue
            end_subscription(db, sub, "expired", now)
            engine.event(db, "provider_cancel_needed", actor_id=sub.account_id, detail={"subscription": sub.razorpay_subscription_id})
            db.flush()
            if provider is not None:
                cancel_at_provider(db, sub, provider)
            result["ended"] += 1
            continue
        sent = list(sub.grace_reminders or [])
        for day in REMINDER_DAYS:
            if day in sent or day > settings.billing_grace_days or now < started + timedelta(days=day - 1):
                continue
            left = max(0, (until - now).days + (1 if (until - now).seconds else 0))
            last = "Today is the last day." if day == REMINDER_DAYS[-1] else f"You have {left} day{'s' if left != 1 else ''} left."
            approval = _approval_plan(db, sub)
            _mail(db, account, f"[SNwebshield] Approve your renewal: {_label(sub.plan)} plan" if approval else
                  f"[SNwebshield] Payment failed: your {_label(sub.plan)} plan needs attention",
                  f"Hello,\n\nYour {_label(sub.plan)} plan renewal is waiting for your approval. Payments above Rs 15,000 are not taken automatically: your bank "
                  f"sends you a link to approve this one (the link works for a limited time, usually 72 hours). {last} Your plan stays active until then; after that "
                  f"your account goes back to the Free plan. Nothing is deleted.\n\nWhat to do: open the message from your bank and approve the payment. If you "
                  f"cannot find it, open Billing.\n\nBilling: {_link()}\n\nSNwebshield" if approval else
                  f"Hello,\n\nWe could not take the payment for your {_label(sub.plan)} plan. {last} Your plan stays active until then; after that your account goes back "
                  f"to the Free plan. Nothing is deleted.\n\nWhat to do: open Billing and update your payment method or pay again.\n\nBilling: {_link()}\n\nSNwebshield",
                  f"payment_failed_day_{day}")
            sent.append(day)
            result["reminders"] += 1
        sub.grace_reminders = sent
    for sub in list(db.scalars(select(Subscription).where(Subscription.status == "active", Subscription.cancel_at_period_end.is_(True),
                                                          Subscription.current_period_end.is_not(None)))):
        if as_utc(sub.current_period_end) <= now:
            end_subscription(db, sub, "cancelled", now)
            result["ended"] += 1
    for account in list(db.scalars(select(Admin).where(Admin.plan_choice_deadline.is_not(None)))):
        if as_utc(account.plan_choice_deadline) <= now:
            choose_active(db, account, None, automatic=True)
            result["chosen"] += 1
    due = reconcile if reconcile is not None else (time.monotonic() - _last_reconcile["at"] >= settings.billing_reconcile_seconds)
    if due and settings.billing_enabled and razorpay_client.configured():   # the reconcile job never runs while billing is off
        _last_reconcile["at"] = time.monotonic()
        client = client or razorpay_client.Client()
        _cancel_pending(db, client)
        late = _event_subs(db, "provider_cancel_needed")
        watched = now - timedelta(days=LATE_CHARGE_WATCH_DAYS)
        for sub in list(db.scalars(select(Subscription).where(Subscription.razorpay_subscription_id.in_(late), Subscription.ended_at >= watched))):
            try:
                sync_from_razorpay(db, sub, client, now)
            except razorpay_client.RazorpayError:
                result["errors"] += 1
        recent = now - timedelta(days=2)
        for sub in list(db.scalars(select(Subscription).where(Subscription.status.in_(OPEN)))):
            if sub.status in ("created", "authenticated") and as_utc(sub.created_at) < recent:
                continue
            try:
                sync_from_razorpay(db, sub, client, now)
                result["reconciled"] += 1
            except razorpay_client.RazorpayError:
                result["errors"] += 1
    db.commit()
    return result


# ---- what the pages show -----------------------------------------------------------------------------------------------------------------------

def sub_view(sub: Subscription | None) -> dict | None:
    if sub is None:
        return None
    iso = lambda v: as_utc(v).isoformat() if v else None
    return {"id": sub.id, "plan": sub.plan, "plan_label": _label(sub.plan), "interval": sub.interval, "status": sub.status,
            "current_period_end": iso(sub.current_period_end), "cancel_at_period_end": bool(sub.cancel_at_period_end),
            "pending_plan": sub.pending_plan, "pending_interval": sub.pending_interval, "grace_until": iso(sub.grace_until)}


def state(db, account: Admin) -> dict:
    fresh = utc_now() - timedelta(hours=UNPAID_SHOWN_HOURS)     # older, or expired at Razorpay (its status is then "expired"): not shown
    sub = _current(db, account) or db.scalar(select(Subscription).where(Subscription.account_id == account.id, Subscription.status.in_(("created", "authenticated")),
                                                                        Subscription.created_at >= fresh).order_by(Subscription.id.desc()))
    plan = plans.get(account.plan)
    sites = _sites(db, account)
    over = len([s for s in sites if not s.read_only]) > plan["max_websites"]
    view = sub_view(sub)
    if view is not None:
        view["approval_needed"] = bool(sub.grace_until) and _approval_plan(db, sub)
    return {"plan": account.plan, "plan_label": plan["label"], "max_websites": plan["max_websites"], "subscription": view,
            "billing_enabled": settings.billing_enabled, "payments_ready": settings.billing_enabled and razorpay_client.configured(), "mode": razorpay_client.mode(), "gst_mode": settings.gst_mode, "gst_percent": settings.gst_percent,
            "offers": offers(),
            "choice": {"needed": over, "deadline": as_utc(account.plan_choice_deadline).isoformat() if account.plan_choice_deadline else None, "keep": plan["max_websites"],
                       "websites": [{"id": s.id, "domain": s.domain, "read_only": bool(s.read_only)} for s in sites]},
            "read_only_count": len([s for s in sites if s.read_only])}


def invoice_view(invoice: Invoice) -> dict:
    return {"id": invoice.id, "number": invoice.number, "issued_at": as_utc(invoice.issued_at).isoformat(), "amount_paise": invoice.amount_paise, "details": invoice.details}
