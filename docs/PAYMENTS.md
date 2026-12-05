# Payments (Phase 7, Razorpay, TEST MODE first)

## What it does
- **Plans and prices** live only in `backend/app/plans.json` (`price.monthly`, `price.yearly`, rupees). Checkout reads that file at the moment of checkout. Not the landing page, not the browser.
- **GST**: `GST_MODE` = `none` (default) | `exclusive` (GST added at checkout) | `inclusive`; `GST_PERCENT` (18).
- **Upgrade**: Razorpay Checkout opens in the browser (card data never touches us). When the first charge is confirmed by Razorpay, the plan and its limits apply at once; the older subscription is cancelled.
- **Downgrade / switch interval**: scheduled for the end of the paid period (`schedule_change_at: cycle_end`). **Cancel**: `cancel_at_cycle_end`. You keep what you paid for.
- **Failed payment**: the plan stays for a 7-day grace period (`BILLING_GRACE_DAYS`) with emails on day 1, 4 and 7, then the account goes back to Free.
- **Websites above the Free limit** become **read-only** (history kept; no new scans, uptime checks, schedules or alerts), never deleted. The owner has 7 days (`PLAN_CHOICE_DAYS`) to choose which 5 stay active; otherwise the 5 oldest stay. Upgrading again switches them back on.
- **Renewals above Rs 15,000** (RBI e-mandate rule; for example Business yearly): the bank does not debit them automatically; it sends the customer a link to approve each one (Razorpay's FAQ: valid 72 hours). RuPay cards cannot be used for them. Razorpay documents no status for the wait, so SNwebshield recognises it from an unpaid renewal invoice, or a paid period that ended 6 hours ago with no new charge. The app then shows "Approve your renewal", emails on day 1, 4 and 7, and treats it like the grace period until the payment arrives. **Razorpay's test mode cannot simulate this**, so it is proven by tests only until a live renewal.
- **When the 7 days run out** (failed payment or unapproved renewal): Razorpay is checked once more (if it cannot be reached, the plan is left as it is and tried again), the account goes to Free, and the subscription is cancelled at Razorpay, retried until confirmed. A charge that arrives later never restores the plan: it is recorded without an invoice, administrators are emailed, and it waits under Admin > Subscriptions for a refund decision (no automatic refunds). This also happens while `BILLING_ENABLED=false`.
- **Unfinished checkouts** are shown as "being confirmed" for one hour only.
- **Limits of Razorpay:** a subscription paid by UPI or e-mandate cannot change plan; a cancellation cannot be reversed.
- **Never trust the browser**: the page only calls `POST /billing/refresh`, which asks Razorpay (server to server). Webhooks are verified by HMAC-SHA256 (`X-Razorpay-Signature`, raw body, constant time) before anything is read, each event is applied once (body hash), and the subscription is re-fetched from Razorpay when keys are set. A reconcile job (monitor role, every `BILLING_RECONCILE_SECONDS`, 300) also asks Razorpay, so payments are found even with no webhook.
- **Invoices**: a numbered invoice (`SNW-YYYY-000001`) per payment, stored with a fixed copy of seller, buyer, period and GST split; printable from Billing. A receipt email is sent (outbox until SMTP is set up).
- **Admin**: Admin page > Subscriptions (account, plan, status, period end, last payment, invoices; "Refresh from Razorpay" is audited).
- **Audit events** (`execution_events`): checkout_started, subscription_activated, payment_recorded, invoice_issued, payment_grace_started, subscription_ended, plan_changed, plan_choice_started/applied, webhook_received/rejected/failed, billing_email_sent, admin_subscription_refreshed, ...

## backend/.env (never paste these into chat or commit them)
**Billing is OFF by default** (`BILLING_ENABLED=false`): Upgrade buttons say "Paid plans coming soon", and new checkouts and plan changes are refused. Existing subscriptions are still looked after: cancel, check payment, the signed webhook, the grace clean-up and the reconcile job all reach Razorpay (when the keys are set). Plans and limits from `plans.json` still apply. Set `BILLING_ENABLED=true` only for the real checkout test and after it has been verified.
```
BILLING_ENABLED=false                        # true only for the checkout test / when live
RAZORPAY_KEY_ID=rzp_test_xxxxxxxxxxxx        # Dashboard > Account & Settings > API Keys > Generate Test Key
RAZORPAY_KEY_SECRET=...                      # shown once when you generate the key
RAZORPAY_WEBHOOK_SECRET=...                  # any long random text you choose when adding the webhook
RAZORPAY_ALLOW_LIVE=false                    # live keys (rzp_live_...) are refused unless true
GST_MODE=none
GST_PERCENT=18
BILLING_SELLER_NAME=SNIT
BILLING_SELLER_ADDRESS=Dilsukhnagar, Hyderabad, Telangana, India
BILLING_SELLER_GSTIN=                        # empty until GST-registered
SITE_DOMAIN=snwebshield.com
```
Then: `python -m app.cli.razorpay_check` (what is set, yes/no only) and `python -m app.cli.razorpay_check --create` (creates the four Razorpay plans and proves the key works). Restart the API (or the supervisor).

## Webhook (later, when there is a public address)
Dashboard > Settings > Webhooks > Add: URL `https://<public-host>/api/v1/billing/webhook`, the secret above, events: `subscription.authenticated`, `activated`, `charged`, `pending`, `halted`, `cancelled`, `completed`, `updated`. Until then the reconcile job and the "Check payment" button do the work. Webhook handling is proven with signed test payloads in `tests/test_billing.py`.

## Going live (not now)
Complete Razorpay KYC, replace the keys with `rzp_live_...`, set `RAZORPAY_ALLOW_LIVE=true`, set `GST_MODE`, `BILLING_SELLER_GSTIN` and the real `SITE_DOMAIN`, have the Terms/Privacy/Refund text reviewed, add the webhook.
