# Razorpay test-mode checkout: the steps (Monday)

Everything here uses **Razorpay TEST mode**. No real money moves. Never paste keys or secrets into chat.

## What went wrong last time (so you can avoid it)
- The US test card (4384 7968 2770 3274) is **refused** by an India account (`international_transaction_not_allowed`). Use the India card below.
- With the India card the payment was **cancelled at the mock bank page** (`payment_cancelled`): the window was closed or went back before **Success** was accepted.
- Our server only believes Razorpay. It never believes the browser, so the plan changes only when Razorpay says the subscription is active.

## 0. Before you start
0. **Switch billing on for the test:** add `BILLING_ENABLED=true` to `backend\.env` and restart the supervisor. It is OFF by default; with it off, every Upgrade button says "Paid plans coming soon". Turn it off again after the test unless you are going live.
1. `backend\.env` has `RAZORPAY_KEY_ID` (rzp_test_...), `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET`.
2. From `backend`: `python -m app.cli.razorpay_check` should say mode `test` and all three set. (`--create` once if the four plans are missing.)
3. Restart the supervisor so the API runs the newest code (reuse of an unpaid checkout, the failure message on the page). Wait about 30 seconds, then open `http://127.0.0.1:5173/app/`, sign in, and hard refresh (Ctrl+F5).
4. In the browser **allow pop-ups and cookies for 127.0.0.1** (the bank page can open in a pop-up). Disable ad or tracker blockers for this page for the test. Use one normal window, not private mode.
5. Account: use the account that is on the **Free** plan (Settings should say "Your plan: Free").

## 1. Upgrade with the India test card
1. Settings > Billing. You should see the yellow "Test mode: no real money is taken" line.
2. Choose **Monthly**, click **Upgrade to Pro**. The Razorpay window opens.
3. Choose **Card** and enter: number `4718 6091 0820 4366`, any future expiry (for example 12/30), any CVV (for example 123), any name.
4. Accept the **recurring payment / mandate consent** if it asks.
5. The **mock bank page** opens. Click **Success**. **Do not close the window, do not press Back.** Wait until it closes by itself.
6. The Billing panel should say "Payment confirmed. You are on the Pro plan now."
   - If it shows a red message, the page now prints Razorpay's own reason. Write it down exactly.
   - If nothing is shown, press **Check payment**, wait one minute, press it again.

## 2. Dashboard fallback (if the window will not complete)
1. Razorpay Dashboard (Test mode) > Subscriptions > open the newest `created` subscription.
2. Authenticate it from the Dashboard: choose card, enter the same card, a CVV, click **Success**.
3. Back in the app: Settings > Billing > **Check payment** (or wait up to 5 minutes: the reconcile job asks Razorpay by itself).

## 3. What to check after a successful upgrade (tell me, I will verify the server side)
- Billing shows Pro, "Renews on <date>", and one invoice (SNW-2026-000001) under Invoices; **View / print** opens it.
- Settings shows "Up to 25 websites".
- A receipt email is in `%USERPROFILE%\SNWebShield-Private\outbox` (subject "[SNwebshield] Receipt SNW-...").
- Razorpay Dashboard > Subscriptions shows the subscription **Active**, with one paid charge.

## 4. Cancel
1. Billing > **Cancel plan** > confirm.
2. Expected: the plan stays **Pro**; the status says "Pro plan ends on <date>. You keep everything you paid for until then." Razorpay shows the subscription as cancelling at the end of the cycle.

## 5. "Charge this now" (tell me BEFORE you press it, and which one)
These need an **active** subscription that is NOT cancelled (do them before step 4, or upgrade again after cancelling). Razorpay Dashboard (Test) > Subscriptions > the subscription > **Charge this now**. Card tokens in test mode only work within 3 days of the first authentication.
- **A. Success (renewal):** simulate success. Expected: a second payment and invoice (SNW-2026-000002), a second receipt email, the period end moves one month, the plan stays Pro.
- **B. Failure (grace period):** simulate failure. Expected: Billing turns red ("Your last payment failed. Your Pro plan stays active until <date 7 days ahead>"), a red banner on every page, and no downgrade yet. After that, reminder emails appear on day 1, 4 and 7, and after 7 days the account goes back to Free (nothing deleted). I can verify the 7-day timeline with the test clock; you do not have to wait.

## 6. Send me
For each step: worked or failed, the exact red message if any, the time. If a payment fails, the reason is also visible to me through the Razorpay API, so tell me the time of the attempt.

## Notes
- Webhooks cannot reach your computer yet (no public address). The reconcile job (every 5 minutes) and **Check payment** find payments instead. Signed-webhook handling is proven by tests.
- Nothing from this test touches `main`. The work is on `feat/phase7-payments`.
