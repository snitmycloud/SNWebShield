# Razorpay test-mode checkout: the steps

Everything here uses **Razorpay TEST mode**. No real money moves. Never paste keys or secrets into chat.

## 0. Before switching billing on (run folder)
```powershell
cd C:\SNWebShield-Run\backend
.\.venv\Scripts\python.exe -m app.cli.razorpay_check
```
It prints only yes/no: mode must be `test`, key id and key secret `yes`. If the four plans are missing, run it once with `--create`.

## 1. Switch billing on
Set `BILLING_ENABLED=true` in `C:\SNWebShield-Run\backend\.env`, then:
```powershell
Stop-ScheduledTask -TaskName SNWebShield-Supervisor; Start-ScheduledTask -TaskName SNWebShield-Supervisor
```
Open `http://127.0.0.1:5173/app/`, sign in with an account on the **Free** plan, hard refresh (Ctrl+F5). Allow pop-ups for 127.0.0.1 and switch off ad blockers for this page.

## 2. Upgrade with the India test card
1. Settings > Billing shows "Test mode: no real money is taken".
2. **Monthly**, **Upgrade to Pro**.
3. Card `4718 6091 0820 4366`, any future expiry, any CVV, any name. (The US test card is refused by an India account.)
4. Accept the recurring payment (mandate) consent.
5. On the mock bank page click **Success**. Do not close the window or press Back; wait until it closes.
6. Expected: "Payment confirmed. You are on the Pro plan now." Otherwise copy the message exactly, press **Check payment** after a minute, and note the time.

If the window will not complete: Razorpay Dashboard (Test) > Subscriptions > the newest `created` one > authenticate with the same card > **Success**, then **Check payment** in the app.

## 3. Check
Billing shows Pro and "Renews on <date>"; one invoice, **View / print** opens it; Settings says up to 25 websites; a receipt email is in `%USERPROFILE%\SNWebShield-Private\outbox`; the Dashboard shows the subscription **Active** with one paid charge.

## 4. Renewal and failure (within 3 days of step 2: test card tokens expire)
Dashboard > the subscription > **Charge this now**: first **success** (a second invoice and receipt), then **failure** (Billing turns red, grace period, no downgrade).

## 5. Cancel
Only after step 4, and it **cannot be undone**. Billing > **Cancel plan**: the plan stays Pro until the period ends.

## 6. Switch billing off again
Set `BILLING_ENABLED=false`, restart the same way, and check that Billing says "Paid plans coming soon".
