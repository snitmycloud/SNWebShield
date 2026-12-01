"""Check the Razorpay setup without printing any key or secret.

    python -m app.cli.razorpay_check            # reports the mode and what is set (yes/no only)
    python -m app.cli.razorpay_check --create   # also creates the four Razorpay plans (Pro/Business x monthly/yearly) from plans.json

Creating plans proves the key works. It is safe to repeat: a plan is only created when none exists for that exact price.
"""
import sys

from app.core.config import settings
from app.db.session import SessionLocal
from app.services import billing, razorpay_client


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    yes = lambda v: "yes" if v else "NO"
    print(f"Razorpay mode:        {razorpay_client.mode()}  (test keys start with rzp_test_)")
    print(f"Key id set:           {yes(settings.razorpay_key_id)}")
    print(f"Key secret set:       {yes(settings.razorpay_key_secret.get_secret_value())}")
    print(f"Webhook secret set:   {yes(razorpay_client.webhook_configured())}")
    print(f"Live keys allowed:    {yes(settings.razorpay_allow_live)}")
    print(f"GST mode:             {settings.gst_mode} ({settings.gst_percent:g}%)")
    if not razorpay_client.configured():
        print("\nPayments are OFF: set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET (test keys) in backend/.env, then restart the API.")
        return 1
    if "--create" not in args:
        print("\nKeys are set. Run with --create to create the plans and prove the key works.")
        return 0
    client = razorpay_client.Client()
    with SessionLocal() as db:
        try:
            for plan in billing.paid_plans():
                for interval in billing.INTERVALS:
                    plan_id = billing.ensure_billing_plan(db, client, plan, interval)
                    print(f"{plan:9} {interval:8} {billing.charge_paise(plan, interval) / 100:>10,.2f} INR  -> {plan_id}")
            db.commit()
        except razorpay_client.RazorpayError as error:
            db.rollback()
            print(f"\nRazorpay refused the request (HTTP {error.status}, {error.code}). Check the key id and secret.")
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
