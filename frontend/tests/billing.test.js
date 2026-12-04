import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bannerView, checkoutNote, choiceView, gstNote, invoiceHtml, offerView, paiseToText, rupees, statusView, subscriptionRow } from "../src/lib/billing.js";
import { parseHash } from "../src/lib/monitor.js";

const offers = [
  { plan: "pro", label: "Pro", max_websites: 25, monthly: 550, yearly: 5500, months_free: 2 },
  { plan: "business", label: "Business", max_websites: 100, monthly: 2999, yearly: 29990, months_free: 2 },
];
const free = { plan: "free", plan_label: "Free", subscription: null, offers, gst_mode: "none", gst_percent: 18, choice: { needed: false, keep: 5, websites: [] }, read_only_count: 0 };
const paid = (extra = {}) => ({ ...free, plan: "pro", plan_label: "Pro", subscription: { plan: "pro", plan_label: "Pro", interval: "monthly", status: "active", current_period_end: "2026-12-30T00:00:00Z", cancel_at_period_end: false, grace_until: null, pending_plan: null, ...extra } });

test("money is shown in rupees with Indian grouping", () => {
  assert.equal(rupees(29990), "₹29,990");
  assert.equal(paiseToText(55000), "₹550");
  assert.equal(paiseToText(64900), "₹649");
  assert.equal(paiseToText(12345), "₹123.45");
});

test("offers: Free sees upgrades, yearly shows 2 months free, the current plan is marked and GST follows the setting", () => {
  const monthly = offerView(offers[0], "monthly", free);
  assert.deepEqual([monthly.price, monthly.per, monthly.saving, monthly.action], ["₹550", "/ month", "", "upgrade"]);
  const yearly = offerView(offers[0], "yearly", free);
  assert.deepEqual([yearly.price, yearly.saving], ["₹5,500", "2 months free"]);
  assert.equal(offerView(offers[0], "monthly", paid()).action, "current");
  assert.equal(offerView(offers[0], "yearly", paid()).action, "change");
  assert.equal(offerView(offers[1], "monthly", paid()).action, "upgrade");
  const business = { ...paid(), plan: "business", subscription: { ...paid().subscription, plan: "business" } };
  assert.equal(offerView(offers[0], "monthly", business).action, "change");
  assert.equal(gstNote({ ...free, gst_mode: "exclusive" }), "+ 18% GST at checkout");
  assert.equal(gstNote({ ...free, gst_mode: "inclusive" }), "includes GST");
  assert.equal(gstNote(free), "");
});

test("status wording: active, cancelled, payment failed, waiting for confirmation", () => {
  assert.equal(statusView(free).tone, "muted");
  assert.match(statusView(paid()).text, /Renews on/);
  const cancelled = statusView(paid({ cancel_at_period_end: true }));
  assert.equal(cancelled.tone, "warn");
  assert.match(cancelled.text, /nothing is deleted/);
  const failed = statusView(paid({ grace_until: "2026-12-05T00:00:00Z" }));
  assert.equal(failed.tone, "bad");
  assert.match(failed.text, /goes back to Free/);
  assert.match(statusView({ ...free, subscription: { status: "created" } }).text, /Check payment/);
  assert.equal(statusView(null), null);
});

test("choosing which websites stay active: needs exactly the allowed number, shows the 7-day rule and says nothing is deleted", () => {
  const choice = { needed: true, keep: 5, deadline: "2026-12-05T00:00:00Z", websites: Array.from({ length: 8 }, (_, i) => ({ id: i + 1, domain: `s${i}.example.com`, read_only: false })) };
  assert.equal(choiceView(choice, [1, 2, 3, 4]).canSave, false);
  assert.equal(choiceView(choice, [1, 2, 3, 4, 5]).canSave, true);
  assert.equal(choiceView(choice, [1, 2, 3, 4, 5, 6]).canSave, false);
  assert.equal(choiceView(choice, [1, 2, 3, 4, 99]).picked, 4);
  assert.match(choiceView(choice).text, /5 oldest stay active/);
  assert.match(choiceView(choice).text, /Nothing is deleted/);
  assert.equal(choiceView({ ...choice, needed: false }).text, "");
  assert.equal(choiceView({ needed: true, keep: 5, websites: [{ id: 1 }, { id: 2 }] }, [1, 2]).canSave, true);
});

test("banner: payment failed beats choosing websites beats read-only; nothing to say shows nothing", () => {
  assert.equal(bannerView(free), null);
  assert.equal(bannerView(paid({ grace_until: "2026-12-05T00:00:00Z" })).tone, "bad");
  const choose = { ...free, choice: { needed: true, keep: 5, deadline: "2026-12-05T00:00:00Z", websites: [] } };
  assert.match(bannerView(choose).text, /Choose which 5 websites stay active/);
  assert.match(bannerView({ ...free, read_only_count: 3 }).text, /3 websites are read-only/);
  assert.match(bannerView({ ...free, read_only_count: 1 }).text, /1 website is read-only/);
});

test("the printable invoice shows seller, buyer, GST and total, and escapes everything", () => {
  const html = invoiceHtml({ number: "SNW-2026-000001", issued_at: "2026-11-28T00:00:00Z", amount_paise: 64900,
    details: { seller: { name: "SNIT", address: "Hyderabad", gstin: "36ABCDE1234F1Z5" }, buyer: { name: "<script>alert(1)</script>", email: "a@b.c" }, plan_label: "Pro", interval: "monthly",
      gst: { base_paise: 55000, gst_paise: 9900, percent: 18 }, razorpay_payment_id: "pay_1" } });
  for (const text of ["SNW-2026-000001", "SNIT", "GSTIN: 36ABCDE1234F1Z5", "₹550", "GST (18%)", "₹99", "Total paid", "₹649"]) assert.ok(html.includes(text), text);
  assert.ok(!html.includes("<script>alert(1)"));
  const none = invoiceHtml({ number: "N", issued_at: "2026-11-28T00:00:00Z", amount_paise: 55000, details: { seller: {}, buyer: {}, gst: { base_paise: 55000, gst_paise: 0, percent: 0 } } });
  assert.ok(!none.includes("GST ("));
});

test("admin subscription rows say what happened in plain words", () => {
  const row = subscriptionRow({ status: "pending", plan_label: "Pro", interval: "monthly", current_period_end: "2026-12-30T00:00:00Z", grace_until: "2026-12-05T00:00:00Z", last_payment: { amount_paise: 55000, status: "failed" } });
  assert.equal(row.tone, "bad");
  assert.match(row.note, /payment failed/);
  assert.equal(row.last, "₹550 failed");
  assert.equal(subscriptionRow({ status: "active", plan_label: "Pro", interval: "yearly", cancel_at_period_end: true, last_payment: null }).note, "cancels at period end");
});

test("the browser never sends a price or a payment status to the server", () => {
  const api = readFileSync(new URL("../src/lib/api.js", import.meta.url), "utf-8");
  const billingPart = api.slice(api.indexOf("billing:"), api.indexOf("adminRefreshSubscription"));
  assert.match(billingPart, /billingCheckout: \(plan, interval\) => jsonPost\("\/billing\/checkout", \{ plan, interval \}\)/);
  assert.match(billingPart, /billingRefresh: \(\) => jsonPost\("\/billing\/refresh", \{\}\)/);
  assert.ok(!/amount|razorpay_payment_id|razorpay_signature|status/.test(billingPart));
  const panel = readFileSync(new URL("../src/BillingPanel.jsx", import.meta.url), "utf-8");
  assert.ok(!/razorpay_signature|razorpay_payment_id/.test(panel), "the payment window's result is never sent to our server");
});

test("the billing link opens Settings", () => {
  assert.deepEqual(parseHash("#/settings/billing"), { page: "settings", alert: null, billing: true });
});

test("a read-only website says so in plain words on the Scan now line", async () => {
  const { scanNowText } = await import("../src/lib/detect.js");
  assert.equal(scanNowText({ reason: "read_only", remaining: 0, limit: 1 }), "Read-only: above your plan limit.");
});

import { paymentFailureText } from "../src/lib/billing.js";
test("a failed payment shows Razorpay's reason in plain words, for any shape of answer", () => {
  assert.match(paymentFailureText({ error: { code: "BAD_REQUEST_ERROR", description: "Payment failed", reason: "payment_failed" } }), /Payment failed\. Nothing was charged/);
  assert.match(paymentFailureText({ error: { reason: "authentication_failed" } }), /authentication_failed/);
  for (const odd of [null, undefined, "text", 5, {}, { error: null }, { error: {} }]) assert.match(paymentFailureText(odd), /did not go through/);
  assert.ok(paymentFailureText({ error: { description: "x".repeat(900) } }).length < 320);
});

test("with billing off on the server every Upgrade button says 'Paid plans coming soon' and is disabled; prices still show", () => {
  const off = { ...free, billing_enabled: false, payments_ready: false };
  for (const offer of offers) {
    const v = offerView(offer, "monthly", off);
    assert.deepEqual([v.action, v.label, v.disabled], ["off", "Paid plans coming soon", true]);
  }
  assert.equal(offerView(offers[0], "yearly", off).price, "₹5,500");
  const on = offerView(offers[0], "monthly", { ...free, billing_enabled: true });
  assert.deepEqual([on.action, on.label, on.disabled], ["upgrade", "Upgrade to Pro", false]);
  assert.equal(offerView(offers[0], "monthly", free).action, "upgrade");   // an older server answer without the flag behaves as before
});

test("the payment window's end is told in plain words, and only the server makes a plan active", () => {
  assert.match(checkoutNote("pro", { plan: "pro", plan_label: "Pro" }, { closed: true }).text, /Payment confirmed/);
  assert.equal(checkoutNote("pro", { plan: "free" }, { failure: "The payment did not go through." }).tone, "bad");
  assert.match(checkoutNote("pro", { plan: "free" }, { closed: true }).text, /closed the payment window/);
  assert.match(checkoutNote("pro", { plan: "free" }, {}).text, /still being confirmed/);
});

test("renewals above Rs 15,000 are announced before checkout and asked for when due", () => {
  assert.equal(offerView(offers[1], "yearly", free).approval, true);
  assert.equal(offerView(offers[1], "monthly", free).approval, false);
  assert.equal(offerView(offers[0], "yearly", free).approval, false);
  const waiting = paid({ approval_needed: true, grace_until: "2026-12-12T00:00:00Z" });
  assert.equal(statusView(waiting).title, "Approve your renewal");
  assert.equal(bannerView(waiting).cta, "Approve your renewal");
});
