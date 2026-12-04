// Billing helpers (no network, unit-tested). The server decides prices and payment status; this file only words them.
// Nothing here ever decides that a payment happened: the page asks the server and shows what it says.

export const INTERVALS = [["monthly", "Monthly"], ["yearly", "Yearly"]];
const esc = s => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export const rupees = n => "₹" + Number(n).toLocaleString("en-IN");
export const paiseToText = paise => {
  const value = Number(paise) / 100;
  return "₹" + value.toLocaleString("en-IN", { minimumFractionDigits: Number.isInteger(value) ? 0 : 2, maximumFractionDigits: 2 });
};
const day = iso => (iso ? new Date(iso).toLocaleDateString("en-IN", { dateStyle: "medium" }) : "");

export function gstNote(state) {
  return state?.gst_mode === "exclusive" ? `+ ${state.gst_percent}% GST at checkout` : state?.gst_mode === "inclusive" ? "includes GST" : "";
}

// One card per paid plan: the price for the chosen interval, "2 months free" for yearly, and what the button does.
export function offerView(offer, interval, state) {
  const current = state?.plan, sub = state?.subscription;
  const rank = ["free", ...(state?.offers || []).map(o => o.plan)];
  const here = current === offer.plan && sub && sub.interval === interval && ["active", "pending", "halted"].includes(sub.status);
  const higher = rank.indexOf(offer.plan) > rank.indexOf(current);
  const paying = sub && ["active", "pending", "halted"].includes(sub.status);
  let action = "upgrade", label = `Upgrade to ${offer.label}`;
  if (state && state.billing_enabled === false) { action = "off"; label = "Paid plans coming soon"; }   // BILLING_ENABLED is false on the server: nothing can be bought yet
  else if (here) { action = "current"; label = "Your plan"; }
  else if (paying && !higher && offer.plan !== current) { action = "change"; label = `Switch to ${offer.label} at the end of the period`; }
  else if (paying && offer.plan === current) { action = "change"; label = `Switch to ${interval} billing at the end of the period`; }
  const price = interval === "yearly" ? offer.yearly : offer.monthly;
  return { plan: offer.plan, title: offer.label, price: rupees(price), per: interval === "yearly" ? "/ year" : "/ month",
    saving: interval === "yearly" && offer.months_free ? `${offer.months_free} months free` : "", gst: gstNote(state), action, label,
    websites: offer.max_websites, approval: price * (state?.gst_mode === "exclusive" ? 1 + state.gst_percent / 100 : 1) > 15000, disabled: action === "current" || action === "off" };
}

// The status line at the top of the Billing panel.
export function statusView(state) {
  if (!state) return null;
  const sub = state.subscription;
  if (!sub || !["active", "pending", "halted"].includes(sub.status)) {
    return { tone: "muted", title: `You are on the ${state.plan_label} plan`, text: sub && ["created", "authenticated"].includes(sub.status) ? "A payment is being confirmed. If you just paid, press Check payment." : "" };
  }
  if (sub.approval_needed) return { tone: "bad", title: "Approve your renewal", text: `Payments above ₹15,000 are not taken automatically. Your bank sends you a link to approve this one. Your ${sub.plan_label} plan stays active until ${day(sub.grace_until)}; after that your account goes back to Free. Nothing is deleted.` };
  if (sub.grace_until) return { tone: "bad", title: "Your last payment failed", text: `Your ${sub.plan_label} plan stays active until ${day(sub.grace_until)}. After that your account goes back to Free. Nothing is deleted. Pay again to keep it.` };
  if (sub.cancel_at_period_end) return { tone: "warn", title: `${sub.plan_label} plan ends on ${day(sub.current_period_end)}`, text: "You cancelled. You keep everything you paid for until then. After that your account goes back to Free; nothing is deleted." };
  if (sub.pending_plan) return { tone: "info", title: `${sub.plan_label} plan, ${sub.interval}`, text: `On ${day(sub.current_period_end)} it changes to ${sub.pending_plan} (${sub.pending_interval}).` };
  return { tone: "good", title: `${sub.plan_label} plan, ${sub.interval}`, text: sub.current_period_end ? `Renews on ${day(sub.current_period_end)}.` : "Active." };
}

// "Choose which N websites stay active": the rule, the deadline, and whether the selection can be saved.
export function choiceView(choice, selected = []) {
  if (!choice) return null;
  const sites = choice.websites || [];
  const keep = Math.min(choice.keep, sites.length);
  const picked = selected.filter(id => sites.some(s => s.id === id));
  const left = choice.deadline ? Math.max(0, Math.ceil((new Date(choice.deadline).getTime() - Date.now()) / 86400000)) : null;
  return { needed: Boolean(choice.needed), keep, picked: picked.length, canSave: picked.length === keep && keep > 0,
    deadline: choice.deadline ? day(choice.deadline) : "", daysLeft: left,
    text: choice.needed ? `Your plan keeps ${choice.keep} websites active. Choose which ones.${choice.deadline ? ` If you do not choose by ${day(choice.deadline)}, the ${choice.keep} oldest stay active.` : ""} The others become read-only: you keep their history, but no new scans or monitoring. Nothing is deleted.` : "" };
}

// The banner shown on every page when something needs attention. Nothing to show returns null.
export function bannerView(state) {
  if (!state) return null;
  const sub = state.subscription;
  if (sub && sub.approval_needed) return { tone: "bad", text: `Approve your renewal with the link from your bank. Your plan stays active until ${day(sub.grace_until)}.`, cta: "Approve your renewal" };
  if (sub && sub.grace_until && ["pending", "halted", "active"].includes(sub.status)) return { tone: "bad", text: `Your last payment failed. Your plan stays active until ${day(sub.grace_until)}.`, cta: "Fix payment" };
  if (state.choice?.needed) return { tone: "warn", text: `Choose which ${state.choice.keep} websites stay active${state.choice.deadline ? ` by ${day(state.choice.deadline)}` : ""}.`, cta: "Choose websites" };
  if (state.read_only_count > 0) return { tone: "info", text: `${state.read_only_count} website${state.read_only_count === 1 ? " is" : "s are"} read-only (above your plan limit). Your history is kept.`, cta: "See plans" };
  return null;
}

// The printable invoice. Everything is escaped. The numbers are the server's.
export function invoiceHtml(invoice) {
  const d = invoice.details || {}, seller = d.seller || {}, buyer = d.buyer || {}, gst = d.gst || {};
  const row = (a, b) => `<tr><td>${esc(a)}</td><td style="text-align:right">${esc(b)}</td></tr>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Invoice ${esc(invoice.number)}</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;color:#14213a;max-width:680px;margin:32px auto;padding:0 16px}h1{font-size:22px}table{width:100%;border-collapse:collapse;margin:16px 0}td{padding:8px 0;border-bottom:1px solid #dde4ee}.muted{color:#4d5b72;font-size:14px}</style></head><body>
<h1>Invoice ${esc(invoice.number)}</h1><p class="muted">${esc(day(invoice.issued_at))}</p>
<p><b>${esc(seller.name)}</b><br>${esc(seller.address)}${seller.gstin ? `<br>GSTIN: ${esc(seller.gstin)}` : ""}</p>
<p>Billed to: ${esc(buyer.name)} (${esc(buyer.email)})</p>
<table>${row(`${d.plan_label || d.plan} plan (${d.interval})`, paiseToText(gst.base_paise ?? invoice.amount_paise))}
${gst.gst_paise ? row(`GST (${gst.percent}%)`, paiseToText(gst.gst_paise)) : ""}${row("Total paid", paiseToText(invoice.amount_paise))}</table>
<p class="muted">${d.period_start ? `Period: ${esc(day(d.period_start))} to ${esc(day(d.period_end))}. ` : ""}Payment reference: ${esc(d.razorpay_payment_id || "")}.</p></body></html>`;
}

export function loadCheckoutScript(doc = typeof document !== "undefined" ? document : null) {
  return new Promise((resolve, reject) => {
    if (!doc) return reject(new Error("No browser"));
    if (typeof window !== "undefined" && window.Razorpay) return resolve(window.Razorpay);
    const script = doc.createElement("script");
    script.src = "https://checkout.razorpay.com/v1/checkout.js";
    script.async = true;
    script.onload = () => (window.Razorpay ? resolve(window.Razorpay) : reject(new Error("The payment window could not be loaded.")));
    script.onerror = () => reject(new Error("The payment window could not be loaded. Check your connection and try again."));
    doc.head.appendChild(script);
  });
}

// Admin > Subscriptions
export function subscriptionRow(s) {
  const tone = { active: "good", pending: "bad", halted: "bad", cancelled: "muted", expired: "muted", replaced: "muted" }[s.status] || "warn";
  return { tone, plan: `${s.plan_label} (${s.interval})`, end: day(s.current_period_end), last: s.last_payment ? `${paiseToText(s.last_payment.amount_paise)} ${s.last_payment.status}` : "none",
    note: s.grace_until ? `payment failed, plan ends ${day(s.grace_until)}` : s.cancel_at_period_end ? "cancels at period end" : "" };
}

// The message Razorpay's payment window gives when a payment fails (event "payment.failed"). Any shape; always a short plain sentence.
export function paymentFailureText(response) {
  const e = response && typeof response === "object" ? (response.error || response) : {};
  const reason = [e.description, e.reason, e.code].find(v => typeof v === "string" && v.trim());
  return reason ? `The payment did not go through: ${reason.trim().slice(0, 200)}. Nothing was charged. You can try again or use another card.` : "The payment did not go through. Nothing was charged. You can try again.";
}

// What the person is told after the payment window. `checked` is what the SERVER found at Razorpay; nothing else makes a plan active.
export function checkoutNote(offerPlan, checked, window_) {
  if (checked?.plan === offerPlan) return { tone: "good", text: `Payment confirmed. You are on the ${checked.plan_label} plan now.` };
  if (window_?.failure) return { tone: "bad", text: window_.failure };
  if (window_?.closed) return { tone: "warn", text: "You closed the payment window before the payment finished. Your plan has not changed. If your bank shows a charge, press Check payment." };
  return { tone: "info", text: "The payment is still being confirmed. Your plan changes as soon as it is. Press Check payment in a minute." };
}

export const RENEWAL_APPROVAL_NOTE = "Above ₹15,000: your bank asks you to approve every renewal (RuPay cards cannot be used for this).";
