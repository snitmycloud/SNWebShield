import React, { useCallback, useEffect, useState } from "react";
import { CreditCard, LoaderCircle, ShieldAlert } from "lucide-react";
import { api } from "./lib/api.js";
import { INTERVALS, RENEWAL_APPROVAL_NOTE, bannerView, checkoutNote, choiceView, invoiceHtml, loadCheckoutScript, offerView, paiseToText, paymentFailureText, statusView, subscriptionRow } from "./lib/billing.js";

// Settings > Billing. The page never decides that a payment happened: after the payment window closes it only asks the server to check
// with Razorpay, and shows what the server says.

export function BillingBanner({ billing, onOpen }) {
  const banner = bannerView(billing);
  if (!banner) return null;
  return <div className={`sw-billing-banner ${banner.tone}`} role="status" data-testid="billing-banner"><span>{banner.text}</span>
    <button type="button" className="secondary-button" onClick={onOpen}>{banner.cta}</button></div>;
}

export default function BillingPanel({ onChanged }) {
  const [state, setState] = useState(null), [interval, setInterval_] = useState("monthly"), [busy, setBusy] = useState(""), [error, setError] = useState(""), [note, setNote] = useState("");
  const [invoices, setInvoices] = useState([]), [selected, setSelected] = useState([]);
  const load = useCallback(async () => {
    try {
      const [s, i] = await Promise.all([api.billing(), api.billingInvoices()]);
      setState(s); setInvoices(i.invoices);
      setSelected(sel => (sel.length ? sel : s.choice.websites.filter(w => !w.read_only).map(w => w.id).slice(0, s.choice.keep)));
    } catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const run = async (name, action) => {
    setBusy(name); setError(""); setNote("");
    try { const result = await action(); if (result?.plan) setState(result); await load(); onChanged?.(); } catch (e) { setError(e.message); } finally { setBusy(""); }
  };
  const upgrade = offer => run("upgrade", async () => {
    const made = await api.billingCheckout(offer.plan, interval);
    const Razorpay = await loadCheckoutScript();
    let failure = "";   // Razorpay's own words for why the payment did not complete (shown to the person; never sent to our server)
    let closed = false;
    await new Promise(resolve => {
      const box = new Razorpay({ key: made.key_id, subscription_id: made.subscription_id, name: made.name, description: made.description, prefill: { email: made.email },
        theme: { color: "#0f766e" }, handler: () => resolve(), modal: { ondismiss: () => { closed = true; resolve(); } } });
      box.on?.("payment.failed", response => { failure = paymentFailureText(response); });
      box.open();
    });
    const checked = await api.billingRefresh();   // we only ask the server; it asks Razorpay
    setNote(checkoutNote(offer.plan, checked, { failure, closed }).text);
    return checked;
  });
  if (!state) return <section className="panel sw-box" id="billing" data-testid="billing-panel"><h2><CreditCard size={16} /> Billing</h2>{error ? <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div> : <LoaderCircle className="spin" size={18} />}</section>;
  const status = statusView(state), choice = choiceView(state.choice, selected);
  const paying = state.subscription && ["active", "pending", "halted"].includes(state.subscription.status);
  return <section className="panel sw-box sw-billing" id="billing" data-testid="billing-panel" aria-label="Billing">
    <h2><CreditCard size={16} /> Billing</h2>
    {state.billing_enabled && state.mode === "test" && <p className="sw-test-mode" data-testid="test-mode">Test mode: no real money is taken. Use Razorpay's test cards.</p>}
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    {note && <div className="sw-notice" role="status">{note}</div>}
    {status && <div className={`sw-billing-status ${status.tone}`} data-testid="billing-status"><b>{status.title}</b>{status.text && <p>{status.text}</p>}</div>}
    {choice?.needed && <div className="sw-choice" data-testid="choose-websites"><p>{choice.text}</p>
      <ul>{state.choice.websites.map(w => <li key={w.id}><label><input type="checkbox" checked={selected.includes(w.id)}
        onChange={e => setSelected(sel => (e.target.checked ? [...sel, w.id] : sel.filter(id => id !== w.id)))} /> {w.domain}{w.read_only ? " (read-only now)" : ""}</label></li>)}</ul>
      <button type="button" className="primary-button" disabled={!choice.canSave || busy === "choose"} onClick={() => run("choose", () => api.billingActiveWebsites(selected))}>
        Keep these {choice.keep} active ({choice.picked} chosen)</button></div>}
    {state.billing_enabled && !state.payments_ready ? <p className="sw-muted" data-testid="payments-not-ready">Paid plans open soon. You can keep using the Free plan.</p> : <>
      <div className="sw-interval" role="group" aria-label="Billing period">{INTERVALS.map(([id, label]) =>
        <button key={id} type="button" className={interval === id ? "active" : ""} aria-pressed={interval === id} onClick={() => setInterval_(id)}>{label}{id === "yearly" ? " · 2 months free" : ""}</button>)}</div>
      <div className="sw-offers">{state.offers.map(offer => {
        const v = offerView(offer, interval, state);
        return <article key={offer.plan} className="sw-offer" data-testid={`offer-${offer.plan}`}><h3>{v.title}</h3>
          <p className="sw-price"><b>{v.price}</b> <small>{v.per}</small></p>
          {v.saving && <p className="sw-saving">{v.saving}</p>}{v.gst && <p className="sw-muted">{v.gst}</p>}
          <p className="sw-muted">{v.websites} websites</p>
          {v.approval && <p className="sw-muted">{RENEWAL_APPROVAL_NOTE}</p>}
          <button type="button" className={v.action === "upgrade" ? "primary-button" : "secondary-button"} disabled={v.disabled || Boolean(busy)}
            onClick={() => (v.action === "upgrade" ? upgrade(offer) : run("change", () => api.billingChange(offer.plan, interval)))}>{busy === "upgrade" && v.action === "upgrade" ? "Opening…" : v.label}</button></article>;
      })}</div>
      {state.billing_enabled && <div className="sw-billing-actions">
        <button type="button" className="secondary-button" disabled={Boolean(busy)} onClick={() => run("refresh", async () => { const r = await api.billingRefresh(); setNote("Checked with the payment service."); return r; })}>Check payment</button>
        {paying && !state.subscription.cancel_at_period_end && <button type="button" className="secondary-button" disabled={Boolean(busy)}
          onClick={() => { if (window.confirm("Cancel your plan at the end of the paid period? You keep it until then, and nothing is deleted.")) run("cancel", () => api.billingCancel()); }}>Cancel plan</button>}
      </div>}</>}
    {invoices.length > 0 && <div className="sw-invoices" data-testid="invoices"><h3>Invoices</h3>
      <ul>{invoices.map(i => <li key={i.id}><span>{i.number}</span><span>{paiseToText(i.amount_paise)}</span>
        <button type="button" className="secondary-button" onClick={() => { const w = window.open("", "_blank"); if (w) { w.document.write(invoiceHtml(i)); w.document.close(); w.focus(); w.print(); } }}>View / print</button></li>)}</ul></div>}
  </section>;
}

// Admin > Subscriptions
export function SubscriptionsPanel() {
  const [data, setData] = useState(null), [error, setError] = useState(""), [busy, setBusy] = useState(0);
  const load = useCallback(() => api.adminSubscriptions().then(d => { setData(d); setError(""); }).catch(e => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const refresh = async id => { setBusy(id); try { await api.adminRefreshSubscription(id); await load(); } catch (e) { setError(e.message); } finally { setBusy(0); } };
  const reviewed = async payment => { try { await api.adminRefundReviewed(payment); await load(); } catch (e) { setError(e.message); } };
  return <section className="panel table-panel sw-subscriptions" data-testid="subscriptions-panel">
    <h3 style={{ padding: "12px 16px 0" }}><CreditCard size={15} /> Subscriptions</h3>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    {data && <p className="sw-muted" style={{ padding: "0 16px" }}>Billing: {data.billing_enabled === false ? "OFF (BILLING_ENABLED=false)" : "on"}. Razorpay: {data.mode === "none" ? "not configured" : `${data.mode} mode`}. Webhook secret: {data.webhook_ready ? "set" : "not set"}.</p>}
    {data?.refund_reviews?.length > 0 && <div className="sw-limit" role="alert" data-testid="refund-reviews"><span><b>Late charges waiting for a refund review.</b> Nothing was refunded automatically.
      <ul>{data.refund_reviews.map(r => <li key={r.payment}>Account {r.account_id}: {paiseToText(r.amount_paise)} ({r.payment}) <button type="button" className="secondary-button" onClick={() => reviewed(r.payment)}>Mark reviewed</button></li>)}</ul></span></div>}
    <div className="table-scroll"><table className="sw-stack"><thead><tr><th>Account</th><th>Plan</th><th>Status</th><th>Period ends</th><th>Last payment</th><th>Invoices</th><th /></tr></thead>
      <tbody>{!data ? <tr><td colSpan={7}><div className="loading-rows"><div /><div /></div></td></tr> : data.subscriptions.length === 0 ? <tr><td colSpan={7}>No subscriptions yet.</td></tr>
        : data.subscriptions.map(s => { const r = subscriptionRow(s); return <tr key={s.id}>
          <td data-label="Account">{s.email}</td><td data-label="Plan">{r.plan}</td>
          <td data-label="Status"><span className={`sw-badge ${r.tone}`}><span />{s.status}</span>{r.note && <small> {r.note}</small>}</td>
          <td data-label="Period ends">{r.end}</td><td data-label="Last payment">{r.last}</td><td data-label="Invoices">{s.invoices}</td>
          <td className="sw-row-actions"><button type="button" className="secondary-button" disabled={busy === s.id || !data.payments_ready || data.billing_enabled === false} onClick={() => refresh(s.id)}>Refresh from Razorpay</button></td></tr>; })}</tbody></table></div>
  </section>;
}
