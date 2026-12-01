// Billing screenshots against the built app with a MOCKED API (no keys, no money, no real data). Run from frontend/ after `npm run build`
// and `npx vite preview --port 5191`:  node tools/billing_screens.mjs
import { chromium } from "@playwright/test";
const OUT = "../docs/proof/phase7/";
const BASE = "http://127.0.0.1:5191";
const offers = [
  { plan: "pro", label: "Pro", max_websites: 25, monthly: 550, yearly: 5500, months_free: 2, charge_monthly_paise: 55000, charge_yearly_paise: 550000 },
  { plan: "business", label: "Business", max_websites: 100, monthly: 2999, yearly: 29990, months_free: 2, charge_monthly_paise: 299900, charge_yearly_paise: 2999000 },
];
const site = (id, extra = {}) => ({ id, domain: `shop${id}.example.com`, name: `shop${id}.example.com`, verification_status: "verified", verification_method: "dns", created_at: "2026-11-01T10:00:00Z", read_only: false, latest_scan: null, summary: null, ...extra });
const base = { plan: "free", plan_label: "Free", max_websites: 5, subscription: null, payments_ready: true, mode: "test", gst_mode: "none", gst_percent: 18, offers,
  choice: { needed: false, deadline: null, keep: 5, websites: [] }, read_only_count: 0 };
const sub = extra => ({ id: 1, plan: "pro", plan_label: "Pro", interval: "monthly", status: "active", current_period_end: "2026-12-28T00:00:00Z", cancel_at_period_end: false, pending_plan: null, pending_interval: null, grace_until: null, ...extra });
const eight = Array.from({ length: 8 }, (_, i) => site(i + 1));
const states = {
  "free": { billing: base, websites: eight.slice(0, 2) },
  "pro-active": { billing: { ...base, plan: "pro", plan_label: "Pro", max_websites: 25, subscription: sub() }, websites: eight.slice(0, 2), invoices: true },
  "payment-failed": { billing: { ...base, plan: "pro", plan_label: "Pro", subscription: sub({ status: "pending", grace_until: "2026-12-05T00:00:00Z" }) }, websites: eight.slice(0, 2) },
  "choose-websites": { billing: { ...base, choice: { needed: true, deadline: "2026-12-05T00:00:00Z", keep: 5, websites: eight.map(s => ({ id: s.id, domain: s.domain, read_only: false })) } }, websites: eight },
  "read-only": { billing: { ...base, read_only_count: 3, choice: { needed: false, deadline: null, keep: 5, websites: eight.map(s => ({ id: s.id, domain: s.domain, read_only: s.id <= 3 })) } }, websites: eight.map(s => ({ ...s, read_only: s.id <= 3 })) },
  "cancelled": { billing: { ...base, plan: "pro", plan_label: "Pro", subscription: sub({ cancel_at_period_end: true }) }, websites: eight.slice(0, 2) },
};
const invoices = { invoices: [{ id: 1, number: "SNW-2026-000001", issued_at: "2026-11-28T10:00:00Z", amount_paise: 55000, details: { seller: { name: "SNIT" }, buyer: {}, gst: { base_paise: 55000, gst_paise: 0 } } }] };
const adminSubs = { payments_ready: true, webhook_ready: true, mode: "test", subscriptions: [
  { id: 1, account_id: 2, email: "asha@example.com", plan: "pro", plan_label: "Pro", interval: "monthly", status: "active", current_period_end: "2026-12-28T00:00:00Z", cancel_at_period_end: false, grace_until: null, last_payment: { status: "captured", amount_paise: 55000, at: "2026-11-28T00:00:00Z" }, invoices: 1 },
  { id: 2, account_id: 3, email: "ravi@example.com", plan: "business", plan_label: "Business", interval: "yearly", status: "pending", current_period_end: "2026-12-30T00:00:00Z", cancel_at_period_end: false, grace_until: "2026-12-05T00:00:00Z", last_payment: { status: "failed", amount_paise: 2999000, at: "2026-11-28T00:00:00Z" }, invoices: 3 },
] };

const browser = await chromium.launch();
const errors = [];
async function shot(name, state, { theme, width, admin, hash, file }) {
  const ctx = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme });
  const page = await ctx.newPage();
  page.on("console", m => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) errors.push(`${name}: ${m.text()}`); });
  page.on("pageerror", e => errors.push(`${name}: ${e}`));
  await page.addInitScript(() => { sessionStorage.setItem("snwebshield_access_token", "mock"); sessionStorage.setItem("snwebshield_access_token_expiry", String(Date.now() + 3600000)); });
  await page.route("**/api/v1/**", route => {
    const path = new URL(route.request().url()).pathname.replace("/api/v1", "");
    const json = body => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
    if (path === "/auth/me") return json({ id: 1, email: "owner@example.com", full_name: "Asha Rao", role: admin ? "admin" : "user", plan: state.billing.plan });
    if (path === "/auth/me/plan") return json({ plan: state.billing.plan, label: state.billing.plan_label, max_websites: state.billing.max_websites, websites_used: state.websites.length, automatic_scan: "weekly", history_days: 30, pdf_report: true });
    if (path === "/websites") return json(state.websites);
    const one = path.match(/^\/websites\/(\d+)$/);
    if (one) return json({ ...state.websites.find(w => w.id === Number(one[1])), scan_now: { allowed: false, reason: "read_only", message: "This website is above the limit of your plan, so it is read-only: its history is kept, but no new scans run. Upgrade, or choose it as one of the websites that stay active (Billing).", remaining: 0, limit: 1 } });
    if (/^\/websites\/\d+\//.test(path)) return json([]);
    if (path === "/billing") return json(state.billing);
    if (path === "/billing/invoices") return json(state.invoices ? invoices : { invoices: [] });
    if (path === "/alerts/preferences") return json({ alerts: [], email_included: true, delivery: "outbox", email: "owner@example.com" });
    if (path === "/admin/subscriptions") return json(adminSubs);
    if (path === "/admin/workers") return json({ healthy: true, roles: [] });
    if (path === "/admin/site-check") return json({ status: "ok", differences: [] });
    if (path === "/admin/users") return json({ plans: ["free", "pro", "business"], users: [] });
    return json({});
  });
  await page.goto(`${BASE}/app/#${hash}`, { waitUntil: "networkidle" });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  if (overflow > 0) errors.push(`${name}: horizontal overflow ${overflow}px`);
  if (admin) await page.getByRole("button", { name: "Admin" }).click();
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${OUT}${file}.png`, fullPage: true });
  await ctx.close();
}
for (const [name, state] of Object.entries(states)) {
  for (const theme of ["light", "dark"]) await shot(`${name}-${theme}`, state, { theme, width: 1280, hash: "/settings/billing", file: `billing-${name}-${theme}` });
  await shot(`${name}-mobile`, state, { theme: "light", width: 360, hash: "/settings/billing", file: `billing-${name}-mobile` });
}
await shot("dashboard-banner", states["payment-failed"], { theme: "light", width: 1280, hash: "/", file: "banner-payment-failed" });
await shot("websites-read-only", states["read-only"], { theme: "light", width: 1280, hash: "/websites/1", file: "website-read-only" });
await shot("admin", states["pro-active"], { theme: "light", width: 1280, admin: true, hash: "/", file: "admin-subscriptions" });
await browser.close();
console.log(errors.length ? "PROBLEMS:\n" + errors.join("\n") : "no console errors, no horizontal overflow");
