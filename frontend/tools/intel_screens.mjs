// Screenshots of the exploit-data and wrong-result screens in the REAL app, with a mocked API transport (no login, no credentials).
// The data is real: the scanme.nmap.org scan replayed through the current engine with the live CISA KEV and EPSS data.
// Usage (from frontend/, after `npm run build` and `npx vite preview --port 5192`): node tools/intel_screens.mjs <mock_scan.json> <admin_reports.json>
import { chromium } from "@playwright/test";
import { readFileSync } from "node:fs";

const OUT = "../docs/proof/intel/";
const BASE = "http://127.0.0.1:5192";
const scanData = JSON.parse(readFileSync(process.argv[2], "utf-8"));
const adminReports = JSON.parse(readFileSync(process.argv[3], "utf-8"));
const now = "2026-12-01T10:57:00+00:00";
const scan = { id: "scan-1", status: "completed", scan_type: "standard", trigger: "manual", requested_at: now, started_at: now, ended_at: now, message: "Scan finished.", result: { ports: { scanned: 1011, open: 3 }, steps: {} }, progress: {} };
const site = { id: 5, domain: "scanme.nmap.org", name: "scanme.nmap.org", verification_status: "verified", verification_method: "test_target", owner_id: 1, test_target: true, read_only: false, created_at: now,
  latest_scan: scan, summary: { ...scanData.summary, scanned_at: now, certificate: null }, detect: { open_ports: 3, technologies: 2, complete: true }, uptime: { status: "up" },
  scan_now: { allowed: true, reason: null, remaining: 3, limit: 5, message: null } };
const reports = [{ id: 1, website_id: 5, fingerprint: scanData.findings.find(f => f.cve_id === "CVE-2021-40438")?.fingerprint, reason: "does_not_apply", reason_text: "This does not apply to my website", comment: "", status: "open", created_at: now, reviewed_at: null, admin_note: null }];
const intelState = { kev: { last_success_at: now, last_attempt_at: now, records: 1810, version: "2026.11.30", last_error: null, fresh: true, age_hours: 0 }, epss: { last_success_at: now, last_attempt_at: now, records: 175, version: null, last_error: null, fresh: true, age_hours: 0 } };

const browser = await chromium.launch();
const errors = [];
async function open(theme, width, admin = false) {
  const ctx = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme });
  const page = await ctx.newPage();
  page.on("console", m => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) errors.push(m.text()); });
  page.on("pageerror", e => errors.push(String(e)));
  await page.addInitScript(() => { sessionStorage.setItem("snwebshield_access_token", "mock"); sessionStorage.setItem("snwebshield_access_token_expiry", String(Date.now() + 3600000)); });
  await page.route("**/api/v1/**", route => {
    const path = new URL(route.request().url()).pathname.replace("/api/v1", "");
    const json = body => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
    if (path === "/auth/me") return json({ id: 1, email: "owner@example.com", full_name: "Asha Rao", role: admin ? "admin" : "user", plan: "pro" });
    if (path === "/auth/me/plan") return json({ plan: "pro", label: "Pro", max_websites: 25, websites_used: 1, automatic_scan: "daily", history_days: 365, pdf_report: true });
    if (path === "/websites") return json([site]);
    if (path === "/websites/5") return json(site);
    if (path === "/websites/5/scans") return json([scan]);
    if (path === "/websites/5/scans/scan-1") return json({ scan, domain: site.domain, findings: scanData.findings, summary: site.summary, test_target: true, ports: [], technologies: [], observations: [], comparison: null });
    if (path === "/websites/5/finding-reports") return json({ reports: reports.filter(r => r.fingerprint) });
    if (path === "/billing") return json({ plan: "pro", plan_label: "Pro", billing_enabled: false, payments_ready: false, subscription: null, offers: [], choice: { needed: false, keep: 25, websites: [] }, read_only_count: 0 });
    if (path === "/billing/invoices") return json({ invoices: [] });
    if (path === "/alerts/preferences") return json({ alerts: [], email_included: true, delivery: "outbox", email: "owner@example.com" });
    if (path === "/admin/finding-reports") return json(adminReports);
    if (path === "/admin/intel") return json(intelState);
    if (path === "/admin/subscriptions") return json({ payments_ready: false, billing_enabled: false, webhook_ready: true, mode: "test", subscriptions: [] });
    if (path === "/admin/workers") return json({ healthy: true, roles: [] });
    if (path === "/admin/site-check") return json({ status: "ok", differences: [] });
    if (path === "/admin/users") return json({ plans: ["free", "pro", "business"], users: [] });
    if (/\/scans\/scan-1\/comparison$/.test(path)) return json({ counts: {}, new: [], fixed: [], unchanged: [], unsure: [], first_checked: [] });
    return json({});
  });
  return { page, ctx };
}
async function visit(page, hash) {
  await page.goto(`${BASE}/app/#${hash}`, { waitUntil: "networkidle" });
  await page.reload({ waitUntil: "networkidle" });
  await page.waitForTimeout(700);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  if (overflow > 0) errors.push(`${hash}: horizontal overflow ${overflow}px`);
}

for (const theme of ["light", "dark"]) {
  const { page, ctx } = await open(theme, 1280);
  await visit(page, "/");
  await page.screenshot({ path: `${OUT}dashboard-${theme}.png`, fullPage: false });
  await visit(page, "/websites/5/tab/vulnerabilities");
  await page.locator("[data-testid=fix-first]").first().screenshot({ path: `${OUT}fix-first-${theme}.png` });
  await page.locator("[data-testid=needs-checking]").first().screenshot({ path: `${OUT}needs-checking-kev-first-${theme}.png` });
  if (theme === "light") {
    await visit(page, "/websites/5/tab/report");
    await page.screenshot({ path: `${OUT}report-top.png`, fullPage: true, clip: { x: 260, y: 520, width: 1000, height: 900 } });
    await visit(page, "/websites/5/tab/vulnerabilities");
    const reported = page.locator("[data-testid=finding]", { hasText: "CVE-2021-40438" }).first();
    await reported.locator("summary").click();
    await reported.screenshot({ path: `${OUT}finding-kev-details-and-reported.png` });
    const row = page.locator("[data-testid=finding]", { hasText: "CVE-2021-44790" }).first();
    await row.locator("summary").click();
    await row.locator("[data-testid=report-open]").click();
    await page.selectOption("[data-testid=report-reason]", "does_not_apply");
    await page.fill("[data-testid=report-comment]", "We run Ubuntu with the vendor's security fixes applied.");
    await row.screenshot({ path: `${OUT}report-a-wrong-result-form.png` });
  }
  await ctx.close();
}
{
  const { page, ctx } = await open("light", 1280, true);
  await visit(page, "/");
  await page.getByRole("button", { name: "Admin" }).click();
  await page.waitForTimeout(600);
  await page.locator("[data-testid=exploit-data]").first().screenshot({ path: `${OUT}admin-exploit-data.png` });
  await page.locator("[data-testid=report-review]").first().screenshot({ path: `${OUT}admin-review-list.png` });
  await ctx.close();
}
{
  const { page, ctx } = await open("light", 360);
  await visit(page, "/websites/5/tab/vulnerabilities");
  await page.locator("[data-testid=fix-first]").first().screenshot({ path: `${OUT}fix-first-mobile.png` });
  await ctx.close();
}
await browser.close();
console.log(errors.length ? "PROBLEMS:\n" + errors.join("\n") : "no console errors, no horizontal overflow");
