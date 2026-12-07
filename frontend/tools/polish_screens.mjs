// Screenshots of every main page (light and dark, desktop and phone) against the built app with a MOCKED API: no sign-in, no real data, no network.
// Run from frontend/ after `npm run build` and `npx vite preview --port 5192`:  node tools/polish_screens.mjs [outdir]
import { chromium } from "@playwright/test";
import { mkdirSync } from "node:fs";

const OUT = process.argv[2] || "../docs/proof/polish";
const BASE = "http://127.0.0.1:5192";
const ONLY = (process.env.SHOTS || "").split(",").filter(Boolean);     // for example SHOTS=00-sign-in,06-report
mkdirSync(OUT, { recursive: true });

const at = "2026-12-07T06:43:17Z";
const summary = {
  score: 74, grade: "C", incomplete: true, confirmed: 6, needs_checking: 52,
  counts: { critical: 0, high: 2, medium: 2, low: 2, info: 3 },
  weights: { critical: 30, high: 15, medium: 7, low: 2 }, caps: { critical: 49, high: 74, medium: 89 }, cap_step: 3, floors: { critical: 20, high: 50, medium: 75 },
  host: { count: 0 }, kev: { confirmed: 0, possible: 0 }, accepted: 0, fixed: 0, access_blocked: 0,
  categories: [
    { key: "software", label: "Software updates", score: 74, grade: "C", problems: 2, status: "checked" },
    { key: "services", label: "Exposed services", score: 93, grade: "A", problems: 1, status: "checked" },
    { key: "web", label: "Web settings", score: 89, grade: "B", problems: 3, status: "checked" },
    { key: "wordpress", label: "WordPress", score: null, grade: null, problems: 0, status: "not_applicable" },
  ],
  certificate: { days_left: 54, expires_at: "2027-01-30T00:00:00Z", port: 443 }, scan_id: "s2", scanned_at: at,
  changes: { new: 1, fixed: 0, unchanged: 60, updated_rules: 3, first_checked: 34, could_not_confirm: 2, access_blocked: 0 },
};
const slow = "Your server answered slowly, so we stopped identifying the software on some ports. Those were not checked, which is not the same as being secure.";
const latest = { id: "s2", status: "incomplete", scan_type: "standard", trigger: "manual", requested_at: at, started_at: at, ended_at: "2026-12-07T06:45:02Z", resolved_ip: "203.0.113.10",
  message: "We could not finish these checks: extra template checks. Results are incomplete. It does not mean your website is safe.",
  result: { notes: [{ kind: "cut", tone: "warn", text: slow }], ports: { scanned: 1000, planned: 1000, open: 4, closed: 990, filtered: 6 },
    steps: { ports: { state: "ok" }, versions: { state: "ok", unanswered: [31337] }, page: { state: "ok" }, technologies: { state: "ok" }, exposed: { state: "ok" },
      configuration: { state: "ok" }, dns: { state: "ok" }, subdomains: { state: "could_not_check" }, vulnerabilities: { state: "ok", checked: 2 }, lifecycle: { state: "ok" },
      wordpress: { state: "not_applicable", reason: "not_wordpress" } } } };
const site = (id, domain, extra = {}) => ({ id, domain, name: domain, display_domain: null, verification_status: "verified", verification_method: "dns", verified_at: "2026-12-01T09:00:00Z",
  created_at: "2026-12-01T08:50:00Z", read_only: false, detect: { open_ports: 4, technologies: 2, complete: false }, test_target: false, latest_scan: latest, summary, uptime: null,
  schedule: { next_scan_at: "2026-12-08T06:00:00Z", every_hours: 24 }, scan_now: { allowed: true, remaining: 1, limit: 1 }, ...extra });
const websites = [
  site(1, "scanme.example.org", { test_target: true, verification_method: "test_target" }),
  site(2, "www.example.com", { latest_scan: { ...latest, status: "completed", message: "Scan finished: 1 open port, 3 technologies and 1 exposed file found." },
    summary: { ...summary, score: 93, grade: "A", incomplete: false, confirmed: 1, needs_checking: 0, counts: { critical: 0, high: 0, medium: 1, low: 0, info: 1 } } }),
  site(3, "new-shop.example.net", { verification_status: "pending", verification_method: null, latest_scan: null, summary: null, detect: null }),
];

let n = 0;
const finding = (check_id, title, severity, you_have, extra = {}) => ({ id: ++n, fingerprint: `f${n}`, kind: "vulnerability", check_id, title, severity, you_have,
  location: "scanme.example.org:22", port: 22, confidence: "confirmed", group: "findings", scored: true, state: { status: "open" }, recheckable: true,
  you_should_have: "A current, supported version", why: "This problem is publicly known, so attackers know about it.", how_to_fix: "Update the software, then run the scan again.",
  evidence: "Your server reports this version.", sources: ["nvd"], details: {}, cvss_score: null, cve_id: null, ...extra });
const needs = (check_id, title, you_have, severity, score) => finding(check_id, title, severity, you_have, { confidence: "possible", group: "needs_checking", scored: false, cvss_score: score,
  caveat: "Your system may have fixed this without changing the version number." });
const findings = [
  finding("cve-group:openssh", "OpenSSH has 8 known vulnerabilities that are not fixed on this server – update OpenSSH or upgrade the OS", "high", "OpenSSH 6.6.1p1"),
  finding("eol:distro:ubuntu-14.04", "Ubuntu 14.04 no longer receives security updates", "high", "Ubuntu 14.04", { kind: "lifecycle" }),
  finding("tls:self-signed", "The certificate is self-signed", "medium", "A self-signed certificate", { location: "scanme.example.org:31337", port: 31337 }),
  finding("port:9929", "A service you may not mean to expose is open", "medium", "Port 9929 open"),
  finding("header:csp", "No Content-Security-Policy header", "low", "No header", { location: "scanme.example.org:80", port: 80 }),
  finding("header:hsts", "No Strict-Transport-Security header", "low", "No header", { location: "scanme.example.org:443", port: 443 }),
  ...Array.from({ length: 50 }, (_, i) => needs(`cve:CVE-2020-${1000 + i}`, `OpenSSH 6.6.1p1 has a known vulnerability (CVE-2020-${1000 + i})`, "OpenSSH 6.6.1p1", i < 5 ? "high" : "medium", 7.5 - i / 20)),
  needs("cve:CVE-2021-2001", "Apache 2.4.7 has a known vulnerability (CVE-2021-2001)", "Apache 2.4.7", "high", 7.8),
  needs("cve:CVE-2021-2002", "Apache 2.4.7 has a known vulnerability (CVE-2021-2002)", "Apache 2.4.7", "medium", 5.3),
];
const row = (key, label, detail) => ({ key, label, detail });
const coverage = {
  checked: [row("ports", "Open ports", "1000 ports tried, 4 open"), row("versions", "Software and versions", "3 open services answered and were read"), row("page", "Your website's page", "read from scanme.example.org"),
    row("technologies", "Technologies the site uses", "2 technologies recognised"), row("exposed", "Exposed files and admin pages", "40 well-known addresses looked at"),
    row("configuration", "HTTPS, certificates, security headers and cookies", "checked"), row("dns", "Email and DNS records", "SPF, DMARC and related records read"),
    row("vulnerabilities", "Known vulnerabilities", "2 products with a visible version looked up"), row("lifecycle", "End-of-life software", "compared with end-of-life dates")],
  not_checked: [row("versions", "Services that stayed silent", "these ports accepted a connection but did not answer: 31337"), row("subdomains", "Subdomain list", "the outside service did not answer"),
    row("login", "Pages behind the login", "pages behind the login were not checked")],
  not_applicable: [row("wordpress", "WordPress, plugins and themes", "this is not a WordPress site"), row("zap", "Page-by-page web checks", "switched off")],
  note: "We never log in, send forms or try passwords, so anything behind a login is not checked.",
};
const detail = {
  scan: latest, domain: "scanme.example.org", findings, summary, coverage, resolved_by_distro: [], distro: null, test_target: true,
  ports: [{ port: 22, state: "open", service: "ssh", product: "OpenSSH", version: "6.6.1p1" }, { port: 80, state: "open", service: "http", product: "Apache httpd", version: "2.4.7", http: { headers: { server: "Apache/2.4.7 (Ubuntu)" } } },
    { port: 9929, state: "open", service: "unknown" }, { port: 31337, state: "open", service: "unknown", service_guess: true }],
  technologies: [{ name: "Apache", category: "Web server", version: "2.4.7", source: "builtin", port: 80 }, { name: "Ubuntu", category: "Operating system", version: null, source: "builtin", port: 80 }],
  dns: [{ key: "spf", status: "missing", data: {} }, { key: "dmarc", status: "missing", data: {} }, { key: "mx", status: "present", data: {} }],
  exposed: [{ path: "/server-status", status: "found" }], subdomains: [],
};
const brief = (f) => ({ fingerprint: f.fingerprint, title: f.title, severity: f.severity, location: f.location });
const comparison = { previous: { scan_id: "s1", scanned_at: "2026-12-07T06:02:03Z", status: "incomplete" }, counts: summary.changes,
  new: [brief(findings[3])], updated_rules: findings.slice(6, 9).map(brief), first_checked: findings.slice(9, 43).map(brief), fixed: [], unchanged: findings.slice(43).map(brief),
  could_not_confirm: findings.slice(1, 3).map(brief), access_blocked: [] };
const events = [{ at, action: "scan_requested", detail: { trigger: "manual" } }, { at: "2026-12-01T09:00:00Z", action: "ownership_verified", detail: { method: "dns" } }, { at: "2026-12-01T08:50:00Z", action: "website_added", detail: { domain: "scanme.example.org" } }];
const points = [["12-01", 68, "D"], ["12-03", 71, "C"], ["12-05", 74, "C"], ["12-07", 74, "C"]].map(([d, score, grade]) => ({ at: `2026-${d}T06:00:00Z`, score, grade, incomplete: false, model: 3 }));
const account = { id: 1, email: "owner@example.com", full_name: "Asha Rao", role: "user", plan: "pro", mfa_enabled: true };
const plan = { plan: "pro", label: "Pro", max_websites: 25, websites_used: 3, automatic_scan: "daily", history_days: 365, pdf_report: true, unlimited_scans: false };
const billing = { plan: "pro", plan_label: "Pro", max_websites: 25, subscription: null, payments_ready: false, mode: "test", gst_mode: "none", gst_percent: 18, offers: [], choice: { needed: false, deadline: null, keep: 25, websites: [] }, read_only_count: 0 };

function answer(path, role) {
  const who = { ...account, role };
  if (path === "/auth/session") return { csrf_token: "mock", expires_at: new Date(Date.now() + 6 * 3600000).toISOString(), idle_minutes: 600, admin: who };
  if (path === "/auth/me") return who;
  if (path === "/auth/me/plan") return plan;
  if (path === "/websites") return websites;
  if (/^\/websites\/\d+$/.test(path)) return websites.find(w => w.id === Number(path.split("/")[2]));
  if (/\/comparison$/.test(path)) return comparison;
  if (/\/scans\/[^/]+$/.test(path)) return detail;
  if (/\/scans$/.test(path)) return [latest, { ...latest, id: "s1", requested_at: "2026-12-07T06:02:03Z", ended_at: "2026-12-07T06:04:00Z" }];
  if (/\/audit$/.test(path)) return { events };
  if (/\/trend$/.test(path)) return { points };
  if (path.startsWith("/websites/") && path.endsWith("/finding-reports")) return { reports: [] };
  if (path === "/branding") return process.env.BRANDED ? { allowed: true, active: true, branding: { company_name: "Acme Web Studio", logo: null, powered_by: true } } : { allowed: false, branding: null };
  if (path === "/notifications") return { unread: 0, items: [] };
  if (path === "/billing") return billing;
  if (path === "/billing/invoices") return { invoices: [] };
  if (path === "/alerts/preferences") return { alerts: [], email_included: true, delivery: "outbox", email: account.email };
  if (path === "/webhooks") return { allowed: true, webhooks: [], types: [{ type: "new_serious_finding", label: "New serious finding" }], max: 3 };
  if (path === "/auth/mfa") return { enabled: true, required: false, available: true, backup_codes_left: 8 };
  if (path === "/auth/sessions") return { sessions: [{ id: 1, current: true, started_at: at, last_used_at: at, ip: "203.0.113.5", device: "Chrome on Windows" }] };
  if (path === "/auth/email-change") return { pending: null };
  if (path === "/auth/deletion") return { requested: false };
  if (path === "/admin/users") return { plans: ["free", "pro", "business"], users: [{ id: 1, full_name: "Asha Rao", email: account.email, role: "admin", plan: "pro", websites: 3, email_verified: true, is_active: true }] };
  if (path === "/admin/workers") return { healthy: true, roles: [] };
  if (path === "/admin/site-check") return { status: "ok", differences: [] };
  if (path === "/admin/subscriptions") return { payments_ready: false, webhook_ready: false, mode: "test", subscriptions: [], refund_reviews: [] };
  if (path === "/admin/finding-reports") return { reports: [], by_check: [] };
  if (path === "/admin/scan-health") return { days: 7, scans: 0, statuses: {}, duration_seconds: { median: null, longest: null }, stuck_queued: 0, completed_without_score: [], checks: [], template_groups: [], crawls: [], timelines: [], failures: [], recent: [] };
  return {};
}

// [file name, hash, steps after opening]
const PAGES = [
  ["01-dashboard", "/"],
  ["02-websites", "/", p => nav(p, "Websites")],
  ["03-website-monitor", "/websites/1/tab/monitor"],
  ["04-website-detect", "/websites/1/tab/detect"],
  ["05-website-vulnerabilities", "/websites/1/tab/vulnerabilities"],
  ["06-report", "/websites/1/tab/report"],
  ["07-reports", "/", p => nav(p, "Reports")],
  ["08-settings", "/settings"],
  ["09-admin", "/", p => nav(p, "Admin"), "admin"],
];

async function nav(page, name) {
  const menu = page.locator(".menu-button");
  if (await menu.isVisible()) await menu.click();      // on a phone the menu is closed
  await page.locator(".nav-item", { has: page.locator(`span:text-is("${name}")`) }).click();
}

const browser = await chromium.launch();
const problems = [];
for (const theme of ["light", "dark"]) {
  for (const [size, viewport] of [["desktop", { width: 1280, height: 900 }], ["phone", { width: 390, height: 844 }]]) {
    for (const [name, hash, act, role = "user"] of [...PAGES, ["00-sign-in", "/", null, null], ["10-landing", null, null, null]].filter(([n]) => !ONLY.length || ONLY.includes(n))) {
      const label = `${name}-${size}-${theme}`;
      const context = await browser.newContext({ viewport, colorScheme: theme });
      const page = await context.newPage();
      page.on("pageerror", e => problems.push(`${label}: ${e}`));
      await page.addInitScript(() => localStorage.setItem("snws-wizard-1", "done"));
      await page.route("**/api/v1/**", route => {
        const path = new URL(route.request().url()).pathname.replace("/api/v1", "");
        const reply = (status, body) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body),
          headers: { "Access-Control-Allow-Origin": BASE, "Access-Control-Allow-Credentials": "true", "Access-Control-Allow-Headers": "*" } });
        if (role === null && path === "/auth/session") return reply(401, { detail: "Not signed in" });
        return reply(200, answer(path, role || "user"));
      });
      await page.goto(hash === null ? `${BASE}/` : `${BASE}/app/#${hash}`, { waitUntil: "networkidle" });
      try { if (act) await act(page); } catch (e) { problems.push(`${label}: ${e.message.split("\n")[0]}`); }
      await page.waitForTimeout(500);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      if (overflow > 0) problems.push(`${label}: wider than the screen by ${overflow}px`);
      if (await page.getByText("could not be shown").count()) problems.push(`${label}: the page shows an error`);
      const small = await page.evaluate(() => [...document.querySelectorAll("body *")].filter(el => {
        const text = [...el.childNodes].some(c => c.nodeType === 3 && c.textContent.trim());
        const style = getComputedStyle(el), px = parseFloat(style.fontSize);
        return text && el.offsetParent && !el.closest("svg") && (px < 12 || (px < 13 && style.textTransform !== "uppercase" && style.letterSpacing === "normal"));
      }).slice(0, 5).map(el => `${el.tagName.toLowerCase()}.${el.className} ${getComputedStyle(el).fontSize}`));
      if (small.length) problems.push(`${label}: small text ${small.join(", ")}`);
      await page.screenshot({ path: `${OUT}/${label}.png`, fullPage: true });
      if (name === "06-report" && size === "desktop" && theme === "light") await page.pdf({ path: `${OUT}/report.pdf`, format: "A4", printBackground: true });
      await context.close();
    }
  }
}
await browser.close();
console.log(problems.length ? "PROBLEMS:\n" + [...new Set(problems)].join("\n") : "no page errors, no sideways scrolling, no small text");
