// Screenshots of what a customer sees for one website, from the REAL running API. Usage (from frontend/): node tools/customer_view.mjs <tokenfile> <websiteId> <outdir>
import { chromium } from "@playwright/test";
import { readFileSync } from "node:fs";
const [tokenFile, id, out] = process.argv.slice(2);
const token = readFileSync(tokenFile, "utf-8").trim();
const browser = await chromium.launch();
const page = await (await browser.newContext({ viewport: { width: 1280, height: 900 } })).newPage();
await page.addInitScript(t => { sessionStorage.setItem("snwebshield_access_token", t); sessionStorage.setItem("snwebshield_access_token_expiry", String(Date.now() + 1800000)); }, token);
const seen = {};
page.on("response", async r => {
  const u = new URL(r.url());
  if (u.pathname === "/api/v1/websites" && r.request().method() === "GET") { try { seen.list = await r.json(); } catch {} }
});
const shots = [["dashboard", "/"], ["findings", `/websites/${id}/tab/vulnerabilities`], ["report", `/websites/${id}/tab/report`]];
for (const [name, hash] of shots) {
  await page.goto(`http://127.0.0.1:5173/app/#${hash}`, { waitUntil: "networkidle" });
  await page.reload({ waitUntil: "networkidle" });   // the app reads the link when it opens
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${out}/${name}.png`, fullPage: true });
  console.log(name, "text:", (await page.locator("main").innerText()).replace(/\s+/g, " ").slice(0, name === "dashboard" ? 700 : 500));
}
const site = (seen.list || []).find(w => String(w.id) === id);
console.log("API summary:", JSON.stringify(site?.summary && { score: site.summary.score, grade: site.summary.grade, counts: site.summary.counts, needs_checking: site.summary.needs_checking, confirmed: site.summary.confirmed, incomplete: site.summary.incomplete }));
await browser.close();
