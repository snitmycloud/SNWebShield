// First-time guide: add a website, verify it, watch the first scan, open the report. It only reads state; the server alone decides
// when a scan starts (on successful verification).
export const WIZARD_STEPS = ["Add your website", "Prove you own it", "First scan", "Your report"];

export function wizardStep(site, scans = []) {
  if (!site) return 1;
  if (site.verification_status !== "verified") return 2;
  return ["completed", "incomplete"].includes(scans[0]?.status) ? 4 : 3;
}

// What is remembered in this browser: nothing, "done", or the id of the website being set up. Never anything secret.
const key = accountId => `snws-wizard-${Number(accountId)}`;

export function readWizard(storage, accountId) {
  try {
    const value = storage?.getItem(key(accountId));
    return value === "done" ? "done" : /^\d+$/.test(value || "") ? Number(value) : null;
  } catch { return null; }
}

export function saveWizard(storage, accountId, value) {
  try { storage?.setItem(key(accountId), String(value)); } catch { /* private mode: the guide may show again */ }
}

// Decided once the websites are loaded: { siteId } to show the guide, null to show the dashboard.
export function startWizard(remembered, websites) {
  if (remembered === "done") return null;
  if (typeof remembered === "number" && websites.some(w => w.id === remembered)) return { siteId: remembered };
  return websites.length === 0 ? { siteId: null } : null;
}
