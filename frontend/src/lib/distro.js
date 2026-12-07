// Distribution security data (Ubuntu): words for what it says about a finding, and the "Resolved by Ubuntu" list. Pure functions (unit-tested).
// Wording rule: "fixed" always means "fixed according to the version your server reports". We never guess that something is fixed.
import { KEV_LABEL, epssText } from "./intel.js";
import { BRAND_NAME } from "./brand.js";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

const STATUS_WORDS = {
  fixed: "Fixed by Ubuntu",
  not_affected: "Not affected on your Ubuntu release",
  not_applicable: "Does not apply to this server",
  condition_not_met: "Its conditions are not met on this server",
  vulnerable_fix_exists: "Ubuntu has a fix; your version is older",
  esm_only: "Fixed only for Ubuntu Pro (ESM)",
  unfixed: "No fix from Ubuntu for your release",
  fix_exists_version_unknown: "Ubuntu has a fix; we cannot see your exact version",
};

// The source of each resolved line, in the words shown to the customer.
const SOURCE_WORDS = { fixed: "Fixed by Ubuntu", not_affected: "Not affected (Ubuntu)", condition_not_met: "Condition not met (NVD)", not_applicable: `Not applicable (${BRAND_NAME} reviewed rule)` };
export const sourceWords = status => SOURCE_WORDS[status] || "Resolved";

export const statusWords = status => STATUS_WORDS[status] || "";

// The "Ubuntu security data" lines in a finding's technical details (from finding.details.distro).
export function distroInfo(finding) {
  const d = finding?.details?.distro;
  if (!d || typeof d !== "object" || !STATUS_WORDS[d.status]) return null;
  const lines = [];
  lines.push(`${d.distro || "Ubuntu"} ${d.release || ""}, package ${d.package || "?"}`.trim());
  if (d.installed) lines.push(`Version your server reports: ${d.installed}`); else lines.push("Your server does not show its exact package version.");
  if (d.fixed_in) lines.push(`Fixed in: ${d.fixed_in}${d.pro_only ? " (Ubuntu Pro / ESM only)" : ""}`);
  if (d.note) lines.push(d.note);
  return { status: d.status, headline: STATUS_WORDS[d.status], lines, source: d.source || "Ubuntu security data", confirms: ["vulnerable_fix_exists", "esm_only", "unfixed"].includes(d.status) };
}

// One line of "Resolved by Ubuntu". CISA-listed items keep their badge and say why they are not a problem here.
export function resolvedLine(item) {
  const kev = item?.intel?.kev_status === "listed";
  const epss = item?.intel?.epss_status === "available" ? epssText(item.intel.epss.score) : "";
  return {
    cve: item.cve, title: item.title || item.cve, severity: SEVERITY_ORDER.includes(item.severity) ? item.severity : "medium", cvss: typeof item.cvss_score === "number" ? item.cvss_score : null,
    status: STATUS_WORDS[item.status] || "Resolved", installed: item.installed || "", fixedIn: item.fixed_in || "", source: sourceWords(item.status),
    reason: item.reason || "", kev, kevText: kev ? `${KEV_LABEL.replace(" – fix first", "")} (CISA) – but not applicable here: ${item.reason || STATUS_WORDS[item.status]}` : "", epss,
  };
}

// CISA-listed first, then by severity and score.
export function resolvedItems(list) {
  const items = (Array.isArray(list) ? list : []).filter(i => i && i.cve).map(resolvedLine);
  const rank = i => SEVERITY_ORDER.indexOf(i.severity) * 1000 - (i.cvss || 0);
  return items.sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) || rank(a) - rank(b) || a.cve.localeCompare(b.cve));
}

export function resolvedSummary(items) {
  if (!items.length) return "";
  const count = status => items.filter(i => i.status === STATUS_WORDS[status]).length;
  const parts = [];
  if (count("fixed")) parts.push(`${count("fixed")} fixed according to the version your server reports`);
  if (count("not_affected")) parts.push(`${count("not_affected")} not affecting your release`);
  if (count("condition_not_met")) parts.push(`${count("condition_not_met")} whose conditions are not met on this server`);
  if (count("not_applicable")) parts.push(`${count("not_applicable")} not applicable (reviewed rule)`);
  const kev = items.filter(i => i.kev).length;
  return `${parts.join(", ")}${kev ? `. ${kev} of them ${kev === 1 ? "is" : "are"} on CISA's actively exploited list, so you can see we did not miss ${kev === 1 ? "it" : "them"}` : ""}.`;
}

// Admin: "Distro data" freshness (state from /admin/distro-data).
export function distroDataView(state) {
  const u = state?.ubuntu;
  if (!u) return null;
  if (!u.last_success_at) return { tone: "bad", text: `Ubuntu security data: never loaded${u.last_error ? ` (${u.last_error})` : ""}. Findings keep the "may already be fixed" doubt; nothing is called fixed.` };
  const age = u.age_hours === null || u.age_hours === undefined ? "" : u.age_hours < 48 ? `${u.age_hours} h ago` : `${Math.round(u.age_hours / 24)} days ago`;
  return { tone: u.fresh ? "good" : "bad", text: `Ubuntu security data: ${u.records} fix records, ${u.statuses_cached} cached statuses, updated ${age}${u.fresh ? "" : " (STALE: older than 14 days, not used)"}${u.last_error ? `; last try failed (${u.last_error})` : ""}.` };
}
