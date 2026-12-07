// Presentation helpers for the website report, the dashboard score card and the Monitor tab. Pure functions (unit-tested).
// Nothing here ever says "safe" or "clean": a score is a summary of what was found, not a verdict.
import { SEVERITY_LABEL, groupFindings } from "./findings.js";

export const GRADE_TONE = { A: "good", B: "good", C: "warn", D: "warn", F: "bad" };
export const SEVERITY_LEVELS = ["critical", "high", "medium", "low"];

// A scan that did not see the website gives no score at all: say why instead of showing a number.
export const notScoredText = summary => (summary?.not_scored ? "Not scored: the last scan could not see your website." : "");

export function gradeView(summary) {
  if (!summary || typeof summary.score !== "number" || summary.not_scored) return null;
  const grade = String(summary.grade || "");
  return {
    score: summary.score, grade, tone: GRADE_TONE[grade] || "muted", label: `${summary.score} / 100`,
    note: summary.incomplete ? "Based on an incomplete scan, so the real score could be lower." : "",
  };
}

export const hostHeading = count => `Ask your hosting provider (${count})`;
export const HOST_NOTE = "Your hosting provider runs these parts of the server, so you cannot change them yourself. They keep their severity but are not counted in your score. Send this list to your provider.";

export const SCORE_LABEL = "Your score (what you control)";

// What the host must fix, shown next to the score: the score leaves it out, so it must never be out of sight.
export function hostingRisk(summary) {
  const host = summary?.host;
  if (!host?.count) return null;
  const may = host.may_apply ? `${host.may_apply} more may apply` : "";
  if (!host.confirmed) return { tone: "warn", text: `Hosting risk: nothing confirmed, but ${host.may_apply} issue${host.may_apply === 1 ? "" : "s"} on your host's side may apply` };
  const text = `Hosting risk: ${SEVERITY_LABEL[host.worst_confirmed] || host.worst_confirmed} \u2013 ${host.confirmed} confirmed issue${host.confirmed === 1 ? "" : "s"} your host must fix`;
  return { tone: ["critical", "high"].includes(host.worst_confirmed) ? "bad" : "warn", text: may ? `${text} (${may})` : text };
}

// One area of the score. An area we did not or could not judge has no grade and never says "nothing found".
export function categoryText(category) {
  if (category.status === "not_applicable") return { grade: "", text: "Not applicable" };
  if (category.status === "not_checked") return { grade: "", text: "Could not check" };
  return { grade: category.grade, text: category.problems ? `${category.problems} to fix` : "nothing found" };
}

// How the score was worked out, in plain words. `summary` carries the weights and caps the server used.
export function scoreExplanation(summary) {
  if (!summary || typeof summary.score !== "number" || summary.not_scored) return [];
  const w = summary.weights || {}, c = summary.caps || {}, lines = [];
  lines.push(`Each thing to fix is counted once. The first of a severity takes off ${w.critical} (Critical), ${w.high} (High), ${w.medium} (Medium) or ${w.low} (Low); each further one half as much.`);
  lines.push(`While a Critical problem is open the score cannot be above ${c.critical}; High ${c.high}; Medium ${c.medium}. Each further problem of that severity lowers this limit by ${summary.cap_step} (not below ${summary.floors?.critical}, ${summary.floors?.high} and ${summary.floors?.medium}). Items that need checking are not counted.`);
  if (summary.host?.count) lines.push(`This score covers only what you control. ${summary.host.count} item${summary.host.count === 1 ? "" : "s"} managed by your hosting provider ${summary.host.count === 1 ? "is" : "are"} not counted.`);
  if (summary.model_note) lines.push(summary.model_note);
  return lines;
}

export function severityRows(summary) {
  const counts = summary?.counts || {};
  return SEVERITY_LEVELS.map(level => ({ level, label: SEVERITY_LABEL[level], count: counts[level] || 0 }));
}

// "High (CVE-2021-23017, CVSS 7.7)" - the Risk line of a finding.
export function riskText(finding) {
  const parts = [];
  if (finding.cve_id) parts.push(finding.cve_id);
  if (finding.cvss_score !== null && finding.cvss_score !== undefined) parts.push(`CVSS ${Number(finding.cvss_score).toFixed(1)}`);
  const level = SEVERITY_LABEL[finding.severity] || "Info";
  return parts.length ? `${level} (${parts.join(", ")})` : level;
}

// The fields the report shows for every finding, in this order. Empty ones are left out.
export function reportFields(finding) {
  const rows = [
    ["Where", finding.location],
    ["You have", finding.you_have],
    ["You should have", finding.you_should_have],
    ["Risk", riskText(finding)],
    ["Why it matters", finding.why],
    ["How to fix", finding.how_to_fix],
  ];
  return rows.filter(([, value]) => value !== null && value !== undefined && String(value).trim() !== "").map(([label, value]) => ({ label, value: String(value) }));
}

// "Problems to fix" (confirmed, Low and above: these are what the score counts), "Information" (confirmed Info items: not problems, not counted) and the
// ones that need a human check. Needs-checking items never count in the score.
export function reportGroups(findings) {
  const { confirmed, needsChecking, info, accepted, fixed, blocked, host } = groupFindings(findings);
  return { host, problems: confirmed, information: info, confirmed: [...confirmed, ...info], needsChecking, accepted, fixed, blocked };
}

export const problemsHeading = count => `Problems to fix (${count})`;
export const informationHeading = count => `Information (${count})`;

export function certificateView(certificate, now = Date.now()) {
  if (!certificate || typeof certificate.days_left !== "number") return { text: "Not available (no secure connection was found to check)", tone: "muted", days: null };
  const days = certificate.days_left;
  const date = (certificate.expires_at || "").slice(0, 10);
  if (days < 0) return { text: `Expired on ${date}`, tone: "bad", days };
  const tone = days < 14 ? "bad" : days < 30 ? "warn" : "good";
  return { text: `Expires on ${date} (${days} day${days === 1 ? "" : "s"} left)`, tone, days };
}

export function scanDuration(scan) {
  if (!scan?.started_at || !scan?.ended_at) return "";
  const seconds = Math.round((new Date(scan.ended_at) - new Date(scan.started_at)) / 1000);
  if (!Number.isFinite(seconds) || seconds < 0) return "";
  return seconds < 90 ? `${seconds} seconds` : `${Math.round(seconds / 60)} minutes`;
}

// The plan setting `pdf_report` (plans.json). Only an explicit true shows the button, so an unknown plan never gets it.
export function pdfAllowed(plan) {
  return plan?.pdf_report === true;
}

export const REPORT_DISCLAIMER = "This report lists what automated checks found. It is not a security verdict, and a good score does not prove that a website has no weaknesses.";
export const TABS = [
  { id: "monitor", label: "Monitor" },
  { id: "detect", label: "Detect" },
  { id: "vulnerabilities", label: "Vulnerabilities" },
  { id: "report", label: "Report" },
];
