import { BRAND_NAME } from "./brand.js";
// Plain-language presentation of scan findings. Pure functions (unit-tested). Nothing here ever says "safe" or "clean":
// no findings means "No findings from these checks", and a check that did not finish is "Could not check".

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
export const ENGINE_STEPS = { configuration: "Security settings", vulnerabilities: "Known vulnerabilities", lifecycle: "End of life" };
// Steps that only exist for some scans (older scans never had them, and a site that is not WordPress has nothing to check): shown only when the step is there and did not finish.
export const CONDITIONAL_STEPS = { wordpress: "WordPress plugins and themes" };   // core
// Optional engines add depth. If one is off or cannot run, the scan and its core results are unaffected; it is only mentioned when it failed.
export const OPTIONAL_ENGINES = { nuclei: "Extra template checks (Nuclei)", zap: "Page-by-page web checks (ZAP)" };

const SOURCES = { nvd: "NVD (US National Vulnerability Database)", osv: "OSV (Open Source Vulnerabilities)",
  "endoflife.date": "endoflife.date", snwebshield: `${BRAND_NAME} checks`, nuclei: "Nuclei", zap: "ZAP", wordfence: "Wordfence Intelligence (WordPress vulnerabilities)" };
const REASONS = {
  timeout: "the database did not answer in time", connection: "the database could not be reached",
  http_429: "the database asked us to slow down", http_500: "the database had an error", http_502: "the database had an error",
  http_503: "the database was busy", http_504: "the database did not answer in time", circuit_open: "the database was not answering, so we stopped asking for a minute",
  budget: "the time set aside for these checks ran out", too_large: "the answer was too large to handle safely", malformed: "the answer could not be understood",
  redirect: "the database sent us somewhere else, which we do not follow", blocked: "the database address was not allowed",
  wordpress_data_unavailable: "our WordPress vulnerability data is not available right now", wordpress_limit_reached: "this site loads more plugins or themes than we check in one scan",
  blocked_by_firewall: "it was blocked by the site's firewall", maintenance_page: "the site showed a maintenance page", login_required: "the site asked for a login",
  server_error: "the site answered with a server error", no_home_page: "the home page was not found", redirects_elsewhere: "the site redirects to an address we do not follow",
  too_many_redirects: "the site redirects too many times", no_answer: "nothing answered",
  budget: "not enough of the scan's time was left", zap_busy: "another page-by-page check was running", crawl_time_limit: "your site has more pages than we could visit in time",
  passive_rules_time_limit: "not every page was examined in time", crawl_connection_limit: "your site needed more connections than we allow",
  site_stopped_answering: "your site stopped answering",
  eol_data_unavailable: "our end-of-life data could not be read", timed_out: "the check took too long", unexpected_error: "the check failed unexpectedly",
};

export function sourceLabel(source) {
  return SOURCES[source] || String(source);
}

export function reasonText(code) {
  return REASONS[code] || "the check did not finish";
}

// Only confirmed findings above "info" count in the score. "Needs checking" findings never do.
// A finding's life (set by the server): open, fixed (and how it was confirmed) or an accepted risk (with a reason and an end date).
export function stateOf(finding) {
  return finding?.state?.status || "open";
}

const dateOnly = iso => (iso ? String(iso).slice(0, 10) : "");

export const BLOCKED_LABEL = "Access now blocked – likely fixed";
export const BLOCKED_NOTE = "A firewall could also cause this; check from another network.";

export function stateText(finding) {
  const state = finding?.state || {};
  if (state.status === "fixed") return `Fixed on ${dateOnly(state.fixed_at)} ${state.fixed_how === "recheck" ? "(confirmed by a re-check)" : "(confirmed by a full scan)"}`;
  if (state.status === "access_blocked") return `${BLOCKED_LABEL} (${dateOnly(state.blocked_at)})`;
  if (state.status === "accepted") return `Accepted risk until ${dateOnly(state.accepted?.until)}`;
  if (state.reopened) return "Open again (it came back after being fixed)";
  return "Open";
}

export function reviewSoon(finding) {
  return stateOf(finding) === "accepted" && finding.state.accepted?.review_soon === true;
}

// "2 new, 3 fixed, 14 unchanged" - the short summary at the top of a report. Nothing is said when there is no earlier scan to compare with.
export function changesText(changes) {
  if (!changes) return "";
  const parts = [`${changes.new || 0} new`, `${changes.fixed || 0} fixed`, `${changes.unchanged || 0} unchanged`];
  if (changes.access_blocked) parts.push(`${changes.access_blocked} access now blocked (likely fixed)`);
  if (changes.updated_rules) parts.push(`${changes.updated_rules} from updated rules or data`);
  if (changes.no_longer_listed) parts.push(`${changes.no_longer_listed} no longer listed (not confirmed fixed)`);
  if (changes.first_checked) parts.push(`${changes.first_checked} checked for the first time`);
  if (changes.could_not_confirm) parts.push(`${changes.could_not_confirm} could not be confirmed`);
  return parts.join(", ");
}

export const ACCEPT_PERIODS = [30, 90, 180, 365];
export const DEFAULT_ACCEPT_DAYS = 90;
export const REASON_RANGE = [10, 300];

export function reasonProblem(reason) {
  const length = String(reason || "").trim().length;
  return length >= REASON_RANGE[0] && length <= REASON_RANGE[1] ? "" : `Please give a reason of ${REASON_RANGE[0]} to ${REASON_RANGE[1]} characters.`;
}

export function groupFindings(findings) {
  const all = Array.isArray(findings) ? findings : [];
  const accepted = all.filter(f => stateOf(f) === "accepted"), fixed = all.filter(f => stateOf(f) === "fixed"), blocked = all.filter(f => stateOf(f) === "access_blocked");
  // Fixed and accepted findings stay on the page but are not counted: they are listed in their own sections.
  const list = all.filter(f => stateOf(f) === "open");
  const rank = f => SEVERITIES.indexOf(f.severity) * 1000 - (f.cvss_score || 0);
  // CISA-listed (actively exploited) findings come first inside every group, then by severity and score.
  const kevFirst = f => (f?.intel?.kev_status === "listed" ? 0 : 1);
  const sorted = [...list].sort((a, b) => kevFirst(a) - kevFirst(b) || rank(a) - rank(b) || String(a.title).localeCompare(String(b.title)));
  return {
    accepted: [...accepted].sort((a, b) => rank(a) - rank(b)), fixed: [...fixed].sort((a, b) => rank(a) - rank(b)), blocked: [...blocked].sort((a, b) => rank(a) - rank(b)),
    confirmed: sorted.filter(f => f.group === "findings" && f.severity !== "info"),
    needsChecking: sorted.filter(f => f.group === "needs_checking"),
    host: sorted.filter(f => f.group === "host"),      // the hosting provider's part: shown with its severity, not scored
    info: sorted.filter(f => f.group === "findings" && f.severity === "info"),
  };
}

export function severityCounts(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of groupFindings(findings).confirmed) if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  return counts;
}

export function summaryText(findings) {
  const { confirmed, needsChecking } = groupFindings(findings);
  const counts = severityCounts(findings);
  const parts = ["critical", "high", "medium", "low"].filter(k => counts[k]).map(k => `${counts[k]} ${SEVERITY_LABEL[k].toLowerCase()}`);
  const head = confirmed.length ? `${confirmed.length} finding${confirmed.length === 1 ? "" : "s"} (${parts.join(", ")})` : "No findings from these checks";
  const { host } = groupFindings(findings);
  const text = needsChecking.length ? `${head}; ${needsChecking.length} need${needsChecking.length === 1 ? "s" : ""} your check` : head;
  return host.length ? `${text}; ${host.length} to ask your hosting provider about` : text;
}

// Which finding steps ran, and which did not finish. A step that did not finish is listed, never counted as "nothing found".
export function checksNotFinished(result) {
  const steps = result?.steps || {};
  const rows = [];
  for (const [key, label] of Object.entries({ ...ENGINE_STEPS, ...CONDITIONAL_STEPS })) {
    const step = steps[key];
    if (!step) continue;
    if (["could_not_check", "stopped", "skipped"].includes(step.state)) {
      const why = step.state === "stopped" ? "Stopped before it finished"
        : step.state === "skipped" ? "Not run because the port check did not finish"
        : (step.reason ? `Could not check: ${reasonText(step.reason)}` : "Could not check");
      const details = [];
      for (const item of step.unchecked || []) details.push(`${item}: could not be checked`);
      for (const item of step.failed || []) {
        details.push(item.used_old_data ? `${item.item}: ${reasonText(item.reason)}, so older saved data was used` : `${item.item}: ${reasonText(item.reason)}`);
      }
      rows.push({ key, label, text: why, details });
    }
  }
  for (const [key, label] of Object.entries(OPTIONAL_ENGINES)) {
    const step = steps[key];
    if (step && ["could_not_check", "stopped"].includes(step.state)) {
      const reasons = { selftest_failed: "its safety self-test did not pass, so it stayed off", binary_hash_mismatch: "the installed program did not match its pinned checksum",
        binary_not_installed: "it is not installed", template_set_changed: "its template set did not match the reviewed list", template_hash_mismatch: "a template did not match its reviewed checksum" };
      rows.push({ key, label, text: `Did not run: ${reasons[step.reason] || reasonText(step.reason)}. Your other results are not affected.`, details: [], optional: true });
    }
  }
  return rows;
}

export function engineProgress(result, scanRunning) {
  const steps = result?.steps || {};
  const pending = Object.keys(ENGINE_STEPS).filter(key => !steps[key]);
  return { pending, notChecked: pending.length > 0, text: pending.length === 0 ? "" : (scanRunning ? "Not checked yet." : "Not checked: the scan stopped before these checks.") };
}

// The list inside a grouped finding ("Login or admin pages found: 4"). Everything is plain text from a scan, shown escaped.
export function panelItems(finding) {
  const list = Array.isArray(finding?.details?.panels) ? finding.details.panels : [];
  return list.slice(0, 100).map(p => ({ name: String(p.name ?? ""), path: String(p.path ?? ""), key: `${p.template}:${p.path}` }));
}

// "Applies only in specific setups" and the condition in plain words, when NVD lists conditions we cannot check from outside.
export function setupInfo(finding) {
  const setup = finding?.details?.setup;
  if (!setup || typeof setup.label !== "string") return null;
  const conditions = Array.isArray(setup.conditions) ? setup.conditions.filter(c => typeof c === "string") : [];
  const text = typeof setup.text === "string" && setup.text ? setup.text : conditions.length ? `Only if ${conditions.join(" and ")}.` : "Only together with another component or setting.";
  return { label: setup.label, text };
}

// The CVEs listed inside a grouped finding ("OpenSSH has 8 known vulnerabilities that are not fixed on this server"), each with its label. Plain text, shown escaped.
export function groupItems(finding) {
  const group = finding?.details?.group;
  if (!group || !Array.isArray(group.items)) return null;
  const items = group.items.slice(0, 100).filter(i => i && typeof i.cve === "string").map(i => ({
    cve: i.cve, severity: SEVERITY_LABEL[i.severity] ? i.severity : "medium", cvss: typeof i.cvss_score === "number" ? i.cvss_score : null, kev: i.kev === true,
    label: typeof i.label === "string" ? i.label : "", feature: typeof i.feature === "string" ? i.feature : "",
    status: i.pro_only ? "Fixed only in Ubuntu Pro (ESM)" : i.status === "unfixed" ? "No fix from Ubuntu for your release" : "Ubuntu has a fix; your version is older",
  }));
  const because = Array.isArray(group.critical_because) ? group.critical_because.filter(r => typeof r === "string").slice(0, 10) : [];
  return { count: Number(group.count) || items.length, items, because };
}

// "Needs checking" grouped by product: many items about one piece of software become one line ("OpenSSH 6.6.1 – 50 items to check").
// Only findings about software are grouped, and only when there are at least two; everything else stays on its own. The order of the list is kept.
export function productGroups(findings) {
  const software = f => /^(cve:|cve-more:|cve-group:|eol:|wp-)/.test(f.check_id || "");
  const name = f => String(f.you_have || "").split(" (package version")[0].trim();
  const count = new Map();
  for (const f of findings) if (software(f) && name(f)) count.set(name(f), (count.get(name(f)) || 0) + 1);
  const rows = [], seen = new Map();
  for (const f of findings) {
    const key = software(f) ? name(f) : "";
    if (!key || count.get(key) < 2) { rows.push({ key: f.fingerprint, finding: f }); continue; }
    if (!seen.has(key)) { const group = { key, product: key, items: [] }; seen.set(key, group); rows.push(group); }
    seen.get(key).items.push(f);
  }
  return rows;
}

export const productGroupTitle = group => `${group.product} \u2013 ${group.items.length} items to check`;

// The short score on a "needs checking" row: "CVSS 8.1 · not counted".
export function rowCvss(finding) {
  return finding.cvss_score === null || finding.cvss_score === undefined ? "" : `CVSS ${Number(finding.cvss_score).toFixed(1)} · not counted`;
}

export function cvssText(finding) {
  if (finding.cvss_score === null || finding.cvss_score === undefined) return "";
  return `CVSS ${Number(finding.cvss_score).toFixed(1)} (${SEVERITY_LABEL[finding.severity] || ""})`;
}

// The two end-of-life tiers are worded differently on purpose.
export function lifecycleTier(finding) {
  if (finding.kind !== "lifecycle") return null;
  return finding.details?.tier === "paid_only" ? "Only paid extended support remains" : "No longer receives security updates";
}

export function emptyText(result, running) {
  const steps = result?.steps || {};
  const unfinished = Object.keys(ENGINE_STEPS).some(key => !steps[key] || ["could_not_check", "stopped", "skipped"].includes(steps[key].state));
  if (unfinished) return running ? "Checking…" : "Some checks did not finish, so this list may be incomplete. That is not the same as “nothing found”.";
  return "No findings from these checks. This does not prove that your website has no weaknesses.";
}
