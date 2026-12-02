// WordPress plugin, theme and core findings (from Wordfence Intelligence): the vulnerabilities inside one finding, the inventory line, and the attribution the licence
// requires (a link to each record, Defiant's copyright and licence, the MITRE copyright where it applies). Pure functions (unit-tested).
// Everything comes from stored scan data and is treated as text; a link is shown only when it is https on a host we expect.
import { SEVERITY_LABEL } from "./findings.js";

const LINK_HOSTS = ["wordfence.com", "mitre.org", "cve.org"];
export const TERMS_URL = "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/";

export function safeLink(value) {
  try {
    const url = new URL(String(value || ""));
    const host = url.hostname.toLowerCase();
    return url.protocol === "https:" && LINK_HOSTS.some(h => host === h || host.endsWith(`.${h}`)) ? url.href : "";
  } catch { return ""; }
}

const text = (value, max = 400) => (typeof value === "string" ? value.slice(0, max) : "");

// The vulnerabilities inside a plugin / theme / core finding, each with the link to its record.
export function wpRecords(finding) {
  const wp = finding?.details?.wp;
  if (!wp || !Array.isArray(wp.records)) return null;
  const records = wp.records.slice(0, 30).filter(r => r && typeof r.title === "string").map(r => ({
    id: text(r.id, 64), title: text(r.title, 300), cve: /^CVE-\d{4}-\d{4,7}$/.test(r.cve || "") ? r.cve : "", severity: SEVERITY_LABEL[r.severity] ? r.severity : "medium",
    cvss: typeof r.cvss_score === "number" ? r.cvss_score : null, kev: r.kev === true, link: safeLink(r.record_url),
    fixedIn: text(r.fixed_in, 40), unpatched: !r.fixed_in,
  }));
  const labels = Array.isArray(wp.labels) ? wp.labels.filter(l => typeof l === "string").slice(0, 5) : [];
  return { count: Number(wp.count) || records.length, records, labels, fixedIn: text(wp.fixed_in, 40), unpatched: wp.unpatched === true };
}

const STATUS = { affected: "Known vulnerabilities", unknown_version: "Version not visible", not_affected: "No published vulnerability affects this version", no_records: "No published vulnerabilities" };
const SOURCE_WORDS = { readme_txt: "readme.txt", style_css: "style.css", generator: "generator tag", feed: "feed", readme_html: "readme.html", asset_ver: "file address" };

// The Info line "WordPress found": what was found and how each version was read.
export function wpInventory(finding) {
  const inv = finding?.details?.wp_inventory;
  if (!inv || !Array.isArray(inv.items)) return null;
  const items = inv.items.slice(0, 120).filter(i => i && typeof i.slug === "string").map(i => ({
    kind: ["plugin", "theme", "core"].includes(i.kind) ? i.kind : "plugin", name: text(i.name, 100) || i.slug.slice(0, 100), slug: i.slug.slice(0, 100),
    version: text(i.version, 40) || "version not visible", source: SOURCE_WORDS[i.source] || "", status: STATUS[i.status] || "", conflict: text(i.conflict, 120),
    affected: i.status === "affected", unknown: i.status === "unknown_version",
  }));
  return { items, requests: Number(inv.requests) || 0, failed: Number(inv.failed) || 0, capped: inv.capped === true, notes: (Array.isArray(inv.notes) ? inv.notes : []).filter(n => typeof n === "string").slice(0, 3) };
}

// The notices to show once under a list of findings (findings panel, report, PDF): the first Defiant and MITRE entry found, plus the terms link.
export function wpAttribution(findings) {
  const wp = (Array.isArray(findings) ? findings : []).filter(f => Array.isArray(f?.details?.wp?.records) && f.details.wp.records.length);
  if (!wp.length) return null;
  const pick = who => {
    for (const f of wp) {
      const entry = f.details.wp.attribution?.[who];
      if (entry && (entry.notice || entry.license)) return { notice: text(entry.notice, 400), license: text(entry.license, 800), link: safeLink(entry.license_url) };
    }
    return null;
  };
  const defiant = pick("defiant"), mitre = pick("mitre");
  return {
    // The standard line is shown even when a record carried no notice of its own: the data is Wordfence's whatever the record says.
    defiant: defiant || { notice: "Vulnerability data © Defiant Inc. (Wordfence Intelligence).", license: "", link: TERMS_URL },
    mitre, terms: TERMS_URL,
  };
}

// Admin: is the Wordfence data there and fresh (state from /admin/distro-data).
export function wordfenceDataView(state) {
  const w = state?.wordfence;
  if (!w) return null;
  const clock = iso => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", hour12: false }); };
  const wait = w.wait_until && new Date(w.wait_until) > new Date()
    ? ` Wordfence asked us to wait until ${clock(w.wait_until)}${w.last_retry_after_seconds ? ` (Retry-After: ${w.last_retry_after_seconds} seconds)` : " (it did not say how long)"}; no request is made before then.` : "";
  if (!w.key_set && !w.last_success_at) return { tone: "bad", text: "WordPress vulnerability data: no Wordfence API key is set (WORDFENCE_API_KEY in backend/.env). WordPress sites are reported as \"could not check\"; nothing is called safe." };
  if (!w.last_success_at) return { tone: "bad", text: `WordPress vulnerability data: never downloaded${w.last_error ? ` (${w.last_error})` : ""}. WordPress sites are reported as "could not check".${wait}` };
  const age = w.age_hours === null || w.age_hours === undefined ? "" : w.age_hours < 48 ? `${w.age_hours} h ago` : `${Math.round(w.age_hours / 24)} days ago`;
  return { tone: w.fresh ? "good" : "bad", text: `WordPress vulnerability data (Wordfence): ${w.records} records, updated ${age}${w.fresh ? "" : " (STALE: older than 14 days, not used)"}${w.last_error ? `; last try failed (${w.last_error})` : ""}.${wait}` };
}
