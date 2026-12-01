// Exploit data on findings (CISA KEV: "actively exploited"; FIRST EPSS: chance of exploitation) and the "Fix first" list. Pure functions (unit-tested).
// Nothing here says a finding is "not exploited": no data is "unavailable". The score and counts never use this.

const day = iso => (iso ? new Date(iso).toLocaleDateString("en-IN", { dateStyle: "medium" }) : "");

export const KEV_LABEL = "Actively exploited – fix first";

export const isKev = finding => finding?.intel?.kev_status === "listed";

export function epssText(score) {
  if (typeof score !== "number" || !Number.isFinite(score) || score < 0 || score > 1) return "";
  const percent = score * 100;
  return percent < 1 ? "less than 1%" : `${Math.round(percent)}%`;
}

// What to show for one finding: the KEV label and note, the EPSS sentence, or that the data is unavailable.
export function intelInfo(finding) {
  const intel = finding?.intel;
  if (!intel) return null;
  const possible = finding.confidence !== "confirmed" || finding.group === "needs_checking";
  const out = { kev: null, epss: null, unavailable: [] };
  if (intel.kev_status === "listed") {
    const kev = intel.kev || {};
    out.kev = { label: KEV_LABEL, ifApplies: possible,
      note: possible ? "CISA lists this issue as used by attackers in the real world. We cannot be sure it applies to your server: fix it first if it does."
        : "CISA lists this problem as used by attackers in the real world.",
      due: kev.due ? `CISA asks to fix it by ${day(kev.due)}.` : "", ransomware: Boolean(kev.ransomware) };
  } else if (intel.kev_status === "unavailable") out.unavailable.push("Exploit list data is not available right now.");
  if (intel.epss_status === "available" && intel.epss) {
    out.epss = { score: intel.epss.score, percent: epssText(intel.epss.score), text: `Chance of exploitation in the next 30 days: ${epssText(intel.epss.score)}` };
  } else if (intel.epss_status === "unavailable") out.unavailable.push("Exploitation score is not available right now.");
  return out;
}

// KEV findings first. Within the same level, a higher EPSS score first.
export const kevRank = finding => (isKev(finding) ? 0 : 1);

// The "Fix first" list: open findings on the CISA list. Confirmed ones first, then the ones that may apply; highest chance of exploitation first.
export function fixFirst(findings) {
  const list = (Array.isArray(findings) ? findings : []).filter(f => isKev(f) && (f.state?.status || "open") === "open");
  const score = f => (typeof f.intel?.epss?.score === "number" ? f.intel.epss.score : -1);
  const confirmed = f => (f.confidence === "confirmed" && f.group !== "needs_checking" ? 0 : 1);
  return [...list].sort((a, b) => confirmed(a) - confirmed(b) || score(b) - score(a) || (b.cvss_score || 0) - (a.cvss_score || 0) || String(a.title).localeCompare(String(b.title)))
    .map(f => ({ fingerprint: f.fingerprint, title: f.title, cve: f.cve_id, confirmed: confirmed(f) === 0, epss: epssText(f.intel?.epss?.score) || "", severity: f.severity,
      due: f.intel?.kev?.due ? day(f.intel.kev.due) : "", ransomware: Boolean(f.intel?.kev?.ransomware), name: f.intel?.kev?.name || "" }));
}

export function fixFirstSummary(items) {
  if (!items.length) return "";
  const confirmed = items.filter(i => i.confirmed).length, maybe = items.length - confirmed;
  const parts = [];
  if (confirmed) parts.push(`${confirmed} confirmed`);
  if (maybe) parts.push(`${maybe} may apply to your server`);
  return `${items.length} actively exploited issue${items.length === 1 ? "" : "s"}: ${parts.join(", ")}.`;
}

// Dashboard card line from the website summary ({kev: {confirmed, possible}}).
export function kevLine(kev) {
  if (!kev) return "";
  const total = (kev.confirmed || 0) + (kev.possible || 0);
  if (!total) return "";
  return kev.possible ? `${total} actively exploited (${kev.possible} may apply)` : `${total} actively exploited`;
}

// Admin: "Exploit data" line.
export function exploitDataView(state) {
  if (!state) return null;
  const rows = ["kev", "epss"].map(key => {
    const s = state[key] || {};
    const name = key === "kev" ? "CISA KEV list" : "EPSS scores";
    if (!s.last_success_at) return { key, tone: "bad", text: `${name}: never loaded${s.last_error ? ` (${s.last_error})` : ""}. Findings show "exploit data unavailable".` };
    const age = s.age_hours === null || s.age_hours === undefined ? "" : s.age_hours < 48 ? `${s.age_hours} h ago` : `${Math.round(s.age_hours / 24)} days ago`;
    return { key, tone: s.fresh ? "good" : "bad", text: `${name}: ${s.records} records, updated ${age}${s.fresh ? "" : " (STALE: older than 7 days, shown as unavailable)"}${s.last_error ? `; last try failed (${s.last_error})` : ""}.` };
  });
  return { tone: rows.every(r => r.tone === "good") ? "good" : "bad", rows };
}
