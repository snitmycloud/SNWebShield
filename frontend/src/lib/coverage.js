// "What we checked": what a scan looked at, what it could not look at (with the reason), and what did not apply. The server decides; this only tidies for display.
// All text is plain text from the server (it may name addresses of the scanned site) and is shown escaped. Pure functions (unit-tested).
const GROUPS = [["checked", "Checked"], ["not_checked", "Could not check"], ["not_applicable", "Not applicable"]];

const rows = list => (Array.isArray(list) ? list : []).slice(0, 40).filter(r => r && typeof r.label === "string")
  .map(r => ({ key: String(r.key || r.label), label: r.label.slice(0, 120), detail: typeof r.detail === "string" ? r.detail.slice(0, 600) : "" }));

export function coverageView(coverage) {
  if (!coverage || typeof coverage !== "object") return null;
  const groups = GROUPS.map(([id, title]) => ({ id, title, rows: rows(coverage[id]) }));
  if (groups.every(g => g.rows.length === 0)) return null;
  const [checked, notChecked, notApplicable] = groups.map(g => g.rows.length);
  return {
    groups: groups.filter(g => g.rows.length), complete: notChecked === 0,
    summary: `${checked} checked \u00b7 ${notChecked} couldn\u2019t check${notApplicable ? ` \u00b7 ${notApplicable} not applicable` : ""}`,
    note: typeof coverage.note === "string" ? coverage.note : "",
    older: coverage.older_scan === true ? "This scan was made before some of today's checks existed. Scan again to see them." : "",
  };
}
