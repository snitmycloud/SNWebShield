import React, { useCallback, useEffect, useState } from "react";
import { Download, Flag, ShieldAlert } from "lucide-react";
import { api } from "./lib/api.js";
import { REVIEW_OUTCOMES, STATUS_WORDS, checkSummaryLine, csvFileName } from "./lib/reports.js";
import { exploitDataView } from "./lib/intel.js";
import { distroDataView } from "./lib/distro.js";
import { wordfenceDataView } from "./lib/wordpress.js";

// Admin > Wrong-result reports: the list, filters, the review form and the CSV. A review never changes scan logic: it is a list for a person to decide.
// All reporter text is shown as escaped text.

export function ExploitDataPanel() {
  const [state, setState] = useState(null);
  useEffect(() => { api.adminIntel().then(setState).catch(() => setState(null)); }, []);
  const view = exploitDataView(state);
  if (!view) return null;
  return <section className={`panel sw-site-check ${view.tone}`} data-testid="exploit-data" role={view.tone === "bad" ? "alert" : undefined}>
    <h3><ShieldAlert size={15} /> Exploit data (CISA KEV, EPSS)</h3>
    <ul>{view.rows.map(r => <li key={r.key}>{r.text}</li>)}</ul></section>;
}

export function DistroDataPanel() {
  const [state, setState] = useState(null);
  useEffect(() => { api.adminDistroData().then(setState).catch(() => setState(null)); }, []);
  const view = distroDataView(state), wordfence = wordfenceDataView(state);
  if (!view && !wordfence) return null;
  return <>
    {view && <section className={`panel sw-site-check ${view.tone}`} data-testid="distro-data" role={view.tone === "bad" ? "alert" : undefined}>
      <h3><ShieldAlert size={15} /> Distro data (Ubuntu security data)</h3><p>{view.text}</p></section>}
    {wordfence && <section className={`panel sw-site-check ${wordfence.tone}`} data-testid="wordfence-data" role={wordfence.tone === "bad" ? "alert" : undefined}>
      <h3><ShieldAlert size={15} /> WordPress vulnerability data (Wordfence Intelligence)</h3><p>{wordfence.text}</p></section>}
  </>;
}

export default function ReportReview() {
  const [data, setData] = useState(null), [error, setError] = useState(""), [status, setStatus] = useState("open"), [check, setCheck] = useState("");
  const [notes, setNotes] = useState({}), [busy, setBusy] = useState(0);
  const load = useCallback(() => api.adminFindingReports({ status, check_id: check }).then(d => { setData(d); setError(""); }).catch(e => setError(e.message)), [status, check]);
  useEffect(() => { load(); }, [load]);
  const decide = async (id, outcome) => {
    setBusy(id);
    try { await api.adminReviewReport(id, { status: outcome, note: notes[id] || "" }); setNotes(n => ({ ...n, [id]: "" })); await load(); }
    catch (e) { setError(e.message); } finally { setBusy(0); }
  };
  const download = async () => {
    try {
      const blob = await api.adminReportsCsv();
      const url = URL.createObjectURL(blob), link = document.createElement("a");
      link.href = url; link.download = csvFileName(); link.click(); URL.revokeObjectURL(url);
    } catch (e) { setError(e.message); }
  };
  return <section className="panel table-panel sw-subscriptions" data-testid="report-review">
    <h3><Flag size={15} /> Wrong-result reports</h3>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    <div className="sw-fbuttons" style={{ padding: "0 16px" }}>
      <label>Status <select value={status} onChange={e => setStatus(e.target.value)} data-testid="review-status-filter">
        <option value="">All</option><option value="open">Open</option>{REVIEW_OUTCOMES.map(([id, label]) => <option key={id} value={id}>{label}</option>)}</select></label>
      <label>Check <input value={check} onChange={e => setCheck(e.target.value)} placeholder="for example header:csp-missing" maxLength={120} /></label>
      <button type="button" className="secondary-button" onClick={download} data-testid="review-csv"><Download size={14} /> Download CSV</button>
    </div>
    {data && data.by_check.length > 0 && <details className="sw-more" style={{ padding: "0 16px" }} data-testid="review-by-check"><summary>Reports per check ({data.by_check.length})</summary>
      <ul>{data.by_check.map(row => <li key={row.check_id}>{checkSummaryLine(row)}</li>)}</ul></details>}
    <div className="table-scroll"><table className="sw-stack"><thead><tr><th>Finding</th><th>Website / reporter</th><th>Reason</th><th>Status</th><th>Review</th></tr></thead>
      <tbody>{!data ? <tr><td colSpan={5}><div className="loading-rows"><div /><div /></div></td></tr> : data.reports.length === 0 ? <tr><td colSpan={5}>No reports.</td></tr>
        : data.reports.map(r => <tr key={r.id} data-testid="review-row">
          <td data-label="Finding"><b>{r.title}</b><br /><small>{r.check_id}{r.cve_id ? ` · ${r.cve_id}` : ""} · {r.severity}, {r.confidence}</small></td>
          <td data-label="Website / reporter">{r.domain}<br /><small>{r.reporter}</small></td>
          <td data-label="Reason">{r.reason_text}{r.comment && <><br /><small data-testid="review-comment">{r.comment}</small></>}</td>
          <td data-label="Status"><span className={`sw-badge ${r.status === "open" ? "warn" : r.status === "confirmed_wrong" ? "good" : "muted"}`}><span />{STATUS_WORDS[r.status] || r.status}</span>{r.admin_note && <><br /><small>{r.admin_note}</small></>}</td>
          <td className="sw-row-actions" data-label="Review"><input value={notes[r.id] || ""} onChange={e => setNotes(n => ({ ...n, [r.id]: e.target.value }))} placeholder="Note for the owner (optional)" maxLength={500} aria-label="Note" />
            {REVIEW_OUTCOMES.map(([id, label]) => <button key={id} type="button" className="secondary-button" disabled={busy === r.id} onClick={() => decide(r.id, id)} data-testid={`review-${id}`}>{label}</button>)}</td></tr>)}</tbody></table></div>
  </section>;
}
