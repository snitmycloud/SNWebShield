import React, { useState } from "react";
import { Flag, LoaderCircle } from "lucide-react";
import { api } from "./lib/api.js";
import { COMMENT_MAX, REASONS, reportProblem, reportStatusView } from "./lib/reports.js";

// "Report a wrong result" on a finding. Only the website's owner sees it. A report never changes the scan: an administrator reads it.
// Everything typed or returned is shown as escaped text.
export default function ReportWrong({ site, finding, report, onReported }) {
  const [open, setOpen] = useState(false), [reason, setReason] = useState("does_not_apply"), [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  if (!site?.scan_now) return null;   // the server sends scan_now only to the owner
  const status = reportStatusView(report);
  const send = async event => {
    event.preventDefault();
    const problem = reportProblem(reason, comment);
    if (problem) { setError(problem); return; }
    setBusy(true); setError("");
    try { await api.reportFinding(site.id, finding.fingerprint, { reason, comment: comment.trim() }); setOpen(false); setComment(""); onReported?.(); }
    catch (err) { setError(err.message); } finally { setBusy(false); }
  };
  return <div className="sw-report-wrong" data-testid="report-wrong">
    {status && <p className={`sw-note-line ${status.tone}`} role="status" data-testid="report-status">{status.text}</p>}
    {(!status || status.canReportAgain) && !open && <button type="button" className="sw-link-button" onClick={() => setOpen(true)} data-testid="report-open"><Flag size={13} /> Report a wrong result</button>}
    {open && <form className="sw-accept" onSubmit={send} data-testid="report-form">
      <label>What is wrong?
        <select value={reason} onChange={e => setReason(e.target.value)} data-testid="report-reason">{REASONS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}</select></label>
      <label>Anything we should know? (optional, up to {COMMENT_MAX} characters)
        <textarea value={comment} onChange={e => setComment(e.target.value)} maxLength={COMMENT_MAX} rows={3} data-testid="report-comment" /></label>
      <p className="sw-note">We read every report. It does not change your score or this result by itself.</p>
      <div className="sw-fbuttons"><button className="primary-button" disabled={busy} data-testid="report-submit">{busy ? <LoaderCircle className="spin" size={14} /> : null}Send report</button>
        <button type="button" className="secondary-button" onClick={() => { setOpen(false); setError(""); }}>Cancel</button></div>
    </form>}
    {error && <p className="form-error" role="alert">{error}</p>}
  </div>;
}
