import React from "react";
import { ClipboardCheck } from "lucide-react";
import { coverageView } from "./lib/coverage.js";

// The "What we checked" box on the website page and in the report: one line, with the full list under "Show details". The PDF always has the full list.
export default function CoverageBox({ coverage, print = false }) {
  const view = coverageView(coverage);
  if (!view) return null;
  const body = <>
    {view.groups.map(g => <div key={g.id} className={`sw-cov-group ${g.id}`} data-testid={`coverage-${g.id}`}>
      <h4>{g.title} ({g.rows.length})</h4>
      <ul>{g.rows.map((r, i) => <li key={`${r.key}-${i}`}><b>{r.label}</b>{r.detail ? `: ${r.detail}` : ""}</li>)}</ul></div>)}
    {view.older && <p className="sw-note">{view.older}</p>}
    {view.note && <p className="sw-note">{view.note}</p>}</>;
  return <section className="sw-coverage" data-testid="coverage">
    <h3 className="sw-cov-title"><ClipboardCheck size={16} /> What we checked</h3>
    <p className="sw-cov-summary" data-testid="coverage-summary">{view.summary}</p>
    <details className="sw-cov-details sw-noprint"><summary>Show details</summary>{body}</details>
    {print && <div className="sw-print-only">{body}</div>}
  </section>;
}
