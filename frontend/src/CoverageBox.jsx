import React from "react";
import { ClipboardCheck } from "lucide-react";
import { coverageView } from "./lib/coverage.js";

// The "What we checked" box on the website page and in the report (so also in the PDF). Open by default when something could not be checked.
export default function CoverageBox({ coverage, print = false }) {
  const view = coverageView(coverage);
  if (!view) return null;
  const body = <>
    {view.groups.map(g => <div key={g.id} className={`sw-cov-group ${g.id}`} data-testid={`coverage-${g.id}`}>
      <h4>{g.title} ({g.rows.length})</h4>
      <ul>{g.rows.map((r, i) => <li key={`${r.key}-${i}`}><b>{r.label}</b>{r.detail ? `: ${r.detail}` : ""}</li>)}</ul></div>)}
    {view.older && <p className="sw-note">{view.older}</p>}
    {view.note && <p className="sw-note">{view.note}</p>}</>;
  if (print) return <section className="sw-coverage print" data-testid="coverage"><h3 className="sw-report-h"><ClipboardCheck size={16} /> What we checked</h3>
    <p className="sw-note">{view.summary}</p>{body}</section>;
  return <details className="sw-coverage" data-testid="coverage" open={!view.complete}>
    <summary><ClipboardCheck size={15} /> What we checked: {view.summary}</summary>{body}</details>;
}
