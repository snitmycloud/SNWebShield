import React from "react";
import { paceLine, timingRows } from "./lib/health.js";

// Per step: when it started (after the scan began), how long it took and how it ended.
export default function StepTimings({ timings, pace }) {
  const rows = timingRows(timings);
  if (!rows.length) return null;
  return <div data-testid="step-timings">
    {pace && <p className="sw-note">{paceLine(pace)}</p>}
    <div className="table-scroll"><table><thead><tr><th>Step</th><th>Started after</th><th>Took</th><th>Outcome</th></tr></thead>
      <tbody>{rows.map(r => <tr key={r.key}><td>{r.label}</td><td>{r.start}</td><td>{r.duration}</td><td>{r.outcome}</td></tr>)}</tbody></table></div>
  </div>;
}
