import React, { useCallback, useEffect, useState } from "react";
import { HeartPulse, ShieldAlert } from "lucide-react";
import { api } from "./lib/api.js";
import StepTimings from "./StepTimings.jsx";
import { crawlLine, healthLines } from "./lib/health.js";

// Admin > Scan health: how scans have been going, which checks did not finish, and which background operations failed.
export default function ScanHealthPanel() {
  const [data, setData] = useState(null), [error, setError] = useState("");
  const load = useCallback(() => api.adminScanHealth().then(d => { setData(d); setError(""); }).catch(e => setError(e.message)), []);
  useEffect(() => { load(); const timer = setInterval(load, 60000); return () => clearInterval(timer); }, [load]);
  const view = data && healthLines(data);
  return <section className="panel sw-scan-health" data-testid="scan-health">
    <h3><HeartPulse size={15} /> Scan health (last {data?.days ?? 7} days)</h3>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    {!data ? !error && <div className="loading-rows"><div /><div /></div> : <>
      <p data-testid="health-summary">{view.summary}</p>
      {view.warnings.map(w => <p key={w} className="tone-warn" data-testid="health-warning">{w}</p>)}

      <h4>Checks that did not finish</h4>
      {data.checks.length === 0 ? <p className="sw-note">None recorded in this period.</p> : <ul>{data.checks.map(c => <li key={c.step}><b>{c.label}</b>: {c.count}
        <small> ({c.reasons.map(r => `${r.text}: ${r.count}`).join("; ")})</small></li>)}</ul>}

      <h4>Extra template checks: time per group</h4>
      {!data.template_groups?.length ? <p className="sw-note">No grouped run recorded in this period.</p>
        : <ul>{data.template_groups.map(g => <li key={g.key} data-testid="health-group"><b>{g.label}</b>: finished {g.finished} of {g.runs}; {g.median_seconds} s (median), {g.longest_seconds} s at most</li>)}</ul>}

      <h4>Pages crawled per scan (ZAP)</h4>
      {!data.crawls?.length ? <p className="sw-note">No page count recorded in this period.</p>
        : <ul>{data.crawls.map(c => <li key={c.scan_id} data-testid="health-crawl"><b>{c.domain}</b> {new Date(c.requested_at).toLocaleString("en-IN")}: {crawlLine(c)}</li>)}</ul>}

      <h4>Time per step (newest scans)</h4>
      {!data.timelines?.length ? <p className="sw-note">No step times recorded in this period.</p>
        : data.timelines.map(t => <details key={t.scan_id} data-testid="health-timeline"><summary>{t.domain} {new Date(t.requested_at).toLocaleString("en-IN")}</summary>
          <StepTimings timings={t.timings} pace={t.pace} /></details>)}

      <h4>Top errors per operation</h4>
      {data.failures.length === 0 ? <p className="sw-note" data-testid="health-no-failures">No failed operations are in the log for this period. The log starts when this version was installed.</p>
        : <div className="table-scroll"><table><thead><tr><th>Operation</th><th>Failures</th><th>Errors</th><th>Last</th></tr></thead>
          <tbody>{data.failures.map(f => <tr key={`${f.role}:${f.operation}`} data-testid="health-failure"><td>{f.operation}<small> {f.role}</small></td><td>{f.count}</td>
            <td>{f.errors.map(e => `${e.error} (${e.count})`).join(", ")}</td><td>{new Date(f.last_at).toLocaleString("en-IN")}</td></tr>)}</tbody></table></div>}

      <h4>Recent scans that did not complete</h4>
      {data.recent.length === 0 ? <p className="sw-note">None in this period.</p> : <ul>{data.recent.map(s => <li key={s.scan_id}><b>{s.domain}</b> {new Date(s.requested_at).toLocaleString("en-IN")}: {s.status} ({s.code})
        {s.unfinished.length > 0 && <small> not finished: {s.unfinished.join(", ")}</small>}</li>)}</ul>}
    </>}
  </section>;
}
