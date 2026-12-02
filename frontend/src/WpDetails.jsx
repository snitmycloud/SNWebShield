import React from "react";
import { SEVERITY_LABEL } from "./lib/findings.js";
import { wpAttribution, wpInventory, wpRecords } from "./lib/wordpress.js";

// The vulnerabilities inside one WordPress plugin / theme / core finding, each with its Wordfence record link (the licence requires it).
export function WpRecords({ finding }) {
  const wp = wpRecords(finding);
  if (!wp) return null;
  return <div className="sw-wp" data-testid="wp-records">
    <p className="sw-note">{wp.count} published vulnerabilit{wp.count === 1 ? "y" : "ies"}, counted once in this finding.{wp.unpatched ? " At least one has no fixed version yet." : ""}</p>
    <ul className="sw-wp-list">{wp.records.map(r => <li key={r.id || r.title} data-testid="wp-record">
      <span className={`sw-sev sev-${r.severity}`}>{SEVERITY_LABEL[r.severity]}</span> {r.link ? <a href={r.link} target="_blank" rel="noopener noreferrer" data-testid="wp-record-link">{r.title}</a> : r.title}
      {r.cve && <small> · {r.cve}</small>}{r.cvss !== null && <small> · CVSS {r.cvss.toFixed(1)}</small>}{r.kev && <small className="sw-kev-chip"> Actively exploited (CISA)</small>}
      <small> · {r.fixedIn ? `fixed in ${r.fixedIn}` : "no fixed version yet"}</small></li>)}</ul></div>;
}

// The Info line: what was found, with each version and where it was read from.
export function WpInventory({ finding }) {
  const inv = wpInventory(finding);
  if (!inv) return null;
  return <div className="sw-wp" data-testid="wp-inventory">
    <ul className="sw-wp-list">{inv.items.map(i => <li key={`${i.kind}:${i.slug}`} data-testid="wp-inventory-item"><b>{i.name}</b> <small>({i.kind})</small> · {i.version}{i.source ? ` (read from ${i.source})` : ""}{i.conflict ? ` · ${i.conflict}` : ""}{i.status ? ` · ${i.status}` : ""}</li>)}</ul>
    {(inv.capped || inv.notes.length > 0) && <p className="sw-note">{inv.notes.join(" ") || "We did not check everything on this site in one scan."}</p>}</div>;
}

// Shown once under the findings, in the report and in the PDF: the attribution Wordfence Intelligence's terms ask for.
export function WpAttribution({ findings, print = false }) {
  const a = wpAttribution(findings);
  if (!a) return null;
  return <aside className={`sw-wp-attribution${print ? " print" : ""}`} data-testid="wp-attribution">
    <p><b>WordPress vulnerability data:</b> {a.defiant.notice} {a.defiant.link && <a href={a.defiant.link} target="_blank" rel="noopener noreferrer">Wordfence Intelligence terms</a>}</p>
    {a.defiant.license && <p><small>{a.defiant.license}</small></p>}
    {a.mitre && <p data-testid="wp-attribution-mitre"><small>{a.mitre.notice} {a.mitre.license} {a.mitre.link && <a href={a.mitre.link} target="_blank" rel="noopener noreferrer">CVE Terms of Use</a>}</small></p>}
    <p><small>Each vulnerability above links to its Wordfence record.</small></p></aside>;
}
