import React from "react";
import { BadgeCheck } from "lucide-react";
import { resolvedItems, resolvedSummary } from "./lib/distro.js";
import { SEVERITY_LABEL } from "./lib/findings.js";

// "Resolved or not applicable (N)": CVEs that match the software version but that Ubuntu's own security data says are fixed in the package this server reports,
// do not affect its release, whose NVD conditions are not met here, or that a reviewed rule says cannot apply. They are not findings and not counted; they are listed so nothing looks missed. Wording: "fixed according to the version your server reports".
export default function ResolvedByDistro({ items: raw, print = false }) {
  const items = resolvedItems(raw);
  if (items.length === 0) return null;
  const list = <ul className="sw-resolved-list">{items.map(i => <li key={i.cve} data-testid="resolved-item" className={i.kev ? "kev" : ""}>
    <div className="sw-resolved-head"><span className={`sw-sev sev-${i.severity}`}>{SEVERITY_LABEL[i.severity]}</span> <b>{i.title}</b>
      {i.kev && <span className="sw-kev-chip" data-testid="resolved-kev">Actively exploited (CISA)</span>}
      {i.epss && <span className="sw-epss-chip">EPSS {i.epss}</span>}</div>
    <p><b>{i.status}.</b> {i.reason}</p>
    {i.kev && <p className="sw-note" data-testid="resolved-kev-text">{i.kevText}</p>}
    <small>{i.installed ? `Version your server reports: ${i.installed}. ` : ""}{i.fixedIn ? `Fixed in: ${i.fixedIn}. ` : ""}Source: {i.source}.</small>
  </li>)}</ul>;
  if (print) return <section className="sw-resolved print" data-testid="resolved-by-distro"><h3 className="sw-report-h"><BadgeCheck size={16} /> Resolved or not applicable ({items.length})</h3>
    <p className="sw-note">{resolvedSummary(items)}</p>{list}</section>;
  return <details className="sw-resolved" data-testid="resolved-by-distro">
    <summary><BadgeCheck size={15} /> Resolved or not applicable ({items.length})</summary>
    <p className="sw-note">These match your software's version but are fixed in the package your server reports, do not affect your release, or do not apply to this server. Each line says why and where that comes from. They are not counted in your score. {resolvedSummary(items)}</p>
    {list}</details>;
}
