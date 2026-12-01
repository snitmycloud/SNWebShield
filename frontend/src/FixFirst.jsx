import React from "react";
import { Flame } from "lucide-react";
import { KEV_LABEL, fixFirst, fixFirstSummary } from "./lib/intel.js";
import { SEVERITY_LABEL } from "./lib/findings.js";

// "Fix first": the open findings that CISA lists as actively exploited. Confirmed ones first, then the ones that may apply to the server.
// The score is not affected; this is a reading order. Used on the Findings tab and at the top of the report.
export default function FixFirst({ findings, print = false }) {
  const items = fixFirst(findings);
  if (items.length === 0) return null;
  return <section className={`sw-fixfirst${print ? " print" : ""}`} data-testid="fix-first" aria-label="Fix first">
    <h3 className="sw-report-h"><Flame size={16} /> Fix first ({items.length})</h3>
    <p className="sw-note">{KEV_LABEL}. {fixFirstSummary(items)} They are listed by CISA, the US cybersecurity agency, as used by attackers in the real world. This list does not change your score.</p>
    <ol className="sw-fixlist">{items.map(item => <li key={item.fingerprint} data-testid="fix-first-item">
      <span className={`sw-sev sev-${item.severity}`}>{SEVERITY_LABEL[item.severity]}</span>
      <div><b>{item.name || item.title}</b> <code>{item.cve}</code>
        <small>{item.confirmed ? "Confirmed on your server" : "May apply to your server: check whether it does"}{item.epss ? ` · chance of exploitation in the next 30 days: ${item.epss}` : ""}{item.due ? ` · CISA asks to fix it by ${item.due}` : ""}{item.ransomware ? " · used in ransomware attacks" : ""}</small></div>
    </li>)}</ol>
  </section>;
}
