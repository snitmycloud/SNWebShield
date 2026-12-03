import React, { useCallback, useEffect, useState } from "react";
import { api } from "./lib/api.js";
import { AlertTriangle, ShieldAlert } from "lucide-react";
import FindingActions from "./FindingActions.jsx";
import FixFirst from "./FixFirst.jsx";
import ResolvedByDistro from "./ResolvedByDistro.jsx";
import { distroInfo } from "./lib/distro.js";
import ReportWrong from "./ReportWrong.jsx";
import { KEV_LABEL, epssText, intelInfo } from "./lib/intel.js";
import { WpAttribution, WpInventory, WpRecords } from "./WpDetails.jsx";
import { HOST_NOTE, hostHeading } from "./lib/report.js";
import { BLOCKED_LABEL, BLOCKED_NOTE, groupItems, rowCvss, setupInfo, SEVERITY_LABEL, checksNotFinished, cvssText, emptyText, engineProgress, groupFindings, lifecycleTier, panelItems, severityCounts, sourceLabel, summaryText } from "./lib/findings.js";

// Every field here came from our own rules or from public vulnerability databases. It is untrusted text and is shown as
// escaped plain text (React escapes it), never as HTML.

// The owner's answer when we got the kind of server wrong. It applies from the next scan.
function HostingChoice({ hosting, site }) {
  const [saved, setSaved] = useState("");
  if (!site?.id || !hosting || !(hosting.shared || hosting.provider || hosting.override !== "auto")) return null;
  const choose = override => api.setHosting(site.id, override).then(() => setSaved("Saved. It applies from the next scan."), () => setSaved("Could not save. Only the owner of this website can change it."));
  return <div className="sw-noprint" data-testid="hosting-choice">
    <p className="sw-note">{hosting.shared ? "We treated this as shared hosting" : "We treated this as your own server"}{hosting.evidence?.length ? `: ${hosting.evidence.join("; ")}.` : "."}</p>
    <label className="sw-note">Kind of server <select defaultValue={hosting.override || "auto"} onChange={e => choose(e.target.value)}>
      <option value="auto">Detect automatically</option><option value="shared">Shared hosting</option><option value="own_server">My own server</option></select></label>
    {saved && <p className="sw-note" role="status">{saved}</p>}
  </div>;
}

const SHOWN_FIRST = 10; // the highest-scored ones; the rest sit behind one click so the page stays readable

function Detail({ label, children }) {
  return children ? <div className="sw-fd-row"><dt>{label}</dt><dd>{children}</dd></div> : null;
}

function FindingCard({ finding, possible, site, onChanged, reportSite, report, onReported }) {
  const tier = lifecycleTier(finding);
  const intel = intelInfo(finding);
  const distroData = distroInfo(finding);
  return <li className={`sw-finding sev-${finding.severity}${possible ? " possible" : ""}`} data-testid="finding">
    <details>
      <summary>
        <span className={`sw-sev sev-${finding.severity}`}>{SEVERITY_LABEL[finding.severity]}</span>
        <span className="sw-finding-title">{finding.title}</span>
        {intel?.kev && <span className="sw-kev-chip" data-testid="row-kev" title={intel.kev.note}>{KEV_LABEL}</span>}
        {intel?.epss && <span className="sw-epss-chip" data-testid="row-epss" title={intel.epss.text}>EPSS {epssText(intel.epss.score)}</span>}
        {possible && setupInfo(finding) && <span className="sw-setup-chip" data-testid="row-setup" title={setupInfo(finding).text}>{setupInfo(finding).label}</span>}
        {possible && finding.cvss_score != null && <span className="sw-cvss-chip" data-testid="row-cvss" title="Score of the published vulnerability. It is not counted until confirmed.">{rowCvss(finding)}</span>}
        <span className="sw-finding-where">{finding.location}</span>
      </summary>
      {possible && finding.caveat && <p className="sw-caveat" role="note"><AlertTriangle size={14} />{finding.caveat}</p>}
      {!possible && finding.caveat && <p className="sw-caveat" role="note">{finding.caveat}</p>}
      {site && <FindingActions site={site} finding={finding} onChanged={onChanged} />}
      {reportSite && <ReportWrong site={reportSite} finding={finding} report={report} onReported={onReported} />}
      <dl className="sw-fd">
        {tier && <Detail label="Status">{tier}</Detail>}
        {setupInfo(finding) && <Detail label={setupInfo(finding).label}>{setupInfo(finding).text}</Detail>}
        {intel?.kev && <Detail label={KEV_LABEL}>{intel.kev.note} {intel.kev.due} {intel.kev.ransomware ? "It has been used in ransomware attacks." : ""}</Detail>}
        {intel?.epss && <Detail label="Chance of exploitation">{intel.epss.text.replace("Chance of exploitation in the next 30 days: ", "")} in the next 30 days (EPSS)</Detail>}
        {intel && intel.unavailable.length > 0 && <Detail label="Exploit data">{intel.unavailable.join(" ")}</Detail>}
        {distroData && <Detail label="Ubuntu security data"><b>{distroData.headline}.</b> {distroData.lines.join(" · ")} (Source: {distroData.source})</Detail>}
        <Detail label="What you have">{finding.you_have}</Detail>
        <Detail label="What you should have">{finding.you_should_have}</Detail>
        <Detail label="Why it matters">{finding.why}</Detail>
        <Detail label="How to fix it">{finding.how_to_fix}</Detail>
        <Detail label="What we saw">{finding.evidence}</Detail>
        {finding.cve_id && <Detail label="Reference">{finding.cve_id}{finding.cvss_score != null ? ` · ${cvssText(finding)}` : ""}</Detail>}
        <Detail label="Affected versions">{finding.affected_range}</Detail>
        <Detail label="First fixed in">{finding.first_fixed}</Detail>
        <Detail label="Source">{(finding.sources || []).map(sourceLabel).join(", ")}</Detail>
      </dl>
      <WpRecords finding={finding} />
      <WpInventory finding={finding} />
      {groupItems(finding) && <div className="sw-group" data-testid="group-list">
        {groupItems(finding).because.length > 0 && <p className="sw-note" data-testid="group-critical">Critical because: {groupItems(finding).because.join("; ")}.</p>}
        <p className="sw-note">The {groupItems(finding).count} known vulnerabilities are counted once, here. Each is also listed under Needs checking, without a score of its own.</p>
        <ul className="sw-group-list">{groupItems(finding).items.map(i => <li key={i.cve} data-testid="group-item"><b>{i.cve}</b> <span className={`sw-sev sev-${i.severity}`}>{SEVERITY_LABEL[i.severity]}</span>{i.cvss !== null ? ` CVSS ${i.cvss.toFixed(1)}` : ""}{i.kev ? " · Actively exploited (CISA)" : ""} · {i.status}
          {i.label && <span className="sw-setup-chip" data-testid="group-label">{i.label}</span>}{i.feature && <small> ({i.feature})</small>}</li>)}</ul></div>}
      {panelItems(finding).length > 0 && <ul className="sw-panels" data-testid="panel-list">{panelItems(finding).map(p => <li key={p.key}><b>{p.name}</b> <code>{p.path}</code></li>)}</ul>}
      {finding.cvss_vector && <p className="sw-note">Score details: <code>{finding.cvss_vector}</code></p>}
      {finding.details?.more_not_shown > 0 && <p className="sw-note">{finding.details.more_not_shown} more known issues for this software are not shown.</p>}
    </details>
  </li>;
}

export default function FindingsPanel({ findings, resolved = [], result, running, site, onChanged }) {
  const { confirmed, needsChecking, info, accepted, fixed, blocked, host } = groupFindings(findings);
  const [reports, setReports] = useState({});
  const loadReports = useCallback(() => { if (site?.scan_now) api.findingReports(site.id).then(d => setReports(Object.fromEntries(d.reports.map(r => [r.fingerprint, r])))).catch(() => {}); }, [site?.id, site?.scan_now]);
  useEffect(() => { loadReports(); }, [loadReports]);
  const shared = { reportSite: site, onReported: loadReports };
  const counts = severityCounts(findings);
  const problems = checksNotFinished(result);
  const progress = engineProgress(result, running);
  const nothing = confirmed.length === 0 && needsChecking.length === 0 && host.length === 0;

  return <section className="panel sw-findings" data-testid="findings-panel">
    <h3><ShieldAlert size={15} /> Findings</h3>
    {progress.notChecked && !problems.length && <p className="sw-unknown"><AlertTriangle size={14} />{progress.text}</p>}
    {!progress.notChecked && (!nothing || problems.length === 0) && <p className="sw-summary" data-testid="findings-summary">{summaryText(findings)}</p>}
    {confirmed.length > 0 && <div className="sw-chips">
      {["critical", "high", "medium", "low"].filter(k => counts[k]).map(k => <span key={k} className={`sw-sev sev-${k}`}>{counts[k]} {SEVERITY_LABEL[k]}</span>)}
    </div>}

    <FixFirst findings={findings} />

    {problems.length > 0 && <div className="sw-cnc" data-testid="could-not-check">
      <h4><AlertTriangle size={14} /> Could not check</h4>
      <p className="sw-note">These checks did not finish. That is not the same as “nothing found”.</p>
      <ul>{problems.map(p => <li key={p.key}><b>{p.label}:</b> {p.text}
        {p.details.length > 0 && <ul>{p.details.map(d => <li key={d}>{d}</li>)}</ul>}</li>)}</ul>
    </div>}

    {confirmed.length > 0 && <ul className="sw-flist">{confirmed.map(f => <FindingCard key={f.fingerprint} finding={f} site={site} onChanged={onChanged} report={reports[f.fingerprint]} {...shared} />)}</ul>}
    {nothing && !progress.notChecked && <p className="sw-none" data-testid="no-findings">{emptyText(result, running)}</p>}

    {needsChecking.length > 0 && <div className="sw-needs" data-testid="needs-checking">
      <h4>Needs checking ({needsChecking.length})</h4>
      <p className="sw-note">We could not be sure these apply to your server, for example because your system may have fixed them without changing the version number. They are not counted in your findings until confirmed. Each one says how to check.</p>
      <ul className="sw-flist">{needsChecking.slice(0, SHOWN_FIRST).map(f => <FindingCard key={f.fingerprint} finding={f} possible site={site} onChanged={onChanged} report={reports[f.fingerprint]} {...shared} />)}</ul>
      {needsChecking.length > SHOWN_FIRST && <details className="sw-more" data-testid="needs-checking-more">
        <summary>Show the other {needsChecking.length - SHOWN_FIRST} (lower scores)</summary>
        <ul className="sw-flist">{needsChecking.slice(SHOWN_FIRST).map(f => <FindingCard key={f.fingerprint} finding={f} possible report={reports[f.fingerprint]} {...shared} />)}</ul>
      </details>}
    </div>}

    {host.length > 0 && <div className="sw-needs" data-testid="host-section">
      <h4>{hostHeading(host.length)}</h4>
      <p className="sw-note">{HOST_NOTE}</p>
      <ul className="sw-flist">{host.map(f => <FindingCard key={f.fingerprint} finding={f} possible={f.confidence !== "confirmed"} site={site} onChanged={onChanged} report={reports[f.fingerprint]} {...shared} />)}</ul>
    </div>}
    <HostingChoice hosting={result?.hosting} site={site} />

    <ResolvedByDistro items={resolved} />
    <WpAttribution findings={findings} />

    {accepted.length > 0 && <div className="sw-accepted" data-testid="accepted-section">
      <h4>Accepted risks ({accepted.length})</h4>
      <p className="sw-note">You chose to accept these for now. They are not counted in your score, and each one comes back as Open when its time is up.</p>
      <ul className="sw-flist">{accepted.map(f => <FindingCard key={f.fingerprint} finding={f} site={site} onChanged={onChanged} report={reports[f.fingerprint]} {...shared} />)}</ul>
    </div>}

    {blocked.length > 0 && <div className="sw-fixed" data-testid="blocked-section">
      <h4>{BLOCKED_LABEL} ({blocked.length})</h4>
      <p className="sw-note">These addresses now refuse us. They are not counted in your score. {BLOCKED_NOTE}</p>
      <ul className="sw-flist">{blocked.map(f => <FindingCard key={f.fingerprint} finding={f} site={site} onChanged={onChanged} report={reports[f.fingerprint]} {...shared} />)}</ul>
    </div>}

    {fixed.length > 0 && <div className="sw-fixed" data-testid="fixed-section">
      <h4>Fixed ({fixed.length})</h4>
      <ul className="sw-flist">{fixed.map(f => <FindingCard key={f.fingerprint} finding={f} site={site} onChanged={onChanged} report={reports[f.fingerprint]} {...shared} />)}</ul>
    </div>}

    {info.length > 0 && <details className="sw-goodtoknow">
      <summary>Good to know ({info.length})</summary>
      <ul className="sw-flist">{info.map(f => <FindingCard key={f.fingerprint} finding={f} report={reports[f.fingerprint]} {...shared} />)}</ul>
    </details>}
  </section>;
}
