import React, { useEffect, useState } from "react";
import Logo from "./Logo.jsx";
import { api } from "./lib/api.js";
import { activeBranding, neutralText, reportTitle } from "./lib/branding.js";
import { AlertTriangle, Download, Info } from "lucide-react";
import ChangesPanel from "./ChangesPanel.jsx";
import { BLOCKED_LABEL, BLOCKED_NOTE, SEVERITY_LABEL, cvssText, groupItems, setupInfo, lifecycleTier, sourceLabel, checksNotFinished, productGroups, productGroupTitle, stateText } from "./lib/findings.js";
import { uniqueNotes } from "./lib/detect.js";
import FixFirst from "./FixFirst.jsx";
import CoverageBox from "./CoverageBox.jsx";
import { WpAttribution, WpInventory, WpRecords } from "./WpDetails.jsx";
import ResolvedByDistro from "./ResolvedByDistro.jsx";
import { distroInfo } from "./lib/distro.js";
import { KEV_LABEL, intelInfo } from "./lib/intel.js";
import { HOST_NOTE, hostHeading, SCORE_LABEL } from "./lib/report.js";
import HostingRisk from "./HostingRisk.jsx";
import ScoreDetails from "./ScoreDetails.jsx";
import { REPORT_DISCLAIMER, certificateView, gradeView, notScoredText, informationHeading, pdfAllowed, problemsHeading, reportFields, reportGroups, scanDuration, severityRows } from "./lib/report.js";
import { BRAND_NAME } from "./lib/brand.js";

// The website report. Everything from a scan is untrusted text and is shown escaped (React escapes it).
// A print stylesheet (styles/app.css) hides the app chrome, so "Download PDF" is the browser's own Save as PDF.

function FindingBlock({ finding, possible, branded }) {
  const tier = lifecycleTier(finding);
  return <article className={`sw-rfinding sev-${finding.severity}${possible ? " possible" : ""}`} data-testid="report-finding">
    <h4><span className={`sw-sev sev-${finding.severity}`}>{SEVERITY_LABEL[finding.severity]}</span> {finding.title}</h4>
    {finding.caveat && <p className="sw-caveat"><AlertTriangle size={14} />{finding.caveat}</p>}
    <dl className="sw-fd">
      {tier && <div className="sw-fd-row"><dt>Status</dt><dd>{tier}</dd></div>}
      {setupInfo(finding) && <div className="sw-fd-row"><dt>{setupInfo(finding).label}</dt><dd>{setupInfo(finding).text}</dd></div>}
      {finding.state && finding.state.status !== "open" && <div className="sw-fd-row"><dt>State</dt><dd>{stateText(finding)}{finding.state.accepted?.reason ? ` — ${finding.state.accepted.reason}` : ""}</dd></div>}
      {reportFields(finding).map(row => <div className="sw-fd-row" key={row.label}><dt>{row.label}</dt><dd>{row.value}</dd></div>)}
      {finding.cvss_score != null && <div className="sw-fd-row"><dt>Score details</dt><dd>{cvssText(finding)}</dd></div>}
      {distroInfo(finding) && <div className="sw-fd-row"><dt>Ubuntu security data</dt><dd><b>{distroInfo(finding).headline}.</b> {distroInfo(finding).lines.join(" · ")}</dd></div>}
      {intelInfo(finding)?.kev && <div className="sw-fd-row"><dt>{KEV_LABEL}</dt><dd>{intelInfo(finding).kev.note} {intelInfo(finding).kev.due}</dd></div>}
      {intelInfo(finding)?.epss && <div className="sw-fd-row"><dt>Chance of exploitation</dt><dd>{intelInfo(finding).epss.text.replace("Chance of exploitation in the next 30 days: ", "")} in the next 30 days</dd></div>}
      {groupItems(finding) && <div className="sw-fd-row" data-testid="report-group"><dt>The {groupItems(finding).count} vulnerabilities (counted once)</dt><dd><ul>{groupItems(finding).items.map(i => <li key={i.cve}><b>{i.cve}</b> ({SEVERITY_LABEL[i.severity]}{i.cvss !== null ? `, CVSS ${i.cvss.toFixed(1)}` : ""}){i.kev ? ", actively exploited (CISA)" : ""}: {i.status}{i.label ? ` – ${i.label}` : ""}{i.feature ? ` (${i.feature})` : ""}</li>)}</ul></dd></div>}
      <div className="sw-fd-row"><dt>Source</dt><dd>{(finding.sources || []).map(sourceLabel).map(l => (branded ? neutralText(l) : l)).join(", ")}</dd></div>
    </dl>
    <WpRecords finding={finding} />
    <WpInventory finding={finding} />
  </article>;
}

export default function ReportView({ site, data, plan, scan, autoPrint }) {
  // undefined while loading, so that printing never starts before we know which header belongs on the report
  const [brandView, setBrandView] = useState(undefined), [brandFailed, setBrandFailed] = useState(false);
  useEffect(() => { api.branding().then(setBrandView).catch(() => { setBrandFailed(true); setBrandView(null); }); }, []);
  const brand = activeBranding(brandView), ready = brandView !== undefined;
  useEffect(() => {   // the browser prints the page title in the header of the PDF
    if (!brand) return undefined;
    const before = document.title;
    document.title = reportTitle(brand, site.domain);
    return () => { document.title = before; };
  }, [brand?.company_name, site.domain]);
  useEffect(() => {   // "Download PDF" from the Reports page opens this tab and the browser's print dialog (Save as PDF), once
    if (!autoPrint || !data || !ready || brandFailed || !pdfAllowed(plan)) return undefined;
    const timer = setTimeout(() => window.print(), 600);
    return () => clearTimeout(timer);
  }, [autoPrint, Boolean(data), ready, brandFailed, pdfAllowed(plan)]);
  if (!data || !ready) return <div className="loading-rows"><div /><div /></div>;
  if (brand) data = neutralText(data);
  const summary = data.summary, grade = gradeView(summary);
  const { problems, information, needsChecking, accepted, fixed, blocked, host } = reportGroups(data.findings || []);
  const result = data.scan.result || {};
  const unfinished = checksNotFinished(result);
  const when = data.scan.ended_at ? new Date(data.scan.ended_at).toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" }) : "";
  const cert = certificateView(summary?.certificate);
  return <section className="sw-report" data-testid="report">
    <div className="sw-report-head sw-noprint">
      {pdfAllowed(plan)
        ? <><p>Print this page or save it as a PDF to share it.</p>
          <button className="primary-button" onClick={() => window.print()} data-testid="download-pdf"><Download size={15} />Download PDF</button></>
        : <p data-testid="pdf-not-included">PDF download is not included in your plan. You can still read this report on screen.</p>}
    </div>
    {brandFailed && <p className="sw-note-line warn sw-noprint" role="alert">Your report branding could not be loaded, so the standard heading is shown. Reload the page before saving a PDF.</p>}
    <header className="sw-report-title">
      <div className="sw-report-brand">{brand
        ? <>{brand.logo && <img className="sw-brand-logo" src={brand.logo} alt="" />} <span>{brand.company_name} · website security report</span></>
        : <><Logo size={26} /> <span>website security report</span></>}</div>
      <h2>{site.domain}</h2>
      <p>Scanned {when}{scanDuration(data.scan) ? ` (took ${scanDuration(data.scan)})` : ""}. {data.scan.status === "incomplete" ? "Some checks did not finish." : ""}</p>
    </header>

    <ChangesPanel site={site} scan={scan || data.scan} data={data} compact />

    <div className="sw-report-summary">
      <div className="sw-grade-block">
        {grade ? <div className={`sw-grade ${grade.tone}`} data-testid="report-grade"><span className="sw-grade-letter">{grade.grade}</span>
          <span className="sw-grade-score">{grade.label}</span></div> : <div className="sw-grade muted"><span className="sw-grade-letter">{"—"}</span></div>}
        <p className="sw-grade-caption" data-testid={grade ? "report-score-label" : "report-not-scored"}>{grade ? SCORE_LABEL : notScoredText(summary)}</p>
      </div>
      <div className="sw-report-counts">
        <h3>Findings</h3>
        <HostingRisk summary={summary} />
        <ul>{severityRows(summary).map(row => <li key={row.level}><span className={`sw-sev sev-${row.level}`}>{row.label}</span> <b>{row.count}</b></li>)}
          <li><span className="sw-sev sev-info">Needs checking</span> <b>{summary?.needs_checking ?? 0}</b></li></ul>
        {grade?.note && <p className="sw-note-line warn sw-print-only"><Info size={15} />{grade.note}</p>}
        <ScoreDetails summary={summary} />
      </div>
      <div className="sw-report-meta"><h3>Certificate</h3><p className={`tone-${cert.tone}`}>{cert.text}</p></div>
    </div>

    {/* On screen these warnings are already at the top of the website page, so here they are for the PDF only. */}
    {uniqueNotes(result.notes).map((note, i) => <p key={i} className={`sw-note-line sw-print-only ${note.tone || "info"}`}><Info size={15} />{note.text}</p>)}
    {data.coverage ? <CoverageBox coverage={data.coverage} print /> : unfinished.length > 0 && <div className="sw-cnc"><h4><AlertTriangle size={14} /> Could not check</h4>
      <ul>{unfinished.map(p => <li key={p.key}><b>{p.label}:</b> {p.text}</li>)}</ul></div>}

    <FixFirst findings={data.findings || []} print />

    <h3 className="sw-report-h">{problemsHeading(problems.length)}</h3>
    {problems.length === 0 ? <p className="sw-none" data-testid="report-none">No confirmed problems from these checks. This does not prove that your website has no weaknesses.</p>
      : problems.map(f => <FindingBlock branded={Boolean(brand)} key={f.fingerprint} finding={f} />)}

    {host.length > 0 && <div data-testid="report-host"><h3 className="sw-report-h">{hostHeading(host.length)}</h3>
      <p className="sw-note">{HOST_NOTE}</p>
      {host.map(f => <FindingBlock branded={Boolean(brand)} key={f.fingerprint} finding={f} possible={f.confidence !== "confirmed"} />)}</div>}

    {information.length > 0 && <>
      <h3 className="sw-report-h" data-testid="report-information">{informationHeading(information.length)}</h3>
      <p className="sw-note">Good to know. These are not problems and are not counted in the score.</p>
      {information.map(f => <FindingBlock branded={Boolean(brand)} key={f.fingerprint} finding={f} />)}</>}

    {accepted.length > 0 && <><h3 className="sw-report-h">Accepted risks ({accepted.length})</h3>
      <p className="sw-note">The owner accepted these for a set time. They are not counted in the score.</p>
      {accepted.map(f => <FindingBlock branded={Boolean(brand)} key={f.fingerprint} finding={f} />)}</>}
    {blocked.length > 0 && <div data-testid="report-blocked"><h3 className="sw-report-h">{BLOCKED_LABEL} ({blocked.length})</h3>
      <p className="sw-note">These addresses now refuse us. They are not counted in the score. {BLOCKED_NOTE}</p>
      {blocked.map(f => <FindingBlock branded={Boolean(brand)} key={f.fingerprint} finding={f} />)}</div>}
    {fixed.length > 0 && <><h3 className="sw-report-h">Fixed ({fixed.length})</h3>
      {fixed.map(f => <FindingBlock branded={Boolean(brand)} key={f.fingerprint} finding={f} />)}</>}

    <h3 className="sw-report-h">Needs checking ({needsChecking.length})</h3>
    <p className="sw-note">We could not be sure these apply to your server, for example because your system may have fixed them without changing the version number. They are not counted in the score. Each one says how to check.</p>
    <div className="sw-noprint">{productGroups(needsChecking).map(row => row.finding
      ? <FindingBlock branded={Boolean(brand)} key={row.key} finding={row.finding} possible />
      : <details key={row.key} className="sw-product-group" data-testid="report-product-group"><summary><span>{productGroupTitle(row)}</span></summary>
        {row.items.map(f => <FindingBlock branded={Boolean(brand)} key={f.fingerprint} finding={f} possible />)}</details>)}</div>
    <div className="sw-print-only">{needsChecking.slice(0, 20).map(f => <FindingBlock branded={Boolean(brand)} key={f.fingerprint} finding={f} possible />)}
      {needsChecking.length > 20 && <p className="sw-note">{needsChecking.length - 20} more lower-scored items are listed on the Vulnerabilities tab.</p>}</div>

    <ResolvedByDistro items={data.resolved_by_distro || []} print />
    <WpAttribution findings={data.findings || []} print />

    <p className="sw-report-foot">{REPORT_DISCLAIMER}</p>
    {brand?.powered_by && <p className="sw-powered" data-testid="powered-by">Powered by {BRAND_NAME}</p>}
  </section>;
}
