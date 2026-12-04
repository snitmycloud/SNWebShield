import React, { useCallback, useEffect, useRef, useState } from "react";
import { Check, FileText, LoaderCircle, ShieldAlert } from "lucide-react";
import { api } from "./lib/api.js";
import { scanView } from "./lib/account.js";
import { WIZARD_STEPS, wizardStep } from "./lib/wizard.js";

// renderAdd and renderVerify are the same forms the Websites pages use.
export default function Wizard({ siteId, onSite, onClose, onOpen, onChanged, renderAdd, renderVerify }) {
  const [site, setSite] = useState(null), [scans, setScans] = useState([]), [error, setError] = useState("");
  const current = useRef(siteId);
  current.current = siteId;
  const load = useCallback(async () => {
    if (!siteId) return;
    try {
      const [detail, history] = await Promise.all([api.website(siteId), api.websiteScans(siteId)]);
      if (current.current === siteId) { setSite(detail); setScans(history); setError(""); }
    } catch (e) { if (current.current === siteId) setError(e.message); }
  }, [siteId]);
  useEffect(() => { load(); }, [load]);
  const step = wizardStep(siteId ? site : null, scans);
  const scan = scans[0], view = scanView(scan);
  const waiting = step === 3 && scan?.status !== "refused";
  useEffect(() => {
    if (!waiting) return undefined;
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, [waiting, load]);
  const loading = Boolean(siteId) && !site;
  return <div data-testid="wizard">
    <div className="page-heading"><div><div className="eyebrow">GETTING STARTED</div><h1>Check your first website</h1></div>
      <button type="button" className="secondary-button" onClick={onClose} data-testid="wizard-skip">{step === 4 ? "Close" : "Do this later"}</button></div>
    <ol className="sw-wizard-steps" aria-label="Progress">{WIZARD_STEPS.map((label, i) => <li key={label} className={i + 1 === step ? "active" : i + 1 < step ? "done" : ""}
      aria-current={i + 1 === step ? "step" : undefined}><span>{i + 1 < step ? <Check size={14} /> : i + 1}</span>{label}</li>)}</ol>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error} <button type="button" className="text-button" onClick={load}>Try again</button></div>}
    {loading ? !error && <div className="loading-rows"><div /><div /></div> : <>
      {step === 1 && renderAdd(added => onSite(added))}
      {step === 2 && renderVerify(site, () => { load(); onChanged(); })}
      {step === 3 && <section className="panel sw-box" aria-live="polite" data-testid="wizard-scan">
        <h2>{waiting && <LoaderCircle className="spin" size={16} />} {scan?.status === "refused" ? "The first scan did not run" : "Your first scan"}</h2>
        <p>{scan ? view.text : "Ownership is verified. Waiting for the first scan to start…"}</p>
        <p className="sw-note">You can leave this page: the scan carries on, and we tell you in the bell if something needs you.</p>
        <button type="button" className="secondary-button" onClick={() => onOpen(site.id, null)}>Open the website page</button>
      </section>}
      {step === 4 && <section className="panel sw-box" data-testid="wizard-report">
        <h2><FileText size={16} /> {scan.status === "incomplete" ? "The first scan finished with incomplete results" : "The first scan has finished"}</h2>
        <p>{view.text}</p>
        <button type="button" className="primary-button" onClick={() => onOpen(site.id, "report")} data-testid="wizard-open-report">Open the report</button>
      </section>}
    </>}
  </div>;
}
