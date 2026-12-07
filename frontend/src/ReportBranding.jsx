import React, { useEffect, useState } from "react";
import { Image, ShieldAlert } from "lucide-react";
import { api } from "./lib/api.js";
import { logoProblem } from "./lib/branding.js";
import { BRAND_NAME } from "./lib/brand.js";

// Settings > Report branding (Business plan). The preview shows the report heading and foot as they will print.
export default function ReportBranding() {
  const [data, setData] = useState(null), [name, setName] = useState(""), [powered, setPowered] = useState(true);
  const [logo, setLogo] = useState(null), [removeLogo, setRemoveLogo] = useState(false);   // logo: a newly chosen file as a data URL
  const [error, setError] = useState(""), [done, setDone] = useState(""), [busy, setBusy] = useState(false);
  const take = view => { setData(view); setName(view.branding?.company_name || ""); setPowered(view.branding?.powered_by ?? true); setLogo(null); setRemoveLogo(false); };
  useEffect(() => { api.branding().then(take).catch(e => setError(e.message)); }, []);
  const choose = e => {
    const file = e.target.files?.[0], problem = logoProblem(file);
    setError(problem); setDone(""); setLogo(null);
    if (!file || problem) { e.target.value = ""; return; }
    const reader = new FileReader();
    reader.onload = () => { setLogo(String(reader.result)); setRemoveLogo(false); };
    reader.onerror = () => setError("That file could not be read.");
    reader.readAsDataURL(file);
  };
  const run = async (work, message) => { setBusy(true); setError(""); setDone(""); try { take(await work()); setDone(message); } catch (e) { setError(e.message); } finally { setBusy(false); } };
  const save = e => {
    e.preventDefault();
    run(() => api.saveBranding({ company_name: name, logo: logo ? logo.slice(logo.indexOf(",") + 1) : null, remove_logo: removeLogo, powered_by: powered }), "Saved. Open a website's Report tab to see it.");
  };
  const shown = logo || (removeLogo ? null : data?.branding?.logo);
  return <section className="panel sw-box" id="branding" aria-label="Report branding" data-testid="report-branding">
    <h2><Image size={15} /> Report branding</h2>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    {done && <p className="sw-done" role="status">{done}</p>}
    {!data ? !error && <div className="loading-rows"><div /></div> : <>
      <p className="sw-note">Put your company name and logo on the website reports and their PDFs. Emails are not changed. The disclaimer and data licence notices always stay.</p>
      {!data.included && <p className="sw-note" data-testid="branding-plan">Your own report branding is part of the Business plan.</p>}
      {data.included && <form className="sw-mfa" onSubmit={save} aria-label="Report branding form">
        <label className="form-field"><span>Company name</span><input value={name} onChange={e => setName(e.target.value)} minLength={2} maxLength={80} required /></label>
        <label className="form-field"><span>Logo (PNG or JPEG, up to 200 KB)</span><input type="file" accept="image/png,image/jpeg" onChange={choose} /></label>
        {shown && <button type="button" className="secondary-button" onClick={() => { setLogo(null); setRemoveLogo(true); }}>Remove logo</button>}
        <label><input type="checkbox" checked={powered} onChange={e => setPowered(e.target.checked)} /> Show a small "Powered by {BRAND_NAME}" line</label>
        <div className="sw-brand-preview" data-testid="branding-preview" aria-label="Preview">
          <div className="sw-report-brand">{shown && <img className="sw-brand-logo" src={shown} alt="" />} <span>{name || "Your company"} · website security report</span></div>
          {powered && <p className="sw-powered">Powered by {BRAND_NAME}</p>}
        </div>
        <p className="sw-note">When you save as PDF, switch off "Headers and footers" in the print window to leave out the page address.</p>
        <button className="primary-button" disabled={busy}>Save</button>
      </form>}
      {data.branding && <button type="button" className="secondary-button" disabled={busy}
        onClick={() => { if (window.confirm("Remove your report branding?")) run(() => api.removeBranding(), "Removed. Reports use the standard heading."); }}>Remove branding</button>}
    </>}
  </section>;
}
