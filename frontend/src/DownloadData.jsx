import React, { useEffect, useState } from "react";
import { Download, ShieldAlert } from "lucide-react";
import { api } from "./lib/api.js";
import { BRAND_SHORT } from "./lib/brand.js";

// Settings > Download my data: a ZIP of JSON files. The file is handed straight to the browser; nothing is kept in the page.
export default function DownloadData() {
  const [password, setPassword] = useState(""), [code, setCode] = useState(""), [needCode, setNeedCode] = useState(false);
  const [busy, setBusy] = useState(false), [error, setError] = useState(""), [done, setDone] = useState("");
  useEffect(() => { api.mfaStatus().then(s => setNeedCode(s.enabled)).catch(e => setError(e.message)); }, []);
  const submit = async e => {
    e.preventDefault(); setBusy(true); setError(""); setDone("");
    try {
      const url = URL.createObjectURL(await api.exportData(password, code.trim()));
      const link = document.createElement("a");
      link.href = url;
      link.download = `${BRAND_SHORT.toLowerCase()}-data-${new Date().toISOString().slice(0, 10)}.zip`;
      document.body.appendChild(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      setPassword(""); setCode(""); setDone("Your download has started.");
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  };
  return <section className="panel sw-box" aria-label="Download my data" data-testid="download-data">
    <h2><Download size={15} /> Download my data</h2>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    {done && <p className="sw-done" role="status">{done}</p>}
    <form className="sw-mfa" onSubmit={submit}>
      <p className="sw-note">A ZIP file with your account, websites, scans, findings, alerts and billing records. Passwords, keys and webhook secrets are not in it.
        The file shows weaknesses of your websites, so keep it somewhere safe. Up to 3 downloads a day.</p>
      <label className="form-field"><span>Your password</span><input type="password" value={password} onChange={e => setPassword(e.target.value)} required autoComplete="current-password" /></label>
      {needCode && <label className="form-field"><span>Authenticator or backup code</span><input value={code} onChange={e => setCode(e.target.value)} required autoComplete="one-time-code" maxLength={40} /></label>}
      <button className="primary-button" disabled={busy}>{busy ? "Preparing…" : "Download"}</button>
    </form>
  </section>;
}
