import React, { useEffect, useState } from "react";
import { ShieldAlert, Trash2 } from "lucide-react";
import { api } from "./lib/api.js";

export const dayText = value => new Intl.DateTimeFormat("en-IN", { dateStyle: "long", timeStyle: "short" }).format(new Date(value));

// Settings > Delete my account. The page says what happens before anything is asked.
export default function DeleteAccount({ onSignedOut }) {
  const [info, setInfo] = useState(null), [password, setPassword] = useState(""), [code, setCode] = useState(""), [needCode, setNeedCode] = useState(false);
  const [sure, setSure] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState(""), [sent, setSent] = useState(false);
  useEffect(() => {
    api.deletion().then(setInfo).catch(e => setError(e.message));
    api.mfaStatus().then(s => setNeedCode(s.enabled)).catch(e => setError(e.message));
  }, []);
  const submit = async e => {
    e.preventDefault(); setBusy(true); setError("");
    try {
      const result = await api.askDeletion(password, code.trim());
      setPassword(""); setCode("");
      if (result.status === "check_email") setSent(true); else onSignedOut();
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  };
  if (info && !info.can_delete) return null;
  return <section className="panel sw-box" aria-label="Delete my account" data-testid="delete-account">
    <h2><Trash2 size={15} /> Delete my account</h2>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    {sent ? <p className="sw-done" role="status">Check your email and open the link to go on. Nothing has changed yet.</p>
      : <form className="sw-mfa" onSubmit={submit}>
        <ul className="sw-remove-list">
          <li>Scans, monitoring and alerts stop at once, and every device is signed out.</li>
          <li>You have {info?.grace_days || 7} days to change your mind: sign in and keep the account.</li>
          <li>Then your websites, scans, findings and settings are deleted. This cannot be undone.</li>
          <li>A paid plan is cancelled and not refunded. It stays cancelled even if you keep the account.</li>
          <li>Invoices are kept as tax law requires; audit records for one year.</li>
        </ul>
        <p className="sw-note">Want a copy first? Use Download my data above.</p>
        <label className="form-field"><span>Your password</span><input type="password" value={password} onChange={e => setPassword(e.target.value)} required autoComplete="current-password" /></label>
        {needCode && <label className="form-field"><span>Authenticator or backup code</span><input value={code} onChange={e => setCode(e.target.value)} required autoComplete="one-time-code" maxLength={40} /></label>}
        <label className="sw-check"><input type="checkbox" checked={sure} onChange={e => setSure(e.target.checked)} /> I understand what will be deleted</label>
        <button className="sw-danger" disabled={busy || !sure}>{busy ? "Working…" : needCode ? "Delete my account" : "Email me the confirmation link"}</button>
      </form>}
  </section>;
}
