import React, { useEffect, useState } from "react";
import { Mail, ShieldAlert } from "lucide-react";
import { api } from "./lib/api.js";
import { localTime } from "./lib/limits.js";

// Settings > Change email. Both the old and the new address have to confirm by link.
export default function ChangeEmail() {
  const [pending, setPending] = useState(null), [email, setEmail] = useState(""), [password, setPassword] = useState(""), [code, setCode] = useState("");
  const [needCode, setNeedCode] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState("");
  useEffect(() => {
    api.emailChange().then(d => setPending(d.pending)).catch(e => setError(e.message));
    api.mfaStatus().then(s => setNeedCode(s.enabled)).catch(e => setError(e.message));
  }, []);
  const run = async work => { setBusy(true); setError(""); try { setPending((await work()).pending); setPassword(""); setCode(""); } catch (e) { setError(e.message); } finally { setBusy(false); } };
  const submit = e => { e.preventDefault(); run(() => api.askEmailChange({ new_email: email.trim(), password, code: code.trim() })); };
  const side = done => (done ? "confirmed" : "waiting");
  return <section className="panel sw-box" aria-label="Change email" data-testid="change-email">
    <h2><Mail size={15} /> Change email</h2>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    {pending && <div className="sw-limit" role="status" data-testid="email-pending"><span>Change to <b>{pending.new_email}</b>: current address {side(pending.old_confirmed)},
      new address {side(pending.new_confirmed)}. Open the links in both mailboxes before {localTime(pending.expires_at)}.</span>
      <button type="button" className="secondary-button" disabled={busy} onClick={() => run(api.cancelEmailChange)}>Cancel change</button></div>}
    <form className="sw-mfa" onSubmit={submit}>
      <p className="sw-note">We send a link to your current and your new address. Both have to confirm within 24 hours; then every device is signed out.</p>
      <label className="form-field"><span>New email address</span><input type="email" value={email} onChange={e => setEmail(e.target.value)} required autoComplete="off" /></label>
      <label className="form-field"><span>Your password</span><input type="password" value={password} onChange={e => setPassword(e.target.value)} required autoComplete="current-password" /></label>
      {needCode && <label className="form-field"><span>Authenticator or backup code</span><input value={code} onChange={e => setCode(e.target.value)} required autoComplete="one-time-code" maxLength={40} /></label>}
      <button className="primary-button" disabled={busy}>Send confirmation links</button>
    </form>
  </section>;
}
