import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Copy, LoaderCircle, ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "./lib/api.js";
import { codeLooksRight, mfaSummary, qrDataUrl } from "./lib/account.js";

function Problem({ text }) {
  return text ? <div className="form-error" role="alert"><ShieldAlert size={15} />{text}</div> : null;
}

// Shown once, right after they are made.
export function BackupCodes({ codes, onDone }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => { try { await navigator.clipboard.writeText(codes.join("\n")); setCopied(true); } catch { /* clipboard unavailable */ } };
  return <div data-testid="backup-codes">
    <p><b>Save these backup codes now.</b> They are shown only once. Each works once, if you lose your phone.</p>
    <ul className="sw-codes">{codes.map(c => <li key={c}><code>{c}</code></li>)}</ul>
    <div className="sw-confirm"><button type="button" className="secondary-button" onClick={copy}><Copy size={14} />{copied ? "Copied" : "Copy all"}</button>
      <button type="button" className="primary-button" onClick={onDone} data-testid="codes-saved"><CheckCircle2 size={14} />I have saved them</button></div>
  </div>;
}

// Password (and, when replacing a working setup, a code) -> QR code -> confirm with a code -> backup codes.
export function MfaSetup({ replacing = false, onDone, onCancel }) {
  const [password, setPassword] = useState(""), [current, setCurrent] = useState(""), [code, setCode] = useState("");
  const [shown, setShown] = useState(null), [codes, setCodes] = useState(null), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const run = async work => { setBusy(true); setError(""); try { await work(); } catch (e) { setError(e.message); } finally { setBusy(false); } };
  const begin = e => { e.preventDefault(); run(async () => { setShown(await api.mfaSetup(password, current)); setPassword(""); setCurrent(""); }); };
  const confirm = e => { e.preventDefault(); run(async () => { const result = await api.mfaEnable(code); setCodes(result.backup_codes); setShown(null); }); };
  if (codes) return <BackupCodes codes={codes} onDone={onDone} />;
  if (shown) return <form onSubmit={confirm} className="sw-mfa" aria-label="Confirm two-factor setup">
    <p>Scan this with your authenticator app (Google Authenticator, Microsoft Authenticator, Aegis and others work).</p>
    <img className="sw-qr" src={qrDataUrl(shown.qr_svg)} alt="QR code for your authenticator app" data-testid="mfa-qr" />
    <p className="sw-note">Cannot scan? Type this key into the app: <code data-testid="mfa-secret">{shown.secret}</code></p>
    <label className="form-field"><span>6-digit code from the app</span><input value={code} onChange={e => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={8} required data-testid="mfa-confirm-code" /></label>
    <button className="primary-button" disabled={busy || !codeLooksRight(code)}>{busy && <LoaderCircle className="spin" size={14} />}Turn on</button>
    <Problem text={error} />
  </form>;
  return <form onSubmit={begin} className="sw-mfa" aria-label="Start two-factor setup">
    <label className="form-field"><span>Your password</span><input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required /></label>
    {replacing && <label className="form-field"><span>Code from your current app, or a backup code</span><input value={current} onChange={e => setCurrent(e.target.value)} autoComplete="one-time-code" maxLength={40} required /></label>}
    <div className="sw-confirm"><button className="primary-button" disabled={busy}>{busy && <LoaderCircle className="spin" size={14} />}Show the QR code</button>
      {onCancel && <button type="button" className="secondary-button" onClick={onCancel}>Cancel</button>}</div>
    <Problem text={error} />
  </form>;
}

// Turning it off, or making new backup codes: password and a code.
function Confirmed({ label, action, onDone, onCancel }) {
  const [password, setPassword] = useState(""), [code, setCode] = useState(""), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const submit = async e => { e.preventDefault(); setBusy(true); setError("");
    try { await onDone(await action(password, code)); } catch (err) { setError(err.message); } finally { setBusy(false); } };
  return <form onSubmit={submit} className="sw-mfa" aria-label={label}>
    <label className="form-field"><span>Your password</span><input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required /></label>
    <label className="form-field"><span>Code from your app, or a backup code</span><input value={code} onChange={e => setCode(e.target.value)} autoComplete="one-time-code" maxLength={40} required /></label>
    <div className="sw-confirm"><button className="primary-button" disabled={busy || !codeLooksRight(code)}>{busy && <LoaderCircle className="spin" size={14} />}{label}</button>
      <button type="button" className="secondary-button" onClick={onCancel}>Cancel</button></div>
    <Problem text={error} />
  </form>;
}

// Settings > Two-factor sign-in.
export default function TwoFactorSettings({ onChanged }) {
  const [status, setStatus] = useState(null), [mode, setMode] = useState(""), [codes, setCodes] = useState(null), [error, setError] = useState("");
  const load = useCallback(() => api.mfaStatus().then(s => { setStatus(s); setError(""); }).catch(e => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const finished = async () => { setMode(""); setCodes(null); await load(); onChanged?.(); };
  return <section className="panel sw-box" id="two-factor" aria-label="Two-factor sign-in" data-testid="two-factor">
    <h2><ShieldCheck size={15} /> {status && !status.enabled && !status.required ? "Protect your account" : "Two-factor sign-in"}</h2>
    <Problem text={error} />
    {status && <p className="sw-note" data-testid="mfa-summary">{mfaSummary(status)}</p>}
    {status && !status.available && <p className="sw-note">Not available on this server yet: the administrator has to create the encryption key first.</p>}
    {codes ? <BackupCodes codes={codes} onDone={finished} />
      : mode === "setup" ? <MfaSetup replacing={status.enabled} onDone={finished} onCancel={() => setMode("")} />
      : mode === "codes" ? <Confirmed label="Make new codes" action={api.mfaNewCodes} onDone={r => { setCodes(r.backup_codes); setMode(""); }} onCancel={() => setMode("")} />
      : mode === "off" ? <Confirmed label="Turn off" action={api.mfaDisable} onDone={finished} onCancel={() => setMode("")} />
      : status && <div className="sw-confirm">
        {!status.enabled && <button type="button" className="primary-button" disabled={!status.available} onClick={() => setMode("setup")} data-testid="mfa-start">Set up</button>}
        {status.enabled && <><button type="button" className="secondary-button" onClick={() => setMode("setup")}>Move to a new phone</button>
          <button type="button" className="secondary-button" onClick={() => setMode("codes")}>New backup codes</button>
          {!status.required && <button type="button" className="secondary-button" onClick={() => setMode("off")} data-testid="mfa-off">Turn off</button>}</>}
      </div>}
  </section>;
}

// Staff who have not set it up yet see only this (and Sign out) until they do.
export function RequiredSetup({ account, onDone, onSignOut }) {
  return <main className="sw-required" data-testid="mfa-required">
    <section className="panel sw-box">
      <h2><ShieldCheck size={16} /> Set up two-factor sign-in</h2>
      <p className="sw-note">Your role ({account.role.replace("_", " ")}) requires it. You can continue as soon as it is on.</p>
      <MfaSetup onDone={onDone} />
      <button type="button" className="secondary-button" onClick={onSignOut}>Sign out</button>
    </section>
  </main>;
}
