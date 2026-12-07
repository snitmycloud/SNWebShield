import React, { useCallback, useEffect, useState } from "react";
import { LoaderCircle, LogOut, MonitorSmartphone, ShieldAlert } from "lucide-react";
import { api } from "./lib/api.js";
import { sessionLine } from "./lib/account.js";
import { BRAND_NAME } from "./lib/brand.js";

// Settings > Active sessions: where this account is signed in, ending one device, or signing out everywhere (this device too).
export default function ActiveSessions({ onSignedOut }) {
  const [data, setData] = useState(null), [error, setError] = useState(""), [busy, setBusy] = useState(""), [confirming, setConfirming] = useState(false);
  const load = useCallback(() => api.mySessions().then(d => { setData(d); setError(""); }).catch(e => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const act = async (key, work) => {
    setBusy(key); setError("");
    try {
      const result = await work();
      if (result?.signed_out) { api.logout(); onSignedOut(); return; }
      await load();
    } catch (e) { setError(e.message); } finally { setBusy(""); }
  };
  return <section className="panel sw-box" aria-label="Active sessions" data-testid="active-sessions">
    <h2><MonitorSmartphone size={15} /> Active sessions</h2>
    <p className="sw-note">You are signed out after {data?.idle_minutes ?? 30} minutes without using {BRAND_NAME}, and after {data?.max_hours ?? 12} hours in any case.</p>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    {!data ? !error && <div className="loading-rows"><div /></div> : <ul className="sw-sessions">{data.sessions.map(s => { const line = sessionLine(s);
      return <li key={s.id} data-testid="session-row"><div><b>{line.title}</b><small>{line.detail}</small></div>
        <button type="button" className="secondary-button" disabled={Boolean(busy)} onClick={() => act(s.id, () => api.endSession(s.id))}>
          {busy === s.id ? <LoaderCircle className="spin" size={14} /> : <LogOut size={14} />}{s.current ? "Sign out here" : "Sign out"}</button></li>; })}</ul>}
    {!confirming ? <button type="button" className="secondary-button" data-testid="sign-out-everywhere" disabled={Boolean(busy)} onClick={() => setConfirming(true)}>
      <LogOut size={14} />Sign out everywhere</button>
      : <div className="sw-confirm" role="group" aria-label="Confirm sign out everywhere"><span>This signs you out on every device, this one too.</span>
        <button type="button" className="primary-button" data-testid="sign-out-everywhere-confirm" disabled={Boolean(busy)} onClick={() => act("all", api.endAllSessions)}>
          {busy === "all" && <LoaderCircle className="spin" size={14} />}Sign out everywhere</button>
        <button type="button" className="secondary-button" onClick={() => setConfirming(false)}>Cancel</button></div>}
  </section>;
}
