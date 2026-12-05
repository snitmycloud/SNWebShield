import React, { useCallback, useEffect, useState } from "react";
import { LoaderCircle, ShieldAlert, Webhook } from "lucide-react";
import { api } from "./lib/api.js";
import { localTime } from "./lib/limits.js";
import { addressProblem, deliveryText } from "./lib/webhooks.js";

// Settings > Webhooks (Business plan). The address and the signing secret are never shown again after saving.
export default function Webhooks() {
  const [data, setData] = useState(null), [error, setError] = useState(""), [note, setNote] = useState(""), [busy, setBusy] = useState("");
  const [kind, setKind] = useState("slack"), [label, setLabel] = useState(""), [url, setUrl] = useState(""), [types, setTypes] = useState([]);
  const [secret, setSecret] = useState(""), [log, setLog] = useState(null);
  const [confirm, setConfirm] = useState(null), [proof, setProof] = useState("");
  const load = useCallback(() => api.webhooks().then(d => { setData(d); setTypes(t => (t.length ? t : d.types.map(x => x.type))); }).catch(e => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const run = async (name, work) => { setBusy(name); setError(""); setNote(""); try { await work(); } catch (e) { if (e.code === "reconfirm_required") setConfirm({ method: e.detail.method, name, work, message: e.message }); else setError(e.message); } finally { setBusy(""); } };
  const confirmAndRetry = e => {
    e.preventDefault();
    const { method, name, work } = confirm;
    run("confirm", async () => { await api.reconfirm(method === "code" ? { code: proof } : { password: proof }); setConfirm(null); setProof(""); run(name, work); });
  };
  const replaceSecret = id => { if (window.confirm("Make a new signing secret? The old one stops working at once.")) run("secret", async () => { const result = await api.newWebhookSecret(id); setData(result); setSecret(result.secret); }); };
  const submit = e => {
    e.preventDefault();
    const problem = addressProblem(kind, url);
    if (problem) { setError(problem); return; }
    run("add", async () => { const result = await api.addWebhook({ kind, label, url: url.trim(), alert_types: types }); setData(result); setSecret(result.secret || ""); setUrl(""); setLabel(""); setNote("Webhook added. Press Send test to check it."); });
  };
  const showLog = id => run("log", async () => setLog({ id, rows: (await api.webhookDeliveries(id)).deliveries }));
  const test = id => run(`test-${id}`, async () => { const result = await api.testWebhook(id); setNote(deliveryText(result)); await showLog(id); });
  const remove = id => { if (window.confirm("Remove this webhook and its delivery log?")) run("remove", async () => { setData(await api.removeWebhook(id)); setLog(null); setSecret(""); }); };
  const toggle = (list, type, on) => (on ? [...list, type] : list.filter(t => t !== type));
  return <section className="panel sw-box" id="webhooks" aria-label="Webhooks" data-testid="webhooks">
    <h2><Webhook size={15} /> Webhooks</h2>
    {error && <div className="form-error" role="alert"><ShieldAlert size={15} />{error}</div>}
    {note && <p className="sw-done" role="status">{note}</p>}
    {!data ? !error && <div className="loading-rows"><div /></div> : <>
      <p className="sw-note">Send alerts to Slack or to your own system. Each webhook has its own choice of alerts; the email switches do not affect it.</p>
      {!data.included && <p className="sw-note" data-testid="webhooks-plan">Webhooks are part of the Business plan.</p>}
      {data.included && !data.available && <p className="sw-note">Not available on this server yet: the administrator has to create the webhook encryption key.</p>}
      {secret && <div className="sw-limit" role="status" data-testid="webhook-secret"><span><b>Signing secret, shown only now:</b> <code>{secret}</code><br />
        Check each request: <code>X-SNWS-Signature</code> is <code>sha256=</code> HMAC-SHA256 of <code>X-SNWS-Timestamp</code>, a dot, and the body. Refuse old timestamps.</span>
        <button type="button" className="secondary-button" onClick={() => setSecret("")}>I have saved it</button></div>}
      {confirm && <form className="sw-mfa" onSubmit={confirmAndRetry} aria-label="Confirm it is you" data-testid="reconfirm">
        <p className="sw-note">{confirm.message} It counts for 10 minutes.</p>
        <label className="form-field"><span>{confirm.method === "code" ? "Authenticator or backup code" : "Password"}</span>
          <input type={confirm.method === "code" ? "text" : "password"} value={proof} onChange={e => setProof(e.target.value)} required autoFocus
            maxLength={confirm.method === "code" ? 40 : 128} autoComplete={confirm.method === "code" ? "one-time-code" : "current-password"} /></label>
        <div className="sw-confirm"><button className="primary-button" disabled={busy === "confirm"}>Confirm</button>
          <button type="button" className="secondary-button" onClick={() => { setConfirm(null); setProof(""); }}>Cancel</button></div>
      </form>}
      <ul className="sw-sessions">{data.webhooks.map(h => <li key={h.id}>
        <div><b>{h.label}</b> <small>{h.kind === "slack" ? "Slack" : "Generic, signed"} · {h.host}</small>
          <details><summary>Alerts sent here ({h.alert_types.length})</summary>
            {data.types.map(t => <label key={t.type}><input type="checkbox" checked={h.alert_types.includes(t.type)} disabled={Boolean(busy) || !data.included}
              onChange={e => run("types", async () => setData(await api.setWebhookTypes(h.id, toggle(h.alert_types, t.type, e.target.checked))))} /> {t.label}</label>)}</details></div>
        <div className="sw-confirm">
          <button type="button" className="secondary-button" disabled={Boolean(busy) || !data.included || !data.available} onClick={() => test(h.id)}>{busy === `test-${h.id}` && <LoaderCircle className="spin" size={14} />}Send test</button>
          <button type="button" className="secondary-button" onClick={() => showLog(h.id)}>Log</button>
          {h.kind === "generic" && <button type="button" className="secondary-button" disabled={Boolean(busy) || !data.included || !data.available} onClick={() => replaceSecret(h.id)}>New secret</button>}
          <button type="button" className="secondary-button" onClick={() => remove(h.id)}>Remove</button></div>
        {log?.id === h.id && <ul className="sw-log">{log.rows.length === 0 ? <li>Nothing sent yet.</li> : log.rows.map(r => <li key={r.id}><span>{localTime(r.at)}</span> <b>{r.title}</b> <span>{deliveryText(r)}</span></li>)}</ul>}
      </li>)}</ul>
      {data.included && data.available && data.webhooks.length < data.max && <form className="sw-mfa" onSubmit={submit} aria-label="Add webhook">
        <label className="form-field"><span>Type</span><select value={kind} onChange={e => setKind(e.target.value)}><option value="slack">Slack</option><option value="generic">Generic (signed)</option></select></label>
        <label className="form-field"><span>Name</span><input value={label} onChange={e => setLabel(e.target.value)} maxLength={60} placeholder="Ops channel" /></label>
        <label className="form-field"><span>Address</span><input value={url} onChange={e => setUrl(e.target.value)} maxLength={500} required autoComplete="off"
          placeholder={kind === "slack" ? "https://hooks.slack.com/services/…" : "https://example.com/hooks/security"} /></label>
        <fieldset><legend>Alerts to send</legend>{data.types.map(t => <label key={t.type}><input type="checkbox" checked={types.includes(t.type)} onChange={e => setTypes(list => toggle(list, t.type, e.target.checked))} /> {t.label}</label>)}</fieldset>
        <button className="primary-button" disabled={busy === "add" || types.length === 0}>Add webhook</button>
      </form>}
    </>}
  </section>;
}
