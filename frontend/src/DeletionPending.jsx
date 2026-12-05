import React, { useState } from "react";
import { api } from "./lib/api.js";
import { dayText } from "./DeleteAccount.jsx";

// All that a signed-in account waiting to be deleted can do: keep it, or sign out.
export default function DeletionPending({ account, onKept, onSignOut }) {
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  const keep = async () => {
    setBusy(true); setError("");
    try { await api.cancelDeletion(); onKept(); } catch (err) { setError(err.message); setBusy(false); }
  };
  return <main className="auth-loading" data-testid="deletion-pending">
    <h1>Your account will be deleted</h1>
    <p>{account.email} and its data will be deleted on <b>{dayText(account.delete_after)}</b>. Scans, monitoring and alerts have stopped.</p>
    {error && <div className="form-error" role="alert">{error}</div>}
    <div className="sw-confirm">
      <button className="primary-button" onClick={keep} disabled={busy}>Keep my account</button>
      <button className="secondary-button" onClick={onSignOut}>Sign out</button>
    </div>
  </main>;
}
