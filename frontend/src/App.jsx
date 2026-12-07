import React, { useEffect, useState } from "react";
import { LoaderCircle, ShieldCheck } from "lucide-react";
import LoginPage from "./LoginPage.jsx";
import DeletionPending from "./DeletionPending.jsx";
import { RequiredSetup } from "./TwoFactor.jsx";
import { ShieldMark } from "./Logo.jsx";
import Console from "./Console.jsx";
import { api } from "./lib/api.js";
import { authRoute } from "./lib/account.js";

function App() {
  const [account, setAccount] = useState(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const [authNotice, setAuthNotice] = useState("");
  // Links from emails: /verify-email, /reset-password, /confirm-email-change and /confirm-delete-account, each with ?token=...
  const [link, setLink] = useState(() => authRoute(window.location.pathname, window.location.search));

  const leaveLink = () => {
    if (link.mode) {
      window.history.replaceState(null, "", "/app/");  // the one-time token leaves the address bar
      setLink({ mode: null, token: "" });
    }
  };

  // Restore an existing session when the application opens: the browser sends its sign-in cookie by itself.
  useEffect(() => {
    let active = true;
    async function restoreSession() {
      if (link.mode) { setCheckingSession(false); return; }
      try {
        const profile = await api.restoreSession();
        if (active) setAccount(profile);
      } catch {
        if (active) {
          setAccount(null);
          setAuthNotice("We could not check your session. Make sure the server is running, then sign in again.");
        }
      } finally {
        if (active) setCheckingSession(false);
      }
    }
    restoreSession();
    return () => { active = false; };
  }, []);

  // Return to sign-in if an authenticated API request receives HTTP 401.
  useEffect(() => {
    const expired = () => { setAccount(null); setAuthNotice("Your session has expired. Please sign in again."); };
    window.addEventListener("snwebshield:session-expired", expired);
    return () => window.removeEventListener("snwebshield:session-expired", expired);
  }, []);

  // Re-check expiry after a background tab resumes as well as on the timer.
  useEffect(() => {
    const checkExpiry = () => { if (account && !api.hasSession()) setAccount(null); };
    window.addEventListener("focus", checkExpiry);
    document.addEventListener("visibilitychange", checkExpiry);
    return () => { window.removeEventListener("focus", checkExpiry); document.removeEventListener("visibilitychange", checkExpiry); };
  }, [account]);

  const enter = async result => {
    const profile = result.admin || await api.getCurrentAdmin();
    setAccount(result.mfa_setup_required ? { ...profile, mfa_setup_required: true } : profile);
    setAuthNotice("");
    leaveLink();
  };

  const handleLogin = async credentials => {
    const result = await api.login(credentials);
    if (result.mfa_required) return result;      // the sign-in page now asks for the code
    await enter(result);
    return null;
  };

  const handleCode = async (challenge, code) => enter(await api.loginCode(challenge, code));

  const handleLogout = () => { api.signOut(); setAccount(null); setAuthNotice(""); };

  if (checkingSession) {
    return <div className="auth-loading"><div className="auth-loading-mark"><ShieldMark size={36} /></div>
      <LoaderCircle className="spin" size={20} /><p>Checking your session…</p></div>;
  }
  if (!account) {
    return <LoginPage onLogin={handleLogin} onCode={handleCode} notice={authNotice}
      initialMode={link.mode || (window.location.hash === "#/signup" ? "signup" : "login")} token={link.token} onLeaveLink={leaveLink} />;
  }
  if (account.delete_after) {
    return <DeletionPending account={account} onSignOut={handleLogout} onKept={() => setAccount(a => ({ ...a, delete_after: null }))} />;
  }
  if (account.mfa_setup_required) {
    return <RequiredSetup account={account} onSignOut={handleLogout} onDone={() => setAccount(a => ({ ...a, mfa_setup_required: false }))} />;
  }
  return <Console account={account} onLogout={handleLogout} />;
}

export default App;
