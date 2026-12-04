import { api } from "../src/lib/api.js";

export const CSRF = "synthetic-unit-test-csrf";

// Sign the in-memory session in, the way the real sign-in does (the cookie itself is the browser's business).
export async function signIn(extra = {}) {
  const saved = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: true, status: 200, text: async () => JSON.stringify({
    csrf_token: CSRF, idle_minutes: 30, expires_at: new Date(Date.now() + 3600000).toISOString(), admin: { id: 1 }, ...extra }) });
  await api.login({ email: "synthetic@example.com", password: "synthetic-password" });
  globalThis.fetch = saved;
}
