import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { api } from "../src/lib/api.js";
import { CSRF, signIn } from "./session-helper.js";

let events, calls;

function response(payload, status = 200) {
  return { ok: status < 400, status, text: async () => JSON.stringify(payload) };
}

beforeEach(() => {
  events = []; calls = [];
  globalThis.window = { dispatchEvent: event => events.push(event.type) };
  globalThis.fetch = async (url, options) => { calls.push([url, options]); return response({ id: 1 }); };
});

afterEach(() => api.logout());

test("nothing about the session is put in browser storage", async () => {
  const written = [];
  globalThis.sessionStorage = globalThis.localStorage = { setItem: k => written.push(k), getItem: () => null, removeItem: () => {} };
  await signIn();
  await api.addWebsite("www.example.com");
  assert.deepEqual(written, []);
  delete globalThis.sessionStorage; delete globalThis.localStorage;
});

test("signed out: a protected request is not sent and App is told", async () => {
  await assert.rejects(api.getCurrentAdmin(), /expired/);
  assert.ok(events.includes("snwebshield:session-expired"));
  assert.equal(calls.length, 0);
});

test("every request sends the cookie; changes carry the CSRF value, reads do not", async () => {
  await signIn();
  await api.getCurrentAdmin();
  await api.addWebsite("www.example.com");
  assert.ok(calls.every(([, options]) => options.credentials === "include" && options.headers.Authorization === undefined));
  assert.equal(calls[0][1].headers["X-CSRF-Token"], undefined);
  assert.equal(calls[1][1].headers["X-CSRF-Token"], CSRF);
});

test("protected 401 forgets the session and notifies App", async () => {
  await signIn();
  globalThis.fetch = async () => response({ detail: "Credentials expired" }, 401);
  await assert.rejects(api.getCurrentAdmin(), /Credentials expired/);
  assert.equal(api.hasSession(), false);
  assert.ok(events.includes("snwebshield:session-expired"));
});

test("the page ends its session after the idle limit without an API request", async () => {
  await signIn({ idle_minutes: 0.0005 });      // 30 ms
  await new Promise(resolve => setTimeout(resolve, 80));
  assert.equal(api.hasSession(), false);
  assert.ok(events.includes("snwebshield:session-expired"));
});

test("the page ends its session at the 12-hour limit too", async () => {
  await signIn({ expires_at: new Date(Date.now() + 30).toISOString() });
  await new Promise(resolve => setTimeout(resolve, 80));
  assert.equal(api.hasSession(), false);
});

test("requests long after the last click or key press are marked as background refreshes", async () => {
  await signIn();
  await api.getCurrentAdmin();
  assert.equal(calls[0][1].headers["X-SNWS-Background"], undefined);
  const realNow = Date.now;
  Date.now = () => realNow() + 2 * 60000;
  try { await api.getCurrentAdmin(); } finally { Date.now = realNow; }
  assert.equal(calls[1][1].headers["X-SNWS-Background"], "1");
});

test("opening the app asks the server whether this browser is signed in", async () => {
  globalThis.fetch = async (url, options) => { calls.push([url, options]);
    return response({ csrf_token: CSRF, idle_minutes: 30, expires_at: new Date(Date.now() + 60000).toISOString(), admin: { id: 7 } }); };
  assert.deepEqual(await api.restoreSession(), { id: 7 });
  assert.match(calls[0][0], /\/auth\/session$/);
  assert.equal(calls[0][1].credentials, "include");
  assert.equal(api.hasSession(), true);
  globalThis.fetch = async () => response({ detail: "not signed in" }, 401);
  api.logout();
  assert.equal(await api.restoreSession(), null);
  assert.equal(events.length, 0);
});

test("failed login does not signal expiry or start a session", async () => {
  globalThis.fetch = async () => response({ detail: "Incorrect email or password" }, 401);
  await assert.rejects(api.login({}), /Incorrect email or password/);
  assert.equal(events.length, 0);
  assert.equal(api.hasSession(), false);
});

test("public health check works without a session", async () => {
  await api.health();
  assert.equal(calls[0][1].headers["X-CSRF-Token"], undefined);
});

test("late successful responses cannot restore data after logout", async () => {
  await signIn();
  let finish;
  globalThis.fetch = () => new Promise(resolve => { finish = resolve; });
  const pending = api.getCurrentAdmin();
  api.logout();
  finish(response({ id: 1 }));
  await assert.rejects(pending, /session has changed/);
});

test("network errors keep a still-valid session", async () => {
  await signIn();
  globalThis.fetch = async () => { throw new TypeError("Synthetic connection failure"); };
  await assert.rejects(api.getCurrentAdmin(), /Cannot reach/);
  assert.equal(api.hasSession(), true);
  assert.equal(events.length, 0);
});

test("signOut forgets the session first, then asks the server to end it", async () => {
  await signIn();
  globalThis.fetch = async (url, options) => { calls.push([url, options]); assert.equal(api.hasSession(), false); return { ok: true, status: 204, text: async () => "" }; };
  await api.signOut();
  assert.equal(calls.length, 1);
  assert.match(calls[0][0], /\/auth\/logout$/);
  assert.equal(calls[0][1].method, "POST");
  assert.equal(calls[0][1].credentials, "include");
  assert.equal(calls[0][1].headers["X-CSRF-Token"], CSRF);
  await api.signOut();  // nothing to end, no request
  assert.equal(calls.length, 1);
});

test("signOut still signs the person out when the server cannot be reached", async () => {
  await signIn();
  globalThis.fetch = async () => { throw new TypeError("Synthetic connection failure"); };
  await api.signOut();
  assert.equal(api.hasSession(), false);
  assert.equal(events.length, 0);
});

test("throttled logins show the server message and when to retry, without a session", async () => {
  globalThis.fetch = async () => ({ ok: false, status: 429, headers: { get: name => (name === "Retry-After" ? "600" : null) },
    text: async () => JSON.stringify({ detail: "Too many failed attempts. Try again in 10 minutes, or reset your password." }) });
  await assert.rejects(api.login({ email: "a@example.com", password: "x" }), error => error.message === "Too many failed attempts. Try again in 10 minutes, or reset your password.");
  assert.equal(api.hasSession(), false);
  assert.equal(events.length, 0);
});
