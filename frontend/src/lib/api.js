import { limitText } from "./limits.js";
import { BRAND_NAME } from "./brand.js";
// The API normally runs on port 8000 of the same computer. If the page was opened as "localhost" but the API is configured as
// "127.0.0.1" (or the other way round), use the page's name: the browser keeps the sign-in cookie per name, so they must match.
function apiBase() {
  const configured = (import.meta.env?.VITE_API_BASE_URL || "http://127.0.0.1:8000/api/v1").replace(/\/$/, "");
  try {
    const page = typeof window !== "undefined" && window.location ? window.location.hostname : "";
    const url = new URL(configured);
    const loopback = ["localhost", "127.0.0.1"];
    if (loopback.includes(page) && loopback.includes(url.hostname) && page !== url.hostname) {
      url.hostname = page;
      return url.toString().replace(/\/$/, "");
    }
  } catch {
    // keep the configured address
  }
  return configured;
}
const API_BASE_URL = apiBase();

// Signing in: the session lives ONLY in an HttpOnly cookie that this code cannot read. The page keeps, in memory and nowhere else,
// the CSRF value the server gave with the sign-in (sent with every change) and the session's limits. Nothing goes to browser storage.
let csrfToken = null;
let idleMinutes = 30;
let expiresAt = 0;
let lastActivity = Date.now();
let generation = 0;          // changes at every sign-in and sign-out: a late answer from before is never used
let idleTimer, maxTimer;
const ACTIVE_WINDOW_MS = 60000;   // a request within a minute of a click or key press is the person; anything else is a background refresh

function expireSession() {
  clearSession();
  if (typeof window !== "undefined" && window.dispatchEvent) {
    window.dispatchEvent(new Event("snwebshield:session-expired"));
  }
}

function clearSession() {
  clearTimeout(idleTimer);
  clearTimeout(maxTimer);
  csrfToken = null;
  expiresAt = 0;
  generation += 1;
}

function remember(data) {
  if (!data?.csrf_token) throw new Error("The sign-in answer was not complete. Please try again.");
  csrfToken = data.csrf_token;
  idleMinutes = Number(data.idle_minutes) || 30;
  expiresAt = Date.parse(data.expires_at) || Date.now() + 12 * 3600 * 1000;
  generation += 1;
  lastActivity = Date.now();
  startSessionTimer();
}

function startSessionTimer() {
  clearTimeout(idleTimer);
  clearTimeout(maxTimer);
  if (!csrfToken) return;
  idleTimer = setTimeout(expireSession, Math.max(0, lastActivity + idleMinutes * 60000 - Date.now()));
  maxTimer = setTimeout(expireSession, Math.max(0, expiresAt - Date.now()));
}

// The person used the page (click, key press, scroll): the 30-minute idle limit starts again.
function noteActivity() {
  lastActivity = Date.now();
  if (csrfToken) startSessionTimer();
}
if (typeof window !== "undefined" && window.addEventListener) {
  for (const name of ["click", "keydown", "scroll", "touchstart"]) window.addEventListener(name, noteActivity, { passive: true });
}

// Turn an API error body into an Error with a plain message. Structured details such as
// {code: "plan_limit", message, ...} keep their fields on `error.code` / `error.detail`.
export function apiError(status, detail, retryAfter) {
  let message = Array.isArray(detail)
    ? detail.map((item) => item.msg || JSON.stringify(item)).join("; ")
    : typeof detail === "string"
      ? detail
      : detail && typeof detail.message === "string"
        ? detail.message
        : `Request failed with HTTP ${status}`;
  if (detail?.used) message = limitText(detail);      // a limit: the same sentence everywhere, in local time
  const wait = Number(retryAfter);
  if (status === 429 && !detail?.used && Number.isFinite(wait) && wait > 0 && !/try again in \d+ minute/i.test(message)) {
    message += ` (retry in about ${Math.ceil(wait / 60)} min)`;
  }
  const error = new Error(message);
  error.status = status;
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    error.code = detail.code;
    error.detail = detail;
  }
  return error;
}

async function request(path, options = {}) {
  const { auth = true, binary = false, ...fetchOptions } = options;
  if (auth && !csrfToken) {
    expireSession();
    throw new Error("Your session has expired. Please sign in again.");
  }
  const started = generation;
  const method = (fetchOptions.method || "GET").toUpperCase();
  const background = Date.now() - lastActivity > ACTIVE_WINDOW_MS;

  const headers = {
    Accept: "application/json",
    ...(fetchOptions.body ? { "Content-Type": "application/json" } : {}),
    ...(csrfToken && method !== "GET" ? { "X-CSRF-Token": csrfToken } : {}),
    ...(auth && background ? { "X-SNWS-Background": "1" } : {}),
    ...fetchOptions.headers,
  };

  let response;

  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...fetchOptions,
      headers,
      credentials: "include",
    });
  } catch {
    throw new Error(
      `Cannot reach the ${BRAND_NAME} API at ${API_BASE_URL}. Check that the FastAPI server is running.`
    );
  }

  const raw = binary && response.ok ? "" : await response.text();
  let payload = null;

  if (raw) {
    try {
      payload = JSON.parse(raw);
    } catch {
      payload = { detail: raw };
    }
  }

  if (!response.ok) {
    if (response.status === 401 && auth && started === generation) {
      expireSession();
    }

    throw apiError(response.status, payload?.detail, response.headers?.get?.("Retry-After"));
  }

  if (auth && started !== generation) {
    throw new Error("Your session has changed. Please sign in again.");
  }
  return binary ? response.blob() : payload;
}

// The logo is not part of the JSON: it is fetched with the session, as an image, and held in memory as a data address for the page.
async function withLogo(view) {
  if (!view.branding?.has_logo) return view;
  const blob = await request("/branding/logo", { binary: true });
  if (!["image/png", "image/jpeg"].includes(blob.type)) throw new Error("The saved logo could not be read.");
  const logo = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error("The saved logo could not be read."));
    reader.readAsDataURL(blob);
  });
  return { ...view, branding: { ...view.branding, logo } };
}

const jsonPost = (path, data) =>
  request(path, {
    method: "POST",
    body: JSON.stringify(data),
  });

export const api = {
  // Authentication
  login: async (credentials) => {
    const result = await request("/auth/login", {
      method: "POST",
      body: JSON.stringify(credentials),
      auth: false,
    });

    if (!result?.mfa_required) remember(result);      // with two-factor sign-in the password alone gives no session
    return result;
  },
  loginCode: async (challenge, code) => {
    const result = await request("/auth/login/mfa", { method: "POST", body: JSON.stringify({ challenge, code }), auth: false });
    remember(result);
    return result;
  },
  mfaStatus: () => request("/auth/mfa"),
  mfaSetup: (password, code = "") => jsonPost("/auth/mfa/setup", { password, code }),
  mfaEnable: (code) => jsonPost("/auth/mfa/enable", { code }),
  mfaDisable: (password, code) => jsonPost("/auth/mfa/disable", { password, code }),
  mfaNewCodes: (password, code) => jsonPost("/auth/mfa/backup-codes", { password, code }),

  // When the app opens: is this browser still signed in (the cookie is sent automatically)? Returns the account, or null if not.
  restoreSession: async () => {
    try {
      const result = await request("/auth/session", { auth: false });
      remember(result);
      return result.mfa_setup_required ? { ...result.admin, mfa_setup_required: true } : result.admin;
    } catch (error) {
      if (error.status === 401) return null;
      throw error;
    }
  },

  getCurrentAdmin: () => request("/auth/me"),
  mySessions: () => request("/auth/sessions"),
  endSession: (id) => jsonPost(`/auth/sessions/${encodeURIComponent(id)}/end`, {}),
  endAllSessions: () => jsonPost("/auth/sessions/end-all", {}),
  myPlan: () => request("/auth/me/plan"),
  signUp: (data) => request("/auth/signup", { method: "POST", body: JSON.stringify(data), auth: false }),
  exportData: (password, code = "") => request("/auth/export-data", { method: "POST", body: JSON.stringify({ password, code }), binary: true }),
  deletion: () => request("/auth/deletion"),
  askDeletion: (password, code = "") => jsonPost("/auth/deletion", { password, code }),
  cancelDeletion: () => jsonPost("/auth/deletion/cancel", {}),
  confirmDeletion: (token) => request("/auth/deletion/confirm", { method: "POST", body: JSON.stringify({ token }), auth: false }),
  emailChange: () => request("/auth/email-change"),
  askEmailChange: (body) => jsonPost("/auth/email-change", body),
  cancelEmailChange: () => jsonPost("/auth/email-change/cancel", {}),
  confirmEmailChange: (token) => request("/auth/email-change/confirm", { method: "POST", body: JSON.stringify({ token }), auth: false }),
  stopEmailChange: (token) => request("/auth/email-change/stop", { method: "POST", body: JSON.stringify({ token }), auth: false }),
  verifyEmail: (token) => request("/auth/verify-email", { method: "POST", body: JSON.stringify({ token }), auth: false }),
  resendVerification: (email) => request("/auth/resend-verification", { method: "POST", body: JSON.stringify({ email }), auth: false }),
  forgotPassword: (email) => request("/auth/forgot-password", { method: "POST", body: JSON.stringify({ email }), auth: false }),
  resetPassword: (token, newPassword) => request("/auth/reset-password", {
    method: "POST", body: JSON.stringify({ token, new_password: newPassword }), auth: false,
  }),
  // A password change ends every session (on every device) and starts a new one here.
  changePassword: async (currentPassword, newPassword) => {
    const result = await jsonPost("/auth/change-password", { current_password: currentPassword, new_password: newPassword });
    remember(result);
    return result;
  },

  // Websites and ownership verification (self-service)
  myWebsites: () => request("/websites?limit=200"),
  website: (id) => request(`/websites/${encodeURIComponent(id)}`),
  addWebsite: (domain) => jsonPost("/websites", { domain }),
  verifyManually: (id, { ownerName, consent, reason }) => jsonPost(`/websites/${encodeURIComponent(id)}/verify-manual`, { owner_name: ownerName, consent_method: consent, reason }),
  websiteAudit: (id) => request(`/websites/${encodeURIComponent(id)}/audit`),
  verifyWebsite: (id, method) => jsonPost(`/websites/${encodeURIComponent(id)}/verify`, { method }),
  websiteScans: (id) => request(`/websites/${encodeURIComponent(id)}/scans?limit=10`),
  scanNow: (id, scanType = "standard") => jsonPost(`/websites/${encodeURIComponent(id)}/scan`, { scan_type: scanType }),
  scanDetail: (id, scanId) => request(`/websites/${encodeURIComponent(id)}/scans/${encodeURIComponent(scanId)}`),
  scanComparison: (id, scanId) => request(`/websites/${encodeURIComponent(id)}/scans/${encodeURIComponent(scanId)}/comparison`),
  acceptRisk: (id, fingerprint, reason, days) => jsonPost(`/websites/${encodeURIComponent(id)}/findings/${encodeURIComponent(fingerprint)}/accept`, { reason, days }),
  stopAcceptingRisk: (id, fingerprint) => jsonPost(`/websites/${encodeURIComponent(id)}/findings/${encodeURIComponent(fingerprint)}/unaccept`, {}),
  recheckFinding: (id, fingerprint) => jsonPost(`/websites/${encodeURIComponent(id)}/findings/${encodeURIComponent(fingerprint)}/recheck`, {}),
  websiteTrend: (id) => request(`/websites/${encodeURIComponent(id)}/trend`),
  alertPreferences: () => request("/alerts/preferences"),
  setAlertPreference: (type, enabled) => request(`/alerts/preferences/${encodeURIComponent(type)}`, { method: "PUT", body: JSON.stringify({ enabled }) }),
  sendTestAlert: () => jsonPost("/alerts/test", {}),
  reconfirm: ({ password = "", code = "" }) => jsonPost("/auth/reconfirm", { password, code }),
  branding: async () => withLogo(await request("/branding")),
  saveBranding: async (body) => withLogo(await request("/branding", { method: "PUT", body: JSON.stringify(body) })),
  removeBranding: async () => withLogo(await jsonPost("/branding/remove", {})),
  webhooks: () => request("/webhooks"),
  newWebhookSecret: (id) => jsonPost(`/webhooks/${Number(id)}/secret`, {}),
  addWebhook: (body) => jsonPost("/webhooks", body),
  setWebhookTypes: (id, types) => request(`/webhooks/${Number(id)}/types`, { method: "PUT", body: JSON.stringify({ alert_types: types }) }),
  removeWebhook: (id) => jsonPost(`/webhooks/${Number(id)}/remove`, {}),
  testWebhook: (id) => jsonPost(`/webhooks/${Number(id)}/test`, {}),
  webhookDeliveries: (id) => request(`/webhooks/${Number(id)}/deliveries`),
  notifications: () => request("/notifications"),
  readNotification: (id) => jsonPost(`/notifications/${Number(id)}/read`, {}),
  readAllNotifications: (upTo) => jsonPost("/notifications/read-all", { up_to: upTo }),
  adminWorkers: () => request("/admin/workers"),
  adminScanHealth: () => request("/admin/scan-health?days=7"),
  setHosting: (id, override) => request(`/websites/${id}/hosting`, { method: "POST", body: JSON.stringify({ override }) }),
  findingReports: id => request(`/websites/${encodeURIComponent(id)}/finding-reports`),
  reportFinding: (id, fingerprint, body) => jsonPost(`/websites/${encodeURIComponent(id)}/findings/${encodeURIComponent(fingerprint)}/report`, body),
  adminFindingReports: ({ status = "", check_id = "" } = {}) => request(`/admin/finding-reports?${new URLSearchParams({ ...(status ? { status } : {}), ...(check_id ? { check_id } : {}) })}`),
  adminReviewReport: (id, body) => jsonPost(`/admin/finding-reports/${encodeURIComponent(id)}/review`, body),
  adminReportsCsv: () => request("/admin/finding-reports/export", { binary: true }),
  adminIntel: () => request("/admin/intel"),
  adminDistroData: () => request("/admin/distro-data"),
  adminSiteCheck: () => request("/admin/site-check"),
  billing: () => request("/billing"),
  billingInvoices: () => request("/billing/invoices"),
  billingCheckout: (plan, interval) => jsonPost("/billing/checkout", { plan, interval }),
  billingRefresh: () => jsonPost("/billing/refresh", {}),
  billingCancel: () => jsonPost("/billing/cancel", {}),
  billingChange: (plan, interval) => jsonPost("/billing/change", { plan, interval }),
  billingActiveWebsites: ids => jsonPost("/billing/active-websites", { website_ids: ids }),
  adminSubscriptions: () => request("/admin/subscriptions"),
  adminRefundReviewed: paymentId => jsonPost(`/admin/billing/refund-reviews/${encodeURIComponent(paymentId)}/reviewed`, {}),
  adminRefreshSubscription: id => jsonPost(`/admin/subscriptions/${encodeURIComponent(id)}/refresh`, {}),
  removeWebsite: (id, confirmDomain) => jsonPost(`/websites/${encodeURIComponent(id)}/remove`, { confirm_domain: confirmDomain }),

  // Admin
  adminUsers: () => request("/admin/users?limit=500"),
  setUserPlan: (id, plan) => jsonPost(`/admin/users/${encodeURIComponent(id)}/plan`, { plan }),
  setUserActive: (id, active) => jsonPost(`/admin/users/${encodeURIComponent(id)}/${active ? "enable" : "disable"}`, {}),

  hasSession: () => Boolean(csrfToken),
  startSessionTimer,

  logout: () => clearSession(),

  // Sign out for real: forget the session in the page at once, then ask the server to end it and remove the cookie
  // (best effort; a failed request must never keep the person signed in here).
  signOut: async () => {
    const token = csrfToken;
    clearSession();
    if (!token) return;
    try {
      await fetch(`${API_BASE_URL}/auth/logout`, { method: "POST", credentials: "include", headers: { "X-CSRF-Token": token } });
    } catch {
      // The session still ends by itself (30 minutes idle, 12 hours at most).
    }
  },

  // Health
  health: () => request("/health", { auth: false }),
};

export { API_BASE_URL };
