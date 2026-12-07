# Cyberssn 1.0 (release candidate 1)

Cyberssn (cyberssn.com, by SNIT) was called SNwebshield until 7 December 2026.

**Tag `v1.0.0-rc1`, 7 December 2026.** Self-service website security scanner: it monitors, detects, validates and protects websites that their owners have proved they control.

**State:** runs on one Windows development computer. Automated tests passed (2501 backend with 1 skipped, 185 frontend, production build, fresh-clone install) and the owner's browser checks passed. It is **not yet public**.

## What 1.0 includes

- **Accounts:** sign-up with email confirmation, password reset, secure sessions, two-factor sign-in (required for staff), change email, download my data, delete my account (7-day grace).
- **Ownership first:** DNS record, file or page tag. Nothing is scanned without it; it is re-checked before every scan.
- **Scanning:** open ports and versions, TLS, technologies, DNS and email settings, exposed files, subdomains; vulnerabilities from NVD, OSV, end-of-life and Ubuntu data, WordPress (Wordfence) and pinned Nuclei templates. A check that cannot finish is never reported as clean.
- **Results:** grouped findings with fix advice, exploit-likelihood badges, accept risk, re-scan to confirm a fix, comparison, score and trend, PDF report (own branding on Business).
- **Monitoring:** scheduled scans, uptime, certificate expiry; alerts by email, in-app bell, Slack and generic webhooks.
- **Plans:** Free, Pro and Business limits. Razorpay payments are built but switched off.
- **Operations:** admin pages, audit logs, one-command update with checked backup and automatic roll-back.

**Not in 1.0:** team members with owner, member and viewer roles (v1.1); ZAP web-app checks (paused).

## Left before launch

| Area | To do | Who |
|---|---|---|
| **Server** | Choose hosting (the project rules exclude deploying the full stack to Azure). Set up with `ENVIRONMENT=production`, start on boot, monitoring, off-server backups kept 30 days. The Linux service file and the Linux firewall rule for Nuclei are untested. Decide whether SQLite is enough. | Owner decides, then build and test |
| **Domain** | Register and point the domain, HTTPS certificate; set `SITE_DOMAIN`, `FRONTEND_BASE_URL`, `PUBLIC_APP_URL`, `CORS_ORIGINS`, `SERVER_PUBLIC_IPS`; clear `MONITOR_DOMAIN_ALLOWLIST`; check the public scanner page. | Owner buys, then configure |
| **Email (SMTP)** | Pick a provider, set sender and SPF, DKIM and DMARC; test sign-up, reset, alerts and deletion emails to real inboxes. Today emails are only saved to a folder. | Owner provides account |
| **Razorpay live** | Test-mode card test first (checkout, change, cancel, failed payment, renewal approval above Rs 15,000); then company KYC, live keys, webhook, GST settings, then `BILLING_ENABLED=true`. | Owner and CA, then test |
| **Legal** | Lawyer review of Terms, Privacy and Acceptable Use; fill every placeholder (refund policy, grievance officer, registration, court city, effective date). CA to confirm invoice retention (8 years assumed), GST, and how late charges are recorded and refunded. | Owner, lawyer, CA |
| **Secrets and keys** | New production keys; keep copies of the two-factor and webhook keys apart from database backups (see the runbook). | Owner |
| **Final check** | Repeat the release checklist on the real server, test a backup restore, and have someone independent try to break the sign-in and the ownership rules. | Owner and a tester |

**Details:** `docs/RELEASE_CHECKLIST.md` (feature by feature), `docs/RUNBOOK.md` (operations), `docs/PAYMENTS.md`, `docs/DEMO_SCRIPT.md`.
