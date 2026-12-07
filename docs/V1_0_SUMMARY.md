# Cyberssn 1.0 (release candidate 2)

**Tag `v1.0.0-rc2`, 7 December 2026.** Cyberssn (cyberssn.com, by SNIT) is a self-service website security scanner: it monitors, detects, validates and protects websites that their owners have proved they control. It was called SNwebshield until release candidate 1.

**State:** runs on one Windows development computer. Automated checks passed (2567 backend tests with 1 skipped, 197 frontend tests, production build, fresh-clone install). The owner's browser checks of the new name passed. **It is not yet public.**

## What 1.0 includes

- **Accounts:** sign-up with email confirmation, password reset, secure sessions, two-factor sign-in (required for staff), change email, download my data, delete my account (7-day grace).
- **Ownership first:** DNS record, file or page tag. Nothing is scanned without it; it is re-checked before every scan.
- **Scanning:** open ports and versions, TLS, technologies, DNS and email settings, exposed files, subdomains; vulnerabilities from NVD, OSV, end-of-life and Ubuntu data, WordPress (Wordfence) and pinned Nuclei templates. A check that cannot finish is never reported as clean.
- **Results:** grouped findings with fix advice, exploit-likelihood badges, accept risk, re-scan to confirm a fix, comparison, score and trend, PDF report (own branding on Business). A finding is called fixed only with proof that the website changed.
- **Monitoring:** scheduled scans, uptime, certificate expiry; alerts by email, in-app bell, Slack and generic webhooks.
- **Plans:** Free, Pro and Business limits. Razorpay payments are built but switched off.
- **Operations:** admin pages, audit logs, one-command update with checked backup and automatic roll-back.

## Paused or later

- **ZAP web-app checks: off in 1.0.** The passive baseline is built and was studied on a local test application (`docs/accuracy/ZAP_STUDY.md`); it found nothing our own checks had not. The live-website study was skipped.
- **Active ZAP checks (stages Z2 to Z4): planned for 1.1.**
- **Team members** (owner, member, viewer): 1.1.

## Left for launch

| Area | To do |
|---|---|
| **Hosting cyberssn.com** | Choose hosting (the project rules exclude deploying the full stack to Azure). Point the domain, add HTTPS, run with `ENVIRONMENT=production`, start on boot, monitoring, off-server backups kept 30 days. Set `FRONTEND_BASE_URL`, `PUBLIC_APP_URL`, `CORS_ORIGINS`, `SERVER_PUBLIC_IPS`; clear `MONITOR_DOMAIN_ALLOWLIST`. The Linux service file and Linux firewall rule are untested. Until then the `/scanner` address in our User-Agent does not open. |
| **Email** | SMTP provider; SPF, DKIM and DMARC records for cyberssn.com at Hostinger; test sign-up, reset, alert and deletion emails to real inboxes. Today emails are only saved to a folder. |
| **Contact address** | Create support@cyberssn.com and use it in place of the Gmail address on the public pages and legal drafts. |
| **Razorpay live** | Test-mode card test first (checkout, change, cancel, failed payment, renewal approval above Rs 15,000); then company KYC, live keys, webhook, GST settings, then `BILLING_ENABLED=true`. |
| **Legal review** | Terms, Privacy and Acceptable Use; fill every placeholder (refund policy, grievance officer, registration, court city, effective date). A CA to confirm invoice retention (8 years assumed), GST and how late charges are recorded and refunded. |
| **Keys and final check** | New production keys, kept apart from database backups. Repeat the release checklist on the real server, test a restore, and have someone independent try to break sign-in and the ownership rules. |

**Details:** `docs/RELEASE_CHECKLIST.md` (feature by feature), `docs/RUNBOOK.md` (operations), `docs/PAYMENTS.md`, `docs/INTERNAL_NAMES.md` (names still to rename).
