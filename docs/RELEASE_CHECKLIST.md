# Cyberssn 1.0 release checklist (release candidate 2)

How to use it: open the app at `http://127.0.0.1:5173/app/` (after `C:\SNWebShield-Run\scripts\update-run.ps1`), work down the list, and tick each line you checked. Use a customer account for customer features and `demo-admin@example.com` for admin features. Emails go to `%USERPROFILE%\SNWebShield-Private\outbox` until SMTP is set up.

Status: **done** (in 1.0), **paused** (built, switched off), **later** (not in 1.0).

Never test ZAP or active checks on snitsolutions.in or sncyberacademy.com. Scan only `scanme.nmap.org` or a website you own.

## Name: Cyberssn

| ✓ | Feature | How to test in the browser | Status |
|---|---|---|---|
| ☐ | Name everywhere | Landing page, sign-in, sidebar, tab titles, a report and its PDF, and a new email in the outbox all say Cyberssn. | done |
| ☐ | Old verification still works | A website verified before the rename stays verified and can be scanned. | done |
| ☐ | New verification | A newly added website asks for `cyberssn-verify`. | done |
| ☐ | Scanner page | `/scanner/` shows `Cyberssn-Scanner/... (+https://cyberssn.com/scanner)`. | done |

## Accounts and sign-in

| ✓ | Feature | How to test in the browser | Status |
|---|---|---|---|
| ☐ | Sign up and confirm email | Landing page > Sign up; open the link in the outbox email; sign in. | done |
| ☐ | Sign in, sign out, lockout | Wrong password 5 times: "Too many failed attempts" with the time; correct password later works. | done |
| ☐ | Forgot / reset password | Sign-in page > Forgot password; open the link; new password works, old one does not. | done |
| ☐ | Change password | Settings > Change password; other devices are signed out. | done |
| ☐ | Sessions | Settings > Active sessions lists this browser; sign out another one, then "Sign out everywhere". | done |
| ☐ | Two-factor sign-in | Settings > Two-factor: scan the QR code, save backup codes; sign in asks for a code; a backup code works once. Staff must set it up. | done |
| ☐ | Change email | Settings > Change email; both the old and new address confirm; you are signed out; sign in with the new one. | done |
| ☐ | Download my data | Settings > Download my data with password (and code); the ZIP has JSON files and no secrets. | done |
| ☐ | Delete my account | Settings > Delete my account; confirm by code or emailed link; signing in shows only "Keep my account" / "Sign out"; Keep restores it. | done |

## Websites and ownership

| ✓ | Feature | How to test in the browser | Status |
|---|---|---|---|
| ☐ | Add website | Websites > Add website; IP addresses and `localhost` are refused; the plan limit shows an Upgrade message. | done |
| ☐ | Verify ownership | DNS TXT, file or meta tag with copy buttons; "Verify now" shows found against expected. | done |
| ☐ | First scan starts by itself | After verification succeeds the first scan is queued without pressing anything. | done |
| ☐ | Manual verification (development only) | Admin, development build: needs owner, consent and a real reason; shows the 24-hour expiry; hidden in production. | done |
| ☐ | Remove website | Website page > Remove; type the domain; the slot is freed, history kept. | done |
| ☐ | Guided wizard | A new account sees "Guide me through it": add, prove, first scan, report. | done |

## Scans and results

| ✓ | Feature | How to test in the browser | Status |
|---|---|---|---|
| ☐ | Scan now and limits | Website > Scan now; scans left shown; at the limit a friendly message, never an error page. | done |
| ☐ | Detect | Detect tab: open ports, services and versions, TLS, technologies, DNS and email settings, exposed files, subdomains. | done |
| ☐ | What we checked | The box lists checked, could not check (with reason) and not applicable. | done |
| ☐ | Vulnerabilities | Vulnerabilities tab: grouped findings, Needs checking, Resolved or not applicable, KEV/EPSS badges, Fix first. | done |
| ☐ | WordPress | A WordPress site lists core, plugins and themes (needs `WORDFENCE_API_KEY`). | done |
| ☐ | Nuclei template checks | Technical details show the "extra template checks" step; runs only while its self-test passes. | done |
| ☐ | ZAP page-by-page checks | Not shown (`ZAP_ENABLED=false`). | **paused** |
| ☐ | Accept risk | On a finding: reason and 30/90/180/365 days; it leaves the score; "Stop accepting" brings it back. | done |
| ☐ | Re-scan to confirm fix | On a finding: "Re-scan to confirm fix"; result is fixed, still there or could not confirm. | done |
| ☐ | Changes since last scan | "N new, N fixed, N unchanged" on Vulnerabilities and Report. | done |
| ☐ | Score, trend, report | Score details; Monitor tab trend (scoring-model changes marked); Report > Download PDF. | done |
| ☐ | Report a wrong result | On a finding: Report a wrong result; it appears under Admin > Finding reports. | done |
| ☐ | Refused addresses | A domain pointing to a private address is refused with the address and a likely cause. | done |

## Monitoring and alerts

| ✓ | Feature | How to test in the browser | Status |
|---|---|---|---|
| ☐ | Scheduled scans | Website page shows the next automatic scan (weekly Free, daily Pro/Business). | done |
| ☐ | Uptime and certificate | Monitor tab: up/down, response time, certificate end date. | done |
| ☐ | Bell and email alerts | Settings > Alerts > "Send me a test alert": bell count goes up and an email is in the outbox. | done |
| ☐ | Webhooks (Slack, generic) | Settings > Webhooks (Business): add after re-confirming; Test; delivery log. | done |
| ☐ | Team members | Invite colleagues to one account with roles (owner, member, viewer). Not built. | **later (v1.1)** |
| ☐ | White-label report | Settings > Report branding (Business): name and logo appear on the report and PDF. | done |

## Plans and billing

| ✓ | Feature | How to test in the browser | Status |
|---|---|---|---|
| ☐ | Plan limits | Admin > Users: change a plan; limits change; websites above the limit become read-only, never deleted. | done |
| ☐ | Billing screens | Settings > Billing shows "Paid plans coming soon" while `BILLING_ENABLED=false`. | done |
| ☐ | Razorpay checkout, change and cancel with a real card | Test-mode card test postponed. | **later** |
| ☐ | Razorpay live mode | Needs live keys and the company's KYC. | **later** |

## Admin and operations

| ✓ | Feature | How to test in the browser | Status |
|---|---|---|---|
| ☐ | Admin > Users | Enable/disable, plan change; a deleted account cannot be changed. | done |
| ☐ | Admin > Workers | API, web app, scan worker, monitor, supervisor healthy. | done |
| ☐ | Admin > Scan health and data panels | Last 7 days of outcomes; exploit, Ubuntu and Wordfence data not stale. | done |
| ☐ | Landing page and legal drafts | `/`, `/terms/`, `/privacy/`, `/acceptable-use/` show "DRAFT – needs legal review". | done (text needs a lawyer) |
| ☐ | Light and dark, small screens | Switch theme; narrow the window to phone width: no sideways scrolling. | done |
| ☐ | Update and backups | `update-run.ps1` backs up, updates, checks health; refuses with under 2 GB free; keeps the newest 10 backups. | done |
| ☐ | Development unlimited scans | `DEV_UNLIMITED_SCANS=true` shows a yellow banner; ignored in production. | done (development only) |

## Before tagging v1.0.0-rc2

- [ ] `scripts\test-full.ps1` passes three times in a row and `scripts\fresh-clone-check.ps1` passes.
- [ ] `update-run.ps1` ran on the run folder (migration 0037) and the health check passed.
- [ ] The browser checks above pass.

## Left for launch (not in 1.0)

Server and hosting, domain and HTTPS, real email (SMTP), Razorpay live, legal review of Terms, Privacy and Acceptable Use (placeholders, refund policy, retention periods to confirm with the CA), team members (later, v1.1), ZAP (paused), Linux service file tested on a real server.
