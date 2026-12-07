# SNwebshield 1.0 demo: technical audience (15-20 minutes)

For a demo to a security engineer. Background to hand over: `docs/METHODOLOGY.md` and `docs/ACCURACY_EVIDENCE.md`.

## 0. Before the demo

**The app already runs** from `C:\SNWebShield-Run` under the scheduled task "SNWebShield-Supervisor". Do **not** run `start-demo.ps1` as well.

The day before:
1. Update: `powershell -ExecutionPolicy Bypass -File C:\SNWebShield-Run\scripts\update-run.ps1` (never while a scan is running; it needs 2 GB free on C:). Do not update on the demo day.
   The demo account must hold only **scanme.nmap.org** with a finished scan. Remove any other website from it (website page > Remove) so no real customer site is shown.

On the day (15 minutes before):
2. Open http://127.0.0.1:5173/app/ and sign in as `demo-admin@example.com`. Password: `%USERPROFILE%\SNWebShield-Private\demo-accounts.json` (never show this file while sharing the screen). Staff accounts also ask for a code from the authenticator app: set that up for `demo-admin` the day before, and keep the phone with you.
3. **Websites > scanme.nmap.org > Scan now** (about 1 minute). Check it says completed, with a grade.
4. **Admin > Workers**: API, web app, scan worker, monitor and supervisor all healthy. Admin data panels: exploit data, Ubuntu data and Wordfence data not stale.
5. Download the PDF once and keep it open as a fallback. Close anything showing secrets, `.env` files or other customers' sites.

Show **scanme.nmap.org** (the Nmap project permits scanning it). Show another website only if its owner has agreed to have its findings seen by this person.

## 1. Flow

### Opening (1 min)
> "SNwebshield is an outside-in scanner for site owners. No login, no exploits. Two things I care about: it never scans what you have not proved you own, and it never reports 'clean' for something it did not check. Please try to break both."

### Ownership first (3 min)
**Click:** Websites > Add website > a domain you control (or `example.com`, and do not verify it) .
**Show:** DNS TXT / file / meta tag, with copy buttons. No scan button works.
**Say:** "Adding scans nothing. Verification is the only approval step. It is re-checked before each scan, and a scan in progress stops if it is lost."
**If asked about manual verification:** "Development builds only, admin only, 24 hours, needs owner name, consent method and reason, audit-logged. Production refuses it."
Afterwards **Remove** the website you added.

### A real scan (3 min)
**Click:** scanme.nmap.org > Scan now.
**Say while it runs:** "Resolve once, check the address is public, pin it. TCP connect scan of 1,011 ports, banners and TLS, then home page, exposed files, DNS, then matching."

### What was checked (2 min)
**Click:** the website page, **What we checked** box.
**Say:** "Three lists: checked, could not check with the reason, not applicable. Here the subdomain list may be missing because crt.sh did not answer, a port may have stayed silent, and template checks are not run on test targets." Read out whatever it actually shows.

### Findings (5 min)
**Click:** Vulnerabilities tab.
| Show | Say |
|---|---|
| The grouped OpenSSH finding | "One action, one finding. The CVEs are inside, each labelled: client tool, only if configured, or not classified." |
| Needs checking (about 80) | "We cannot see Apache's package revision, so we will not claim these. Here is the command to check on the server." |
| Resolved or not applicable | "Ubuntu backports and NVD conditions. Nothing disappears silently; each has its source." |
| Fix first, KEV / EPSS badges | "Order by known exploitation, not only CVSS." |
| Ubuntu 14.04 end of life, no HTTPS, folder listing | "Checked directly, not inferred from a CVE list." |

### Score and report (2 min)
**Click:** score details, then Report > Download PDF.
**Say** (use the numbers on screen; on 3 December it was 64 C): "3 High, 1 Medium, 3 Low costs 29.5 points, and three Highs cap the score at 64. Needs-checking items never count."

### Account and settings (2 min, optional)
**Click:** Settings.
**Show:** Two-factor sign-in, Active sessions, Alerts ("Send me a test alert" and the bell), Webhooks and Report branding (Business plan), Download my data, and the **Delete my account** screen (read it out; do not press it).
**Say:** "Sensitive changes ask for the password or a code again. Deleting an account waits 7 days, stops all scanning at once, and keeps only invoices and a limited audit record."

### Safety design and evidence (3 min)
**Say:** "Private and metadata addresses refused; DNS pinned; the one external binary is hash-pinned, has no shell, and can only talk through a proxy limited to this host and IP."
**Show:** `docs/ACCURACY_EVIDENCE.md`: "138 CVEs cross-checked against Ubuntu's tracker with no hard disagreement; 30 more could not be compared. And these are the mistakes we found in our own scanner." Include the false "fixed" bugs.
**Close:** "What would you test first? What would make you distrust a result?" Show **Report a wrong result** on a finding.

## 2. Likely questions

**How is this different from Nessus or OpenVAS?**
It does far less. No authenticated scanning, much smaller coverage. The difference is the audience: a site owner, ownership enforced, plain-language fixes and honest "could not check". Do not claim it replaces either.

**False-positive and false-negative rates?**
Not measured. We have the CVE audit on mainly one server. The benchmark tool exists, but there is no ground-truth data yet.

**Do you test for SQL injection, XSS, broken access control?**
No. Injection and intrusive templates are banned on purpose. It is not a penetration test.

**What if the banner lies or is hidden?**
Then version matching is wrong or empty. Configuration, port and exposed-file checks still work.

**Debian, RHEL, Windows?**
Backport data is Ubuntu only. Others stay Needs checking when the distribution is recognised.

**DNS rebinding?**
Resolved once, every answer must be public, connections use that IP. Nuclei goes through a proxy that never resolves names.

**Redirect to an internal address?**
Only same-site redirects are followed, a new host is resolved and policy-checked, and private addresses are refused.

**Can someone scan a site they do not own?**
They would have to publish our token in its DNS or on the site. In development builds an administrator can also verify by hand (see above). A person who already controls the DNS passes: that is the definition of ownership here.

**Is the audit log tamper-proof?**
No. It is database rows. Append-only or off-host logging is not built.

**Where does data go?**
Product names, versions and CVE ids to vulnerability sources; the domain name to crt.sh and DNS resolvers (with 1.1.1.1 / 9.9.9.9 as fallbacks). No findings are uploaded.

**Will it hurt my server?**
At most 300 connections per second in the port scan, read-only requests, backs off on 429/403. Any scan adds load; a fragile service could still notice.

**Is it production-ready?**
No. It runs on one Windows machine with SQLite, billing is off, email is not configured, and there is no independent security review. Say this plainly.

**Who has tested SNwebshield's own security?**
Our automated tests (including SSRF and access-control cases). No external penetration test.

**Was this built with AI?**
Answer truthfully for your own project.

## 3. If something fails
| Problem | Do |
|---|---|
| "Too many failed attempts" | Five wrong passwords lock sign-in for up to 15 minutes. Wait, or in a development build run `.\.venv\Scripts\python.exe -m app.cli.clear_lockout --email demo-admin@example.com` from `C:\SNWebShield-Run\backend`. |
| Page does not load | `Get-ScheduledTask SNWebShield-Supervisor` (PowerShell); start it with `Start-ScheduledTask SNWebShield-Supervisor`. |
| Scan stuck in queued | Admin > Workers; check the scan worker. |
| Scan limit message | scanme allows 10 a day. Show the last result. |
| Subdomain list unavailable | Say so: it is the "could not check" rule working. |
| Anything else | Show the saved PDF. The screenshots in `docs/proof/demo/` predate the current design and scoring; say they are old. |
