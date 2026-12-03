# SNwebshield methodology

An unauthenticated, outside-in scanner for websites whose ownership has been proved. It never logs in, submits forms, tries passwords or runs exploits. Principle: **a check that did not run is "could not check", never "clean".**

## 1. Checks
All connections go to **one IP address, resolved once per scan**. Everything received is untrusted data: size-capped, stripped of control characters, shown escaped.

| Check | How it works |
|---|---|
| **Ports** | TCP connect scan (not SYN) of 1,011 ports, 100 at once, at most 300 new connections/s, 1.5 s timeout: open / closed / filtered. A full 1-65535 scan is a paid-plan option. No UDP. If over half the ports error, the step is "could not check". |
| **Versions** | On open ports: the volunteered banner, a TLS handshake, and `HEAD /` and `GET /`. 3 s per port. A version is only what the server discloses. |
| **Page, technologies, platform** | Home page with safe redirects (same site only, at most 3 hops, never https to http). Fingerprint rules on headers and HTML; browser-built content is not executed. Reverse DNS and control-panel ports indicate shared hosting. |
| **Exposed files** | A fixed list of about 20 paths, confirmed by content, not status code, against a "not found" baseline. File contents are never stored. |
| **Configuration** | Certificate and TLS versions, HTTPS use, security headers, cookie flags, CORS, version disclosure, risky open ports. |
| **DNS and email** | SPF, DMARC, common DKIM selectors, CAA, MX. Subdomain *names* come from crt.sh and are never scanned. |
| **End of life** | Versions compared with a bundled endoflife.date snapshot. Distribution packages are judged by the distribution release. |

## 2. Vulnerability matching
**Sources.** NVD for servers and CMS (asked only for CVEs where the product is the *vulnerable* one, NVD's Primary score preferred); OSV for JavaScript libraries. Only product names, versions and CVE ids are sent.

**Confirmed** (counted) needs all of: our own version comparison places the version inside a published, bounded range; the CVE is not disputed and needs no second component we cannot see; no CDN or proxy in front; and, for a distribution package, the distribution's data says it is not fixed. Everything else is **Needs checking**: listed, not scored. Rejected CVEs are skipped. At most 50 CVEs per item are listed (CISA-listed ones are never cut).

**Ubuntu backports** (fixes that do not change the upstream version). The release, and where the banner shows it the exact package version, are read from the banner. Ubuntu's OSV export (daily) and per-CVE tracker then decide:

| Ubuntu says | Result |
|---|---|
| Not affected, or installed version >= fixed version | Resolved: listed with source, not counted |
| Installed version older than the fix (or fix only in Ubuntu Pro) | Confirmed |
| No fix available | Confirmed |
| Fix exists but package version not visible, or no clear data | Needs checking, with the command to run |

Data older than 14 days decides nothing. Debian, Red Hat and Alpine backports are not evaluated.

**Conditions.** NVD "running on / with" conditions are evaluated: clearly false (Windows-only on Ubuntu) drops the CVE, shown with the reason; unknown keeps it as Needs checking.

**Components.** A CVE can sit in a package without affecting the listening service. Reviewed overrides and keyword rules mark it *client tool* or *only if a feature is configured*. Keyword rules can only move a CVE to Needs checking, never hide it. Unfixed CVEs of one product are folded into **one** finding.

**KEV and EPSS.** CISA's Known Exploited Vulnerabilities list and FIRST's EPSS probability, refreshed daily, order "Fix first". They do not change the score directly. Data older than 7 days is "unavailable", never "not exploited".

**WordPress.** Passive: plugins and themes referenced by the home page, then their public `readme.txt` / `style.css`. No guessing of plugin names. Matched against the Wordfence Intelligence feed. Confirmed only when the version comes from the component's own file, sources agree, it is in range and the record is scored.

## 3. Nuclei (optional extra templates)
One pinned binary (v3.11.1, SHA-256 checked before every run) with only vendored templates that pass our validator: HTTP GET/HEAD only; no intrusive, DoS, fuzzing, brute-force, injection, OAST, default-login, headless or code templates. A normal scan runs a **quick set** (exposures, misconfiguration, sensitive panels, CVE templates matching detected software) in three groups within 180 s; unfinished groups are reported. It does not run on test targets such as scanme.nmap.org.

## 4. Score
One problem per **action** ("update OpenSSH" is one, however many CVEs). Only open, confirmed problems the owner controls count.

- Start at 100. The first problem of a severity costs Critical 30, High 12, Medium 5, Low 2; each further one half as much as the previous.
- Caps: any Critical limits the score to 59, High to 74, Medium to 89; each further one of that severity lowers the cap by 5 (floors 40, 60, 75).
- Grades: A >= 90, B >= 75, C >= 60, D >= 40, else F.
- Problems the hosting provider must fix are shown as a separate **Hosting risk** line, not scored. No score at all if the page or the ports could not be seen.

*Example:* 3 High, 1 Medium, 3 Low costs 21 + 5 + 3.5 = 29.5 (70.5), then the cap for three Highs (74 - 10 = 64) applies: **64, grade C**.

The weights are a product judgement, not a standard such as CVSS.

## 5. Safety design

| Risk | Control |
|---|---|
| Scanning someone else's site | Ownership proof by DNS TXT, file or meta tag; re-checked before each scan (24 h cache) and watched during it; lost proof pauses scans. Development only: an admin may verify by hand for 24 h with owner, consent method and reason (audited); refused when `ENVIRONMENT=production`. |
| SSRF | Every resolved address must be public. Private, loopback, link-local, multicast, carrier-NAT, cloud-metadata and the server's own addresses are refused; one bad answer refuses the host. |
| DNS rebinding | Resolved once, address pinned for the scan. A followed www/bare redirect is resolved once, checked and pinned. |
| Command injection | Scan checks are Python. The one external process is started without a shell, with a fixed argument list. |
| Nuclei reaching elsewhere | All traffic through a per-scan local **egress proxy** that allows only the verified host on 80/443 to the pinned IP and never resolves names. A firewall rule blocks the binary's direct access. A self-test must pass or the engine stays off. |
| Runaway scan | Scan guard (removal, lost ownership, disabled account, time limit) cancels connections and kills the process tree. |
| Accountability | Audit events for sign-in, ownership checks, scans, risk acceptance, alerts and admin actions. They are database rows, **not** a tamper-evident log. |

Passwords are stored hashed; response file contents and cookie values are not stored. The scanner identifies itself in its User-Agent.
