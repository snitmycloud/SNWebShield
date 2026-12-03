# Compatibility: how SNwebshield behaves on different kinds of website

**Rule: never a false clean report.** A check that did not look is "could not check", never "no findings", and a finding is only called *fixed* when the scan looked where it was.

## Matrix
Status: **Done** (locked by a test), **Open** (phase noted).

| # | Case | Behaviour | Status |
|---|---|---|---|
| 1 | Maintenance, login, Basic-auth, error or missing home page | Maintenance, Basic auth (401 on the page), error or missing home page: step **Website page** is "could not check" with the reason; scan **incomplete**; **no score or grade**. A login page that loads normally (200), whether it is the home page or reached by a same-site redirect, is checked: scan **completed**, score shown, note "pages behind the login were not checked". A redirect to a login service on another domain is not followed (incomplete) | Done (9 recordings) |
| 2 | Firewall blocking, 429 rate limiting, bot challenges | One pacer per scan: waits (Retry-After, capped at 30 s, 90 s in all), slows down, asks once more; after 3 pushbacks in a row nothing more is sent. 401/403/429/503 are never counted as checked. Blocked: **incomplete**, reason "blocked by the site's firewall", with the User-Agent and addresses to allow. A few refused paths (403) on an otherwise normal site are listed as not looked at | Done (6 recordings). Open: the port scan does not slow down; it re-connects to an open port afterwards and says "blocked" if that stops answering |
| 3 | Redirect chains | Followed only on the same site (same host, or `example.com` / `www.example.com`), at most **3 hops**, only to hosts the verified domain covers, never https to http, only ports 80/443 (or one found open); a new host is resolved once, checked by the address policy and pinned. Anything else is not followed: note, incomplete, no score | Done (7 recordings + rule tests). Open: Nuclei and the port scan stay on the verified domain's own address |
| 4 | Hosted platforms (Shopify, Wix, WordPress.com, Squarespace) | No exception to ownership verification. Shopify, Wix, Squarespace and WordPress.com are recognised from their own response headers; server-side findings go to *Ask your hosting provider* (not scored). A per-platform verification guide is shown; free platform addresses cannot be verified, and the guide says so | Done |
| 5 | Cloudflare, Akamai, Fastly, Sucuri | Named from headers and cookies; note that ports are the CDN's. Block and challenge pages handled as row 2 | Done. Answered: CDN edge ports (8080, 8443, 2052...) have no port rule, so they create **no findings** |
| 6 | Soft-404 sites | A random-address baseline; every exposed-file signature checks the content | Done. Answered: a catch-all page that changes on every request (nonce) creates **no** finding |
| 7 | JavaScript apps (React, Next.js, Angular) | Server headers and files are checked; the browser-built content is not, and a note says so (Next.js, React, Angular, Vue) | Done |
| 8 | IPv6-only site | Refused before anything is contacted: "this site has only IPv6 addresses, which we do not support yet" | Done (existing test). IPv6 scanning itself is not supported |
| 9 | Very slow or large sites | Request timeouts, read caps, scan time limit (stops cleanly, incomplete). A note says when a page was only partly read or software identification stopped for slowness | Done |
| 10 | www / bare | Separate websites; verifying the bare domain covers www. A bare domain with no address gets a hint to add www or use DNS | Done |
| 11 | Certificates: expired, expiring, mismatched, self-signed, unknown or missing issuer | Findings for each; the certificate of the page visitors are redirected to is checked too | Done. Answered: a chain from an unknown or not-sent issuer is reported **untrusted** |
| 12 | HTTP-only | "No HTTPS" finding, no TLS checks | Done (existing tests) |
| 13 | International domain names | Stored and sent as punycode; the readable form is shown next to it | Done |

## Shared hosting
A server counts as shared only on strong evidence (a known provider's reverse DNS name plus hosting services, or a control panel port); `data/hosting_providers.json` is editable and the owner can override. What the provider runs (mail, FTP, SSH, web server, MySQL software, operating system) is listed under **Ask your hosting provider**, with its severity, and not scored. An open database port and PHP stay scored.

## Score
One problem per thing to fix; the first of a severity takes off 30/12/5/2, each further one half as much; an open Critical, High or Medium caps the score at 59, 74 or 89, and each further problem of that severity lowers the cap by 5 (floors 40, 60, 75), so fixing one raises the score. The score is labelled *Your score (what you control)* and the *Hosting risk* line sits next to it. Weights and caps are settings. Older scans are shown with this model and say "Scoring updated 3 Dec 2026".

## When is there no score?
When the **Website page** step or the **Open ports** step is "could not check". Counts and findings are still shown; no score or grade, and no point on the score trend.

## When is a finding called fixed?
Only when its own step finished OK **and** the port check finished **and** (for anything read from the website) the page was seen; an exposed address that was refused, limited or did not answer is not "looked at". Single-finding rechecks say "could not check" whenever the page is not seen, whenever the service did not really answer (a service name guessed from the port number is not an answer), and, for a port, whenever nothing at all on the server answers. Software findings on a port that stayed silent in a full scan are not called fixed either.

## "Access now blocked – likely fixed"
An exposed address that now answers **401 or 403**, in a scan that otherwise looked (page seen, file check not blocked), is neither open nor "fixed": it gets its own status, is **not counted** in the score, is listed apart with the note *"A firewall could also cause this; check from another network."* A later 404 makes it **fixed**; if it answers again it **reopens**. A blanket block, a 429, a challenge page or a 5xx concludes nothing.

## Our scanner
User-Agent `SNwebshield-Scanner/<version> (+https://<SITE_DOMAIN>/scanner)` on every web request (Nuclei too). The public page `/scanner` explains what we do and lists `SERVER_PUBLIC_IPS` (public addresses only; read at build time). Block messages show both.

## Scan health (phase 4)
Admin only (Admin page): scan outcomes for the last 7 days, median and longest duration, checks that did not finish with their reasons (checks switched off on purpose are left out), scans that did not complete, warnings for scans stuck in the queue or completed without a trend point, and the **top errors per operation** from the failure log.

## Recordings
`backend/tests/compat/recordings/*.json`: hand-written answers modelled on how such sites respond (no live site is recorded, no internet in tests), replayed by `tests/test_compat_recordings.py` through a whole scan. Add a file to lock in a new behaviour.

## "What we checked" box (phase 2)
On the website page and in the report (so in the PDF too): **Checked / Could not check (with the reason) / Not applicable**, built by `app/services/coverage.py` from each scan's step results, so older scans have it (with a note that some checks did not exist yet). Nothing is listed as checked unless its step finished; partial results are split (refused addresses, silent ports, pages behind a login, protocols this computer cannot test, software with no visible version). An unseen page leaves headers, cookies and technologies under "could not check" even though the certificate and port checks ran. Single-finding rechecks have no box. Tested for every step and every recording (`test_coverage.py`, `coverage.test.js`).
