# ZAP accuracy study (passive baseline only)

Date: 2026-12-07. Engine: ZAP 2.17.1, spider plus passive rules. Raw data: `2026-12-07-juice-shop-zap.json`. Ground truth: `data/ground_truth/juice-shop-passive.json` (written before the first ZAP run).

## Decision

**ZAP stays OFF for v1.0 (`ZAP_ENABLED` false).** The rule was: ON only if no false finding is shown as Confirmed, the scan stays within its time limit, and only GET/HEAD reach the site. All three held on the local Juice Shop, but no real HTTPS website has been scanned in this study yet. The owner confirmed on 7 December 2026: ZAP is off for v1.0, the live-website study is skipped for v1.0, and active checks (stages Z2 to Z4) are planned for v1.1.

Also weigh before turning it on: on Juice Shop, ZAP found **nothing** that our own checks had not already found.

## Targets

| Target | Run |
| --- | --- |
| OWASP Juice Shop 20.5.0, local, loopback only | Done |
| www.snitsolutions.in | **Not run.** Skipped for v1.0 (owner's decision). |

## Results on Juice Shop

| Measure | Value |
| --- | --- |
| Requests ZAP made | 35, all GET (30 connections through the egress proxy, 0 refused, only 127.0.0.1) |
| Time | 21 s (budget 450 s). A small local target: this says little about a slow real site. |
| Addresses found by the spider / HTML pages read | 30 / 5 |
| Alerts | 27 |

### Every alert classified

| ZAP rule | Alerts | Class | Note |
| --- | --- | --- | --- |
| 10038 CSP header not set | 12 | True, duplicate of `header:csp-missing` | Merged correctly |
| 10098 Cross-domain misconfiguration (CORS) | 12 | True, duplicate of `cors:wildcard` | **Was listed twice** (fixed) |
| 10109 Modern web application | 3 | Noise | A description of the site, already ignored |

- False positives: **0**. None of the 7 things listed as absent in the ground truth was reported.
- Precision of problem alerts: 24 of 24. Counting the noise: 24 of 27 alerts (89%).
- Found only by ZAP: **nothing**.
- Noisiest rules: 10038 and 10098, 12 alerts each (one finding each after grouping).

### Against the ground truth

Of 10 real problems a passive scan could in principle see (the harmless extra header is not counted):

| Problem | ZAP | Our checks |
| --- | --- | --- |
| No Content-Security-Policy | found | found |
| CORS open to any website | found | found |
| No Referrer-Policy | not found | found |
| Plain HTTP only | not found | found |
| `/ftp` directory listing (visited by the spider) | not recognised | not found |
| Error page with stack trace and framework version | never requested | not found |
| `/metrics`, access logs, key folder (nothing links to them) | never requested | not found |
| Test credentials inside the page scripts | not found | not found |

Juice Shop builds its pages in the browser. ZAP's traditional spider does not run scripts, so it sees very little of such a site. This is a limit of the baseline, not of this target only.

## Fixes made

| Change | Basis |
| --- | --- |
| 10098 merges into `cors:wildcard`, with our rating (Low, was Medium) | Measured |
| 10040 merges into `http:mixed-content` | Review of the rule map |
| Weak CSP (10055) and missing integrity check (90003) rated Low, not Medium: they outranked a missing CSP | Review |
| ZAP alone no longer shows HSTS, Permissions-Policy, CORS or mixed content as Confirmed (it can raise them on files that are not pages, or from page content). Our own check still confirms them on the front page. | Review |

Tests: `backend/tests/test_zap_study.py`.

The review items were not observed on Juice Shop, so a later run on a real site should check them.

## What this study does not show

- Behaviour on HTTPS, with cookies, with third-party scripts or on a slow site.
- Most mapped rules never fired, so their wording and ratings are untested against real alerts.
- One target and one run.

## How to repeat it (development only)

1. Put OWASP Juice Shop 20.5.0 (`_node26_win32_x64.zip`, SHA-256 `13f3c68aed650a7bf1266791cb0dd2e37dd7642ae4350c2540452a85a6953de8`) outside the repository.
2. In its folder: `node --require <repo>\backend\tools\juice_loopback.cjs build/app`. The preload makes it listen on 127.0.0.1 only; it is deliberately vulnerable and must not be reachable from the network.
3. In `backend`: `.\.venv\Scripts\python.exe -m app.cli.zap_study`.

Juice Shop itself checks at start-up whether some outside services are reachable (for example alchemy.com). That traffic is its own, not ZAP's.
