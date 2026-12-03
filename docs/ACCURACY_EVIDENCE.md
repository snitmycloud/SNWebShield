# Accuracy evidence

What has been checked, what was wrong and fixed, and what is not proven. Last updated 3 December 2026.

**Read this first:** these are our own tools checking our own scanner against primary sources, mostly on one server (scanme.nmap.org: Ubuntu 14.04, OpenSSH 6.6.1p1, Apache 2.4.7). It is not an independent assessment. We have **no measured false-negative rate, precision or recall**.

## 1. CVE audit (`python -m app.cli.cve_audit`)
The audit fetches every candidate CVE by its own id and re-checks it with version comparison code written separately from the scanner's.

### Against NVD (28 November 2026)
| | Count |
|---|---|
| Candidates checked (Apache 138, OpenSSH 54) | 192 |
| Valid for this product and version | 168 |
| Wrong product (correctly left out after the fix) | 17 |
| Ruled out by NVD conditions (Windows-only 5, Alpine-only 1, Red Hat-only 1) | 7 |
| Unverified | 0 |
| Scanner shows something the audit says is wrong / hides something valid | 0 / 0 |
| Score differs from NVD's primary score | 0 |

Details: `docs/accuracy/CVE_AUDIT_scanme_2026-11-28.md`.

### Against Ubuntu's own per-CVE tracker (2 December 2026)
| | Count |
|---|---|
| CVEs audited | 168 |
| **Cross-checked** (the tracker answered) | **138** |
| **Hard disagreements** (hid something Ubuntu says is vulnerable, or confirmed something it says is fixed) | **0** |
| Not compared: ubuntu.com answered HTTP 503 | 30 |
| Soft gaps: tracker had an answer, scanner still said Needs checking (over-cautious) | 28 |
| Scanner resolved, tracker could not say (CVE-2026-57941) | 1 |

The 30 unreachable ones are **not** counted as agreement. Five of them carry a scanner verdict: CVE-2023-38408, CVE-2026-35385, CVE-2026-35387, CVE-2026-35414, CVE-2026-59998.
Raw run: `docs/accuracy/runs/cve-audit-d37166b0-20261202T090903Z.summary.json`.

## 2. False positives found and fixed
| Problem | Example | Fix |
|---|---|---|
| **Wrong product**: CVEs where Apache is only what another product runs on | CVE-2007-4723, CVE-2011-2688, CVE-2013-4365; 17 in total | Ask NVD for "product is vulnerable" and check again when parsing |
| **Windows-only** CVEs on an Ubuntu server | 5 Apache CVEs; also an OpenSSH Windows/AD case, CVE-2026-59998 | NVD conditions evaluated; reviewed override |
| **Alpine-only** (and Red Hat-only) | CVE-2026-123158, CVE-2008-3844 | Same |
| **Client-tool** CVEs counted against the SSH service | `scp`, `sftp`, `ssh-agent`, e.g. CVE-2023-38408, CVE-2026-35385 | Component rules: Needs checking, labelled, never hidden |
| **Distribution backports** reported as open | CVE-2021-40438 (Ubuntu: 14.04 not affected) | Ubuntu data decides; 39 CVEs resolved on the 3 December scanme scan |
| **2007 WordPress match**: a record with no version bounds "confirmed" a current WordPress | CVE-2007-2627 against WordPress 7.0.9 | Unbounded ranges now verify nothing (Needs checking) |
| Lower score shown than NVD's own | 13 of 100, e.g. CVE-2026-60002 shown 7.7, NVD 9.4 | NVD Primary score preferred |
| Same CVE listed once per port | OpenSSH on two ports | One finding per CVE |

Scans stored **before** a fix keep their stored findings. Rescan before relying on an old report.

## 3. False "fixed" and false "clean" bugs found and fixed
These matter more than false positives: they tell an owner a problem is gone when it is not.

| Problem | Fix |
|---|---|
| A recheck could report "fixed" when nothing real answered (for example a service name guessed from the port number) | A real answer is required, otherwise "could not check" |
| Software findings on a port that stayed silent could be marked fixed | Not marked fixed |
| An unreachable server made a port look closed, so "fixed" | The server must be reachable |
| A maintenance, login, firewall or error page gave few findings and a good-looking score | Scan is incomplete, **no score** |
| A file now answering 401/403 was ambiguous | Separate "Access now blocked, likely fixed", not called fixed |
| Real Wordfence records were cut by our size limits, which could read as "not affected" | Limits raised; overflow is "not clear" |

Rules and tests: `docs/COMPATIBILITY.md`, `backend/tests/test_site_access.py`, `backend/tests/test_compat_recordings.py`. The recordings are hand-written models of site behaviour, not captures of live sites.

## 4. Known limitations
- **Banner trust.** Versions are what the server says. A hidden or false version means a missed or wrong match.
- **Outside only.** No authenticated testing, business logic, injection, XSS or access-control testing. This is not a penetration test.
- **Needs checking is large.** The 3 December scanme scan has 7 confirmed problems and 80 items to check, mostly Apache, whose package version is not in the banner.
- **Backports:** Ubuntu only. Debian, Red Hat family and Alpine are not evaluated. ubuntu.com is often slow or unavailable.
- **No recall measurement.** The benchmark tool exists (`docs/ACCURACY_LAB.md`), but no Nessus/OpenVAS ground truth has been recorded.
- **WordPress:** only plugins and themes the home page references. Not yet measured on a verified WordPress site of our own.
- **JavaScript apps:** content built in the browser is not seen.
- **Network:** IPv4 only, TCP only, 1,011 ports in a standard scan; one pinned address of a load-balanced site; behind a CDN the ports are the CDN's.
- **Firewalls and rate limits** can reduce coverage; the "What we checked" box lists what was missed.
- **Software identification** can stop early on a slow server (it did on one port of the 3 December scanme scan, and says so).
- **Nuclei** never runs on test targets, has a time limit it can hit, and its three-group scheme has not yet been measured on a live site.
- **Subdomain list** depends on crt.sh, which often does not answer.
- **Shared-hosting detection** is a heuristic with an owner override.
- **Score** weights are our own judgement.
