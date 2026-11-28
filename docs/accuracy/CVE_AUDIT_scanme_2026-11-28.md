# CVE audit of the scanme.nmap.org scan (scan d37166b0, 2026-11-28)

The audit asks NVD for each CVE id (`python -m app.cli.verify_cves --scan-id d37166b0-823c-4914-be6f-ebce1ebb9239`, raw rows in `cve-audit-d37166b0.json`) and checks, with a version comparison written separately from the scan engine: the id exists, is not rejected, NVD lists the detected product as vulnerable, and the detected version is inside a listed range.

## Results for the 100 CVE findings shown in the scan
| Check | Result |
|---|---|
| Id exists in NVD | 100 of 100 |
| Rejected | 0 (39 "Analyzed", 61 "Modified") |
| Detected product and version range match | 97 of 100 |
| **Wrong: not about this software** | **3**: CVE-2007-4723 (Ragnarok Online Control Panel), CVE-2011-2688 (`mod_authnz_external`), CVE-2013-4365 (`mod_fcgid`) |
| Score shown lower than NVD's primary score | 13 of 100 (example: CVE-2026-60002 shown 7.7, NVD says 9.4) |

The scan reported 192 CVEs in total (Apache 138, OpenSSH 54); 92 of them were summarised as "N more not listed" and were not fetched one by one, but the fixes below apply to them too.

## CVE-2026-123158
- It is real: NVD status Analyzed, published 2026-11-05, NVD primary score 8.1.
- NVD's configuration is an AND: OpenSSH below 10.6 **and** Alpine Linux (3.21 to 3.24 release ranges). The description: "sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM ... An example of a platform using musl libc without PAM is Alpine Linux."
- OpenSSH 6.6.1p1 is inside the OpenSSH range, but the second condition is Alpine Linux. The server's banner says Ubuntu, so the condition clearly does not hold. It is **dropped** now. It never applied to Apache.

## Bugs found and fixed
1. **Wrong product (3 shown, 17 of Apache's 138 in total).** The NVD question did not say "only CVEs where this product is the vulnerable one" (`isVulnerable`), so CVEs where Apache HTTP Server is merely what another product "runs on" were returned. Fixed in the request, plus a second guard in our own parsing (a CVE NVD has analysed but that lists our product as vulnerable nowhere is not used; one NVD has not analysed yet is kept as unverified).
2. **Conditions ignored.** AND conditions ("running on" / "with") were only reported as "needs another component". They are now evaluated (`services/conditions.py`): a condition that clearly does not hold (operating system, Windows or Linux, distribution, musl library) drops the finding; one we cannot check keeps it under Needs checking, labelled "Applies only in specific setups", with the condition in plain words.
3. **Wrong score chosen (13 of 100).** When NVD lists two v3.1 scores, the vendor's (Secondary) came first and was used. NVD's own Primary score is now preferred, and severity follows it.
4. **Stale cache.** Cached answers made under the old rules would have been reused for a day. The cache key now carries a version (`NVD_CACHE_VERSION = 4`).

## Effect on this scan (the fixed engine replayed on the stored ports and banners, contacting only NVD)
| | Before | After |
|---|---|---|
| Apache 2.4.7 CVEs | 138 | 116 (17 other-product CVEs removed, 5 Windows-only dropped) |
| OpenSSH 6.6.1p1 CVEs | 54 | 52 (CVE-2026-123158 Alpine-only and CVE-2008-3844 Red Hat-only dropped) |
| Dropped by conditions | 0 | **7** |
| Relabelled "Applies only in specific setups" | 0 | **0** (the banner names Ubuntu, so every condition could be decided) |
| Wrong product removed | 0 | **17** |
| Total removed for this server | | **24 of 192 (12.5%)** |
| Findings in Critical / High / Medium / Low (all "needs checking", none counted in the score) | 28 / 39 / 27 / 12 | 28 / 41 / 26 / 5 |

Relabelling is exercised in the tests with an unknown operating system (`tests/test_conditions.py`).
The score (C, 73/100) and the dashboard counts are unchanged: these CVEs are "possible" findings and never count.
