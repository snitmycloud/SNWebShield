# Accuracy lab (step 1: public test targets only)

Goal: measure how many real weaknesses SNwebshield finds (detected), misses (false negatives) and reports wrongly (false positives), by comparing its findings with a saved "ground truth" made by other scanners (Nessus Essentials, OpenVAS).

**No private IPs, no lab mode, no VM yet.** Those come later (VirtualBox lab). The `CLAUDE.md` rule against contacting private addresses is unchanged.

## The fixed test target list (admin only, low daily limits, audited)
Defined in `backend/app/core/config.py` (`TEST_TARGETS`). It is a constant in code: there is no environment variable and no API to change it (tests prove this).

| Target | Daily scans | Written permission found | Status |
|---|---|---|---|
| scanme.nmap.org | 10 | **Yes** (Nmap project) | **ENABLED** |
| testphp.vulnweb.com | 2 | **Not found** | listed, **DISABLED** |
| demo.testfire.net | 2 | **Not found** | listed, **DISABLED** |

- Only `admin` accounts can add or scan an enabled target; every scan is audited (`scan_requested`, `manual_scan_requested`, `benchmark_*` events); the limit is counted from the permanent audit events, so removing and re-adding a website does not reset it.
- A listed-but-disabled target cannot be added by anyone (403 "not enabled yet"), and the benchmark refuses it.
- **To enable a disabled target:** read the owner's current terms yourself, then change `"enabled": False` to `True` for that target in `TEST_TARGETS` in a reviewed commit, and update the table above with the date and what you read.

## What was checked (2026-11-29) and what it says
I looked for each owner's own statement. I could not open the three sites from the build environment (connection refused on port 443 for scanme.nmap.org and testphp.vulnweb.com; an expired certificate on demo.testfire.net), so these notes come from search results and are **secondary sources**. Verify them yourself against the live pages before relying on them.

### scanme.nmap.org (Nmap project)
- Nmap's own documentation gives explicit permission: "Unless you own the target you are scanning, or you have permission in your possession, DO NOT scan the target. One exception: Nmap gives us explicit permission to scan a resource of theirs, namely scanme.nmap.org." (https://nmap.org/book/man-examples.html, as quoted in search results.)
- The permission covers scanning "with Nmap or other port scanners". It is **not** permission to test exploits or run denial-of-service attacks. The host page asks users not to hammer the server and says abuse can get the service taken down.
- An older man-page example mentions about a dozen scans a day. The limit may be outdated; keep the daily limit low (10 per day, set here).
- **What this means for us:** our scan is a port and service scan plus HTTP and TLS checks and look-ups of known vulnerabilities by software version. It does not run exploits and is rate limited. Port scanning is clearly allowed. Our light HTTP checks on port 80 are within "other port scanners" in spirit, but the Nuclei engine (template checks) is the part that could go beyond that, so **Nuclei never runs on the test targets** (scanme.nmap.org, testphp.vulnweb.com, demo.testfire.net), even when it is enabled for customer websites. A test proves this.

### testphp.vulnweb.com (Acunetix)
- It is a demonstration site that Acunetix runs for its own scanner (their published scan reports call it a test and demo site).
- **No written permission or terms of use for scanning it were found.** The Acunetix website terms I could read (https://www.acunetix.com/about/terms_conditions/, updated 2021) cover only www.acunetix.com and do not mention vulnweb or test sites.
- Many public reports of scans of this site exist, but that is not the owner's permission.
- Therefore **DISABLED** until someone reads Acunetix's current statement for vulnweb.com and records it here.

### demo.testfire.net (AltoroMutual, HCL AppScan demo bank)
- OWASP describes AltoroMutual as a vulnerable-by-design demo application created for a scanner vendor's demos. HCL's current sample report scans it, so it is still used for demos (OWASP wiki entries; HCL sample DAST report dated 2025).
- **No official permitted-use statement for the hosted site was found.** The OWASP directory advice about running the downloadable Java version only in a sheltered environment applies to the download, not the hosted site.
- The site's certificate is currently expired, which also affects results (our scan would report a certificate problem that is the site's own).
- Therefore **DISABLED** until someone reads HCL's current statement and records it here.

## The benchmark
1. **Ground truth** (no extra tools needed for now).
   - **Ports and versions, from Nmap.** From your own computer (not the server), only against an enabled target, within its limits: `nmap -sV -oX scan.xml scanme.nmap.org`. Then
     `python -m app.cli.import_ground_truth --target scanme.nmap.org --nmap scan.xml`
     It reads only open ports, their service, product and version, and the port range Nmap scanned. The Nmap file must be about one host. It keeps any hand-written entries already in the ground truth file.
   - **Web findings, by hand.** `python -m app.cli.import_ground_truth --target scanme.nmap.org --template` writes a commented file `data/ground_truth/scanme.nmap.org.json` (it never overwrites). Lines starting with `//` are comments; un-comment and edit the examples. The comments list our check ids, for example `header:hsts-missing`, `tls:self-signed`, `cookie:no-httponly`. `status` is `present` (really there), `absent` (really not there, so reporting it is a false positive) or `disputed` (counts nowhere).
   - **Later:** `--nessus`, `--openvas` and `--csv` import Nessus Essentials / OpenVAS exports: `python -m app.cli.import_ground_truth --target scanme.nmap.org --nessus export.nessus --openvas report.xml`. Edit the result by hand the same way.
2. **Scan and compare.** Add the target in the app as an admin (Websites > Add website), make sure the scan worker is running, then
   `python -m app.cli.benchmark --admin-email you@example.com --target scanme.nmap.org`
   It requests a normal scan (so ownership rules, the daily limit and the audit trail apply), waits, compares, prints a summary and saves `docs/accuracy/<date>-<target>.json`.
   To re-score an existing scan without contacting anything: `--scan-id <id> --target scanme.nmap.org`.
3. **Reading the report.**
   - **detected**: ground truth says present and we reported it.
   - **missed** (false negatives): ground truth says present and we did not report it.
   - **wrong** (false positives): we reported it and the ground truth says it is absent.
   - **unconfirmed**: we reported it and the ground truth says nothing. A human decides; some are real findings the other tools missed, some are false positives. Precision is therefore given as a range.
   - **disputed**: the tools disagree; counted nowhere.
   - **Open ports** (when the ground truth has a `ports` section): detected, missed, extra (we say open, Nmap did not list it, though it scanned that port), outside the truth scan (we found it where Nmap did not scan), and for detected ports the version verdict: match, mismatch, not disclosed (we reported no version), no truth.
   - A scan that did not finish is **"could not benchmark"**, never a score. Informational findings are not compared unless `--include-info`.
4. Keep the saved reports: they show whether accuracy improves over time.

## Later (not built)
Private lab targets (Metasploitable, DVWA, Juice Shop, old WordPress and old server builds on an isolated VirtualBox network) need an admin-only "lab mode" with an exception to the private-address rule. That needs an explicit change to `CLAUDE.md` and is postponed.


## CVE audit (a repeatable release check)
```
python -m app.cli.cve_audit --scan-id <scan id>
```
Each run writes `runs/cve-audit-<id>-<time>.log` and, only at the very end and atomically, `runs/cve-audit-<id>-<time>.summary.json` (exit code and reason, counts). No summary file means the run was cut off. `--retry-unreachable` asks Ubuntu again for CVEs it could not answer earlier.

Run it on a finished scan of a test target (for example the latest `scanme.nmap.org` scan) before each release, and after any change to vulnerability matching, conditions or scoring. It rebuilds the software the scan identified (ports, banners, headers, technologies) and what it could tell about the server (Ubuntu, Windows, ...), then:
1. asks NVD for **all** CVEs that mention each product, including those where it is only what another product "runs on" (wider than what the scanner asks), and also asks the way the scanner does (`isVulnerable`);
2. fetches every CVE by its own id and checks, with a version comparison written separately from the scanner's: the id exists, is not rejected, NVD lists the product as vulnerable, the version is inside a listed range, NVD's "running on / with" conditions against what we know about the server, and the score against NVD's primary score;
3. compares with what the scanner would show, using the scanner's own parsing and condition check.

It prints and saves (`docs/accuracy/cve-audit-<scan>.json`) the final counts: **checked, valid, conditional ("Applies only in specific setups"), dropped by condition, wrong product, wrong version, wrong id, unverified**, plus `engine_shows_but_wrong` and `engine_hides_but_valid`.

- **Pass:** exit code 0, and both of those lists are empty.
- **Fail:** exit code 4 (the scanner shows something the audit says is wrong, or hides something valid). Fix the cause, add a test, rerun.
- **Could not run:** exit code 2 (NVD did not answer, or the scan is missing or unfinished). Run the same command again; it continues from the saved file and nothing checked so far is lost.
- Only a product name with its version, and CVE ids, are sent to NVD. Without an NVD key NVD allows 5 requests per 30 seconds: about 10 minutes per 100 CVEs.

First audit, the bugs it found and how they were fixed: `docs/accuracy/CVE_AUDIT_scanme_2026-11-28.md`.

## Exploit data tools
- `python -m app.cli.intel [--refresh]`: show (or refresh now) the CISA KEV list and EPSS scores. The monitor role refreshes them daily.
- `python -m app.cli.replay_findings --scan-id <id> [--out file.json]`: replay a stored scan through the current engine and list the findings that are on the KEV list with their EPSS scores (development tool; refuses in production; scans nothing).

