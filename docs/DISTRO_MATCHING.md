# Distro-aware matching (Ubuntu first)

Linux distributions fix security problems **without changing the upstream version number** ("backporting"): "Apache 2.4.7 (Ubuntu)" may already be patched against a CVE that NVD lists for "Apache before 2.4.26". Before this work every such CVE stayed under "Needs checking". Now Ubuntu's own security data decides, where it can.

## Data (official, bulk, no customer data)
- **Bulk:** `security-metadata.canonical.com/osv/osv-all.tar.xz` (Ubuntu's OSV export, about 66 MB; about 13 GB uncompressed, 67,753 CVE records). It lists, per CVE, release, source package and Ubuntu Pro (ESM) flag, the package version that fixed it.
  - Downloaded **only when it changed** (ETag / Last-Modified), **streamed through the decompressor and the tar reader in memory, never written or extracted to disk**, byte-, time- and member-limited, only records named `UBUNTU-CVE-*.json` are read, names with `..` are skipped, a broken or partial download changes nothing.
  - It is slow (about 6 minutes of CPU), so the monitor role runs it in a **separate low-priority process** (`python -m app.cli.distro_refresh`) once a day.
- **Fallback:** the bulk file only lists CVEs that have a fix. A release with no entry means "not affected" **or** "no fix yet", and only Ubuntu's per-CVE record says which. So for a CVE the bulk file does not settle, `ubuntu.com/security/cves/<id>.json` is asked: **only the CVE id is sent, at most about one request a second, at most 100 per scan, cached 7 days, with the shared client's backoff**, newest/most dangerous (CISA-listed first) first. What is not reached in time stays under "Needs checking".
- **Why not the bulk tracker repository?** Ubuntu's complete tracker (with the not-affected statuses) is only available as a git repository: its snapshot download is refused (HTTP 400) and `git clone` would add a git dependency. Its filtered list API timed out (504/503). The bulk OVAL and OSV files hold fixed versions only. So: bulk for fixed versions, per-CVE only as the fallback.
- **Fail safe:** data never loaded, or older than 14 days, is **unavailable**: nothing is called fixed.

## What the banner gives us
- `SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13` -> release 14.04 and the **exact package version** `1:6.6p1-2ubuntu2.13` (epoch and upstream part rebuilt from Ubuntu's own version list; the banner's "6.6.1p1" is not the package's "6.6p1"). PHP shows its revision in `X-Powered-By` too.
- `Server: Apache/2.4.7 (Ubuntu)` -> release 14.04, package version **unknown** (no revision in the banner).
- A `+esm` in the revision means the server has Ubuntu Pro updates.

## The rules
| Ubuntu's data says | Exact package version known | Version unknown (Apache, nginx) |
|---|---|---|
| Not affected on this release | **Resolved** (dropped) | **Resolved** |
| Fixed in F | installed >= F: **resolved**; older: **confirmed** (update) | stays **Needs checking** with the exact command |
| Fixed only for Ubuntu Pro (ESM) | banner without `+esm`: **confirmed** ("fixed only in Ubuntu Pro"); with `+esm`: compared | stays Needs checking |
| Affected, no fix (needed, deferred, ignored: release ended) | **Confirmed** | **Confirmed** (affected whatever the version) |
| No data, ambiguous, cannot compare | stays Needs checking | stays Needs checking |
- Never "probably fixed". "Fixed" always means **"fixed according to the version your server reports"**.
- **Resolved or not applicable (N)**: resolved CVEs are not findings and not counted, but are listed (collapsed) in the Findings tab and in the report with the installed version, the status and the source of each one: "Fixed by Ubuntu", "Not affected (Ubuntu)", "Condition not met (NVD)" or "Not applicable (SNwebshield reviewed rule)". A **CISA-listed** one leaves "Fix first" but stays there with its badge and the reason, so nobody thinks it was missed.
- **Confirmed** by Ubuntu's data counts in the score like any confirmed finding. End-of-life releases say so ("Ubuntu 14.04 stopped receiving free security updates in April 2019. Fixes after that exist only with Ubuntu Pro (ESM)").
- A server behind a proxy/CDN, a disputed CVE or an unscored one is never confirmed by this.

## Checking it
- `python -m app.cli.replay_findings --scan-id <id>`: before/after on a stored scan (resolved, confirmed, still unknown, the new Fix first list).
- `python -m app.cli.cve_audit --scan-id <id>`: besides the NVD checks, it compares the scanner's Ubuntu verdict for every CVE with the verdict taken independently from **Ubuntu's own per-CVE record**. A scanner that hides something the tracker says is vulnerable, or confirms something it says is fixed, is a **hard disagreement** and the audit fails (exit 4). Gaps in coverage are listed but do not fail it.
- Admin page: "Distro data" shows when Ubuntu's data was last updated and warns when it is stale.

## Not done yet
Debian (the security tracker JSON is 95 MB and needs streaming) is the follow-up branch. Red Hat family and Alpine are not covered; those servers keep the "may already be fixed" doubt.

## Proof on the stored scanme.nmap.org scan (Ubuntu 14.04, OpenSSH 6.6.1p1, Apache 2.4.7)
Raw output: `docs/proof/distro-replay.txt` and `docs/proof/distro-audit.txt`.
- **Before (Ubuntu data off):** 100 CVE findings, 0 confirmed, 100 under "Needs checking".
- **After:** 81 findings shown (9 confirmed from Ubuntu's data, 72 still under "Needs checking") and **31 "Resolved by Ubuntu"** (15 fixed according to the reported version, 16 not affecting 14.04). 7 more are dropped by NVD's own conditions.
- **Fix first:** CVE-2021-40438 (CISA-listed, Ubuntu: not affected on 14.04, "code not present") left the list and is shown under "Resolved by Ubuntu" with its CISA badge and the reason. CVE-2024-38475 stays (Ubuntu has a fix; Apache's package version is not in the banner).
- **Audit against Ubuntu's own per-CVE tracker** (`cve_audit`): 168 CVEs audited, **0 hard disagreements**. The scanner's verdict was compared with the tracker for every CVE the tracker answered.
- **Not compared:** ubuntu.com answers HTTP 503 for some records however often they are asked (curl too). Those CVEs are listed as `tracker_unreachable` in the audit: "could not check", never counted as agreement. `--retry-unreachable` asks them again later. Coverage gaps (`scanner_left_unresolved`: the tracker says unfixed / not affected, the scanner kept it under Needs checking) are soft: nothing was hidden.
- Ubuntu's website is slow or failing at times, so a fallback lookup that fails leaves that CVE under "Needs checking" (nothing is cached for errors). Its timeout is three times the normal one.

## Which part is vulnerable, and one grouped finding per product (component-v1)
Ubuntu's data says a CVE is **not fixed on this server** (no fix, fix only in Ubuntu Pro, or older than the fix). That says the *package* is affected, not that the *internet-facing service* is. Many OpenSSH CVEs are about client tools (ssh-agent, scp, sftp, ssh) or about features that are off by default.

- **Rule file `backend/data/cve_components.json`** (editable; validated at load; a missing or broken file means no rules, never a crash):
  - `overrides`: reviewed per-CVE decisions (product, component, feature in plain words, reason, review date). 9 are shipped (the scanme OpenSSH CVEs).
  - `keyword_rules`: patterns on the NVD description (ssh-agent, scp, sftp, ssh-keygen, the ssh client; GSSAPI, internal-sftp, authorized_keys, algorithm lists). A client rule whose text also names `sshd` decides nothing.
  - **Safety rule:** keyword rules can only produce `client` or `configured`, which MOVE a CVE to "Needs checking" with a label. They never drop or hide a CVE (the validator refuses any other component). Only an explicit reviewed override with `not_applicable` drops a CVE (it is then shown under Resolved, with the reason). Every decision stores its reason, its source (override or keyword rule id) and the matching text.
- **Labels** (Needs checking, not scored): *"Affects client tools on the server, not the SSH service itself"* and *"Applies only if this feature is configured"* (with the feature named, for example "GSSAPI (Kerberos) login").
- **One grouped finding per product:** "OpenSSH has N known vulnerabilities that are not fixed on this server – update OpenSSH or upgrade the OS". Confirmed, scored **once**, **High**; **Critical** if any of them is on the CISA KEV list or a reviewed override says it affects the service itself in its default setup (`server_default`). A CVE with no rule is counted in the group and listed, never hidden; the group shows how many are "not classified". The individual CVEs stay listed (Needs checking, with their label, CISA-listed ones first so "Fix first" keeps them) and inside the group.
- Proof on the stored scanme scan: `docs/proof/component-replay.txt` (8 CVEs grouped: 4 client tools, 4 configuration-dependent; CVE-2026-59998, Windows AD only, resolved with its reason; **7 confirmed problems, score 63, grade C**).

### Follow-up (component-v2)
- An **unclassified** CVE (no override, no keyword rule) with CVSS 9.0 or higher makes the group Critical, with the reason "includes a critical vulnerability not yet classified". Classified ones (reviewed as client tool or configuration-dependent) never do.
- The list is now headed **"Resolved or not applicable (N)"**, and CVEs that NVD's own conditions rule out (for example Alpine-only on an Ubuntu server) are listed there with the reason instead of only being counted.
