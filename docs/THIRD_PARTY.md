# Third-party data, services and software

What SNWebShield uses that it did not write, under which terms, and what is sent where. Updated for every phase that adds one. Nothing here is fetched by a scan except where it says "at scan time".

## Data and services used in Phase 3A

| Source | What we use | Where it is used | Terms | What is sent |
|---|---|---|---|---|
| **NVD**, the US National Vulnerability Database (NIST), `services.nvd.nist.gov` | CVE records matched to a product and version (description, CVSS score and vector, affected version ranges) | At scan time, through `app/services/vuln_sources.py`, cached for 24 hours in `vuln_cache` | NVD data is public-domain US government data. The NVD API terms ask for an API key for higher rates, attribution ("This product uses data from the NVD API but is not endorsed or certified by the NVD") and no abuse of the rate limit; we stay at 5 requests per 30 s without a key and 50 with one | Only a software **name and version** as a CPE name (for example `cpe:2.3:a:openbsd:openssh:6.6.1:p1:...`), never a domain, IP address, user or scan id. The optional `NVD_API_KEY` is sent only in the `apiKey` header and is never logged |
| **OSV**, Open Source Vulnerabilities (Google), `api.osv.dev` | Advisories for JavaScript libraries (npm: jQuery, Bootstrap, React, AngularJS/Angular, Vue, Lodash, Moment) | At scan time, same layer and cache | OSV's API is free to use; the advisories come from their sources and are mostly CC-BY 4.0 (GitHub Advisory Database) and similar open licences, which require attribution (given here) | Only a package **name, ecosystem and version** |
| **endoflife.date** | Release and end-of-support dates for Ubuntu, Debian, CentOS, RHEL, PHP, nginx, Apache, MySQL, MariaDB, WordPress, Tomcat and others | **Not at scan time.** A developer runs `backend/tools/update_eol.py` and commits the generated `app/data/eol.json` | The project's source is MIT-licensed (checked 2026-11-25); the site does not state a separate licence for its data, so we treat the data as covered by the same MIT terms and keep this notice: *endoflife.date, Copyright (c) endoflife.date contributors, MIT License.* If the licence is ever clarified differently, the file will be regenerated or removed | Nothing (a developer tool; it sends only fixed product names) |
| **crt.sh** (Sectigo), certificate-transparency search | List of subdomain names from public certificates | At scan time (Phase 2) | Public certificate-transparency data; used politely (one request per scan, 6 s timeout) | Only the **domain name** being scanned (public information, needed to look it up) |
| **Nmap `nmap-services`** | The 1,000 most frequent TCP port numbers and port-to-service names (`app/data/top_ports.py`, `app/data/ports.py`) | Generated once by `tools/make_top_ports.py`; the app never downloads it | Nmap Public Source License (NPSL). We use only facts (port numbers, frequencies and names), not Nmap code, and we do not redistribute the Nmap file itself | Nothing |

We do **not** use Wikipedia text (CC BY-SA) or any other source with share-alike terms.

## Python and JavaScript packages

Backend: only the standard library plus the packages already listed in `backend/requirements.txt` (including `dnspython`, ISC licence, pinned). Phase 3A added no new package. Two-factor sign-in added two, both pinned and used only on this server (nothing is sent anywhere): `cryptography` 51.0.1 (Apache-2.0 or BSD-3-Clause), to encrypt authenticator secrets, and `segno` 1.6.6 (BSD-3-Clause), to draw the setup QR code. Frontend: React, lucide-react (ISC) and Vite (MIT), unchanged.

## Used in Phase 3B (Nuclei, off by default)

| Item | Licence | What we use | Notes |
|---|---|---|---|
| **Nuclei** (ProjectDiscovery), `projectdiscovery/nuclei` | MIT, Copyright (c) ProjectDiscovery, Inc. | ONE pinned binary, **v3.11.1** (released 2026-08-08), downloaded by `backend/tools/install_nuclei.py` from the fixed GitHub release URL and installed outside the repository | The zip's SHA-256 must equal the pin in `app/data/engines.lock.json` (Windows `bb6cb9ff...ff9d2`, Linux `ea63d4ae...35ab6`, both equal to the release's `checksums.txt`) and the extracted binary's hash is pinned too and re-checked before every run |
| **nuclei-templates** (ProjectDiscovery), `projectdiscovery/nuclei-templates` | MIT | **3,948 templates** vendored as they are into `backend/app/data/nuclei/templates/` from tag **v10.5.2**, commit `5442582a875f96887bfe403c6de562de460897e7`, with their `LICENSE.md` and a `MANIFEST.json` of SHA-256 hashes. Only templates that passed our validator in the categories exposures (466), exposed-panels (1,545), misconfiguration (814), technologies (839) and CVEs (284) | Templates are never downloaded at scan time and are never modified. The licence text is kept next to them (the MIT notice must travel with copies) |

What is sent: Nuclei only ever talks to the verified website of the scan, through the local egress proxy, at that scan's one pinned IP. Nothing is sent to ProjectDiscovery (no cloud, no update checks, no OAST/interactsh servers).

## WordPress vulnerability data (Wordfence Intelligence v3) and CVE data (MITRE)

| Source | What we use | Where it is used | Terms | What is sent |
|---|---|---|---|---|
| **Wordfence Intelligence**, Defiant Inc., `www.wordfence.com` (vulnerability data feed v3, "production" feed) | Published vulnerabilities in WordPress core, plugins and themes: affected version ranges, patched versions, CVE id, CVSS score, title, short description, and the link to each record | **Not at scan time.** A separate low-priority process (`python -m app.cli.wordfence_refresh`, started by the monitor role) downloads the whole public feed **at most once a day** (a failed attempt is retried after 6 hours; **a 429 / 503 stops everything**: one request per run, never a retry, the wait Wordfence asked for is stored and no request is made by anyone before it, without a Retry-After the wait is 1 hour then 2, 4, ... at most a day; only one download at a time across processes; every request is written to `wp_feed_log` without the key), only when it changed (ETag / Last-Modified), stream-parses it in memory (over 100 MB, never written to disk) and stores compact rows in `wp_vulnerabilities`. A scan only reads those rows | Free for personal **and commercial** use with an API key from a wordfence.com account (Wordfence's launch announcement and v3 feed documentation, read 2026-12-02; the full current terms, updated 2026-01-26, must be read by the account holder before launch: `https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/`). **Attribution is required**: a link to the record, Defiant's copyright notice and licence text, and (where a record carries it) the MITRE copyright. The API key must stay confidential | **Nothing about any website or customer.** The request is a plain download of the public feed. The key (`WORDFENCE_API_KEY`, only in `backend/.env`) goes only in the `Authorization: Bearer` header to `www.wordfence.com` (a fixed host in `vuln_sources.py`), and is never logged, stored or shown |
| **MITRE CVE** (The MITRE Corporation), `cve.org` | CVE ids and descriptions that Wordfence records carry | Same records | CVE Terms of Use: perpetual, royalty-free licence with the MITRE copyright notice kept. The notice is shown wherever a record that carries it is shown | Nothing |

**How the attribution is shown (required, tested):** every vulnerability listed in a WordPress finding is a link to its Wordfence record; under the findings panel, in the report and in the PDF (the report's print view) a block shows *"Vulnerability data: ... Copyright 2012-... Defiant Inc."* with the licence text and the link to the Wordfence Intelligence terms, plus the MITRE copyright and the CVE Terms of Use link when a record carries them. The notices are stored with each record exactly as the feed gives them; when a record carries none, the standard Defiant line and the terms link are still shown.

We do **not** use WPScan (its terms bar storing or caching its data and using it in a competing service, and commercial use needs a quoted Enterprise contract) or Patchstack (custom contract). NVD is not used for WordPress at scan time; a cross-check of Wordfence's CVE ids against NVD is part of the accuracy audit (phase 4).

## Updating this file

Any change that adds a data source, a package or a service updates this table in the same commit, with the licence and what is sent.
