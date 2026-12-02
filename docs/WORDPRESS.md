# WordPress plugins, themes and core

Phases 1-3 (branch `feat/wordpress`, migration 0026). Phase 4 (measure on a verified site: sncyberacademy.com) waits for its verification.

## What a scan does
1. **Detection (passive, safe)**: `services/wp_detect.py`. From the home page the scan already fetched: WordPress signals (generator tag, `wp-content`, the REST link), plugin and theme slugs from `/wp-content/plugins/<slug>/` and `/wp-content/themes/<slug>/` paths **on the scanned site only**, their `?ver=` values, and the core version where the page declares it. Then a few single GETs of public files on the verified site, through the scan's one pinned IP: `/feed/` and `/readme.html` (core version, only if the page did not show it), each seen plugin's `readme.txt` ("Stable tag") and each seen theme's `style.css` header (and a child theme's parent).
   - Never: probing a list of popular plugins (decided: passive only for now), guessing names, logging in, submitting forms, following redirects, contacting another host.
   - Limits: at most 120 requests, 60 plugins and 10 themes per scan, 4 at a time, cancellable. If a limit is reached the step says **"could not check"** (never a clean result).
   - Everything from the site is untrusted: slugs must match `[a-z0-9][a-z0-9._-]{0,99}` before they can become part of a path, versions are validated, names have markup removed. A file counts only when its content looks right (a site that answers 200 to everything gives no version).
2. **Data**: `services/wordfence_data.py` and `python -m app.cli.wordfence_refresh`. The Wordfence Intelligence v3 production feed, downloaded at most once a day in a separate low-priority process, streamed and parsed in memory, **429 / 503: one request per run, never a retry**; the wait Wordfence asked for (Retry-After as seconds or a date, up to 24 h; without it 1 hour, then 2, 4, ... up to a day) is stored and **no request is made before it, by the command line or the monitor** (the command says "Wordfence asked us to wait until HH:MM"); **only one download at a time** across processes (a database lease that expires if its holder dies); every request is written to `wp_feed_log` (time, who, process, outcome, Retry-After; never the key), shown by `wordfence_refresh --status`; all-or-nothing, a feed that shrinks to under half is refused. Needs `WORDFENCE_API_KEY` in `backend/.env`. Data older than 14 days, or never loaded: the step is **could not check**.
3. **Matching**: `services/wp_match.py`, versions compared the WordPress way (`services/wpversion.py`).
   - **Confirmed**: the version comes from the software's own file (readme.txt, style.css, generator tag, feed, readme.html), no other source contradicts it, it lies in a published affected range, and the record has a score.
   - **Needs checking**, with a label: a number taken only from a file address ("Version taken from a file address"), sources that disagree ("Versions disagree"), a range we cannot read, a record with no score, or an unknown version while vulnerabilities exist for some versions ("Version not visible"). Never "safe", never "confirmed" on a guess.
   - **One finding per plugin / theme / core, scored once**, vulnerabilities listed inside. Severity: the highest; **Critical** if any CVE is on the CISA KEV list. Informational records are never matched.
   - **Fix text**: "update to version Y or later", Y = the smallest version that fixes all the affected records; if one has no fix, "remove it, or replace it with a maintained alternative".
   - An Info line "WordPress found: version ..., N plugins, M themes" lists every component, its version, where the version was read from and its status, so nothing we looked at is silent.
4. **Exploit data**: KEV and EPSS for the CVE ids inside a plugin finding (CISA-listed if any is, the highest EPSS score, "unavailable" if any data is missing); the Fix first list and the website's KEV counts include them.
5. **Attribution** (licence): the record link on every listed vulnerability, and under the findings, in the report and in the PDF the Defiant notice and licence, the MITRE copyright where it applies, the terms link. See `docs/THIRD_PARTY.md`.

## Not done yet
- A recheck of one WordPress finding (a rescan is needed).
- Crawling inner pages (only the home page's assets are seen), plugin names the home page does not load, premium plugins that Wordfence does not list (they stay "no records", which is not "safe": the inventory line lists them).
- Phase 4: the measurement on a verified site, and the NVD cross-check of Wordfence's CVE ids.
