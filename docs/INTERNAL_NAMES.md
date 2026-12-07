# Internal names, rename later

The product is **Cyberssn** (domain cyberssn.com, company SNIT). It was called SNwebshield. The names below still use the old one **on purpose**: renaming them could break the running app, lose data or sign people out, and none is product wording a customer reads on a page, in an email or in a report.

The name itself lives in one file, `backend/app/brand.json` (`BRAND_NAME`, `BRAND_SHORT` and `SITE_DOMAIN` override it). The next rename is that file, plus the link-preview image (`node tools/make_og_image.mjs` in `frontend`) and the documents. A new verification prefix goes into `verifyPrefix`, and the previous one moves to `oldVerifyPrefixes` so that verified websites stay verified.

## Not renamed

| What | Where |
| --- | --- |
| Folders | `C:\SNWebShield-Local`, `C:\SNWebShield-Run`, `%USERPROFILE%\SNWebShield-Private`, `%USERPROFILE%\SNWebShield-Backups` |
| Database file and backup file names | `snwebshield_dev.db`, `snwebshield-before-update-*`, `snwebshield-before-copy-*` |
| Scheduled task and Linux service | `SNWebShield-Supervisor`, `deploy/systemd/snwebshield.service` |
| Firewall rules | `SNWebShield-Nuclei-dev-block`, `SNWebShield-ZAP-dev-block` (and their Linux markers) |
| Repository, packages, loggers | GitHub `snitmycloud/SNWebShield`, `snwebshield-frontend`, loggers `snwebshield.*` |
| `.env` variable names and cookie names | unchanged |
| Sign-in token issuer and audience, health `service` value | `snwebshield-api`, `snwebshield-admin` |
| Browser storage and events | theme key `snwebshield-theme`, `snwebshield:session-expired` |
| Stored data keys | finding source `snwebshield` (shown as "Cyberssn checks") |
| Page marker for the price check | `<meta name="snwebshield-prices">` |
| Webhook header names | `X-SNWS-*` (receivers check these) |
| Old verification prefix | `snwebshield` is accepted for websites verified before the rename |

## Old name that can still be seen

- Scans and reports **stored before the rename** keep the wording they were written with (a branded report hides it).
- Authenticator apps keep the label they saved when 2FA was set up; codes work as before. Set 2FA up again to get the new label.
- Scripts and developer messages mention folder, task and rule names as above.
- The contact email and GitHub account are unchanged.
- Historical documents are records and were not rewritten: `SNWEBSHIELD_SPEC.md`, `AUDIT_MATRIX.md`, earlier benchmark and proof files, git history and tags. `CLAUDE.md` (the working rules) was not edited.
