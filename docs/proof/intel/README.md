# Proof: exploit data (CISA KEV, EPSS), Fix first, and "Report a wrong result"

Data is real: the scanme.nmap.org scan (d37166b0) replayed through the current vulnerability engine with the live CISA KEV list (1810 entries, catalogue 2026.11.30) and live EPSS scores. The screenshots use the real app with a mocked API transport (no login, no credentials).

- `scanme-replay.txt`: which findings are on the CISA list, with EPSS (command: `python -m app.cli.replay_findings --scan-id d37166b0-823c-4914-be6f-ebce1ebb9239`). Result: **2 of 100** CVE findings are on KEV: CVE-2021-40438 (EPSS 100%) and CVE-2024-38475 (EPSS 78%), both under "Needs checking" because Ubuntu backports fixes.
- `fix-first-light.png`, `fix-first-dark.png`, `fix-first-mobile.png`: the "Fix first" list.
- `needs-checking-kev-first-*.png`: KEV findings first inside Needs checking, with EPSS and CVSS chips.
- `report-top.png`: the report with Fix first above "Problems to fix (6)"; the score (C, 73/100) and counts are unchanged.
- `dashboard-*.png`: the dashboard card with the "actively exploited" line.
- `finding-kev-details-and-reported.png`, `report-a-wrong-result-form.png`: a finding with its exploit data, the "Reported" status, and the report form.
- `report-flow.txt`: a report submitted by an owner and reviewed by an administrator, step by step (`pytest -s tests/test_intel_proof_flow.py`).
- `admin-review-list.png`, `admin-exploit-data.png`: the admin review list and the exploit data panel.
