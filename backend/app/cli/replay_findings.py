"""Replay a stored scan through the CURRENT vulnerability engine and show which findings are on the CISA KEV list, with their EPSS scores.

    python -m app.cli.replay_findings --scan-id <id> [--out findings.json]

Development tool (refuses in production). It does not scan anything: it takes the ports, banners and headers the scan stored, asks NVD (through the
cache) about the identified software, then looks up KEV and EPSS. Only product names with versions and CVE ids leave the machine. Nothing is saved to
the scan. With --out it also writes the findings in the shape the API returns them, with their exploit data (for screenshots and tests).
"""
import argparse
import asyncio
import json
import sys
from pathlib import Path

from app.db.session import SessionLocal
from app.models.scan import Scan
from app.models.website import Website
from app.services import engine_vulns, intel, scoring
from app.services.detect_runner import ScanContext, ScanState


class _Guard:
    def check(self):
        pass


def main(argv=None) -> int:
    from app.core import environment
    if environment.refuse_in_production("replay_findings"):
        return 3
    from app.cli import cve_audit
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scan-id", required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    with SessionLocal() as db:
        scan = db.get(Scan, args.scan_id)
        if scan is None or scan.status not in ("completed", "incomplete"):
            print("That scan was not found or has not finished.")
            return 2
        site = db.get(Website, scan.website_id)
        state = ScanState()
        state.probes, state.technologies = cve_audit.probes_and_technologies(db, scan)
        result = asyncio.run(engine_vulns.VulnerabilityEngine().run(ScanContext(scan_id="replay", domain=site.domain, ip="203.0.113.1", sessions=SessionLocal), state, _Guard()))
        found = [f for f in result.findings if f.kind == "vulnerability" and f.cve_id]   # the "N more not listed" lines have no CVE
        intel.refresh_epss(db, only_missing=True)   # EPSS for CVEs the stored scan did not have
        info = intel.annotate(db, [f.cve_id for f in found])
        print(f"Replay of scan {args.scan_id[:8]} on {site.domain}: engine {result.state}; {len(found)} CVE findings; dropped by conditions "
              f"{result.detail.get('dropped_by_condition')}, relabelled {result.detail.get('applies_only_in_specific_setups')}.")
        listed = [f for f in found if info.get(f.cve_id, {}).get("kev_status") == "listed"]
        print(f"KEV list: {intel.source_states(db)['kev']['records']} records (version {intel.source_states(db)['kev']['version']}). "
              f"On the CISA list: {len(listed)} of {len(found)} findings.\n")
        print(f"{'CVE':16} {'KEV':4} {'EPSS':>6}  {'sev':8} {'confidence':10} title")
        for f in sorted(found, key=lambda x: (info[x.cve_id]["kev_status"] != "listed", -(info[x.cve_id]["epss"] or {}).get("score", -1), x.title)):
            i = info[f.cve_id]
            epss = f"{(i['epss'] or {}).get('score', 0) * 100:.1f}%" if i["epss"] else "n/a"
            if i["kev_status"] == "listed" or (i["epss"] or {}).get("score", 0) >= 0.5:
                print(f"{f.cve_id:16} {'YES' if i['kev_status'] == 'listed' else '-':4} {epss:>6}  {f.severity:8} {f.confidence:10} {f.title[:60]}")
        print("\n(only CISA-listed findings and findings with EPSS of 50% or more are listed above)")
        if args.out:
            rows = []
            for n, f in enumerate(result.findings, 1):
                d = f.as_dict()
                d.update(id=n, intel=info.get(f.cve_id), state={"status": "open"}, recheckable=False)
                rows.append(d)
            rows.sort(key=lambda d: ((d["intel"] or {}).get("kev_status") != "listed", ["critical", "high", "medium", "low", "info"].index(d["severity"]), d["group"] != "findings", -(d["cvss_score"] or 0)))
            summary = scoring.summarize(rows)
            summary["kev"] = {"confirmed": sum(1 for d in rows if (d["intel"] or {}).get("kev_status") == "listed" and d["confidence"] == "confirmed"),
                              "possible": sum(1 for d in rows if (d["intel"] or {}).get("kev_status") == "listed" and d["confidence"] != "confirmed")}
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps({"domain": site.domain, "findings": rows, "summary": summary}, indent=1, default=str) + "\n", encoding="utf-8")
            print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
