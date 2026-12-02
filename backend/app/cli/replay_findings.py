"""Replay a stored scan through the CURRENT vulnerability engine, before and after the distribution data, and show what changed.

    python -m app.cli.replay_findings --scan-id <id> [--out findings.json]

Development tool (refuses in production). It does not scan anything: it takes the ports, banners and headers the scan stored, asks NVD (through the cache)
about the identified software, then looks up CISA KEV, EPSS and (for Ubuntu servers) Ubuntu's security data. Nothing is saved to the scan. Only product
names with versions and CVE ids leave the machine.
  BEFORE = the engine as it was (Ubuntu data switched off): the backport doubt keeps nearly everything under "Needs checking".
  AFTER  = with Ubuntu's data: fixed / not affected are resolved, affected ones are confirmed, the rest stay under "Needs checking".
With --out the AFTER findings are written in the shape the API returns them (for screenshots and tests).
"""
import argparse
import asyncio
import json
import sys
from pathlib import Path

from app.db.session import SessionLocal
from app.models.scan import Scan
from app.models.website import Website
from app.services import distro_data, engine_vulns, intel, scoring
from app.services.detect_runner import ScanContext, ScanState


class _Guard:
    def check(self):
        pass


def _run(db, scan, site, probes, technologies, with_distro: bool):
    state = ScanState()
    state.probes, state.technologies = probes, technologies
    original = distro_data.fresh
    if not with_distro:
        distro_data.fresh = lambda *a, **k: False
    try:
        return asyncio.run(engine_vulns.VulnerabilityEngine().run(ScanContext(scan_id="replay", domain=site.domain, ip="203.0.113.1", sessions=SessionLocal), state, _Guard()))
    finally:
        distro_data.fresh = original


def _fix_first(findings, info):
    rows = [f for f in findings if f.cve_id and info.get(f.cve_id, {}).get("kev_status") == "listed"]
    return sorted(rows, key=lambda f: (f.confidence != "confirmed", -(info[f.cve_id]["epss"] or {}).get("score", -1)))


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
        probes, technologies = cve_audit.probes_and_technologies(db, scan)
        before = _run(db, scan, site, probes, technologies, with_distro=False)
        after = _run(db, scan, site, probes, technologies, with_distro=True)
        intel.refresh_epss(db, only_missing=True)
        cves = lambda result: [f for f in result.findings if f.kind == "vulnerability" and f.cve_id]
        b, a = cves(before), cves(after)
        info = intel.annotate(db, [f.cve_id for f in b] + [f.cve_id for f in a] + [r["cve"] for r in after.detail.get("resolved_by_distro", [])])
        d = after.detail["distro"]
        resolved = after.detail["resolved_by_distro"]
        print(f"Replay of scan {args.scan_id[:8]} on {site.domain}. Ubuntu data: {distro_data.state_view(db)['ubuntu']['records']} records, fresh={distro_data.fresh(db)}.\n")
        print(f"BEFORE (Ubuntu data off): {len(b)} CVE findings: confirmed {sum(f.confidence == 'confirmed' for f in b)}, possible (Needs checking) {sum(f.confidence != 'confirmed' for f in b)}.")
        print(f"AFTER  (Ubuntu data on):  {len(a)} CVE findings shown + {len(resolved)} resolved by Ubuntu.")
        print(f"   still Needs checking: {sum(f.confidence != 'confirmed' for f in a)}  (package version not visible: {d['version_unknown']}, no Ubuntu data for it: {d['unknown']})")
        print(f"   confirmed by Ubuntu's data (affected / no fix / Pro-only): {sum(f.confidence == 'confirmed' for f in a)}")
        print(f"   resolved: fixed {sum(r['status'] == 'fixed' for r in resolved)}, not affected {sum(r['status'] == 'not_affected' for r in resolved)}")
        print(f"   lookups to Ubuntu's website: {d['fallback_requests']} ({d.get('fallback_failed', 0)} failed or timed out; budget left unused for {d['budget_exhausted']} CVEs); dropped by NVD conditions: {after.detail.get('dropped_by_condition')}")
        for label, found in (("BEFORE", b), ("AFTER", a)):
            print(f"\nFix first ({label}):")
            for f in _fix_first(found, info) or []:
                i = info[f.cve_id]
                print(f"   {f.cve_id}  EPSS {(i['epss'] or {}).get('score', 0) * 100:.0f}%  {'confirmed' if f.confidence == 'confirmed' else 'may apply'}  {f.title[:55]}")
            if not _fix_first(found, info):
                print("   (none)")
        kev_resolved = [r for r in resolved if info.get(r["cve"], {}).get("kev_status") == "listed"]
        if kev_resolved:
            print("\nCISA-listed but resolved by Ubuntu (still visible under Resolved by Ubuntu):")
            for r in kev_resolved:
                print(f"   {r['cve']}  {r['status']}: {r['reason']}")
        if args.out:
            rows = []
            for n, f in enumerate(after.findings, 1):
                item = f.as_dict()
                item.update(id=n, intel=info.get(f.cve_id), state={"status": "open"}, recheckable=False)
                rows.append(item)
            rows.sort(key=lambda r: ((r["intel"] or {}).get("kev_status") != "listed", ["critical", "high", "medium", "low", "info"].index(r["severity"]), r["group"] != "findings", -(r["cvss_score"] or 0)))
            summary = scoring.summarize(rows)
            summary["kev"] = {"confirmed": sum(1 for r in rows if (r["intel"] or {}).get("kev_status") == "listed" and r["confidence"] == "confirmed"),
                              "possible": sum(1 for r in rows if (r["intel"] or {}).get("kev_status") == "listed" and r["confidence"] != "confirmed")}
            res_rows = [{**r, "intel": info.get(r["cve"])} for r in resolved]
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps({"domain": site.domain, "findings": rows, "summary": summary, "resolved_by_distro": res_rows, "distro": d}, indent=1, default=str) + "\n", encoding="utf-8")
            print(f"\nWrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
