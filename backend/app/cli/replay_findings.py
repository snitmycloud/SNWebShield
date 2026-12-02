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


def full_summary(stored_other, replayed) -> dict:
    """The website score the customer would see: every finding the stored scan has from the OTHER checks (lifecycle, HTTPS, headers, exposure...)
    plus the replayed vulnerability findings. (The replay only re-runs the vulnerability engine; scoring only its findings would hide the rest.)"""
    pick = lambda f: {"severity": f["severity"] if isinstance(f, dict) else f.severity, "confidence": f["confidence"] if isinstance(f, dict) else f.confidence}
    rows = [pick(f) for f in list(stored_other) + list(replayed)]
    out = scoring.summarize(rows)
    out["steps"] = [f"{level}: {out['counts'][level]} x {out['weights'][level]} = {out['counts'][level] * out['weights'][level]}" for level in ("critical", "high", "medium", "low")]
    out["penalty"] = sum(out["counts"][l] * out["weights"][l] for l in out["weights"])
    return out


def _fix_first(findings, info):
    rows = [f for f in findings if f.cve_id and info.get(f.cve_id, {}).get("kev_status") == "listed"]
    return sorted(rows, key=lambda f: (f.confidence != "confirmed", -(info[f.cve_id]["epss"] or {}).get("score", -1)))


def main(argv=None) -> int:
    from app.core import environment
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")      # the dash in titles must survive a redirect to a file on Windows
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
        from sqlalchemy import select
        from app.models.scan import ScanFinding
        stored_other = [f for f in db.scalars(select(ScanFinding).where(ScanFinding.scan_id == scan.id)) if f.kind != "vulnerability"]
        vuln = lambda result: [f for f in result.findings if f.kind == "vulnerability"]      # CVE findings, the grouped finding and the "more issues" lines
        before_summary, after_summary = full_summary(stored_other, vuln(before)), full_summary(stored_other, vuln(after))
        d = after.detail["distro"]
        resolved = after.detail["resolved_by_distro"]
        print(f"Replay of scan {args.scan_id[:8]} on {site.domain}. Ubuntu data: {distro_data.state_view(db)['ubuntu']['records']} records, fresh={distro_data.fresh(db)}.\n")
        print(f"BEFORE (Ubuntu data off): {len(b)} CVE findings: confirmed {sum(f.confidence == 'confirmed' for f in b)}, possible (Needs checking) {sum(f.confidence != 'confirmed' for f in b)}.")
        print(f"AFTER  (Ubuntu data on):  {len(a)} CVE findings shown + {len(resolved)} resolved or not applicable.")
        print(f"   still Needs checking: {sum(f.confidence != 'confirmed' for f in a)}  (package version not visible: {d['version_unknown']}, no Ubuntu data for it: {d['unknown']})")
        print(f"   unpatched according to Ubuntu (no fix / fix only in Pro / older than the fix): {d['confirmed']}, counted ONCE in a grouped finding per product")
        comp = after.detail.get("components", {})
        print(f"   by part: client tools {comp.get('client', 0)}, only if a feature is configured {comp.get('configured', 0)}, dropped as not applicable {comp.get('not_applicable', 0)}")
        for g in (f for f in after.findings if f.check_id.startswith("cve-group:")):
            print(f"   GROUPED FINDING [{g.severity.upper()}, scored once]: {g.title}")
            for i in g.details["group"]["items"]:
                print(f"      {i['cve']}  {i['severity']:8}  {i['component'] or 'not classified':14}  {i['label'] or '-'}  ({i['feature'] or 'no feature named'}){'  CISA' if i.get('kev') else ''}")
        print(f"   resolved: fixed {sum(r['status'] == 'fixed' for r in resolved)}, not affected {sum(r['status'] == 'not_affected' for r in resolved)}, not applicable (reviewed rule) {sum(r['status'] == 'not_applicable' for r in resolved)}, condition not met (NVD) {sum(r['status'] == 'condition_not_met' for r in resolved)}")
        print(f"   lookups to Ubuntu's website: {d['fallback_requests']} ({d.get('fallback_failed', 0)} failed or timed out; budget left unused for {d['budget_exhausted']} CVEs); dropped by NVD conditions: {after.detail.get('dropped_by_condition')}")
        print(f"\nWebsite score (all checks: {len(stored_other)} findings from the other checks + the CVE findings above):")
        for label, sm in (("BEFORE", before_summary), ("AFTER", after_summary)):
            print(f"   {label}: confirmed problems {sm['confirmed']} (critical {sm['counts']['critical']}, high {sm['counts']['high']}, medium {sm['counts']['medium']}, low {sm['counts']['low']}), "
                  f"score = max(0, 100 - {sm['penalty']}) = {sm['score']} (grade {sm['grade']})   [{'; '.join(sm['steps'])}]")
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
            summary = after_summary
            summary["kev"] = {"confirmed": sum(1 for r in rows if (r["intel"] or {}).get("kev_status") == "listed" and r["confidence"] == "confirmed"),
                              "possible": sum(1 for r in rows if (r["intel"] or {}).get("kev_status") == "listed" and r["confidence"] != "confirmed")}
            res_rows = [{**r, "intel": info.get(r["cve"])} for r in resolved]
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps({"domain": site.domain, "findings": rows, "summary": summary, "resolved_by_distro": res_rows, "distro": d}, indent=1, default=str) + "\n", encoding="utf-8")
            print(f"\nWrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
