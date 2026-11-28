"""Check every CVE finding of a scan against NVD, independently of the scan engine.

    python -m app.cli.verify_cves --scan-id <id> [--out docs/accuracy/cve-audit-<id>.json]

Asks NVD (through the same rate-limited, address-pinned client as scans) for each CVE id, one at a time, and applies cve_audit.evaluate.
Without an NVD key that is 5 requests per 30 seconds, so 100 ids take about 10 minutes. Progress is saved after every id and a rerun continues.
Only CVE ids are sent to NVD. Nothing about the website is sent.
"""
import argparse
import json
import re
import sys
from pathlib import Path

from sqlalchemy import select

from app.db.session import SessionLocal
from app.models.scan import ScanFinding
from app.services import conditions, cve_audit, vuln_sources

ROOT = Path(__file__).resolve().parents[3]


def cve_findings(scan_id: str) -> list[dict]:
    with SessionLocal() as db:
        rows = db.scalars(select(ScanFinding).where(ScanFinding.scan_id == scan_id, ScanFinding.cve_id.is_not(None)).order_by(ScanFinding.id))
        out = []
        for r in rows:
            title = r.title.lower()
            family = "apache" if "apache" in title else "openssh" if "openssh" in title else None
            version = (r.evidence or "").split("reports ")[-1].rstrip(". ").split(" ")[-1] if r.evidence else ""
            package = re.search(r"as a (Ubuntu|Debian|Red Hat / CentOS) package", r.caveat or "")
            distro_name = {"Ubuntu": "ubuntu", "Debian": "debian", "Red Hat / CentOS": "rhel"}.get(package.group(1)) if package else None
            out.append({"distro": distro_name, "cve": r.cve_id, "family": family, "version": version, "score": r.cvss_score, "port": r.port, "severity": r.severity,
                        "confidence": r.confidence, "affected_range": r.affected_range, "title": r.title})
        return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scan-id", required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    out = args.out or ROOT / "docs" / "accuracy" / f"cve-audit-{args.scan_id[:8]}.json"
    done = {}
    if out.exists():
        done = {r["cve"]: r for r in json.loads(out.read_text(encoding="utf-8")).get("rows", [])}
    findings = cve_findings(args.scan_id)
    print(f"{len(findings)} CVE findings; {len(done)} already checked.", flush=True)
    for number, f in enumerate(findings, 1):
        if f["cve"] in done or f["family"] is None:
            continue
        try:
            data = vuln_sources.http_json("nvd", "GET", "/rest/json/cves/2.0", params={"cveId": f["cve"]})
            items = data.get("vulnerabilities") if isinstance(data, dict) else None
            row = cve_audit.evaluate(items[0] if items else None, f["cve"], f["family"], f["version"], f["score"], conditions.facts_for(f["distro"]))
        except vuln_sources.SourceError as error:
            row = {"cve": f["cve"], "family": f["family"], "version": f["version"], "verdict": "error", "error": error.reason, "hints": []}
        row.update(finding_severity=f["severity"], finding_confidence=f["confidence"], finding_range=f["affected_range"], port=f["port"])
        done[f["cve"]] = row
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"scan_id": args.scan_id, "rows": list(done.values())}, indent=1) + "\n", encoding="utf-8")
        print(f"{number}/{len(findings)} {f['cve']} {row['verdict']}", flush=True)
    rows = list(done.values())
    print(json.dumps(cve_audit.summarize(rows)))
    return 0 if not cve_audit.summarize(rows)["wrong"] else 4


if __name__ == "__main__":
    sys.exit(main())
