"""Repeatable CVE accuracy check for a finished scan. Run it before a release and after any change to the vulnerability matching.

    python -m app.cli.cve_audit --scan-id <scan id> [--out docs/accuracy/cve-audit-<id>.json]

What it does (only public NVD data is contacted; the only things sent are a product name with a version, and CVE ids):
  1. Rebuilds the software the scan identified (ports, banners, headers, technologies) and what it could tell about the server (distribution, Windows).
  2. For every product, asks NVD for ALL CVEs that mention it, including those where it is only what another product "runs on". This is wider than
     what the scanner asks, so wrong-product cases stay visible. It also asks the way the scanner does (only CVEs where the product is the vulnerable one).
  3. Fetches each CVE by its own id and checks, with a version comparison written separately from the scanner's: the id exists, is not rejected,
     NVD lists the product as vulnerable, the version is inside a listed range, NVD's "running on / with" conditions against what we know about the
     server, and the score against NVD's primary score.
  4. Compares with what the scanner would show. `engine_shows_but_wrong` and `engine_hides_but_valid` must both be empty.
Exit code 0: clean. 4: the scanner shows something the audit says is wrong, or hides something valid. 2: could not run.
Without an NVD key NVD allows 5 requests per 30 seconds, so about 10 minutes per 100 CVEs. Progress is saved after every request and a rerun continues.
"""
import argparse
import json
import os
import time
from datetime import datetime, timezone
import sys
from pathlib import Path

from app.db.session import SessionLocal
from app.models.scan import Scan, ScanPort, ScanTechnology
from app.models.website import Website
from types import SimpleNamespace

from app.services import conditions, cve_audit, distro_data, distro_match, engine_eol, engine_vulns, identify_items, vuln_sources
from app.services.detect_versions import PortProbe, WebPage
from sqlalchemy import select

ROOT = Path(__file__).resolve().parents[3]


def probes_and_technologies(db, scan: Scan) -> tuple[list, list]:
    """The ports/banners/headers and technologies this scan stored, in the form the scanner's vulnerability step works on."""
    probes = []
    for row in db.scalars(select(ScanPort).where(ScanPort.scan_id == scan.id)):
        probe = PortProbe(port=row.port, service=row.service, product=row.product, version=row.version, banner=row.banner or "")
        http = (row.details or {}).get("http")
        if isinstance(http, dict):
            probe.web = WebPage(port=row.port, tls=bool(http.get("over_tls")), status=http.get("status"), headers=http.get("headers") or {}, cookies=http.get("cookies") or [], body="")
        probes.append(probe)
    technologies = [{"name": t.name, "version": t.version, "port": t.port, "evidence": t.evidence, "category": t.category, "source": t.source}
                    for t in db.scalars(select(ScanTechnology).where(ScanTechnology.scan_id == scan.id))]
    return probes, technologies


def items_from_scan(db, scan: Scan) -> list:
    """The software items (with distribution family) exactly as the scanner's vulnerability step would have built them from this scan's stored data."""
    website = db.get(Website, scan.website_id)
    probes, technologies = probes_and_technologies(db, scan)
    return identify_items.collect(website.domain, probes, technologies)


def nvd(params: dict) -> dict:
    data = vuln_sources.http_json("nvd", "GET", "/rest/json/cves/2.0", params=params)
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise vuln_sources.SourceError("malformed")
    return data


def write_atomic(path: Path, text: str) -> None:
    """Write a file so that a reader (or a cut-off run) sees either the old complete file or the new complete one: temp file, then rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


def save(out: Path, state: dict) -> None:
    write_atomic(out, json.dumps(state, indent=1) + "\n")


RETRY_UNREACHABLE = {"on": False}


def audit_distro(item, key: str, cand: dict, done: dict, state: dict, out: Path) -> None:
    """Ubuntu servers: compare the scanner's distro verdict (bulk data plus the budgeted fallback) with the verdict taken independently from Ubuntu's own
    per-CVE record, for every CVE the scanner would consider. Only CVE ids are sent. A hard disagreement fails the audit."""
    if item.family != "ubuntu":
        return
    ids = [c for c in cand["engine"] if (key, c) in done and done[(key, c)]["verdict"] == "ok" and done[(key, c)].get("condition") != "dropped"]
    settled = lambda row: "distro_engine" in row and (row.get("distro_tracker") != "unreachable" or not RETRY_UNREACHABLE["on"])   # rows Ubuntu could not answer are asked again only with --retry-unreachable
    if not ids or all(settled(done[(key, c)]) for c in ids):
        return 0
    resolution = distro_match.resolve_many(SessionLocal, item, ids, engine_eol.load()[1], priority=ids)
    det = resolution.detected
    if det is None:
        return 0
    unreachable = 0
    print(f"  Ubuntu data for {item.display}: release {det.release}, package {det.package}, installed {det.installed or 'not visible'}, data {resolution.data}", flush=True)
    for number, cve in enumerate(ids, 1):
        row = done[(key, cve)]
        if settled(row):
            continue
        verdict = resolution.verdicts.get(cve)
        record = None
        for attempt in range(2):       # ubuntu.com answers 503 now and then; wait and ask again (one request a second at most, see the shared client)
            try:
                record = vuln_sources.http_json("ubuntu_web", "GET", f"/security/cves/{cve}.json")
                break
            except vuln_sources.SourceError:
                time.sleep(3)
        if record is None:      # Ubuntu's site itself answers 503 for some records: say so, never count it as agreement
            tracker = "unreachable"
            unreachable += 1
        else:
            status, fixed, pocket, note = distro_data.parse_cve_record(record, distro_data.CODENAMES[det.release], det.package)
            tracker = distro_match.decide(det, [], SimpleNamespace(status=status, fixed_version=fixed, pocket=pocket, note=note)).status
        engine_status = verdict.status if verdict else "unknown"
        row.update(distro_engine=engine_status, distro_tracker=tracker, distro_agree=cve_audit.compare_distro(engine_status, tracker), distro_installed=det.installed,
                   distro_fixed_in=(verdict.fixed_in if verdict else None), distro_data=resolution.data, engine_shows=bool(row.get("engine_shows")) and engine_status not in distro_match.FIXED_KINDS)
        state["rows"] = list(done.values())
        save(out, state)
        print(f"  distro {number}/{len(ids)} {cve} scanner={engine_status} tracker={tracker} {row['distro_agree']}", flush=True)
    return unreachable


def _run(argv, result: dict) -> int:
    from app.core import environment
    if environment.refuse_in_production("cve_audit"):
        result["reason"] = "refused_in_production"
        return 3
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scan-id", required=True)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--runs-dir", type=Path, help="where each run's log and summary go (default docs/accuracy/runs)")
    parser.add_argument("--retry-unreachable", action="store_true", help="ask Ubuntu again for the CVEs it could not answer in an earlier run")
    args = parser.parse_args(argv)
    RETRY_UNREACHABLE["on"] = args.retry_unreachable
    result["scan_id"] = args.scan_id
    out = args.out or ROOT / "docs" / "accuracy" / f"cve-audit-{args.scan_id[:8]}.json"
    with SessionLocal() as db:
        scan = db.get(Scan, args.scan_id)
        if scan is None or scan.status not in ("completed", "incomplete"):
            print("That scan was not found or has not finished.")
            result["reason"] = "scan_not_found_or_not_finished"
            return 2
        items = [i for i in items_from_scan(db, scan) if i.ecosystem == "cpe" and i.version]
    state = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {"candidates": {}, "rows": []}
    state["scan_id"] = args.scan_id
    done = {(r["product"], r["cve"]): r for r in state["rows"]}
    print(f"{len(items)} products with a version to audit.", flush=True)
    unverified = 0
    try:
        for item in items:
            facts = conditions.facts_for(item.family, item.context_text)
            for vendor, product in item.entry["cpes"]:
                key = f"{vendor}:{product}:{item.version}"
                cpe = engine_vulns.cpe_for(vendor, product, item.version, item.entry.get("split_update", False))
                if key not in state["candidates"]:
                    wide = nvd({"cpeName": cpe, "resultsPerPage": 2000})
                    narrow = nvd({"cpeName": cpe, "resultsPerPage": 2000, "isVulnerable": ""})
                    state["candidates"][key] = {"all": sorted(v["cve"]["id"] for v in wide["vulnerabilities"]), "engine": sorted(v["cve"]["id"] for v in narrow["vulnerabilities"])}
                    save(out, state)
                cand = state["candidates"][key]
                print(f"{item.display} {item.version}: {len(cand['all'])} CVEs mention it, {len(cand['engine'])} where it is the vulnerable one, family={item.family or 'unknown'}", flush=True)
                for number, cve_id in enumerate(cand["all"], 1):
                    if (key, cve_id) in done:
                        continue
                    data = nvd({"cveId": cve_id})
                    record = data["vulnerabilities"][0] if data["vulnerabilities"] else None
                    # what the SCANNER would do with this record: its own parsing, its own condition check, and only what its NVD question returns
                    advisories = engine_vulns.normalize_nvd({"totalResults": 1, "vulnerabilities": [record]}, vendor, product)["advisories"] if record else []
                    advisory = advisories[0] if advisories else None
                    engine_status = conditions.assess(advisory, item.version, facts)["status"] if advisory else "not_used"
                    engine_shows = bool(advisory) and cve_id in cand["engine"] and engine_status != "dropped"
                    row = cve_audit.evaluate(record, cve_id, "", item.version, advisory["score"] if advisory else None, facts, (vendor, product))
                    row.update(product=key, display=item.display, engine_query=cve_id in cand["engine"], engine_shows=engine_shows, engine_condition=engine_status,
                               facts={"os": facts.os, "distro": facts.distro, "libc": facts.libc})
                    done[(key, cve_id)] = row
                    state["rows"] = list(done.values())
                    save(out, state)
                    print(f"  {number}/{len(cand['all'])} {cve_id} {cve_audit.outcome(row)}", flush=True)
                unverified += audit_distro(item, key, cand, done, state, out)
    except vuln_sources.SourceError as error:
        print(f"Stopped: NVD did not answer ({error.reason}). Run the same command again to continue; nothing checked so far is lost.")
        result["reason"] = f"nvd_unavailable:{error.reason}"
        return 2
    if unverified:
        print(f"WARNING: Ubuntu's tracker did not answer for {unverified} CVEs (listed under tracker_unreachable): the scanner's verdict for them could NOT be compared. Run again later to fill the gap.")
    counts = cve_audit.final_counts(state["rows"])
    state["final_counts"] = counts
    save(out, state)
    print(json.dumps(counts, indent=1))
    result["counts"] = counts
    result["unreachable_count"] = len(counts.get("distro", {}).get("tracker_unreachable", []))
    wrong = counts["engine_shows_but_wrong"] or counts["engine_hides_but_valid"] or counts.get("distro", {}).get("hard_disagreements")
    result["reason"] = "disagreements_found" if wrong else ("completed_clean_with_unreachable_tracker_answers" if result["unreachable_count"] else "completed_clean")
    return 4 if wrong else 0


class _Tee:
    """Everything printed goes to the screen and to this run's own log file (flushed per line, so a cut-off run leaves a readable log)."""
    def __init__(self, screen, handle):
        self.screen, self.handle = screen, handle

    def write(self, text):
        self.screen.write(text)
        self.handle.write(text)
        self.handle.flush()
        return len(text)

    def flush(self):
        self.screen.flush()
        self.handle.flush()


def main(argv=None) -> int:
    """One run = one new log file and one summary file (written atomically at the very end, with the exit code and the reason).
    A run that is cut off has a log but no summary, so a missing or old summary can never be mistaken for this run's result."""
    import traceback
    from app.core import environment
    if environment.refuse_in_production("cve_audit"):      # nothing is written in production, not even a log
        return 3
    argv = list(sys.argv[1:] if argv is None else argv)
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--scan-id")
    pre.add_argument("--runs-dir", type=Path)
    pre.add_argument("--out", type=Path)
    known, _ = pre.parse_known_args(argv)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    runs = known.runs_dir or ((known.out.parent / "runs") if known.out else ROOT / "docs" / "accuracy" / "runs")
    base = f"cve-audit-{(known.scan_id or 'unknown')[:8]}-{stamp}"
    runs.mkdir(parents=True, exist_ok=True)
    result = {"scan_id": known.scan_id, "started_at": stamp, "arguments": [a for a in argv if not a.startswith("--scan-id")], "reason": "interrupted"}
    code = 1
    screen = sys.stdout
    with open(runs / f"{base}.log", "w", encoding="utf-8") as log:
        sys.stdout = _Tee(screen, log)
        try:
            code = _run(argv, result)
        except SystemExit as stop:      # argparse errors and the like
            code = int(stop.code) if isinstance(stop.code, int) else 2
            result["reason"] = "bad_arguments"
        except KeyboardInterrupt:
            code, result["reason"] = 130, "interrupted"
        except Exception as error:
            code, result["reason"] = 1, f"crashed:{type(error).__name__}"
            print(traceback.format_exc(limit=3), flush=True)
        finally:
            sys.stdout = screen
    result.update(exit_code=code, finished_at=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), log_file=f"{base}.log")
    write_atomic(runs / f"{base}.summary.json", json.dumps(result, indent=1) + "\n")
    print(f"Run log: {runs / (base + '.log')}\nRun summary: {runs / (base + '.summary.json')}  (exit {code}: {result['reason']})")
    return code


if __name__ == "__main__":
    sys.exit(main())
