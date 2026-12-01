"""Make a ground truth file for the benchmark.

    python -m app.cli.import_ground_truth --target scanme.nmap.org --nmap scan.xml      # open ports and versions from: nmap -sV -oX scan.xml
    python -m app.cli.import_ground_truth --target scanme.nmap.org --template           # a commented file to fill in by hand (web findings)
    python -m app.cli.import_ground_truth --target scanme.nmap.org --nessus export.nessus --openvas report.xml --csv export.csv   (later)

Writes data/ground_truth/<target>.json. `--nmap` keeps any hand-written entries already in the file and replaces its ports section.
Nessus/OpenVAS: findings both tools report become one entry (sources joined); each is "present". Edit the file by hand afterwards:
set "status" to "absent" for something known NOT to be there, or "disputed" for a disagreement.
No new package: standard-library XML and CSV only; XML with entities or a DOCTYPE internal subset is refused.
The Nmap file is made by YOU from your own computer; this command only reads it and contacts nothing.
"""
import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from app.services import benchmark

ROOT = Path(__file__).resolve().parents[3]


def write_template(args) -> int:
    out = args.out_dir / f"{args.target.strip().lower()}.json"
    if out.exists():
        print(f"{out.name} already exists; it was not changed. Move it away first if you want a fresh template.")
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(benchmark.template_text(args.target, f"{datetime.now(UTC):%Y-%m-%d}"), encoding="utf-8")
    print(f"Wrote the template {out}. Open it and fill in what you know.")
    return 0


def import_nmap(args) -> int:
    parsed = benchmark.import_nmap_xml(args.nmap)
    if not parsed["ports"]:
        print("The Nmap file lists no open ports.")
        return 1
    out = args.out_dir / f"{args.target.strip().lower()}.json"
    base = benchmark.load_truth(out) if out.exists() else {"entries": [], "source": ""}
    data = benchmark.validate_truth({"target": args.target, "source": base["source"] or "nmap", "generated": f"{datetime.now(UTC):%Y-%m-%d}",
                                     "scanned_ports": parsed["scanned_ports"], "entries": base["entries"], "ports": parsed["ports"]})
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out}: {len(data['ports'])} open ports (Nmap {parsed['nmap_version']}), {len(data['entries'])} hand-written entries kept.")
    return 0


def import_scanners(args) -> int:
    entries = []
    for path in args.nessus:
        entries += benchmark.import_export(path, "nessus")
    for path in args.openvas:
        entries += benchmark.import_export(path, "openvas")
    for path in args.csv:
        entries += benchmark.import_export(path)
    if not args.keep_info:
        entries = [e for e in entries if e["severity"] != "info"]
    if not entries:
        print("No findings found in those files.")
        return 1
    sources = sorted({e["source"] for e in entries})
    out = args.out_dir / f"{args.target.strip().lower()}.json"
    data = benchmark.write_truth(out, args.target, entries, "+".join(sources), f"{datetime.now(UTC):%Y-%m-%d}")
    print(f"Wrote {out} with {len(data['entries'])} entries from {', '.join(sources)}. Edit it to mark entries absent or disputed.")
    return 0


def main(argv=None) -> int:
    from app.core import environment
    if environment.refuse_in_production("import_ground_truth"):
        return 3
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", required=True)
    parser.add_argument("--nmap", type=Path)
    parser.add_argument("--template", action="store_true")
    parser.add_argument("--nessus", action="append", default=[], type=Path)
    parser.add_argument("--openvas", action="append", default=[], type=Path)
    parser.add_argument("--csv", action="append", default=[], type=Path)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "data" / "ground_truth")
    parser.add_argument("--keep-info", action="store_true", help="keep informational entries (dropped by default)")
    args = parser.parse_args(argv)
    try:
        if args.template:
            return write_template(args)
        if args.nmap:
            return import_nmap(args)
        return import_scanners(args)
    except benchmark.BenchmarkError as error:
        print(f"Could not import: {error}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
