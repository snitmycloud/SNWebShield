"""Turn Nessus / OpenVAS exports into a ground truth file for the benchmark.

    python -m app.cli.import_ground_truth --target scanme.nmap.org --nessus export.nessus --openvas report.xml --csv export.csv

Writes data/ground_truth/<target>.json. Findings both tools report become one entry (sources joined); each entry is "present".
Edit the file by hand afterwards: set "status" to "absent" for something that is known NOT to be there, or "disputed" for a disagreement.
No new package: standard-library XML and CSV only; XML with a DOCTYPE or entities is refused.
"""
import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from app.services import benchmark

ROOT = Path(__file__).resolve().parents[3]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", required=True)
    parser.add_argument("--nessus", action="append", default=[], type=Path)
    parser.add_argument("--openvas", action="append", default=[], type=Path)
    parser.add_argument("--csv", action="append", default=[], type=Path)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "data" / "ground_truth")
    parser.add_argument("--keep-info", action="store_true", help="keep informational entries (dropped by default)")
    args = parser.parse_args(argv)
    entries = []
    try:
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
    except benchmark.BenchmarkError as error:
        print(f"Could not import: {error}")
        return 2
    print(f"Wrote {out} with {len(data['entries'])} entries from {', '.join(sources)}. Edit it to mark entries absent or disputed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
