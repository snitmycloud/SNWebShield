"""Refresh the exploit data now (CISA KEV and FIRST EPSS) and show its state.

    python -m app.cli.intel            # show the state only
    python -m app.cli.intel --refresh  # refresh both now (contacts www.cisa.gov and api.first.org; only CVE ids are sent)

The monitor role does this by itself once a day; this is for a first load, a check, or after an outage.
"""
import argparse
import json
import sys

from app.db.session import SessionLocal
from app.services import intel


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args(argv)
    status = 0
    with SessionLocal() as db:
        if args.refresh:
            for name, result in (("KEV", intel.refresh_kev(db)), ("EPSS", intel.refresh_epss(db))):
                print(f"{name}: {'ok, ' + str(result.get('records')) + ' records' if result['ok'] else 'FAILED (' + result.get('reason', '?') + '); the old data is kept'}")
                status = status or (0 if result["ok"] else 2)
        print(json.dumps(intel.source_states(db), indent=1))
    return status


if __name__ == "__main__":
    sys.exit(main())
