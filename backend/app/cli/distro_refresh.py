"""Refresh Ubuntu's official security data (the bulk file, only when it changed).

    python -m app.cli.distro_refresh            # refresh now (about 66 MB, several minutes of CPU the first time)
    python -m app.cli.distro_refresh --status   # show the state only

The monitor role starts this in a separate low-priority process once a day, so the scan and monitoring work stay responsive. Nothing is written to disk
except the database rows; a failed or partial download changes nothing. Nothing about any website is sent (the request is a plain download of a public file).
"""
import argparse
import json
import sys

from app.db.session import SessionLocal
from app.services import distro_data


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--status", action="store_true")
    args = parser.parse_args(argv)
    with SessionLocal() as db:
        if not args.status:
            result = distro_data.refresh_ubuntu(db)
            print("Ubuntu security data:", "ok, " + ("changed, " if result.get("changed") else "unchanged, ") + f"{result.get('records')} records" if result["ok"] else f"FAILED ({result['reason']}); the old data is kept")
            if not result["ok"]:
                print(json.dumps(distro_data.state_view(db), indent=1))
                return 2
        print(json.dumps(distro_data.state_view(db), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
