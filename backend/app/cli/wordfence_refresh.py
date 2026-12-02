"""Refresh the WordPress vulnerability data (Wordfence Intelligence v3 production feed).

    python -m app.cli.wordfence_refresh            # download now (only if changed; over 100 MB; needs WORDFENCE_API_KEY in backend/.env)
    python -m app.cli.wordfence_refresh --status   # show the state only (never shows the key)

The monitor role starts this in a separate low-priority process, at most once a day. The feed is stream-parsed in memory and never written to disk; a failed or
partial download changes nothing. Nothing about any website is sent. The API key is never printed, logged or stored.
"""
import argparse
import json
import sys

from app.db.session import SessionLocal
from app.services import wordfence_data


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--status", action="store_true")
    args = parser.parse_args(argv)
    with SessionLocal() as db:
        if not args.status:
            result = wordfence_data.refresh(db)
            if result["ok"]:
                print("WordPress vulnerability data:", "changed" if result.get("changed") else "unchanged", f"{result.get('records')} records")
            else:
                print(f"WordPress vulnerability data: FAILED ({result['reason']}); the old data is kept")
                print(json.dumps(wordfence_data.state_view(db), indent=1))
                return 2
        print(json.dumps(wordfence_data.state_view(db), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
