"""Refresh the WordPress vulnerability data (Wordfence Intelligence v3 production feed).

    python -m app.cli.wordfence_refresh            # download now (only if changed; over 100 MB; needs WORDFENCE_API_KEY in backend/.env)
    python -m app.cli.wordfence_refresh --status   # the state, the wait Wordfence asked for, and who made how many requests (never the key)

ONE request per run, never a retry. If Wordfence says "slow down" (HTTP 429 / 503) the wait it asked for (Retry-After) is stored and shown, and until then neither this
command nor the monitor makes any request: the command refuses and says "Wordfence asked us to wait until HH:MM". Only one download can run at a time, across
processes (this command and the monitor share a lease). Every request is written to the request log (time, who, process, outcome, Retry-After; never the key).

The feed is stream-parsed in memory and never written to disk; a failed or partial download changes nothing. Nothing about any website is sent.
Exit codes: 0 done, 2 failed, 3 nothing requested (no key, a wait is active, or another download is running).
"""
import argparse
import json
import sys

from app.db.session import SessionLocal
from app.services import wordfence_data


def _wait_text(result: dict) -> str:
    until = wordfence_data.local_clock(result["until"])
    if result.get("said_nothing"):
        return f"Wordfence rate-limited us without saying how long, so we wait until {until} before asking again."
    seconds = result.get("retry_after_seconds")
    return f"Wordfence asked us to wait until {until}" + (f" (it sent Retry-After: {seconds} seconds)." if seconds is not None else ".")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--trigger", choices=("cli", "monitor"), default="cli", help="who started this run (the monitor passes monitor); shown in the request log")
    args = parser.parse_args(argv)
    with SessionLocal() as db:
        if not args.status:
            result = wordfence_data.refresh(db, trigger=args.trigger)
            if result["ok"]:
                size = f", {result['bytes'] / 1e6:.1f} MB downloaded in {result['seconds']} s (headers, download, parsing and loading together)" if result.get("changed") and result.get("bytes") else ""
                print("WordPress vulnerability data:", "changed" if result.get("changed") else "unchanged", f"{result.get('records')} records{size}")
            elif result["reason"] == "wait":
                print(f"{_wait_text(result)} Nothing was requested.")
                return 3
            elif result["reason"] == "busy":
                print(f"Another download is already running ({result.get('holder')}). Nothing was requested.")
                return 3
            elif result["reason"] == "no_api_key":
                print("No Wordfence API key is set (WORDFENCE_API_KEY in backend/.env). Nothing was requested.")
                return 3
            elif "until" in result:
                print(f"WordPress vulnerability data: FAILED ({result['reason']}); the old data is kept.")
                print(_wait_text(result))
                return 2
            else:
                print(f"WordPress vulnerability data: FAILED ({result['reason']}); the old data is kept")
                return 2
        print(json.dumps({**wordfence_data.state_view(db), "data": wordfence_data.data_facts(db), "requests_last_2_hours": wordfence_data.requests_since(db, 2),
                          "recent_requests": wordfence_data.recent_requests(db, 10)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
