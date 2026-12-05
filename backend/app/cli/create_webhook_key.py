"""Create the webhook encryption key (WEBHOOK_ENCRYPTION_KEY) in backend/.env, once. Separate from the two-factor key.

    python -m app.cli.create_webhook_key

It writes the key into the file and NEVER prints it, and never replaces an existing key (stored webhooks would become unreadable).
Back it up separately from the database (docs/RUNBOOK.md). Restart the app afterwards.
"""
import argparse
import sys

from app.cli.create_mfa_key import ENV_FILE, create

NAME = "WEBHOOK_ENCRYPTION_KEY"


def main(argv=None) -> int:
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args(argv)
    if not create(ENV_FILE, NAME):
        print(f"{NAME} is already set in {ENV_FILE}. Nothing was changed.")
        return 1
    print(f"{NAME} was added to {ENV_FILE} (not shown). Back it up separately from the database, then restart the app.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
