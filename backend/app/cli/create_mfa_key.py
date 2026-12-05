"""Create the two-factor encryption key (MFA_ENCRYPTION_KEY) in backend/.env, once.

    python -m app.cli.create_mfa_key

It writes the key into the file and NEVER prints it. It refuses to replace an existing key: replacing it makes every stored authenticator
secret unreadable. Back the key up separately from the database (docs/RUNBOOK.md). Restart the API afterwards.
"""
import argparse
import sys
from pathlib import Path

from cryptography.fernet import Fernet

ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
NAME = "MFA_ENCRYPTION_KEY"


def create(path: Path, name: str = NAME) -> bool:
    """Add the key to `path`. False (nothing changed) when a value is already there."""
    text = path.read_bytes() if path.exists() else b""
    newline = b"\r\n" if b"\r\n" in text else b"\n"
    lines = text.splitlines(keepends=True)
    index = next((i for i, line in enumerate(lines) if line.lstrip(b"\xef\xbb\xbf ").startswith(name.encode() + b"=")), None)
    if index is not None and lines[index].split(b"=", 1)[1].strip():
        return False
    entry = name.encode() + b"=" + Fernet.generate_key() + newline
    if index is not None:
        lines[index] = entry
    else:
        if lines and not lines[-1].endswith((b"\n", b"\r")):
            lines[-1] += newline
        lines.append(entry)
    path.write_bytes(b"".join(lines))
    return True


def main(argv=None) -> int:
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args(argv)
    if not create(ENV_FILE):
        print(f"{NAME} is already set in {ENV_FILE}. Nothing was changed.")
        return 1
    print(f"{NAME} was added to {ENV_FILE} (not shown). Back it up separately from the database, then restart the API.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
