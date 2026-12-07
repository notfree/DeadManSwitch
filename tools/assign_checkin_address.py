"""Allocate an inbound check-in alias from a routing code, not a login secret."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mobile_checkin import normalize_recipient


def allocate(registry, code, domain, port):
    """Return stable Compose settings, with unique loopback port and alias."""
    if not re.fullmatch(r"[a-zA-Z0-9]{5,24}", code):
        raise ValueError("Use a non-secret routing code of 5–24 letters or digits")
    if type(port) is not int or not 1024 <= port <= 65535 or port == 8765:
        raise ValueError("Choose a separate loopback port in 1024–65535 (not 8765)")
    code = code.lower()
    recipient = normalize_recipient(f"dms-{code}@{domain}")
    path = Path(registry)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Use a regular private registry file")
        if os.name == "posix" and path.stat().st_mode & 0o077:
            raise ValueError("Restrict the registry file to owner access")
    else:
        os.close(fd)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS assignment (
                       code TEXT PRIMARY KEY, recipient TEXT NOT NULL UNIQUE, port INTEGER NOT NULL UNIQUE)""")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT recipient, port FROM assignment WHERE code=?", (code,)).fetchone()
        if row is not None and row != (recipient, port):
            raise ValueError("Routing code already assigned with different settings")
        if row is None:
            try:
                db.execute("INSERT INTO assignment VALUES (?, ?, ?)", (code, recipient, port))
            except sqlite3.IntegrityError:
                raise ValueError("Address or loopback port already assigned") from None
    return {"COMPOSE_PROJECT_NAME": f"dms-{code}", "DMS_CONSOLE_PORT": str(port),
            "DMS_MOBILE": "1", "DMS_EMAIL_RECIPIENT": recipient,
            "DMS_INBOUND_BRIDGE_KEY_FILE": "/data/inbound-bridge.key"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--code", required=True, help="non-secret routing ID, never a one-time code")
    parser.add_argument("--domain", required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        config = allocate(args.registry, args.code, args.domain, args.port)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"Assignment failed: {exc}", file=sys.stderr)
        return 1
    for key, value in config.items():
        print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
