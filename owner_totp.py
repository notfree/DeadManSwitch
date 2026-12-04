"""Optional owner second factor (RFC 6238, SHA-1, six digits, 30 seconds)."""
import base64
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat
import struct

from deadman import StateError, transaction


def enroll(path):
    """Generate and save a private seed without overwriting anything."""
    seed = base64.b32encode(secrets.token_bytes(20))
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(seed + b"\n")
        file.flush()
        os.fsync(file.fileno())
    return seed.decode("ascii")


def read_seed(path):
    """Accept only a private regular file with a 160-bit Base32 seed."""
    with Path(path).open("rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o077):
            raise StateError("Authenticator seed must be a private regular file")
        raw = file.read(128).strip()
    if not re.fullmatch(rb"[A-Z2-7]{32}", raw):
        raise StateError("Invalid authenticator seed; use totp-enroll")
    return base64.b32decode(raw)


def code_for_counter(seed, counter, digits=6):
    """Compute the RFC 6238 SHA-1 variant using RFC 4226 truncation."""
    digest = hmac.digest(seed, struct.pack(">Q", counter), "sha1")
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return str(value % (10 ** digits)).zfill(digits)


def accept_once(db_path, seed, supplied, now):
    """Accept the current or previous time step once, including across restarts."""
    with transaction(db_path) as db:
        return accept_in_transaction(db, seed, supplied, now)


def accept_in_transaction(db, seed, supplied, now):
    """Consume a valid TOTP as part of the caller's transaction."""
    if not re.fullmatch(r"[0-9]{6}", supplied) or now < 0:
        return False
    counter = int(now) // 30
    matching = None
    for step in (counter, counter - 1):
        if step >= 0 and hmac.compare_digest(code_for_counter(seed, step), supplied) and matching is None:
            matching = step
    if matching is None:
        return False
    identity = hashlib.sha256(seed).hexdigest()  # seed has 160 random bits; never store it in SQLite
    db.execute("""CREATE TABLE IF NOT EXISTS owner_totp_use
                  (seed_id TEXT PRIMARY KEY, last_step INTEGER NOT NULL)""")
    consumed = db.execute("""INSERT INTO owner_totp_use VALUES (?, ?)
                              ON CONFLICT(seed_id) DO UPDATE SET last_step=excluded.last_step
                              WHERE excluded.last_step > owner_totp_use.last_step""",
                          (identity, matching))
    return consumed.rowcount == 1
