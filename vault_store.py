"""Versioned ciphertext-only storage for the local owner vault."""
from contextlib import closing
import re
import sqlite3

from deadman import StateError, transaction

MAGIC = b"DMSV1"
MAX_ENTRY = 1_048_576 + 128
MAX_ENTRIES = 32


def read_entries(path, item=None):
    """List opaque IDs or return one encrypted envelope without a write lock."""
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        table = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='vault_entries'"
        ).fetchone()
        if not table:
            return [] if item is None else None
        if item is None:
            return [row[0] for row in db.execute("SELECT id FROM vault_entries ORDER BY id DESC LIMIT 32")]
        if not re.fullmatch(r"[a-f0-9]{32}", item):
            return None
        result = db.execute("SELECT envelope FROM vault_entries WHERE id=?", (item,)).fetchone()
        return result[0] if result else None


def save_entry(path, envelope):
    """Store an opaque v1 envelope; enforce the quota inside the transaction."""
    # v1 = magic (5) | random record ID (16) | salt (16) | IV (12) | AEAD body/tag.
    if not 66 <= len(envelope) <= MAX_ENTRY or not envelope.startswith(MAGIC):
        raise StateError("Invalid encrypted vault envelope")
    item = envelope[5:21].hex()
    with transaction(path) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS vault_entries (
                       id TEXT PRIMARY KEY NOT NULL, envelope BLOB NOT NULL)""")
        existing = db.execute("SELECT envelope FROM vault_entries WHERE id=?", (item,)).fetchone()
        if existing:
            if existing[0] != envelope:
                raise StateError("Vault entry already exists")
            return item  # safe retry after a dropped response
        # 22 is the SQLite (1-based) salt offset; include the following IV.
        # An exact retry was handled above, but distinct envelopes may not reuse a pair.
        if db.execute("SELECT 1 FROM vault_entries WHERE substr(envelope,22,28)=?",
                      (envelope[21:49],)).fetchone():
            raise StateError("Encrypted vault salt and nonce must not be reused")
        if db.execute("SELECT count(*) FROM vault_entries").fetchone()[0] >= MAX_ENTRIES:
            raise StateError("Vault is full")
        db.execute("INSERT INTO vault_entries VALUES (?, ?)", (item, envelope))
    return item
