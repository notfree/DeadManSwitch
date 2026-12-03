"""Local-only check-in monitor. It never sends or releases anything."""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path


WATCH_CLOCK_TOLERANCE_SECONDS = 1.0


class StateError(Exception):
    """The requested operation is not valid for the stored state."""


@contextmanager
def transaction(path):
    """Serialize writers and commit the state and event log together."""
    with closing(sqlite3.connect(path, timeout=5, isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise


def init(path, interval, grace, now):
    """Initialize an unarmed, simulation-only switch."""
    if not 1 <= interval <= 365 * 86400 or not 1 <= grace <= 365 * 86400:
        raise StateError("interval and grace must each be from 1 to 31,536,000 seconds")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    with transaction(path) as db:
        db.execute("""CREATE TABLE switch (
            id INTEGER PRIMARY KEY CHECK (id=1),
            state TEXT NOT NULL CHECK(state IN ('paused','armed','grace','simulated')),
            interval_seconds INTEGER NOT NULL,
            grace_seconds INTEGER NOT NULL,
            observed_at INTEGER NOT NULL,
            deadline INTEGER,
            grace_ends INTEGER
        )""")
        db.execute("""CREATE TABLE events (
            id INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL)""")
        db.execute("INSERT INTO switch VALUES (1, 'paused', ?, ?, ?, NULL, NULL)",
                   (interval, grace, now))
        db.execute("INSERT INTO events(at, kind) VALUES (?, 'initialized')", (now,))


def snapshot(db):
    """Return the durable state, without changing it."""
    row = db.execute("SELECT * FROM switch WHERE id=1").fetchone()
    if row is None:
        raise StateError("switch is not initialized")
    state = dict(row)
    del state["id"]
    return {"mode": "simulation", **state}


def operate(path, command, now):
    """Apply one explicit state transition and return the committed snapshot."""
    if not Path(path).is_file():
        raise StateError("database not found; run init first")
    with transaction(path) as db:
        row = snapshot(db)
        if command == "status":
            return row
        if command == "events":
            return [dict(r) for r in db.execute("SELECT * FROM events ORDER BY id")]
        if command == "clock-jump-pause":
            # Keep the ledger at its last trusted time, not the suspect sample.
            now = max(now, row["observed_at"])
        if now < row["observed_at"]:
            raise StateError("clock moved backwards; no change was made")
        state, deadline, grace_ends = row["state"], row["deadline"], row["grace_ends"]
        event = None
        if command == "arm" and state == "paused":
            state, deadline, grace_ends, event = "armed", now + row["interval_seconds"], None, "armed"
        elif command == "check-in" and state in ("armed", "grace"):
            state, deadline, grace_ends, event = "armed", now + row["interval_seconds"], None, "checked_in"
        elif command == "pause" and state in ("armed", "grace"):
            state, deadline, grace_ends, event = "paused", None, None, "paused"
        elif command == "clock-jump-pause":
            if state not in ("armed", "grace"):
                return row
            state, deadline, grace_ends, event = "paused", None, None, "clock_jump_paused"
        elif command == "reset" and state == "simulated":
            state, deadline, grace_ends, event = "paused", None, None, "reset"
        elif command in ("tick", "watch-start"):
            if state == "armed" and now >= deadline:
                # A long shutdown never skips the grace period.
                state, grace_ends, event = "grace", now + row["grace_seconds"], "grace_started"
            elif state == "grace" and command == "watch-start":
                # Downtime is not observed grace; give recovery a full window.
                grace_ends, event = now + row["grace_seconds"], "grace_restarted"
            elif state == "grace" and now >= grace_ends:
                state, event = "simulated", "would_notify"
        else:
            raise StateError(f"{command} is not available while {state}")
        db.execute("UPDATE switch SET state=?, observed_at=?, deadline=?, grace_ends=? WHERE id=1",
                   (state, now, deadline, grace_ends))
        if event:
            db.execute("INSERT INTO events(at, kind) VALUES (?, ?)", (now, event))
        return snapshot(db)


def copy_database(path, destination, *, restored_at=None):
    """Stage and validate a private SQLite copy before publishing it."""
    source = Path(path).absolute()
    target = Path(destination).absolute()
    if not source.is_file():
        raise StateError("database not found; run init first")
    if os.path.lexists(target):
        raise FileExistsError(target)
    fd, staged = tempfile.mkstemp(prefix=".deadman-backup-", dir=target.parent)
    os.close(fd)
    try:
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src:
            src.row_factory = sqlite3.Row
            src.execute("PRAGMA trusted_schema=OFF")
            # Fail before copying if this is not one of our databases.
            snapshot(src)
            with closing(sqlite3.connect(staged)) as out:
                src.backup(out)
                if out.execute("PRAGMA quick_check").fetchone() != ("ok",):
                    raise StateError("snapshot integrity check failed")
        if restored_at is not None:
            with transaction(staged) as db:
                current = snapshot(db)
                if restored_at < current["observed_at"]:
                    raise StateError("clock is earlier than the snapshot; restore refused")
                db.execute("""UPDATE switch
                              SET state='paused', deadline=NULL,
                                  grace_ends=NULL, observed_at=? WHERE id=1""",
                           (restored_at,))
                db.execute("INSERT INTO events(at, kind) VALUES (?, 'restored_paused')",
                           (restored_at,))
                result = snapshot(db)
        else:
            result = {"mode": "simulation", "backed_up_to": str(target)}
        with open(staged, "rb") as stream:
            os.fsync(stream.fileno())
        os.link(staged, target)  # atomic, rejects existing destination even after a race
        return result
    finally:
        os.unlink(staged)


def backup(path, destination):
    """Write a consistent private SQLite snapshot; never overwrite a file."""
    return copy_database(path, destination)


def restore(path, destination, now):
    """Create a paused database from a snapshot and preserve its event log."""
    return copy_database(path, destination, restored_at=now)


def watch(path, poll, emit, *, wall_clock=time.time, monotonic_clock=time.monotonic,
          sleep=time.sleep):
    """Poll until completion, preferring a stop to an expiry on a clock jump."""
    if not 1 <= poll <= 3600:
        raise StateError("poll must be from 1 to 3600 seconds")
    previous_state = None
    previous_sample = None
    while True:
        wall, elapsed_clock = wall_clock(), monotonic_clock()
        if previous_sample is not None:
            prior_wall, prior_elapsed = previous_sample
            divergence = (wall - prior_wall) - (elapsed_clock - prior_elapsed)
            if wall < prior_wall or divergence < -WATCH_CLOCK_TOLERANCE_SECONDS:
                raise StateError("clock moved backwards relative to elapsed time; watch stopped")
            if divergence > WATCH_CLOCK_TOLERANCE_SECONDS:
                result = operate(path, "clock-jump-pause", int(prior_wall))
                if result["state"] != previous_state:
                    emit(result)
                raise StateError("clock jumped forward; watch stopped, run status before rearming")
        current = operate(path, "watch-start" if previous_sample is None else "tick", int(wall))
        if current["state"] != previous_state:
            emit(current)
            previous_state = current["state"]
        if previous_state == "simulated":
            return
        previous_sample = (wall, elapsed_clock)
        sleep(poll)


def main(argv=None):
    """Run a command with JSON output and an actionable nonzero error status."""
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", default="deadman.sqlite3", help="path to local SQLite database")
    cmd = p.add_subparsers(dest="command", required=True)
    ip = cmd.add_parser("init")
    ip.add_argument("--interval", type=int, required=True, help="time between check-ins in seconds")
    ip.add_argument("--grace", type=int, required=True, help="grace duration in seconds")
    for action in ("arm", "check-in", "pause", "tick", "status", "events", "reset"):
        cmd.add_parser(action)
    back = cmd.add_parser("backup", help="write a private snapshot without overwriting")
    back.add_argument("--to", required=True, help="new SQLite snapshot path")
    recover = cmd.add_parser("restore", help="copy a snapshot into a new, paused database")
    recover.add_argument("--from", dest="source", required=True, help="existing SQLite snapshot path")
    wp = cmd.add_parser("watch", help="poll until the simulation completes")
    wp.add_argument("--poll", type=int, default=5, help="poll interval in seconds (1–3600)")
    a = p.parse_args(argv)
    try:
        if a.command == "init":
            init(a.db, a.interval, a.grace, int(time.time()))
            out = operate(a.db, "status", int(time.time()))
        elif a.command == "backup":
            out = backup(a.db, a.to)
        elif a.command == "restore":
            out = restore(a.source, a.db, int(time.time()))
        elif a.command == "watch":
            watch(a.db, a.poll, lambda state: print(json.dumps(state, sort_keys=True), flush=True))
            return 0
        else:
            out = operate(a.db, a.command, int(time.time()))
        print(json.dumps(out, sort_keys=True))
        return 0
    except KeyboardInterrupt:
        return 130
    except FileExistsError:
        print("Error: target file already exists; refusing to overwrite", file=sys.stderr)
    except (StateError, sqlite3.Error, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
