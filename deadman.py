"""Local-only check-in monitor. It never sends or releases anything."""
import argparse
import errno
import hashlib
import json
import os
import sqlite3
import stat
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


def validate_timing(interval, grace):
    """Enforce the same limits at initialization and after it."""
    if any(type(number) is not int or not 1 <= number <= 365 * 86400 for number in (interval, grace)):
        raise StateError("interval and grace must each be from 1 to 31,536,000 seconds")


def init(path, interval, grace, now):
    """Initialize an unarmed, simulation-only switch."""
    validate_timing(interval, grace)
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


def is_halted(db):
    """Read the persistent halt latch from the existing transactional journal."""
    row = db.execute("""SELECT kind FROM events WHERE kind IN ('halted', 'halt_cleared')
                         ORDER BY id DESC LIMIT 1""").fetchone()
    return row is not None and row[0] == "halted"


def snapshot(db):
    """Return the durable state, without changing it."""
    row = db.execute("SELECT * FROM switch WHERE id=1").fetchone()
    if row is None:
        raise StateError("switch is not initialized")
    state = dict(row)
    del state["id"]
    return {"mode": "simulation", "halted": is_halted(db), **state}


def check_in_deadline(row, now):
    """Check eligibility before extending a deadline, even between watcher polls."""
    if (row["halted"] or row["state"] not in ("armed", "grace") or
            now < row["observed_at"] or
            (row["state"] == "grace" and now >= row["grace_ends"])):
        raise StateError("check-in is unavailable; inspect the switch state")
    return now + row["interval_seconds"]


def clear_expiry_trial(db):
    """Revoke the pending dummy run, without deleting past receipts or vault data."""
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='expiry_trial'").fetchone():
        db.execute("DELETE FROM expiry_trial")


def record_expiry_trial(db, event_id, now):
    """Record the armed cycle's opt-in fixture locally and atomically with expiry."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='expiry_trial'").fetchone():
        return
    fixture = db.execute("""SELECT envelope FROM expiry_trial WHERE armed_event=(
        SELECT MAX(id) FROM events WHERE kind IN ('armed', 'checked_in', 'countdown_started'))""").fetchone()
    if fixture:
        envelope = fixture["envelope"]
        db.execute("""INSERT INTO expiry_trial_receipts VALUES (?, ?, ?)""",
                   (event_id, envelope, hashlib.sha256(envelope).hexdigest()))
        db.execute("INSERT INTO events(at, kind) VALUES (?, 'expiry_rehearsed_locally')", (now,))
    clear_expiry_trial(db)


def record_check_in(db, now, deadline):
    """Renew the timer and journal it in the caller's transaction."""
    db.execute("""UPDATE switch SET state='armed', observed_at=?, deadline=?, grace_ends=NULL
                  WHERE id=1""", (now, deadline))
    db.execute("INSERT INTO events(at, kind) VALUES (?, 'checked_in')", (now,))
    clear_expiry_trial(db)
    return snapshot(db)


def record_local_reminder(db, state, deadline, grace_ends, grace_seconds, lead, now, event):
    """Record at most one reminder per stage and arming cycle; never send."""
    if state == "armed" and deadline - lead <= now < deadline:
        stage = "before"
    elif event == "grace_started":
        stage = "due"
    elif state == "grace" and event != "grace_restarted" and grace_seconds > 1 and (
            grace_ends - grace_seconds // 2 <= now < grace_ends):
        stage = "during_grace"
    else:
        return
    cycle = db.execute("""SELECT MAX(id) FROM events
                           WHERE kind IN ('armed','checked_in','countdown_started')""").fetchone()[0]
    if cycle is None:
        return
    db.execute("""CREATE TABLE IF NOT EXISTS local_reminder (
                    cycle INTEGER NOT NULL, stage TEXT NOT NULL,
                    PRIMARY KEY (cycle, stage))""")
    if db.execute("INSERT OR IGNORE INTO local_reminder VALUES (?, ?)", (cycle, stage)).rowcount:
        db.execute("INSERT INTO events(at, kind) VALUES (?, ?)", (now, "simulated_reminder_" + stage))


def operate(path, command, now, *, interval=None, grace=None, dummy_envelope=None, reminder_lead=None):
    """Apply one explicit state transition and return the committed snapshot."""
    if reminder_lead is not None and (type(reminder_lead) is not int or not 1 <= reminder_lead <= 365 * 86400):
        raise StateError("Reminder lead must be 1 to 31,536,000 seconds")
    if dummy_envelope is not None and (command != "arm" or
            type(dummy_envelope) is not bytes or not 1 <= len(dummy_envelope) <= 16384):
        raise StateError("Expiry test accepts a bounded fixture only when arming")
    if not Path(path).is_file():
        raise StateError("database not found; run init first")
    with transaction(path) as db:
        row = snapshot(db)
        if command == "status":
            return row
        if command == "events":
            return [dict(r) for r in db.execute("SELECT * FROM events ORDER BY id")]
        if command in ("clock-jump-pause", "halt"):
            # Keep the ledger at its last trusted time, not the suspect sample.
            now = max(now, row["observed_at"])
        if now < row["observed_at"]:
            raise StateError("clock moved backwards; no change was made")
        state, deadline, grace_ends = row["state"], row["deadline"], row["grace_ends"]
        event = None
        if command == "halt":
            if row["halted"]:
                return row
            state, deadline, grace_ends, event = "paused", None, None, "halted"
        elif command == "clear-halt" and row["halted"]:
            state, deadline, grace_ends, event = "paused", None, None, "halt_cleared"
        elif command == "configure" and state == "paused" and not row["halted"]:
            validate_timing(interval, grace)
            db.execute("UPDATE switch SET interval_seconds=?, grace_seconds=? WHERE id=1", (interval, grace))
            event = "timing_configured"
        elif command == "start-countdown" and state == "paused" and not row["halted"]:
            validate_timing(interval, row["grace_seconds"])
            state, deadline, grace_ends, event = "armed", now + interval, None, "countdown_started"
        elif command == "reset-countdown" and not row["halted"]:
            if state == "paused":
                return row
            state, deadline, grace_ends, event = "paused", None, None, "countdown_reset"
        elif command == "arm" and state == "paused":
            if row["halted"]:
                raise StateError("clear the halt before arming")
            state, deadline, grace_ends, event = "armed", now + row["interval_seconds"], None, "armed"
        elif command == "check-in":
            return record_check_in(db, now, check_in_deadline(row, now))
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
            event_id = db.execute("INSERT INTO events(at, kind) VALUES (?, ?)", (now, event)).lastrowid
            if event in ("armed", "countdown_started", "paused", "halted",
                         "clock_jump_paused", "countdown_reset", "reset"):
                clear_expiry_trial(db)
            if dummy_envelope is not None:
                db.execute("""CREATE TABLE IF NOT EXISTS expiry_trial (
                    armed_event INTEGER PRIMARY KEY, envelope BLOB NOT NULL)""")
                db.execute("""CREATE TABLE IF NOT EXISTS expiry_trial_receipts (
                    incident INTEGER PRIMARY KEY, envelope BLOB NOT NULL, checksum TEXT NOT NULL)""")
                db.execute("INSERT INTO expiry_trial VALUES (?, ?)", (event_id, dummy_envelope))
                db.execute("INSERT INTO events(at, kind) VALUES (?, 'expiry_rehearsal_preapproved')", (now,))
            elif event == "would_notify":
                record_expiry_trial(db, event_id, now)
        if reminder_lead is not None and command in ("tick", "watch-start") and not row["halted"]:
            record_local_reminder(db, state, deadline, grace_ends, row["grace_seconds"],
                                  reminder_lead, now, event)
        return snapshot(db)


def outbox_rows(db):
    """Return recent synthetic incidents plus optional local review records."""
    table = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='alert_review'"
    ).fetchone()
    if table:
        return db.execute("""SELECT e.id, e.at, r.decision FROM events AS e
                             LEFT JOIN alert_review AS r ON r.incident=e.id
                             WHERE e.kind='would_notify' ORDER BY e.id DESC LIMIT 15""").fetchall()
    return db.execute("""SELECT id, at, NULL FROM events WHERE kind='would_notify'
                         ORDER BY id DESC LIMIT 15""").fetchall()


def review_alert(path, incident, decision, now):
    """Record a simulated approval or cancellation; there is no sender."""
    if (type(incident) is not int or not 1 <= incident < 2**63 or
            decision not in ("approved", "canceled")):
        raise StateError("Invalid alert review")
    if not Path(path).is_file():
        raise StateError("database not found; run init first")
    with transaction(path) as db:
        current = snapshot(db)
        latest = db.execute("SELECT id FROM events WHERE kind='would_notify' ORDER BY id DESC LIMIT 1").fetchone()
        if (current["state"] != "simulated" or current["halted"] or not latest or
                latest[0] != incident):
            raise StateError("This simulation is closed or is not the current incident")
        if now < current["observed_at"] and decision != "canceled":
            raise StateError("clock moved backwards; approval was not recorded")
        now = max(now, current["observed_at"])
        db.execute("""CREATE TABLE IF NOT EXISTS alert_review (
                      incident INTEGER PRIMARY KEY,
                      decision TEXT NOT NULL CHECK(decision IN ('approved','canceled'))
                      )""")
        previous = db.execute("SELECT decision FROM alert_review WHERE incident=?", (incident,)).fetchone()
        if previous and previous[0] == decision:
            return decision
        if previous and previous[0] == "canceled":
            raise StateError("A canceled simulation cannot be approved")
        db.execute("""INSERT INTO alert_review VALUES (?, ?)
                      ON CONFLICT(incident) DO UPDATE SET decision=excluded.decision""",
                   (incident, decision))
        db.execute("INSERT INTO events(at, kind) VALUES (?, ?)", (now, "alert_" + decision))
        db.execute("UPDATE switch SET observed_at=? WHERE id=1", (now,))
    return decision


# Fixed AES-GCM test fixture over public dummy text. Never generated from a vault
# entry and never used as a real delivery payload.
DEMO_ENVELOPE = bytes.fromhex(
    "444d5344454d4f31111111111111111111111111f7024a7720adee744bf50cd40ba087ec"
    "4b416a853530b35c9629fa7fd330da68490c6241a90327a01fdb7cec36e7487dce5629633249f4ecfc"
)


def rehearsal_receipt(db, incident):
    """Read a local test receipt without querying the vault or a network."""
    table = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='alert_rehearsal'"
    ).fetchone()
    if table and incident is not None:
        row = db.execute("SELECT checksum FROM alert_rehearsal WHERE incident=?", (incident,)).fetchone()
        return row[0] if row else None
    return None


def rehearse_alert(path, incident, now):
    """Pass a fixed dummy envelope to a transactional local-only test sink."""
    if type(incident) is not int or not 1 <= incident < 2**63 or not Path(path).is_file():
        raise StateError("Invalid rehearsal incident")
    with transaction(path) as db:
        state = snapshot(db)
        latest = outbox_rows(db)
        if (state["state"] != "simulated" or state["halted"] or not latest or
                latest[0][0] != incident or latest[0][2] != "approved"):
            raise StateError("Only the current approved simulation can be rehearsed")
        if now < state["observed_at"]:
            raise StateError("Clock moved backwards; rehearsal canceled")
        old = rehearsal_receipt(db, incident)
        if old:
            return old
        db.execute("""CREATE TABLE IF NOT EXISTS alert_rehearsal (
                       incident INTEGER PRIMARY KEY, envelope BLOB NOT NULL, checksum TEXT NOT NULL)""")
        checksum = hashlib.sha256(DEMO_ENVELOPE).hexdigest()
        db.execute("INSERT INTO alert_rehearsal VALUES (?, ?, ?)", (incident, DEMO_ENVELOPE, checksum))
        db.execute("INSERT INTO events(at, kind) VALUES (?, 'alert_rehearsed_locally')", (now,))
        db.execute("UPDATE switch SET observed_at=? WHERE id=1", (now,))
        return checksum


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
                clear_expiry_trial(db)
                db.execute("INSERT INTO events(at, kind) VALUES (?, 'restored_paused')",
                           (restored_at,))
                result = snapshot(db)
        else:
            result = {"mode": "simulation", "backed_up_to": str(target)}
        # Windows fsync requires a handle opened for writing.
        with open(staged, "r+b") as stream:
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


@contextmanager
def watcher_lock(path):
    """Let the OS release this database's watcher lock when its process exits."""
    source = Path(path).resolve()
    if not source.is_file():
        raise StateError("database not found; run init first")
    lock_path = source.with_name(source.name + ".watch.lock")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise StateError("watcher lock path is not a regular file")
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            elif os.name == "posix":
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                raise StateError("watcher locking is unsupported on this platform")
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            raise StateError("another watcher is already running for this database") from exc
        yield source
    finally:
        os.close(fd)
        # Keep the inode at a stable path. Unlinking it can split competing locks.


def watch(path, poll, emit, *, wall_clock=time.time, monotonic_clock=time.monotonic,
          sleep=time.sleep):
    """Poll until completion; refuse a second watcher on the same database."""
    if not 1 <= poll <= 3600:
        raise StateError("poll must be from 1 to 3600 seconds")
    with watcher_lock(path) as source:
        poll_watch(source, poll, emit, wall_clock, monotonic_clock, sleep)


def poll_watch(path, poll, emit, wall_clock, monotonic_clock, sleep, *,
               continuous=False, stop_requested=lambda: False, observed=lambda: None, reminder_lead=None):
    """Poll under the watcher lock and stop safely if the clock jumps."""
    previous_state = None
    previous_sample = None
    while not stop_requested():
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
        current = operate(path, "watch-start" if previous_sample is None else "tick", int(wall),
                          reminder_lead=reminder_lead)
        observed()
        if current["state"] != previous_state:
            emit(current)
            previous_state = current["state"]
        if previous_state == "simulated" and not continuous:
            return
        previous_sample = (wall, elapsed_clock)
        sleep(poll)


def valid_timers(mode, interval, grace, observed, deadline, grace_ends):
    """Check cross-field state constraints that SQLite does not enforce."""
    if any(type(x) is not int or not 1 <= x <= 365 * 86400 for x in (interval, grace)):
        return False
    if type(observed) is not int or observed < 0:
        return False
    if mode == "paused":
        return deadline is None and grace_ends is None
    if type(deadline) is not int or deadline < interval:
        return False
    if mode == "armed":
        return grace_ends is None
    if mode not in ("grace", "simulated") or type(grace_ends) is not int:
        return False
    if observed < deadline or grace_ends < deadline + grace:
        return False
    # A normal observation in grace cannot be at or beyond the grace limit.
    return observed < grace_ends if mode == "grace" else observed >= grace_ends


def doctor(path):
    """Inspect database health without creating, repairing, or advancing state."""
    source = Path(path).absolute()
    results = {}
    issues = []
    report = {"mode": "simulation", "ok": False, "checks": results, "issues": issues}
    try:
        info = source.stat()
        if not stat.S_ISREG(info.st_mode):
            raise StateError("use the path to a regular Dead Man Switch database file")
        results["file"] = "pass"
        if os.name != "posix":
            results["permissions"] = "not_checked_on_this_platform"
        elif info.st_mode & 0o077:
            results["permissions"] = "fail"
            issues.append("Database is accessible to group or other users; restrict it to owner access.")
        else:
            results["permissions"] = "pass"
        with source.open("rb") as stream:
            header = stream.read(100)
        if len(header) != 100 or header[:16] != b"SQLite format 3\0":
            raise StateError("not a complete SQLite database; use a known-good snapshot")
        # The simulator uses rollback journaling. SQLite can create shared files
        # even on a read-only connection to a WAL database, so refuse that mode.
        if header[18:20] != b"\x01\x01":
            raise StateError("unsupported SQLite journal format; inspect a rollback-mode snapshot")
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            if db.execute("PRAGMA quick_check(1)").fetchall() != [("ok",)]:
                raise StateError("SQLite quick_check failed; restore a known-good snapshot")
            results["sqlite_integrity"] = "pass"
            rows = db.execute("""SELECT id, state, interval_seconds, grace_seconds,
                                        observed_at, deadline, grace_ends
                                 FROM switch LIMIT 2""").fetchall()
            db.execute("SELECT id, at, kind FROM events LIMIT 1").fetchone()
            if len(rows) != 1 or rows[0][0] != 1 or not valid_timers(*rows[0][1:]):
                raise StateError("state or timers are inconsistent; keep paused and restore a known-good snapshot")
            results["state_timers"] = "pass"
    except FileNotFoundError:
        issues.append("Database not found; check --db or initialize a new path.")
    except (StateError, sqlite3.Error, OSError) as exc:
        issues.append(str(exc))
    report["ok"] = not issues
    return report


def demo():
    """Exercise the real state machine in a disposable database with a fake clock."""
    timeline = []
    with tempfile.TemporaryDirectory(prefix="deadman-demo-") as directory:
        path = Path(directory) / "demo.sqlite3"
        init(path, interval=10, grace=5, now=100)
        actions = [
            ("initialized", "status", 100, "paused"),
            ("armed", "arm", 100, "armed"),
            ("on_time_check_in", "check-in", 108, "armed"),
            ("original_deadline_passed", "tick", 110, "armed"),
            ("missed_renewed_deadline", "tick", 118, "grace"),
            ("still_in_grace", "tick", 122, "grace"),
            ("simulated_notification", "tick", 123, "simulated"),
            ("repeat_tick_no_duplicate", "tick", 124, "simulated"),
        ]
        for step, command, at, expected in actions:
            row = operate(path, command, at)
            if row["state"] != expected:
                raise StateError(f"demo reached an unexpected state at {step}")
            timeline.append({"step": step, "t_seconds": at - 100, "state": row["state"]})
        events = [event["kind"] for event in operate(path, "events", 124)]
        if events.count("would_notify") != 1:
            raise StateError("demo did not record exactly one simulated notification")
    return {
        "mode": "simulation", "timeline": timeline, "events": events,
        "simulated_notifications": 1, "real_notifications": 0,
    }


def main(argv=None):
    """Run a command with JSON output and an actionable nonzero error status."""
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", default="deadman.sqlite3", help="path to local SQLite database")
    cmd = p.add_subparsers(dest="command", required=True)
    cmd.add_parser("demo", help="run a disposable simulation; ignores --db")
    ip = cmd.add_parser("init")
    ip.add_argument("--interval", type=int, required=True, help="time between check-ins in seconds")
    ip.add_argument("--grace", type=int, required=True, help="grace duration in seconds")
    cp = cmd.add_parser("configure", help="set timer durations while paused")
    cp.add_argument("--interval", type=int, required=True)
    cp.add_argument("--grace", type=int, required=True)
    for action in ("halt", "clear-halt", "arm", "check-in", "pause", "tick", "status", "events", "reset", "doctor"):
        cmd.add_parser(action)
    back = cmd.add_parser("backup", help="write a private snapshot without overwriting")
    back.add_argument("--to", required=True, help="new SQLite snapshot path")
    recover = cmd.add_parser("restore", help="copy a snapshot into a new, paused database")
    recover.add_argument("--from", dest="source", required=True, help="existing SQLite snapshot path")
    wp = cmd.add_parser("watch", help="poll until the simulation completes")
    wp.add_argument("--poll", type=int, default=5, help="poll interval in seconds (1–3600)")
    a = p.parse_args(argv)
    try:
        if a.command == "demo":
            out = demo()
        elif a.command == "init":
            init(a.db, a.interval, a.grace, int(time.time()))
            out = operate(a.db, "status", int(time.time()))
        elif a.command == "doctor":
            report = doctor(a.db)
            print(json.dumps(report, sort_keys=True))
            return 0 if report["ok"] else 1
        elif a.command == "backup":
            out = backup(a.db, a.to)
        elif a.command == "restore":
            out = restore(a.source, a.db, int(time.time()))
        elif a.command == "watch":
            watch(a.db, a.poll, lambda state: print(json.dumps(state, sort_keys=True), flush=True))
            return 0
        elif a.command == "configure":
            out = operate(a.db, a.command, int(time.time()), interval=a.interval, grace=a.grace)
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
