"""Unit and command-line integration tests, with no real notifications."""
import concurrent.futures
from contextlib import closing
import json
import os
import queue
import sqlite3
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from deadman import StateError, backup, doctor, init, operate, outbox_rows, restore, review_alert, watch


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "monitor.db"
        init(self.path, 10, 5, 100)

    def op(self, cmd, at=100):
        return operate(self.path, cmd, at)

    def test_unarmed_by_default(self):
        self.assertEqual(self.op("tick", 1000)["state"], "paused")

    def test_boundaries_and_one_event(self):
        self.op("arm")
        self.assertEqual(self.op("tick", 109)["state"], "armed")
        self.assertEqual(self.op("tick", 110)["state"], "grace")
        self.assertEqual(self.op("tick", 114)["state"], "grace")
        self.assertEqual(self.op("tick", 115)["state"], "simulated")
        self.op("tick", 200)
        self.assertEqual([e["kind"] for e in self.op("events")],
                         ["initialized", "armed", "grace_started", "would_notify"])

    def test_simulated_reminders_are_local_and_deduplicated_across_restart(self):
        def poll(cmd, now):
            return operate(self.path, cmd, now, reminder_lead=3)

        self.op("arm")
        poll("tick", 106)
        poll("tick", 107)
        poll("watch-start", 108)
        poll("tick", 110)
        poll("tick", 113)
        poll("watch-start", 114)  # A new grace window is safe; already logged stages stay unique.
        poll("tick", 117)
        poll("tick", 118)
        self.op("check-in", 118)
        poll("tick", 125)
        self.op("halt", 126)
        poll("tick", 1000)
        reminders = [(e["at"], e["kind"]) for e in self.op("events")
                     if "reminder" in e["kind"]]
        self.assertEqual(reminders, [
            (107, "simulated_reminder_before"), (110, "simulated_reminder_due"),
            (113, "simulated_reminder_during_grace"), (125, "simulated_reminder_before"),
        ])
        self.assertNotIn("would_notify", [e["kind"] for e in self.op("events")])

    def test_reminder_does_not_replay_elapsed_window(self):
        self.op("arm")
        operate(self.path, "watch-start", 200, reminder_lead=3)
        operate(self.path, "tick", 205, reminder_lead=3)
        self.assertEqual(self.op("status")["state"], "simulated")
        events = [e["kind"] for e in self.op("events")]
        self.assertIn("simulated_reminder_due", events)
        self.assertNotIn("simulated_reminder_before", events)
        self.assertNotIn("simulated_reminder_during_grace", events)

    def test_halt_during_grace_latches_until_explicitly_cleared(self):
        self.op("arm")
        self.op("tick", 110)
        self.assertTrue(self.op("halt", 109)["halted"])  # fail safe even when the clock regresses
        self.assertTrue(self.op("halt", 111)["halted"])
        self.assertTrue(self.op("watch-start", 500)["halted"])
        with self.assertRaisesRegex(StateError, "clear the halt"):
            self.op("arm", 500)
        self.assertEqual(self.op("clear-halt", 500)["state"], "paused")
        self.assertEqual(self.op("tick", 900)["state"], "paused")
        self.assertEqual(self.op("arm", 900)["deadline"], 910)
        self.assertEqual([x["kind"] for x in self.op("events")],
                         ["initialized", "armed", "grace_started", "halted", "halt_cleared", "armed"])

    def test_restore_preserves_halt(self):
        self.op("halt")
        copied = self.path.with_name("copy.db")
        restored = restore(self.path, copied, 100)
        self.assertTrue(restored["halted"])
        with self.assertRaises(StateError):
            operate(copied, "arm", 101)

    def test_timer_changes_apply_only_to_next_cycle(self):
        for invalid in (0, -1, 31536001, True, 1.25):
            with self.assertRaises(StateError):
                operate(self.path, "configure", 100, interval=invalid, grace=6)
        operate(self.path, "configure", 100, interval=20, grace=6)
        self.assertEqual(self.op("arm")["deadline"], 120)
        with self.assertRaises(StateError):
            operate(self.path, "configure", 101, interval=1, grace=1)
        self.assertEqual(self.op("tick", 120)["grace_ends"], 126)

    def test_review_is_durable_idempotent_and_cancellation_wins(self):
        self.op("arm")
        self.op("tick", 110)
        self.op("tick", 115)
        incident = self.op("events")[-1]["id"]
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(outbox_rows(db), [(incident, 115, None)])
        jobs = ("approved", "canceled") * 6

        def decide(decision):
            try:
                return review_alert(self.path, incident, decision, 116)
            except StateError:
                return "rejected"

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            self.assertIn("canceled", list(pool.map(decide, jobs)))
        events = [event["kind"] for event in self.op("events")]
        self.assertEqual(events.count("alert_canceled"), 1)
        self.assertLessEqual(events.count("alert_approved"), 1)
        with self.assertRaises(StateError):
            review_alert(self.path, incident, "approved", 117)
        copied = self.path.with_name("copy.db")
        restore(self.path, copied, 119)
        with closing(sqlite3.connect(copied)) as db:
            self.assertEqual(outbox_rows(db), [(incident, 115, "canceled")])
        self.op("reset", 120)
        self.op("arm", 121)
        self.op("tick", 131)
        self.op("tick", 136)
        with self.assertRaises(StateError):
            review_alert(self.path, incident, "canceled", 136)

    def test_halt_closes_review_without_recording_approval(self):
        self.op("arm")
        self.op("tick", 110)
        self.op("tick", 115)
        incident = self.op("events")[-1]["id"]
        self.op("halt", 115)
        self.op("clear-halt", 116)
        for decision in ("approved", "canceled"):
            with self.assertRaises(StateError):
                review_alert(self.path, incident, decision, 116)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(outbox_rows(db), [(incident, 115, None)])

    def test_downtime_cannot_skip_grace(self):
        self.op("arm")
        self.assertEqual(self.op("tick", 1000)["grace_ends"], 1005)
        self.assertEqual(self.op("tick", 1000)["state"], "grace")

    def test_check_in_cancels_grace(self):
        self.op("arm")
        self.op("tick", 110)
        self.assertEqual(self.op("check-in", 114)["deadline"], 124)
        self.assertEqual(self.op("tick", 115)["state"], "armed")

    def test_pause_cancels_grace(self):
        self.op("arm")
        self.op("tick", 110)
        self.assertEqual(self.op("pause", 114)["state"], "paused")
        self.assertEqual(self.op("tick", 200)["state"], "paused")

    def test_backward_time_does_not_change_db(self):
        self.op("arm")
        self.op("tick", 110)
        before = self.op("status")
        with self.assertRaisesRegex(StateError, "backwards"):
            self.op("tick", 109)
        self.assertEqual(self.op("status"), before)

    def test_concurrent_ticks_log_only_once(self):
        self.op("arm")
        self.op("tick", 110)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            states = list(pool.map(lambda _: self.op("tick", 115)["state"], range(16)))
        self.assertEqual(states, ["simulated"] * 16)
        self.assertEqual(sum(e["kind"] == "would_notify" for e in self.op("events")), 1)

    def test_reset_requires_completed_simulation_and_preserves_audit(self):
        with self.assertRaises(StateError):
            self.op("reset")
        self.op("arm")
        self.op("tick", 110)
        self.op("tick", 115)
        state = self.op("reset", 116)
        self.assertEqual((state["state"], state["deadline"], state["grace_ends"]),
                         ("paused", None, None))
        self.assertEqual(self.op("tick", 120)["state"], "paused")
        self.assertEqual(self.op("arm", 121)["deadline"], 131)
        self.op("tick", 131)
        self.op("tick", 136)
        self.assertEqual([e["kind"] for e in self.op("events")], [
            "initialized", "armed", "grace_started", "would_notify", "reset",
            "armed", "grace_started", "would_notify",
        ])

    def test_backup_preserves_state_and_events_and_refuses_overwrite(self):
        self.op("arm")
        self.op("tick", 110)
        copy = self.path.with_name("snapshot.db")
        backup(self.path, copy)
        self.assertEqual(operate(copy, "status", 110), self.op("status"))
        self.assertEqual(operate(copy, "events", 110), self.op("events"))
        self.op("pause", 111)
        self.assertEqual(operate(copy, "status", 110)["state"], "grace")
        with self.assertRaises(FileExistsError):
            backup(self.path, copy)
        self.assertEqual(operate(copy, "status", 110)["state"], "grace")
        self.assertFalse(list(copy.parent.glob(".deadman-backup-*")))
        if os.name == "posix":
            self.assertEqual(copy.stat().st_mode & 0o777, 0o600)

    def test_restore_never_resumes_grace_or_erases_history(self):
        self.op("arm")
        self.op("tick", 110)
        snapshot = self.path.with_name("saved.db")
        target = self.path.with_name("recovered.db")
        backup(self.path, snapshot)
        state = restore(snapshot, target, 200)
        self.assertEqual((state["state"], state["deadline"], state["grace_ends"]),
                         ("paused", None, None))
        self.assertEqual(operate(target, "tick", 999)["state"], "paused")
        self.assertEqual(operate(target, "events", 200)[:-1], self.op("events"))
        self.assertEqual(operate(target, "events", 200)[-1]["kind"], "restored_paused")
        self.assertEqual(operate(snapshot, "status", 200)["state"], "grace")
        with self.assertRaises(FileExistsError):
            restore(snapshot, target, 1000)
        self.assertEqual(operate(target, "status", 1000)["observed_at"], 999)

    def test_restore_rejects_backward_clock_and_leaves_no_target(self):
        target = self.path.with_name("recovered.db")
        with self.assertRaisesRegex(StateError, "earlier"):
            restore(self.path, target, 99)
        self.assertFalse(target.exists())
        self.assertFalse(list(target.parent.glob(".deadman-backup-*")))

    def test_backup_does_not_create_missing_source(self):
        missing = self.path.with_name("missing.db")
        target = self.path.with_name("unused.db")
        with self.assertRaisesRegex(StateError, "not found"):
            backup(missing, target)
        self.assertFalse(missing.exists())
        self.assertFalse(target.exists())

    def test_doctor_inspects_all_normal_states_without_writing(self):
        for command, at in [(None, 100), ("arm", 100), ("tick", 110), ("tick", 115)]:
            if command:
                self.op(command, at)
            before = self.path.read_bytes()
            items = list(self.path.parent.iterdir())
            report = doctor(self.path)
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["checks"]["state_timers"], "pass")
            self.assertEqual(self.path.read_bytes(), before)
            self.assertEqual(list(self.path.parent.iterdir()), items)

    def test_doctor_rejects_inconsistent_timers_and_preserves_database(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE switch SET deadline=999")
        db.close()
        before = self.path.read_bytes()
        report = doctor(self.path)
        self.assertFalse(report["ok"])
        self.assertIn("timers are inconsistent", report["issues"][0])
        self.assertEqual(self.path.read_bytes(), before)

    def test_doctor_rejects_missing_and_corrupt_inputs_without_creating_files(self):
        missing = self.path.with_name("missing.db")
        self.assertFalse(doctor(missing)["ok"])
        self.assertFalse(missing.exists())
        bad = self.path.with_name("not-sqlite.db")
        bad.write_bytes(b"corrupt")
        self.assertFalse(doctor(bad)["ok"])
        self.assertEqual(bad.read_bytes(), b"corrupt")

    def test_doctor_refuses_wal_without_creating_companion_files(self):
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        db.close()
        before = set(self.path.parent.iterdir())
        self.assertFalse(doctor(self.path)["ok"])
        self.assertEqual(set(self.path.parent.iterdir()), before)

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_doctor_flags_public_mode_without_changing_it(self):
        self.path.chmod(0o644)
        report = doctor(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["checks"]["permissions"], "fail")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o644)

    def test_init_never_overwrites(self):
        with self.assertRaises(FileExistsError):
            init(self.path, 10, 5, 100)
        self.assertEqual(self.op("status")["state"], "paused")

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_private_database_mode(self):
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def run_watch(self, pairs, on_sleep=None):
        walls, elapsed = zip(*pairs)
        states = []
        watch(self.path, 1, lambda row: states.append(row["state"]),
              wall_clock=iter(walls).__next__, monotonic_clock=iter(elapsed).__next__,
              sleep=on_sleep or (lambda _: None))
        return states

    def test_watch_allows_normal_expiry_and_a_late_check_in(self):
        self.op("arm")
        times = iter([110, 114, 124, 129])
        def sleep(_):
            if next(times) == 114:
                self.op("check-in", 114)
        states = self.run_watch([(109, 1), (110, 2), (114, 6), (124, 16), (129, 21)], sleep)
        self.assertEqual(states, ["armed", "grace", "armed", "grace", "simulated"])
        self.assertEqual(sum(e["kind"] == "would_notify" for e in self.op("events")), 1)

    def test_watch_restart_grants_full_grace_before_simulating(self):
        self.op("arm")
        self.op("tick", 110)
        deadlines = []
        def sleep(_):
            deadlines.append(self.op("status")["grace_ends"])
            self.assertNotIn("would_notify", [e["kind"] for e in self.op("events")])
        states = self.run_watch([(500, 1), (504, 5), (505, 6)], sleep)
        self.assertEqual(states, ["grace", "simulated"])
        self.assertEqual(deadlines, [505, 505])
        self.assertEqual([e["kind"] for e in self.op("events")], [
            "initialized", "armed", "grace_started", "grace_restarted", "would_notify",
        ])

    def test_watch_restart_does_not_reopen_completed_simulation(self):
        self.op("arm")
        self.op("tick", 110)
        self.op("tick", 115)
        self.assertEqual(self.run_watch([(500, 1)]), ["simulated"])
        self.assertEqual(sum(e["kind"] == "would_notify" for e in self.op("events")), 1)

    def test_watch_pauses_after_forward_jump_during_grace(self):
        self.op("arm")
        with self.assertRaisesRegex(StateError, "jumped forward"):
            self.run_watch([(110, 1), (730, 2)])
        after = self.op("status")
        self.assertEqual((after["state"], after["deadline"], after["grace_ends"]),
                         ("paused", None, None))
        self.assertEqual(after["observed_at"], 110)
        self.assertEqual([e["kind"] for e in self.op("events")],
                         ["initialized", "armed", "grace_started", "clock_jump_paused"])
        self.assertEqual(self.op("arm", 112)["deadline"], 122)

    def test_watch_stops_after_backward_jump_without_writing(self):
        self.op("arm")
        with self.assertRaisesRegex(StateError, "backwards"):
            self.run_watch([(110, 1), (108, 2)])
        self.assertEqual(self.op("status")["observed_at"], 110)
        self.assertEqual(self.op("events")[-1]["kind"], "grace_started")

    def test_watch_process_lock_releases_on_termination_without_blocking_cli(self):
        path = self.path.with_name("watch-lock.db")
        cli = Path(__file__).with_name("deadman.py")
        base = [sys.executable, str(cli), "--db", str(path)]

        def run(*args, check=True):
            return subprocess.run([*base, *args], check=check, capture_output=True,
                                  text=True, timeout=10)

        run("init", "--interval", "2", "--grace", "1")
        proc = subprocess.Popen([*base, "watch", "--poll", "60"], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        lines = queue.Queue()
        reader = threading.Thread(target=lambda: lines.put(proc.stdout.readline()), daemon=True)
        try:
            reader.start()
            self.assertEqual(json.loads(lines.get(timeout=10))["state"], "paused")
            duplicate = run("watch", "--poll", "1", check=False)
            self.assertEqual(duplicate.returncode, 1)
            self.assertIn("another watcher is already running", duplicate.stderr)
            self.assertEqual(json.loads(run("status").stdout)["state"], "paused")
            self.assertTrue(json.loads(run("doctor").stdout)["ok"])
            run("arm")
            run("check-in")
            run("pause")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
            reader.join(timeout=10)
            proc.stdout.close()
            proc.stderr.close()
        run("arm")
        output = run("watch", "--poll", "1")
        self.assertEqual(json.loads(output.stdout.splitlines()[-1])["state"], "simulated")
        kinds = [e["kind"] for e in json.loads(run("events").stdout)]
        self.assertEqual(kinds.count("would_notify"), 1)

    def test_watch_missing_database_does_not_create_a_lock_file(self):
        missing = self.path.with_name("missing.db")
        before = set(self.path.parent.iterdir())
        with self.assertRaisesRegex(StateError, "not found"):
            watch(missing, 1, lambda _: None)
        self.assertEqual(set(self.path.parent.iterdir()), before)

    def test_watch_cli_end_to_end(self):
        path = self.path.with_name("watch.db")
        cli = Path(__file__).with_name("deadman.py")
        base = [sys.executable, str(cli), "--db", str(path)]
        subprocess.run([*base, "init", "--interval", "1", "--grace", "1"],
                       check=True, capture_output=True, timeout=5)
        subprocess.run([*base, "arm"], check=True, capture_output=True, timeout=5)
        result = subprocess.run([*base, "watch", "--poll", "1"],
                                check=True, capture_output=True, text=True, timeout=8)
        states = [json.loads(line)["state"] for line in result.stdout.splitlines()]
        self.assertEqual(states[-2:], ["grace", "simulated"])
        events = operate(path, "events", 100)
        self.assertEqual(sum(e["kind"] == "would_notify" for e in events), 1)

    def test_demo_cli_is_deterministic_and_leaves_existing_databases_untouched(self):
        cli = Path(__file__).resolve().with_name("deadman.py")
        cwd = self.path.parent
        default_db = cwd / "deadman.sqlite3"
        default_db.write_bytes(b"existing default file")
        controlled_temp = cwd / "disposable"
        controlled_temp.mkdir()
        unchanged = self.path.read_bytes()
        env = dict(os.environ, TMPDIR=str(controlled_temp), TMP=str(controlled_temp),
                   TEMP=str(controlled_temp))

        def run(*args):
            result = subprocess.run([sys.executable, str(cli), *args, "demo"],
                                    cwd=cwd, env=env, check=True, capture_output=True,
                                    text=True, timeout=10)
            return json.loads(result.stdout)

        standard = run()
        explicit = run("--db", str(self.path))
        self.assertEqual(standard, explicit)
        missing_db = cwd / "must-not-be-created.db"
        self.assertEqual(run("--db", str(missing_db)), standard)
        self.assertFalse(missing_db.exists())
        self.assertEqual(self.path.read_bytes(), unchanged)
        self.assertEqual(default_db.read_bytes(), b"existing default file")
        self.assertEqual(list(controlled_temp.iterdir()), [])
        self.assertEqual(standard["simulated_notifications"], 1)
        self.assertEqual(standard["real_notifications"], 0)
        self.assertEqual(standard["events"], [
            "initialized", "armed", "checked_in", "grace_started", "would_notify",
        ])
        self.assertEqual([x["state"] for x in standard["timeline"]],
                         ["paused", "armed", "armed", "armed", "grace", "grace",
                          "simulated", "simulated"])

    def test_cli(self):
        path = self.path.with_name("cli.db")
        cli = Path(__file__).with_name("deadman.py")

        def run(*args):
            return subprocess.run([sys.executable, str(cli), "--db", str(path), *args],
                                  capture_output=True, text=True)
        self.assertNotEqual(run("status").returncode, 0)
        missing = run("doctor")
        self.assertNotEqual(missing.returncode, 0)
        self.assertFalse(json.loads(missing.stdout)["ok"])
        self.assertEqual(json.loads(run("init", "--interval", "4", "--grace", "2").stdout)["state"],
                         "paused")
        checked = run("doctor")
        self.assertEqual(checked.returncode, 0)
        self.assertTrue(json.loads(checked.stdout)["ok"])
        self.assertNotEqual(run("check-in").returncode, 0)
        self.assertEqual(json.loads(run("arm").stdout)["state"], "armed")
        self.assertEqual(json.loads(run("check-in").stdout)["mode"], "simulation")
        self.assertEqual(json.loads(run("pause").stdout)["state"], "paused")
        self.assertEqual(len(json.loads(run("events").stdout)), 4)
        snapshot = self.path.with_name("cli-snapshot.db")
        self.assertEqual(run("backup", "--to", str(snapshot)).returncode, 0)
        self.assertNotEqual(run("backup", "--to", str(snapshot)).returncode, 0)
        self.assertEqual(operate(snapshot, "status", 0)["state"], "paused")
        run("arm")
        recovered = self.path.with_name("cli-recovered.db")
        result = subprocess.run([sys.executable, str(cli), "--db", str(recovered),
                                 "restore", "--from", str(snapshot)], check=True,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(json.loads(result.stdout)["state"], "paused")
        self.assertEqual(operate(recovered, "events", 0)[-1]["kind"], "restored_paused")


if __name__ == "__main__":
    unittest.main()
