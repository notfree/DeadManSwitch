"""Exercise the local dummy plan under real SQLite transactions."""
from pathlib import Path
import tempfile
import unittest

from deadman import StateError, init, operate, restore, transaction


class ExpiryTrialTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "trial.db"
        init(self.db, 10, 5, 0)

    def count(self, db=None):
        with transaction(db or self.db) as conn:
            return conn.execute("SELECT COUNT(*) FROM expiry_trial_receipts").fetchone()[0]

    def test_expiry_records_once_without_review_and_honors_full_grace_after_restart(self):
        operate(self.db, "arm", 0, dummy_envelope=b"synthetic")
        operate(self.db, "tick", 10)
        self.assertEqual(self.count(), 0)
        operate(self.db, "watch-start", 14)
        operate(self.db, "tick", 18)
        self.assertEqual(self.count(), 0)
        operate(self.db, "tick", 19)
        operate(self.db, "watch-start", 25)
        self.assertEqual(self.count(), 1)

    def test_pause_and_restore_never_carry_preapproval_to_another_cycle(self):
        operate(self.db, "arm", 0, dummy_envelope=b"synthetic")
        restored = self.db.with_name("restored.db")
        restore(self.db, restored, 1)
        self.assertEqual(operate(restored, "status", 0)["state"], "paused")
        operate(self.db, "pause", 1)
        for db in (self.db, restored):
            operate(db, "arm", 1)
            operate(db, "tick", 11)
            operate(db, "tick", 16)
            self.assertEqual(self.count(db), 0)

    def test_halt_or_grace_checkin_revokes_pending_approval(self):
        for reason in ("halt", "check-in"):
            with self.subTest(reason=reason):
                db = self.db.with_name(reason + ".db")
                init(db, 10, 5, 0)
                operate(db, "arm", 0, dummy_envelope=b"synthetic")
                operate(db, "tick", 10)
                operate(db, reason, 14)
                operate(db, "tick", 24)
                operate(db, "tick", 29)
                self.assertEqual(self.count(db), 0)

    def test_normal_switch_does_not_create_trial_tables(self):
        with self.assertRaises(StateError):
            operate(self.db, "arm", 0, dummy_envelope=b"")
        operate(self.db, "arm", 0)
        operate(self.db, "tick", 10)
        operate(self.db, "tick", 15)
        with transaction(self.db) as conn:
            self.assertIsNone(conn.execute(
                "SELECT 1 FROM sqlite_master WHERE name='expiry_trial_receipts'").fetchone())
