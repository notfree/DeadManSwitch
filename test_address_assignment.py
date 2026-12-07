"""Verify private code aliases and isolation between two live local instances."""
from contextlib import ExitStack
from pathlib import Path
import tempfile
import threading
import time
import unittest

from console_app import running_console
from deadman import init, operate
from inbound_bridge import deliver_local
from mobile_checkin import issue
from tools.assign_checkin_address import allocate


class AssignmentTest(unittest.TestCase):
    def test_stable_alias_and_unique_port_with_no_routes_created(self):
        with tempfile.TemporaryDirectory() as d:
            registry = Path(d) / "assigned.sqlite"
            first = allocate(registry, "A7K29", "EXAMPLE.test", 9052)
            self.assertEqual(first, allocate(registry, "a7k29", "example.test", 9052))
            self.assertEqual(first["DMS_EMAIL_RECIPIENT"], "dms-a7k29@example.test")
            self.assertEqual(first["COMPOSE_PROJECT_NAME"], "dms-a7k29")
            second = allocate(registry, "B9A33", "example.test", 9053)
            self.assertNotEqual(first["DMS_EMAIL_RECIPIENT"], second["DMS_EMAIL_RECIPIENT"])
            for code, domain, port in [
                ("B9A33", "other.test", 9053), ("C3A19", "example.test", 9052),
                ("C3A19", "example.test", 8765), ("A@Z42", "example.test", 9054)
            ]:
                with self.subTest(code=code, domain=domain, port=port), self.assertRaises(ValueError):
                    allocate(registry, code, domain, port)

    def test_alias_and_bridge_key_cannot_check_in_another_project(self):
        with tempfile.TemporaryDirectory() as d, ExitStack() as stack:
            root = Path(d)
            now = int(time.time())
            instances = []
            for index, (code, bridge) in enumerate((("a7k29", b"a" * 48), ("b9a33", b"b" * 48))):
                config = allocate(root / "assigned.sqlite", code, "example.test", 9052 + index)
                db = root / (code + ".sqlite")
                init(db, 360, 90, now)
                operate(db, "arm", now)
                address = config["DMS_EMAIL_RECIPIENT"]
                server = stack.enter_context(running_console(db, b"k" * 48, ("127.0.0.1", 0), 1,
                                              mobile_enabled=True, email_recipient=address, bridge_key=bridge))
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                stack.callback(thread.join, 5)
                stack.callback(server.shutdown)
                instances.append((db, bridge, address, server.server_port))

            a, b = instances
            old_b = operate(b[0], "status", now)["deadline"]
            a_code = issue(a[0], "email", 45)
            self.assertEqual(deliver_local("email", a_code, a[1], b[3], recipient=a[2]), 403)
            self.assertEqual(deliver_local("email", a_code, b[1], b[3], recipient=a[2]), 403)
            self.assertEqual(deliver_local("email", a_code, b[1], b[3], recipient=b[2]), 403)
            self.assertEqual(operate(b[0], "status", now)["deadline"], old_b)
            self.assertNotIn("phone_check_in_email", [x["kind"] for x in operate(b[0], "events", now)])
            self.assertEqual(deliver_local("email", a_code, a[1], a[3], recipient=a[2]), 200)
            self.assertEqual(deliver_local("email", a_code, a[1], a[3], recipient=a[2]), 403)
            self.assertIn("phone_check_in_email", [x["kind"] for x in operate(a[0], "events", now)])


if __name__ == "__main__":
    unittest.main()
