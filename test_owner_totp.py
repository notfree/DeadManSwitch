"""Verify reference vectors, replay protection, and the real owner login path."""
import concurrent.futures
import http.client
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

from console_app import running_console
from deadman import init
from owner_totp import accept_once, code_for_counter, enroll, read_seed


class OwnerTotpTest(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.db = Path(area.name) / "owner.db"
        init(self.db, 60, 5, int(time.time()))
        self.path = Path(area.name) / "owner-totp.key"

    def test_rfc6238_vectors_and_seed_file(self):
        seed = b"12345678901234567890"
        for moment, expected in (
            (59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
            (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130"),
        ):
            self.assertEqual(code_for_counter(seed, moment // 30, digits=8), expected)
        shown = enroll(self.path)
        self.assertEqual(len(shown), 32)
        self.assertEqual(len(read_seed(self.path)), 20)
        with self.assertRaises(FileExistsError):
            enroll(self.path)

    def test_acceptance_bounds_and_atomic_replay_protection(self):
        enroll(self.path)
        seed = read_seed(self.path)
        self.assertFalse(accept_once(self.db, seed, code_for_counter(seed, 6), 150))
        self.assertFalse(accept_once(self.db, seed, code_for_counter(seed, 3), 150))
        self.assertTrue(accept_once(self.db, seed, code_for_counter(seed, 4), 150))
        self.assertFalse(accept_once(self.db, seed, code_for_counter(seed, 4), 150))
        code = code_for_counter(seed, 5)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: accept_once(self.db, seed, code, 150), range(8)))
        self.assertEqual(sum(results), 1)

    def test_console_login_requires_both_and_rejects_code_after_restart(self):
        enroll(self.path)
        seed = read_seed(self.path)
        key = b"test-owner-admin-key"

        def with_server(exercise):
            with running_console(self.db, key, ("127.0.0.1", 0), 1, totp_seed=seed) as app:
                thread = threading.Thread(target=app.serve_forever, daemon=True)
                thread.start()
                host = f"127.0.0.1:{app.server_port}"

                def request(values=None):
                    conn = http.client.HTTPConnection(host, timeout=5)
                    try:
                        if values is None:
                            conn.request("GET", "/")
                        else:
                            conn.request("POST", "/login", urlencode(values),
                                         {"Origin": "http://" + host,
                                          "Content-Type": "application/x-www-form-urlencoded"})
                        response = conn.getresponse()
                        return response.status, response.read().decode()
                    finally:
                        conn.close()

                try:
                    exercise(request)
                finally:
                    app.shutdown()
                    thread.join(5)

        code = code_for_counter(seed, int(time.time()) // 30)

        def before(request):
            self.assertIn("Authenticator code", request()[1])
            self.assertEqual(request({"key": key})[0], 401)
            self.assertEqual(request({"key": "wrong", "otp": code})[0], 401)
            self.assertEqual(request({"key": key, "otp": code})[0], 303)
            self.assertEqual(request({"key": key, "otp": code})[0], 401)

        with_server(before)
        with_server(lambda request: self.assertEqual(request({"key": key, "otp": code})[0], 401))


if __name__ == "__main__":
    unittest.main()
