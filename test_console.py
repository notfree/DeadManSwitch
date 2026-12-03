"""Exercise the actual browser HTTP path with a disposable switch."""
import http.client
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

from console_app import make_key, read_key, running_console
from deadman import init, operate


class ConsoleTest(unittest.TestCase):
    def test_key_is_private_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "admin.key"
            key = make_key(path)
            self.assertEqual(read_key(path), key.encode("ascii"))
            with self.assertRaises(FileExistsError):
                make_key(path)
            self.assertEqual(read_key(path), key.encode("ascii"))

    def test_full_local_http_workflow_and_default_denials(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "sample.sqlite3"
            key = secrets.token_urlsafe(36)
            init(db, interval=4, grace=1, now=int(time.time()))
            with running_console(db, key.encode("ascii"), ("127.0.0.1", 0), 1) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    self.exercise(server, db, key)
                finally:
                    server.shutdown()
                    thread.join(5)

    def exercise(self, server, db, key):
        host = f"127.0.0.1:{server.server_port}"
        origin = f"http://{host}"

        def request(method, path, data=None, cookie="", from_origin=origin, to_host=host):
            conn = http.client.HTTPConnection(host, timeout=5)
            headers = {"Host": to_host}
            if cookie:
                headers["Cookie"] = cookie
            if data is not None:
                headers["Origin"] = from_origin
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            try:
                conn.request(method, path, urlencode(data) if data is not None else None, headers)
                response = conn.getresponse()
                return response.status, dict(response.getheaders()), response.read().decode("utf-8")
            finally:
                conn.close()

        def post(action, proof):
            return request("POST", "/action", {"action": action, "csrf": proof}, cookie=cookie)

        code, headers, public = request("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("Sign in", public)
        self.assertNotIn("Recent events", public)
        self.assertNotIn("Simulated alert outbox", public)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(request("GET", "/", to_host="example.invalid")[0], 400)
        self.assertEqual(request("POST", "/login", {"key": key},
                                 from_origin="http://example.invalid")[0], 403)
        self.assertEqual(request("POST", "/action", {"action": "arm", "csrf": "x"})[0], 403)
        self.assertEqual(request("POST", "/login", {"key": "bad"})[0], 401)
        code, headers, _ = request("POST", "/login", {"key": key})
        self.assertEqual(code, 303)
        raw_cookie = headers["Set-Cookie"]
        self.assertIn("HttpOnly", raw_cookie)
        self.assertIn("SameSite=Strict", raw_cookie)
        cookie = raw_cookie.split(";", 1)[0]
        code, _, panel = request("GET", "/", cookie=cookie)
        self.assertEqual(code, 200)
        self.assertIn("Arm timer", panel)
        self.assertIn("No simulated alerts yet.", panel)
        csrf = re.search(r'name="csrf" value="([^"]+)"', panel)[1]
        self.assertEqual(post("arm", "wrong")[0], 403)
        self.assertEqual(post("arm", csrf)[0], 303)
        self.assertIn("Check in now", request("GET", "/", cookie=cookie)[2])
        self.assertEqual(post("check-in", csrf)[0], 303)
        self.assertEqual(post("pause", csrf)[0], 303)
        self.assertIn("The timer is off", request("GET", "/", cookie=cookie)[2])
        self.assertEqual(post("arm", csrf)[0], 303)
        end = time.monotonic() + 10
        while time.monotonic() < end:
            panel = request("GET", "/", cookie=cookie)[2]
            if "Simulation complete" in panel:
                break
            time.sleep(.12)
        else:
            self.fail("Automatic watcher did not record the simulated event")
        events = operate(db, "events", 0)
        records = [x for x in events if x["kind"] == "would_notify"]
        self.assertEqual(len(records), 1)
        incident = f'Incident #{records[0]["id"]} ·'
        self.assertIn("Simulated only</strong> (not sent)", panel)
        self.assertEqual(panel.count(incident), 1)
        time.sleep(1.1)  # At least one more poll must not create another record.
        self.assertEqual(request("GET", "/", cookie=cookie)[2].count("Simulated only</strong>"), 1)
        self.assertEqual([x for x in operate(db, "events", 0) if x["kind"] == "would_notify"], records)
        self.assertIn("Nothing was sent.", panel)
        self.assertEqual(post("reset", csrf)[0], 303)
        reset_panel = request("GET", "/", cookie=cookie)[2]
        self.assertIn("Arm timer", reset_panel)
        self.assertEqual(reset_panel.count(incident), 1)
        self.assertEqual(post("logout", csrf)[0], 303)
        self.assertIn("Sign in", request("GET", "/", cookie=cookie)[2])
        self.assertEqual(post("arm", csrf)[0], 403)


if __name__ == "__main__":
    unittest.main()
