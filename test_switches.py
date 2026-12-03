"""Exercise two isolated switches over real HTTP without external delivery."""
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

from console_app import LocalSwitch, make_key, read_switches, running_console
from deadman import StateError, init, operate


class NamedSwitchTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        root = Path(area.name)
        self.admin = secrets.token_urlsafe(36).encode("ascii")
        self.key = make_key(root / "secondary.key")
        self.first, self.second = root / "first.db", root / "second.db"
        for db in (self.first, self.second):
            init(db, 60, 5, int(time.time()))
        self.registry = root / "switches.json"
        self.registry.write_text(json.dumps([
            {"id": "backup", "label": "Backup & <lab>", "database": self.second.name,
             "check_in_key_file": "secondary.key"},
        ]), encoding="utf-8")

    @contextmanager
    def server(self):
        with running_console(self.first, self.admin, ("127.0.0.1", 0), 1,
                             switches=read_switches(self.registry)) as app:
            thread = threading.Thread(target=app.serve_forever, daemon=True)
            thread.start()
            try:
                yield f"127.0.0.1:{app.server_port}"
            finally:
                app.shutdown()
                thread.join(5)

    def request(self, host, path, data=None, *, method=None, bearer=None, cookie=None):
        conn = http.client.HTTPConnection(host, timeout=5)
        headers = {}
        if bearer is not None:
            headers["Authorization"] = "Bearer " + bearer
        if cookie is not None:
            headers["Cookie"] = cookie
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            headers["Origin"] = "http://" + host
        try:
            conn.request(method or ("POST" if data else "GET"), path,
                         body=urlencode(data) if data else None, headers=headers)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read().decode("utf-8")
        finally:
            conn.close()

    def test_routes_credentials_state_and_restart_are_isolated(self):
        named = "/switches/backup"
        with self.server() as host:
            public = self.request(host, named)[2]
            self.assertIn("Sign in", public)
            self.assertNotIn("Backup &amp;", public)
            status, headers, _ = self.request(host, "/login", {"key": self.admin.decode("ascii")})
            self.assertEqual(status, 303)
            cookie = headers["Set-Cookie"].split(";", 1)[0]
            main = self.request(host, "/", cookie=cookie)[2]
            secondary = self.request(host, named, cookie=cookie)[2]
            self.assertIn('href="/switches/backup"', main)
            self.assertIn('aria-current="page">Backup &amp; &lt;lab&gt;', secondary)
            main_csrf = re.search(r'name="csrf" value="([^"]+)"', main)[1]
            named_csrf = re.search(r'name="csrf" value="([^"]+)"', secondary)[1]
            self.assertEqual(self.request(host, named + "/action",
                                          {"action": "arm", "csrf": main_csrf}, cookie=cookie)[0], 403)
            status, headers, _ = self.request(host, named + "/action",
                                              {"action": "arm", "csrf": named_csrf}, cookie=cookie)
            self.assertEqual((status, headers.get("Location")), (303, named))
            self.assertEqual(self.request(host, "/v1/check-in", method="POST", bearer=self.key)[0], 404)
            self.assertEqual(self.request(host, named + "/v1/check-in", method="POST",
                                          bearer=self.admin.decode("ascii"))[0], 403)
            self.assertEqual(self.request(host, named + "/v1/check-in", method="POST", bearer=self.key)[0], 204)
            self.assertEqual(operate(self.first, "status", 0)["state"], "paused")
            self.assertEqual(operate(self.second, "events", 0)[-1]["kind"], "checked_in")
            self.assertEqual(self.request(host, named + "/action",
                                          {"action": "halt", "csrf": named_csrf}, cookie=cookie)[0], 303)
        with self.server() as host:
            self.assertTrue(operate(self.second, "status", 0)["halted"])
            self.assertFalse(operate(self.first, "status", 0)["halted"])
            self.assertEqual(self.request(host, named + "/v1/check-in", method="POST", bearer=self.key)[0], 409)
            self.assertEqual(self.request(host, named + "/v1/check-in", method="POST", bearer="invalid")[0], 403)

    def test_two_databases_cannot_reuse_ids_keys_or_storage(self):
        named = read_switches(self.registry)[0]

        def fails(message, switches, **extra):
            with self.assertRaisesRegex(StateError, message):
                with running_console(self.first, self.admin, ("127.0.0.1", 0), 1,
                                     switches=switches, **extra):
                    self.fail("ambiguous config should fail before opening a listener")

        fails("Duplicate switch ID", [named, named])
        fails("different from the admin", [named], checkin_key=named.checkin_key)
        fails("different database", [LocalSwitch("duplicate", "Duplicate", self.first)])
        try:
            other = self.first.with_suffix(".alias")
            other.hardlink_to(self.first)
        except (OSError, NotImplementedError):
            return
        if os.stat(self.first).st_ino:
            fails("different database", [LocalSwitch("alias", "Alias", other)])


if __name__ == "__main__":
    unittest.main()
