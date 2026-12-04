"""Vault storage and access controls with synthetic opaque envelopes."""
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

from console_app import LocalSwitch, running_console
from deadman import StateError, backup, init, restore
from vault_store import read_entries, save_entry


class VaultTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.db = Path(root.name) / "switch.sqlite3"
        self.other = self.db.with_name("other.sqlite3")
        for db in (self.db, self.other):
            init(db, 60, 5, int(time.time()))

    @staticmethod
    def envelope():
        return b"DMSV1" + os.urandom(86)

    def test_storage_idempotency_quota_and_backup(self):
        original = self.envelope()
        item = save_entry(self.db, original)
        self.assertEqual(save_entry(self.db, original), item)
        self.assertEqual(read_entries(self.db), [item])
        self.assertEqual(read_entries(self.db, item), original)
        self.assertIsNone(read_entries(self.other, item))
        with self.assertRaises(StateError):
            save_entry(self.db, original[:-1] + bytes([original[-1] ^ 1]))
        duplicate_pair = original[:5] + os.urandom(16) + original[21:]
        with self.assertRaisesRegex(StateError, "nonce must not be reused"):
            save_entry(self.db, duplicate_pair)
        for _ in range(31):
            save_entry(self.db, self.envelope())
        with self.assertRaisesRegex(StateError, "full"):
            save_entry(self.db, self.envelope())
        self.assertEqual(len(read_entries(self.db)), 32)
        copy = self.db.with_name("backup.sqlite3")
        recovered = self.db.with_name("recovered.sqlite3")
        backup(self.db, copy)
        restore(copy, recovered, int(time.time()))
        self.assertEqual(read_entries(recovered, item), original)

    def test_console_isolates_vault_routes_and_refuses_lan_http(self):
        key = b"synthetic-owner"
        with running_console(self.db, key, ("127.0.0.1", 0), 1,
                             switches=[LocalSwitch("other", "Other", self.other)]) as app:
            thread = threading.Thread(target=app.serve_forever, daemon=True)
            thread.start()
            host = f"127.0.0.1:{app.server_port}"
            lan = f"10.0.0.15:{app.server_port}"
            app.hosts.add(lan)  # model an operator enabling a plain LAN bind

            def request(method, path, body=None, **headers):
                conn = http.client.HTTPConnection(host, timeout=5)
                try:
                    conn.request(method, path, body=body, headers=headers)
                    r = conn.getresponse()
                    return r.status, dict(r.getheaders()), r.read()
                finally:
                    conn.close()

            try:
                self.assertEqual(request("GET", "/api/vault")[0], 403)
                status, headers, _ = request("POST", "/login", urlencode({"key": key}),
                                          Origin="http://" + host,
                                          **{"Content-Type": "application/x-www-form-urlencoded"})
                self.assertEqual(status, 303)
                owner = {"Cookie": headers["Set-Cookie"].split(";", 1)[0]}
                self.assertIn(b"Locked on LAN HTTP", request("GET", "/", Host=lan, **owner)[2])
                self.assertEqual(request("GET", "/api/vault", Host=lan, **owner)[0], 403)
                timer = json.loads(request("GET", "/api/timer", **owner)[2])
                write = dict(owner, Origin="http://" + host, **{"Content-Type": "application/octet-stream",
                                                              "X-DMS-CSRF": timer["csrf"]})
                blob = self.envelope()
                self.assertEqual(request("POST", "/api/vault", blob, **dict(write, Origin="http://bad.invalid"))[0], 403)
                self.assertEqual(request("POST", "/api/vault", blob, **dict(write, Host=lan, Origin="http://" + lan))[0], 403)
                self.assertEqual(request("POST", "/switches/other/api/vault", blob, **write)[0], 403)
                self.assertEqual(request("POST", "/api/vault", b"private unencrypted content" * 3, **write)[0], 409)
                code, _, data = request("POST", "/api/vault", blob, **write)
                self.assertEqual(code, 201)
                item = json.loads(data)["id"]
                self.assertEqual(request("GET", "/api/vault/" + item, **owner)[2], blob)
                self.assertEqual(request("GET", "/switches/other/api/vault/" + item, **owner)[0], 404)
                self.assertEqual(request("GET", "/api/vault/" + item)[0], 403)
            finally:
                app.shutdown()
                thread.join(5)
