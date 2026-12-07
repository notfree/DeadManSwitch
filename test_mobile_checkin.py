"""Check the real HTTP app and scope, replay and deadline behavior with dummy data."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

from console_app import running_console
from deadman import StateError, init, operate
from inbound_bridge import deliver_local, email_body
from mobile_checkin import issue, mobile_page, normalize_recipient, submit
from owner_totp import code_for_counter


class MobileStateTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "main.sqlite"
        self.seed = b"s" * 20
        init(self.db, 60, 15, 90)
        operate(self.db, "arm", 100)

    def test_code_renewal_consumption_and_cycle(self):
        manual = issue(self.db, "manual", 60, lambda: 101)
        sms = issue(self.db, "sms", 60, lambda: 101).split()[-1]
        self.assertEqual(submit(self.db, "manual", sms, None, lambda: 102)[0], 403)
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(
                lambda _: submit(self.db, "manual", manual, None, lambda: 103)[0], range(2))), [200, 403])
        self.assertEqual(operate(self.db, "status", 103)["deadline"], 163)
        self.assertEqual(submit(self.db, "sms", sms, None, lambda: 105)[0], 403)
        self.assertIn("phone_check_in_manual", [event["kind"] for event in operate(self.db, "events", 105)])

    def test_grace_border_and_expired_code_do_not_renew(self):
        code = issue(self.db, "manual", 10, lambda: 105)
        self.assertEqual(submit(self.db, "manual", code, None, lambda: 115)[0], 403)
        code = issue(self.db, "manual", 60, lambda: 158)
        operate(self.db, "tick", 160)
        self.assertEqual(submit(self.db, "manual", code, None, lambda: 175)[0], 409)
        with self.assertRaises(StateError):
            operate(self.db, "check-in", 175)
        self.assertEqual(submit(self.db, "manual", code, None, lambda: 174), (200, 234))
        operate(self.db, "halt", 175)
        self.assertEqual(submit(self.db, "totp", code_for_counter(self.seed, 5), self.seed, lambda: 176)[0], 409)

    def test_totp_replay_persistent_and_rate_limit(self):
        good = code_for_counter(self.seed, 4)
        self.assertEqual(submit(self.db, "totp", good, self.seed, lambda: 121)[0], 200)
        self.assertEqual(submit(self.db, "totp", good, self.seed, lambda: 121)[0], 403)
        current = code_for_counter(self.seed, 5)
        wrong = "000000" if "000000" not in (good, current) else "222222"
        for _ in range(4):
            self.assertEqual(submit(self.db, "totp", wrong, self.seed, lambda: 151)[0], 403)
        self.assertEqual(submit(self.db, "totp", current, self.seed, lambda: 151)[0], 429)
        code = issue(self.db, "manual", 10, lambda: 151)
        self.assertEqual(submit(self.db, "manual", code, None, lambda: 152)[0], 200)

    def test_email_accepts_only_expected_plain_message(self):
        phrase = issue(self.db, "email", 100, lambda: 102)
        raw = ("Subject: DMS CHECK-IN\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + phrase).encode()
        self.assertEqual(email_body(raw).strip(), phrase)
        with self.assertRaises(ValueError):
            email_body(raw.replace(b"text/plain", b"text/html"))
        with self.assertRaises(ValueError):
            email_body(b"Subject: DMS CHECK-IN\r\n" + raw)


class MobileHTTPTest(unittest.TestCase):
    def test_email_address_is_opt_in_and_cannot_inject_mailto_headers(self):
        self.assertNotIn(b"mailto:", mobile_page(False, True, None))
        self.assertNotIn(b"mailto:", mobile_page(False, False, None, email_recipient="Dms@example.test"))
        self.assertEqual(normalize_recipient("Dms@EXAMPLE.test"), "Dms@example.test")
        for value in ("x@example.test?bcc=x@y.test", "x@example.test\r\nBcc: z@example.test",
                      "x..z@example.test", "x@example..test", "x@example.test,x@other.test"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_recipient(value)

    def test_disabled_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "main.sqlite"
            init(db, 900, 90, int(time.time()))
            with running_console(db, b"k" * 48, ("127.0.0.1", 0), 1) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    with_http = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                    try:
                        with_http.request("GET", "/mobile/")
                        self.assertEqual(with_http.getresponse().status, 404)
                    finally:
                        with_http.close()
                finally:
                    server.shutdown()
                    thread.join(5)

    def test_phone_app_and_inbound_channels(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "main.sqlite"
            key, bridge, seed = b"k" * 48, b"b" * 48, b"s" * 20
            init(db, 900, 90, int(time.time()))
            operate(db, "arm", int(time.time()))
            with running_console(db, key, ("127.0.0.1", 0), 1, mobile_enabled=True,
                                 mobile_host="checkin.example.test", mobile_seed=seed,
                                 bridge_key=bridge, sms_number="+12025550123",
                                 email_recipient="Dms@example.test") as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    self.exercise(db, server.server_port, key, bridge, seed)
                finally:
                    server.shutdown()
                    thread.join(5)

    def exercise(self, db, port, key, bridge, seed):
        mobile = "checkin.example.test"
        local = f"127.0.0.1:{port}"

        def request(method, path, *, host=mobile, form=None, **other):
            headers = {"Host": host, **other}
            if form is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(method, path, None if form is None else urlencode(form), headers)
                response = conn.getresponse()
                return response.status, dict(response.getheaders()), response.read()
            finally:
                conn.close()

        status, headers, body = request("GET", "/mobile/")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn(b"Google Authenticator", body)
        self.assertIn(b"sms:+12025550123", body)
        self.assertIn(b"mailto:Dms@example.test?subject=DMS%20CHECK-IN", body)
        manifest = json.loads(request("GET", "/mobile/manifest.webmanifest")[2])
        for icon in manifest["icons"]:
            self.assertTrue(request("GET", icon["src"])[2].startswith(b"\x89PNG"))
        for route in ("/", "/login", "/api/vault", "/api/timer", "/v1/check-in", "/v1/inbound-check-in"):
            self.assertEqual(request("GET", route)[0], 404, route)
            self.assertEqual(request("POST", route)[0], 404, route)
        status, headers, _ = request("POST", "/login", host=local, form={"key": key.decode()},
                                     Origin="http://" + local)
        self.assertEqual(status, 303)
        cookie = headers["Set-Cookie"].split(";")[0]
        _, _, owner = request("GET", "/", host=local, Cookie=cookie)
        import re
        csrf = re.search(rb'name="csrf" value="([^"]+)"', owner)[1].decode()
        status, _, issued = request("POST", "/action", host=local,
                                    form={"action": "issue-mobile-code", "channel": "manual", "csrf": csrf},
                                    Cookie=cookie, Origin="http://" + local)
        self.assertEqual(status, 200)
        manual = re.search(rb"<code>([\w-]{24})</code>", issued)[1].decode()
        payload = {"method": "manual", "code": manual}
        self.assertEqual(request("POST", "/mobile/check-in", form=payload, Origin="http://" + mobile)[0], 403)
        success, headers, body = request("POST", "/mobile/check-in", form=payload, Origin="https://" + mobile)
        self.assertEqual(success, 200)
        self.assertNotIn("Set-Cookie", headers)
        self.assertIn("התיקוף אושר".encode(), body)
        sms = issue(db, "sms", 90)
        self.assertEqual(deliver_local("sms", sms, b"x" * 48, port), 403)
        self.assertEqual(deliver_local("sms", sms, bridge, port), 200)
        self.assertEqual(deliver_local("sms", sms, bridge, port), 403)

        phrase = issue(db, "email", 90)
        self.assertEqual(deliver_local("email", phrase, bridge, port), 400)
        self.assertEqual(deliver_local("email", phrase, bridge, port, recipient="Wrong@example.test"), 403)
        keyfile = db.with_name("bridge.key")
        keyfile.write_bytes(bridge)
        keyfile.chmod(0o600)
        cmd = [sys.executable, str(Path(__file__).with_name("inbound_bridge.py")),
               "email", "--port", str(port), "--key-file", str(keyfile),
               "--expected-recipient", "Dms@example.test"]

        def receive(envelope, to):
            raw = f"To: {to}\r\nSubject: DMS CHECK-IN\r\n\r\n{phrase}".encode()
            cmd_with_recipient = cmd if envelope is None else [*cmd, "--envelope-recipient", envelope]
            call = subprocess.run(cmd_with_recipient, input=raw, capture_output=True, timeout=5)
            self.assertEqual(call.stdout, b"")
            self.assertNotIn(phrase.encode(), call.stderr)
            return call.returncode

        self.assertEqual(receive(None, "Dms@example.test"), 65)
        self.assertEqual(receive("Wrong@example.test", "Dms@example.test"), 65)
        self.assertEqual(receive("Dms@EXAMPLE.test", "unrelated@example.test"), 0)
        self.assertEqual(receive("Dms@example.test", "Dms@example.test"), 65)
        self.assertEqual(sum(event["kind"] == "phone_check_in_email"
                             for event in operate(db, "events", int(time.time()))), 1)
        otp = code_for_counter(seed, int(time.time()) // 30)
        payload = {"method": "totp", "code": otp}
        self.assertEqual(request("POST", "/mobile/check-in", form=payload, Origin="https://" + mobile)[0], 200)
        self.assertEqual(request("POST", "/mobile/check-in", form=payload, Origin="https://" + mobile)[0], 403)
