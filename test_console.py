"""Exercise the actual browser HTTP path with a disposable switch."""
import http.client
import json
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

from console_app import make_key, read_key, running_console
from deadman import StateError, init, operate


class ConsoleTest(unittest.TestCase):
    def test_key_is_private_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "admin.key"
            key = make_key(path)
            self.assertEqual(read_key(path), key.encode("ascii"))
            with self.assertRaises(FileExistsError):
                make_key(path)
            self.assertEqual(read_key(path), key.encode("ascii"))

    def test_machine_key_is_disabled_by_default_and_cannot_be_admin_key(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "switch.db"
            key = secrets.token_urlsafe(36).encode("ascii")
            init(db, 60, 5, int(time.time()))
            with self.assertRaisesRegex(StateError, "must be different"):
                with running_console(db, key, ("127.0.0.1", 0), 1, checkin_key=key):
                    self.fail("started with an overprivileged check-in key")
            with running_console(db, key, ("127.0.0.1", 0), 1) as server:
                self.assertIsNone(server.checkin_key)

    def test_health_waits_for_watch_and_fails_without_storage(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "sample.sqlite3"
            init(db, interval=60, grace=30, now=int(time.time()))
            key = secrets.token_urlsafe(36).encode("ascii")

            def probe(port, path, host=None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("GET", path, headers={} if host is None else {"Host": host})
                    response = conn.getresponse()
                    return response.status, response.read()
                finally:
                    conn.close()

            # Run the original watcher only after the first probes. Repeat with
            # the same initialized database to check readiness resets on restart.
            from unittest.mock import patch
            from console_app import poll_watch
            for _ in range(2):
                gate = threading.Event()

                def delayed_poll(*args, **kwargs):
                    if not gate.wait(5):
                        raise StateError("test gate timed out")
                    return poll_watch(*args, **kwargs)

                with patch("console_app.poll_watch", delayed_poll):
                    with running_console(db, key, ("127.0.0.1", 0), 60,
                                         mobile_enabled=True, mobile_host="phone.example.com") as server:
                        worker = threading.Thread(target=server.serve_forever, daemon=True)
                        worker.start()
                        port = server.server_port
                        try:
                            self.assertEqual(probe(port, "/health/live"), (200, b'{"status":"live"}'))
                            self.assertEqual(probe(port, "/health/ready"), (503, b'{"status":"not_ready"}'))
                            self.assertEqual(probe(port, "/health/live", "phone.example.com")[0], 404)
                            self.assertEqual(probe(port, "/health/ready", "example.invalid")[0], 400)
                            gate.set()
                            deadline = time.monotonic() + 3
                            while probe(port, "/health/ready")[0] != 200:
                                self.assertLess(time.monotonic(), deadline)
                                time.sleep(0.02)
                            self.assertEqual(probe(port, "/health/ready"), (200, b'{"status":"ready"}'))
                            switch = server.switches[""]
                            fresh_poll = switch.last_poll
                            switch.last_poll = time.monotonic() - 200
                            self.assertEqual(probe(port, "/health/ready")[0], 503)
                            switch.last_poll = fresh_poll
                            hidden = db.with_suffix(".hidden")
                            db.rename(hidden)
                            try:
                                self.assertEqual(probe(port, "/health/ready"), (503, b'{"status":"not_ready"}'))
                                self.assertEqual(probe(port, "/health/live")[0], 200)
                                self.assertFalse(db.exists())
                            finally:
                                hidden.rename(db)
                            self.assertEqual(probe(port, "/health/ready")[0], 200)
                        finally:
                            gate.set()
                            server.shutdown()
                            worker.join(5)

    def test_full_local_http_workflow_and_default_denials(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "sample.sqlite3"
            key = secrets.token_urlsafe(36)
            init(db, interval=4, grace=1, now=int(time.time()))
            machine_key = secrets.token_urlsafe(36)
            with running_console(db, key.encode("ascii"), ("127.0.0.1", 0), 1,
                                 checkin_key=machine_key.encode("ascii")) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    self.exercise(server, db, key, machine_key)
                finally:
                    server.shutdown()
                    thread.join(5)

    def exercise(self, server, db, key, machine_key):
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

        def timer_action(action, body, proof, auth, source=origin):
            conn = http.client.HTTPConnection(host, timeout=5)
            try:
                conn.request("POST", "/api/timer/" + action, json.dumps(body),
                             {"Content-Type": "application/json", "Cookie": auth,
                              "Origin": source, "X-DMS-CSRF": proof})
                response = conn.getresponse()
                return response.status, response.read()
            finally:
                conn.close()

        def ping(bearer, **extra):
            conn = http.client.HTTPConnection(host, timeout=5)
            try:
                conn.request("POST", "/v1/check-in", headers={"Authorization": "Bearer " + bearer, **extra})
                response = conn.getresponse()
                response.read()
                return response.status
            finally:
                conn.close()

        def post(action, proof):
            return request("POST", "/action", {"action": action, "csrf": proof}, cookie=cookie)

        code, headers, public = request("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("Sign in", public)
        self.assertEqual(request("GET", "/api/timer")[0], 403)
        self.assertEqual(request("GET", "/api/time")[0], 403)
        self.assertNotIn("Recent events", public)
        self.assertNotIn("Simulated alert outbox", public)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(request("GET", "/", to_host="example.invalid")[0], 400)
        self.assertEqual(request("POST", "/login", {"key": key},
                                 from_origin="http://example.invalid")[0], 403)
        self.assertEqual(request("POST", "/action", {"action": "arm", "csrf": "x"})[0], 403)
        self.assertEqual(request("POST", "/login", {"key": "bad"})[0], 401)
        self.assertEqual(request("POST", "/login", {"key": machine_key})[0], 401)
        self.assertEqual(ping(key), 403)
        self.assertEqual(ping(machine_key, Origin=origin), 403)
        self.assertEqual(ping(machine_key), 409)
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
        self.assertIn('id="live-countdown"', panel)
        clock = json.loads(request("GET", "/api/time", cookie=cookie)[2])
        self.assertEqual(clock["clock_source"], "host UTC")
        self.assertIs(clock["atomic_traceability_verified"], False)
        self.assertIn(clock["host_ntp"], ("synchronized", "not synchronized", "unknown"))
        status = json.loads(request("GET", "/api/timer", cookie=cookie)[2])
        self.assertEqual(status["state"], "paused")
        self.assertEqual(status["csrf"], csrf)
        self.assertEqual(timer_action("start", {"duration_seconds": 60}, "wrong", cookie)[0], 403)
        self.assertEqual(timer_action("start", {"duration_seconds": 60}, csrf, "")[0], 403)
        self.assertEqual(timer_action("start", {"duration_seconds": 60}, csrf, cookie,
                                      source="http://example.invalid")[0], 403)
        self.assertEqual(timer_action("start", {"duration_seconds": True}, csrf, cookie)[0], 400)
        code, payload = timer_action("start", {"duration_seconds": 60}, csrf, cookie)
        self.assertEqual(code, 200)
        countdown = json.loads(payload)
        self.assertEqual(countdown["state"], "armed")
        self.assertEqual(countdown["phase_deadline_ms"] - countdown["phase_start_ms"], 60000)
        self.assertEqual(operate(db, "status", 0)["interval_seconds"], 4)
        self.assertEqual(timer_action("start", {"duration_seconds": 20}, csrf, cookie)[0], 409)
        self.assertEqual(json.loads(timer_action("reset", {}, csrf, cookie)[1])["state"], "paused")

        def configure(interval, grace, proof=csrf):
            return request("POST", "/action", {"action": "configure", "csrf": proof,
                                                "interval": interval, "grace": grace}, cookie=cookie)[0]

        self.assertEqual(configure("5", "2", "wrong"), 403)
        self.assertEqual(configure("5", "0"), 409)
        self.assertEqual(configure("3", "1"), 303)
        self.assertEqual(operate(db, "status", 0)["interval_seconds"], 3)
        self.assertEqual(post("arm", csrf)[0], 303)
        self.assertEqual(configure("1", "1"), 409)
        self.assertEqual(ping(machine_key), 204)
        self.assertEqual(operate(db, "events", 0)[-1]["kind"], "checked_in")
        self.assertEqual(post("halt", csrf)[0], 303)
        halted = request("GET", "/", cookie=cookie)[2]
        self.assertIn("Clear halt (stay paused)", halted)
        self.assertEqual(timer_action("reset", {}, csrf, cookie)[0], 409)
        self.assertEqual(ping(machine_key), 409)
        self.assertNotIn("Arm timer", halted)
        self.assertEqual(post("arm", csrf)[0], 409)
        self.assertEqual(post("clear-halt", csrf)[0], 303)
        self.assertEqual(operate(db, "status", 0)["state"], "paused")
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
        def review(action, incident_id, proof=csrf, auth=cookie):
            return request("POST", "/action", {"action": action, "csrf": proof,
                                               "incident": incident_id}, cookie=auth)[0]

        incident_id = records[0]["id"]
        self.assertIn("Awaiting review", panel)
        self.assertEqual(review("approve-alert", incident_id, auth=""), 403)
        self.assertEqual(review("approve-alert", incident_id, proof="wrong"), 403)
        self.assertEqual(review("approve-alert", incident_id + 1), 409)
        self.assertEqual(review("rehearse-alert", incident_id), 409)
        self.assertEqual(review("approve-alert", incident_id), 303)
        self.assertEqual(review("rehearse-alert", incident_id), 303)
        self.assertEqual(review("rehearse-alert", incident_id), 303)
        self.assertIn("Local rehearsal verified", request("GET", "/", cookie=cookie)[2])
        self.assertEqual(sum(e["kind"] == "alert_rehearsed_locally" for e in operate(db, "events", 0)), 1)
        self.assertIn("Approved in simulation", request("GET", "/", cookie=cookie)[2])
        self.assertEqual(review("cancel-alert", incident_id), 303)
        self.assertIn("Canceled", request("GET", "/", cookie=cookie)[2])
        self.assertEqual(review("rehearse-alert", incident_id), 409)
        self.assertEqual(review("approve-alert", incident_id), 409)
        self.assertEqual(post("reset", csrf)[0], 303)
        reset_panel = request("GET", "/", cookie=cookie)[2]
        self.assertIn("Arm timer", reset_panel)
        self.assertEqual(reset_panel.count(incident), 1)
        self.assertIn("Canceled", reset_panel)
        self.assertNotIn("Approve simulation", reset_panel)
        self.assertEqual(review("approve-alert", incident_id), 409)
        self.assertEqual(post("logout", csrf)[0], 303)
        self.assertIn("Sign in", request("GET", "/", cookie=cookie)[2])
        self.assertEqual(post("arm", csrf)[0], 403)


if __name__ == "__main__":
    unittest.main()
