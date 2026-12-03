"""Authenticated local dashboard for the Dead Man Switch simulator."""
import argparse
from collections import deque
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from html import escape
import hmac
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import threading
import time
from urllib.parse import parse_qs

from deadman import StateError, doctor, is_halted, operate, poll_watch, watcher_lock


STATES = {
    "paused": ("Paused", "The timer is off. Arm it to start a new interval."),
    "armed": ("Armed", "Check in to renew the deadline."),
    "grace": ("Grace period", "The deadline passed. Check in or pause before grace ends."),
    "simulated": ("Simulation complete", "A simulated incident was recorded. Nothing was sent."),
}
ACTIONS = {
    "paused": [("arm", "Arm timer")],
    "armed": [("check-in", "Check in now"), ("pause", "Pause timer")],
    "grace": [("check-in", "Check in now"), ("pause", "Pause timer")],
    "simulated": [("reset", "Reset to paused")],
}
SESSION_TTL = 3600
STYLE = """
:root{color-scheme:dark;font:16px system-ui;background:#111613;color:#edf5ed}
*{box-sizing:border-box} body{margin:0} main{max-width:760px;margin:auto;padding:32px 18px 50px}
h1{font-size:clamp(2rem,7vw,3.7rem);line-height:1;margin:14px 0} h2{margin:0 0 .65em}
.eyebrow{font:600 .8rem ui-monospace,monospace;color:#a5e8ae;text-transform:uppercase;letter-spacing:.14em}
.panel{background:#1b231e;border:1px solid #34443a;border-radius:12px;padding:20px;margin:18px 0}
p,dt{color:#c1cdc2;line-height:1.45}.warning{color:#ffd58a}dl{display:grid;grid-template-columns:auto 1fr;gap:8px 16px}
dd{margin:0;overflow-wrap:anywhere}.controls{display:flex;flex-wrap:wrap;gap:9px}
button,input,a.button{border-radius:8px;font:inherit;padding:10px 13px;border:1px solid #74867a}
button{cursor:pointer;background:#bcf0bf;color:#142016;font-weight:650}button:focus,input:focus,a:focus{outline:3px solid #facd75}
button.secondary,a.button{background:#27352c;color:#edf5ed}input{background:#101612;color:#edf5ed;max-width:100%}
a{color:#bcf0bf}form.signin{display:grid;gap:12px;max-width:360px}ul{padding-left:1.25em}
"""


def make_key(path):
    """Write a random admin credential only on explicit local request."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    key = secrets.token_urlsafe(36)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(key + "\n")
        f.flush()
        os.fsync(f.fileno())
    return key


def read_key(path):
    """Require a private generated credential, not a default password."""
    with open(path, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise StateError("Admin key must be a regular file")
        if os.name == "posix" and info.st_mode & 0o077:
            raise StateError("Admin key must not be accessible to group or other users")
        raw = f.read(128).strip()
    if not re.fullmatch(rb"[A-Za-z0-9_-]{48}", raw):
        raise StateError("Invalid admin key; use the keygen command")
    return raw


def page(body):
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>Dead Man Switch</title><style>{STYLE}</style></head><body>'
            '<main><div class="eyebrow">Local console · simulation only</div>'
            '<h1>Dead Man Switch</h1><p>Nothing is sent outside this device.</p>'
            f'{body}</main></body></html>').encode("utf-8")


def utc(value):
    if value is None:
        return "Not scheduled"
    return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class Console(ThreadingHTTPServer):
    """Own one local watcher and bounded, in-memory sessions."""

    daemon_threads = True

    def __init__(self, address, path, key, checkin_key=None):
        super().__init__(address, Handler)
        self.path = path
        self.key = key
        self.checkin_key = checkin_key
        self.sessions = {}
        self.failures = deque()
        self.auth_lock = threading.Lock()
        self.stopping = threading.Event()
        self.watch_error = None
        self.hosts = {f"{host}:{self.server_port}" for host in ("127.0.0.1", "localhost")}

    def watch_loop(self, poll):
        """Keep polling after a simulated incident, so reset works from the browser."""
        try:
            poll_watch(self.path, poll, lambda _: None, time.time, time.monotonic,
                       self.stopping.wait, continuous=True, stop_requested=self.stopping.is_set)
        except (StateError, sqlite3.Error, OSError) as exc:
            self.watch_error = str(exc)
            print(f"Watcher stopped: {exc}", file=sys.stderr, flush=True)

    def new_session(self, password):
        with self.auth_lock:
            now = time.monotonic()
            while self.failures and now - self.failures[0] >= 60:
                self.failures.popleft()
            if len(self.failures) >= 10:
                return 429, None
            if not hmac.compare_digest(self.key, password.encode("utf-8")):
                self.failures.append(now)
                return 401, None
            self.failures.clear()
            self.sessions = {k: v for k, v in self.sessions.items() if v[1] > now}
            if len(self.sessions) >= 16:
                del self.sessions[next(iter(self.sessions))]
            token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            self.sessions[token] = (csrf, now + SESSION_TTL)
            return 303, token

    def session(self, token):
        with self.auth_lock:
            value = self.sessions.get(token)
            if value and value[1] > time.monotonic():
                return value[0]
            self.sessions.pop(token, None)
            return None

    def revoke(self, token):
        with self.auth_lock:
            self.sessions.pop(token, None)

    def state_and_activity(self):
        """Show a bounded snapshot without taking the writer reservation."""
        uri = self.path.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            row = db.execute("SELECT state, deadline, grace_ends, interval_seconds, grace_seconds FROM switch WHERE id=1").fetchone()
            if not row:
                raise StateError("No switch is initialized")
            entries = db.execute("SELECT at, kind FROM events ORDER BY id DESC LIMIT 15").fetchall()
            # The completed-transition event is the dry-run outbox record.
            # Derive it in the same read snapshot; no second write or sender.
            notices = db.execute("""SELECT id, at FROM events WHERE kind='would_notify'
                                    ORDER BY id DESC LIMIT 15""").fetchall()
            return (*row, is_halted(db), entries, notices)


class Handler(BaseHTTPRequestHandler):
    """Accept bounded form traffic only for the local browser origin."""

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_):
        pass  # Never log credentials or form content.

    def respond(self, code, body="", location=None, cookie=None):
        data = page(body) if body else b""
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; "
                         "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if location:
            self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def host(self):
        values = self.headers.get_all("Host", [])
        return values[0] if len(values) == 1 and values[0] in self.server.hosts else None

    def token(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            return cookie["dms_session"].value if "dms_session" in cookie else ""
        except CookieError:
            return ""

    def signin(self, code=200, message=""):
        self.respond(code, '<section class="panel"><h2>Sign in</h2>'
                     f'<p class="warning">{escape(message)}</p>'
                     '<form class="signin" method="post" action="/login">'
                     '<label for="key">Admin key</label>'
                     '<input type="password" id="key" name="key" autocomplete="current-password" required>'
                     '<button>Open console</button></form></section>')

    def button(self, csrf, value, label):
        return (f'<form method="post" action="/action"><input type="hidden" name="csrf" value="{csrf}">'
                f'<button name="action" value="{value}">{label}</button></form>')

    def do_GET(self):
        if not self.host():
            return self.respond(400, "<p>Use the configured local URL.</p>")
        if self.path != "/":
            return self.respond(404, "<p>Not found.</p>")
        csrf = self.server.session(self.token())
        if not csrf:
            return self.signin()
        try:
            state, deadline, grace, interval_seconds, grace_seconds, halted, entries, notices = (
                self.server.state_and_activity())
            name, detail = STATES[state]
            blocked = self.server.watch_error
            controls = ACTIONS[state] if not blocked else ([("pause", "Pause timer")] if state in ("armed", "grace") else [])
            if halted:
                name, detail = "Halted", "The timer is off and cannot be armed. Clearing the halt does not rearm it."
                controls = [("clear-halt", "Clear halt (stay paused)")] if not blocked else []
            else:
                controls = [*controls, ("halt", "Emergency halt")]
            settings = ""
            if state == "paused" and not halted and not blocked:
                settings = (
                    '<section class="panel"><h2>Timer settings</h2><form class="signin" method="post" action="/action">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    '<label for="interval">Check-in interval (seconds)</label>'
                    f'<input id="interval" name="interval" type="number" min="1" max="31536000" required value="{interval_seconds}">'
                    '<label for="grace">Grace period (seconds)</label>'
                    f'<input id="grace" name="grace" type="number" min="1" max="31536000" required value="{grace_seconds}">'
                    '<button name="action" value="configure">Save timing</button></form></section>'
                )
            buttons = "".join(self.button(csrf, *control) for control in controls)
            buttons += self.button(csrf, "logout", "Sign out")
            journal = "".join(f"<li><time>{escape(utc(at))}</time> · {escape(kind.replace('_', ' '))}</li>"
                              for at, kind in entries)
            outbox = ("<ul>" + "".join(
                f"<li>Incident #{event_id} · <time>{escape(utc(at))}</time> · "
                "<strong>Simulated only</strong> (not sent)</li>"
                for event_id, at in notices
            ) + "</ul>") if notices else "<p>No simulated alerts yet.</p>"
            warning = f'<p class="warning">Watcher stopped: {escape(blocked)}. Inspect the clock or database, then restart.</p>' if blocked else ""
            self.respond(200, f'<section class="panel"><h2>{name}</h2><p>{detail}</p>{warning}'
                         f'<dl><dt>Deadline</dt><dd>{utc(deadline)}</dd><dt>Grace ends</dt><dd>{utc(grace)}</dd></dl>'
                         f'<div class="controls">{buttons}<a class="button" href="/">Refresh</a></div></section>'
                         f'{settings}'
                         '<section class="panel"><h2>Simulated alert outbox</h2>'
                         '<p>Up to 15 completed simulations. These records are never delivered.</p>'
                         f'{outbox}</section>'
                         f'<section class="panel"><h2>Recent events</h2><ul>{journal}</ul></section>')
        except (StateError, sqlite3.Error, OSError, ValueError, KeyError, OverflowError):
            self.respond(503, '<p>Database is unavailable or invalid. Run the local doctor command.</p>')

    def api_check_in(self):
        """Accept an opt-in bearer credential with check-in authority only."""
        key = self.server.checkin_key
        if key is None:
            return self.respond(404, "<p>Not found.</p>")
        auth = self.headers.get_all("Authorization", [])
        self_header = auth[0].encode("utf-8") if len(auth) == 1 else b""
        if (not self.host() or self.headers.get_all("Origin") or
                not hmac.compare_digest(self_header, b"Bearer " + key)):
            return self.respond(403)
        if self.headers.get("Transfer-Encoding") or self.headers.get_all("Content-Length", []) not in ([], ["0"]):
            return self.respond(400)
        if self.server.watch_error:
            return self.respond(503)
        try:
            operate(self.server.path, "check-in", int(time.time()))
        except StateError:
            return self.respond(409)
        except (sqlite3.Error, OSError):
            return self.respond(503)
        return self.respond(204)

    def do_POST(self):
        if self.path == "/v1/check-in":
            return self.api_check_in()
        host = self.host()
        origins = self.headers.get_all("Origin", [])
        same_origin = origins == [f"http://{host}"]
        # Some browsers omit Origin on same-origin navigations. Fetch Metadata
        # is browser-controlled; neither cross-site nor same-site qualifies.
        if origins in ([], ["null"]):
            same_origin = self.headers.get_all("Sec-Fetch-Site", []) == ["same-origin"]
        if not host or not same_origin:
            return self.respond(403, "<p>Request did not come from this console.</p>")
        if self.path not in ("/login", "/action"):
            return self.respond(404, "<p>Not found.</p>")
        if self.headers.get("Transfer-Encoding") or self.headers.get_content_type() != "application/x-www-form-urlencoded":
            return self.respond(400, "<p>Expected a local form.</p>")
        try:
            values = self.headers.get_all("Content-Length", [])
            if len(values) != 1 or not 1 <= int(values[0]) <= 8192:
                raise ValueError
            body = self.rfile.read(int(values[0])).decode("utf-8")
            fields = parse_qs(body, strict_parsing=True, max_num_fields=4)
        except (ValueError, OSError):
            return self.respond(400, "<p>Invalid form.</p>")
        if self.path == "/login":
            code, token = self.server.new_session(fields.get("key", [""])[0])
            if token:
                self.server.revoke(self.token())
                return self.respond(303, location="/", cookie=(
                    f"dms_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}"))
            return self.signin(code, "Try again in a minute." if code == 429 else "Wrong admin key.")
        current_token = self.token()
        csrf = self.server.session(current_token)
        supplied = fields.get("csrf", [""])[0]
        if not csrf or not hmac.compare_digest(csrf.encode("ascii"), supplied.encode("utf-8")):
            return self.respond(403, "<p>Sign in and use a form from this console.</p>")
        action = fields.get("action", [""])[0]
        if action == "logout":
            self.server.revoke(current_token)
            return self.respond(303, location="/", cookie=(
                "dms_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"))
        if action not in {"arm", "check-in", "pause", "reset", "halt", "clear-halt", "configure"}:
            return self.respond(400, "<p>Unknown action.</p>")
        if self.server.watch_error and action not in {"pause", "halt"}:
            return self.respond(409, '<p>Restart the watcher before trying this action.</p><a href="/">Back</a>')
        try:
            timing = {}
            if action == "configure":
                for name in ("interval", "grace"):
                    value, *extra = fields.get(name, [""])
                    if extra or not re.fullmatch(r"[0-9]{1,8}", value):
                        raise StateError("Enter whole seconds for both durations")
                    timing[name] = int(value)
            operate(self.server.path, action, int(time.time()), **timing)
        except StateError as exc:
            return self.respond(409, f'<p>{escape(str(exc))}</p><a href="/">Back</a>')
        except (sqlite3.Error, OSError):
            return self.respond(503, '<p>Database unavailable. Run the local doctor command.</p>')
        self.respond(303, location="/")


@contextmanager
def running_console(db, key, address, poll, *, checkin_key=None):
    """Wire the real watcher to the HTTP server and shut it down cleanly."""
    if checkin_key is not None and hmac.compare_digest(key, checkin_key):
        raise StateError("The check-in key must be different from the admin key")
    with watcher_lock(db) as source:
        report = doctor(source)
        if not report["ok"]:
            raise StateError("; ".join(report["issues"]))
        with Console(address, source, key, checkin_key) as http:
            worker = threading.Thread(target=http.watch_loop, args=(poll,), daemon=True)
            worker.start()
            try:
                yield http
            finally:
                http.stopping.set()
                worker.join()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", default="deadman.sqlite3")
    cmd = p.add_subparsers(dest="command", required=True)
    gen = cmd.add_parser("keygen", help="create an admin key and show it once")
    gen.add_argument("--out", required=True)
    serve = cmd.add_parser("serve", help="run the local browser console and watcher")
    serve.add_argument("--key-file", required=True)
    serve.add_argument("--check-in-key-file", default=os.environ.get("DMS_CHECKIN_KEY_FILE"),
                       help="enable the local machine check-in endpoint with this separate key")
    serve.add_argument("--port", default=8765, type=int)
    serve.add_argument("--poll", default=1, type=int, choices=range(1, 61), metavar="{1..60}")
    serve.add_argument("--container-listen", action="store_true",
                       help="bind inside Docker only; publish the host port on 127.0.0.1")
    a = p.parse_args(argv)
    try:
        if a.command == "keygen":
            print(make_key(a.out))
            return 0
        bind = "0.0.0.0" if a.container_listen else "127.0.0.1"
        checkin_key = read_key(a.check_in_key_file) if a.check_in_key_file else None
        with running_console(a.db, read_key(a.key_file), (bind, a.port), a.poll,
                             checkin_key=checkin_key) as http:
            print(f"Local console: http://127.0.0.1:{http.server_port}", flush=True)
            http.serve_forever()
        return 0
    except KeyboardInterrupt:
        return 130
    except FileExistsError:
        print("Error: target file already exists; refusing to overwrite", file=sys.stderr)
    except (OSError, sqlite3.Error, StateError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
