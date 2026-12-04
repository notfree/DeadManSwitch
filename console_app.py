"""Authenticated local dashboard for the Dead Man Switch simulator."""
import argparse
from collections import deque
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import escape
import hmac
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs

from deadman import StateError, doctor, is_halted, operate, outbox_rows, poll_watch, rehearse_alert, rehearsal_receipt, review_alert, snapshot, watcher_lock
from owner_totp import accept_once, enroll, read_seed
from vault_store import MAX_ENTRY, read_entries, save_entry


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
COUNTDOWN_SCRIPT = Path(__file__).with_name("countdown.js")
VAULT_SCRIPT = Path(__file__).with_name("vault.js")
STYLE = """
:root{color-scheme:dark;font:16px system-ui;background:#111613;color:#edf5ed}
*{box-sizing:border-box} body{margin:0} main{max-width:760px;margin:auto;padding:32px 18px 50px}
h1{font-size:clamp(2rem,7vw,3.7rem);line-height:1;margin:14px 0} h2{margin:0 0 .65em}
.eyebrow{font:600 .8rem ui-monospace,monospace;color:#a5e8ae;text-transform:uppercase;letter-spacing:.14em}
.panel{background:#1b231e;border:1px solid #34443a;border-radius:12px;padding:20px;margin:18px 0}
p,dt{color:#c1cdc2;line-height:1.45}.warning{color:#ffd58a}dl{display:grid;grid-template-columns:auto 1fr;gap:8px 16px}
dd{margin:0;overflow-wrap:anywhere}.controls{display:flex;flex-wrap:wrap;gap:9px}
button,input,textarea,select,a.button{border-radius:8px;font:inherit;padding:10px 13px;border:1px solid #74867a}
button{cursor:pointer;background:#bcf0bf;color:#142016;font-weight:650}button:focus,input:focus,a:focus{outline:3px solid #facd75}
button.secondary,a.button{background:#27352c;color:#edf5ed}input,textarea,select{background:#101612;color:#edf5ed;max-width:100%}
.countdown{display:grid;grid-template-columns:minmax(0,220px) minmax(0,1fr);gap:20px;align-items:center}
.dial{position:relative;display:grid;place-items:center;aspect-ratio:1;color:#a5e8ae}
.dial svg,.dial output{grid-area:1/1}.dial svg{width:100%;transform:rotate(-90deg)}
.dial circle{fill:none;stroke-width:3}.dial-track{stroke:#34443a}.dial-progress{stroke:currentColor;stroke-linecap:round}
.dial output{font:700 clamp(1.1rem,5vw,1.75rem) ui-monospace,monospace;z-index:1}
.countdown[data-phase=grace] .dial{color:#ffd58a}
.countdown[data-phase=simulated] .dial{color:#ff8c8c}
.countdown[data-phase=simulated]{border-color:#9a4c4c;animation:sequence-reveal .8s ease-out}
@keyframes sequence-reveal{from{box-shadow:inset 0 0 36px #8b3434}to{box-shadow:inset 0 0 0 transparent}}
@media(prefers-reduced-motion:reduce){.countdown[data-phase=simulated]{animation:none}}
.countdown dd{font-family:ui-monospace,monospace}
@media(max-width:560px){.countdown{grid-template-columns:1fr}.dial{width:min(100%,210px);margin:auto}}
a{color:#bcf0bf}.signin{display:grid;gap:12px;max-width:360px}ul{padding-left:1.25em}
#vault-controls{min-width:0;border:0;margin:0;padding:0}#vault-controls input,#vault-controls select{width:100%}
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


@dataclass
class LocalSwitch:
    slug: str
    label: str
    path: Path
    checkin_key: bytes | None = field(default=None, repr=False)
    watch_error: str | None = None

    @property
    def prefix(self):
        return f"/switches/{self.slug}" if self.slug else ""

    @property
    def url(self):
        return self.prefix or "/"


SWITCH_ID = r"[a-z0-9][a-z0-9-]{0,31}"


def read_switches(path):
    """Read a bounded, operator-authored list of preinitialized switches."""
    path = Path(path).resolve(strict=True)
    with path.open("rb") as f:
        raw = f.read(65537)
    if len(raw) > 65536:
        raise StateError("Switch registry is too large")
    entries = json.loads(raw)
    if not isinstance(entries, list) or len(entries) > 16:
        raise StateError("Switch registry must be a list of up to 16 additional switches")
    switches = []
    for entry in entries:
        keys = {"id", "label", "database", "check_in_key_file"}
        if (not isinstance(entry, dict) or entry.keys() - keys or
                not all(isinstance(value, str) and value for value in entry.values()) or
                not {"id", "label", "database"} <= entry.keys()):
            raise StateError("Each switch needs id, label and database; check_in_key_file is optional")
        slug, label = entry["id"], entry["label"]
        if not re.fullmatch(SWITCH_ID, slug) or not label.isprintable() or len(label) > 64:
            raise StateError("Invalid switch ID or label")
        keyfile = entry.get("check_in_key_file")
        switches.append(LocalSwitch(slug, label, path.parent / entry["database"],
                                    read_key(path.parent / keyfile) if keyfile else None))
    return switches


def switch_csrf(secret, switch):
    """Bind a form to the selected switch without changing owner sessions."""
    return hmac.new(secret.encode("ascii"), switch.slug.encode("ascii"), "sha256").hexdigest()


class Console(ThreadingHTTPServer):
    """Own a bounded set of local watchers and in-memory owner sessions."""

    daemon_threads = True

    def __init__(self, address, switches, key, totp_seed=None):
        super().__init__(address, Handler)
        self.switches = {switch.slug: switch for switch in switches}
        self.key = key
        self.totp_seed = totp_seed
        self.sessions = {}
        self.failures = deque()
        self.auth_lock = threading.Lock()
        self.stopping = threading.Event()
        self.clock_lock = threading.Lock()
        self.clock_probe_after = 0.0
        self.ntp_status = "unknown"
        self.hosts = {f"{host}:{self.server_port}" for host in ("127.0.0.1", "localhost")}

    @property
    def checkin_key(self):
        return self.switches[""].checkin_key

    def watch_loop(self, switch, poll):
        """Keep polling after a simulated incident and isolate watcher errors."""
        try:
            poll_watch(switch.path, poll, lambda _: None, time.time, time.monotonic,
                       self.stopping.wait, continuous=True, stop_requested=self.stopping.is_set)
        except (StateError, sqlite3.Error, OSError) as exc:
            switch.watch_error = str(exc)
            print(f"Watcher {switch.slug or 'primary'} stopped: {exc}", file=sys.stderr, flush=True)

    def new_session(self, password, otp=""):
        with self.auth_lock:
            now = time.monotonic()
            while self.failures and now - self.failures[0] >= 60:
                self.failures.popleft()
            if len(self.failures) >= 10:
                return 429, None
            correct = hmac.compare_digest(self.key, password.encode("utf-8"))
            if correct and self.totp_seed is not None:
                try:
                    correct = accept_once(self.switches[""].path, self.totp_seed, otp, time.time())
                except (sqlite3.Error, OSError):
                    return 503, None
            if not correct:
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

    def clock_sample(self):
        """Report the OS clock; an unavailable NTP signal is never guessed."""
        if time.monotonic() >= self.clock_probe_after and self.clock_lock.acquire(blocking=False):
            try:
                if time.monotonic() >= self.clock_probe_after:
                    self.clock_probe_after = time.monotonic() + 60
                    self.ntp_status = "unknown"
                    if sys.platform.startswith("linux"):
                        try:
                            result = subprocess.run(
                                ["timedatectl", "show", "--property=NTPSynchronized", "--value"],
                                capture_output=True, text=True, timeout=1, check=True)
                            self.ntp_status = {"yes": "synchronized", "no": "not synchronized"}.get(
                                result.stdout.strip(), "unknown")
                        except (OSError, subprocess.SubprocessError):
                            pass
            finally:
                self.clock_lock.release()
        return {"server_time_ms": time.time_ns() // 1_000_000,
                "clock_source": "host UTC", "host_ntp": self.ntp_status,
                "atomic_traceability_verified": False}

    def timer_sample(self, switch):
        """Read existing durable timer state without holding the writer lock."""
        with closing(sqlite3.connect(switch.path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            state = snapshot(db)
            start = stop = None
            if state["state"] == "armed":
                entry = db.execute("""SELECT at FROM events
                                      WHERE kind IN ('armed','checked_in','countdown_started')
                                      ORDER BY id DESC LIMIT 1""").fetchone()
                stop = state["deadline"]
                start = entry[0] if entry else stop - state["interval_seconds"]
            elif state["state"] == "grace":
                stop = state["grace_ends"]
                start = stop - state["grace_seconds"]
        clock = self.clock_sample()
        return {**clock, "state": state["state"], "halted": state["halted"],
                "watcher_stopped": bool(switch.watch_error),
                "phase_start_ms": None if start is None else start * 1000,
                "phase_deadline_ms": None if stop is None else stop * 1000,
                "remaining_ms": None if stop is None else max(0, stop * 1000 - clock["server_time_ms"]),
                "simulation_only": True}

    def state_and_activity(self, switch):
        """Show a bounded snapshot without taking the writer reservation."""
        uri = switch.path.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            row = db.execute("SELECT state, deadline, grace_ends, interval_seconds, grace_seconds FROM switch WHERE id=1").fetchone()
            if not row:
                raise StateError("No switch is initialized")
            entries = db.execute("SELECT at, kind FROM events ORDER BY id DESC LIMIT 15").fetchall()
            # The completed-transition event is the dry-run outbox record.
            # Derive it in the same read snapshot; no second write or sender.
            notices = outbox_rows(db)
            receipts = {item[0]: rehearsal_receipt(db, item[0]) for item in notices}
            return (*row, is_halted(db), entries, notices, receipts)


class Handler(BaseHTTPRequestHandler):
    """Accept bounded form traffic only for the local browser origin."""

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_):
        pass  # Never log credentials or form content.

    def respond(self, code, body="", location=None, cookie=None, *, content_type="text/html"):
        data = body if isinstance(body, bytes) else page(body) if body else b""
        self.send_response(code)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; "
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
        otp = ('<label for="otp">Authenticator code</label>'
               '<input id="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" '
               'pattern="[0-9]{6}" maxlength="6" required>') if self.server.totp_seed is not None else ""
        self.respond(code, '<section class="panel"><h2>Sign in</h2>'
                     f'<p class="warning">{escape(message)}</p>'
                     '<form class="signin" method="post" action="/login">'
                     '<label for="key">Admin key</label>'
                     '<input type="password" id="key" name="key" autocomplete="current-password" required>'
                     f'{otp}<button>Open console</button></form></section>')

    def button(self, switch, csrf, value, label):
        return (f'<form method="post" action="{switch.prefix}/action"><input type="hidden" name="csrf" value="{csrf}">'
                f'<button name="action" value="{value}">{label}</button></form>')

    def outbox(self, switch, csrf, state, blocked, notices, receipts):
        if not notices:
            return "<p>No simulated alerts yet.</p>"
        rows = []
        for index, (incident, at, decision) in enumerate(notices):
            active = state == "simulated" and index == 0
            status = {
                None: "Awaiting review" if active else "Closed without approval",
                "approved": "Approved in simulation" if active else "Closed · approval recorded",
                "canceled": "Canceled",
            }[decision]
            actions = []
            if active and decision is None and not blocked:
                actions.append(("approve-alert", "Approve simulation"))
            receipt = receipts.get(incident)
            if active and decision == "approved" and not blocked and not receipt:
                actions.append(("rehearse-alert", "Rehearse with dummy data"))
            if receipt:
                status += " · Local rehearsal verified (nothing sent)"
            if active and decision != "canceled":
                actions.append(("cancel-alert", "Cancel alert"))
            controls = "".join(
                f'<form method="post" action="{switch.prefix}/action">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="incident" value="{incident}">'
                f'<button name="action" value="{action}">{label}</button></form>'
                for action, label in actions)
            rows.append(f"<li>Incident #{incident} · <time>{escape(utc(at))}</time> · "
                        f"<strong>Simulated only</strong> (not sent) · {status}"
                        f'<div class="controls">{controls}</div></li>')
        return "<ul>" + "".join(rows) + "</ul>"

    def select_switch(self, primary_path, suffix):
        if self.path == primary_path:
            return self.server.switches[""]
        match = re.fullmatch(r"/switches/(" + SWITCH_ID + ")" + re.escape(suffix), self.path)
        return self.server.switches.get(match[1]) if match else None

    def send_json(self, code, data):
        self.respond(code, json.dumps(data, separators=(",", ":")).encode("utf-8"),
                     content_type="application/json")

    def timer_post(self, switch, action):
        session = self.server.session(self.token())
        proof = self.headers.get_all("X-DMS-CSRF", [])
        if (not session or len(proof) != 1 or not hmac.compare_digest(
                switch_csrf(session, switch).encode("ascii"), proof[0].encode("utf-8"))):
            return self.send_json(403, {"error": "Owner session and switch CSRF token required"})
        if self.headers.get("Transfer-Encoding") or self.headers.get_content_type() != "application/json":
            return self.send_json(400, {"error": "Expected application/json"})
        try:
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not 1 <= int(lengths[0]) <= 1024:
                raise ValueError
            body = json.loads(self.rfile.read(int(lengths[0])))
            starting = action == "start"
            if not isinstance(body, dict) or set(body) != ({"duration_seconds"} if starting else set()):
                raise ValueError
            duration = body.get("duration_seconds")
            if starting and (type(duration) is not int or not 1 <= duration <= 31536000):
                raise ValueError
        except (ValueError, OSError, RecursionError):
            return self.send_json(400, {"error": "Invalid timer parameters"})
        if starting and switch.watch_error:
            return self.send_json(409, {"error": "Restart the watcher before starting"})
        try:
            operate(switch.path, "start-countdown" if starting else "reset-countdown",
                    int(time.time()), interval=duration)
            self.send_json(200, self.server.timer_sample(switch))
        except StateError as exc:
            self.send_json(409, {"error": str(exc)})
        except (sqlite3.Error, OSError):
            self.send_json(503, {"error": "Timer storage unavailable"})

    def countdown_panel(self, switch):
        return (f'<section class="panel countdown" id="live-countdown" data-timer="{switch.prefix}/api/timer">'
                '<div class="dial"><svg viewBox="0 0 100 100" aria-hidden="true">'
                '<circle class="dial-track" cx="50" cy="50" r="45" />'
                '<circle class="dial-progress" cx="50" cy="50" r="45" pathLength="100" stroke-dasharray="0 100" />'
                '</svg><output id="counter" aria-live="off">--:--.---</output></div>'
                '<div><div class="eyebrow">Live · simulation only</div><h2>Countdown</h2>'
                '<p id="counter-phase" role="status">Waiting for server clock…</p>'
                '<dl><dt>Server UTC</dt><dd id="counter-utc">—</dd>'
                '<dt>Clock sync</dt><dd id="counter-sync">—</dd></dl></div>'
                '<script defer src="/countdown.js"></script></section>')

    def vault_enabled(self):
        host = self.host()
        return bool(host and host.split(":", 1)[0] in {"localhost", "127.0.0.1"})

    def vault_panel(self, switch, csrf):
        title = '<section class="panel"><h2>Encrypted vault</h2>'
        if not self.vault_enabled():
            return title + '<p>Locked on LAN HTTP. Open the console through an SSH tunnel at localhost.</p></section>'
        return (title + f'<div id="private-vault" data-api="{switch.prefix}/api/vault" data-csrf="{csrf}">'
                '<p>Private notes or one file per entry, up to 1 MiB. Keep the passphrase separately; we cannot recover it. '
                'Use test data until you have verified backups and secure access.</p>'
                '<fieldset id="vault-controls" disabled><div class="signin">'
                '<label for="vault-pass">Vault passphrase</label>'
                '<input id="vault-pass" type="password" autocomplete="off" maxlength="1024">'
                '<label for="vault-note">Private note (or select a file)</label>'
                '<textarea id="vault-note" rows="4" maxlength="1048576"></textarea>'
                '<label for="vault-file">File</label><input id="vault-file" type="file">'
                '<button id="vault-save" type="button">Encrypt and save</button>'
                '<label for="vault-items">Saved entries</label><select id="vault-items"></select>'
                '<button id="vault-open" type="button">Unlock entry</button>'
                '<button id="vault-lock" type="button">Clear plaintext</button>'
                '<textarea id="vault-output" aria-label="Decrypted note" rows="4" readonly hidden></textarea>'
                '<a id="vault-download" hidden>Download decrypted file</a>'
                '</div></fieldset><p id="vault-status" role="status">Checking secure access…</p>'
                '</div><script defer src="/vault.js"></script></section>')

    def vault_get(self, switch, item):
        if not self.vault_enabled() or not self.server.session(self.token()):
            return self.send_json(403, {"error": "Owner session on localhost required"})
        try:
            data = read_entries(switch.path, item)
            if item is None:
                return self.send_json(200, {"entries": data})
            if data is None:
                return self.send_json(404, {"error": "Vault entry not found"})
            return self.respond(200, data, content_type="application/octet-stream")
        except (sqlite3.Error, OSError):
            return self.send_json(503, {"error": "Vault unavailable"})

    def vault_post(self, switch):
        session = self.server.session(self.token())
        proof = self.headers.get_all("X-DMS-CSRF", [])
        if (not self.vault_enabled() or not session or len(proof) != 1 or
                not hmac.compare_digest(switch_csrf(session, switch).encode("ascii"), proof[0].encode("utf-8"))):
            return self.send_json(403, {"error": "Owner session on localhost and switch CSRF token required"})
        if self.headers.get("Transfer-Encoding") or self.headers.get_content_type() != "application/octet-stream":
            return self.send_json(400, {"error": "Expected an encrypted binary envelope"})
        try:
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not 66 <= int(lengths[0]) <= MAX_ENTRY:
                raise ValueError
            envelope = self.rfile.read(int(lengths[0]))
            if len(envelope) != int(lengths[0]):
                raise ValueError
        except (ValueError, OSError):
            return self.send_json(400, {"error": "Invalid encrypted envelope length"})
        try:
            self.send_json(201, {"id": save_entry(switch.path, envelope)})
        except StateError as exc:
            self.send_json(409, {"error": str(exc)})
        except (sqlite3.Error, OSError):
            self.send_json(503, {"error": "Vault unavailable"})

    def do_GET(self):
        if not self.host():
            return self.respond(400, "<p>Use the configured local URL.</p>")
        if self.path in ("/countdown.js", "/vault.js"):
            script = COUNTDOWN_SCRIPT if self.path == "/countdown.js" else VAULT_SCRIPT
            try:
                return self.respond(200, script.read_bytes(), content_type="text/javascript")
            except OSError:
                return self.respond(503)
        item_match = re.search(r"/api/vault/([a-f0-9]{32})$", self.path)
        item = item_match[1] if item_match else None
        vault_route = "/api/vault" + ("/" + item if item else "")
        vault = self.select_switch(vault_route, vault_route)
        if vault is not None:
            return self.vault_get(vault, item)
        timer = self.select_switch("/api/timer", "/api/timer")
        if timer is not None or self.path == "/api/time":
            session = self.server.session(self.token())
            if not session:
                return self.send_json(403, {"error": "Owner session required"})
            try:
                data = (dict(self.server.timer_sample(timer), csrf=switch_csrf(session, timer))
                        if timer is not None else self.server.clock_sample())
                return self.send_json(200, data)
            except (StateError, sqlite3.Error, OSError):
                return self.send_json(503, {"error": "Timer storage unavailable"})
        switch = self.select_switch("/", "")
        if switch is None:
            return self.respond(404, "<p>Not found.</p>")
        csrf = self.server.session(self.token())
        if not csrf:
            return self.signin()
        csrf = switch_csrf(csrf, switch)
        try:
            state, deadline, grace, interval_seconds, grace_seconds, halted, entries, notices, receipts = (
                self.server.state_and_activity(switch))
            name, detail = STATES[state]
            blocked = switch.watch_error
            controls = ACTIONS[state] if not blocked else ([("pause", "Pause timer")] if state in ("armed", "grace") else [])
            if halted:
                name, detail = "Halted", "The timer is off and cannot be armed. Clearing the halt does not rearm it."
                controls = [("clear-halt", "Clear halt (stay paused)")] if not blocked else []
            else:
                controls = [*controls, ("halt", "Emergency halt")]
            settings = ""
            if state == "paused" and not halted and not blocked:
                settings = (
                    f'<section class="panel"><h2>Timer settings</h2><form class="signin" method="post" action="{switch.prefix}/action">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    '<label for="interval">Check-in interval (seconds)</label>'
                    f'<input id="interval" name="interval" type="number" min="1" max="31536000" required value="{interval_seconds}">'
                    '<label for="grace">Grace period (seconds)</label>'
                    f'<input id="grace" name="grace" type="number" min="1" max="31536000" required value="{grace_seconds}">'
                    '<button name="action" value="configure">Save timing</button></form></section>'
                )
            buttons = "".join(self.button(switch, csrf, *control) for control in controls)
            buttons += self.button(switch, csrf, "logout", "Sign out")
            journal = "".join(f"<li><time>{escape(utc(at))}</time> · {escape(kind.replace('_', ' '))}</li>"
                              for at, kind in entries)
            outbox = self.outbox(switch, csrf, state, blocked, notices, receipts)
            warning = f'<p class="warning">Watcher stopped: {escape(blocked)}. Inspect the clock or database, then restart.</p>' if blocked else ""
            nav = ""
            if len(self.server.switches) > 1:
                links = "".join(
                    f'<li><a href="{item.url}"' + (' aria-current="page"' if item is switch else '')
                    + f'>{escape(item.label)}</a></li>' for item in self.server.switches.values())
                nav = f'<nav aria-label="Switches"><h2>Switches</h2><ul>{links}</ul></nav>'
            self.respond(200, nav + self.countdown_panel(switch) + f'<section class="panel"><h2>{name}</h2>'
                         f'<p>Switch: <strong>{escape(switch.label)}</strong></p><p>{detail}</p>{warning}'
                         f'<dl><dt>Deadline</dt><dd>{utc(deadline)}</dd><dt>Grace ends</dt><dd>{utc(grace)}</dd></dl>'
                         f'<div class="controls">{buttons}<a class="button" href="{switch.url}">Refresh</a></div></section>'
                         f'{settings}{self.vault_panel(switch, csrf)}'
                         '<section class="panel"><h2>Simulated alert outbox</h2>'
                         '<p>Up to 15 completed simulations. These records are never delivered.</p>'
                         f'{outbox}</section>'
                         f'<section class="panel"><h2>Recent events</h2><ul>{journal}</ul></section>')
        except (StateError, sqlite3.Error, OSError, ValueError, KeyError, OverflowError):
            self.respond(503, '<p>Database is unavailable or invalid. Run the local doctor command.</p>')

    def api_check_in(self, switch):
        """Accept an opt-in bearer credential with check-in authority only."""
        key = switch.checkin_key
        if key is None:
            return self.respond(404, "<p>Not found.</p>")
        auth = self.headers.get_all("Authorization", [])
        self_header = auth[0].encode("utf-8") if len(auth) == 1 else b""
        if (not self.host() or self.headers.get_all("Origin") or
                not hmac.compare_digest(self_header, b"Bearer " + key)):
            return self.respond(403)
        if self.headers.get("Transfer-Encoding") or self.headers.get_all("Content-Length", []) not in ([], ["0"]):
            return self.respond(400)
        if switch.watch_error:
            return self.respond(503)
        try:
            operate(switch.path, "check-in", int(time.time()))
        except StateError:
            return self.respond(409)
        except (sqlite3.Error, OSError):
            return self.respond(503)
        return self.respond(204)

    def do_POST(self):
        machine = self.select_switch("/v1/check-in", "/v1/check-in")
        if machine is not None:
            return self.api_check_in(machine)
        host = self.host()
        origins = self.headers.get_all("Origin", [])
        same_origin = origins == [f"http://{host}"]
        # Some browsers omit Origin on same-origin navigations. Fetch Metadata
        # is browser-controlled; neither cross-site nor same-site qualifies.
        if origins in ([], ["null"]):
            same_origin = self.headers.get_all("Sec-Fetch-Site", []) == ["same-origin"]
        if not host or not same_origin:
            return self.respond(403, "<p>Request did not come from this console.</p>")
        vault = self.select_switch("/api/vault", "/api/vault")
        if vault is not None:
            return self.vault_post(vault)
        for action in ("start", "reset"):
            route = "/api/timer/" + action
            timer = self.select_switch(route, route)
            if timer is not None:
                return self.timer_post(timer, action)
        switch = self.select_switch("/action", "/action")
        if self.path != "/login" and switch is None:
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
            key, *extra_keys = fields.get("key", [""])
            otp, *extra_codes = fields.get("otp", [""])
            if extra_keys or extra_codes:
                return self.signin(400, "Expected one value per field.")
            code, token = self.server.new_session(key, otp)
            if token:
                self.server.revoke(self.token())
                return self.respond(303, location="/", cookie=(
                    f"dms_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}"))
            message = ("Try again in a minute." if code == 429 else
                       "Sign-in storage is unavailable." if code == 503 else "Invalid sign-in credentials.")
            return self.signin(code, message)
        current_token = self.token()
        csrf = self.server.session(current_token)
        supplied = fields.get("csrf", [""])[0]
        if not csrf or not hmac.compare_digest(switch_csrf(csrf, switch).encode("ascii"), supplied.encode("utf-8")):
            return self.respond(403, "<p>Sign in and use a form from this console.</p>")
        action = fields.get("action", [""])[0]
        if action == "logout":
            self.server.revoke(current_token)
            return self.respond(303, location="/", cookie=(
                "dms_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"))
        if action not in {"arm", "check-in", "pause", "reset", "halt", "clear-halt", "configure",
                           "approve-alert", "cancel-alert", "rehearse-alert"}:
            return self.respond(400, "<p>Unknown action.</p>")
        if switch.watch_error and action not in {"pause", "halt", "cancel-alert"}:
            return self.respond(409, f'<p>Restart the watcher before trying this action.</p><a href="{switch.url}">Back</a>')
        try:
            timing = {}
            if action == "configure":
                for name in ("interval", "grace"):
                    value, *extra = fields.get(name, [""])
                    if extra or not re.fullmatch(r"[0-9]{1,8}", value):
                        raise StateError("Enter whole seconds for both durations")
                    timing[name] = int(value)
            now = int(time.time())
            if action in {"approve-alert", "cancel-alert", "rehearse-alert"}:
                value, *extra = fields.get("incident", [""])
                if extra or not re.fullmatch(r"[0-9]{1,19}", value):
                    raise StateError("Invalid incident ID")
                if action == "rehearse-alert":
                    rehearse_alert(switch.path, int(value), now)
                else:
                    review_alert(switch.path, int(value), "approved" if action == "approve-alert" else "canceled", now)
            else:
                operate(switch.path, action, now, **timing)
        except StateError as exc:
            return self.respond(409, f'<p>{escape(str(exc))}</p><a href="{switch.url}">Back</a>')
        except (sqlite3.Error, OSError):
            return self.respond(503, '<p>Database unavailable. Run the local doctor command.</p>')
        self.respond(303, location=switch.url)


@contextmanager
def running_console(db, key, address, poll, *, checkin_key=None, switches=(), totp_seed=None):
    """Validate independent databases and secrets before starting watchers."""
    switches = [LocalSwitch("", "Primary", Path(db), checkin_key), *switches]
    seen_ids, seen_paths, seen_files = set(), set(), set()
    keys = {key}
    for switch in switches:
        if switch.slug in seen_ids:
            raise StateError("Duplicate switch ID")
        seen_ids.add(switch.slug)
        switch.path = switch.path.resolve(strict=True)
        identity = switch.path.stat()
        inode = (identity.st_dev, identity.st_ino)
        if switch.path in seen_paths or (identity.st_ino and inode in seen_files):
            raise StateError("Each switch must have a different database")
        seen_paths.add(switch.path)
        seen_files.add(inode)
        if switch.checkin_key is not None:
            if switch.checkin_key in keys:
                raise StateError("Each check-in key must be different from the admin key and all other check-in keys")
            keys.add(switch.checkin_key)
    with ExitStack() as stack:
        for switch in switches:
            source = stack.enter_context(watcher_lock(switch.path))
            report = doctor(source)
            if not report["ok"]:
                raise StateError("; ".join(report["issues"]))
        http = stack.enter_context(Console(address, switches, key, totp_seed))
        workers = []
        try:
            for switch in switches:
                worker = threading.Thread(target=http.watch_loop, args=(switch, poll), daemon=True)
                worker.start()
                workers.append(worker)
            yield http
        finally:
            http.stopping.set()
            for worker in workers:
                worker.join()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", default="deadman.sqlite3")
    cmd = p.add_subparsers(dest="command", required=True)
    gen = cmd.add_parser("keygen", help="create an admin key and show it once")
    gen.add_argument("--out", required=True)
    totp = cmd.add_parser("totp-enroll", help="generate a private owner authenticator seed")
    totp.add_argument("--out", required=True)
    serve = cmd.add_parser("serve", help="run the local browser console and watcher")
    serve.add_argument("--key-file", required=True)
    serve.add_argument("--check-in-key-file", default=os.environ.get("DMS_CHECKIN_KEY_FILE"),
                       help="enable the local machine check-in endpoint with this separate key")
    serve.add_argument("--switches-file", default=os.environ.get("DMS_SWITCHES_FILE"),
                       help="JSON registry of additional local switches")
    serve.add_argument("--totp-file", default=os.environ.get("DMS_TOTP_FILE"),
                       help="require an authenticator code in addition to the owner key")
    serve.add_argument("--port", default=8765, type=int)
    serve.add_argument("--poll", default=1, type=int, choices=range(1, 61), metavar="{1..60}")
    serve.add_argument("--container-listen", action="store_true",
                       help="bind inside Docker only; publish the host port on 127.0.0.1")
    a = p.parse_args(argv)
    try:
        if a.command == "keygen":
            print(make_key(a.out))
            return 0
        if a.command == "totp-enroll":
            print(enroll(a.out))
            return 0
        bind = "0.0.0.0" if a.container_listen else "127.0.0.1"
        checkin_key = read_key(a.check_in_key_file) if a.check_in_key_file else None
        switches = read_switches(a.switches_file) if a.switches_file else []
        totp_seed = read_seed(a.totp_file) if a.totp_file else None
        with running_console(a.db, read_key(a.key_file), (bind, a.port), a.poll,
                             checkin_key=checkin_key, switches=switches, totp_seed=totp_seed) as http:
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
