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
import mobile_checkin as mobile
from owner_totp import accept_once, enroll, read_seed
from vault_store import MAX_ENTRY, read_entries, save_entry


STATES = {
    "paused": ("Paused", "The timer is off. Arm it to start a new interval."),
    "armed": ("Armed", "Check in to renew the deadline."),
    "grace": ("Grace period", "The deadline passed. Check in or pause before grace ends."),
    "simulated": ("Simulation complete", "Grace ended. Nothing was sent. Vault entries remain encrypted."),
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
:root {
  color-scheme: dark;
  font: 16px/1.5 system-ui, sans-serif;
  --bg: #071017; --surface: #11202a; --surface-deep: #0c1a23;
  --line: #2b424e; --text: #eff7f8; --muted: #a2b9c2;
  --mint: #8ef7e0; --cyan: #64dbe6; --amber: #ffd38a;
  --mono: ui-monospace, "Cascadia Code", Consolas, monospace;
  background: var(--bg); color: var(--text);
}
* { box-sizing: border-box }
body {
  margin: 0; min-height: 100vh;
  background: radial-gradient(ellipse at 28% 2%, #15313b 0%, transparent 49rem),
              linear-gradient(157deg, #0b151c 0%, var(--bg) 55%, #0a151c 100%);
}
main { max-width: 1192px; margin: auto; padding: 28px clamp(16px,5vw,48px) 44px }
a { color: var(--mint); text-underline-offset: .23em }
button,input,textarea,select { font:inherit }
a:focus-visible,button:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible {
  outline: 2px solid var(--amber); outline-offset: 3px;
}
h1,h2,p,dl { margin: 0 }
h2 { font-size: 1.07rem; letter-spacing: -.015em }
p,dt { color: var(--muted) }
.eyebrow,.metric dt,.pill { font: 600 .7rem/1.4 var(--mono); letter-spacing: .13em; text-transform: uppercase }
.eyebrow { color: var(--mint) }
.masthead { display:flex; align-items:center; justify-content:space-between; gap:16px; padding-bottom: 20px; border-bottom:1px solid var(--line) }
.identity { display:flex; align-items:center; gap:13px; min-width:0 }
.brand-symbol { width:42px; height:42px; border:1px solid #427c80; border-radius:12px; display:grid; place-items:center;
  flex:none; background:linear-gradient(145deg,#185355,#102b32); color:var(--mint); box-shadow:0 0 24px #23525545 }
.brand-symbol svg { width:23px; height:23px; fill:none; stroke:currentColor; stroke-width:1.5; stroke-linecap:round }
.masthead h1 { font-size:clamp(1.2rem,4.1vw,1.65rem); line-height:1.22; letter-spacing:-.045em }
.masthead .eyebrow { font-size:.61rem }
.pill { display:inline-flex; align-items:center; gap:7px; color:#c5eee8; border:1px solid #35565a; border-radius:99px;
  background:#10262b; padding:7px 11px; letter-spacing:.08em; white-space:nowrap }
.pill::before { content:""; width:6px; height:6px; border-radius:50%; background:var(--mint); box-shadow:0 0 9px #8ef7e080 }
.switch-menu { margin:20px 0 0; display:flex; align-items:baseline; gap:14px; flex-wrap:wrap }
.switch-menu ul { display:flex; align-items:center; gap:7px; flex-wrap:wrap; margin:0; padding:0; list-style:none }
.switch-menu a { display:block; color:var(--muted); font-size:.85rem; text-decoration:none; border-radius:7px; padding:5px 10px; border:1px solid transparent }
.switch-menu a:hover,.switch-menu a[aria-current] { color:var(--text); background:#1a343d; border-color:#375966 }
.command-grid,.detail-grid { display:grid; grid-template-columns:minmax(0,1.85fr) minmax(0,1fr); align-items:start; gap:18px; margin-top:22px }
.command-grid { align-items:stretch }
.detail-grid { grid-template-columns:minmax(0,1.2fr) minmax(0,1fr); margin-top:18px }
.column { min-width:0; display:grid; gap:18px; align-content:start }
.panel { min-width:0; border:1px solid var(--line); border-radius:17px; padding:20px; background:linear-gradient(150deg,#132530,#0e1b24);
  box-shadow:0 14px 28px #03090d40 }
.panel h2 { margin-bottom:8px }
.panel p + p { margin-top:8px }
.panel .eyebrow { margin-bottom:7px }
.countdown {
  --accent: var(--mint); --glow:#5bf3d541; position:relative; isolation:isolate; overflow:hidden;
  display:grid; justify-items:center; gap:2px; border-color:#31535e;
  background: radial-gradient(ellipse at 50% 49%,#143543 0%,#10252f 53%,#0e1c26 82%);
  padding:22px 22px 20px;
}
.countdown::before { content:""; position:absolute; inset:0; pointer-events:none; z-index:-1; opacity:.29;
  background-image:linear-gradient(#61a6b21b 1px,transparent 1px),linear-gradient(90deg,#61a6b21b 1px,transparent 1px);
  background-size:28px 28px; mask-image:linear-gradient(black,transparent 90%) }
.countdown[data-phase=grace] { --accent:#ffd38a; --glow:#ffd38a42 }
.countdown[data-phase=simulated] { --accent:#ff9b9d; --glow:#f4747a46; border-color:#905052; animation:sequence-reveal .8s ease-out }
@keyframes sequence-reveal { from { box-shadow:inset 0 0 38px #a23e56 } to { box-shadow:inset 0 0 0 transparent } }
.countdown-heading { display:flex; justify-content:space-between; align-items:baseline; width:100%; gap:8px }
.countdown-heading h2 { margin:0; font-size:1.08rem }
.countdown-heading .eyebrow { margin:0; color:var(--muted) }
.dial { position:relative; display:grid; place-items:center; aspect-ratio:1; width:min(100%,328px); color:var(--accent) }
.dial svg,.dial-readout { grid-area:1/1 }
.dial svg { width:100%; transform:rotate(-90deg) }
.dial circle { fill:none }
.dial-ticks { stroke:#36545d; stroke-width:3; stroke-dasharray:.45 2.05 }
.dial-track { stroke:#2d515a; stroke-width:2.8 }
.dial-halo { stroke:currentColor; stroke-width:1; opacity:.44 }
.dial-progress { stroke:currentColor; stroke-width:3; stroke-linecap:round; filter:drop-shadow(0 0 5px var(--accent)) }
.dial-readout { display:grid; justify-items:center; gap:7px; text-align:center; min-width:0; width:80%; z-index:1 }
.dial-readout .eyebrow { color:var(--accent); margin:0 }
.dial output { color:#edfefa; text-shadow:0 0 24px var(--glow); white-space:nowrap;
  font:700 clamp(1.36rem,3.6vw,2.42rem)/1.13 var(--mono); letter-spacing:-.065em; font-variant-numeric:tabular-nums }
#counter-phase { font-size:.78rem; max-width:22ch; min-height:2.3em; line-height:1.35 }
.clockline,.metrics { display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1fr); gap:8px; width:100% }
.metric { padding:9px 11px; border:1px solid #33515e; border-radius:9px; background:#0b1b23aa; min-width:0 }
.metric dt { color:var(--muted); font-size:.63rem; margin-bottom:4px }
dd { margin:0; overflow-wrap:anywhere }
.metric dd { color:var(--text); font: 600 .78rem/1.5 var(--mono) }
.controls { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-top:14px }
.ops .controls { display:grid; grid-template-columns:1fr 1fr; gap:8px }
.ops .controls form:has(.primary),.ops .controls form:has(.danger) { grid-column:1/-1 }
.ops .controls button,.ops .controls a { width:100%; justify-content:center }
button,a.button { display:inline-flex; align-items:center; min-height:40px; color:var(--text); cursor:pointer; text-decoration:none;
  font-size:.87rem; font-weight:650; line-height:1.3; padding:9px 13px; border-radius:8px; border:1px solid #456875; background:#19323e }
button:hover,a.button:hover { background:#274956 }
button.primary,#vault-save { color:#092620; border-color:#9ffce8; background:#9aefdc }
button.primary:hover,#vault-save:hover { background:#c1fff0 }
button.danger { color:#fec8ca; border-color:#80525a; background:#3c222c }
button.danger:hover { background:#56313b }
button:disabled,a[aria-disabled=true] { opacity:.48; cursor:not-allowed }
.context-name { font-weight:650; color:var(--text); margin-bottom:3px }
.ops h2 { font-size:clamp(1.25rem,3.5vw,1.64rem); line-height:1.2; margin-bottom:7px; letter-spacing:-.04em }
.ops p { font-size:.86rem }
.ops .metrics { margin-top:18px; grid-template-columns:1fr }
.ops .warning { margin-top:10px; color:var(--amber) }
input,textarea,select { padding:9px 11px; min-height:42px; min-width:0; max-width:100%; border:1px solid #46616a;
  border-radius:8px; background:#0b1a23; color:var(--text) }
input[type=file] { font-size:.78rem; width:100% }
textarea { resize:vertical }
.signin { display:grid; gap:8px; max-width:100%; margin-top:7px }
.signin label { color:#c8dce3; font-size:.8rem; font-weight:650; margin:3px 0 0 }
.signin button { justify-content:center; margin:3px 0 }
.auth-panel { max-width:460px; margin:clamp(26px,9vh,92px) auto 0; padding:28px }
.auth-panel h2 { font-size:1.65rem }
#vault-controls { min-width:0; border:0; margin:9px 0 0; padding:0 }
#vault-controls input,#vault-controls select { width:100% }
#vault-status { margin-top:10px; font-size:.8rem }
ul { padding-left:1.15em }
.event-log { margin-bottom:0; padding:0; list-style:none }
.event-log li { display:flex; gap:9px 15px; align-items:baseline; flex-wrap:wrap; padding:9px 0; border-bottom:1px solid #29414c; font-size:.82rem }
.event-log li:last-child { border-bottom:0 }
.event-log time { color:var(--muted); font: .72rem/1.4 var(--mono) }
.shortcut { display:flex; flex-wrap:wrap; gap:12px; color:var(--muted); padding-top:12px; font-size:.8rem }
.console-foot { margin-top:18px; color:var(--muted); font-size:.74rem; text-align:center }
@media (max-width:780px) {
  .command-grid,.detail-grid { grid-template-columns:1fr; gap:12px }
  .column { gap:12px }
  .command-grid { margin-top:16px }
  .detail-grid { margin-top:12px }
  .dial { width:min(100%,288px) }
  .dial output { font-size:clamp(1.34rem,6.4vw,2.1rem) }
  .masthead .eyebrow { display:none }
  .ops { display:flex; flex-direction:column }
  .ops .metrics { grid-template-columns:1fr 1fr; order:1 }
  .ops .shortcut { order:2 }
}
@media (max-width:400px) {
  main { padding:15px 12px 27px }
  .masthead { padding-bottom:14px; gap:6px }
  .identity { gap:8px }
  .brand-symbol { width:34px;height:34px }
  .pill { font-size:.57rem; padding:5px 7px }
  .panel { padding:15px }
  .dial { width:min(100%,268px) }
  .clockline .metric { padding:7px 8px }
  .clockline .metric dd { font-size:.69rem }
}
.operations-stack { min-width:0; display:grid; gap:12px; align-content:start }
#vault-panel,#outbox-panel,#event-log,.operations-stack { scroll-margin-block:10px }
@media (min-width:1150px) and (min-height:744px) {
  main:has(.dashboard) { max-width:1600px; height:100dvh; display:flex; flex-direction:column; padding:16px 24px 10px }
  .masthead { padding-bottom:11px; flex:none }
  .switch-menu { margin:9px 0 0; flex:none }
  .dashboard { flex:1 1 auto; min-height:0; display:grid; margin-top:11px; gap:12px;
    grid-template-columns:minmax(0,1.47fr) minmax(0,1fr) minmax(0,1.06fr);
    grid-template-rows:minmax(0,1fr) minmax(124px,22%);
    grid-template-areas:"dial controls vault" "outbox log vault" }
  .dashboard .command-grid,.dashboard .detail-grid,.dashboard .column { display:contents }
  .dashboard .panel { padding:14px; border-radius:14px; min-height:0 }
  .dashboard .countdown { grid-area:dial; grid-template-rows:auto minmax(0,1fr) auto; align-items:center }
  .dashboard .dial { width:min(100%,clamp(222px,35vh,332px)) }
  .dashboard .dial output { font-size:clamp(1.4rem,min(2.5vw,4vh),2.35rem) }
  .dashboard .clockline .metric { padding:7px 9px }
  .dashboard .clockline .metric dd { font-size:.73rem }
  .operations-stack { grid-area:controls; overflow:auto; min-height:0; gap:8px; scrollbar-width:thin }
  #vault-panel { grid-area:vault; overflow:auto }
  #outbox-panel { grid-area:outbox; overflow:auto }
  #event-log { grid-area:log; overflow:auto }
  #vault-panel,#outbox-panel,#event-log { scrollbar-width:thin }
  .dashboard #vault-panel p,.dashboard #outbox-panel p { font-size:.83rem; line-height:1.4 }
  .dashboard .ops h2 { font-size:1.29rem }
  .dashboard .ops p { font-size:.81rem }
  .dashboard .ops .metrics { grid-template-columns:1fr 1fr; margin-top:10px }
  .dashboard .ops .metric { padding:7px 8px }
  .dashboard .ops .metric dd { font-size:.72rem }
  .dashboard .ops .controls { margin-top:9px; gap:6px }
  .dashboard .ops .controls button,.dashboard .ops .controls a { min-height:34px; padding:6px 9px; font-size:.79rem }
  .dashboard .shortcut { display:none }
  .dashboard #settings-panel .signin { grid-template-columns:1fr 1fr; gap:4px 7px; margin-top:3px; align-items:start }
  .dashboard #settings-panel .signin label { font-size:.7rem }
  .dashboard #settings-panel input { min-height:34px; padding:5px 8px; width:100% }
  .dashboard #settings-panel label[for=interval] { grid-area:1/1 }
  .dashboard #settings-panel #interval { grid-area:2/1 }
  .dashboard #settings-panel label[for=grace] { grid-area:1/2 }
  .dashboard #settings-panel #grace { grid-area:2/2 }
  .dashboard #settings-panel button { grid-column:1/-1; min-height:30px; padding:4px 6px }
  .dashboard #vault-controls .signin { gap:5px }
  .dashboard #vault-controls input,.dashboard #vault-controls select,.dashboard #vault-controls button { min-height:34px; padding:5px 9px }
  .dashboard #vault-controls label { margin-top:1px; line-height:1.3 }
  .dashboard #vault-controls #vault-note { min-height:55px; height:76px; padding:7px 9px }
  .dashboard .event-log { margin-top:3px }
  .dashboard .event-log li { padding:5px 0; gap:4px 9px }
  .console-foot { margin-top:5px; flex:none }
}
@media (prefers-reduced-motion:reduce) { .countdown[data-phase=simulated] { animation:none } }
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
            '<main><header class="masthead"><div class="identity">'
            '<div class="brand-symbol" aria-hidden="true"><svg viewBox="0 0 24 24">'
            '<circle cx="12" cy="12" r="9"/><path d="M6 12h3l2-4 2 8 2-4h3"/></svg></div>'
            '<div><div class="eyebrow">Local owner console</div><h1>Dead Man Switch</h1></div></div>'
            '<span class="pill">Simulation only</span></header>'
            f'{body}<footer class="console-foot">Nothing is sent outside this device.</footer></main></body></html>').encode("utf-8")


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
    last_poll: float | None = field(default=None, init=False, repr=False)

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


def log_service_event(kind, **fields):
    """Emit allowlisted operational metadata, not request or database contents."""
    print(json.dumps({"event_id": secrets.token_hex(8), "at_utc": datetime.now(timezone.utc).isoformat(),
                      "event": kind, **fields}, separators=(",", ":")), file=sys.stderr, flush=True)


class Console(ThreadingHTTPServer):
    """Own a bounded set of local watchers and in-memory owner sessions."""

    daemon_threads = True

    def __init__(self, address, switches, key, totp_seed=None, *, mobile_enabled=False,
                 mobile_host=None, mobile_seed=None, bridge_key=None, sms_number=None, email_recipient=None):
        super().__init__(address, Handler)
        self.switches = {switch.slug: switch for switch in switches}
        self.key = key
        self.totp_seed = totp_seed
        self.mobile_enabled = mobile_enabled
        self.mobile_host = mobile_host
        self.mobile_seed = mobile_seed
        self.bridge_key = bridge_key
        self.sms_number = sms_number
        self.email_recipient = email_recipient
        self.sessions = {}
        self.failures = deque()
        self.auth_lock = threading.Lock()
        self.stopping = threading.Event()
        self.health_lock = threading.Lock()
        self.watch_poll = 1
        self.reminder_lead = None
        self.clock_lock = threading.Lock()
        self.clock_probe_after = 0.0
        self.ntp_status = "unknown"
        self.hosts = {f"{host}:{self.server_port}" for host in ("127.0.0.1", "localhost")}

    @property
    def checkin_key(self):
        return self.switches[""].checkin_key

    def phone_code_channels(self):
        """Offer only the email route explicitly configured for this console."""
        if not self.bridge_key:
            return ("manual",)
        return ("manual", "sms", "email") if self.email_recipient else ("manual", "sms")

    def watch_loop(self, switch, poll):
        """Keep polling after a simulated incident and isolate watcher errors."""
        def observe():
            switch.last_poll = time.monotonic()

        try:
            poll_watch(switch.path, poll, lambda _: None, time.time, time.monotonic,
                       self.stopping.wait, continuous=True, stop_requested=self.stopping.is_set,
                       observed=observe, reminder_lead=self.reminder_lead)
        except (StateError, sqlite3.Error, OSError) as exc:
            switch.watch_error = str(exc)
            log_service_event("watcher_stopped", switch=switch.slug or "primary",
                              error_type=type(exc).__name__)

    def is_ready(self):
        """Require a fresh successful poll and readable timer storage for every switch."""
        if self.stopping.is_set() or not self.health_lock.acquire(blocking=False):
            return False
        try:
            now = time.monotonic()
            for switch in self.switches.values():
                seen = switch.last_poll
                if (switch.watch_error or seen is None or
                        now - seen > 2 * self.watch_poll + 5):
                    return False
                with closing(sqlite3.connect(switch.path.as_uri() + "?mode=ro",
                                             uri=True, timeout=0.1)) as db:
                    db.execute("PRAGMA trusted_schema=OFF")
                    if db.execute("SELECT 1 FROM switch WHERE id=1").fetchone() is None:
                        return False
            return not self.stopping.is_set()
        except (sqlite3.Error, OSError):
            return False
        finally:
            self.health_lock.release()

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
        self.send_header("Content-Type", content_type if content_type.startswith("image/") else content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; "
                         "img-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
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
        self.respond(code, '<section class="panel auth-panel"><div class="eyebrow">Owner access</div><h2>Sign in</h2>'
                     f'<p class="warning">{escape(message)}</p>'
                     '<form class="signin" method="post" action="/login">'
                     '<label for="key">Admin key</label>'
                     '<input type="password" id="key" name="key" autocomplete="current-password" required>'
                     f'{otp}<button class="primary">Open console</button></form></section>')

    def button(self, switch, csrf, value, label):
        tone = "primary" if value in {"arm", "check-in", "reset", "clear-halt"} else "danger" if value == "halt" else "quiet"
        return (f'<form method="post" action="{switch.prefix}/action"><input type="hidden" name="csrf" value="{csrf}">'
                f'<button class="{tone}" name="action" value="{value}">{label}</button></form>')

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
                '<div class="countdown-heading"><h2>Countdown</h2><span class="eyebrow">Live timing</span></div>'
                '<div class="dial"><svg viewBox="0 0 100 100" aria-hidden="true">'
                '<circle class="dial-ticks" cx="50" cy="50" r="47" pathLength="100" />'
                '<circle class="dial-track" cx="50" cy="50" r="41" />'
                '<circle class="dial-halo" cx="50" cy="50" r="36" />'
                '<circle class="dial-progress" cx="50" cy="50" r="41" pathLength="100" stroke-dasharray="0 100" />'
                '</svg><div class="dial-readout"><div class="eyebrow">Time remaining</div>'
                '<output id="counter" aria-live="off">--:--.---</output>'
                '<p id="counter-phase" role="status">Waiting for server clock…</p></div></div>'
                '<dl class="clockline"><div class="metric"><dt>Server UTC</dt><dd id="counter-utc">—</dd></div>'
                '<div class="metric"><dt>Clock sync</dt><dd id="counter-sync">—</dd></div></dl>'
                '<script defer src="/countdown.js"></script></section>')

    def vault_enabled(self):
        host = self.host()
        return bool(host and host.split(":", 1)[0] in {"localhost", "127.0.0.1"})

    def vault_panel(self, switch, csrf):
        title = '<section class="panel" id="vault-panel" tabindex="0" aria-label="Encrypted vault"><div class="eyebrow">Private storage</div><h2>Encrypted vault</h2>'
        if not self.vault_enabled():
            return title + '<p>Locked on LAN HTTP. Open the console through an SSH tunnel at localhost.</p></section>'
        return (title + f'<div id="private-vault" data-api="{switch.prefix}/api/vault" data-csrf="{csrf}">'
                '<p>Private notes or one file per entry, up to 1 MiB. Keep the passphrase separately; we cannot recover it. '
                'Never store wallet seeds or private signing keys here.</p>'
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

    def mobile_host(self):
        """Identify the isolated app domain without widening the console host allowlist."""
        return bool(self.server.mobile_host and self.headers.get_all("Host", []) == [self.server.mobile_host])

    def mobile_screen(self, status=200, message="", deadline=None):
        return self.respond(status, mobile.mobile_page(
            self.server.mobile_seed is not None, self.server.bridge_key is not None,
            self.server.sms_number, message, utc(deadline) if deadline is not None else None,
            email_recipient=self.server.email_recipient))

    def mobile_get(self):
        if not self.server.mobile_enabled or self.path == "/v1/inbound-check-in":
            return self.respond(404)
        if self.path == "/mobile/manifest.webmanifest":
            return self.respond(200, mobile.manifest(), content_type="application/manifest+json")
        if self.path in ("/mobile/icon-192.png", "/mobile/icon-512.png"):
            try:
                data = Path(__file__).with_name(self.path.rsplit("/", 1)[1].replace("icon", "mobile-icon")).read_bytes()
            except OSError:
                return self.respond(503)
            return self.respond(200, data, content_type="image/png")
        if self.path == "/mobile/":
            return self.mobile_screen()
        return self.respond(404)

    def mobile_post(self, external):
        """Use a check-in-only proof; never mint an administrative session."""
        if not self.server.mobile_enabled:
            return self.respond(404)
        inbound = self.path == "/v1/inbound-check-in"
        origin = self.headers.get_all("Origin", [])
        if inbound:
            key = self.server.bridge_key
            if external or key is None:
                return self.respond(404)
            auth = self.headers.get_all("Authorization", [])
            if origin or len(auth) != 1 or not hmac.compare_digest(auth[0].encode(), b"Bearer " + key):
                return self.send_json(403, {"checked_in": False})
        elif self.path == "/mobile/check-in":
            expected = "https://" + self.server.mobile_host if external else "http://" + self.host()
            if origin != [expected]:
                return self.respond(403)
        else:
            return self.respond(404)
        switch = self.server.switches[""]
        try:
            if inbound:
                method, code, recipient = mobile.read_payload(self, "application/json", mobile.inbound_fields)
                if method == "email" and recipient != self.server.email_recipient:
                    return self.send_json(403, {"checked_in": False})
            else:
                method, code = mobile.read_payload(self, "application/x-www-form-urlencoded", mobile.form_fields)
                if method not in ("manual", "totp"):
                    raise ValueError
            status, deadline = (503, None) if switch.watch_error else mobile.submit(
                switch.path, method, code, self.server.mobile_seed)
        except (ValueError, OSError) as exc:
            status, deadline = (400 if isinstance(exc, ValueError) else 503), None
        except (sqlite3.Error, StateError):
            status, deadline = 503, None
        if inbound:
            return self.send_json(status, {"checked_in": status == 200, "deadline": deadline})
        messages = {200: "התיקוף אושר. הטיימר חודש.", 400: "הטופס לא תקין.",
                    403: "הקוד שגוי, פג תוקף או שכבר נעשה בו שימוש.",
                    409: "הטיימר לא מקבל תיקוף כרגע. בדוק את מצבו במסך הניהול.",
                    429: "יותר מדי ניסיונות. נסה שוב מאוחר יותר או השתמש בקוד תיקוף.",
                    503: "אי אפשר לאשר תיקוף כרגע. לא התקבל אישור."}
        return self.mobile_screen(status, messages[status], deadline)

    def do_GET(self):
        if self.mobile_host():
            return self.mobile_get() if self.path in mobile.ROUTES else self.respond(404)
        if self.host() and self.path in mobile.ROUTES:
            return self.mobile_get()
        if not self.host():
            return self.respond(400, "<p>Use the configured local URL.</p>")
        if self.path == "/health/live":
            return self.send_json(200, {"status": "live"})
        if self.path == "/health/ready":
            ready = self.server.is_ready()
            return self.send_json(200 if ready else 503, {"status": "ready" if ready else "not_ready"})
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
                    f'<section class="panel" id="settings-panel"><div class="eyebrow">Configuration</div><h2>Timer settings</h2><form class="signin" method="post" action="{switch.prefix}/action">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    '<label for="interval">Check-in interval (seconds)</label>'
                    f'<input id="interval" name="interval" type="number" min="1" max="31536000" required value="{interval_seconds}">'
                    '<label for="grace">Grace period (seconds)</label>'
                    f'<input id="grace" name="grace" type="number" min="1" max="31536000" required value="{grace_seconds}">'
                    '<button name="action" value="configure">Save timing</button></form></section>'
                )
            buttons = "".join(self.button(switch, csrf, *control) for control in controls)
            buttons += self.button(switch, csrf, "logout", "Sign out")
            mobile_setup = ""
            if self.server.mobile_enabled and not switch.slug:
                mobile_setup = '<p><a href="/mobile/">Phone check-in</a></p>'
                if state in ("armed", "grace") and not blocked:
                    channels = self.server.phone_code_channels()
                    options = "".join(f'<option value="{key}">{key.upper()}</option>' for key in channels)
                    mobile_setup += (f'<details><summary>Generate a one-time phone code</summary>'
                                     f'<form class="signin" method="post" action="/action">'
                                     f'<input type="hidden" name="csrf" value="{csrf}">'
                                     f'<label for="phone-channel">Channel</label>'
                                     f'<select id="phone-channel" name="channel">{options}</select>'
                                     '<button name="action" value="issue-mobile-code">Generate code</button></form></details>')
            reminders_note = (f'<p>Simulation reminders: {self.server.reminder_lead:,} seconds before the'
                              ' deadline, at the deadline, and halfway through grace when observed.'
                              ' These appear only in this journal.</p>' if self.server.reminder_lead else "")
            journal = "".join(f"<li><time>{escape(utc(at))}</time><span>{escape(kind.replace('_', ' '))}</span></li>"
                              for at, kind in entries)
            outbox = self.outbox(switch, csrf, state, blocked, notices, receipts)
            warning = f'<p class="warning">Watcher stopped: {escape(blocked)}. Inspect the clock or database, then restart.</p>' if blocked else ""
            nav = ""
            if len(self.server.switches) > 1:
                links = "".join(
                    f'<li><a href="{item.url}"' + (' aria-current="page"' if item is switch else '')
                    + f'>{escape(item.label)}</a></li>' for item in self.server.switches.values())
                nav = f'<nav class="switch-menu" aria-label="Switches"><span class="eyebrow">Switches</span><ul>{links}</ul></nav>'
            self.respond(200, nav + '<div class="dashboard"><div class="command-grid">' + self.countdown_panel(switch) +
                         f'<div class="operations-stack" tabindex="0" aria-label="Switch controls and settings"><section class="panel ops"><div class="eyebrow">Switch controls</div><h2>{name}</h2>'
                         f'<p class="context-name">Switch: <strong>{escape(switch.label)}</strong></p><p>{detail}</p>{warning}'
                         f'<dl class="metrics"><div class="metric"><dt>Deadline</dt><dd>{utc(deadline)}</dd></div>'
                         f'<div class="metric"><dt>Grace ends</dt><dd>{utc(grace)}</dd></div></dl>'
                         f'<div class="controls">{buttons}<a class="button" href="{switch.url}">Refresh</a></div>{mobile_setup}'
                         '<nav class="shortcut" aria-label="Console sections"><a href="#outbox-panel">Alert outbox</a>'
                         f'<a href="#vault-panel">Vault</a><a href="#event-log">Event log</a></nav></section>{settings}</div></div>'
                         '<div class="detail-grid"><div class="column">'
                         '<section class="panel" id="outbox-panel" tabindex="0" aria-label="Simulated alert outbox"><div class="eyebrow">Delivery rehearsal</div><h2>Simulated alert outbox</h2>'
                         '<p>Up to 15 completed simulations. These records are never delivered.</p>'
                         f'{outbox}</section>'
                         f'<section class="panel" id="event-log" tabindex="0" aria-label="Recent events"><div class="eyebrow">Audit trail</div><h2>Recent events</h2>{reminders_note}<ul class="event-log">{journal}</ul></section>'
                         f'</div><div class="column">{self.vault_panel(switch, csrf)}</div></div></div>')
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
        if self.mobile_host():
            return self.mobile_post(True) if self.path in mobile.ROUTES else self.respond(404)
        if self.host() and self.path in mobile.ROUTES:
            return self.mobile_post(False)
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
                           "approve-alert", "cancel-alert", "rehearse-alert", "issue-mobile-code"}:
            return self.respond(400, "<p>Unknown action.</p>")
        if switch.watch_error and action not in {"pause", "halt", "cancel-alert"}:
            return self.respond(409, f'<p>Restart the watcher before trying this action.</p><a href="{switch.url}">Back</a>')
        try:
            if action == "issue-mobile-code":
                channel, *extra = fields.get("channel", [""])
                allowed = self.server.phone_code_channels()
                if extra or not self.server.mobile_enabled or switch.slug or channel not in allowed:
                    return self.respond(400, "<p>Channel not available.</p>")
                code = mobile.issue(switch.path, channel, 3600)
                return self.respond(200, f'<section class="panel"><h2>One-time phone code</h2>'
                                    f'<p><code>{escape(code)}</code></p>'
                                    '<p>Valid for up to one hour, until the current timer is renewed, '
                                    'or until a replacement code is generated for this channel. '
                                    'Keep it private. Do not send a manual code by SMS or email.</p>'
                                    '<a href="/">Return to owner console</a></section>')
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
def running_console(db, key, address, poll, *, checkin_key=None, switches=(), totp_seed=None,
                    mobile_enabled=False, mobile_host=None, mobile_seed=None, bridge_key=None, sms_number=None,
                    email_recipient=None, reminder_lead=None):
    """Validate independent databases and secrets before starting watchers."""
    if reminder_lead is not None and (type(reminder_lead) is not int or not 1 <= reminder_lead <= 365 * 86400):
        raise StateError("Reminder lead must be 1 to 31,536,000 seconds")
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
    if mobile_host and (not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]",
            mobile_host) or mobile_host.endswith(".localhost")):
        raise StateError("Phone app host must be a separate lowercase HTTPS hostname")
    if sms_number and not re.fullmatch(r"\+[1-9][0-9]{5,14}", sms_number):
        raise StateError("SMS destination must be a phone number in international E.164 format")
    email_recipient = mobile.normalize_recipient(email_recipient) if email_recipient else None
    if mobile_seed is not None and mobile_seed == totp_seed:
        raise StateError("Phone authenticator seed must differ from the owner login seed")
    if bridge_key is not None and bridge_key in keys:
        raise StateError("Inbound bridge key must be different from owner and machine keys")
    with ExitStack() as stack:
        for switch in switches:
            source = stack.enter_context(watcher_lock(switch.path))
            report = doctor(source)
            if not report["ok"]:
                raise StateError("; ".join(report["issues"]))
        http = stack.enter_context(Console(
            address, switches, key, totp_seed, mobile_enabled=mobile_enabled,
            mobile_host=mobile_host if mobile_enabled else None, mobile_seed=mobile_seed,
            bridge_key=bridge_key, sms_number=sms_number, email_recipient=email_recipient))
        http.watch_poll = poll
        http.reminder_lead = reminder_lead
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
    serve.add_argument("--mobile", action="store_true", default=os.environ.get("DMS_MOBILE") == "1",
                       help="enable the isolated phone check-in view")
    serve.add_argument("--mobile-host", default=os.environ.get("DMS_MOBILE_HOST"),
                       help="dedicated public-facing HTTPS hostname behind a private proxy")
    serve.add_argument("--mobile-totp-file", default=os.environ.get("DMS_MOBILE_TOTP_FILE"))
    serve.add_argument("--inbound-bridge-key-file", default=os.environ.get("DMS_INBOUND_BRIDGE_KEY_FILE"))
    serve.add_argument("--sms-number", default=os.environ.get("DMS_SMS_NUMBER"))
    serve.add_argument("--email-recipient", default=os.environ.get("DMS_EMAIL_RECIPIENT"),
                       help="dedicated trusted SMTP envelope recipient for phone check-ins")
    serve.add_argument("--reminder-lead", type=int, default=os.environ.get("DMS_REMINDER_LEAD") or None,
                       help="opt in to journal-only reminders; give seconds before the check-in deadline")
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
                             checkin_key=checkin_key, switches=switches, totp_seed=totp_seed,
                             mobile_enabled=a.mobile, mobile_host=a.mobile_host,
                             mobile_seed=read_seed(a.mobile_totp_file) if a.mobile_totp_file else None,
                             bridge_key=read_key(a.inbound_bridge_key_file) if a.inbound_bridge_key_file else None,
                             sms_number=a.sms_number, email_recipient=a.email_recipient,
                             reminder_lead=a.reminder_lead) as http:
            log_service_event("console_listening", port=http.server_port)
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
