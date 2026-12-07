"""Check-in only: no owner session, vault, recipient access or outbound traffic."""
import hashlib
from html import escape
import hmac
import json
import re
import secrets
import time
from urllib.parse import parse_qs

from deadman import StateError, check_in_deadline, record_check_in, snapshot, transaction
from owner_totp import accept_in_transaction

CHANNELS = ("manual", "sms", "email")
ROUTES = {"/mobile/", "/mobile/check-in", "/mobile/manifest.webmanifest",
          "/mobile/icon-192.png", "/mobile/icon-512.png", "/v1/inbound-check-in"}
CODE = r"[A-Za-z0-9_-]{24}"
MESSAGE = r"DMS CHECK-IN (" + CODE + r")"

STYLE = """
:root{color-scheme:dark;font:16px system-ui;background:#0b1221;color:#f1f5ff}
*{box-sizing:border-box}body{margin:0;padding:1.1rem}
main{margin:4vh auto;max-width:28rem}header{margin-bottom:1.25rem}
strong{color:#86efc3}h1{margin:.35rem 0;font-size:2rem}
p,li{line-height:1.55;color:#c4cee3}
section,details{margin:.8rem 0;padding:1rem;border:1px solid #344565;
border-radius:1rem;background:#141f34}summary{cursor:pointer;padding:.3rem 0}
label,input,button{display:block;width:100%;margin:.55rem 0}
input,button{font:inherit;min-height:3rem;border-radius:.65rem;border:1px solid #60769a;padding:.5rem}
input{background:#0b1528;color:white;direction:ltr}button{background:#86efc3;color:#10241d;font-weight:700}
a{color:#9be7ff}a:focus-visible,button:focus-visible,input:focus-visible{outline:3px solid #fff}
"""


def normalize_recipient(value):
    """Accept one simple SMTP address; preserve the case of the mailbox name."""
    if not isinstance(value, str) or not 3 <= len(value) <= 254 or value.count("@") != 1:
        raise ValueError("Expected one configured SMTP recipient")
    local, domain = value.rsplit("@", 1)
    labels = domain.split(".")
    if (len(local) > 64 or not re.fullmatch(r"[A-Za-z0-9_+-]+(?:[.][A-Za-z0-9_+-]+)*", local)
            or len(labels) < 2 or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                                     for label in labels)):
        raise ValueError("Expected one configured SMTP recipient")
    return local + "@" + domain.lower()


def mobile_page(totp, bridge, sms_number, notice="", deadline=None, *, email_recipient=None):
    """Render one mobile page with no saved secrets or client-side dependency."""
    def form(method, title, label, attrs, opened=False):
        return (f'<details{" open" if opened else ""}><summary>{title}</summary>'
                '<form method="post" action="/mobile/check-in">'
                f'<input type="hidden" name="method" value="{method}">'
                f'<label for="{method}">{label}</label>'
                f'<input id="{method}" name="code" required {attrs}>'
                '<button>אשר תיקוף</button></form></details>')

    fields = form("manual", "קוד תיקוף", "הקוד החד־פעמי",
                  'type="password" autocomplete="off" maxlength="24" spellcheck="false"', True)
    if totp:
        fields += form("totp", "Google Authenticator", "קוד בן 6 ספרות",
                       'type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6"')
    if bridge:
        sms = ('<p><a href="sms:' + escape(sms_number, quote=True) + '">פתח הודעת SMS</a></p>'
               if sms_number else '<p>מספר היעד ל־SMS טרם הוגדר.</p>')
        fields += (f'<details><summary>SMS · sms.saasi.club</summary>{sms}'
                   '<p>שלח את השורה שקיבלת בעת הפקת קוד SMS, ללא טקסט נוסף.</p></details>')
        if email_recipient:
            label = escape(email_recipient, quote=True)
            address = label.replace("+", "%2B")
            fields += (f'<details><summary>מייל · <bdi>{label}</bdi></summary>'
                       f'<p><a href="mailto:{address}?subject=DMS%20CHECK-IN">פתח מייל תיקוף</a></p>'
                       '<p>הדבק את השורה שקיבלת עבור המייל כגוף ההודעה, ללא חתימה.</p></details>')
        else:
            fields += '<details><summary>מייל</summary><p>כתובת התיקוף טרם הוגדרה.</p></details>'
    else:
        fields += ('<details><summary>SMS ומייל</summary>'
                   '<p>ערוצים אלה עדיין לא חוברו למתקן הזה.</p></details>')
    result = f'<section role="status">{escape(notice)}'
    if deadline:
        result += f'<p>המועד הבא: <time dir="ltr">{escape(deadline)}</time></p>'
    result += '</section>'
    return (f'<!doctype html><html lang="he" dir="rtl"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta name="theme-color" content="#0b1221">'
            '<link rel="manifest" href="/mobile/manifest.webmanifest">'
            '<link rel="apple-touch-icon" href="/mobile/icon-192.png">'
            f'<title>תיקוף · Dead Man Switch</title><style>{STYLE}</style>'
            '<main><header><strong dir="ltr">DEAD MAN SWITCH</strong><h1>תיקוף מהטלפון</h1>'
            '<p>תיקוף שאושר בשרת מחדש את הטיימר. שליחת הודעה לבדה אינה אישור.</p></header>'
            f'{result if notice else ""}{fields}<p>המסך לא נותן גישה לכספת.</p></main></html>').encode("utf-8")


def manifest():
    return json.dumps({"id": "/mobile/", "name": "Dead Man Switch Check-in",
                       "short_name": "DMS Check-in", "start_url": "/mobile/", "scope": "/mobile/",
                       "display": "standalone", "theme_color": "#0b1221", "background_color": "#0b1221",
                       "icons": [{"src": f"/mobile/icon-{size}.png", "sizes": f"{size}x{size}",
                                  "type": "image/png"} for size in (192, 512)]}).encode()


def read_payload(handler, content_type, decode):
    lengths = handler.headers.get_all("Content-Length", [])
    types = handler.headers.get_all("Content-Type", [])
    if (handler.headers.get_all("Transfer-Encoding") or len(types) != 1 or
            handler.headers.get_content_type() != content_type or len(lengths) != 1 or
            not re.fullmatch(r"[0-9]{1,4}", lengths[0]) or not 1 <= int(lengths[0]) <= 1024):
        raise ValueError
    value = handler.rfile.read(int(lengths[0]))
    if len(value) != int(lengths[0]):
        raise ValueError
    return decode(value.decode("utf-8"))


def form_fields(body):
    fields = parse_qs(body, strict_parsing=True, max_num_fields=2)
    if set(fields) != {"method", "code"} or any(len(value) != 1 for value in fields.values()):
        raise ValueError
    return fields["method"][0], fields["code"][0].strip()


def inbound_fields(body):
    def unique(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError
        return values

    body = json.loads(body, object_pairs_hook=unique)
    if (type(body) is not dict or body.get("channel") not in ("sms", "email")
            or not isinstance(body.get("text"), str)):
        raise ValueError
    expected = {"channel", "text", "recipient"} if body["channel"] == "email" else {"channel", "text"}
    if set(body) != expected:
        raise ValueError
    recipient = normalize_recipient(body["recipient"]) if body["channel"] == "email" else None
    match = re.fullmatch(MESSAGE, body["text"].strip())
    if not match:
        raise ValueError
    return body["channel"], match[1], recipient


def cycle(db):
    return db.execute("""SELECT MAX(id) FROM events
                         WHERE kind IN ('armed', 'checked_in', 'countdown_started')""").fetchone()[0]


def issue(path, channel, ttl, clock=time.time):
    """Issue one high-entropy code for this channel and current cycle; store only its digest."""
    if channel not in CHANNELS or not 10 <= ttl <= 86400:
        raise StateError("Code lifetime must be 10–86400 seconds")
    if not path.is_file():
        raise StateError("Switch database not found")
    raw = secrets.token_urlsafe(18)
    with transaction(path) as db:
        now = int(clock())
        row = snapshot(db)
        check_in_deadline(row, now)
        db.execute("""CREATE TABLE IF NOT EXISTS mobile_codes
                      (channel TEXT PRIMARY KEY, digest BLOB NOT NULL, cycle INTEGER NOT NULL,
                       expires INTEGER NOT NULL)""")
        db.execute("INSERT OR REPLACE INTO mobile_codes VALUES (?, ?, ?, ?)",
                   (channel, hashlib.sha256(raw.encode()).digest(), cycle(db), now + ttl))
    return raw if channel == "manual" else f"DMS CHECK-IN {raw}"


def submit(path, method, supplied, seed, clock=time.time):
    """Atomically consume the proof and renew the primary switch once."""
    if method == "totp":
        if seed is None or not re.fullmatch(r"[0-9]{6}", supplied):
            return 403, None
    elif method not in CHANNELS or not re.fullmatch(CODE, supplied):
        return 403, None
    with transaction(path) as db:
        now = int(clock())
        row = snapshot(db)
        if method == "totp":
            # Persistent across restarts; code recovery channels are unaffected.
            db.execute("CREATE TABLE IF NOT EXISTS mobile_totp_fail(at INTEGER NOT NULL)")
            db.execute("DELETE FROM mobile_totp_fail WHERE at <= ?", (now - 3600,))
            minute, hour = db.execute(
                "SELECT COALESCE(SUM(at > ?), 0), COUNT(*) FROM mobile_totp_fail", (now - 60,)
            ).fetchone()
            if minute >= 5 or hour >= 20:
                return 429, None
        try:
            deadline = check_in_deadline(row, now)
        except StateError:
            return 409, None
        if method == "totp":
            if not accept_in_transaction(db, seed, supplied, now):
                db.execute("INSERT INTO mobile_totp_fail VALUES (?)", (now,))
                return 403, None
        else:
            table = db.execute("SELECT 1 FROM sqlite_master WHERE name='mobile_codes' AND type='table'").fetchone()
            ticket = (db.execute("SELECT digest, cycle, expires FROM mobile_codes WHERE channel=?", (method,)).fetchone()
                      if table else None)
            if (not ticket or ticket["expires"] <= now or ticket["cycle"] != cycle(db) or
                    not hmac.compare_digest(ticket["digest"], hashlib.sha256(supplied.encode()).digest())):
                return 403, None
            db.execute("DELETE FROM mobile_codes WHERE channel=?", (method,))
        result = record_check_in(db, now, deadline)
        db.execute("INSERT INTO events(at, kind) VALUES (?, ?)", (now, f"phone_check_in_{method}"))
        return 200, result["deadline"]
