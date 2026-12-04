"""Run the real dashboard through bundled ChromeDriver on the CI runner."""
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deadman import init, operate
from mobile_checkin import issue
from owner_totp import code_for_counter, enroll, read_seed

DRIVER_PORT = 9515


def call(method, target, params=None):
    conn = http.client.HTTPConnection("127.0.0.1", DRIVER_PORT, timeout=40)
    try:
        conn.request(method, target, json.dumps(params) if params is not None else None,
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        result = json.loads(response.read())
        if response.status >= 400:
            raise AssertionError(f"Browser operation failed: {result}")
        return result["value"]
    finally:
        conn.close()


def exercise(url, key, width, height, seed, fixture, db):
    caps = {"capabilities": {"alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {
        "args": ["--headless=new", "--no-sandbox", "--disable-dev-shm-usage",
                 "--disable-background-networking", "--disable-default-apps"],
    }}}}
    session = call("POST", "/session", caps)["sessionId"]
    route = "/session/" + session
    try:
        call("POST", route + "/window/rect", {"width": width, "height": height})
        call("POST", route + "/goog/cdp/execute", {
            "cmd": "Emulation.setDeviceMetricsOverride",
            "params": {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 500},
        })
        call("POST", route + "/url", {"url": url})

        def control(selector, suffix, args):
            element = call("POST", route + "/element", {"using": "css selector", "value": selector})
            call("POST", route + "/element/" + element["element-6066-11e4-a52e-4f735466cecf"] + suffix, args)

        def click_vault(selector):
            # The long console scrolls under mobile emulation. Invoke the
            # native click handler without relying on viewport coordinates.
            assert call("POST", route + "/execute/sync", {
                "script": "const b=document.querySelector(arguments[0]);"
                          "if(!b||b.matches(':disabled'))return false;b.click();return true;",
                "args": [selector],
            })

        def text():
            return call("POST", route + "/execute/sync",
                        {"script": "return document.querySelector('main').innerText", "args": []})

        def expect_text(value):
            for _ in range(30):
                current = text()
                if value in current:
                    return
                time.sleep(.1)
            raise AssertionError(f"Expected {value!r}; visible console text: {current!r}")

        expect_text("Sign in")
        control("#key", "/value", {"text": key})
        assert call("POST", route + "/execute/sync", {
            "script": "return document.querySelector('#key').value.length", "args": [],
        }) == len(key)
        if seed is not None:
            expect_text("Authenticator code")
            otp = code_for_counter(seed, int(time.time()) // 30)
            control("#otp", "/value", {"text": otp})
        control("form.signin button", "/click", {})
        expect_text("Arm timer")
        expect_text("No simulated alerts yet.")
        assert call("POST", route + "/execute/sync", {
            "script": """const dial=document.querySelector('.dial').getBoundingClientRect();
            const hero=document.querySelector('#live-countdown').getBoundingClientRect();
            const vault=document.querySelector('#vault-panel').getBoundingClientRect();
            const ops=document.querySelector('.ops').getBoundingClientRect();
            if (innerWidth >= 1150 && innerHeight >= 744) {
                const log=document.querySelector('#event-log').getBoundingClientRect();
                const outbox=document.querySelector('#outbox-panel').getBoundingClientRect();
                const footer=document.querySelector('.console-foot').getBoundingClientRect();
                return dial.width >= 240 && vault.left >= ops.right && log.top >= hero.bottom
                    && outbox.bottom < innerHeight && vault.bottom < innerHeight && footer.bottom <= innerHeight
                    && document.documentElement.scrollHeight <= innerHeight + 1;
            }
            return dial.width >= 240 && hero.top < vault.top &&
                (innerWidth < 780 ? ops.top >= hero.bottom : ops.left >= hero.right);""", "args": [],
        })
        expect_text("Vault ready.")
        passphrase = "synthetic vault passphrase for browser CI"
        control("#vault-pass", "/value", {"text": passphrase})
        control("#vault-note", "/value", {"text": "synthetic browser vault note"})
        click_vault("#vault-save")
        expect_text("Encrypted entry saved.")
        assert call("POST", route + "/execute/sync", {
            "script": "return document.querySelector('#vault-items').options.length", "args": [],
        }) == 1
        control("#vault-pass", "/value", {"text": "wrong passphrase for browser CI"})
        click_vault("#vault-open")
        expect_text("Could not unlock.")
        control("#vault-pass", "/value", {"text": passphrase})
        click_vault("#vault-open")
        expect_text("Unlocked on this device only.")
        assert call("POST", route + "/execute/sync", {
            "script": "return document.querySelector('#vault-output').value", "args": [],
        }) == "synthetic browser vault note"
        click_vault("#vault-lock")
        expect_text("Plaintext cleared")
        control("#vault-pass", "/value", {"text": passphrase})
        control("#vault-file", "/value", {"text": str(fixture)})
        click_vault("#vault-save")
        expect_text("Encrypted entry saved.")
        control("#vault-pass", "/value", {"text": passphrase})
        click_vault("#vault-open")
        expect_text("Download decrypted file")
        assert call("POST", route + "/execute/sync", {
            "script": "return document.querySelector('#vault-download').href.startsWith('blob:')",
            "args": [],
        })
        click_vault("#vault-lock")
        expect_text("Plaintext cleared")
        control('a[href="/switches/backup"]', "/click", {})
        expect_text("Switch: Backup monitor")
        expect_text("Host NTP:")
        control("button[value=arm]", "/click", {})
        expect_text("Check in now")
        expect_text("Time until check-in is due")
        control("button[value=pause]", "/click", {})
        expect_text("The timer is off")
        control('nav a[href="/switches/review"]', "/click", {})
        expect_text("Awaiting review")
        expect_text("Sequence complete")
        control("button[value=approve-alert]", "/click", {})
        expect_text("Approved in simulation")
        control("button[value=rehearse-alert]", "/click", {})
        expect_text("Local rehearsal verified (nothing sent)")
        control("button[value=cancel-alert]", "/click", {})
        expect_text("Canceled")
        control('nav a[href="/"]', "/click", {})
        expect_text("Switch: Primary")
        control("button[value=configure]", "/click", {})
        expect_text("timing configured")
        control("button[value=halt]", "/click", {})
        expect_text("Clear halt (stay paused)")
        control("button[value=clear-halt]", "/click", {})
        expect_text("Arm timer")
        control("button[value=arm]", "/click", {})
        expect_text("Check in now")
        control("button[value=check-in]", "/click", {})
        expect_text("checked in")
        control("button[value=pause]", "/click", {})
        expect_text("The timer is off")
        assert call("POST", route + "/execute/sync", {
            "script": "return document.documentElement.scrollWidth <= window.innerWidth", "args": [],
        })
        control("button[value=logout]", "/click", {})
        expect_text("Sign in")
        if width < 500:
            operate(db, "arm", int(time.time()))
            manual = issue(db, "manual", 60)
            call("POST", route + "/url", {"url": url + "/mobile/"})
            expect_text("תיקוף מהטלפון")
            assert call("POST", route + "/execute/sync", {
                "script": "return document.documentElement.scrollWidth <= innerWidth && !!document.querySelector('link[rel=manifest]')",
                "args": [],
            })
            control("#manual", "/value", {"text": manual})
            control('form[action="/mobile/check-in"] button', "/click", {})
            expect_text("התיקוף אושר")
            assert operate(db, "events", 0)[-1]["kind"] == "phone_check_in_manual"
    finally:
        call("DELETE", route)


def run_at_size(width, height, *, mfa=False):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        db, keyfile = root / "browser.sqlite3", root / "admin.key"
        init(db, 60, 5, int(time.time()))
        backup = root / "backup.sqlite3"
        registry = root / "switches.json"
        init(backup, 60, 5, int(time.time()))
        review = root / "review.sqlite3"
        now = int(time.time()) - 5
        init(review, 1, 1, now)
        operate(review, "arm", now)
        operate(review, "tick", now + 1)
        operate(review, "tick", now + 2)
        registry.write_text(json.dumps([
            {"id": "backup", "label": "Backup monitor", "database": backup.name},
            {"id": "review", "label": "Alert review", "database": review.name},
        ]), encoding="utf-8")
        key = secrets.token_urlsafe(36)
        fd = os.open(keyfile, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(key)
        extra = ["--mobile"] if width < 500 else []
        seed = None
        if mfa:
            seedfile = root / "owner-totp.key"
            enroll(seedfile)
            seed = read_seed(seedfile)
            extra = ["--totp-file", str(seedfile)]
        driver = subprocess.Popen(["chromedriver", f"--port={DRIVER_PORT}"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server = subprocess.Popen([sys.executable, "console_app.py", "--db", str(db), "serve",
                                   "--key-file", str(keyfile), "--switches-file", str(registry), "--port", "0", *extra],
                                  stdout=subprocess.PIPE, text=True)
        try:
            line = server.stdout.readline().strip()
            assert line.startswith("Local console: "), "Local console did not start"
            url = line.split()[-1]
            for _ in range(40):
                try:
                    call("GET", "/status")
                    break
                except OSError:
                    time.sleep(.1)
            else:
                raise AssertionError("ChromeDriver did not start")
            fixture = root / "synthetic-private-name.txt"
            fixture.write_bytes(b"synthetic vault binary data")
            exercise(url, key, width, height, seed, fixture, db)
            data = db.read_bytes()
            assert b"DMSV1" in data and b"synthetic browser vault note" not in data
            assert b"synthetic vault passphrase for browser CI" not in data
            assert b"synthetic vault binary data" not in data
            assert b"synthetic-private-name.txt" not in data
        finally:
            server.terminate()
            driver.terminate()
            server.wait(timeout=5)
            driver.wait(timeout=5)
            server.stdout.close()


if __name__ == "__main__":
    # A new database for each viewport prevents history from the mobile run
    # from satisfying a desktop assertion before navigation completes.
    run_at_size(390, 844)
    run_at_size(1200, 860, mfa=True)
    print("Browser sign-in (including TOTP), switch selection, arm, check-in, pause and sign-out passed.")
