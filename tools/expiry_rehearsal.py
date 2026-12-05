"""Run two disposable expiry trials; no path, recipient, or payload input."""
from contextlib import closing
import hashlib
import http.client
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from console_app import running_console
from deadman import init, operate
from mobile_checkin import issue

FIXTURE = b"DeadManSwitch synthetic expiry rehearsal; no user data.\n"


def openssl(*args, data=None, check=True):
    return subprocess.run(["openssl", *map(str, args)], input=data, capture_output=True,
                          timeout=20, check=check)


def recipient(root, label):
    key, cert = root / (label + ".key"), root / (label + ".crt")
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj",
            "/CN=DMS synthetic " + label, "-keyout", key, "-out", cert, "-days", 1)
    return key, cert


def all_receipts(db):
    with closing(sqlite3.connect(db)) as connection:
        return connection.execute("SELECT incident, envelope, checksum FROM expiry_trial_receipts").fetchall()


def phone_checkin(db, server):
    code = issue(db, "manual", 60)
    port = server.server_port
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST", "/mobile/check-in", urlencode({"method": "manual", "code": code}),
                     {"Content-Type": "application/x-www-form-urlencoded",
                      "Origin": f"http://127.0.0.1:{port}"})
        response = conn.getresponse()
        if response.status != 200 or "התיקוף אושר".encode() not in response.read():
            raise AssertionError("Phone check-in was not confirmed")
    finally:
        conn.close()


def run_trial(db, envelope, *, check_in):
    now = int(time.time())
    # Leave time for the real HTTP check-in; advance its renewed cycle
    # deterministically after stopping the watch thread.
    init(db, 60 if check_in else 1, 2, now)
    operate(db, "arm", now, dummy_envelope=envelope)
    with running_console(db, b"fixture-only" * 4, ("127.0.0.1", 0), 1,
                         mobile_enabled=check_in) as server:
        if check_in:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                phone_checkin(db, server)
            finally:
                server.shutdown()
                worker.join(5)
        else:
            until = time.monotonic() + 12
            while operate(db, "status", 0)["state"] != "simulated":
                if time.monotonic() >= until:
                    raise AssertionError("Watcher did not reach expiry")
                time.sleep(.05)
    state = operate(db, "status", 0)
    if check_in:
        if state["state"] != "armed":
            raise AssertionError("Phone check-in did not renew this switch")
        grace = operate(db, "tick", state["deadline"])
        operate(db, "tick", grace["grace_ends"])
        if all_receipts(db):
            raise AssertionError("A check-in failed to revoke the prior approval")
        return
    # Subsequent polling, including a watcher restart, must not duplicate it.
    operate(db, "watch-start", max(state["observed_at"], int(time.time())))
    rows = all_receipts(db)
    if len(rows) != 1:
        raise AssertionError("Expected one local expiry receipt")
    incident, actual, checksum = rows[0]
    if actual != envelope or checksum != hashlib.sha256(envelope).hexdigest():
        raise AssertionError("Receipt envelope mismatch")
    if not any(event["id"] == incident and event["kind"] == "would_notify"
               for event in operate(db, "events", 0)):
        raise AssertionError("Receipt does not match the expiry event")
    return actual


def run():
    with TemporaryDirectory(prefix="dms-expiry-synthetic-") as directory:
        root = Path(directory)
        intended, cert = recipient(root, "recipient")
        unrelated, _ = recipient(root, "unrelated")
        # OpenSSL CMS creates a fresh content key and IV. Only the disposable
        # recipient's public certificate is passed into the encryption step.
        envelope = openssl("cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER",
                           "-recip", cert, "-keyopt", "rsa_padding_mode:oaep",
                           "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256",
                           data=FIXTURE).stdout
        run_trial(root / "checked-in.sqlite3", envelope, check_in=True)
        db = root / "missed.sqlite3"
        actual = run_trial(db, envelope, check_in=False)
        if FIXTURE.strip() in db.read_bytes() or intended.read_bytes() in db.read_bytes():
            raise AssertionError("Plaintext or recipient key found in the database")
        args = ("cms", "-decrypt", "-binary", "-inform", "DER", "-recip", cert, "-inkey")
        if openssl(*args, intended, data=actual).stdout != FIXTURE:
            raise AssertionError("The intended recipient could not open the fixture")
        if openssl(*args, unrelated, data=actual, check=False).returncode == 0:
            raise AssertionError("An unrelated private key could open the fixture")
        damaged = actual[:-1] + bytes([actual[-1] ^ 1])
        if openssl(*args, intended, data=damaged, check=False).returncode == 0:
            raise AssertionError("A tampered envelope remained valid")
        print(json.dumps({"expiry_receipts": 1, "receipts_after_phone_checkin": 0,
                          "recipient_decrypted": True, "unrelated_key_rejected": True,
                          "tampering_rejected": True, "outbound_messages": 0}))


if __name__ == "__main__":
    if len(sys.argv) != 1:
        sys.exit("Usage: python3 tools/expiry_rehearsal.py")
    run()
