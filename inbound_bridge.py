"""Relay one trusted inbound SMS text or one RFC 5322 email over loopback."""
import argparse
from email import policy
from email.parser import BytesParser
import http.client
import json
from pathlib import Path
import re
import sys

from console_app import read_key
from deadman import StateError
from mobile_checkin import MESSAGE

MAX_EMAIL = 65536


def email_body(raw):
    """Accept plain text only; the trusted MTA must route the envelope recipient."""
    if not raw or len(raw) > MAX_EMAIL:
        raise ValueError("Email size out of range")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    if message.defects or message.get_all("Subject") != ["DMS CHECK-IN"]:
        raise ValueError("Unexpected email format")
    part = message.get_body(preferencelist=("plain",))
    if (part is None or part.defects or part.get_content_type() != "text/plain"
            or part.get_content_disposition() == "attachment"):
        raise ValueError("Expected a plain-text message")
    return part.get_content()


def deliver_local(channel, text, key, port=8765):
    """Return the server status; never send email/SMS or return the message body."""
    if channel not in ("sms", "email") or not isinstance(text, str) or not re.fullmatch(MESSAGE, text.strip()):
        return 400
    body = json.dumps({"channel": channel, "text": text.strip()})
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("POST", "/v1/inbound-check-in", body,
                           {"Content-Type": "application/json", "Authorization": "Bearer " + key.decode("ascii")})
        response = connection.getresponse()
        return response.status
    finally:
        connection.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("channel", choices=("sms", "email"))
    parser.add_argument("--key-file", required=True, type=Path)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(MAX_EMAIL + 1)
        if len(raw) > MAX_EMAIL:
            return 65
        text = email_body(raw) if args.channel == "email" else raw.decode("ascii")
        status = deliver_local(args.channel, text, read_key(args.key_file), args.port)
    except (ValueError, LookupError, TypeError):
        return 65
    except (OSError, http.client.HTTPException, StateError):
        return 75
    if status == 200:
        return 0
    if status in (400, 403, 409):
        return 65
    return 75


if __name__ == "__main__":
    sys.exit(main())
