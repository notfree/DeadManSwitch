# Check in from a phone

The Hebrew, single-screen app at `/mobile/` renews the **primary** timer. It
does not sign you in to the dashboard, give access to the vault, notify any
recipient, or change how expiration works. The phone must be online. A manual
or Authenticator submission displays confirmation and the next deadline after
the server commits. For SMS/email, check the owner event log for
`phone check in sms` or `phone check in email`; sending a message is not proof.
The app does not send acknowledgement messages.

## Local setup (use a disposable switch first)

1. Keep Docker bound to `127.0.0.1:8765`. After upgrading, use the active
   Compose project and the same data volume. Pause old switches before any
   planned restart.
2. Set `DMS_MOBILE=1` in that project's environment and recreate the console.
   Open `http://127.0.0.1:8765/mobile/` on the host or through the private
   SSH tunnel. The regular dashboard stays unchanged when the feature is off.
3. Arm the primary switch. In the authenticated owner console, open **Generate
   a one-time phone code**, select **MANUAL**, and save the resulting code
   privately. Paste it in the phone page. Codes are created per channel for
   the current timer cycle and expire after an hour or when a check-in starts
   the next cycle, whichever comes first. Generating a replacement revokes
   the previous code for that channel. They cannot restart a paused switch or
   revive a switch after grace expires.
4. For Google Authenticator, generate a *separate* check-in seed as the existing
   Docker service user:
   `docker compose exec -T console python /app/console_app.py totp-enroll --out /data/mobile-totp.key`.
   Enter the displayed setup key privately in Google Authenticator as
   **Time-based** and label it **DMS Check-in**. Set
   `DMS_MOBILE_TOTP_FILE=/data/mobile-totp.key` in Compose and recreate the
   console. A valid code can only be used once; five failed attempts per minute
   or twenty per hour causes a temporary lockout of this option. Do not use
   the dashboard login seed or copy either seed into Git, messages or DB backups.

## Phone access over HTTPS

Use a dedicated HTTPS hostname and a private VPN/access gateway. Set
`DMS_MOBILE_HOST` to the exact lowercase hostname (no scheme or port). Have your
proxy on the server forward only GET requests for `/mobile/`,
`/mobile/manifest.webmanifest`, `/mobile/icon-192.png`, and `/mobile/icon-512.png`,
and POST requests for `/mobile/check-in`, to `127.0.0.1:8765`; overwrite the
upstream Host with that exact hostname. Do **not** forward the dashboard,
`/v1/inbound-check-in`, or the machine API, and never open the raw backend port.
Require TLS 1.3 on the phone connection, use hybrid key exchange where your
edge supports it, and validate both TLS connections independently when using
a CDN. Terminate the final proxy connection on the same host as the backend;
the final loopback hop is HTTP. Do not transmit codes over plain LAN HTTP.

After verifying the HTTPS connection on your phone, open the web app in a
supporting browser and choose **Install** or **Add to Home Screen**. This is a
web app, not a Play Store APK. It does not cache secrets or provide offline
check-in. Disable any proxy caching, request-body logging and request recording.

## SMS and email intake

This repository contains a checked, authenticated receiver and a local adapter.
It does **not** provision either the modem or the mailbox. Do not describe
these channels as live until an approved dummy message has completed the
journey from sender to the server journal.

- Generate a distinct bridge credential with
  `docker compose exec -T console python /app/console_app.py keygen --out /data/inbound-bridge.key`.
  This prints the key; handle it only in a private terminal. Configure
  `DMS_INBOUND_BRIDGE_KEY_FILE=/data/inbound-bridge.key`, and provision the same
  credential in a private file readable by the trusted local adapter. This
  credential cannot grant owner or machine API access.
- **SMS:** set `DMS_SMS_NUMBER` to the actual inbound modem phone number in E.164
  format. `sms.saasi.club` is a host, not a number. The trusted gateway adapter
  should subscribe to the gateway's `on_sms_received` webhook, with HMAC
  enabled and verified against the provider's actual header and raw-body
  format. An authenticated `GET /api/messages` is a diagnostic fallback; do
  not poll an entire shared inbox just to receive check-ins. Do not use the
  gateway send or delete API. Route only the configured
  modem/account's eligible messages to `python3 inbound_bridge.py sms --key-file PATH`
  on the DMS host (SMS text on stdin); or call `deliver_local("sms", text, key)`.
  Do not accept an unauthenticated public webhook, rely on claimed sender ID,
  or collect unrelated messages.
- **Email:** set `DMS_EMAIL_RECIPIENT` in the active Compose project and on the
  trusted local adapter to the dedicated address. Without this setting the
  phone app will not offer email codes or link to an address. Do not commit
  the deployment's address or credentials to the public repository.
  Configure the mail server to invoke the adapter only for that real SMTP
  envelope recipient. Pass the actual recipient from mail-server metadata:
  `python3 inbound_bridge.py email --envelope-recipient RECIPIENT --key-file PATH`.
  The RFC 5322 message goes on stdin. The adapter and console independently
  reject a mismatched or missing recipient. Match the mailbox name exactly;
  the domain is case-insensitive. Never derive the recipient from `To`,
  `Delivered-To` or other sender-controlled headers.
  Use the subject `DMS CHECK-IN` and the issued plain-text line only, without
  a signature. DNS MX records show where mail goes, not whether this address
  exists or is routed to the adapter. Do not mail any real code until the
  route is authorized and tested with a disposable switch. Do not auto-reply.
- Generate **SMS** or **EMAIL** codes in the owner console; send exactly the
  generated `DMS CHECK-IN <code>` line by the matching channel. These are
  single-use, high-entropy recovery codes, not passwords or vault keys. Prefer
  the authenticator: SMS and email can be intercepted and their history may
  retain spent codes.
- Adapter exit status 0 is confirmed check-in, 65 is rejection, and 75 is
  a service/configuration failure. Keep logs free of keys and message bodies.
  A retry after an uncertain acknowledgement may be rejected because the
  first check-in succeeded; check the event log before issuing a fresh code.

## Allocate a separate address per routing code

Use a non-secret routing ID, not a name, password, one-time check-in code
or authenticator secret. For example, the code `A7K29` and a configured
domain produce `dms-a7k29@example.test`. The address is a routing label,
not proof of identity. Each isolated Compose project gets its own database
volume, admin key, inbound key, loopback port and exact envelope recipient.
Multiple switches in the same project are not separate mailboxes; the phone
always renews that project's primary timer.

From the private server, choose a free local port and generate settings in a
private operator directory (replace the example domain and code):

```sh
umask 077
mkdir -p "$HOME/.config/dms"
python3 tools/assign_checkin_address.py --registry "$HOME/.config/dms/addresses.sqlite" \
  --domain example.test --code A7K29 --port 9052 > "$HOME/.config/dms/a7k29.env"
```

For a **new** isolated project, run the following once, from this checkout,
in a shell without exported `COMPOSE_PROJECT_NAME` or `DMS_*` overrides.
Do not point a new project at an existing data volume or rotate existing keys.

```sh
cfg="$HOME/.config/dms/a7k29.env"
docker compose --env-file "$cfg" build
docker compose --env-file "$cfg" run --rm --no-deps --entrypoint python console \
  /app/deadman.py --db /data/deadman.sqlite3 init --interval 86400 --grace 3600
docker compose --env-file "$cfg" run --rm --no-deps console keygen --out /data/admin.key
docker compose --env-file "$cfg" run --rm --no-deps console keygen --out /data/inbound-bridge.key
docker compose --env-file "$cfg" up -d --wait --wait-timeout 60
```

Use a private terminal for keys. Check the exact local port with
`curl --fail http://127.0.0.1:9052/health/ready`. Use a separate SSH tunnel
or a restricted phone proxy. The default private upgrade helper is for
port 8765, not these isolated projects. Keep tenant settings, keys and
backups separate. Review the Compose project and volume before any upgrade.

The script reserves a code/address/port in the private registry; it does not
create a mailbox, alias, listener, DNS record or mail-server rule. The mail
operator must route **each exact SMTP envelope recipient** to its own
adapter command, including that project's loopback port, expected address,
and inbound key. Do not use a single catch-all command, rely on the message
header, or share bridge credentials across projects. Verify an approved
dummy check-in reaches that project's journal before enabling real use.
