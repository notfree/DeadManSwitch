# Dead Man Switch

Local prototype for missed check-ins. **It never sends email, calls webhooks, reads secrets, publishes data, or deletes anything.** No third-party Python dependencies. The optional operator console listens on localhost only by default. Python 3.10+.

See [security requirements](SECURITY.md) and [product requirements and implementation status](PRODUCT.md) for the Retro-BBS SaaS scope.

## Local browser console

A single-operator dashboard with admin-key login, automatic monitoring, arm/check-in/pause/reset controls, and a recent-event journal. It is for local use and simulation only, not a public web service. Check-ins can be made from the browser or the original CLI.

```sh
python3 deadman.py --db operator.sqlite3 init --interval 60 --grace 30
python3 console_app.py keygen --out admin.key
python3 console_app.py --db operator.sqlite3 serve --key-file admin.key
```

Open [http://127.0.0.1:8765](http://127.0.0.1:8765) and sign in with the generated key. On Windows, replace `python3` with `py -3`. Keep the key private. If a CLI watcher is running, stop it before starting the console. The console keeps watching while its server process runs, even after the browser is closed. Refresh the page to see changes. The simulated alert outbox shows the latest 15 completed simulations, each with a local incident ID and timestamp. Records survive a reset or restart and are never sent. The owner can approve or cancel the current simulated incident. An approval does not send or queue anything; it can still be canceled. Canceled incidents cannot be reopened. **Rehearse with dummy data** is available only for the current approved incident and creates one local test receipt. It uses a fixed synthetic encrypted fixture, never an entry from your vault, and has no network destination. Resetting or halting closes the current incident while retaining the review history. After a clock fault, inspect the clock and database and restart the console before rearming.

To run locally in Docker Compose:

```sh
docker compose build
docker compose run --rm --entrypoint python console /app/deadman.py --db /data/deadman.sqlite3 init --interval 60 --grace 30
docker compose run --rm console keygen --out /data/admin.key
docker compose up -d
```

The host port is published only on 127.0.0.1; the database and key persist in a local Docker volume. Run the init and keygen commands once. Do not publish this HTTP console on other interfaces or use it with real recipients. There is no real delivery channel, multi-user support, or production TLS configuration. The existing CLI tools remain available.

### Rehearse reminder timing

Set `DMS_REMINDER_LEAD` (seconds) in the Compose project, or use
`console_app.py serve --reminder-lead N` with the usual key/database options.
This opt-in adds **journal-only** reminders before the deadline, when the
watcher observes expiry, and partway through the grace period. Each stage
is recorded at most once per check-in cycle, even across restarts; a missed
stage is not replayed outside its window. Pause and halt stop these reminders.
These records cannot send SMS or email and do not change vault behavior.

### Diagnose console startup

```sh
docker compose up -d --wait --wait-timeout 60
docker compose ps
curl -fsS http://127.0.0.1:8765/health/live
curl -fsS http://127.0.0.1:8765/health/ready
docker compose logs --tail=50 console
```

`/health/live` only confirms the local HTTP server answers. `/health/ready`
also requires readable timer databases and a recent successful poll from
every configured watcher. HTTP 503 means the console is not ready. Both
return only the health status and are unavailable on the dedicated phone
host. Docker uses readiness to distinguish startup from a working service.
These checks do not confirm notification delivery, NTP synchronization,
or access from a different machine, and do not alter or re-arm switches.

If the host connection is refused, check `docker compose ps` and
`docker compose port console 8765` before changing the configuration.
An earlier LAN override at port 9052 is not the standard private setup.
Do not bypass the localhost-only bind to make a probe pass. Check the
server from its SSH session first, then verify the private SSH tunnel
separately. Do not send admin keys or vault data with diagnostics.

### Upgrade an existing Docker install to private access

Pause all switches first, and keep the admin console idle during the update. In
the SSH session, run this **from your existing DeadManSwitch Git clone**, not
from a new clone. Review the fetched version before running the helper:

```bash
git fetch origin main
git show origin/main:tools/private-upgrade.sh | less
git show origin/main:tools/private-upgrade.sh | bash -s -- origin/main
```

The helper stages a separate release, leaves local Git edits untouched, makes a
private SQLite snapshot of each timer, and reuses the existing project, data
volume and admin key. It does not delete old files, initialize databases, or
automatically roll back to LAN mode. It is for a running Compose console with one
named `/data` volume. First-time installs should use the default Compose steps above.

The old LAN URL is intentionally replaced by `127.0.0.1:8765` on the server.
From Windows PowerShell, use your usual SSH username and address, for example:

```powershell
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8765:127.0.0.1:8765 black1000@10.0.0.15
```

Keep PowerShell open and visit [http://127.0.0.1:8765](http://127.0.0.1:8765) in
Windows. Use the same admin key. The private SSH tunnel carries the HTTP traffic.
If local port 8765 is occupied, close the application using it before connecting;
the console requires the loopback host and port that it was configured for.

### Local encrypted vault

Open **Encrypted vault** in the owner console at `http://127.0.0.1:8765`, directly
on the machine or via an encrypted SSH tunnel. The vault is disabled on plain LAN
addresses. Enter a unique vault passphrase (at least 16 characters), add one note
or file up to 1 MiB, and choose **Encrypt and save**. Choose a saved entry and enter
its passphrase to decrypt it on the device. Downloaded files use an opaque .bin name;
keep track of the original file type separately. Use **Clear plaintext** when finished.

The browser uses Web Crypto, AES-256-GCM, and PBKDF2-HMAC-SHA-256 with 600,000
iterations and a fresh random salt and IV per entry. The server receives the version,
opaque ID, salt, IV, and authenticated ciphertext; it does not receive the note,
filename, or passphrase. Each switch can hold 32 entries in its own existing SQLite
database. SQLite snapshots also contain the encrypted entries, not the passphrase.
The database itself, timer history, admin authentication files, entry sizes, and
access timing are not encrypted or concealed by the vault. Use a strong, unique
passphrase to resist offline guesses from a stolen database.

The vault requires a trusted copy of the application and browser; it does not
protect against a compromised server that modifies the JavaScript or a compromised
device. There is no passphrase recovery, automated release, shared access, or audit
certification. Test backup and recovery with dummy data before any reliance, and
do not keep an irreplaceable wallet seed or password here as your only copy.

### Live countdown and local JSON API

The desktop dashboard fits the countdown, controls, vault, outbox and event log in one screen at widths of at least 1150 and heights of at least 744 CSS pixels. Long lists scroll inside their panels. On smaller screens the same controls stack on a single page. The dial follows the selected switch, then shows the grace countdown. At zero it waits
for the watchdog to confirm the phase change; the final screen shows **Sequence complete**.
It never deletes anything or sends a message. The browser samples server UTC roughly
every two seconds and interpolates with a monotonic clock. Millisecond display is not a
claim of millisecond accuracy. If sampling fails it stops showing a live countdown.

* `GET /api/time` reports UTC in Unix milliseconds and the OS-reported NTP status.
  If the system cannot report synchronization (common inside Docker), it says `unknown`.
  Atomic-clock traceability is not verified by the app. Configure time synchronization on the host.
* `GET /api/timer` adds phase, remaining time, deadline, and the selected switch's CSRF token.
* `POST /api/timer/start` accepts `{"duration_seconds":60}` while paused and not halted.
  It does not overwrite a running cycle or the saved default interval used for future check-ins.
* `POST /api/timer/reset` accepts `{}` and returns to paused, retaining alert history.
  It never clears an emergency halt.

All endpoints require an authenticated owner session. For POST use the same Origin, JSON
content type, and the `X-DMS-CSRF` header from the timer response. For a named switch,
prefix timer endpoints with `/switches/<id>`. These endpoints do not accept machine check-in keys.

### Timer settings and emergency halt

Use **Timer settings** while paused to change the interval and grace period without resetting the database. **Emergency halt** cancels pending timers and blocks arming. It persists across restarts and backups without deleting anything. **Clear halt** returns to paused, not armed. The equivalent CLI commands are `configure --interval 60 --grace 30`, `halt`, and `clear-halt`.

### Optional owner TOTP

On a trusted terminal, run `python3 console_app.py totp-enroll --out owner-totp.key`,
then add the printed Base32 seed manually to your authenticator (time based, six digits,
30 seconds, SHA-1). Start the console with `--totp-file owner-totp.key`. Login requires
both the existing admin key and a fresh code. Accepted codes cannot be reused, even
after restart. The current and previous time steps are accepted; keep the server clock
in sync. A new login immediately after logout may require waiting for the next code.

In Compose, run `docker compose run --rm console totp-enroll --out /data/owner-totp.key`
and use `DMS_TOTP_FILE=/data/owner-totp.key docker compose up -d`. Save the setting for
subsequent recreations. Store the seed offline, never in Git or shared terminal logs.
If the authenticator is lost, use physical or authenticated SSH access to enroll a new
seed file without overwriting the old one and point the service at the new file.
Restore a backup only with a rotated seed if replay protection might have rolled back.
Use the browser over loopback or an encrypted private tunnel, not plain LAN HTTP.
This is a single-owner second factor, not WebAuthn, OIDC, or tenant authentication.

### Multiple switches under one owner

Your original database and URL stay unchanged. Initialize each extra switch in a separate database, and use a unique, optional key file for each machine that needs to check in:

```sh
python3 deadman.py --db backup.sqlite3 init --interval 3600 --grace 600
python3 console_app.py keygen --out backup-checkin.key
```

Save this manifest as `switches.json` beside the database and key. Paths are relative to the manifest unless absolute:

```json
[
  {"id":"backup","label":"Backup monitor","database":"backup.sqlite3","check_in_key_file":"backup-checkin.key"}
]
```

Add `--switches-file switches.json` to the console's `serve` command, or set
`DMS_SWITCHES_FILE=/data/switches.json` in Compose with the manifest, initialized
databases and private key files in the saved `/data` volume. Restart the console after
editing the manifest. Up to 16 extra switches are supported. Sign in once, then use the
**Switches** menu. Each has its own timer, history, halt and watcher. Machine check-ins
for this example use `POST /switches/backup/v1/check-in`; the original
`POST /v1/check-in` continues to target Primary. One key cannot be shared across
switches. This is not multi-user SaaS: the owner can see and manage every enrolled switch.

### Machine check-ins (opt-in)

Generate a separate credential with `console_app.py keygen --out checkin.key` and add
`--check-in-key-file checkin.key` to `serve`. In Docker, generate it with
`docker compose run --rm console keygen --out /data/checkin.key`, then apply it with
`DMS_CHECKIN_KEY_FILE=/data/checkin.key docker compose up -d`. Keep the credential in a private local file or secret store. Do not include it in Git, shell history, or logs.

A machine on the same host or using an authenticated private tunnel can send an empty
`POST /v1/check-in` with `Authorization: Bearer <check-in key>`. A successful ping returns
`204`; `409` means the switch cannot accept a ping (for example, it is paused).
This credential cannot sign into the console, arm a switch, change settings, or clear a halt.
The endpoint is disabled unless a separate key file is supplied. Keep it behind loopback
and a private encrypted tunnel; do not send bearer credentials over a LAN HTTP connection.

## Run the demo in one command

On Linux or macOS:

```sh
python3 deadman.py demo
```

On Windows:

```powershell
py -3 deadman.py demo
```

In the optional Docker image, with networking disabled and no database volume:

```sh
docker build -t deadman-switch:local .
docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 deadman-switch:local demo
```

The demo prints a JSON timeline for an on-time check-in, a later missed deadline, the grace period, and exactly one simulated notification. It uses a fake clock, runs without waiting for the timers, and removes its private temporary database on normal exit. It ignores any `--db` value and never reads or modifies an existing database.

## Try it manually

Run from this directory in a terminal. This short demo uses a fresh database called `demo.sqlite3`:

```sh
python3 deadman.py --db demo.sqlite3 init --interval 3 --grace 3
python3 deadman.py --db demo.sqlite3 arm
sleep 3
python3 deadman.py --db demo.sqlite3 tick   # grace
sleep 3
python3 deadman.py --db demo.sqlite3 tick   # simulated
python3 deadman.py --db demo.sqlite3 events # contains exactly one would_notify
```

Use `check-in` instead of the final tick to recover during grace, or `pause` to disarm. After a completed simulation, `reset` returns to paused while preserving the event log. You must arm explicitly to start another cycle. `status` and `events` open existing data without changing it.

To poll automatically until the simulation completes, run `python3 deadman.py --db demo.sqlite3 watch --poll 1` after arming (instead of the two manual ticks). Run `check-in` or `pause` in a separate terminal to prevent the simulated event.

## Container (optional)

```sh
docker build -t deadman-switch:local .
docker volume create deadman-data
docker run --rm --network none -v deadman-data:/data deadman-switch:local init --interval 60 --grace 30
docker run --rm --network none -v deadman-data:/data deadman-switch:local arm
docker run --rm --network none -v deadman-data:/data deadman-switch:local watch --poll 5
```

No port mapping is needed. Keep the named volume across invocations. If using a pre-existing volume, its data directory must be writable by UID/GID 65532. The watcher runs in the foreground and exits after the simulation completes. Check in from another invocation on the same volume.

## Behavior and limits

- Starts paused and requires explicit arming. A check-in moves the deadline and clears grace.
- Use `watch` for periodic checks or `tick` for one check. Without either, there is no automatic progress. The first tick after the deadline starts a **full grace period**, even after downtime.
- Crossing the grace boundary logs a simulated `would_notify` once. Concurrent ticks serialize through SQLite. While a single `watch` is running, it compares wall time with monotonic elapsed time between polls. A forward discrepancy greater than one second pauses an armed switch and stops the watcher instead of logging a simulated notification. A detected backward step stops the watcher without a state change. Run `status` and check the system clock before restarting or rearming. If `watch` starts with an active grace period, it grants a full new grace window and logs `grace_restarted` rather than assuming downtime counted as observed grace. A second watcher on the same database path exits without changing the switch. The OS releases the lock when the watcher exits, even if it is terminated. Keep the `.watch.lock` sidecar beside the database; do not move or delete it while a watcher is running. Use one canonical path on a local filesystem (not hard-link aliases). Other CLI controls still work; avoid mixing a live watcher with manual `tick`, which has no previous clock sample.
- A private database file is created on POSIX. Use a trusted local directory or local container volume; do not share the database with untrusted processes or use a network filesystem.
- This prototype is not for emergencies, inheritance, or custody of sensitive material. Before considering real delivery, add authenticated enrollment, recovery, manual approval, and separate validation of false triggers and delivery failures.

## Local snapshots

```sh
python3 deadman.py --db demo.sqlite3 backup --to demo-snapshot.sqlite3
python3 deadman.py --db demo-snapshot.sqlite3 status
python3 deadman.py --db recovered.sqlite3 restore --from demo-snapshot.sqlite3
```

A snapshot contains state and events at the time of the copy. Store it like the source database. Backups refuse to overwrite anything and require a local destination filesystem that supports hard links. Use `restore` to recover into a new database. The recovered copy is paused, with no timers pending and its history preserved. You must arm it explicitly with a fresh deadline. The original snapshot is not changed. Do not start a watcher directly on a snapshot: it preserves the old deadlines.

## Read-only health check

```sh
python3 deadman.py --db demo.sqlite3 doctor
```

`doctor` returns JSON and exits nonzero when it finds an issue. It checks SQLite integrity, expected timer relationships, and file access for group or other users on POSIX. It never initializes or repairs a database. It refuses WAL-mode files so it does not create SQLite companion files and skips the permission check on non-POSIX systems. A passing report is not a guarantee that the watcher is running.

## Tests

```sh
python3 -m unittest -v
```

### Phone check-in

The optional [phone check-in app](MOBILE.md) renews the primary timer with a
one-time code or Google Authenticator, with a private intake adapter for SMS
and email. It does not grant access to the dashboard or vault, and message
providers are not configured by default.

### Rehearse authorization before expiry (synthetic only)

Run `python3 tools/expiry_rehearsal.py` on a development machine with Python
and [OpenSSL CMS support](https://docs.openssl.org/master/man1/openssl-cms/).
The command takes no payload, recipient or database arguments. It creates
disposable switches, recipients and an AES-256-GCM CMS package with fixed
dummy content. It checks that:

- No post-expiry approval is needed to record exactly one local test receipt
  when the authorized timer and grace period expire without check-in.
- Only the intended temporary private key opens that test package, not a
  second temporary key. A tampered package is rejected.
- An actual one-time-code check-in through the phone HTTP endpoint consumes
  the old approval. Even when the renewed cycle later expires it gets no
  pre-approved receipt. Pause, halt and paused restore also revoke a pending
  trial. Restart in grace still gives the normal fresh grace period.

No real message is sent, no vault entry is read or modified, and normal
switches do not get this implicit approval. An owner's still-undefined
policy for real delivery is not chosen by this exercise.
