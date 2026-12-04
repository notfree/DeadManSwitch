# DeadManSwitch security requirements

The current distribution is a single-owner local build. These are deployment
and implementation requirements, not a claim that it is production-ready.

| Data or connection | Required design | Current status |
| --- | --- | --- |
| Recoverable API keys, tokens and secrets | AES-256-GCM through a maintained library or platform API. Never reuse a nonce under the same key. Keep encryption keys outside the application database and its backups; separately protect and test key recovery and rotation. | The browser vault uses Web Crypto with a fresh 128-bit salt (one derived key per entry) and 96-bit IV. The passphrase is not uploaded. There is no server-side store for third-party credentials. Existing local admin, check-in and TOTP files are separate from SQLite snapshots, but are not encrypted by the app. |
| Human login passwords | Use a maintained Argon2id password hashing library, a separately generated 128-bit salt per password, rate limiting and parameters benchmarked on the target hardware. Store only the encoded verifier and parameters, not a recoverable password. | No password accounts yet. A generated owner key is not a human password. The vault's existing versioned key derivation is separate from login password hashing. |
| Wallet seed, private signing key and transactions | Keep seed and signing keys in a hardware wallet. Give the app public receive addresses only for optional monitoring. A human must approve signing on the device. Do not import seeds or signing keys into app storage. | No wallet integration or signing. Do not put seed phrases or private signing keys in the local vault. |
| Browser, edge and origin traffic | Require TLS 1.3 for hosted traffic and prefer hybrid key exchange when supported by both peers. If Cloudflare terminates HTTPS, verify the browser-to-Cloudflare connection and the Cloudflare-to-origin connection independently. Require authenticated origin transport with certificate validation where using an HTTPS origin; never use Flexible mode, and do not infer origin encryption from the browser padlock. | The local deployment uses loopback, optionally reached through encrypted SSH forwarding; it is not a TLS 1.3 deployment. The vault stays locked on plain LAN HTTP. No hosted TLS or Cloudflare path has been configured or verified. |

A browser-delivered vault depends on trusted application code and a trusted
device. A compromised server could replace the JavaScript. SQLite metadata,
record sizes and timing are not hidden by ciphertext encryption. A compromised
application or a weak passphrase is not fixed by choosing a stronger cipher.

References: [NIST GCM guidance](https://csrc.nist.gov/pubs/sp/800/38/d/final),
[Argon2id (RFC 9106)](https://www.rfc-editor.org/rfc/rfc9106.html),
[Cloudflare origin post-quantum compatibility](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/).
