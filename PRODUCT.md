# Retro-BBS Dead Man Switch: product requirements and delivery status

The product is a private, resilient service for scheduled check-ins and controlled notification delivery. The deployed local console is a simulator, not the production service. The order below puts identity and cancellation before external delivery.

| Area | Requirements | Current implementation |
| --- | --- | --- |
| Operator controls | Check in, arm, pause, configurable interval and grace, explicit rearming, safety halt | Independent local switches with browser and CLI controls. Halt survives restart and clears timers. Clearing halt never rearms. |
| Multiple users and switches | Isolated tenants, multiple named switches, roles, scoped API tokens, cron schedules and heartbeat pings | Up to 17 durable named local switches under one owner, with distinct scoped machine keys. No tenant accounts, roles or cron yet. |
| Auth and recovery | OIDC, WebAuthn and TOTP, configurable factor combinations, recovery and revocation | Local admin key plus optional RFC 6238 TOTP with replay protection, bounded sessions and CSRF prevention. Primary-switch phone check-in by one-time code or separate TOTP; inbound SMS/email adapter tested with dummy traffic only. No WebAuthn, OIDC or tenant boundary. |
| Retro-BBS entry points | Accessible terminal-style web app, keyboard controls, HTTPS and optional SSH | Local browser console and CLI; no public TLS or SSH BBS service. Do not use plaintext Telnet. |
| Trigger payloads | User-encrypted text, files and JSON, quota enforcement | Local owner vault for encrypted notes or files up to 1 MiB per entry. No scripts or delivery integration. |
| Notification delivery | PGP email, Telegram, Matrix, Signal, SFTP, IPFS, webhooks and paper escrow; parallel delivery, per-channel receipts and bounded retries | Durable dry-run incidents with owner approval and cancellation. The existing approval flow records local receipts only. A separate pre-armed dummy trial verifies one durable expiry receipt with no post-expiry approval; a timely phone check-in revokes it. No outbound messages, external receipts, retry workers or publication. |
| Incident response | Owner revocation, quorum global freeze, key rotation, hardware isolation, governed purge and legal hold | Reversible per-switch halt only. It neither deletes data nor stops other deployments. |
| User-owned keys | Client-side encryption, threshold key shares across storage providers, offline recovery kit | Browser encryption with user passphrases. No threshold shares or recovery kit. |
| Auditing | Private audit trail, integrity proofs, optional minimal public transparency anchors | Local journal only. Not immutable or publicly anchored. |
| Integrations | REST, gRPC, GraphQL, workflow templates | CLI, authenticated local heartbeat and countdown APIs, and live host UTC in the dashboard; no public API, gRPC or GraphQL. |
| Hardening | TLS, hardened runtime, external secret manager, signed images, SBOM, security scanning | Non-root, restricted local container; no production security certification. |
| Redundancy | Replicated state and object storage, regional failover, drills, measured RPO/RTO | Local snapshot and paused restore. No regional replication or recovery objective verified. |
| Operations | Monitoring, backups, incident and disaster-recovery runbooks, compliance review | Local read-only health check and CI; no hosted operational guarantees. |

See [security requirements and current status](SECURITY.md) for key custody, Argon2id and hosted TLS.

Release order: isolated switches and authenticated check-ins; MFA and recovery; durable notification approvals and recipient enrollment; encrypted attachments and gated delivery through test sinks; then operational hardening and tested failover. No production recipients, credentials, public exposure, destructive actions or transactions are needed to test these releases.
