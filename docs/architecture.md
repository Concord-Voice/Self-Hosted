# Concord Voice Self-Hosted architecture

A Self-Hosted instance serves one community or several servers from a host under the operator's control. A server in the app groups channels, roles and members. It shares the instance's database and media services with other servers on that host.

This guide describes the source tree. For the status of fresh installations, read the [release guidance](runbooks/selfhost-quickstart.md). Read the [system guide for this revision](https://github.com/Concord-Voice/.github/blob/b34cc002e721b713df2d8bb729ff02699f733691/docs/architecture.md) for the complete design. The [architecture page](https://concordvoice.com/architecture/) links to the current overview.

## System overview

The control plane decides who can act and stores durable records. The media plane forwards live audio, camera video and screen shares. Clients encrypt content before either service receives it.

```mermaid
flowchart LR
    C["Client"] -->|"HTTPS or secure WebSocket"| N["Host nginx"]
    N -->|"API and message socket"| CP["Go control plane"]
    N -->|"Socket.IO signaling"| MP["Node.js media plane"]
    C -->|"WebRTC"| MP
    C -->|"Relayed WebRTC"| T["coturn"]
    T --> MP
    CP --> PG[("PostgreSQL")]
    CP --> R[("Redis")]
    MP --> R
    CP <--> B["NATS and JetStream"]
    MP <--> B
    CP --> S[("Bundled MinIO or external object store")]
```

| Component | Responsibility |
| --- | --- |
| [Control plane](../services/control-plane/cmd/server) | Gin serves the HTTP API and WebSocket hub. The control plane checks membership and permissions. It stores messages, distributes wrapped keys and authorizes voice joins. |
| [Media plane](../services/media-plane/src) | Socket.IO handles signaling. A mediasoup router forwards packets from a producer to authorized consumers. The room manager owns transports, producers and consumers. |
| [PostgreSQL](../services/control-plane/migrations) | Stores accounts, refresh sessions, membership, messages, wrapped keys and media records. Migrations define the schema. |
| [Redis](../docker-compose.yml) | Holds short-lived state such as WebSocket tickets, presence, login limits and admin sessions. An [hourly check](../services/control-plane/cmd/server/redis_lifetimes.go) gives a limit to a key that lost its own and removes the keys of erased accounts. The [retention policy](policies/data-retention.md#worked-decision-for-redis-keys-and-broker-messages) lists the few keys without a limit. Both application services connect to Redis. |
| [NATS](../infrastructure/docker/nats) | Carries events between services. JetStream persists durable voice commands until the media plane has applied and acknowledged them. The control plane then removes them from the stream and from [PostgreSQL](../services/control-plane/internal/voicecommand/retention.go), except the last one. The control plane, media plane and ops agent have separate NKey identities and subject permissions. Each uses mutual TLS with an internal CA. The broker has its own data volume. |
| [Object storage](../services/control-plane/internal/media) | Holds attachment ciphertext and server-readable profile images. The control plane checks access and proxies object delivery. |
| [coturn](../infrastructure/docker/coturn) | Supplies STUN and TURN. TURN relays media when the client's network prevents a direct connection to the media plane. |
| [Admin Console](../client/admin) | Supplies a separate operator interface. The control plane serves its assets under `/admin/` when the operator enables the console. |

Desktop and Mobile have their own client repositories. This repository owns the [shared wire schemas](../packages/protocol) and the [shared client encryption package](../packages/e2ee-client). For client behavior, see the [Desktop](https://github.com/Concord-Voice/Desktop/blob/main/docs/architecture.md) and [Mobile](https://github.com/Concord-Voice/Mobile/blob/main/docs/architecture.md) guides.

## Collection pagination

The control plane uses [the collection package](../services/control-plane/internal/collection) for opt-in `page=v1` reads. Each cursor binds the route, caller, parent and filters. Instances with the same deployment secret can resume a traversal. After secret rotation, clients must restart on the first page.

The server applies channel visibility before it selects the page and its look-ahead row. It measures the complete response, including metadata and cursors, against a 256 KiB limit. Clients that omit negotiation keep the legacy response.

Write limits are independent of paging. Leave `COLLECTION_LIMITS_ENABLED` at its default of `false` until the [collection preflight](runbooks/collection-pagination-preflight.sql) and client compatibility checks pass.

## Network and deployment

The self-host wrapper selects the `services` profile. It loads [base](../docker-compose.yml), [production](../docker-compose.production.yml) and [self-host](../docker-compose.selfhost.yml) Compose files in that order. The [model selector](../infrastructure/deploy/selfhost-storage.sh) adds overlays for external storage or the host agent when configured.

| Traffic | Host endpoint in the self-host model | Destination |
| --- | --- | --- |
| HTTP and HTTPS | TCP 80 and 443 | Host nginx handles ACME challenges, redirects HTTP and terminates HTTPS. |
| REST and messaging | Loopback TCP 8080 | nginx forwards API requests and WebSocket upgrades to the control plane. |
| Call signaling | Loopback TCP 3000 | nginx forwards Socket.IO traffic to the media plane. |
| Direct WebRTC | UDP 40000–41999 | mediasoup receives and sends encrypted media packets. |
| STUN and TURN | TCP and UDP 3478, TLS over TCP 5349 | coturn accepts client requests. |
| TURN relay | UDP 49152–49252 | coturn relays packets between the client and the media plane. |

PostgreSQL, Redis, NATS and bundled MinIO stay on Docker networks. The self-host overlay removes the database and cache host ports. Only the development overlay publishes the broker, on loopback. The wrapper checks the effective port bindings before startup. Docker port publication, the host firewall and upstream NAT all affect reachability. [Port posture check](../infrastructure/deploy/selfhost-port-posture.py)

The installer takes a public IPv4 address for TURN. The host needs DNS names for the selected domain and services. Certificate provisioning supports ACME, a certificate from the operator or a local certificate. Client trust in a local certificate requires separate verification. The lifecycle check verifies the certificate that coturn actually serves. [TLS and certificate delivery](runbooks/self-hosted-tls.md)

nginx normally derives client identity from its peer. The wrapper measures the Docker bridge gateway and supplies its exact address to both application services. This lets the services trust forwarded addresses from nginx for login limits and audit events. A separate proxy mode supports a Cloudflare-proxied API with a custom Authenticated Origin Pull certificate. The media hostname stays direct. [Proxy configuration](runbooks/selfhost-quickstart.md#trusted-proxy-gateway-provenance)

### Control-plane blue-green deploys

The [deploy controller](../infrastructure/deploy/concord-ctl.sh) selects `control-plane-single` and `media-single` for self-hosted instances. A rebuild can interrupt service on this host. The [overlap analysis](superpowers/specs/2026-11-14-253-control-plane-overlap-analysis.md) describes the two-process design for managed deployments. A migration that must never run beside an older binary needs no deploy change: `control-plane-single` stops the old control plane before the new image starts and migrates, and on the blue-green rail the schema gate reads `pending`, so the rebuild takes the drained path, which does the same. Migration 000211, which adds the voice any-rank permission bits, relies on this, and `TestMigration000211_CutoverGateSeesMigration` pins the gate.

## User authentication

The client can read `GET /api/v1/client/config`, `GET /api/v1/server/capabilities`, and `GET /api/v1/service/descriptor` before sign-in. These endpoints describe the instance, its stable public service identity (`server_identity.public_service_id`), compatibility floors, and advertised features without granting update or SPA execution authority. The self-hosted deployment accepts password authentication. It refuses Google and Apple sign-in. [Public routes](../services/control-plane/internal/api/router.go) · [Deployment policy](../services/control-plane/internal/api/oauth_wiring.go)

An authenticated owner can enroll optional phone MFA only after recording consent for the current disclosure version. A verified phone on an account with hardened recovery requires email and phone proofs from the same recovery ceremony. A partial proof does not authorize recovery. [Phone MFA runbook](runbooks/phone-mfa.md) · [Authentication API](api/openapi.yaml)

1. The client derives a proof from the password and sends the proof to the control plane over TLS. Current apps never send the password. Apps from before this sign-in still send it, and only for an account that has not moved ([ADR-0051](adr/0051-nonmedia-e2ee-context-and-credential-domains.md)).
2. The control plane checks the proof against the stored hash, and any required MFA challenge.
3. The control plane issues a short-lived access JWT and a separate opaque refresh token. It stores a hash of the refresh token.
4. The client requests a single-use ticket at `POST /api/v1/auth/ws-ticket`.
5. The client presents the ticket to open the messaging connection at `/api/v1/ws`.

The control plane checks permissions again for the requested server, channel or conversation. A valid connection alone grants no channel access. [Authentication implementation](../services/control-plane/internal/auth) · [WebSocket hub](../services/control-plane/internal/websocket) · [Role and permission checks](../services/control-plane/internal/rbac)

Pre-auth rate limits, authentication-failure bans, admin lockouts, nginx limit zones and media-plane handshake counters key callers by IPv4 `/32` (unmapping IPv4-mapped IPv6 addresses), IPv6 `/64`, or a shared `unattributed` fallback for missing or malformed addresses. When Redis is unavailable or exceeds the two-second backend timeout, authentication and admin gates fail closed without reaching the handler: `AuthBanCheck` and `RecordAuthFailure` return HTTP `503` with a jittered `2–4`-second `Retry-After` header; `RateLimitByIPFailClosed` (used on `/api/v1/auth/*`, `/admin/api/v1/auth/*`, and `/admin/api/v1/enroll/*`) returns HTTP `503` with `Retry-After: 1`; gated `/admin/api/v1/*` limiters (`/credentials/*`, `/signin-notice/ack`, `/server/*`) and admin lockout checks return HTTP `500` without `Retry-After`; general non-authentication routes remain availability-first.

### Backup-code storage

Newly generated backup codes are stored with per-code 16-byte random salts using Argon2id (`v2$argon2id$v=19$m=19456,t=2,p=1$...`, 32-byte digest) via `internal/backuphash`. Legacy SHA-256 hashes (prefixed with `v1$` by migration `000207`, or bare SHA-256) remain readable for one-time verification until regenerated. Malformed hashes and out-of-policy Argon2id parameters fail closed before deriving. Derivations share a 4-slot process-wide semaphore (`backuphash.MaxConcurrentDerivations`, 5-second wait); saturation returns `503` with `Retry-After: 1` and `"verification_busy": true` and refunds any charged attempt window after transaction rollback. Every serving replica must read bare, `v1$`, and `v2$` before running migration `000207` and enabling the `v2` writer.

## Database schema

The diagram shows the records on a channel message's path. The application uses separate tables for direct messages and their conversation members. Each wrapped channel key belongs to one recipient and one key version.

```mermaid
erDiagram
    users ||--o{ server_members : joins
    servers ||--o{ server_members : has
    servers ||--o{ channels : contains
    channels ||--o{ messages : contains
    users ||--o{ messages : authors
    channels ||--o{ channel_keys : uses
    users ||--o{ channel_keys : receives
    dm_conversations ||--o{ dm_messages : contains
    dm_conversations ||--o{ dm_channel_keys : uses
```

Migrations 000229 and 000230 add per-database runtime roles: a login role with read and write access to application tables and no DDL, temporary tables, `TRUNCATE` or role changes. In the default migrations mode the control plane checks its own rights at start. A role that can run migrations applies them, as before; the runtime role only verifies that the schema is current and then serves. `control-plane migrations apply` runs pending migrations as the owner in a separate step.

The [SQL migrations](../services/control-plane/migrations) also define roles, channel overrides, attachment records, retention rules and indexes. The `link_preview_policies` table stores each account’s encrypted link preview policy separately from general preferences. Media records identify the storage backend for each object. Backups need both the database records and the referenced objects.

Migrations 273–275 and 291–295 stage the disabled account-erasure-history schema. Migrations 291–293 add detached attribution, independent item-audience limits, holds, and per-item progress. Migration 294 records payload-free local mutation receipts. Migration 295 fences media generations and persists leased reclaim obligations. `internal/erasurehistory`, `internal/erasurejournal`, `internal/erasurerecovery`, and `internal/erasuremedia` provide the corresponding staged logic. The capability remains unavailable until a separately approved deployment injects verification, mail, scheduler, storage-provider, and independent-witness adapters. The legacy backup and wrapper startup checks refuse scoped erasure state or a recovery marker. The standalone binary checks only the database state. An interrupted legacy restore can be retried with the same archive or another verified backup of the same release. [Account-erasure history runbook](runbooks/account-erasure-history.md) documents the staged boundary.

## Message delivery and key rotation

1. A sender encrypts the message on the device with the current channel key. The client sends the ciphertext and its key version together.
2. The WebSocket hub checks the sender's access, the message envelope and the key version.
3. The control plane stores the message in PostgreSQL and sends it to authorized subscribers.
4. A recipient unwraps its copy of the channel key and decrypts the message locally.

The same content boundary applies to direct messages. The server can record call or expiration events as structured metadata. Client-supplied message types cannot turn a user message into a trusted system event. [Message encryption decision](adr/0003-e2ee-always.md)

Clients use AES-256-GCM for messages and RSA-OAEP to wrap channel keys for recipients. When access changes, the key rotation service tracks which recipients need the next version. A client with key material supplies the wrapped keys. Removing access cannot erase a key or plaintext that a recipient already saved. [Key rotation](../services/control-plane/internal/keyrotation) · [Client cryptography](../packages/e2ee-client/src/renderer/utils/crypto)

### Attachments and profile images

The client encrypts a message attachment before upload. The control plane stores its object and records its placement. A recipient gets the ciphertext through the control plane and decrypts it locally.

The server can decode profile images such as avatars and banners. It processes them before storage. The same bucket can therefore contain both ciphertext and server-readable images. A replaced or cleared image is deleted from storage. Its record and the block on its storage key end once the deletion is proven, and a daily scan removes a server or group image that nothing shows any more. [Upload and delivery](../services/control-plane/internal/media)

Feedback screenshots are also server-readable. A pending one expires after 72 hours. On a self-hosted instance a submitted one stops being readable 45 days after its submission, or when its owner withdraws it. The [lifecycle worker](../services/control-plane/internal/feedbackscreenshots/service.go) then deletes the stored object, and after that its media record, so a failed deletion stays counted and is retried every hour. A marker without owner or image stays for another 45 days.

The installer records `SELFHOST_STORAGE_MODE` during fresh configuration. Bundled mode uses MinIO and a named volume. In `byo-s3` mode, the [storage overlay](../docker-compose.byo-s3.yml) selects the external S3-compatible provider for the instance. Changing an endpoint does not move existing objects. [Storage guide](https://github.com/Concord-Voice/Self-Hosted/wiki/Storage)

## Joining a voice channel

1. The client requests a voice join from the control plane for a channel or direct conversation.
2. The control plane checks the caller's access and returns the media connection details and ICE servers.
3. The client connects to the media plane over Socket.IO. The media plane checks identity and room admission.
4. The client negotiates WebRTC transports, publishes local tracks and subscribes to remote tracks.
5. mediasoup forwards encrypted frames between the participants. TURN can relay the packets when a direct path fails.

Frame encryption protects content across the media plane. DTLS-SRTP protects transport on each WebRTC connection. The media plane can use routing information and select video layers without decrypting the content. NATS carries participant and enforcement events separately from the media packets. [Room management](../services/media-plane/src/lib/roomManager.ts) · [Media layer design](adr/0022-simulcast-under-e2ee.md)

The control plane verifies lifecycle events and tier violations with a dedicated bus keyring before decoding the payload. It accepts timestamps up to 60 seconds old or 5 seconds ahead at receipt. Server joins require an exact pending admission. To recover a missing participant, the heartbeat transaction takes the shared server visibility lock before the participant locks. It checks membership and Connect permission after any pending permission change commits. A 90-second observed lease protects a row owned by another media boot.

PostgreSQL keeps one [room cleanup record](../services/control-plane/migrations/000276_add_voice_media_boot_binding.up.sql) per affected channel. It stores the media boot, control-plane replica, removal count and timestamp without participant identifiers. A committed leave or room cleanup records the removal. Other replicas can use it for two minutes to reconcile an empty room on the same media boot. The row remains until a later cleanup replaces it or the channel is deleted.

For a promoted DM or group call, Redis retains the [previous call’s admission evidence](../services/control-plane/internal/dm/voicelease.go) for up to 90 seconds after cleanup. Duplicate cleanup cannot extend the window. A terminal summary can use this evidence to complete that call’s history. The control plane checks the caller and every listed participant against current membership. It accepts a former member only if it committed that person’s join or heartbeat for this conversation and call. A delayed summary cannot change a replacement call’s lease, roster or status. The ordinary message freshness limits still apply.

When a voice transport drops unexpectedly, the media plane tears down the participant's mediasoup transports, producers and consumers immediately and notifies the control plane over NATS. The control plane keeps the participant's PostgreSQL row in a 60-second soft-disconnected grace window, preserving any temporary SBAC channel grant and deferring channel-key rotation until the slot expires, is dismissed via `POST /api/v1/voice/soft-presence/dismiss`, or is terminated by a moderator or a join elsewhere. Rejoining the same channel within the grace window reclaims the slot, while a 2-second reaper removes expired rows and emits terminal `left` events. Clients connecting to `/api/v1/ws?voice_roster_v2=1` receive an RBAC-filtered `voice_roster_snapshot` (visible server voice channels, authorized DM calls and any caller-owned `self_soft_disconnect`) followed by RBAC-filtered `server_voice_counts` and buffered live deltas. [Voice lifecycle](../services/control-plane/internal/voice/nats.go) · [Voice bootstrap](../services/control-plane/internal/websocket/voice_bootstrap.go)

### Voice moderation authority

The control plane checks the moderator’s rank and permissions in the transaction that commits the action. The base permission reaches members of equal or lower rank. Moderating a higher-ranked member also requires the action’s any-rank grant. A self-move requires ordinary destination access.

Move, Disconnect and Revoke Temporary Access check Move Members at channel scope. Session mute and deafen also use channel permissions. Persistent server mute and deafen require server authority and respect denials in the affected visible channels. The media plane enforces the result on the active room and its transports. Moderation, ownership-transfer, and persistent voice-moderation audit rows (server mute/unmute, server deafen/undeafen, and voice moves) commit atomically inside the mutating database transaction; a failed audit write rolls back the mutation. The application can add audit rows but cannot change or delete one directly; a database function removes them [45 days after the event](policies/data-retention.md#worked-decision-for-audit-records), and deleting a server deletes its moderation rows. [Voice moderation](../services/control-plane/internal/voice) · [Media enforcement](../services/media-plane/src/lib/enforcePermissions.ts)

## Operator configuration and secrets

The [installer](../infrastructure/deploy/install-selfhost.sh) writes a fresh project-root `.env` with mode `0600`. It refuses to replace an existing file. The wrapper reads that file as Compose configuration. Keep the file out of version control. The [configuration and secrets reference](https://github.com/Concord-Voice/Self-Hosted/wiki/Configuration-and-Secrets) covers individual settings, their sources and their consumers.

| Settings | Source | Purpose |
| --- | --- | --- |
| `DOMAIN`, `PUBLIC_IP`, `TURN_REALM` | Operator's DNS and network settings | Address the instance, advertise a reachable media address and identify the TURN realm. |
| `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `MINIO_ROOT_PASSWORD` | Installer-generated secrets | Authenticate service connections. The bundled object store uses the MinIO credential. |
| `JWT_SECRET`, `MFA_ENCRYPTION_KEY`, `TURN_SECRET` | Separate installer-generated secrets | Sign session tokens, protect MFA secrets at rest and issue short-lived TURN credentials, respectively. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` | Operator's mail provider | Deliver account verification and other service mail. |
| `STORAGE_ENDPOINT`, `STORAGE_BUCKET`, `STORAGE_ACCESS_KEY`, `STORAGE_SECRET_KEY` | Operator's object storage provider | Identify and access the external bucket in `byo-s3` mode. |
| `TRUSTED_PROXY_CIDRS`, `TRUSTED_PROXIES` | Installer placeholders, then measured gateway | Identify the proxy the control and media planes can trust. |

Optional phone MFA uses Twilio Verify and stays off until its provider, destination-protection, route and consent-disclosure configuration validates. [Phone MFA runbook](runbooks/phone-mfa.md) · [Authentication API](api/openapi.yaml)

## Administration, backup and recovery

The Admin Console uses separate administrator identities and WebAuthn. Its `/admin` paths accept browser requests only from the origins in `ADMIN_WEBAUTHN_RP_ORIGINS`. The user-facing `ALLOWED_ORIGINS` list does not apply to them. A link or a typed address can still open the console's two pages, `/admin/` and `/admin/enroll`. When the optional host agent is present, the control plane reaches it over a Unix socket. The agent runs fixed commands for status, health and service logs.

The standalone browser Account Recovery Portal lives at `client/admin/recovery/` and builds into `dist-recovery/`, which the control-plane image copies to `/home/appuser/recovery-ui`. When `ACCOUNT_RECOVERY_WINDOW=true`, `services/control-plane` serves it at `/recovery/` (redirecting `/recovery` with `308`) with a strict Content Security Policy, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Frame-Options: DENY`, and a restrictive `Permissions-Policy`. Any URL query string on `/recovery` or `/recovery/` is rejected with `400 Bad Request` so recovery credentials are never admitted via query parameters. Hashed assets under `/recovery/assets/*` are served with `Cache-Control: private, max-age=31536000, immutable`. When `ACCOUNT_RECOVERY_WINDOW=false`, the routes are not registered and return `404`. See the [account recovery guide](runbooks/account-recovery.md).

Authenticated admin requests re-validate `admin_users` status (`active`) and `session_generation` on every request. Running `reset-enrollment` returns the account to `pending_enrollment`, increments `credential_generation` and `session_generation`, deletes stored credentials, and purges outstanding enrollment challenges so prior sessions and enrollment handles stop working immediately. Rolling admin sessions update existing Redis keys only (`SET XX`), preventing an in-flight request from recreating a logged-out session. Creating an administrator requires a fresh, session-bound WebAuthn step-up (`create_admin`), is rate-limited per administrator and client IP bucket, writes an atomic audit record, emits a privileged-action security event, and alerts existing administrators via sign-in notices.

An agent-local WebAuthn approval and a configured alert destination guard write actions. Actions include start, stop, restart, backup, restore and update. The agent serializes writes. Its setup wizard runs separately from the installed console. [Host agent runbook](runbooks/selfhost-host-agent.md)

The wrapper reports status and health in human-readable or JSON format. Status identifies the containers. Health checks the services and the selected network configuration. Test an external message and call to check client access through your ingress. A local health check alone cannot prove that TURN works from another network. [Machine output](runbooks/selfhost-machine-output.md) · [Release acceptance checks](runbooks/selfhost-public-acceptance.md)

The control and media planes write security events to separate host directories. Host permissions restrict the writers. Host log rotation limits file size and count. The wrapper checks that the log root exists before starting the stack. Operators must verify the files and their permissions.

Phone MFA uses two additional files in the control-plane directory. The
[host logging controls](../infrastructure/deploy/selfhost-security-event-logging.sh)
pre-create single-link files at `0620 root:10001` in a `2710 root:10001`
directory. The service can append without directory listing or read access.
Each file has independent daily rotation even when idle, a 19 MiB rotation
threshold, five root-only archives and a six-day archive age setting.
The writer rejects any append that would exceed 20 MiB. Phone support adds no
startup dependency when disabled.

A revoked session loses its machine ID and full address after an hour and everything its owner sees after 30 days. Its token hash and lineage stay for 90 days to detect reuse ([cleanup](../services/control-plane/internal/sessions/retention.go)).

A rename keeps only the time of the change. The same hourly cleanup removes ended address reservations, backup addresses that nobody confirmed and age declarations that a provider has replaced ([cleanup](../services/control-plane/internal/users/retention.go)). It deletes recovery requests, their encrypted shares and operator recovery tokens after their deadline ([cleanup](../services/control-plane/internal/auth/retention.go)). It deletes [ended invites, friend codes, ownership transfers and vanity reservations](../services/control-plane/internal/invites/retention.go) and [passed member timeouts](../services/control-plane/internal/members/kept_timeout_sweep.go). It deletes [answered requests to the account authority](../services/control-plane/internal/authorityclient/startup/retention.go) after 30 days and [key requests of departed members](../services/control-plane/internal/channels/pending_keys_retention.go). It ends the offline marker of a user who disconnected over an hour ago ([cleanup](../services/control-plane/internal/presence/retention.go)). It also deletes raw operations metrics after 24 hours and hourly ones after eight days, with metrics on or off ([cleanup](../services/control-plane/internal/opsmetrics/retention.go)). No read replica or rebuilt view exists that could return a deleted record ([replicas](policies/data-retention.md#worked-decision-for-operations-metrics)).

See [Data retention and minimal logging](policies/data-retention.md) for the retention policy, current cleanup behavior and gaps operators need to verify.

A backup holds the database dump, root `.env`, manifest and bundled MinIO data. The archive contains the installation secrets. It is encrypted to an RSA-4096 key whose private half stays off the server, and an hourly timer deletes it before it is 30 days old ([limits](runbooks/selfhost-backup-restore.md#when-backups-are-deleted)). Keep a copy off the host. With external object storage, protect the bucket separately.

Restore checks the release, storage mode, checksums and configuration before it stops the stack. It rotates `JWT_SECRET` and revokes restored sessions. Users must sign in again. [Backup and restore](runbooks/selfhost-backup-restore.md)

An archive update needs a verified prior and target release pair. The archive procedure and the signed Git tag update have different prerequisites. Read the [archive update guide](runbooks/selfhost-archive-update.md) for the checks on each asset set.

## Privacy and trust

### Routine control-plane output

The control plane registers the request logger before metrics and Gin recovery.
Cache handling, request ID, security observation, headers, origin checks and CORS
keep their existing relative order. Metrics observe the recovered status before
the logger emits the completion record.

The request-completion record contains the UTC completion minute, fixed
`INFO` level and `HTTP Request` label, registered route template or
`<unmatched>`, status class and coarse latency bucket. It supports route-level
failure and latency investigation. It includes no request IDs, client or
account identifiers, addresses, methods, exact statuses, exact durations,
headers, parameters or error text.
The [source contract](superpowers/specs/2026-12-26-865-minimize-control-plane-logs-design.md#output-contract)
also caps HTTP-server diagnostics at one fixed warning per process per minute.
The diagnostic carries no server error text.

Security events stay in their restricted channel. Separate operational
warnings can identify a failure class without identifying a user. A refresh
within the 30-second grace window with no recorded comparison signal returns
401 and emits only the fixed `failure_class=no_known_signal` diagnostic in
the ordinary logger envelope. This adds no request-completion field and
does not raise a replay alert. A mismatch or replay outside the window
still produces the restricted replay event.

The restricted correlation reference links events within one request.
Operators cannot use it to reconstruct a client's activity across requests.
Before rollout, verify that required alerts and ban controls still work
without the removed fields. Block rollout if a required consumer loses
coverage or changes an allow, deny or expiry decision.

Login limits, lockouts and origin or admin refusals use their purpose-specific state.
Origin troubleshooting uses `ADMIN_WEBAUTHN_RP_ORIGINS` for admin routes.
`ALLOWED_ORIGINS` configures CORS for user-facing routes. The separate
`WebClientOrigins` policy gate limits a configured web-client origin to its
allowed route groups before CORS runs. The routine record carries no origin hint. Email-provider migration is separate work under [#617](https://github.com/Concord-Voice/Self-Hosted/issues/617).
Phone-MFA activation follows its own approved rollout. SMTP remains independent
of the phone provider. Email sign-in development uses a local SMTP test mailbox.
An unavailable delivery path fails closed. The isolated code fixture is limited
to the explicit `test` environment.

Self-Hosted refuses Apple SSO before it invokes the broker. When Hosted enables
Apple SSO, each successful mint produces one `sso audit` record with
`event=apple_client_secret_minted` (#972). A failed guard rollback produces a
separate fixed warning. Both use a coarse UTC minute and exclude state digests,
IP digests and raw errors. Before rollout, verify that consumers of the old
fields have equivalent evidence.

Phone diagnostics on ordinary output carry fixed failure classes only.
A terminal cleanup failure after the local sender stops records the original
UTC time, `phone_dispatch_permit_finish`, one-use `dispatch_id` and original
permit `revision` in `phone-dispatch.jsonl`. A definitive provider refusal
records its original UTC time, `phone_provider_rejected`, closed `route` and
`reason`, and matching `provider_code` in `phone-refusal.jsonl`. The refusal
cannot establish sender termination. Any evidence failure reports only
`phone_dispatch_evidence_unavailable`. Follow the [phone recovery procedure](runbooks/phone-mfa.md#restricted-dispatch-evidence).
Operators must verify access and purge every copy within seven days of the
original event or the shorter applicable limit. File rotation alone cannot
enforce a per-record deadline.

Source and deployment verification are separate evidence. Send synthetic
success, refusal and failure traffic. Inspect every enabled application,
container, journal, collector, alert and export sink. A failed or identifying
sink needs containment or repair. A binary rollback can restore older fields.
Restrict forwarding and access, record the exposure window and verify again.
Actual sink access and expiry remain operator-verified. The
[retention policy](policies/data-retention.md#audit-and-logs) sets the 45-day
maximum target and requires separate disposal evidence.

A stored backup contains encrypted messages, encrypted attachments and wrapped private keys. The server still sees membership, network addresses, event times and voice participation. A server administrator can read profile images and other server-readable data. Protect the database, object store, logs and backups accordingly.

Users also trust the running server during password sign-in and recipient key lookup. The current password flow uses the account password to derive the key that unwraps the private identity key. A modified server changes the security assumptions of this design. The optional [account authority overlay](../docker-compose.authority.yml) has a separate process and database. Its presence alone does not activate client verification. The control plane starts its client for the authority only when `ACCOUNT_AUTHORITY_URLS` is set, and refuses to start when that client's configuration is invalid. It also refuses its first start with the server identity when accounts are bound to an authority and `ACCOUNT_AUTHORITY_URLS` is not set. With the client on, `POST /api/v1/authority/relay` takes an owner's cancel of a pending root key change without a session and without the database, so a thief who ends the owner's sessions cannot stop it. No key change can be pending yet, so it forwards nothing today. [Threat model](threat-model.md) · [Credential separation proposal](adr/0051-nonmedia-e2ee-context-and-credential-domains.md)

For a walkthrough from the operator's perspective, see [How it works](https://github.com/Concord-Voice/Self-Hosted/wiki/How-It-Works). For routes and response fields, see the [HTTP API reference](api/README.md).

## Airspace public directory

Airspace (`GET /api/v1/directory/servers`, `GET/PUT/DELETE /api/v1/servers/:id/directory`) is a strictly non-curated, opt-in public server directory. Listings are sorted deterministically (`newest`, `name_asc`, `members_desc`) with keyset cursor pagination and zero editorial, recommended, or boost-weighted ranking. Search uses PostgreSQL 16 built-in `to_tsvector('simple', ...)` over NFKD-folded server name, description, allowlisted topic tags, and keywords (`internal/directory/validate.go`), requiring no external database extensions.

Opting a server in mints a permanent, system-owned directory invite (`server_invites.created_by = NULL`, `is_directory_invite = TRUE`) that survives account deletion of the listing administrator and is immediately revoked upon unlisting or administrative delisting (`POST /api/v1/admin/directory/servers/:id/delist`). When one-third or more top-level channels are marked NSFW, `channels.Handler` updates `server_directory_listings.auto_nsfw` in the same transaction (`effective_nsfw = is_nsfw OR auto_nsfw`). Both directory search and directory-invite preview/join enforce `age.CanAccessNSFW` fail-closed, and server tag display/filtering (`server_tag`, `has_tag`) is evaluated against live Mach 2+ entitlements rather than indexed into full-text search so tier downgrades suppress tags immediately.

## Channel Visibility and WebSocket Fan-Out

Channel visibility and content-read rules live in one leaf package, `services/control-plane/internal/rbac/channelperm`, shared across `rbac`, `websocket`, `keyrotation`, `users`, `messages`, `media`, and `channels`. Unknown channel types fail closed for owners and administrators as well.

- **Single-channel events (`channel_created`, `channel_updated`, `key_revocation`)** use `Hub.BroadcastChannelEventToViewers` on the `(serverID, channelID)` lane, resolving current server subscribers who hold VIEW at delivery time. `key_revocation` exempts `removed_user_id` only while that user remains a current server subscriber.
- **Delete events (`channel_deleted`)** use `Hub.BroadcastChannelEventToSnapshot` on the same `(serverID, channelID)` lane with viewer IDs captured inside the deleting transaction (`channelperm.AllViewers`), keeping update → delete ordering intact. Security-driven deletes (`keyrotation` and account erasure) capture the snapshot inside `SAVEPOINT channel_viewer_snapshot` so a snapshot error never blocks the delete; user channel deletion fails on a snapshot error.
- **List events (`channels_reordered`)** use `Hub.BroadcastChannelListToViewers` on the `(serverID, uuid.Nil)` lane, projecting entries per recipient in order and omitting recipients whose projected list is empty.
- **Typing gates:** channel `typing` re-verifies sender membership, active timeout, VIEW, and SEND (uncached) off the `Run` goroutine and resolves recipients with one fresh `VIEW + ReadMessageHistory` query; denials are non-definitive so VIEW-only subscribers remain subscribed for live messages. `dm_typing` re-verifies current participation and DM block/reconciliation state via `dmblock.CanSendNow` in a bounded 8-slot pool off `Run`.
- **Mid-session VIEW grant note:** no push event currently announces a mid-session VIEW grant; a member who gains VIEW sees the channel on the next channel fetch.

## RBAC Role Conferral, Generation Fencing, and Voice Capture

- **Role conferral at server, channel, and category scope:** Assigning a role checks that the actor holds every bit granted by the role itself, its channel-override ALLOW masks, and its category-override ALLOW masks (at server scope). Unassigning or deleting a role checks that the actor holds every lifted channel-override and category-override DENY bit (for non-owners). Enabling channel permission sync or moving/reordering a channel into a synced category checks that the actor holds every copied category ALLOW bit. Unassigning a role also enforces dangerous-action MFA parity for unenrolled owners on enforcing servers when removing a role changes effective authority.
- **Permission-cache generation fencing:** Cached effective permissions are tagged with per-user (`permgen:u:`) and per-server (`permgen:s:`) generations. Step-up MFA graces use separate MFA-only generations (`permgen:mu:`, `permgen:ms:`) so ordinary role or override changes do not needlessly invalidate step-up graces. Every permission-input writer (RBAC role/override mutations, invites join, kick/ban, ownership transfer, server create/delete, voice temp grants) calls `Resolver.PublishPermissionInputChange`, which runs on a detached `context.WithoutCancel` context with timeout, retries once, and falls back to unlinking the generation key(s). If Redis fails completely during a bump, the instance engages a bounded in-process local cache bypass (4,096 scopes, `TTL + 30s`, escalating to global bypass on overflow) and logs `failure_class=permission_generation_bump_failed`. `TestPermissionInputWriters_Registry` statically enforces that every DML statement on permission-input tables is registered with a bump publisher or an explicit exemption.
- **Shared advisory lock for server-scoped writes:** `rbac.WithServerAuthorizedWriteTx` acquires `LockServerVisibilityCaptureShared`, validates `credepoch.GuardFamilyTx`, and re-checks the required server permission inside the committing transaction (`CreateInvite`). Multiple shared callers do not block each other, while exclusive-lock revokers serialize cleanly with them. `UnbanMember` re-checks `PermBan` inside its existing exclusive `runModerationTx` transaction. Note: the shared advisory lock does **not** serialize against the MFA enforcement toggle, which locks `servers FOR NO KEY UPDATE` and is ordered by read-after-commit only.
- **Chunked voice presence capture:** Active voice-presence capture partitions occupied voice channels into chunks of 64 (up to 8 chunks / 512 occupied voice channels) and executes one batched SQL visibility query per chunk (`channelperm.FilterUsersByChannels`). Channel authority locking permits up to 500 channels (`rbac.MaxChannelAuthorityChannels`).
