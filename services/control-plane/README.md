# Control Plane Service

## Aggregate operations metrics

When `OPS_METRICS_ENABLED=true`, the control plane verifies signed host/media
snapshots from fixed NATS subjects and stores only closed-catalog numeric values.
Raw samples retain 24 hours and hourly rollups retain eight days. Collection and
rollup failures do not take down normal API traffic. Host and Docker reads belong
to the separate `cmd/ops-agent` binary. The control plane must never mount the
Docker socket.

The trusted collector also reduces account state to fixed counts for registered
and pending users, active sessions, distinct connected users, and active-user
windows. It retains only `users.ops_last_active_at`, and only after a user reaches 60
cumulative connected seconds within a UTC day. User IDs and interval history
never enter the metrics tables or Admin responses. Collection clears
markers strictly older than the widest 30-day window. A process-lifetime counter
counts successful uploads.

When the admin console and metrics collection are both enabled, four read-only
admin GET routes expose health, current values, hourly series, and counters. They
remain behind Cloudflare Access and the separate admin session. They use a
dedicated two-connection, database-scoped PostgreSQL login with `SELECT` only on
the metrics tables. They never fall back to the normal application pool.

The control plane generates and rotates the temporary credential in memory, and
only after router setup. Startup and shutdown commit `NOLOGIN PASSWORD NULL`
before draining every cluster-wide reader session. Unowned role collisions, memberships, and effective
privilege drift fail closed. With collection disabled, startup accepts an absent
or already-`NOLOGIN` reader role without privileged role SQL. A login-enabled
role must revoke successfully. The mounted metrics routes return a fixed 503
while collection is off, or while Redis cannot evaluate their route-local rate
limit. All admin responses carry `private, no-store`. See ADR-0030.

The control plane handles authentication, authorization, server/channel management, billing, and user presence for Concord Voice.

## Tech Stack

- **Go** 1.27.5 (the supported toolchain, recorded in `go.mod`)
- **Gin** - HTTP web framework
- **PostgreSQL** 16
- **Redis** 7 - Caching, rate limiting, ephemeral state
- **NATS** 2.x - Inter-service messaging
- **JWT** - Authentication tokens (15min access + 30d refresh)
- **WebSocket** - Real-time signaling (ticket-based auth)

## Architecture

The control plane is responsible for:
- User authentication (Argon2id, JWT, session management)
- E2EE key management (RSA-OAEP 4096-bit, AES-256-GCM channel keys)
- Server and channel CRUD operations
- Channel groups and ordering
- Membership and permissions management
- WebSocket hub (real-time messaging, presence, typing indicators)
- DM system (conversations, friend codes, privacy controls)
- Voice coordination via NATS (room signaling with media-plane)
- Server invites with configurable expiration
- Message read states and unread tracking

## Project Structure

```
control-plane/
├── cmd/
│   ├── server/             # Control-plane entry point (main.go)
│   ├── account-authority/  # Account-key authority: serve, migrate, keygen
│   ├── migrate/            # Migration CLI (also reaches a dirty database)
│   ├── issue-codes/        # Redemption-code issuer (operator CLI)
│   ├── mfa-rekey/          # Re-encrypts TOTP seeds, phone factors and phone consent records to the active key version
│   ├── migrate-media/      # One-time move of image assets to object storage
│   └── ops-agent/          # Aggregate host and container metrics
├── internal/               # see the groups below
├── pkg/
│   ├── config/           # Configuration management
│   └── logger/           # Structured logging
├── migrations/           # SQL migration pairs
├── tests/                # Integration test docs
├── Dockerfile
├── go.mod
└── go.sum
```

### `internal/` packages

Run `ls internal/` for the current package set. The packages group as follows.

- **HTTP surface** — `api` (router setup), `middleware` (auth, rate limiting, CORS), `models` (data models), `database` (connections and migrations), `clientconfig`, `servercapabilities` (pre-auth capability descriptor)
- **Identity and access** — `auth` (Argon2id, JWT, sessions), `mfa` (TOTP, WebAuthn), `oauth` (SSO providers), `sessions` (device tracking), `stepup` (password/MFA step-up), `rbac`, `requestid` (canonical request UUIDs before authorization), `credepoch` (per-user credential-epoch fence), `devicerecovery` (trusted-device recovery), `mfaenforce` (server MFA-enforcement gate), `permgen` (permission-cache generations), `age` (identity-blind age verification), `attestation` (client attestation)
- **Servers and membership** — `servers`, `servertag` (server-tag validation and tier filtering), `members`, `channels`, `invites`, `vanityinvite` (custom vanity invite slug validation, profanity/anti-squatting filtering), `ownership`, `friends`
- **Messaging** — `messages` (CRUD with E2EE enforcement), `dm`, `dmblock` (durable blocked-pair reconciliation), `dmvisibility` (DM hidden ranges), `expiration` (message expiry), `websocket` (hub: messaging, presence, DMs), `purge` (message-purge engine), `keyrotation` (channel session key rotation), `klipy` (GIF integration)
- **Presence** — `presence` (audience authority), `activepresence`, `graphpresence`, `presencecapture`, `presencehistory` (Activity History), `presencehook`, `voicepresence`
- **Media and storage** — `media` (file handling), `storage` (object storage abstraction), `voice` (NATS coordination with the media-plane), `voicecommand` (voice-enforcement wire contract), `roomplacement` (media room ownership fence)
- **Accounts and commerce** — `users`, `privacy` (GDPR erasure), `notifications` (mute preferences), `subscriptions`, `entitlements`, `redemption` (redemption codes), `feedback`, `feedbackscreenshots` (feedback screenshot lifecycle), `reportcontract` (content-reporting `report/v1` and `msg-digest/v1` contract and self-hosted disabled handler)
- **Operations** — `admin` (Admin/Operations console identity), `opsmetrics` (aggregate metric boundary), `updates` (client update management), `email`, `cfkv` (Cloudflare Workers KV client for SSO), `ingressbudget` (unauthenticated ingress admission control), `health` (readiness), `securityevent` (security-event stream), `migrationrunner` (boot-time migrations), `testhelpers`
- **Account-key authority** — `authority` (the authority's `server`, `store`, `tlspin`, `policy` and `signer`, and its test fixtures), `authoritycontract` (the frozen protocol v1 codec), `authorityclient` (the control plane's client for the authority: its configuration, the poll that follows the authority's signer and trust file and decides when signing is open, `send` transport (the outbox's requests, the relay's cancels, and the reads of the authority's signer, of an account's head and history, and of the list of pending heads), `outbox`, `sign`, `enroll` (the key enrollment route's backend and its challenge, the receipt that verifies the authority's answer before it marks a key binding active, the sweep that verifies an inconclusive receipt again, and the sweep that clears a receipt that a delegation renewal overtook), `monitor` (the accounts whose head is pending or disputed, in memory, each head verified; `startup` runs a pass after each poll, and the relay asks for one live read at a time for an account), and `startup`, which `cmd/server` runs when `ACCOUNT_AUTHORITY_URLS` is set), `authorityrelay` (the open route that forwards an owner's cancel of a pending root key change; it reaches no database), `keystatus` (a standard-library-only leaf: the key binding status vocabulary, the registration marker, and the refuse and supersede checks the key writers call)

## Development

### Prerequisites

- Go 1.27.5 (the supported toolchain, recorded in `go.mod`)
- PostgreSQL 16
- Redis 7+
- NATS 2.x

### Setup

1. **Install dependencies**
   ```bash
   go mod download
   ```

2. **Set up environment variables**
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

3. **Start infrastructure and both services** from the project root
   ```bash
   cd ../..
   ./scripts/concord-dev.sh up --skip-client
   ```

The wrapper provisions the local NATS identities and starts the control plane on port 8080.
For a standalone process, follow the [development guide](../../docs/development.md)
to export the control-plane NKey, TLS paths and bus keyring before running
`go run ./cmd/server` from this directory.

### Environment Variables

```bash
ENVIRONMENT=development
PORT=8080
DATABASE_URL=postgres://concord:concord_dev_password@localhost:5432/concord?sslmode=disable
REDIS_URL=redis://:concord_dev_redis@localhost:6379
JWT_SECRET=your-secret-key
# Use the wrapper or the control-plane exports from the development guide.
NATS_URL=tls://127.0.0.1:4222
MEDIA_PLANE_URL=http://localhost:3000

# TRUSTED_PROXY_CIDRS — Comma-separated IPv4/IPv6 proxy peers whose
# X-Forwarded-For and X-Real-IP headers c.ClientIP() honors. Production requires
# exact /32 or /128 routes and fails startup for an unset, broad, malformed, or
# empty value. The self-host `up` lifecycle measures the selected Docker bridge
# gateway and writes the exact peer to root .env. Only development and test
# fall back to 172.16.0.0/12 when unset; other environments trust no peer.
# IPv4-mapped IPv6 entries are rejected; use canonical IPv4 or IPv6.
TRUSTED_PROXY_CIDRS=172.19.0.0/16

# STORAGE_DISK_PATH — Optional. A directory, visible to the control plane, on the
# disk MinIO writes to. The disk check for files written to MinIO reads it. Empty
# (default) means the root disk. Only the hosted service refuses writes on disk
# usage. The self-host bundle does not pass this setting through.
STORAGE_DISK_PATH=
```

### Remote SPA discovery

`GET /client/config` is public and returns a coherent `spaUrl` / `spaIpcContract`
pair from one configuration snapshot. Only the exact query value
`?channel=prerelease` selects Pre-Release. A missing or unrecognized value selects
Stable. An unavailable Pre-Release stream omits both SPA fields (decoded as an
empty URL and zero contract); it does not fall back to Stable. Responses use
`Cache-Control: no-store`.

| Stream | URL | Required IPC contract | Optional audit version |
| --- | --- | --- | --- |
| Stable | `SPA_URL` | `SPA_IPC_CONTRACT` | `SPA_VERSION` |
| Pre-Release | `SPA_PRERELEASE_URL` | `SPA_PRERELEASE_IPC_CONTRACT` | `SPA_PRERELEASE_VERSION` |

An enabled stream requires an HTTP(S) URL with a hostname and no embedded
credentials, plus a positive integer IPC contract. Versions are optional and
limited to 128 ASCII letters, digits, dots, underscores, plus signs or hyphens.
Existing Stable configurations without a version remain valid. A disabled stream
has an empty URL and version, with an empty or zero contract. An absent stream is
also disabled. Both streams default to disabled in the repository's `spa.env`.

Base `docker-compose.yml` reads `spa.env` as environment variables when creating
the container; editing that file alone does not update a running container.
`docker-compose.production.yml` resets `env_file` to an empty list, preserving the
bundled default. Production remote SPA opt-in requires an operator Compose
override supplying the stream environment variables or `env_file`, plus a
directory mount and `SPA_CONFIG_FILE` setting if live reload is desired. To enable live
reload, set `SPA_CONFIG_FILE` to a file path accessible to the control plane. When
using a container, mount the containing directory so atomic file replacements
remain visible. Write a complete replacement file in the same directory, then
atomically rename it over the watched file. Do not truncate or partially rewrite
the live file. Each valid replacement updates both streams together: omitting
Pre-Release disables it, even if the previous snapshot enabled it. Read failures,
malformed assignments, duplicate keys, and invalid stream tuples retain the
previous live snapshot in its entirety.

Discovery supplies configuration metadata only. Neither the channel query nor
the optional audit version grants entitlement, authenticates a publisher, or
authorizes execution of remote code. Audit versions are not returned by this
endpoint; clients must still enforce their compatibility and trust checks.

### Available Endpoints

#### Health Check
```
GET /health
```

#### Authentication (Phase 1A) ✅ IMPLEMENTED
```
POST /api/v1/auth/register
  - Registers new user with Argon2id password hashing
  - Validates username (profanity filtering, leetspeak detection)
  - Stores E2EE public key
  - Returns JWT access token + refresh token (HttpOnly cookie)

POST /api/v1/auth/login
  - Authenticates user
  - Returns JWT access token + refresh token
  - Returns E2EE keys (wrapped_private_key, key_derivation_salt)

POST /api/v1/auth/refresh
  - Refreshes access token using refresh token cookie

POST /api/v1/auth/logout
  - Revokes refresh token

GET /api/v1/auth/sessions (authenticated)
  - Lists user's active sessions

DELETE /api/v1/auth/sessions/:id (authenticated)
  - Revokes a specific session
```

#### Users (Phase 1A) ✅ IMPLEMENTED
```
GET /api/v1/users/me (authenticated)
  - Returns current user info
```

#### Servers (Phase 1B) ✅ IMPLEMENTED
```
GET    /api/v1/servers
POST   /api/v1/servers
GET    /api/v1/servers/:id
PATCH  /api/v1/servers/:id
DELETE /api/v1/servers/:id
```

#### Channels (Phase 1B) ✅ IMPLEMENTED
```
POST   /api/v1/servers/:server_id/channels
GET    /api/v1/servers/:server_id/channels
GET    /api/v1/channels/:id
PATCH  /api/v1/channels/:id
DELETE /api/v1/channels/:id
```

#### Messages, Members, Invites (Phase 1B) ✅ IMPLEMENTED
```
GET/POST /api/v1/channels/:id/messages
PATCH/DELETE /api/v1/messages/:id
POST /api/v1/servers/:id/invites
POST /api/v1/invites/:code/accept
GET/POST/PATCH/DELETE /api/v1/servers/:id/members
```

#### WebSocket (Phase 1B) ✅ IMPLEMENTED
```
POST /api/v1/auth/ws-ticket  → obtain single-use ticket (30s TTL)
GET  /api/v1/ws?ticket=...   → ticket-based auth (no JWT in URL)
Events: message, typing, presence, dm_message, voice signaling
```

#### DMs, Friends, Privacy (Phase 1C) ✅ IMPLEMENTED
```
GET/POST /api/v1/dm/conversations
POST /api/v1/dm/conversations/:id/messages
GET/POST/DELETE /api/v1/friends/codes
GET/PATCH /api/v1/users/me/privacy
POST /api/v1/dm/conversations/:id/voice/join|leave|signal
```

#### Voice & E2EE (Phase 1C) ✅ IMPLEMENTED
```
POST /api/v1/voice/join|leave|signal
GET/POST /api/v1/channels/:id/keys
POST /api/v1/channels/:id/keys/rotate
```

**OpenAPI-covered operations:** The two specs under `docs/api/` cover the public operations plus the admin
metrics operations. This is an explicit supported-contract inventory, not a count of every control-plane
route registration.

> **Current metrics:** See the "Key Counts" section of [[internal]](../..[internal]).

### Testing

```bash
# Run tests
go test -p 1 ./...

# Run tests with coverage
go test -p 1 -cover ./...

# Run tests with race detector
go test -race -p 1 ./...
```

### Building

```bash
# Build binary
go build -o bin/control-plane cmd/server/main.go

# Or use Make
make build

# Build the production Docker image from the repository root (recommended)
cd ../..
docker compose build control-plane

# Or, from services/control-plane, provide the required named frontend context
docker buildx build --build-context admin_ui=../../client/admin -t concord-control-plane .
```

The control-plane image builds the Admin Portal from the named `admin_ui`
context and copies its generated assets into the final image. Do not use a bare
`docker build .`: it cannot supply that required context.

## Database Migrations

This service uses [golang-migrate](https://github.com/golang-migrate/migrate) for versioned database migrations with rollback support.

### Quick Start

```bash
# Apply all pending migrations
make migrate-up

# Rollback last migration, only when its down guard permits
make migrate-down

# Check current version
make migrate-version

# Create new migration
make migrate-create NAME=add_user_status
```

Migration 000208 deliberately refuses rollback after any message or permanent
message-ID reservation exists. Do not use `make migrate-down` to remove that
security bound from a used installation. Keep the migration and use a compatible
server binary; see the [message-ID reservation operator procedure](../../docs/design/message-id-reservation-baseline.md#prospective-issuance-quota-migration-000208).
Migration 000215 installs dormant isolated capacity pools. Its down refuses
after activation or staged configuration; see the [pool activation procedure](../../docs/design/message-id-reservation-baseline.md#isolated-issuance-pools-migration-000215).

### How Migrations Work

- Migrations run automatically when the server starts
- Startup aborts on any dirty migration because its direction and application state are ambiguous; inspect and recover explicitly with `cmd/migrate force` before restarting
- Each migration has an UP (apply) and DOWN (rollback) SQL file
- Migrations use sequential version numbers (000001, 000002, etc.)
- The `schema_migrations` table holds migration state

### Creating New Migrations

1. Use the Make command to generate migration files:
   ```bash
   make migrate-create NAME=add_user_profile_fields
   ```

2. Edit the generated files in `migrations/`:
   - `000004_add_user_profile_fields.up.sql` - Forward migration
   - `000004_add_user_profile_fields.down.sql` - Rollback migration

3. Apply the migration:
   ```bash
   make migrate-up
   ```

### Migration Best Practices

- Always create both UP and DOWN migrations
- Test unused rollbacks and any guard that refuses an unsafe rollback
- One logical change per migration
- Never modify committed migrations (create new ones instead)
- Migrations run in transactions automatically

For detailed migration documentation, see [migrations/README.md](migrations/README.md).

## Database Schema

### Users (Phase 1A) ✅
- id (UUID, PK)
- email (unique)
- username (unique, lowercase)
- password_hash (Argon2id)
- age_confirmed (boolean)
- created_at
- updated_at

### Public Keys (Phase 1A) ✅
- id (UUID, PK)
- user_id (FK → users)
- public_key (BYTEA, base64-encoded SPKI format)
- key_version (integer, default 1)
- created_at
- updated_at
- UNIQUE(user_id, key_version)

### Refresh Tokens (Phase 1A) ✅
- id (UUID, PK)
- user_id (FK → users)
- token_hash (SHA256)
- user_agent (text)
- ip_address (text)
- created_at
- expires_at

### Servers (Phase 1B) ✅
- id, name, owner_id, icon_url, header_image_url, created_at, updated_at

### Channels (Phase 1B) ✅
- id, server_id, name, type (text/voice/announcement), position, topic, slowmode_seconds, group_id, voice_settings (JSONB)

### Server Members (Phase 1B) ✅
- server_id, user_id, role (owner/admin/member), joined_at, nickname

### Messages (Phase 1B) ✅
- id, channel_id, user_id, content, encrypted_key, key_epoch, edited_at, created_at

### Channel Groups (Phase 1C) ✅
- id, server_id, name, position, is_collapsed

### DM System (Phase 1C) ✅
- dm_conversations, dm_participants, dm_messages, dm_read_states, dm_channel_keys, dm_key_recipients, dm_voice_participants, dm_voice_signals

### Additional Tables ✅
- user_keys, server_invites, channel_keys, channel_key_recipients, channel_read_states, voice_participants, user_preferences, friend_codes, privacy_settings

See `migrations/` for the full schema. Use `make migrate-version` to inspect the current local schema version.

## Current Status

### Phase 1A: Authentication & E2EE ✅ COMPLETE
- [x] User registration with Argon2id password hashing
- [x] Login with JWT access tokens (15 min) + refresh tokens (30 day)
- [x] Username validation with profanity filtering and leetspeak detection
- [x] E2EE key management (RSA-OAEP 4096-bit)
- [x] Session management (list/revoke, device tracking, machine-ID dedup)
- [x] Rate limiting (Redis-based, per-IP and per-user; the IP is an IPv4 address or a native IPv6 /64)
- [x] Password strength validation
- [x] Ticket-based WebSocket authentication (30s single-use)

### Phase 1B: Channels & Text Chat ✅ COMPLETE
- [x] Server CRUD with icon and header image uploads
- [x] Channel CRUD with encryption, topics, slowmode
- [x] WebSocket real-time messaging with E2EE enforcement
- [x] User presence tracking (online/offline/typing)
- [x] Message history, pagination, edit, delete
- [x] Basic permissions (owner, admin, member)
- [x] Server invites with configurable expiration
- [x] Channel read states and unread tracking
- [x] Channel-level E2EE key management and rotation

### Phase 1C: Voice & Media ✅ COMPLETE
- [x] Voice coordination via NATS (join/leave/signal)
- [x] Channel groups with drag-and-drop ordering
- [x] DM system (8 tables, conversations, messages, voice calls)
- [x] Friend codes and privacy controls
- [x] DM E2EE enforcement

### Phase 2+: Advanced Features

- [x] RBAC/SBAC permissions (#82) ✅ DONE
- [x] Token theft detection + MFA (#89) ✅ DONE
- [x] Klipy GIF integration + privacy settings (#168–#172) ✅ DONE
- [x] Server mute/deafen (#84 partial) ✅ DONE (migration 000054)
- [x] File uploads / attachments (chunked upload sessions, MinIO storage, entitlement-gated size caps) ✅ DONE
- [x] Message search (client-side E2EE-native index + `/messages/bulk` backfill) ✅ DONE
- [ ] Billing integration (Stripe)
