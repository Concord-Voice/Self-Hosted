# Development Guide

This guide helps you run Concord Voice locally for development.

**IMPORTANT:** Before you start developing, install git hooks to prevent committing secrets:

```bash
cd /path/to/Concord
./scripts/install-git-hooks.sh
```

On macOS, the hooks refuse to run under bash 5.1.0–5.3.15 (usually an out-of-date Homebrew bash), which can hang forever on a large heredoc. Run `brew upgrade bash` if the installer or a commit reports this.

See [SETUP_GITHUB.md](./SETUP_GITHUB.md) for full GitHub collaboration workflow.

## Prerequisites

### Required

- **Node.js** and npm 10+ for the Node workspaces. `client/desktop` and
  `client/admin` need **Node.js >= 24.15.0**, and `services/media-plane` needs
  **>= 24.11.0**. Node 26 is included. Each workspace's `package.json` `engines`
  field is authoritative. Go-only work does not require Node.js
- **Go** 1.27.5 (the supported toolchain, recorded in `services/control-plane/go.mod`)
  Select this exact release with `GOTOOLCHAIN=go1.27.5` if a newer Go is installed;
  CI and all four Docker builders use the same version. pre-commit builds the
  golangci-lint hook with your system Go, so a system Go older than 1.27 makes that
  hook fail; upgrade Go, then run `pre-commit clean` so the hook rebuilds
- **Docker** and **Docker Compose**
- **Git**
- **Python 3** (for `pre-commit` hooks framework and mediasoup build)
- **lsof** (preinstalled on macOS, or `sudo apt-get install lsof` on Debian/Ubuntu)

### Optional

- **PostgreSQL** 16+ (if not using Docker)
- **Redis** 7+ (if not using Docker)

## Quick Start

### 1. Clone the Repository

```bash
git clone <repository-url>
cd concord
```

### 2. Start the development stack

From the repository root run the development wrapper. It starts the dependencies and the native control and media processes.

```bash
./scripts/concord-dev.sh up --skip-client
./scripts/concord-dev.sh status
```

The wrapper generates a private CA, a server certificate, three client identities and a bus keyring under the ignored `.dev/nats/` directory. Repeating the command reuses the fixture. Keep it local and out of installation archives. The development overlay publishes only the client listener on `127.0.0.1:4222`. Monitoring stays inside the broker container.

### 3. Control plane

The wrapper sets the control-plane identity and connects to `tls://127.0.0.1:4222`. The service listens on `http://localhost:8080`. Check the running service with `curl http://localhost:8080/health`.

For Go integration tests, select the generated fixture with `NATS_TEST_FIXTURE_DIR` and use the control-plane environment below. Tests that start their own broker use the same policy with isolated ports and storage.

### 4. Media plane

The wrapper starts the media plane with its own NKey and certificate. Check it with `curl http://localhost:3000/health`. If installing dependencies manually, run `MEDIASOUP_SKIP_WORKER_PREBUILT_DOWNLOAD=true npm install` in `services/media-plane`. Set `ANNOUNCED_IP` to a reachable address when testing with clients on another host. Match the local development range of UDP ports 40000 through 40099 to avoid the coturn relay range.

For a standalone service or test shell, first prepare the fixture with the wrapper. From the repository root select the role for that process. Use `media-plane` in a separate shell for the media service. Avoid shell tracing and do not print the environment.

```bash
role=control-plane
export NATS_TEST_FIXTURE_DIR="$PWD/.dev/nats"
export NATS_URL=tls://127.0.0.1:4222
export NATS_TLS_CA_FILE="$NATS_TEST_FIXTURE_DIR/ca/ca.crt"
export NATS_TLS_CERT_FILE="$NATS_TEST_FIXTURE_DIR/$role/cert.pem"
export NATS_TLS_KEY_FILE="$NATS_TEST_FIXTURE_DIR/$role/key.pem"
NATS_NKEY_SEED="$(cat "$NATS_TEST_FIXTURE_DIR/$role/nkey.seed")"
BUS_MAC_KEYRING="$(cat "$NATS_TEST_FIXTURE_DIR/bus_mac_keyring")"
export NATS_NKEY_SEED BUS_MAC_KEYRING
```

### 5. Set Up Desktop Client

In a new terminal:

```bash
cd client/desktop

# Install dependencies
npm install

# Run the client
npm run dev
```

The Electron app should launch automatically.

### 6. Set Up Admin Portal

In a new terminal:

```bash
cd client/admin
npm ci
npm run test
npm run build
npx vite preview --host 127.0.0.1 --port 4181 --strictPort
```

Open `http://127.0.0.1:4181/admin/`. Vite has no API proxy: development and
preview builds send `/admin/api/v1/*` requests to their own origin. Unit and
browser tests intercept those requests. Production serves the built assets and
API from the control plane at the same origin. See
[`client/admin/README.md`](../client/admin/README.md) for the full command set
and the named `admin_ui` Docker build context.

### Nightwatch application integration

The control plane and media plane emit closed `security-event.v1` records to
their own restricted host streams. Application-side producers live under
[`services/control-plane/internal/securityevent/`](../services/control-plane/internal/securityevent/)
and [`services/media-plane/src/lib/securityEvent.ts`](../services/media-plane/src/lib/securityEvent.ts);
[`provision-production.sh`](../[internal]provision-production.sh)
owns the host write boundary. Nightwatch deployment, hardening, normalization,
verification, and commissioning live in the dedicated
[Nightwatch repository](https://github.com/Concord-Voice/nightwatch) and its
[production runbook](https://github.com/Concord-Voice/nightwatch/blob/ae6288885a6cd1da778dbc6885b966bbd9f07ac1/[internal]nightwatch.md).

## Development Workflow

### Making Changes

**Control Plane (Go)**:
- Edit files in `services/control-plane/`
- Stop and restart: `go run cmd/server/main.go`
- Or use `air` for hot reload: `go install github.com/cosmtrek/air@latest && air`

**Media Plane (Node.js)**:
- Edit files in `services/media-plane/src/`
- Hot reload runs through `tsx watch`
- Changes apply automatically

**Desktop Client**:
- Edit files in `client/desktop/src/`
- Hot reload runs through Vite
- Changes apply automatically to renderer process
- Main process changes require restart

**Admin Portal**:
- Edit files in `client/admin/src/`
- `npm run dev` starts the frontend at `/admin/` with hot reload
- There is no development API proxy. Use tests for mocked API flows, or the
  control-plane production image for same-origin integration

### Changing a Docker Base Image

`.github/base-images.json` declares which image each stage of each tracked
Dockerfile is built from: registry, repository and a tag pattern. A static
check compares every `FROM`, every `COPY --from=` or `ADD --from=`, and every
`RUN --mount=...,from=` with it:

```bash
python3 .github/scripts/check-base-images.py
```

With no file arguments it reads `.github/base-images.json` as staged in the
git index, not the copy on disk, so `git add` a manifest edit before you run it
by hand. The manifest must be tracked as a regular file inside the repository.

It checks every tracked path that contains `dockerfile` in any letter case. It
needs no Docker daemon and no network. It runs as a pre-commit hook on every
commit, so deleting or renaming a Dockerfile is caught too. In CI it runs
twice:

- The `Protected base-image identity check` job of the required PR build
  blocks the merge. It runs the checker from protected `main` against the pull
  request's Dockerfiles and manifest, so a change to the checker takes effect
  only after it merges. Keep a checker change compatible with the current
  manifest and Dockerfiles. If it cannot be, land it in two pull requests: the
  checker first, then the manifest or Dockerfiles that need it.
- The `workflow-lint` job runs the pull request's own copy. It is advisory, and
  it is where a change to the checker is tested.

Each violation is one line, `<file>:<line>: <rule>: <message>`, and the exit
code is 1. Exit code 2 means the check could not complete: the manifest cannot
be parsed, or it is untracked, a symbolic link, outside the repository, or in
an unresolved merge. Fix that first.

An entry is keyed by the Dockerfile's path from the repository root:

```json
"services/example/Dockerfile": {
  "stages": [
    { "alias": "builder", "registry": "docker.io", "repository": "library/golang", "tag": "^1\\.27\\.[0-9]+-alpine$" },
    { "scratch": true }
  ]
}
```

- `stages` has one item for each `FROM`, in file order. `alias` is the `AS`
  name, when the stage has one.
- `tag` is a Python regular expression. It must start with `^` and end with
  `$`. Escape each dot, and double each backslash for JSON.
- A `FROM scratch` stage is `{"scratch": true}`.
- Optional keys of the entry: `build_contexts` (names that `COPY --from=` may
  use) and `syntax` (the exact value of the `# syntax=` line).

| Change | Rule reported | Manifest edit |
|---|---|---|
| New digest, same tag | None | None |
| New tag that still matches the stage's `tag` pattern | None | None |
| New tag outside the pattern (a new minor, major or flavor) | `tag-mismatch` | Edit `tag` |
| New repository or registry | `identity-mismatch` | Edit `registry` and `repository` |
| Stage added, removed or reordered, or an `AS` name changed | `stage-mismatch` | Edit `stages` to match the file |
| New Dockerfile | `unlisted-dockerfile` | Add an entry |
| Dockerfile deleted or renamed | `stale-entry`, and `unlisted-dockerfile` for a new name | Remove or rename the entry |
| New `COPY --from=<build context>` | `external-copy-source` | Add the name to `build_contexts` |

Make the manifest edit in the same pull request as the Dockerfile change. The
patterns differ by image: one accepts any patch (`^1\.27\.[0-9]+-alpine$`),
another accepts one exact tag (`^3\.24$`). Read the entry before you bump.

The check also reports:

- `missing-tag`, `missing-digest`: every image reference needs a tag and a
  `@sha256:` digest. A `FROM` that names an earlier stage (`FROM builder AS
  final`) is not supported and is reported as `missing-tag`.
- `variable-reference`: a reference built from an `ARG`.
- `external-copy-source`: a `COPY --from=`, `ADD --from=` or mount that names
  an external image; a stage index in `RUN --mount` (BuildKit reads it as an
  image name); and any such source in an `ONBUILD` instruction, which the child
  build resolves.
- `syntax-directive`: a `# syntax=` line that differs from the `syntax` value
  of the entry, or that is not at the top of the file and unindented, where
  BuildKit ignores it.

It refuses what it cannot read the way BuildKit does: a heredoc or any `<<`
(`heredoc`), an `# escape=` directive (`escape-directive`), a line that starts
with `//` (`syntax-directive`), a control character or a non-ASCII character
outside a comment line (`unsupported-character`), and a quote or a backslash in
`FROM` or in the flags of `COPY`, `ADD` and `RUN`. Write
`COPY --chown=1000:1000`, not `COPY --chown="1000:1000"`.

The manifest has a code owner. A pull request that changes a Dockerfile and
its manifest entry together passes the check, so review of the manifest diff
is the control: read it as a change of supplier. A green result is evidence
only when the pull request changes none of the checker, the manifest, the CI
workflow and the CI path filter. All four are code-owned.

The check reads text and nothing else. It does not cover:

- Image signatures and image contents.
- Whether a digest belongs to its tag. A digest-only edit can point a stage at
  another flavor of the same repository, so review a digest change as well.
- `image:` references in Compose files, and build contexts supplied from
  outside the Dockerfile (Compose `additional_contexts`,
  `docker build --build-context`), which can replace a named context or an
  image. A declared build context that the build command does not supply is
  pulled by BuildKit as an image of that name.
- A Compose `build:` entry that takes its Dockerfile from somewhere else: a
  remote `context`, `dockerfile_inline`, or a `dockerfile:` path that does not
  contain `dockerfile`.
- A Dockerfile written inline by a script, and `ADD` from a URL or a git
  repository.

A tracked Dockerfile that is a symbolic link or a submodule entry stops the
check with exit code 2.

### Database Migrations

Current migrations run automatically on startup. For production, use a migration tool:

```bash
# Install golang-migrate
go install -tags 'postgres' github.com/golang-migrate/migrate/v4/cmd/migrate@latest

# Create new migration
migrate create -ext sql -dir services/control-plane/migrations -seq add_users_table

# Run migrations
migrate -path services/control-plane/migrations -database "postgres://concord:concord_dev_password@localhost:5432/concord?sslmode=disable" up
```

#### Checking migration status

`control-plane migrations status` reports whether the database schema matches the migrations built into the binary. It is read-only: it never applies a migration, never takes the migration lock and never creates the version table. It reads only `DATABASE_URL` and does not load the rest of the configuration. Run it from `services/control-plane`, because it reads the `migrations` directory there:

```bash
cd services/control-plane
DATABASE_URL="postgres://concord:concord_dev_password@localhost:5432/concord?sslmode=disable" \
  go run ./cmd/server migrations status
```

In a built image the same subcommand is `./main migrations status`. It prints one line and exits within 15 seconds:

| Stdout | Exit | Meaning |
|---|---|---|
| `current <n>` | 0 | The schema is at version `<n>`, the latest this binary has |
| `pending <db> <latest>` | 3 | The database is behind the binary |
| `ahead <db> <latest>` | 3 | The database is newer than the binary |
| `dirty <db>` | 3 | A migration at version `<db>` failed part-way |
| `uninitialised <latest>` | 3 | No migration has ever run |
| none (stderr: `migrations status: unavailable`) | 1 | The database could not be read. The message never includes the DSN or a driver error |
| none (stderr: usage line) | 64 | Wrong arguments |

The deploy controller's control-plane blue-green rail uses this check as its migration gate. See [architecture.md](architecture.md#control-plane-blue-green-deploys).

### Accessing Database

**Via psql**:
```bash
docker exec -it concordvoice-postgres psql -U concord -d concord
```

**Via pgAdmin** (Web UI):
```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile tools up -d pgadmin
```

Then open http://localhost:5050
- Email: `admin@concord.local`
- Password: `admin`

### Accessing Redis

**Via redis-cli**:
```bash
docker exec -it concordvoice-redis redis-cli
```

**Via Redis Commander** (Web UI):
```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile tools up -d redis-commander
```

Then open http://localhost:8081

## Testing

### Control Plane (Go)

```bash
cd services/control-plane

# Run all tests (unit + integration)
# -p 1 is required for anything touching PostgreSQL or NATS — see
# [internal]rules/tests.md § What `-p 1` is actually for. Without it, concurrent
# package binaries contend on the shared test database and fail widely.
go test -p 1 ./...

# Run with race detection (recommended)
go test -race -p 1 ./...

# Run with coverage report
go test -p 1 -coverprofile=coverage.out ./...
go tool cover -func=coverage.out     # Terminal summary
go tool cover -html=coverage.out     # Browser report

# Run specific package
go test ./internal/auth/...
go test ./internal/channels/...

# Run unit tests only (no DB required)
go test ./internal/auth/ -run "TestHashPassword|TestValidatePassword|TestValidateUsername"
go test ./pkg/config/...

# Run integration tests (requires PostgreSQL + Redis via Docker)
# -p 1 for the same reason as above — these touch the shared PostgreSQL.
go test -p 1 ./internal/auth/ -run "Integration"
go test -p 1 ./internal/servers/... ./internal/channels/... ./internal/messages/...
```

Integration tests use the `testhelpers` package. It auto-connects to PostgreSQL and Redis, runs migrations, and creates user, server, and channel helpers. See `services/control-plane/tests/README.md` for details.

**Redis is isolated per test process, automatically.** Each `go test` process
allocates its own Redis logical database, so two worktrees — or two package
binaries in one run — cannot flush each other's keys. You do not need to set
anything, and there is nothing to forget. Full convention in
[`[internal]rules/tests.md`](../[internal]rules/tests.md) § Test isolation.

One thing worth knowing: `CONCORD_TEST_REDIS_DB=<n>` pins one index and skips
allocation, for inspecting a specific database while debugging. It **disables**
isolation rather than redirecting it, and in a way that reaches further than it
first looks: skipping allocation also skips the ticket, so the pinned index is
never reserved. A pinned process therefore collides not only with another
process sharing the same pin, but with any ordinary unpinned process the
allocator happens to hand that same index — and neither can tell, because both
computed it legitimately and `Reset` permits each to flush the other. Export it
for one foreground command, never in a shell you then run a second `go test`
from; if you need a pin while other tests are running, point that run at its own
Redis instance. `0` and any non-positive value are rejected; `0` holds the
allocator's counter and the dev app's own data.

The pool is `databases - 1`, read live from the server with a fallback of 15 —
so 15 usable indices against a stock Redis. Isolation holds while the number of
test processes **simultaneously live** stays inside that pool; past it the
allocator wraps and hands a second process an index the first is still using,
and they flush each other exactly as they did before #2680. `-p 1` and the
handful of worktrees one machine realistically runs keep this well out of reach,
but it is the ceiling: a large parallel fan-out, or many concurrent worktrees,
needs separate Redis instances rather than a bigger pool.

There is deliberately no runtime wrap warning, which is a different question
from the ceiling above. The ticket counts *cumulative* allocations rather than
concurrent ones, and one full suite takes ~60 of them, so such a warning would
be permanently true after the first ordinary run and would then fire forever
while telling you nothing about whether anything is actually colliding.

**PostgreSQL is not isolated the same way.** All test processes share one
database, and the advisory lock guarding it is held only for each test's
setup→cleanup window — so a concurrent worktree's cleanup can truncate rows your
test is still using, **at any migration version**. Matching migration counts does
not prevent this; it only prevents the separate schema-divergence hazard. Give the
second worktree its own `DATABASE_URL`, or run the two serially. See the same
rules file, and [#2790](internal development reference omitted)
for the fix.

### Deploy Controller

The control-plane blue-green rail in `infrastructure/deploy/concord-ctl.sh` has two test scripts. Run them from the repository root:

```bash
# Hermetic: the real controller against PATH stubs
bash infrastructure/deploy/tests/test-control-plane-bluegreen.sh

# Real nginx: zero non-200 responses and WebSocket survival across a flip
bash infrastructure/deploy/tests/test-control-plane-bluegreen-nginx.sh
```

Some cases need Linux. The rail-on and lock re-entry cases need `/usr/bin/flock`, and the compose one-off contract case needs a running Docker daemon. The nginx script needs `nginx` and `python3` on `PATH` and free loopback ports 8080, 8081 and 18088. macOS has no `/usr/bin/flock`, so the flock cases print `SKIP` there; any other missing prerequisite also skips its cases locally. With `CI` set, a missing prerequisite is a failure, not a skip. CI runs both scripts through the deploy-test step's `infrastructure/deploy/tests/test-*.sh` glob.

### Media Plane

```bash
cd services/media-plane

# Run tests (when implemented)
npm test

# Run with coverage
npm run test:coverage
```

### Desktop Client (React/TypeScript)

```bash
cd client/desktop

# Run all unit tests
npx vitest run

# Watch mode (re-runs on file changes)
npx vitest

# Run with coverage
npx vitest run --coverage

# Run specific test file
npx vitest run tests/unit/stores/chatStore.test.ts

# Run tests matching a pattern
npx vitest run -t "renders login form"

# Run E2E tests (requires running dev server + backend)
npx playwright test

# Type checking
npm run typecheck

# Linting
npm run lint
```

Tests use Vitest + Testing Library + MSW. See `client/desktop/tests/README.md` for full details on test infrastructure and patterns.

## Debugging

### Go Services

**Delve** (CLI):

```bash
cd services/control-plane
dlv debug cmd/server/main.go
```

### Node.js Services

**Chrome DevTools**:

```bash
cd services/media-plane
node --inspect dist/index.js
# Open chrome://inspect
```

### Electron Client

The Electron app automatically opens DevTools in development mode.

**Main Process**:
```bash
# Add --inspect flag to Electron
# Edit package.json dev script
```

**Renderer Process**:
- DevTools opens automatically
- Or: View → Toggle Developer Tools

## Common Tasks

### Reset Database

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml down -v postgres
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres
# Wait a few seconds for postgres to start
cd services/control-plane && go run cmd/server/main.go
# Migrations will run automatically
```

### Clear Redis

```bash
docker exec -it concordvoice-redis redis-cli FLUSHALL
```

### View Logs

```bash
# All containers
./scripts/concord-dev.sh logs docker

# Specific container
./scripts/concord-dev.sh logs docker postgres
./scripts/concord-dev.sh logs docker redis
```

### Control-plane logging and email sign-in

The #865 logging contract supports route-level failure and latency investigation.
Its routine completion record has only a UTC minute, the fixed `INFO` level
and `HTTP Request` label, a route template or `<unmatched>`, a status class
and a latency bucket. Login, origin refusal and rate-limit investigation
uses the authorized security-event and purpose-specific control paths.
The routine record includes no address, user, request ID, exact status or
raw server error.

For a local email-sign-in exercise, configure a local SMTP test mailbox through
`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD` and `SMTP_FROM`, then
verify delivery there. Do not use ordinary development output as a code-delivery
channel. The isolated code fixture is only for `ENVIRONMENT=test`. Unavailable
SMTP in a sign-in path must fail closed. Email-provider migration belongs to
[#617](https://github.com/Concord-Voice/Self-Hosted/issues/617). Phone-MFA activation
follows its own approved rollout.

For a browser-origin refusal, inspect `ADMIN_WEBAUTHN_RP_ORIGINS` for admin
routes. Inspect `ALLOWED_ORIGINS` for the user-facing CORS allowlist. Inspect
the separate `WebClientOrigins` route-subset policy gate for a configured web
client origin. Confirm the relevant setting and response status without copying
request or user data into notes.

Self-Hosted refuses Apple SSO before it invokes the broker. Shared source in a
Hosted deployment with Apple SSO enabled retains the #972 once-per-success `sso
audit` record with fixed `event=apple_client_secret_minted`, fixed rollback
warning and a coarse UTC minute. It excludes state and IP digests and raw errors.
This separate operational signal adds no request-completion field and makes no
dedicated-writer claim. Check consumer parity, sink access and expiry before
rollout.

Phone diagnostics on ordinary output add only a fixed failure class to
the logger envelope. Test both restricted files independently of stdout.
`phone-refusal.jsonl` carries `time`, `failure_class=phone_provider_rejected`,
closed `route` and `reason`, and matching numeric `provider_code`.
`phone-dispatch.jsonl` carries `time`, `failure_class=phone_dispatch_permit_finish`,
one-use `dispatch_id` and original permit `revision`. Capture the original
UTC time for each record. Check that only failed terminal cleanup leaves
sender proof, and that an unavailable sink emits the fixed
`phone_dispatch_evidence_unavailable` class without a fallback copy.
Use synthetic inputs. Never test a live recipient.

Provision both streams through the existing `selfhost-security-event-logging.sh`
control with the control-plane directory at `2710 root:10001` and active files
at `0620 root:10001`. The dedicated one-minute timer drives daily `ifempty`
rotation with `maxsize 19M`, five archives, and `maxage 6`. Archives are
`0600 root:root`. The writer refuses an append above 20 MiB. Disabled phone
MFA adds no startup dependency.
Before rollout, validate every consumer sees the same protected stream rules,
then exercise refusal and terminal cleanup paths without raw output or log
forwarding. Keep dispatch closed during rollback. Isolate older
replicas and their output before reverting. Follow the [runbook](runbooks/phone-mfa.md#restricted-dispatch-evidence). Verify source behavior
separately from installed permissions, rotation, readers, copies, and disposal.

Source and deployment verification are separate evidence. Before treating a sink as safe, generate synthetic
success, refusal and failure traffic and inspect the control-plane writer,
container runtime, journal, forwarder, alert and export destinations. If a sink
still carries removed fields or fails delivery, contain or repair it before
rollout. A binary rollback may restore old fields, so restrict forwarding and
access first, record the exposure window and recheck the destinations afterward.

### Port Conflicts

If ports are in use:

**Change ports** in:
- `docker-compose.yml` for infrastructure
- `.env` files for services
- `vite.config.ts` for client dev server

**Or stop verified Concord processes**:
```bash
./scripts/concord-dev.sh down --force

# If a port remains, inspect its owner before taking manual action
lsof -nP -iTCP:8080 -sTCP:LISTEN
```

Signal a remaining PID manually only after you verify its command and working
directory belong to the intended service.

## Environment Variables Reference

### Control Plane

| Variable | Default | Description |
|----------|---------|-------------|
| `ENVIRONMENT` | `production` | Environment mode. Unset means production, which runs the production checks and refuses the development defaults, so local runs set `development` |
| `HSTS_HEADER_VALUE` | empty → `max-age=63072000; includeSubDomains; preload` | Optional production STS policy. Nonempty values must pass the structural STS grammar |
| `PORT` | `8080` | HTTP server port |
| `DATABASE_URL` | (see above) | PostgreSQL connection |
| `REDIS_URL` | `redis://:concord_dev_redis@localhost:6379` | Redis connection. Compose starts Redis with `--requirepass "$REDIS_PASSWORD"`, so the URL must carry that password (repo-root `.env`); an uncredentialed URL fails every Redis call with `NOAUTH` |
| `JWT_SECRET` | (dev secret) | JWT signing key |
| `COLLECTION_LIMITS_ENABLED` | `false` | Enables server-side write limits for selected collections. Paged reads use explicit `page=v1` negotiation and work independently of this flag. Before enabling it, run the [collection preflight](runbooks/collection-pagination-preflight.sql) and verify that supported clients handle cursors and legacy fallback. |
| `INSTANCE_TYPE` | `saas` | Deployment/entitlement mode (`saas` or `self-hosted`) |
| `RECOVERY_LEGACY_CODE` | `true` | `false` stops issuing and accepting the deprecated 6-digit email recovery code; recovery emails then always carry a recovery key. Clients that cannot accept a key cannot recover by email while it is `false`. Turning it off needs no wait: the next key request replaces any live code. It takes any boolean spelling (`false`, `0`, `FALSE`, …); a value that is not a boolean stops the control plane at startup. |
| `ACCOUNT_RECOVERY_WINDOW` | `false` | `true` turns on the hardened email and password changes: a second factor on a device the account has not used for long, Google or Apple re-authentication, a new password for a signed-in person who forgot it, and the 24-hour recovery window with its notice. While it is off, those changes need only the current password and the account's own factor, and the routes that only the hardened changes use answer `404`. Turn it on only when every client in use handles the `403` code `secondary_mfa_required`. It takes any boolean spelling; a value that is not a boolean stops the control plane at startup. |
| `RECOVERY_PORTAL_URL` | `https://concordvoice.chat/recovery` on `saas`, empty on `self-hosted` | Link in the notice that the server emails after an email or password change while `ACCOUNT_RECOVERY_WINDOW` is on. It must use HTTPS and carry no credentials, query or fragment. Any other value stops the control plane at startup. When it is empty, the notice has no link |
| `SERVER_VERSION` | `dev` | Advertised server version for capability discovery |
| `NATS_URL` | required | The development wrapper sets `tls://127.0.0.1:4222`. Compose uses `tls://nats:4222`. |
| `NATS_NKEY_SEED` | required | Service-specific user seed value |
| `NATS_TLS_CA_FILE`, `NATS_TLS_CERT_FILE`, `NATS_TLS_KEY_FILE` | required | Internal CA and service leaf certificate and private key paths |
| `BUS_MAC_KEYRING` | required | Dedicated lifecycle and tier-report authentication keys for the control and media planes |
| `ACTIVITY_HISTORY_CLUSTER_ENABLED` | `false` | Global Activity History rollout gate. Keep false for ordinary development unless you test the guarded single-replica path |
| `CONTROL_PLANE_REPLICA_COUNT` | unset (Compose: `1`) | Explicit control-plane replica contract. Since #2178 it is enforced **unconditionally at startup**, not only under the Activity History gate: any explicitly set value other than `1` fails `Load()` with a fatal error, on every environment. The WebSocket hub holds per-connection session state and channel interest maps in process memory, so a second replica silently drops cross-replica fanout. Horizontal scaling is tracked in #2757. Leaving it unset is fine — the guard only fires on an explicit value |
| `ACTIVITY_HISTORY_OPERATOR_NAME` | empty | Self-host disclosure operator. Required before new Activity History opt-in becomes available (SaaS uses `Concord Voice LLC`) |
| `ACTIVITY_HISTORY_PRIVACY_POLICY_URL` | empty | Self-host disclosure URL. Absolute HTTPS applies outside loopback development and test |
| `ACCOUNT_AUTHORITY_URLS` | unset (client off) | 1 to 3 comma-separated `https://host[:port]` URLs of the account-key authority. Set, even to the empty string, it turns the client on: the other three `ACCOUNT_AUTHORITY_*` variables are then required, and an invalid configuration stops startup before the database opens. Any of the other three set while this one is unset also stops startup, so a misspelt name is never a client that is silently off. Unset, the first start that creates the server identity also stops when an account is still bound to an authority: set the four variables again and restart. Leave all four out of a template rather than passing them through empty |
| `ACCOUNT_AUTHORITY_TRUST_PATH` | unset | Clean absolute path to the realm's trust file. Startup stops when its current delegation is not valid, or still grants `enroll_existing` (run the authority's `renew` first). While it runs, the client reads this file again every 25-35 s: point it at the trust file `authority renew` replaces (the realm's `public/trust`), or a renewal is not followed |
| `ACCOUNT_AUTHORITY_ANCHORS_PATH` | unset | Clean absolute path to the realm's anchors |
| `ACCOUNT_AUTHORITY_CREDENTIALS_DIR` | unset | Directory holding `cak` and `cp-tls-key` (P-384 PKCS#8, the files `concord-selfhost authority init` writes into the realm's `cp/` directory; read on Linux only). The current delegation must list the CAK and pin the TLS key, or startup stops. The client reads `cak` again when the trust's current delegation changes; `cp-tls-key` is read only at startup |
| `MIGRATIONS_MODE` | empty (`apply`) | What startup does with migrations. Empty or `apply` runs them as before. `verify` refuses to start unless the schema is current and writes nothing. Any other value fails startup before the database is opened. Only the deploy controller's transient green container sets it, to `verify`; it is not in `.env.example` |

On managed hosts, `concord-ctl.sh nginx-reload` reads the canonical Compose-quoted value from `/opt/concord/.env`. It validates that value before sudo. It then renders nginx as the public HSTS owner. The nginx config hides Go's upstream STS field and emits one server-level policy. It repeats that policy in the three locations whose own `add_header` directives suppress inheritance.

Main and admin config activation is transactional. Syntax, reload or start, and an exact one-field local HTTPS probe must all pass, or the controller restores the prior files. The direct self-host renderer keeps the committed default for scoped nginx responses, while Go owns proxied responses.

Activity History stays off by default. For SaaS, the binary fixes the operator and
privacy URL. For self-hosted development, invalid or missing disclosure keeps new
opt-in unavailable. It does not prevent existing history reads or deletion.

Installing the staged account erasure schema leaves the history choice disabled.
Legacy backup, restore and startup remain available when there is no scoped
erasure state. Scoped records block normal startup, and a recovery marker blocks wrapper
startup. See
the [backup and restore runbook](runbooks/selfhost-backup-restore.md#staged-862-recovery-boundary)
for the checks and the conditions for retrying an interrupted legacy restore.

### Operations Metrics (Control Plane, Media Plane, and Ops Agent)

| Variable | Default | Description |
|----------|---------|-------------|
| `OPS_METRICS_ENABLED` | `false` | Enables the aggregate-only metrics pipeline |
| `OPS_METRICS_NODE_ID` | (empty) | Opaque assigned `cvn_` node token. Required when enabled |
| `OPS_METRICS_SHARED_SECRET` | (empty) | Snapshot-signing secret of at least 32 bytes. Required when enabled |
| `OPS_METRICS_INTERVAL` | `15s` | Sampling interval from 5 seconds through 5 minutes |
| `OPS_METRICS_ROLE` | `local` | Local storage role. Reserve `aggregator` for #1504 |

### Deploy Controller (managed hosts)

Set in the deploy env file (`deploy.env.local` in the deploy directory), not in `.env`.

| Variable | Default | Description |
|----------|---------|-------------|
| `CONTROL_PLANE_DEPLOY_PROFILE` | `control-plane-single` | `control-plane-bluegreen` turns on the control-plane blue-green rail. Honoured only on a managed production or staging selection; forced to `control-plane-single` everywhere else, including every `concord-selfhost` install. An invalid value exits 2. Do not turn it on before Concord-Voice/Desktop#68 and Concord-Voice/Desktop#64 are released. See [architecture.md](architecture.md#control-plane-blue-green-deploys) |

### Media Plane

| Variable | Default | Description |
|----------|---------|-------------|
| `ENVIRONMENT` | `development` | Environment mode |
| `PORT` | `3000` | HTTP server port |
| `ANNOUNCED_IP` | `127.0.0.1` | Address advertised in ICE candidates; the RTC sockets always bind `0.0.0.0`. The default is correct **only** where every peer reaches the media plane over loopback (clients on this same host, or a loopback-only container) — a host having just one non-loopback interface does **not** make `127.0.0.1` reachable to a remote peer. Anywhere else it makes every call fail silently: the kernel answers the browser's STUN check from the routable interface, the browser discards the non-symmetric reply (RFC 8445 §7.2.5.2.1), no candidate pair is nominated, and DTLS never starts. Left unset or empty, the media plane logs a startup warning listing the routable IPv4 addresses it can see; it does **not** pick one for you, because a VPN, VM or container-bridge address passes the same test as your LAN address. It stays silent when there is nothing routable to list (IPv6-only or link-local-only hosts), and an explicitly configured value is never validated |
| `RTC_MIN_PORT` | `40000` | Min RTC port |
| `RTC_MAX_PORT` | `49999` | Max RTC port |
| `MEDIASOUP_ENABLE_TCP` | `false` | Opens mediasoup ICE-TCP. Binds a TCP listener per transport. Only the exact string `true` (trimmed, case-insensitive) enables it. Do not set without publishing the RTC range for TCP and allowing it on both firewall surfaces — see [ADR-0040](adr/0040-ice-tcp-ingress-posture.md) |
| `NUM_WORKERS` | `4` (code); Compose sets its own literal per file — `4` in `docker-compose.yml`, `3` in `docker-compose.production.yml` | Mediasoup workers. The production value matches that file's `cpus: '3'` limit — a mediasoup worker is a single-threaded subprocess pinned to one core, and nothing enforces agreement between the two values, so change them together. Validated fail-closed at startup (#2178): anything that is not an integer `>= 1` logs `FATAL:` and exits 1 rather than falling back to the default. `0` would otherwise build an empty worker pool that starts and answers `/health`, then crashes on the first voice join |

### STUN/TURN (coturn)

| Variable | Default | Description |
|----------|---------|-------------|
| `TURN_EXTERNAL_IP` | (auto-detect) | Public IP for TURN relay |
| `TURN_SECRET` | (generated) | Shared HMAC secret for ephemeral credentials |
| `TURN_SECRET_FILE` | (unset) | Absolute path to the managed active-key file (dormant, #3931). Mutually exclusive with `TURN_SECRET` and requires `TURN_SERVER_HOST`; a missing or invalid file makes voice joins return 503. The dormant writer that publishes it is in the [managed TURN runtime runbook](runbooks/managed-turn-runtime.md); see also the [deploy runbook](runbooks/deploys.md#turn-relay-allocation-proof) |
| `TURN_PORT` | `3478` | STUN/TURN listening port (UDP+TCP) |
| `TURN_TLS_PORT` | `5349` | STUN/TURN TLS listening port |
| `TURN_MIN_PORT` | `49152` | Min TURN relay port |
| `TURN_MAX_PORT` | `49252` | Max TURN relay port |

### Desktop Client

No environment variables needed for development.

### Failover/Production Ports

Staging and production deployments use these ports, with an nginx reverse proxy and database replication. Coturn's base Compose mapping publishes TURN over TLS on port 5349; the failover overlay does not publish port 443 for coturn:

| Port | Service | Notes |
|------|---------|-------|
| 8443 | Control Plane HTTPS | TLS termination via nginx |
| 3443 | Media Plane HTTPS | TLS termination via nginx |
| 5349 | TURN over TLS | Base coturn TLS listener |
| 5433 | PostgreSQL replica | Read replica / hot standby failover |
| 6380 | Redis Sentinel | Coordinates automatic primary failover |
| 4222 | NATS client | TLS on development loopback only |
| 8222 | NATS monitoring | Broker-container loopback only |

## Troubleshooting

### "Cannot connect to database"

```bash
# Check if postgres is running
./scripts/concord-dev.sh status

# Check logs
./scripts/concord-dev.sh logs docker postgres

# Restart postgres (concord-dev.sh restart cycles the whole stack, not one container)
docker compose -f docker-compose.yml -f docker-compose.dev.yml restart postgres
```

### Containers exist but `concord-dev.sh status` cannot see them

`status` shows part of the stack missing, `up` reports a container name already in
use, or `down` reports success while the containers keep running. All three are the
same cause: those containers carry a different **compose project** from the one
`docker-compose.dev.yml` declares (`name: concordvoice-dev`), so compose does not
consider them part of this stack at all.

It happens when compose is invoked without the dev overlay — a bare
`docker-compose up -d` derives the project name from the directory instead of reading
the `name:` key. `./scripts/concord-dev.sh` always passes both `-f` files, so the
script itself cannot produce the split.

`up`, `status` and `down` warn when they see it, listing each container and the
project it actually carries. To clear it, when no other session is mid-test:

```bash
docker rm -f <the names the warning listed>   # named volumes survive; data is kept
./scripts/concord-dev.sh up
```

Read the listed names before removing any: a container from the `tools` or `services`
profile, or another worktree's isolated stack, is correctly separate and none of this
stack's business.

### "Port already in use"

```bash
# Stop identity-verified Concord processes first
./scripts/concord-dev.sh down --force

# Inspect any remaining listener without signaling it
lsof -nP -iTCP:8080 -sTCP:LISTEN
```

If cleanup still fails, verify the listener's command and working directory
before you send it `SIGTERM`. Do not blindly signal a PID that `lsof` returned.

### "Module not found" (Node.js)

```bash
# Clean install
rm -rf node_modules package-lock.json
npm install
```

### "Go module not found"

```bash
# Clean module cache
go clean -modcache
go mod download
```

### Mediasoup build failures

Mediasoup requires build tools:

**macOS**:
```bash
xcode-select --install
```

**Linux**:
```bash
sudo apt-get install build-essential python3
```

**Windows**:
```bash
npm install --global windows-build-tools
```

### WebRTC connection issues

- Check the firewall allows **UDP** ports 40000-49999. UDP-only is by design ([ADR-0040](adr/0040-ice-tcp-ingress-posture.md)) — ICE-TCP is gated off, and clients on UDP-blocking networks reach voice via TURN/TURNS (3478/tcp, 5349/tcp)
- Verify `ANNOUNCED_IP` is correct — on a host with a LAN interface it must be that address, not `127.0.0.1`. This failure is silent and distinctive: the SFU reports ICE `connected` but `dtlsState` never leaves `connecting`, and no consumer receives a packet
- Test with localhost first before remote connections
- Check browser console for ICE errors

## Performance Tips

### Go

- Use `go build -race` to detect race conditions
- Profile with `pprof`: import `_ "net/http/pprof"`
- Use `GOMAXPROCS` to limit CPU usage

### Node.js

- Use the Node.js version that each workspace's `package.json` declares. The
  Admin Portal requires Node.js >= 24.15.0, which includes Node 26
- Enable V8 flags: `--max-old-space-size=4096`
- Profile with Chrome DevTools

### Docker

- Allocate enough resources in Docker Desktop
- Minimum: 4 CPU cores, 8 GB RAM
- Use volumes for faster I/O

## SSO security cutover

An observable shipped Desktop build with IPC contract 34 must precede mandatory server enforcement. Its main
process sends the same 32-byte, canonical base64url value in
`X-Concord-SSO-Client-Binding` on both SSO initiation and session exchange, and
its MFA modal completes an account link through `/auth/mfa/verify`. Advance the
supported Desktop minimum to that build before deploying this server change;
`SPA_MIN_CONTRACT` metadata or a green source build alone does not prove the
client floor is live.
Old in-flight SSO states and MFA challenges restart after deployment; older
Desktop builds cannot initiate Apple or Google SSO once the header is required.

Run focused server regressions from `services/control-plane` with an isolated
`DATABASE_URL` and `REDIS_URL` (never the shared `concord` database):

```sh
go test -p 1 ./internal/oauth ./internal/auth ./internal/mfa ./internal/middleware ./internal/api -run 'Test.*(SSOLink|CompletionKind|ClientBinding|JWKS|LoginCSRF|InitiatePerCallerLimit|KeyMaterialLimit)' -count=1
go test -race -p 1 ./internal/oauth ./internal/auth ./internal/mfa -run 'Test.*(SSOLink|CompletionKind|JWKS)' -count=1
```

SSO initiation keeps the per-IP 10/15-minute cap and a fail-closed
10/15-minute budget per provider and client IP bucket (IPv6 /64) before state or Apple bridge allocation.
Password and SSO registration reject encoded wrapped keys above 43,692 characters
or salts above 88 characters, and decoded values above 32 KiB or 64 bytes,
respectively.
Provider JWKS snapshots replace withdrawn keys; an unknown key ID gets at most
one refresh opportunity per provider per minute, including failed fetches.
That bound may delay use of a newly rotated key for up to a minute.

## Next Steps

- Read [API Documentation](./api/): the OpenAPI 3.0 specification. `scripts/api/check-openapi-coverage.sh` enforces full live-route coverage
- Review [Architecture](./architecture.md): system diagrams, database ERD, message flows
- Check [Contributing Guidelines](../.github/CONTRIBUTING.md)
