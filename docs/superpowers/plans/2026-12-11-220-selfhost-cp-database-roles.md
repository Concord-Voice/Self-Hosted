# Split control-plane database roles for self-host: implementation plan

> **For agentic workers:** use superpowers:subagent-driven-development or superpowers:executing-plans.
> Steps use checkbox (`- [ ]`) syntax. Write each test first, see it fail, then implement.

- Issue: #220
- Spec: `docs/superpowers/specs/2026-12-11-220-selfhost-cp-database-roles-design.md` (revision 3)
- Intended path: `docs/superpowers/plans/2026-12-11-220-selfhost-cp-database-roles.md`
- Companion: the non-superuser owner issue (spec Q1) is planned and worked separately in this
  batch. Nothing here depends on it, and it builds on PR 1 and PR 2.

**Goal:** the self-host CP connects as a runtime role with no DDL. Migrations run as the owner in a
one-shot step before every self-host CP start. The owner password lives in 0400 secret files, not
`.env`. Fresh and upgraded installs reach the same state through `concord-selfhost up`. The
default contract mode and the dev stack do not change.

**Architecture:** PR 1 adds migrations 000220/000221 (roles, grants, wrappers), removes the
login-family temp table, switches the reader code to the wrappers (bounded, renewed reader
credential) and gives tests a runtime pool. It changes no deploy behaviour. PR 2 adds
`migrations apply`, the rights-derived migrations mode, the self-host overlay (runtime URL, owner
secrets, migrate service), the migrate-and-ensure step at every CP start site, the back-fill, the
restore exception, the installer changes, the release-acceptance upgrade lane and the runbooks.

**Tech stack:** Go (`lib/pq` v1.12.3, golang-migrate through `internal/migrationrunner`),
PostgreSQL 16, Bash, Docker Compose ≥ 2.33.1, Python 3 (stdlib).

**Environment:** Go tests use
`DATABASE_URL=postgres://concord:<pw>@localhost:5432/concord_test?sslmode=disable`, one database
per worktree (`.claude/rules/domains/tests.md:353-375`). Put scratch output outside the repository.

Branches: `chore/220-cp-db-roles-pr1`, then `chore/220-cp-db-roles-pr2`. Commits use bare
`chore:`, `test:` or `docs:`.

**CI wiring:** `pr-ci.yml` runs every `infrastructure/deploy/tests/test-*.sh` through a glob
(`:511-531`), so new deploy tests need no workflow edit. Never add a new test to the `case` arms
there: those arms are the skip list. `scripts/tests/test-install-selfhost.sh` is already run
(`:546`, `:564-565`).

---


> **Role names (decided after review).** The runtime roles are per database, named per database like the operations metrics reader (000088), with `<sha>` the first 32 lowercase hex digits of the SHA-256 of the database name in UTF-8 (`left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32)`; the reader keeps its MD5 name): the group is `concord_rt_<sha(database name)>` and the login identity is `concord_app_<sha(database name)>`. 000220 records the oid of each role it creates in the owner-only table `runtime_role_registry` and refuses (SQLSTATE 55000) a pre-existing role with a derived name that the registry does not record with the same oid. A role comment is not used as proof of ownership: any role with CREATEROLE can set one. Fixed cluster-wide names would let one database adopt roles another database created, and a cluster commonly holds several app databases (a development database beside its test databases). In this document `concord_rt` and `concord_app` are short for the derived names. `internal/database.RuntimeRoleNames(db)` is the one function that derives them; for the self-host database `concord` they are always `concord_rt_7a039460d488c46aab1a70265bf960d0` and `concord_app_7a039460d488c46aab1a70265bf960d0`. The runtime DSN and the login-role ensure step use the login name from that function, never a fixed name. The audit role is per database too: 000220 creates `concord_admin_rt_<sha(database name)>` with 000077's grants in this database only, the runtime group holds SET on it, and `internal/admin` adopts it with `set_config('role', ..., true)`. Its only members are this database's runtime group and the owner; any other member, a peer database's runtime group included, is refused (55000). Review considered keeping 000077's cluster-wide `concord_admin_rt` and admitting peer groups under tighter conditions (no ADMIN or INHERIT option, the marker's database exists, the peer group's only member is its login role). That was rejected: a peer database's login role can connect here through PUBLIC's default CONNECT, SET the shared role, and write this database's `admin_users`, and none of those conditions stops it. The shared role keeps its 000077 grants and no runtime role may be a member of it. The runtime roles hold no privilege on any other database.

> Any project that imports these migrations maps its own runtime roles onto the derived names; nothing outside `RuntimeRoleNames` may hard-code them.

## PR 1: roles, grants and wrappers

### Task 1: migration 000220 runtime roles (tests first)

**Files:** create `services/control-plane/internal/database/migration_000220_test.go` and
`services/control-plane/migrations/000220_cp_runtime_role.{up,down}.sql`.

- [ ] **Step 1: write failing tests**, following `migration_000211_test.go` (migrate to 000216,
  then step through 000220):
  - `RoleAttributes`: `concord_rt` and `concord_app` have `rolsuper`, `rolcreatedb`,
    `rolcreaterole`, `rolreplication`, `rolbypassrls` false, and `rolcanlogin` false on a fresh cluster.
  - `Memberships`: `concord_app` in `concord_rt` with inherit and set, no admin; `concord_rt` in
    `concord_admin_rt` with set, no inherit.
  - `RuntimeCannotCreateTable`: with test-only LOGIN on `concord_app`, `CREATE TABLE t(x int)`
    fails `42501`. `NoCreateOnPublic`: `CREATE TABLE public.t(x int)` fails `42501` and
    `has_schema_privilege('public', 'public', 'CREATE')` is false.
  - `RuntimeOwnsNothing`: no `pg_class` row owned by `concord_app` or `concord_rt`.
  - `ReadWriteSample`: insert and select a `users` row; insert an `admin_audit_log` row through
    `SET LOCAL ROLE concord_admin_rt`.
  - `CarveOuts`: INSERT/UPDATE/DELETE on `schema_migrations` and UPDATE/DELETE on
    `admin_audit_log` each fail `42501`; a column INSERT grant on `schema_migrations` to
    `concord_rt` makes a re-run fail `55000`.
  - `TriggerGuardedTables`: one subtest per table found by
    `grep -nE 'CREATE (CONSTRAINT )?TRIGGER' services/control-plane/migrations/*.up.sql`
    (accountguard and `000194` evidence tables); the runtime still hits the trigger refusal.
  - `LargeObjects`: `lo_creat(-1)`, `lo_create(0)`, `lo_from_bytea(0, '\x00')` each fail `42501`.
  - `Idempotent`: up, down, up; and up over pre-created roles with `CREATEDB`/`REPLICATION`, which
    are re-pinned to false.
  - `RerunKeepsLogin`: LOGIN, password and `VALID UNTIL` on `concord_app` survive a re-run.
  - `ReachRefusal`: `pg_read_server_files` granted to `concord_rt` makes a re-run fail `55000`.
  - `DownKeepsLoginRole`: down while `concord_app` has LOGIN strips grants and keeps the role.
- [ ] **Step 2:** `cd services/control-plane && go test ./internal/database/ -run 'Migration000220' -count=1`.
  Expected: FAIL, no such migration.
- [ ] **Step 3: write the up migration** exactly as spec §3.1 fixes it, in this order: roles;
  memberships; reach checks; `REVOKE CREATE ON SCHEMA public FROM PUBLIC`; database, schema,
  table and sequence grants plus default privileges; the two carve-outs and the
  effective-privilege check; the large-object revokes and their check; the by-name re-grants for
  `000077:67`, `000159:8` and `000189:122`; the four wrappers. No password or LOGIN in the file.
- [ ] **Step 4: write the down migration**, guarded as in spec §3.1.
- [ ] **Step 5:** run Step 2 again (PASS), plus
  `go test ./internal/database/ -run 'MigrationVersions|Dirty' -count=1`.
- [ ] **Step 6: commit.** `chore: add the control-plane runtime database roles (000220)`

### Task 2: login-family capture without a temporary table

000221 removes TEMPORARY, so this lands before Task 3.

**Files:** modify `services/control-plane/internal/loginfamily/targets.go` (`:57`, `:85`,
`:134-171`, `:217`, `:239`, `:266-279`), `revocation.go:191`, `types.go:137`, and the existing
`loginfamily` tests.

- [ ] **Step 1:** `TestCaptureTargets_NoTempTable`: after a capture inside a transaction,
  `SELECT count(*) FROM pg_class WHERE relpersistence='t'` is 0. Existing tests run unchanged.
- [ ] **Step 2:** `go test ./internal/loginfamily/ -count=1`. Expected: the new test FAILS.
- [ ] **Step 3:** keep the ascending `family_id` frontier in `Targets`; replace each
  `pg_temp.loginfamily_targets` join with a `uuid[]` parameter and `= ANY($n)`; binary-search the
  subset check; delete `prepareTargetStorage` and `authorityState.targetsReady`.
- [ ] **Step 4:** run again plus `go test ./... -run 'LoginFamily|Revocation' -count=1`. PASS.
- [ ] **Step 5: commit.** `chore: hold login-family capture targets in memory`

### Task 3: migration 000221 reach hardening

**Files:** create `migrations/000221_cp_runtime_reach_hardening.{up,down}.sql` and
`internal/database/migration_000221_test.go`.

- [ ] **Step 1: write failing tests**, as the runtime unless noted:
  - `CREATE TEMP TABLE` fails `42501`; a TEMPORARY grant on any reached role makes a re-run fail `55000`;
  - `SELECT setval('voice_authorization_revision_seq', 1)` fails; `TRUNCATE` on a granted table fails;
  - `CREATE TRIGGER` and an `ALTER TABLE … ADD FOREIGN KEY` referencing a granted table fail;
  - every function in `public` has `search_path=pg_catalog, public, pg_temp` in `proconfig`;
  - no `pg_default_acl` entry grants TRIGGER, TRUNCATE or REFERENCES;
  - `concord_rt_ops_reader_enable()` sets `rolvaliduntil` within one day plus a minute of now;
  - `concord_rt_ops_reader_renew()` moves `rolvaliduntil` forward and refuses a NOLOGIN reader (`55000`).
- [ ] **Step 2:** `go test ./internal/database/ -run 'Migration000221' -count=1`. Expected: FAIL.
- [ ] **Step 3:** implement up and down as spec §3.1 fixes them. Down restores only what 000220
  granted, restores the 000220 `enable` body and drops `renew`.
- [ ] **Step 4:** run again. Expected: PASS.
- [ ] **Step 5: commit.** `chore: harden the runtime role's reach (000221)`

### Task 4: operations-metrics reader through the wrappers, with renewal

**Files:** modify `internal/database/opsmetrics_reader.go` (`:243-279`, `:365-418`, `:452`,
`:527-532`), `cmd/server/admin_opsmetrics_reader.go`, `opsmetrics_reader_test.go` and the
`cmd/server` reader tests; create `internal/database/opsmetrics_reader_wrappers_test.go`.

- [ ] **Step 1: write failing tests** on the runtime pool: disable returns the derived role name;
  enable returns 96 lower-case hex characters and a non-matching value is rejected; terminate ends
  only reader sessions; `password_is_null` is true after disable; `RenewOpsMetricsReaderLogin`
  succeeds when enabled and returns its constant error when disabled; no error contains the
  password, and errors map to `wrapper_refused`; in `cmd/server`, with a fake clock, the renewal
  loop calls renew once per interval while enabled and stops after disable and on shutdown.
- [ ] **Step 2:** `go test ./internal/database/ ./cmd/server/ -run 'OpsMetricsReader' -count=1`.
  Expected: FAIL (`ALTER ROLE` as the runtime gets `42501`).
- [ ] **Step 3:** call `SELECT public.concord_rt_ops_reader_{disable,enable,terminate,password_is_null,renew}()`;
  delete `generateOpsMetricsReaderPassword` and the `SET LOCAL log_*` lines; keep
  `errors.New("activate operations metrics reader login")` unwrapped; build the reader URL from a
  fixed placeholder before enable; keep `reconcileOpsMetricsReaderLoginAfterFailure`; add
  `RenewOpsMetricsReaderLogin` and the hourly renewal loop.
- [ ] **Step 4:** `go test ./internal/database/ ./cmd/server/ -count=1`. Expected: PASS.
- [ ] **Step 5: commit.** `chore: call the reader role through owner wrappers`

### Task 5: runtime test pool and `AdminDB`

**Files:** create `internal/testhelpers/testdb/runtime.go`; modify `testdb.go`, `testdb_test.go`.

- [ ] **Step 1: failing tests:** `RuntimeDatabaseURL()` swaps the user to `concord_app` and keeps
  host, database and params; `SetupTestDB`'s pool has `current_user = concord_app`; `AdminDB`
  returns the owner; the LOGIN bootstrap fails closed when its advisory lock times out, with no
  password in the error.
- [ ] **Step 2:** `go test ./internal/testhelpers/testdb/ -count=1`. Expected: FAIL.
- [ ] **Step 3:** on the owner pool, take an advisory lock and, only if `concord_app` lacks LOGIN
  with the derived verifier, run `ALTER ROLE concord_app LOGIN PASSWORD <QuoteLiteral(derived)>`.
  Password derivation lives only in `internal/testhelpers/`.
- [ ] **Step 4: codemod.** A throwaway script outside `scripts/` rewrites fixture DDL (`TRUNCATE`,
  `SET session_replication_role`, `ExecReplica`, `CREATE DATABASE … TEMPLATE`) to
  `testdb.AdminDB(t)`. Commit only its output: `test: route fixture DDL through testdb.AdminDB`.
- [ ] **Step 5:** `cd services/control-plane && go test ./... -count=1 2>&1 | tail -40`. PASS.
  Each remaining `42501` is a missing grant (migration fix plus test) or a fixture (`AdminDB`).
  Record each in the PR body.
- [ ] **Step 6: commit.**

### Task 6: PR-runnable upgrade test

**Files:** create `internal/database/role_upgrade_test.go`,
`infrastructure/deploy/selfhost-scram-verifier.py`,
`infrastructure/deploy/tests/test-selfhost-scram-verifier.sh`.

- [ ] **Step 1: failing tests.** The shell test: `python3 -I selfhost-scram-verifier.py --salt <b64>
  --iterations 4096` with the RFC 7677 password on stdin prints the RFC 7677 verifier; the password
  is never in argv; `--check <stored verifier>` exits 0 on a match, 1 otherwise.
  `TestRoleUpgrade_FromPreviousSchema`: migrate to 000216 as the owner, seed with existing
  fixtures, record per-table counts, apply to the latest, run the ensure SQL with a verifier from
  the script, connect as `concord_app`, compare counts, expect `CREATE TABLE` to fail `42501`;
  then apply and ensure again and assert no migration applied and unchanged `rolpassword` and
  `schema_migrations`.
- [ ] **Step 2:** run both. Expected: FAIL.
- [ ] **Step 3:** implement the verifier (`hashlib.pbkdf2_hmac('sha256', …)`, HMAC client and
  server keys, RFC 5802/7677 format, password from stdin).
- [ ] **Step 4:** run both. Expected: PASS.
- [ ] **Step 5: commit.** `test: cover the runtime role upgrade from the previous schema`

### Task 7: PR 1 docs and gate

- [ ] Update `migrations/README.md` (000220, 000221); `.claude/rules/domains/migrations.md`
  (runtime grants come from default privileges, grant by role name never `current_user`,
  wrappers for privileged calls, no runtime temp tables); `.claude/rules/domains/tests.md`
  (runtime pool, `AdminDB`); `docs/architecture.md`; `CLAUDE.md` Key Counts; `CHANGELOG.md`.
- [ ] Run clean: `cd services/control-plane && go vet ./... && golangci-lint run ./...`;
  `semgrep --config auto services/control-plane/migrations/000220* services/control-plane/migrations/000221* infrastructure/deploy/selfhost-scram-verifier.py`.
- [ ] Commit `docs: describe the control-plane runtime role`. Open a draft PR with `Refs #220`.

---

## PR 2: deploy, install and upgrade

### Task 8: `migrations apply` and the rights-derived migrations mode

**Files:** modify `services/control-plane/cmd/server/main.go` (`:138`, `:173-204`, `:646-648`,
`:1472-1530`), `cmd/server/main_migrations_test.go`; add a probe to `internal/database/`.

- [ ] **Step 1: write failing tests.**
  - `parseMigrationsMode` is unchanged: `""`, `apply`, `verify` only; anything else is refused.
  - `database.CanRunMigrations` (CI Postgres): true for the owner; false for `concord_app`; true on
    an empty database for a role with CREATE on `public`; false for a role with CREATE on `public`
    that is not a member of `schema_migrations`' owner.
  - Startup in the default mode: a capable role calls apply and never verify; an incapable role
    calls verify, never apply, and keeps the reader reconcile and metrics routes; a probe error
    refuses the start with a fixed line. `verify` mode behaves as today.
  - `runMigrationsCtlWith([]string{"apply"})`: success prints the status line and returns 0; an
    apply error prints `migrationsCtlUnavailable` and returns 1; an ahead database prints
    `schema ahead of this image`, returns 1 and applies nothing; a DSN password never reaches
    stderr; `apply extra` returns 64.
- [ ] **Step 2:** `go test ./cmd/server/ ./internal/database/ -run 'Migrations|CanRunMigrations' -count=1`.
  Expected: FAIL.
- [ ] **Step 3: implement.** The probe is one query: `rolsuper`, or
  `has_schema_privilege('public', 'CREATE')` and (no `schema_migrations`, or `pg_has_role` on its
  owner with `USAGE`). Startup resolves `apply` to apply or verify-and-serve from it. Add the
  `apply` branch (open `DATABASE_URL`, refuse an ahead schema, `database.RunMigrations`, print the
  status) and update the usage strings. No new mode value or variable.
- [ ] **Step 4:** run again. Expected: PASS.
- [ ] **Step 5: commit.** `chore: add migrations apply and derive the migrations mode from rights`

### Task 9: self-host overlay and compose contract test

**Files:** modify `docker-compose.selfhost.yml` only (base and production files unchanged);
modify `.env.example` (add `POSTGRES_APP_PASSWORD`, noting that only self-host uses it and that
self-host keeps the owner password in a secret file); create
`infrastructure/deploy/tests/test-selfhost-db-role-compose.sh`.

- [ ] **Step 1: write a failing test.** Write two throwaway secret files in a temp dir, set
  `CONCORD_DB_DIR` to it, `POSTGRES_PASSWORD=owner-password-in-secret-file` and
  `POSTGRES_APP_PASSWORD=app`, render
  `docker compose -f docker-compose.yml -f docker-compose.production.yml -f docker-compose.selfhost.yml --profile '*' config --format json`
  and check it with `python3 -I`:
  - control-plane URL user is `concord_app`; no `MIGRATIONS_MODE`; no secret mounted;
  - `postgres` has `POSTGRES_PASSWORD` empty, `POSTGRES_PASSWORD_FILE=/run/secrets/cp_owner_password`
    and that secret;
  - `control-plane-migrate`: `restart: "no"`, profile `cp-migrate`, the CP's image, a `concord`
    URL with `passfile=/run/secrets/cp_owner_pgpass` and that secret, networks
    `[concordvoice-data]`, no ports, `no-new-privileges:true`, `cap_drop: [ALL]`;
  - no service other than `postgres` and `control-plane-migrate` mounts an owner secret;
  - the marker string appears in no rendered service value.
  Then render without the overlay and assert the CP URL user is still `concord`, `MIGRATIONS_MODE`
  is unset and there is no `control-plane-migrate`. Render `docker-compose.yml` alone: the same.
- [ ] **Step 2:** `bash infrastructure/deploy/tests/test-selfhost-db-role-compose.sh`. FAIL.
- [ ] **Step 3: edit the overlay** as spec §3.2 Compose lists it, including top-level `secrets:`
  with `file: ${CONCORD_DB_DIR:-/etc/concord-db}/secrets/{owner-password,owner-pgpass}`.
- [ ] **Step 4:** run again. Expected: PASS. Also run
  `bash infrastructure/deploy/tests/test-selfhost-port-posture.sh` to confirm the
  posture gate accepts the new service.
- [ ] **Step 5: commit.**

### Task 10: back-fill and the migrate-and-ensure helper

**Files:** create `infrastructure/deploy/selfhost-db-roles.sh` and
`infrastructure/deploy/tests/test-selfhost-db-roles.sh`; modify `install-selfhost.sh` (factor the
writer rules at `:846-950` into sourceable `selfhost_env_*` helpers in `selfhost-db-roles.sh`, plus
a 0400 owned-file writer modelled on `_authority_secret`, `selfhost-authority.sh:222-224`); modify
`concord-selfhost` (source the helper, call the check before `guarded_ctl rebuild` in `up`, update
comments `:8`, `:77-80`).

> **Amended 2026-12-13 (decision):** the installer and `up` run as the operator, not root. The
> back-fill moves into the root-only subcommand `selfhost-db-roles.sh init-secrets` (Task 12), and
> `up` calls `selfhost_db_roles_require`, which refuses with the exact `sudo … init-secrets` line
> until the files exist. The back-fill tests below run against `selfhost_db_roles_init_secrets`.

- [ ] **Step 1: write failing tests** with a stub `docker` recording argv and stdin (pattern of
  `test-selfhost-update.sh`) and a temp `CONCORD_DB_DIR`:
  - back-fill on a `.env` without `POSTGRES_APP_PASSWORD`: `.env.pre-db-roles` is byte-identical to
    the old `.env` (0600); `owner-password` holds the old value and `owner-pgpass` the line
    `postgres:5432:concord:concord:<old>`, both 0400 with the intended owners (uid checks behind a
    root guard; mode checks always); `.env` differs only in the marker and one appended
    `POSTGRES_APP_PASSWORD=<64 hex>` line, at 0600; no staging file remains;
  - a second run changes nothing (hashes); `.env.pre-db-roles` is never overwritten;
  - a crash after the files and before the `.env` rename (inject a failing `mv`) is completed by
    the next run; an existing secret file with other content is refused;
  - a symlinked or group-readable `.env`, and a missing, duplicated, `export`-form or marker
    `POSTGRES_PASSWORD`, are refused;
  - `selfhost_cp_migrate_and_ensure` does nothing in the default mode; in self-host mode it runs
    `pg_isready`, then `run --rm --no-deps control-plane-migrate` with profile `cp-migrate`, then
    the ensure step;
  - migrate exit 1 returns non-zero with `selfhost-db-roles: migrate failed` and runs no ensure;
  - ensure sends `ALTER ROLE concord_app LOGIN PASSWORD 'SCRAM-SHA-256$4096:…'` on stdin, and argv
    holds neither password nor verifier; with a matching stored verifier it sends nothing and logs
    `login unchanged`; a psql failure returns `selfhost-db-roles: login ensure failed`.
- [ ] **Step 2:** `bash infrastructure/deploy/tests/test-selfhost-db-roles.sh`. FAIL.
- [ ] **Step 3: implement.** psql runs `-U concord -d concord -v ON_ERROR_STOP=1` with SQL on
  stdin. Logs name variables only. After the writer refactor run
  `bash scripts/tests/test-install-selfhost.sh` (PASS).
- [ ] **Step 4:** run again. Expected: PASS.
- [ ] **Step 5: commit.**

### Task 11: call the step at every self-host CP start site

**Files:** modify `infrastructure/deploy/concord-ctl.sh` (source `selfhost-db-roles.sh`;
`voice_enforcement_rollout_deploy` between `:2966` and `:2968`; the scoped CP branch between
`:7290` and `:7291`; `control_plane_bluegreen_home_back` `:5913`; `activity_history_start_control_plane`
`:1903`); create `infrastructure/deploy/tests/test-selfhost-db-role-rebuild.sh`.

- [ ] **Step 1: failing tests** with the stub controller and compose:
  - `concord-selfhost up`: back-fill, dependencies, drain, migrate, ensure, CP `up`, in order;
  - `rebuild control-plane` and `rebuild control-plane media-plane`: drain, migrate, ensure, `up`;
  - blue/green drained resume: migrate and ensure before home's `up`; a migrate failure ends in
    `control_plane_bluegreen_fail home-not-ready` with the marker kept;
  - activity-history activate and rollback: migrate and ensure on the selected image; a migrate
    failure, an image without `migrations apply`, or `schema ahead of this image` refuses the
    start through the existing failure handling (image-age refusal);
  - a migrate exit of 1 stops before the CP `up` on every path;
  - the default contract mode runs none of it; the green standby (`:5785-5791`) still passes
    `MIGRATIONS_MODE=verify` and calls no migrate.
- [ ] **Step 2:** run it. Expected: FAIL.
- [ ] **Step 3:** implement the four call sites.
- [ ] **Step 4:** for each other CP-image site with `DATABASE_URL` (`control_plane_cli` `:747`,
  `:759`; privacy defaults `:1917`; `mfa-rekey`; `migrate-media`), add a test that it needs no DDL
  as the runtime role, or route it through the migrate service and test that.
- [ ] **Step 5:** run the new test plus `bash infrastructure/deploy/tests/test-control-plane-bluegreen.sh`. PASS.
- [ ] **Step 6: commit.**

### Task 12: installer writes the runtime password; root writes the owner secret files

Decision 2026-12-13: the installer and `concord-selfhost up` run as the operator, not root.

**Files:** modify `install-selfhost.sh:846-950` (writer, fresh-host check, summary),
`selfhost-db-roles.sh` (`init-secrets`, `selfhost_db_roles_require`),
`scripts/tests/test-install-selfhost.sh`, `infrastructure/deploy/tests/test-selfhost-db-roles.sh`,
`.gitignore` (`.env.pre-db-roles`).

- [ ] **Step 1: failing tests.**
  - Installer: the generated `.env` has `POSTGRES_PASSWORD=owner-password-in-secret-file` and a
    64-hex `POSTGRES_APP_PASSWORD`; the installer prints names only, writes no secret file and no
    `.env.pre-db-roles`; an existing `${CONCORD_DB_DIR}/secrets` makes the fresh-host check refuse
    before any question; the summary prints `sudo <path>/selfhost-db-roles.sh init-secrets` as a
    step before `up`. Both "rendered Compose UDP publications" checks pass with the overlay.
  - `init-secrets` (as the operator uid and as root): refuses a non-root caller with the sudo line
    and writes nothing; creates `secrets` 0700; fresh install: a new 64-hex owner password
    (`owner-password` uid 70, `owner-pgpass` uid 10006, both 0400), `.env` byte-identical; existing
    install: the back-fill (byte copy, marker, appended runtime password, the operator still owning
    `.env`); re-runs change nothing, fix a wrong mode or owner, refuse other content, symlinks and
    hard links; no password on any argument vector (PATH shims record argv).
  - `up`: refuses before starting anything, with the same line, while the files or the marker are
    missing; passes once prepared.
- [ ] **Steps 2-4:** run (FAIL), implement, run (PASS) in the Linux runner.
- [ ] **Step 5: commit.**

### Task 13: restore accepts pre-upgrade backups

**Files:** modify `infrastructure/deploy/selfhost-backup.sh` (`_restore_stage_jwt_secret`,
`:253-290`) and `infrastructure/deploy/tests/test-selfhost-backup.sh`.

- [ ] **Step 1: failing tests.**
  - Archive without `POSTGRES_APP_PASSWORD` and with the real owner password, current `.env` with
    the marker and one canonical `POSTGRES_APP_PASSWORD`, `owner-password` equal to the archived
    value: accepted; the staged `.env` keeps the current lines.
  - The same with `owner-password` different from the archived value: refused (exit 2).
  - Both with `POSTGRES_APP_PASSWORD` and different values: refused. Archive with it, current
    without: refused. Two lines or an `export` form in the current `.env`: refused.
  - After `cp -p .env.pre-db-roles .env`, the archive matches under the unmodified byte rule.
  - Restore still ends with `main up`, whose stub runs migrate then ensure; restore makes no ensure
    call itself. Backup output is unchanged (no secret file archived).
  - **Amended 2026-12-13:** restore runs as root for every archive. A non-root `restore` (with or
    without `--json`) is refused before any call and prints `restore must be run as root (use
    sudo):` and the exact `sudo .../concord-selfhost restore ARCHIVE --confirm` line; argument
    refusals still come first. As root it reads `owner-password` itself, never on argv or output.
- [ ] **Steps 2-4:** implement and run. Expected: PASS.
- [ ] **Step 5: commit.**

### Task 14: release acceptance, fresh-host assertions and the upgrade lane

**Files:** modify `.github/workflows/selfhost-release-acceptance.yml`,
`scripts/release/admit-selfhost-acceptance.py`, `scripts/release/run-selfhost-acceptance-guest.sh`,
`infrastructure/deploy/tests/selfhost-acceptance.py`, `infrastructure/deploy/tests/test_selfhost_acceptance.py`,
and the shell test `test-selfhost-release-acceptance.sh`.

The workflow runs only by `workflow_dispatch` on protected `main` (`:3-27`), so this task's checks
run on the next release candidate after merge; the PR-time evidence is Task 6 and the manual run
in Task 15.

- [ ] **Step 1: failing unit tests** (`test_selfhost_acceptance.py`, `test-selfhost-release-acceptance.sh`):
  - admission of two build runs into two output directories, and a refusal when the previous tag
    does not sort below the candidate (new `--previous-of <candidate tag>` check in the admitter);
  - the guest runner's new upgrade mode takes both admitted bundles, and its argument checks
    refuse a missing or swapped bundle;
  - the harness's fresh-install checks: `\du concord_app` shows no elevated attribute, and
    `CREATE TABLE` as `concord_app` (password on stdin, inside the postgres container) returns `42501`;
  - the harness's upgrade scenario, step by step, against a recorded transcript.
- [ ] **Step 2: implement.**
  - Workflow: a new required input `previous_build_run_id` and a second job, `upgrade-host`, with
    the same guard, permissions and guest preparation as `fresh-host`, which stays unchanged. It
    admits both builds, then runs the guest in upgrade mode and uploads its own evidence artifact.
  - Upgrade scenario: install the previous release, seed users, servers and messages through the
    API, record counts, take a backup, update to the candidate by the archive procedure
    (`docs/runbooks/selfhost-archive-update.md`), run `concord-selfhost up` and `health`; check
    counts, `\du`, the `42501` refusal, that `.env` holds only the marker and the secret files are
    0400; run `up` again and check `login unchanged` and an unchanged `schema_migrations`; restore
    the pre-upgrade backup on the upgraded release and check `health`.
- [ ] **Step 3:** run the unit and shell tests. Expected: PASS.
- [ ] **Step 4: commit.** After merge, record both jobs' release-candidate results on #220.

### Task 15: runbooks and final gate

- [ ] Update docs: `selfhost-backup-restore.md` gets "Migrations 000220-000221 (database roles)":
  what the update does, the secret files and their owners, the four-step rollback (check out the
  previous release, `cp -p .env.pre-db-roles .env`, restore, `ALTER ROLE concord_app NOLOGIN
  PASSWORD NULL`), the restore exception, deleting `.env.pre-db-roles`, `\du` checks;
  `selfhost-quickstart.md` (Fresh installation, Updating); `selfhost-archive-update.md` (the
  exception to the rule at `:391-393`); `.claude/rules/domains/migrations.md` (`:1137`, and the
  rights-derived mode); `CHANGELOG.md`.
- [ ] Run clean: `shellcheck infrastructure/deploy/*.sh infrastructure/deploy/concord-selfhost infrastructure/deploy/tests/*.sh`;
  `semgrep --config auto infrastructure/deploy scripts/release .github/workflows/selfhost-release-acceptance.yml`;
  `go test ./... -count=1`.
- [ ] Manual check on a disposable host: install the latest release, seed data, check out the PR
  head, run `concord-selfhost up` and `health`, compare counts, run `up` again (`login unchanged`,
  `schema_migrations` unchanged), confirm `\du`, the DDL refusal and the secret files, then restore
  a pre-upgrade backup on the upgraded release. Attach the output to the PR.
- [ ] Open a draft PR with `Closes #220` and run `/dev-lifecycle` Phase 4 onward.

## Shared files (conflict watch)

`infrastructure/deploy/concord-ctl.sh` is the shared controller and the likeliest collision. Also:
`docker-compose.selfhost.yml`; `infrastructure/deploy/install-selfhost.sh`, `concord-selfhost`,
`selfhost-backup.sh`, `selfhost-storage.sh`; `services/control-plane/cmd/server/main.go`,
`admin_opsmetrics_reader.go`; `internal/database/opsmetrics_reader.go`;
`internal/loginfamily/targets.go`, `revocation.go`; `internal/testhelpers/testdb/*`;
`migrations/README.md`; `CLAUDE.md` counts; `CHANGELOG.md`;
`.github/workflows/selfhost-release-acceptance.yml`, `scripts/release/admit-selfhost-acceptance.py`,
`scripts/release/run-selfhost-acceptance-guest.sh`, `infrastructure/deploy/tests/selfhost-acceptance.py`.
The companion issue edits several of these after this work lands.

Migration numbers 000220 and 000221 are claimed by this work. Re-check the latest number before
the PR 1 push.
