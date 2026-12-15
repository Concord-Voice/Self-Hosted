# Split control-plane database roles for self-host installs: design

- Issue: #220 (chore: upgrade existing self-host installs to the split control-plane database roles)
- Intended path: `docs/superpowers/specs/2026-12-11-220-selfhost-cp-database-roles-design.md`
- Status: Phase 2 draft, revision 3 (open questions decided 2026-12-11; see §9 and "Review notes")
- Related: #88 (PostgreSQL major-version upgrade path), #75 (versioned installer bundle), #74
  (fresh-host installer acceptance), and #612 for a non-superuser owner (Q1),
  filed and worked in the same batch

## 1. Problem

Every self-host control plane (CP) connects to PostgreSQL as `concord`. That is the role the
Postgres image creates from `POSTGRES_USER`, so it is the cluster's bootstrap superuser. The CP
applies schema migrations at startup on that same connection. So the serving process holds DDL,
owns every object and has superuser rights. The design wants the opposite: a runtime role that
can only read and write tables, and an owner role that is used only to apply migrations.

What the code does today:

- `docker-compose.yml:10-12` creates `concord`; `docker-compose.yml:251` and
  `docker-compose.production.yml:180` give the CP `postgres://concord:${POSTGRES_PASSWORD}@postgres:5432/concord`.
  `infrastructure/docker/postgres/init/01-replication.sql:4` gives it REPLICATION.
- `docker-compose.selfhost.yml` is added only in the self-host contract mode (`concord-ctl.sh:224-226`,
  `docker-compose.selfhost.yml:2-5`); the default contract mode and the dev stack never load it.
  It already marks the CP as self-host (`INSTANCE_TYPE: self-hosted`, `:32`).
- `main.go:138` reads `MIGRATIONS_MODE` (`""`, `apply` or `verify`, `main.go:1472-1481`), and
  `:173-184` applies migrations (`internal/database/postgres.go:90-93`) unless it is `verify`.
  Verify mode also leaves the reader stopped and the metrics routes unbound (`main.go:191-204`,
  `:646-648`); it is the blue/green standby mode (`concord-ctl.sh:5785-5791`), not a serving mode.
- The CP runs privileged role statements: `opsmetrics_reader.go:260` and `:410` run `ALTER ROLE`
  (`:410` mints `VALID UNTIL 'infinity'`), `:452` calls `pg_terminate_backend`, `:527-532` reads
  `pg_authid`. It creates a temp table at runtime (`internal/loginfamily/targets.go:266-279`, used
  at `targets.go:85,148,171,217,239` and `revocation.go:191`).
- Three migrations grant to `current_user`: `000077_admin_auth.up.sql:67` (used by
  `internal/admin/audit.go:159` `SET LOCAL ROLE`), `000159…up.sql:8` and `000189…up.sql:122`.
- The CP image builds `server`, `migrate-media` and `mfa-rekey` (`Dockerfile:49-50`) and runs as
  uid 10006 (`Dockerfile:65`, `:87`). A self-host install has no `migrate` binary and no Postgres
  port (`.claude/rules/domains/migrations.md:1137`).
- **CP start sites.** `concord-selfhost up` (`:555`) runs `guarded_ctl rebuild` in the self-host
  mode (`concord-selfhost:81-90`); with no scope (`concord-ctl.sh:7025-7027`) it calls
  `rebuild_unscoped` (`:7221-7222`), which starts the dependencies and calls
  `voice_enforcement_rollout_deploy` (`:6361`): drain (`:2963-2966`), then start (`:2968-2969`).
  Also: the scoped `rebuild control-plane` (drain `:7287-7290`, start `:7291`); the scoped
  CP-plus-media branch (`:7235`); `control_plane_bluegreen_home_back` (`:5913-5920`), whose
  drained fallback may meet a pending migration (`:5924-5926`); and
  `activity_history_start_control_plane` (`:1903-1904`), reached by `activity-history-activate`
  and `-rollback` (`concord-selfhost:556-560`), which may select a different image.
- The installer is fresh-host only (`install-selfhost.sh:849-852,1114,1122`,
  `selfhost-storage.sh:502-515`). Existing installs update by running the new release's
  `concord-selfhost up`, through `selfhost-update.sh:68-82` (backup first at `:68-69`; its
  rollback text at `:79-81` comes from the previous release) or the archive procedure
  (`docs/runbooks/selfhost-archive-update.md`).
- **Restore requires a byte-identical environment.** `_restore_stage_jwt_secret`
  (`selfhost-backup.sh:253-290`; `selfhost-archive-update.md:391-393`) refuses unless the archived
  and current `.env` match apart from `JWT_SECRET`. Restore runs `pg_restore --clean --if-exists
  --no-owner --single-transaction` as `concord` on the container's local socket (`:433-435`), then
  `main up` (`:464`). Backup dumps the same way (`:150-151`). Neither needs the owner password.
- `concord-selfhost:77-80`: the installer is the sole canonical `.env` writer. The compose wrapper
  unsets `POSTGRES_PASSWORD` from the shell, so `.env` is its only source (`selfhost-storage.sh:316-324`).
- `main` holds no runtime role, grants or wrappers. The latest migration is `000216_voice_soft_presence`.

Precedent: the account-key authority splits its roles and keeps database passwords out of `.env`,
in 0400 files owned by the reading uid (`selfhost-authority.sh:222-224`, `:341-347`;
`docker-compose.authority.yml:18-24`), read through `POSTGRES_PASSWORD_FILE` (`:39`) and a
`passfile=` DSN (`:108`), mounted as Compose secrets (`:120-130`), with migrations in a one-shot
`authority-owner` profile job (`:15-16`, `selfhost-authority.sh:372-376`).

## 2. Requirements

| # | Requirement | Basis |
|---|---|---|
| R1 | Split the roles. The runtime role gets table read/write only: no DDL, no object ownership, no CREATEROLE, no TEMPORARY. The migrating role stays the owner of every object. | Issue #220 Problem |
| R2 | Role names, per database: NOLOGIN group `concord_rt_<sha(db)>` holds every runtime grant. LOGIN identity `concord_app_<sha(db)>` is a member of it. The owner-only `runtime_role_registry` records each role's oid; a pre-existing role it does not record is refused (55000). `database.RuntimeRoleNames` derives the names. The owner stays `concord`, so live databases need no ownership change in #220. | Issue #220 Scope; Q1 |
| R3 | The CP's privileged calls go through owner-owned `SECURITY DEFINER` wrappers that take no input. | Issue #220 Scope |
| R4 | The migrations never set LOGIN or a password, and never change `concord_app`'s LOGIN or password on a re-run. The deploy tooling sets them. Migrations hold no credential material. | `.claude/rules/migrations.md` §Security |
| R5 | In the self-host mode, migrations run as the owner in a one-shot step before every CP start that can change the schema. The CP only checks the schema version. | Issue #220 Scope; `docker-compose.authority.yml:15-16` |
| R6 | The CP container must never be able to read the owner credential. The owner credential lives in a 0400 secret file, not in `.env`. | Issue #220 Security Considerations; Q4 |
| R7 | The default contract mode and the dev stack keep their current behaviour (CP as `concord`, startup migrations, `POSTGRES_PASSWORD` in `.env`). | `docker-compose.selfhost.yml:2-5` |
| R8 | Every backup taken before the upgrade stays restorable, on the upgraded release and, after the documented rollback step, on the previous release. | `selfhost-backup.sh:253-290`; `selfhost-update.sh:79-81` |
| R9 | Every finding is fixed in this work or a companion PR worked now. Nothing is deferred. | Project review policy |


> **Role names (decided after review).** The runtime roles are per database, named per database like the operations metrics reader (000088), with `<sha>` the first 32 lowercase hex digits of the SHA-256 of the database name in UTF-8 (`left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32)`; the reader keeps its MD5 name): the group is `concord_rt_<sha(database name)>` and the login identity is `concord_app_<sha(database name)>`. 000220 records the oid of each role it creates in the owner-only table `runtime_role_registry` and refuses (SQLSTATE 55000) a pre-existing role with a derived name that the registry does not record with the same oid. A role comment is not used as proof of ownership: any role with CREATEROLE can set one. Fixed cluster-wide names would let one database adopt roles another database created, and a cluster commonly holds several app databases (a development database beside its test databases). In this document `concord_rt` and `concord_app` are short for the derived names. `internal/database.RuntimeRoleNames(db)` is the one function that derives them; for the self-host database `concord` they are always `concord_rt_7a039460d488c46aab1a70265bf960d0` and `concord_app_7a039460d488c46aab1a70265bf960d0`. The runtime DSN and the login-role ensure step use the login name from that function, never a fixed name. The audit role is per database too: 000220 creates `concord_admin_rt_<sha(database name)>` with 000077's grants in this database only, the runtime group holds SET on it, and `internal/admin` adopts it with `set_config('role', ..., true)`. Its only members are this database's runtime group and the owner; any other member, a peer database's runtime group included, is refused (55000). Review considered keeping 000077's cluster-wide `concord_admin_rt` and admitting peer groups under tighter conditions (no ADMIN or INHERIT option, the marker's database exists, the peer group's only member is its login role). That was rejected: a peer database's login role can connect here through PUBLIC's default CONNECT, SET the shared role, and write this database's `admin_users`, and none of those conditions stops it. The shared role keeps its 000077 grants and no runtime role may be a member of it. The runtime roles hold no privilege on any other database.

## 3. Design

The work ships as two PRs under #220. PR 1 changes no deploy behaviour, so it can be reviewed
and merged first. Moving ownership off the bootstrap superuser is #612 (Q1).

### 3.1 PR 1: roles, grants and wrappers in the database

This section fixes the content of the two migrations: object names, SQLSTATEs and check order.

**Migration `000220_cp_runtime_role`** (000217-000219 are held by another open change). Idempotent compare-then-write in `DO`
blocks, in the style of `000077:54`:

- **Roles.** Create `concord_rt` as `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  NOBYPASSRLS`. Create `concord_app` with the same attributes and `PASSWORD NULL` only when it does
  not exist. On a re-run, re-pin only the attributes that are never legitimate on the runtime
  identity (`SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION`, `BYPASSRLS`). Never touch
  `concord_app`'s LOGIN, password or `VALID UNTIL` (R4). Catch `duplicate_object` for concurrent
  databases on one cluster.
- **Memberships.** Grant `concord_rt TO concord_app WITH INHERIT TRUE, SET TRUE`. Grant
  `concord_admin_rt TO concord_rt WITH INHERIT FALSE, SET TRUE`, so the audit `SET LOCAL ROLE`
  (`audit.go:159`) works through the chain. Fail closed (`55000`) on ADMIN OPTION or on any other
  grantor's membership.
- **Reach checks.** Refuse (`55000`) when `concord_app` can reach a role outside
  `{concord_app, concord_rt, concord_admin_rt}`. Predefined roles count. Also refuse when it can
  reach a role with any elevated attribute, or a database owner or grant-option holder.
- **Schema.** `REVOKE CREATE ON SCHEMA public FROM PUBLIC`.
- **Grants.** `GRANT CONNECT, TEMPORARY ON DATABASE <current> TO concord_rt` (000221 removes
  TEMPORARY again). Grant USAGE on schema `public`, SELECT/INSERT/UPDATE/DELETE on all tables,
  USAGE/SELECT on all sequences. Then `ALTER DEFAULT PRIVILEGES FOR ROLE <owner> IN SCHEMA public`
  with the same sets, so later migrations need no grant lines.
- **Carve-outs** (the complete list):
  - `REVOKE INSERT, UPDATE, DELETE ON schema_migrations FROM concord_rt`. A writer that lowers the
    recorded version would make the owner replay up-files.
  - `REVOKE INSERT, UPDATE, DELETE ON admin_audit_log FROM concord_rt`. The audit log is
    append-only through `SET LOCAL ROLE concord_admin_rt` (000077).
  - A fail-closed check by effective privilege, not by ACL entry: no role that `concord_app`
    reaches may hold INSERT, UPDATE, DELETE or TRUNCATE on `schema_migrations`, or UPDATE,
    DELETE or TRUNCATE on `admin_audit_log`, from any source (direct, PUBLIC or predefined role).
    INSERT and UPDATE are checked with `has_any_column_privilege`. Failure is `55000`.
  - Tables whose rules come from triggers (the accountguard tables, the login-family evidence
    tables from `000194`) need no carve-out: triggers fire for every role, and the runtime owns
    nothing, so it cannot drop or disable them. Each gets a test that the runtime still hits the
    trigger refusal.
- **Large objects.** `REVOKE EXECUTE ON FUNCTION pg_catalog.lo_creat(integer),
  pg_catalog.lo_create(oid), pg_catalog.lo_from_bytea(oid, bytea) FROM PUBLIC`. A REVOKE on a
  `pg_catalog` function by a non-owner only warns, so a check after it fails closed (`55000`) if
  `concord_app` or any role it reaches can still execute one of the three.
- **`current_user` re-grants.** Re-grant the three `current_user` grants (`000077:67`,
  `000159:8`, `000189:122`) to `concord_rt` by name. Leave the `current_user` grants in place.
- **Wrappers.** `SECURITY DEFINER` functions owned by the owner, each with
  `SET search_path = pg_catalog, public, pg_temp`, EXECUTE revoked from PUBLIC and granted only to
  `concord_rt`: `concord_rt_ops_reader_disable()`, `concord_rt_ops_reader_enable()` (returns a
  CSPRNG password and never raises `SQLERRM`), `concord_rt_ops_reader_terminate()` and
  `concord_rt_ops_reader_password_is_null()`. Each acts only on the role name derived from
  `md5(current_database())` (`opsmetrics_reader.go:192`).
- **Down.** Drops the wrappers and default privileges and revokes the grants. It drops the roles
  only when no other database on the cluster still uses them. If `concord_app` has LOGIN, the
  down only strips grants and keeps the role.

**Migration `000221_cp_runtime_reach_hardening`**:

- No TEMPORARY for the runtime: `REVOKE TEMPORARY ON DATABASE <current> FROM PUBLIC, concord_rt`,
  then fail closed (`55000`) if any role `concord_app` reaches still has TEMPORARY. A temp relation
  or type can shadow a name that an owner-rights trigger resolves.
- No UPDATE on sequences (`setval` would rewind the `000159` version sequence). No TRIGGER,
  TRUNCATE or REFERENCES on any relation, including through default ACLs.
- Pin `search_path = pg_catalog, public, pg_temp` on every function in `public`.
- **Bounded reader credential (accepted 2026-12-11).** Redefine `concord_rt_ops_reader_enable()`
  to mint the reader with `VALID UNTIL now() + 1 day` instead of `'infinity'`, and add
  `concord_rt_ops_reader_renew()`, which moves `VALID UNTIL` to now + 1 day and refuses (`55000`) a
  reader that cannot log in, so a renewal never revives a disabled credential. A reader minted
  before the upgrade keeps `'infinity'` until the first renewal bounds it.
- Down restores only what 000220 granted, restores the 000220 `enable` body and drops `renew`.

**Go changes:**

- `internal/loginfamily/targets.go`, `revocation.go`, `types.go`: no temp table. `Targets` keeps
  the ascending list of locked family IDs; the subset check is a binary search; former temp-table
  joins take a `uuid[]` parameter (`= ANY($n)`). Delete `prepareTargetStorage` and
  `authorityState.targetsReady`. Lands in PR 1 with 000221, or captures fail `42501`.
- `internal/database/opsmetrics_reader.go`: the `ALTER ROLE` (`:260`, `:410`),
  `pg_terminate_backend` (`:452`) and `pg_authid` read (`:527-532`) become wrapper calls. Enable's
  result must match `^[0-9a-f]{96}$`; errors never wrap the `pq.Error`; logs map `55000`/`42501` to
  fixed reasons. `RenewOpsMetricsReaderLogin` calls renew and returns one constant error.
- `cmd/server/admin_opsmetrics_reader.go`: while the reader is enabled, an hourly loop calls
  `RenewOpsMetricsReaderLogin`, stops on disable or shutdown, and retries a failure next tick.
- `internal/testhelpers/testdb`: `SetupTestDB` returns a `concord_app` pool, bootstrapping its
  LOGIN on the owner pool (the only place a test derives that password). Fixtures needing more
  privilege use a new `testdb.AdminDB`, moved there by a scripted codemod in its own commit.

### 3.2 PR 2: deploy, install and upgrade

**Migrations mode, derived from rights (Q3).** No new `MIGRATIONS_MODE` value and no new flag.
In its default mode (`""` or `apply`) the CP first probes whether its role can run migrations:
`rolsuper`, or CREATE on schema `public` plus membership in the owner of `schema_migrations` (when
that table exists). If it can, it applies, as today, so the default contract mode and the dev
stack do not change (R7). If it cannot, it verifies the schema is current and refuses to start
otherwise, and otherwise runs as a live CP (reader reconciled, metrics routes bound). A probe
error refuses the start with a fixed line. `verify` keeps its standby meaning (`:5785-5791`).

**CP `migrations apply`** (Q2): a new subcommand next to `migrations status` (`main.go:1500-1530`).
It reads `DATABASE_URL` directly and calls `database.RunMigrations`, prints one fixed status line,
never echoes the DSN, and on a database ahead of the image exits non-zero with `schema ahead of
this image`, changing nothing. Unlike `cmd/migrate` (`cmd/migrate/main.go:15`), it loads no dotenv
file and no full configuration. No new binary is built.

**Credentials (Q4), self-host mode only.**

- Runtime: a new `.env` variable, `POSTGRES_APP_PASSWORD`, 64 hex characters from `gen_secret`
  (`install-selfhost.sh:311`).
- Owner: moves out of `.env` into two 0400 files under `${CONCORD_DB_DIR:-/etc/concord-db}/secrets`,
  written like the authority's (`selfhost-authority.sh:222-224`): `owner-password` (uid 70, for the
  postgres entrypoint's `POSTGRES_PASSWORD_FILE`, read only on an empty volume) and `owner-pgpass`
  (uid 10006, `postgres:5432:concord:concord:<pw>`, for the migrate job's `passfile=`, which `lib/pq`
  v1.12.3 honours). `.env` keeps `POSTGRES_PASSWORD` only as the fixed non-secret marker
  `owner-password-in-secret-file`, because the unchanged base files interpolate
  `${POSTGRES_PASSWORD:?}` (`docker-compose.yml:11,251`, `docker-compose.production.yml:180`)
  before the overlay merges. The overlay replaces every rendered use of it.

**Compose.** All changes go in `docker-compose.selfhost.yml`; the base files do not change (R7).

- `postgres`: `POSTGRES_PASSWORD: ""` plus `POSTGRES_PASSWORD_FILE: /run/secrets/cp_owner_password`
  and that secret. The image ignores an empty variable and refuses two non-empty ones, so a missed
  override fails closed.
- `control-plane`: `DATABASE_URL: postgres://concord_app:${POSTGRES_APP_PASSWORD:?POSTGRES_APP_PASSWORD must be set}@postgres:5432/concord?sslmode=disable`
  (`environment` merges by key). No `MIGRATIONS_MODE`, no owner secret, no marker.
- `control-plane-migrate`: the CP's image expression, profile `cp-migrate`, `restart: "no"`, only
  the `concordvoice-data` network, no ports, `command: ["./main", "migrations", "apply"]`, the
  production hardening keys restated (`no-new-privileges:true`, `cap_drop: [ALL]`, json-file
  limits; anchors do not cross files), `DATABASE_URL:
  postgres://concord@postgres:5432/concord?sslmode=disable&passfile=/run/secrets/cp_owner_pgpass`
  and that secret. Started with `docker compose run --rm --no-deps`.
- Top-level `secrets:` maps the two names to the files.

**The migrate-and-ensure step.** `selfhost_cp_migrate_and_ensure` in
`infrastructure/deploy/selfhost-db-roles.sh` (sourced by `concord-ctl.sh`), a no-op unless
`ACTIVITY_HISTORY_CONTRACT_MODE=selfhost`:

1. `postgres` up and ready (`pg_isready`).
2. `compose --profile cp-migrate run --rm --no-deps control-plane-migrate`. A non-zero exit returns
   non-zero with `selfhost-db-roles: migrate failed`, and the caller does not start the CP.
3. **Login ensure.** `infrastructure/deploy/selfhost-scram-verifier.py` (stdlib) computes a
   SCRAM-SHA-256 verifier for `POSTGRES_APP_PASSWORD` read from stdin. The step reads
   `rolcanlogin` and `rolpassword` for `concord_app` with `psql -U concord` on the container's
   local socket, recomputes with the stored salt and iterations, and only on a difference sends
   `ALTER ROLE concord_app LOGIN PASSWORD '<verifier>'` on stdin, never argv. PostgreSQL stores a
   pre-encrypted SCRAM string as-is, so the cleartext never reaches the server. It logs
   `selfhost-db-roles: login unchanged` or `… login updated`, names only.

**Call sites.** After the drained check, immediately before every self-host CP start that can run
a new image or meet a pending migration:

- `voice_enforcement_rollout_deploy`, between `:2966` and `:2968`: covers `concord-selfhost up`
  (`:6361`, `postgres` already started) and the scoped CP-plus-media branch (`:7235`).
- The scoped CP branch, between `:7290` and `:7291`.
- `control_plane_bluegreen_home_back` (`:5913`), before its `up`. After a normal cutover it applies
  nothing; on the resume's drained fallback it applies the pending migration. A failure goes
  through `control_plane_bluegreen_fail home-not-ready` and keeps the cutover marker.
- `activity_history_start_control_plane` (`:1903`), on the image the selector chose.
  **Image-age refusal (accepted 2026-12-11):** if that image cannot run `migrations apply` or
  reports `schema ahead of this image`, the start is refused through the existing failure handling
  (`:2108`, `:2150`). A CP that cannot migrate cannot serve on a schema that does not match it.

The green standby (`:5785-5791`) does not call the step; it keeps `-e MIGRATIONS_MODE=verify` and
connects as the runtime role. Every other CP-image site with `DATABASE_URL` (`control_plane_cli`
`:747`, `:759`; privacy defaults `:1917`; `mfa-rekey`; `migrate-media`) runs as the runtime role
and is tested; one that needs DDL uses the migrate service.

**Root prepares the secret files (DECIDED 2026-12-13).** The installer and `concord-selfhost up`
run as the operator, not root, and the operator cannot create files owned by uid 70 or 10006. So
one root-only subcommand writes them: `sudo infrastructure/deploy/selfhost-db-roles.sh
init-secrets` (root check and refusal as in `selfhost-security-event-logging.sh`). It:

1. refuses a symlinked, non-regular or group/other-readable `.env`, a `.env` directory that other
   users can write, and a `POSTGRES_PASSWORD` or `POSTGRES_APP_PASSWORD` line that is missing (the
   former), duplicated or in `export` form;
2. creates `${CONCORD_DB_DIR:-/etc/concord-db}/secrets` (0700, root; a wrong mode is fixed, a
   symlink or another owner is refused);
3. takes the owner password: on a fresh install (`POSTGRES_PASSWORD` is the marker) a new CSPRNG
   value, or the one already in `owner-password` on a re-run; on an existing install (the real
   owner password in `.env`, no `POSTGRES_APP_PASSWORD`) the current value, after copying `.env`
   byte for byte to `.env.pre-db-roles` (0600, the operator's owner, published without
   replacement and never overwritten; it must be gitignored). That is the one-time back-fill;
4. writes `owner-password` and `owner-pgpass` (0400, owned as above, staged and renamed). An
   existing file is kept: a wrong mode or owner is fixed; other content, a symlink or a hard link
   is refused;
5. when `.env` lacks the marker or `POSTGRES_APP_PASSWORD`, stages `.env` with the marker and one
   appended `POSTGRES_APP_PASSWORD=<64 hex, CSPRNG>` line (0600, the operator still owning it) and
   publishes it by atomic rename, with the installer's writer rules. No other line changes.

It never prints a password and never puts one on argv. Files go before `.env`, so a crash between
them leaves a state a re-run completes; a finished run changes nothing. The invariant comment at
`concord-selfhost:77-80` names it as the only other `.env` writer. The cluster's `concord`
password does not change.

**`up` fails closed.** `concord-selfhost up` calls `selfhost_db_roles_require` before
`guarded_ctl rebuild`, so before it starts anything. Until `.env` holds the marker and one
canonical `POSTGRES_APP_PASSWORD`, the secrets directory exists and (where the caller can search
it) both files exist, it refuses and prints the exact `sudo … init-secrets` line. On a prepared
host the directory is root-only, so the operator's check sees the directory, not the files; Docker
refuses a missing secret file in any case.

**Fresh install.** `write_env_file` writes the marker and `POSTGRES_APP_PASSWORD` from `gen_secret`
(`install-selfhost.sh:873,913`) with the shared writer rules, and writes no secret file. The
installer's fresh-host check also refuses an existing secrets directory, and its summary prints the
same `sudo … init-secrets` line as a step before `up`. Fresh and upgraded installs then converge
through one code path: `init-secrets`, then `up` with the migrate-and-ensure step. If the secrets
directory is lost while the database volume stays, `init-secrets` would write a new owner
password that the existing cluster does not know, and the migrate step would fail to log in; the
runbook says to restore the directory from the host backup instead.

**Backup and restore (R8).**

- *Backups.* Unchanged. A dump holds no role passwords, and restore writes into the existing
  cluster, so the owner secret files are not archived.
- *Pre-upgrade backup, restored on the upgraded release.* `_restore_stage_jwt_secret` gains one
  one-way exception. When the archived `.env` has no `POSTGRES_APP_PASSWORD` line, the current
  `.env` has exactly one canonical `POSTGRES_APP_PASSWORD` line and the marker as its
  `POSTGRES_PASSWORD`, and the archived `POSTGRES_PASSWORD` value equals the `owner-password`
  file, the comparison ignores those two lines and the staged `.env` keeps the current ones. When
  both `.env` files have the variable, they must match byte for byte, as today. Every other
  combination is refused. Restore then runs `pg_restore` and `main up` (`:464`), which runs the
  migrate-and-ensure step: `schema_migrations` was rolled back, so 000220/000221 re-apply, and the
  ensure step sets the login from the current `.env`. Restore makes no ensure call of its own.
- *Restore runs as root.* **Amended 2026-12-13:** `restore` reads the root-only `owner-password`
  file itself (never on argv, never printed), so one path serves pre- and post-upgrade archives.
  A non-root caller is refused after argument checks and before any other step, with the exact
  `sudo .../concord-selfhost restore ARCHIVE --confirm` line, in the style of `init-secrets`.
  Its final `up` and `health` do not run as root: restore runs them with `runuser -u` as the
  owner of the deploy directory (`stat`), with that user's home, so nothing they create (the
  deploy lock included) becomes root-owned. If that owner is root or cannot be read or named,
  restore refuses, before it writes anything, and says to give the directory to the user who
  runs `up`.
- *Rollback to the previous release.* The previous release's restore requires byte-identical
  environments and reads the owner password from `.env`, so the rollback is: (1) check out the
  previous release; (2) `cp -p .env.pre-db-roles .env`; (3) run that release's
  `restore backups/<name> --confirm`; (4) as the owner, `ALTER ROLE concord_app NOLOGIN PASSWORD
  NULL`. The secret files stay and are unused. The runbook and the failure note list these steps.
- *What a rolled-back database still holds.* `pg_restore --clean` drops and recreates only the
  objects in the dump. Objects that 000220/000221 created and the pre-upgrade dump does not name
  stay: the wrappers, the default privileges and the schema and large-object revokes. The roles
  are cluster-wide and stay; `concord_app` keeps LOGIN until step (4). The previous release
  connects as `concord` and ignores them. A re-upgrade reaches the same state (tested); its
  back-fill finds the secret files with matching content and accepts them.

## 4. Out of scope

- Moving object ownership off the bootstrap superuser and refusing a superuser or owner CP. This
  is #612 (Q1), filed and worked in this batch, not deferred.
- Dropping REPLICATION from `concord` (`01-replication.sql:4`). Self-host runs no replica.
- TLS to Postgres and `pg_hba` changes.
- Any change to the default contract mode or the dev stack (R7).
- The #88 major-version upgrade. #220 only leaves a helper (`selfhost-db-roles.sh`) #88 can call.

## 5. Acceptance criteria (from the issue, unchanged)

1. A fresh install's CP role cannot run DDL (`CREATE TABLE` fails).
2. Upgrading an existing install keeps all data, and a second run is a no-op.
3. The self-host contract tests pass.
4. Docs to update: the self-host install and upgrade runbooks, and the `deployment` rules file if
   it describes self-host roles.
5. Quality gate: CI green; Semgrep clean.

AC notes: AC4 — this repo has no `deployment` rules file and none of `.claude/rules/` describes
self-host roles, so the rules go in `.claude/rules/domains/migrations.md` and `domains/tests.md`.
AC2 — "no-op" means no role, grant, password or secret-file write and no migration applied (`up`
still restarts the stack); evidence before merge is the PR-runnable upgrade test (§7) and a manual
disposable-host upgrade attached to the PR, and after merge the new `upgrade-host` job (Q5) repeats
it on every release candidate. AC3 — the `infrastructure/deploy/tests/test-selfhost-*.sh` suites
and `scripts/tests/test-install-selfhost.sh`, all run by `pr-ci.yml`. `main` has no runtime role
(§1), so PR 1 is part of this issue's work.

## 6. Security considerations

- Least privilege (OWASP A01) and misconfiguration (A05): the runtime role has no DDL, owns
  nothing, cannot create roles, temp objects or large objects, and reaches no predefined role.
- The owner credential is in no `.env` and no environment variable. Only `postgres` and
  `control-plane-migrate` mount it, as 0400 files owned by their reader uids (contract-tested).
- The runtime password never reaches the server in clear (pre-hashed SCRAM verifier) or argv.
  Logs name variables only (`install-selfhost.sh:844-845`).
- `.env.pre-db-roles` holds the owner password in clear, like the old `.env`. It is 0600, and the
  runbook says to delete it once no pre-upgrade backup is still needed.
- Wrappers take no input, pin `search_path` and act only on the derived reader role; the reader
  credential lasts one day and is renewed; the reach checks fail closed.
- Until #612 lands, the owner is still the bootstrap superuser, so the migrate job
  holds superuser rights while it runs.

## 7. Test strategy

- Migration tests (`internal/database/migration_000220_test.go`, `…000221…`), test first: role
  attributes; memberships and options; `CREATE TABLE` refused as `concord_app` (`42501`); zero
  `pg_class` rows owned by the runtime; no CREATEROLE; each carve-out plus the effective-privilege
  check (a column INSERT grant on `schema_migrations` makes a re-run fail `55000`); each
  trigger-guarded table still refuses the runtime; the three large-object functions refused;
  `CREATE` on `public` refused; up, down, up; a re-run with pre-existing roles (elevated
  attributes re-pinned; LOGIN, password and `VALID UNTIL` unchanged); a re-run after a
  pg_restore-style rollback that leaves wrappers and default ACLs in place.
- Wrappers: happy and error path each, on the runtime pool (enable's bounded `VALID UNTIL`, renew
  refusing a NOLOGIN reader). Login-family: existing tests on the runtime pool; `CREATE TEMP TABLE`
  fails `42501`.
- CP: the rights probe (owner → apply; runtime → verify plus live duties; error → refusal);
  `MIGRATIONS_MODE` still accepts only `""`, `apply`, `verify`; `migrations apply` usage, refusal,
  `schema ahead of this image`, no DSN in stderr; the renewal loop's interval and stop.
- PR-runnable upgrade test (AC2 before merge), in `internal/database`: migrate a fresh database to
  000216 as the owner, seed rows with existing fixtures, record per-table counts, apply
  000220-000221, run the ensure SQL with a verifier from `selfhost-scram-verifier.py`, connect as
  `concord_app`, compare counts and refuse `CREATE TABLE`. Run apply and
  ensure again: no migration applied, `rolpassword` and `schema_migrations` unchanged.
- Shell tests (stubbed `docker`, as in `test-selfhost-update.sh`; `pr-ci.yml` globs them): the
  back-fill (byte copy, secret files' content, modes and owners, marker swap, append, idempotency,
  a crash between files and `.env`, conflicting files refused); login ensure writes once; each
  call site runs drain, migrate, ensure, `up`, and a migrate failure stops before `up`; the
  default mode runs none of it; the standby still passes `MIGRATIONS_MODE=verify`; restore accepts
  a pre-upgrade archive only when its `POSTGRES_PASSWORD` equals `owner-password`, refuses the
  other combinations, and the old byte rule accepts it after `cp .env.pre-db-roles .env`.
- `selfhost-scram-verifier.py` reproduces the RFC 7677 vector. The installer test checks the
  marker and `POSTGRES_APP_PASSWORD`, that the installer writes no secret file, that an existing
  secrets directory refuses a fresh install, and the printed `init-secrets` line. The
  `init-secrets` tests run as the operator uid (refusal, modes) and as root (owners 70 and 10006,
  the operator keeping `.env`), and check that no password reaches an argument vector.
- Compose contract test: in the self-host render the CP has a `concord_app` URL, no owner secret
  and no `MIGRATIONS_MODE`; only `postgres` and `control-plane-migrate` mount an owner secret; the
  marker is in no rendered value; `postgres` has an empty `POSTGRES_PASSWORD` plus the `_FILE`
  variable. The render without the overlay is unchanged.
- Release acceptance (each release candidate, after merge): the fresh-host job checks `\du` and
  the `42501` refusal; the new `upgrade-host` job (Q5) installs the previous release, seeds data,
  upgrades, compares counts, runs `up` again (`login unchanged`), checks `.env` holds only the
  marker, and restores the pre-upgrade backup on the upgraded release.
- Manual (before merge): the same upgrade on a disposable host, output attached to the PR.

## 8. Docs to update

- `docs/runbooks/selfhost-backup-restore.md`: a "Migrations 000220-000221 (database roles)"
  section: what the update does, the owner secret files, the four-step rollback, the restore
  exception, deleting `.env.pre-db-roles`, and `\du` checks.
- `docs/runbooks/selfhost-quickstart.md` (Fresh installation, Updating),
  `docs/runbooks/selfhost-archive-update.md` (the environment rule's one-way exception).
- `services/control-plane/migrations/README.md` rows for 000220 and 000221.
- `.claude/rules/domains/migrations.md`: replace the `current_user` grant assumption; new tables
  are covered by default privileges; no runtime temp tables; the self-host install now has a
  migrate step (corrects `:1137`); the CP derives apply or verify from its role's rights.
- `.claude/rules/domains/tests.md`: runtime pool and `AdminDB`.
- `docs/architecture.md` (database roles), `CLAUDE.md` Key Counts, `CHANGELOG.md`.
- `concord-selfhost:8` ("Migrations auto-run at startup") and `:77-80` (the `.env` writer invariant).

## 9. Open questions (all decided 2026-12-11)

- **Q1.** Move ownership to a non-superuser owner? **DECIDED 2026-12-11:** not in #220; a
  companion issue worked in this batch adds a NOSUPERUSER owner login role owning all objects, a
  one-shot superuser step for the migrations that need it followed by a re-own, and a CP that
  refuses to start as a superuser or as the owner. #220 keeps `concord` as the owner (R2).
- **Q2.** `./main migrations apply` or `cmd/migrate` in the image? **DECIDED 2026-12-11:**
  `./main migrations apply`; no separate `cmd/migrate` binary (§3.2).
- **Q3.** Name of the new `MIGRATIONS_MODE` value? **DECIDED 2026-12-11:** no new value and no
  flag. The CP derives apply or verify from whether its role can run DDL (§3.2). The overlay sets
  no `MIGRATIONS_MODE`; the existing `verify` stays for the blue/green standby only.
- **Q4.** Owner credential in a 0400 secret file? **DECIDED 2026-12-11:** yes, in the authority
  layout (`selfhost-authority.sh:222-224`, `:341-347`; `docker-compose.authority.yml:18-24`), with
  the installer, back-fill and restore changes in §3.2. **Amended 2026-12-13:** the installer and
  `up` run as the operator, so the root-only `selfhost-db-roles.sh init-secrets` writes the files
  and performs the back-fill; `up` refuses with that line until it has run (§3.2).
- **Q5.** Upgrade lane in release acceptance? **DECIDED 2026-12-11:** yes, in addition to the
  PR-runnable Go upgrade test. `selfhost-release-acceptance.yml` gains a second job,
  `upgrade-host`, and an input `previous_build_run_id`. Both builds go through
  `admit-selfhost-acceptance.py`, which already requires each tag's source to be an ancestor of
  the workflow's `main` (`admit-selfhost-acceptance.py:74-86`); the job also requires the previous
  tag to sort below the candidate. The existing `fresh-host` job is unchanged.

Also accepted 2026-12-11: the image-age refusal on activity-history activate and rollback
(§3.2 Call sites) and the 1-day reader credential with the CP renewal loop (§3.1).

- **Placeholder (DECIDED 2026-12-11):** the self-host env file keeps the literal, non-secret value `owner-password-in-secret-file` for `POSTGRES_PASSWORD`; the real owner password exists only in the 0400 secret files. The contract test proves the placeholder reaches no rendered service.
- **Standby mode (DECIDED 2026-12-11):** the existing `MIGRATIONS_MODE=verify` stays for the blue/green standby; only the proposed `external` value is dropped.

## Review notes

Revision 2 applied a verified review of revision 1 (every CP start site, restorable pre-upgrade
backups, overlay-only runtime URL, no runtime temp table, PR-runnable AC2 evidence). Revision 3
records the 2026-12-11 decisions in §9.
