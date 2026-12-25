# Account-Authority Enroll New Accounts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An account created while the authority client is configured can enroll its E2EE key with the authority after sign-in, and a fence keeps the local key from diverging from the enrolled one.

**Architecture:** Migration 000260 adds `account_key_bindings` and a `BEFORE INSERT OR UPDATE` fence trigger on `public_keys`. A stdlib-only leaf package, `internal/keystatus`, owns the application side of the binding (marker, refusal, supersede, the read fragment). The authority side lives in the client: the `enroll_new` precondition in `sign/txsign` writes `pending`, an outbox `Receipts` hook verifies the committed answer through `Live.VerifyPublished` before it writes `active`, and a sweep re-verifies inconclusive receipts. A new package, `internal/authorityclient/enroll`, holds the route backend, the receipt and the sweep. `internal/api` reaches it only through the `users.AuthorityEnroller` interface.

**Tech Stack:** Go (stdlib `database/sql`, `crypto/sha512`, `sync`), `lib/pq`, `gin`, `stretchr/testify`, PostgreSQL 16 (plpgsql trigger), squawk.

**Spec:** `docs/superpowers/specs/2026-12-22-authority-enroll-new-design.md` (decisions 1-24). The spec is the design authority. Do not reopen a decision; where this plan picks a name or a code the spec leaves open, the plan says so.

## Global Constraints

- Migration files: `services/control-plane/migrations/000260_account_key_bindings.up.sql` and `.down.sql`. Both open with `SET LOCAL lock_timeout = '3s';`. No backfill.
- Status values: `unenrolled`, `pending`, `active`, `blocked`, `superseded`, `suspended` (reserved, never written). Read-only extra value: `missing`. The bound set is `pending`, `active`, `blocked` (decision 21).
- Receipt values: `none`, `unverified`, `superseded`, `verified`, `refused`. Blocked reasons: `credential_moved`, `key_moved`, `receipt_mismatch`, `request_conflict`.
- The precondition writes `pending` with receipt `none`. Only an inconclusive verdict writes `unverified`, so the sweep's index holds only rows that need it. The receipt hook is wired before the worker starts (Task 12), so no final answer is ever recorded without it.
- Route: `POST /api/v1/users/me/keys/enrollment`, `AuthRequired`, `RateLimitByUser(redis, 3, 1*time.Minute)`. Answers carry `{"error": <message>, "code": <code>}` as the users package does today. Codes: `authority_not_configured` (404), `authority_enroll_not_eligible` (403), `authority_enroll_pending` (409), `authority_already_enrolled` (409), `authority_request_conflict` (409), `authority_enroll_key_mismatch` (422), `authority_unavailable` (503), `authority_busy` (503). `PUT /users/me/keys` gains 409 `authority_key_bound`.
- Every new transaction locks `users` first. After `users` the order is `authority_outbox`, then `account_key_bindings`, then `user_keys`, then `public_keys` (spec § 6). The submit, the receipt and the sweep run `SET LOCAL lock_timeout = '3s'` first. A lock timeout is SQLSTATE `55P03`.
- Bounds: `Worker.Deliver` from the route gets 5 s. The sweep takes at most 16 bindings per tick.
- Log classes: `enroll_submitted` (info), `enroll_receipt_unverified` (warn), `enroll_receipt_superseded` (warn), `enroll_receipt_orphan` (info), `enroll_sweep` (error). Each line carries `request_id` and `class`, never an account id, a key, a digest or error text.
- Reason codes: `authority_enroll_receipt_refused` (`security_control`/`denied`/`critical`), `authority_key_binding_blocked` (`security_control`/`denied`/`medium`), `authority_key_binding_superseded` (`security_control`/`success`/`high`). `EvidenceRef` is the request id. No event carries an account id.
- No new environment variable. With the client unset the route answers 404 and sign-up writes no marker.
- `internal/api` and `cmd/account-authority` reach no package under `internal/authorityclient`. `cmd/server` may reach `sign/txsign`, `sign/internal/cak` and `sign/internal/authz` (txsign's own tree), and never `sign/relaysign` or `authority/store`. `authority/signer` is admitted only through `sign/internal/cak`, and the guard pins that `cak` is its only server importer and that `signer` imports only the standard library and `authoritycontract` (spec § 9). `internal/authorityclient/enroll` never imports `outbox`.
- Protected paths: `internal/authorityclient/`, `internal/authority/`, `internal/auth/`, `internal/oauth/`, `internal/securityevent/`, `internal/middleware/`, `.claude/repo-config.json`. Edit them only with the Edit and Write tools, never with a shell interpreter, `sed` or a heredoc. Create new files under them only with the names this plan gives. `internal/middleware/` is read, never edited.
- Database tests: the executor supplies `DATABASE_URL` (control plane) and `AUTHORITY_TEST_DATABASE_URL` (the in-process authority). Never write a credential or a URL into a file or a command. Run every database test with `-p 1`.
- Go commands run from `services/control-plane`. Unit: `go test -race -count=1 ./internal/<pkg>/...`. Database: the same with `-p 1`.
- Public repository: no private tracker numbers, no hosted product and no competitor names in code, comments, commits or docs.

## Review Focus

1. **Two submits for one account under different request ids, at once.** The binding's `FOR UPDATE` serializes them. The second must answer 409 `authority_enroll_pending` and store no outbox row (Task 8, `TestEnrollNewSecondRequestWaitsAndRefuses`).
2. **A session whose token carries an old credential epoch.** `GuardTx` refuses before any binding read. The route must answer 401 and store nothing (Task 11, `TestEnrollStaleEpochIs401`).
3. **The client is unset after an account went `pending`.** The route answers 404, and `ReplaceMyKeys` must still answer 409 (Task 4, `TestReplaceMyKeysRefusedWhilePendingWithClientUnset`).
4. **A body that is too large, not JSON, or not base64.** The route answers 400 and stores nothing, and never echoes the input (Task 13, `TestEnrollMyKeyRefusesBadBodies`).
5. **More than 16 inconclusive receipts.** Each sweep pass touches `updated_at`, so two ticks cover 17 rows and none starves (Task 12, `TestSweepRotatesPastTheBatch`).

---

## Batch A: schema and leaf

### Task 1: Migration 000260, the binding table and the fence trigger

**Files:**
- Create: `services/control-plane/migrations/000260_account_key_bindings.up.sql`
- Create: `services/control-plane/migrations/000260_account_key_bindings.down.sql`
- Test: `services/control-plane/internal/database/migration_000260_test.go` (new, `package database_test`)

**Interfaces:**
- Produces: table `account_key_bindings` with exactly the columns of spec § 4; function `account_key_binding_fence()`; trigger `account_key_binding_fence` on `public_keys`; partial index `idx_account_key_bindings_unverified`.
- Named CHECKs (the tests match on these names): `account_key_bindings_unenrolled_shape`, `account_key_bindings_bound_shape`, `account_key_bindings_active_shape`, `account_key_bindings_blocked_reason_shape`, `account_key_bindings_epoch_digest_len`.
  - `bound_shape`: status in the bound set implies `realm_id`, `request_id`, `intent_digest`, `root_digest`, `ek_binding_digest`, `key_version` and `credential_epoch_digest` are all NOT NULL.
  - `epoch_digest_len`: `credential_epoch_digest IS NULL OR octet_length(credential_epoch_digest) IN (0, 48)`.

- [ ] **Step 1: Write the failing tests.** Use `setupOwnerDB` and `migrationReadFile`, in the shape of `migration_000255_afterburner_test.go`. Each refusal runs in its own transaction that the test rolls back.
  - `TestMigration000260RoundTrip`: down, then up, then down, then up. The table, function and trigger exist after each up and are gone after each down.
  - `TestMigration000260DownRefusesWhileBound`: one row per status `pending`, `active`, `blocked`. Each down fails with SQLSTATE `23001` (`restrict_violation`). Controls: rows in `unenrolled` and `superseded` only, and an empty table, both let the down drop everything.
  - `TestMigration000260DownLocksBeforeItChecks`: tx B inserts a `pending` row and stays open. The down starts in a goroutine and waits on its `LOCK TABLE`. After 200 ms B commits. The down must fail with `23001`, and the table must still exist.
  - `TestMigration000260ShapeChecks`: a table of bad rows, one per CHECK, each refused with `23514` and the constraint name. Controls: one good row per status.
  - `TestFenceRefusesUnderBound`: for each of `pending`, `active`, `blocked`: an UPDATE of `public_key`, one of `key_version`, one of `user_id`, and a second INSERT for the user each fail with `23001` and message exactly `account_key_binding_fence`. The error text holds no key bytes.
  - `TestFenceHoldsUnderReplica`: the same UPDATE under `SET LOCAL session_replication_role = replica` still fails.
  - `TestFencePassesControls`: the same writes pass under `unenrolled`, `superseded`, and no binding row. An UPDATE of only `created_at` passes under `active`.
  - `TestFencePassesADemoteInTheSameTransaction`: in one transaction, UPDATE the binding from `active` to `superseded`, then UPDATE `public_keys`. It commits.
  - `TestFenceWaitsOutAnUncommittedTransition`: tx A moves a binding from `unenrolled` to `pending` and holds it. tx B updates the key and blocks. A commits; B fails with `account_key_binding_fence`. (A plain read without `FOR SHARE` would let B pass.)
  - `TestFenceCannotBeDisabledByTheRuntimeRole`: through `testhelpers.SetupTestDB`'s runtime role, `ALTER TABLE public_keys DISABLE TRIGGER account_key_binding_fence` fails with `42501`.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/database/... -run 'TestMigration000260|TestFence'` fails: the migration files do not exist.
- [ ] **Step 3: Write the up migration.**
  - `SET LOCAL lock_timeout = '3s';`, then `CREATE TABLE` exactly as spec § 4, with the named CHECKs above.
  - `CREATE INDEX idx_account_key_bindings_unverified ON account_key_bindings (updated_at) WHERE status = 'pending' AND receipt = 'unverified';`
  - `CREATE FUNCTION account_key_binding_fence() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp SET lock_timeout = '3s'`. Not `SECURITY DEFINER`. It reads `status` of `NEW.user_id` (and on UPDATE also `OLD.user_id`) `FOR SHARE`. It refuses with `RAISE EXCEPTION 'account_key_binding_fence' USING ERRCODE = 'restrict_violation'` as spec § 4 lists.
  - `CREATE TRIGGER account_key_binding_fence BEFORE INSERT OR UPDATE ON public_keys FOR EACH ROW EXECUTE FUNCTION account_key_binding_fence();` then `ALTER TABLE public_keys ENABLE ALWAYS TRIGGER account_key_binding_fence;` (the spec names 000189; the statement form in the tree is in 000208 and 000215).
  - A header comment says: apply before the binary; grants come from default privileges (000229); nothing is granted to `current_user`.
- [ ] **Step 4: Write the down migration** in the shape of `000258_authority_outbox.down.sql`: `SET LOCAL lock_timeout = '3s';`, a `to_regclass(format('%I.account_key_bindings', current_schema()))` guard, `LOCK TABLE … IN ACCESS EXCLUSIVE MODE` before the check, `RAISE … USING ERRCODE = 'restrict_violation'` while any row is in the bound set, then drop the trigger, the function and the table, in that order. The header comment states the `force 260` recovery of spec § 4.
- [ ] **Step 5: Run the tests and see them pass.** Then lint from the repository root: `squawk services/control-plane/migrations/000260_account_key_bindings.up.sql` prints no violation.
- [ ] **Step 6: Mutations.** Revert each after it goes red.
  - Read the binding without `FOR SHARE`: `TestFenceWaitsOutAnUncommittedTransition` goes red.
  - Drop `'blocked'` from the trigger's bound set: the `blocked` row of `TestFenceRefusesUnderBound` goes red.
  - Remove `ENABLE ALWAYS`: `TestFenceHoldsUnderReplica` goes red.
  - Move the down's `LOCK TABLE` after the check: `TestMigration000260DownLocksBeforeItChecks` goes red (the down drops the table).
- [ ] **Step 7: Commit.** `git add services/control-plane/migrations/000260_account_key_bindings.*.sql services/control-plane/internal/database/migration_000260_test.go`, message `feat(migrations): add account_key_bindings and the public_keys fence`.

### Task 2: The `internal/keystatus` leaf package

**Files:**
- Create: `services/control-plane/internal/keystatus/keystatus.go`
- Test: `services/control-plane/internal/keystatus/keystatus_test.go` (unit), `services/control-plane/internal/database/keystatus_integration_test.go` (database; `keystatus` imports only the standard library, so its database test lives with the migration tests), `services/control-plane/internal/keystatus/leaf_test.go` (import guard)

**Interfaces:**
- Produces (all ids are canonical UUID strings; the package imports only the standard library):
  - `type Status string` with `Missing`, `Unenrolled`, `Pending`, `Active`, `Blocked`, `Superseded`, `Suspended`
  - `func (s Status) Bound() bool`, true for `Pending`, `Active`, `Blocked`
  - `const Select = "COALESCE(b.status, 'unenrolled')"`: the column the reads select, joined as `LEFT JOIN account_key_bindings b ON b.user_id = pk.user_id`
  - `func EpochDigest(epoch sql.NullString) []byte`: `[]byte{}` for NULL or `""`, else SHA-384 of the epoch text (`crypto/sha512.Sum384`)
  - `var ErrBound = errors.New("keystatus: the key is bound to an authority enrollment")`
  - `func MarkRegisteredTx(ctx context.Context, tx *sql.Tx, userID string) error`: INSERT `(user_id, status, registered_at)` = `(userID, 'unenrolled', NOW())`
  - `func RefuseIfBoundTx(ctx context.Context, tx *sql.Tx, userID string) error`: reads the status `FOR SHARE`; `ErrBound` when bound
  - `func RefuseIfBound(ctx context.Context, db *sql.DB, userID string) error`: the same read on the pool, no lock
  - `func SupersedeTx(ctx context.Context, tx *sql.Tx, userID string) (requestID string, superseded bool, err error)`: locks the binding `FOR UPDATE`; a bound row becomes `superseded`, request fields kept, `updated_at = NOW()`
  - `func StatusOf(ctx context.Context, db *sql.DB, userID string) (Status, error)`: no row is `Unenrolled`

- [ ] **Step 1: Write the failing tests.**
  - `TestBoundSet`: `Bound()` is true for exactly the three bound statuses.
  - `TestEpochDigest`: NULL and `""` give a non-nil empty slice; `"e1"` gives the 48 bytes of `sha512.Sum384([]byte("e1"))`.
  - `TestKeystatusImportsOnlyTheStandardLibrary` (`leaf_test.go`): `go list -f '{{join .Imports " "}}' ./internal/keystatus` from the module root; every import has no dot in its first path element. Positive control: the list holds `database/sql`.
  - Database (`keystatus_integration_test.go`): `TestMarkRegisteredWritesUnenrolledWithMarker`; `TestRefuseIfBoundTx` (one row per status: refused for the bound three, passes for `unenrolled`, `superseded` and no row); `TestRefuseIfBoundPool` (same table); `TestSupersedeKeepsRequestFields` (an `active` row becomes `superseded`, the request id is returned and kept, an `unenrolled` row returns `superseded == false` and is unchanged); `TestStatusOf`.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/keystatus/...` fails to build.
- [ ] **Step 3: Implement `keystatus.go`.** The SQL is constants. `RefuseIfBoundTx` and `RefuseIfBound` share one query text and differ only by the `FOR SHARE` suffix.
- [ ] **Step 4: Run them and see them pass.**
- [ ] **Step 5: Mutations.** Add `Superseded` to `Bound()`: `TestBoundSet` and `TestRefuseIfBoundTx` go red. Import `github.com/google/uuid` in `keystatus.go`: the leaf test goes red. Return `nil` for a NULL epoch: `TestEpochDigest` goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(keystatus): add the key binding status leaf package`.

Do not add `keystatus` to `.protected_patterns` here. The executor's allowlist does not list these files, so the pattern lands last, in Task 17.

### Verification point A

- [ ] `go test -race -count=1 -p 1 ./internal/database/... ./internal/keystatus/...` is green.
- [ ] `go vet ./...` and `golangci-lint run ./internal/keystatus/...` are clean.
- [ ] `git status` shows only the files of Tasks 1-2 committed and nothing staged.

## Batch B: the `public_keys` writers

### Task 3: The registration marker at sign-up

**Files:**
- Modify: `services/control-plane/internal/auth/pending.go` (`PendingRepo` gains `authorityConfigured bool`; `Promote` calls the marker after the `public_keys` INSERT)
- Modify: `services/control-plane/internal/auth/handlers.go` (`func (h *Handler) SetAuthorityConfigured(on bool)`, which sets `h.pending.authorityConfigured`)
- Modify: `services/control-plane/internal/oauth/handler.go` (`HandlerDeps.AuthorityConfigured bool`, kept on `Handler`; `createSSOUser` calls the marker after its `public_keys` INSERT and returns errCode `binding_insert_failed` on failure)
- Modify: `services/control-plane/internal/api/oauth_wiring.go` (passes the flag into `HandlerDeps`)
- Modify: `services/control-plane/internal/api/router.go` (`RouterDependencies.AuthorityConfigured bool`; `authHandler.SetAuthorityConfigured(dependencies.AuthorityConfigured)`)
- Test: `services/control-plane/internal/auth/registration_marker_test.go`, `services/control-plane/internal/oauth/registration_marker_test.go` (both database tests)

**Interfaces:**
- Consumes: `keystatus.MarkRegisteredTx` (Task 2).
- Produces: `RouterDependencies.AuthorityConfigured`. `cmd/server` sets it in Task 14 to `authorityConfig != nil`. That equals the spec's `running != nil`: `startup.Start` returns a handle exactly when the config is set, and a start error stops the server.

- [ ] **Step 1: Write the failing tests.**
  - `TestPromoteWritesTheMarkerWhenConfigured`: with the flag on, a promoted user has one binding row, `unenrolled`, `registered_at` set, receipt `none`.
  - `TestPromoteWritesNoMarkerWhenUnset`: flag off, no row.
  - `TestPromoteFailsWhenTheMarkerFails`: the test creates a `BEFORE INSERT` trigger on `account_key_bindings` that raises, and drops it in cleanup. `Promote` returns an error, and no `users`, `user_keys` or `public_keys` row exists for the email.
  - `TestCreateSSOUserWritesTheMarkerWhenConfigured`, `TestCreateSSOUserWritesNoMarkerWhenUnset`, `TestCreateSSOUserFailsWhenTheMarkerFails` (errCode `binding_insert_failed`, nothing left behind). Drive `createSSOUser` inside a transaction as `handler_integration_test.go` does.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/auth/... ./internal/oauth/... -run 'Marker'`
- [ ] **Step 3: Implement.** Sign-up sends nothing to the authority.
- [ ] **Step 4: Run them and see them pass,** then the whole `auth`, `oauth` and `api` packages.
- [ ] **Step 5: Mutations.** Call the marker before the `public_keys` INSERT in `Promote` and swallow its error: `TestPromoteFailsWhenTheMarkerFails` goes red. Ignore the flag in `createSSOUser`: the unset test goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(auth): write the registration marker at sign-up`.

### Task 4: `ReplaceMyKeys` answers 409 while bound

**Files:**
- Modify: `services/control-plane/internal/users/handlers.go` (`replaceMyKeysCoordinated`)
- Test: `services/control-plane/internal/users/key_binding_integration_test.go` (new)

**Interfaces:**
- Consumes: `keystatus.RefuseIfBound`, `keystatus.RefuseIfBoundTx`, `keystatus.ErrBound` (Task 2).
- Produces: `const errCodeAuthorityKeyBound = "authority_key_bound"`; the answer `409 {"error": "Your key is enrolled with the account authority and cannot be replaced yet", "code": "authority_key_bound"}`.

- [ ] **Step 1: Write the failing tests.** Drive `PUT /api/v1/users/me/keys` through `testhelpers.SetupTestServer`, with a binding row the test inserts.
  - `TestReplaceMyKeysRefusedWhileBound`: one sub-test per bound status. 409 with the code. `public_keys`, `user_keys` and `users.credential_epoch` are unchanged, and the MFA charge counter (the fail-closed step-up budget key in Redis) did not move.
  - `TestReplaceMyKeysAllowedWhenNotBound`: `unenrolled`, `superseded` and no row all succeed as today.
  - `TestReplaceMyKeysTxRefusalWithoutPreCheck`: a test seam (`var preCheckBinding = keystatus.RefuseIfBound`) replaced by a no-op still yields 409, from the transaction check.
  - `TestReplaceMyKeysRefusedWhilePendingWithClientUnset` (Review Focus 3): the test server runs with no enroller; a `pending` row still gets 409.
  - `TestChangePasswordMovesTheCredentialEpoch`: `POST /me/password` changes `users.credential_epoch` and touches no `public_keys` row, under an `active` binding. The receipt's check depends on this.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/users/... -run 'TestReplaceMyKeys|TestChangePasswordMoves'`
- [ ] **Step 3: Implement.**
  - First line of `replaceMyKeysCoordinated`, before the password check and the MFA charge: `preCheckBinding(ctx, h.db, senderID.String())`. Only `ErrBound` refuses; any other error falls through.
  - Right after `lockCredentialUserTx`: `keystatus.RefuseIfBoundTx`. On `ErrBound`, `fenceOp.Rollback`, then 409. Any other error is the existing 500 path.
- [ ] **Step 4: Run them and see them pass,** then `go test -race -count=1 -p 1 ./internal/users/...`.
- [ ] **Step 5: Mutations.** Remove the transaction check: `TestReplaceMyKeysTxRefusalWithoutPreCheck` goes red, and the trigger answers 500 instead. Move the pre-check after `chargeDangerousMFA`: the charge-counter assertion goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(users): refuse a key replacement while the key is bound`.

### Task 5: `RecoveryResetAccount` supersedes the binding

**Files:**
- Modify: `services/control-plane/internal/auth/handlers.go`:
  - `recoveryWork(..., supersede bool)` calls `recoveryWritesTx`, which with `supersede` calls `keystatus.SupersedeTx` before the ops loop. `recoveryWork` calls it after `BeginForcedSecurityClear`.
  - `recoveryPresenceResult` gains `SupersededRequestID string`.
  - `runRecoveryTransaction(c, senderID, recoveryUsedKey, errMsg, fenceOp, work) (recoveryPresenceResult, error)` carries the result. `executeRecoveryTransaction` keeps its error-only signature for the password reset.
  - `RecoveryResetAccount` passes `true`; `RecoveryResetPassword` passes `false` and ignores the result.
- Test: `services/control-plane/internal/auth/recovery_binding_test.go` (unit), `services/control-plane/internal/auth/recovery_binding_integration_test.go` (database)

**Interfaces:**
- Consumes: `keystatus.SupersedeTx` (Task 2).
- Produces: `result.SupersededRequestID`, non-empty only after a definite commit that superseded a binding. A nil error from `execRecoveryTx` is a definite commit (it calls `fenceOp.Commit` only then). Task 16 raises the event from it.

- [ ] **Step 1: Write the failing tests.**
  - `TestRecoveryResetAccountSupersedesABoundBinding` (integration): one sub-test per bound status. The reset succeeds, the binding is `superseded` with its request id kept, and `public_keys.key_version` moved by one. The trigger let the UPDATE pass.
  - `TestRecoveryResetAccountLeavesAnUnboundBinding`: `unenrolled` and no row are unchanged.
  - `TestRecoveryResetAccountRollsBackTheSupersede`: a later op in the list fails (a test trigger on `dm_channel_keys` that raises). The binding is still `active`.
  - `TestRecoveryResetPasswordMovesTheCredentialEpoch`: `credential_epoch` changes, `public_keys` and the binding do not.
  - `TestRecoveryWorkSupersedesBetweenClearAndOps` (unit, `recovery_binding_test.go`): parse `handlers.go` with `go/parser`. In `recoveryWritesTx`, the `keystatus.SupersedeTx` call sits inside an `if supersede` block, after the `BeginForcedSecurityClear` call and before the `range ops` loop. Positive control: all three nodes are found.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/auth/... -run 'TestRecoveryReset|TestRecoveryWork'`
- [ ] **Step 3: Implement.** Keep the lock order of spec § 6: users `FOR NO KEY UPDATE` (`lockMintUserTx`), the existing chain, binding `FOR UPDATE`, then `user_keys`, then `public_keys`.
- [ ] **Step 4: Run them and see them pass,** then all of `./internal/auth/...`.
- [ ] **Step 5: Mutations.** Call `SupersedeTx` after the ops loop: the first test goes red with `account_key_binding_fence`. Pass `supersede` true from `RecoveryResetPassword`: its test sees `superseded` and goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(auth): supersede the key binding on an account reset`.

### Verification point B

- [ ] `go test -race -count=1 -p 1 ./internal/auth/... ./internal/oauth/... ./internal/users/... ./internal/api/...` is green.
- [ ] The four writers of decision 6 are the only non-test `public_keys` writers besides `internal/testhelpers/testserver.go` (a manual grep now; Task 15 adds the scan).

## Batch C: reads and the trust seam

### Task 6: The key reads report `key_status`

**Files:**
- Modify: `services/control-plane/internal/users/handlers.go` (`GetPublicKey`)
- Modify: `services/control-plane/internal/members/handlers.go` (`ListMemberPublicKeys`; `MemberPublicKey` gains `KeyStatus string \`json:"key_status"\``)
- Test: `services/control-plane/internal/users/key_status_integration_test.go`, `services/control-plane/internal/members/key_status_integration_test.go`, `services/control-plane/internal/channels/freshness_binding_guard_test.go` (all new)

**Interfaces:**
- Consumes: `keystatus.Select` (Task 2).
- Produces: `GET /users/{user_id}/public-key` answers `{user_id, public_key, key_version, key_status}`. `GET /servers/{id}/member-public-keys` gives each member a `key_status`. The 404 and 409 answers are unchanged, so neither emits `missing`.

- [ ] **Step 1: Write the failing tests.**
  - `TestGetPublicKeyReportsEachStatus`: one row per status, plus no binding row (`unenrolled`). Every answer carries the key bytes.
  - `TestListMemberPublicKeysReturnsEveryMember`: five members, one per status `unenrolled`, `pending`, `active`, `blocked`, `superseded`. All five come back with key bytes and their status. The member count is five.
  - `TestKeyReadsTakeNoBindingLock`: tx A holds the binding `FOR UPDATE`; both reads answer within 1 s.
  - `TestFreshnessCheckNeverNamesTheBinding` (`freshness_binding_guard_test.go`): read every non-test `.go` file in `internal/channels`; none contains `account_key_bindings`. Positive control: `handlers.go` contains `recipientKeyFresh` and `currentPublicKeyVersionsTx`.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/users/... ./internal/members/... ./internal/channels/... -run 'KeyStatus|ReportsEachStatus|ReturnsEveryMember|TakeNoBindingLock|FreshnessCheck'`
- [ ] **Step 3: Implement.** Add `LEFT JOIN account_key_bindings b ON b.user_id = pk.user_id` and `keystatus.Select` to both queries. In the batch read, join after the `LATERAL` key row on `sm.user_id`. No `WHERE` on the status. `recipientKeyFresh` and `currentPublicKeyVersionsTx` stay byte-for-byte (decision 22).
- [ ] **Step 4: Run them and see them pass.**
- [ ] **Step 5: Mutations.** Add `AND b.status <> 'blocked'` to the batch read: `TestListMemberPublicKeysReturnsEveryMember` goes red. Add an `account_key_bindings` comment in `channels/handlers.go`: the guard goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(keys): report key_status on the key reads`.

### Task 7: `Live.VerifyPublished`, the trust seam

**Files:**
- Modify: `services/control-plane/internal/authorityclient/config.go` (`trustRead` gains `trust *ac.Trust`; `readTrust` sets it on every read that is not halted)
- Modify: `services/control-plane/internal/authorityclient/live.go` (`snapshot` gains `trust *ac.Trust`; `Live` gains `verifyMu sync.Mutex`; `take`, `apply` and `same` as below)
- Create: `services/control-plane/internal/authorityclient/verify.go`
- Test: `services/control-plane/internal/authorityclient/verify_test.go`
- Create: `services/control-plane/internal/testhelpers/authorityinproc/authorityinproc.go` (test helper, not protected)

**Interfaces:**
- Produces in `authorityclient`:
  - `type Verdict uint8` with `VerdictRefused` (the zero value), `VerdictVerified`, `VerdictInconclusive`, `VerdictSuperseded`
  - `func (l *Live) VerifyPublished(b ac.Bundle, realm, account string) Verdict`
  - `const SignalReceiptRefused = "receipt_refused"` and `const SignalBindingBlocked = "binding_blocked"`: the closed signals a receipt reports. `startup` maps them to events (Task 16).
- Produces in `authorityinproc` (test-only use):
  - `type Authority struct{ Realm *authoritytest.Realm; Store *store.Store }`
  - `func Start(t testing.TB, opts ...authoritytest.RealmOption) *Authority`: `authoritydb.Setup`, `SeedMeta`, `Realm.Install`, `store.Open` as `newTestStore` in `internal/authority/store/gate_integration_test.go` does, then seals the legacy population as `TestSealLegacy` does
  - `func (a *Authority) Submit(t testing.TB, body []byte) (status int, resp []byte)`: `a.Store.Submit`
  - `func (a *Authority) Routes() map[string]http.HandlerFunc`: `"POST /v1/transactions"` over `Submit`, for `authoritytest.NewSignerServer`
- Snapshot rule: every read that is not halted publishes its `Trust`, a signing-refused read included (security review: a refused read of N+1 must not leave N's `Trust` in force). A halted read or an outage (`unreadable`) publishes `nil`. `same` also compares the `trust` pointer, so a new good read is stored even when nothing else changed. `diff` reports no transition for a trust-only change.
- Mapping (from `chain.go` and `reason.go`): `ReasonOK` is `VerdictVerified`; `ReasonDelegationUnknown` and a nil `Trust` are `VerdictInconclusive`; `ReasonSupersededUncovered` is `VerdictSuperseded`; every other reason, `ReasonOKAcceptedPin` included, is `VerdictRefused`.

- [ ] **Step 1: Write the failing tests.** Bundles come from `authoritytest.EnrollNew` submitted to `authorityinproc`; the test builds `ac.Bundle` from the submit's positions plus `result` and `result_sig`, with `HeldStatus` empty. The `Live` is driven through `apply` as `live_test.go` does.
  - `TestVerdictMapping`: a table over every `ac.Reason` constant in `reason.go`, through an unexported `verdictFor(ac.Reason) Verdict`. The table must list every constant; a new reason fails it.
  - `TestVerifyPublishedVerifiesAFreshEnrollment`: `VerdictVerified`.
  - `TestVerifyPublishedBeforeAnyRead`: a `Live` fresh from `NewLive` gives `VerdictInconclusive`.
  - `TestVerifyPublishedWhileHalted`: after a halted read, `VerdictInconclusive`, and it stays so after a good read (the halt is sticky).
  - `TestVerifyPublishedNewDelegationNotYetRead`: the authority signs under N+1, the snapshot holds N: `VerdictInconclusive`.
  - `TestVerifyPublishedAfterARenewalSupersedes`: the result is signed under N, the snapshot holds a trust in which T7 calls N superseded (build it as `chain_test.go` builds a `superseded_uncovered` case): `VerdictSuperseded`.
  - `TestVerifyPublishedTamperedResultIsRefused`: flip one byte of `result`: `VerdictRefused`.
  - `TestVerifyPublishedConcurrentCallers`: 16 goroutines verify while another applies reads, under `-race`.
  - `TestTrustOnlyChangeReportsNoTransition`: two good reads of the same file give an empty `transition`.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/authorityclient/ -run 'TestVerdict|TestVerifyPublished|TestTrustOnly'` (needs `AUTHORITY_TEST_DATABASE_URL`).
- [ ] **Step 3: Implement.** `VerifyPublished` loads the snapshot once, returns `VerdictInconclusive` on a nil `Trust`, encodes `b`, and under `verifyMu` calls `ac.VerifyBundle(t, t.HighWater(), ac.GenesisHead(realm, account), enc, nil)`. Then run all of `./internal/authorityclient/` (the existing `live_test.go`, `reload_test.go` and `poll_test.go` must stay green).
- [ ] **Step 4: Run them and see them pass.** Also run `TestOnlyTheServerDependsOnTheClient`: `authorityinproc` is test-only, so it stays green.
- [ ] **Step 5: Mutations.** Map `ReasonDelegationUnknown` to refused: `TestVerifyPublishedNewDelegationNotYetRead` goes red. Keep the old `Trust` on a halted read: `TestVerifyPublishedWhileHalted` goes red. Drop `verifyMu`: the concurrent test goes red under `-race` (if `VerifyBundle` keeps no state on `t`, record that in the commit message and keep the mutex as the spec requires). Revert each.
- [ ] **Step 6: Commit.** `feat(authorityclient): verify published results against the newest good trust`.

### Verification point C

- [ ] `go test -race -count=1 -p 1 ./internal/authorityclient/... ./internal/users/... ./internal/members/... ./internal/channels/...` is green.
- [ ] `TestOnlyTheStartupCheckAndTheSigningTreeReadTheCAK` and `TestOnlyTheClientNamesTheOutboxTable` are green and unchanged.

## Batch D: sign and record

### Task 8: The `enroll_new` precondition in `sign/txsign`

**Files:**
- Create: `services/control-plane/internal/authorityclient/sign/txsign/enroll_new.go`
- Modify: `services/control-plane/internal/authorityclient/sign/txsign/txsign.go`:
  - the package doc: `enroll_new` is enabled; a precondition "may narrow req.Evidence and write its op's own state"
  - the `precondition` comment says the same
  - `preconditions` gains `ac.OpEnrollNew: enrollNew`
  - `var ErrRequestConflict = errors.New("txsign: the request id is stored for another intent")`; `TxSign` returns `fmt.Errorf("%w: %w", ErrRequestConflict, err)` when `outbox.CheckExisting` fails, so `outbox.ErrDigestMismatch` stays in the chain
  - `var ErrCAK = errors.New("txsign: the CAK cannot be read")`; `signBody` wraps a `keyFor` failure that is not a fence with it
- Test: `services/control-plane/internal/authorityclient/sign/txsign/enroll_new_test.go` (database; it uses the fixtures of `store_integration_test.go`)

**Interfaces:**
- Consumes: `keystatus.EpochDigest` (Task 2); the binding columns (Task 1).
- Produces, exported error variables only (the entry-point guard allows them):
  - `ErrEnrollShape`: not a `Submit`, not `send.LaneRegistration`, or no EK binding or device intent
  - `ErrEnrollNotEligible`: no binding row, or no marker
  - `ErrEnrollPending`: the binding is `pending`
  - `ErrAlreadyEnrolled`: `active`, `blocked`, `superseded` or `suspended`
  - `ErrEnrollKeyMismatch`: the EK binding names another account or realm, has generation other than 1 or an algorithm other than `ac.EKAlgRSAOAEP4096`, its digest is not `intent.EKBindingDigest`, or its key is not byte-equal to the `public_keys` row
  - unexported `func enrollNew(ctx context.Context, tx *sql.Tx, req *Request) error`
- `txsign.SignUpKeyVersion = 1`; the precondition and the challenge read `key_version` with the key and answer 403 `authority_enroll_not_eligible` when it is not 1 (decision 26), or when `registered_at` is more than 7 days old (decision 27).
- The precondition, in this order: shape; binding `FOR UPDATE`; status; EK binding fields; `public_keys` row `FOR SHARE`. Then it reads `mfa_enabled`, `password_login_disabled` and `credential_epoch` from the `users` row `GuardTx` already locked. It sets `req.Evidence` to decision 19: `Factors: []string{ac.FactorRegistration}`, `MFAEnrolled` = `mfa_enabled`, `PasswordLogin` = NOT `password_login_disabled`, `RecoveryWindowClear: 0`, `OperatorAssisted: 0`, `CredentialEpochDigest: keystatus.EpochDigest(credential_epoch)`. Last it moves the binding to `pending` with `realm_id`, `request_id`, `intent_digest` (`ac.Digest(intent)`), `root_digest` (`ac.KeyDigest(intent.CandidateRoot)`), `ek_binding_digest`, `key_version`, `credential_epoch_digest`, receipt `none`, `updated_at = NOW()`.

- [ ] **Step 1: Write the failing tests.** Build the client half with `authoritytest.(*Account).EnrollNew` (set `Account.ID` to the user id), clear its `CPAuthz`, `CPAuthzSig` and `CPEvidence`, and insert the user's `public_keys` row with the built `EKSPKI`. The `Live` is open, as in `TestTxSignSignsOnceOpen`.
  - `TestEnrollNewSignsAndWritesPending`: one outbox row, op `enroll_new`, lane registration. The binding is `pending` with every request field and receipt `none`. The stored `cp_evidence` decodes to the decision 19 values.
  - `TestEnrollNewEvidencePassesFloorREG`: run the stored body's evidence through the contract's floor check for `enroll_new` (`floor.go`); it passes. Control: drop the registration factor and it fails.
  - One refusal test per check, each with its passing control: `TestEnrollNewRefusesTheMainLane` (`ErrEnrollShape`), `TestEnrollNewRefusesNoMarker` and `TestEnrollNewRefusesNoBinding` (`ErrEnrollNotEligible`), `TestEnrollNewRefusesPending` (`ErrEnrollPending`), `TestEnrollNewRefusesEnrolled` (one sub-test each for `active`, `blocked`, `superseded`: `ErrAlreadyEnrolled`), `TestEnrollNewRefusesEKBindingFields` (account, realm, generation 2, digest: `ErrEnrollKeyMismatch`), `TestEnrollNewRefusesAnotherKey` (`ErrEnrollKeyMismatch`). Each refusal leaves no outbox row and the binding unchanged.
  - `TestEnrollNewRollsBackPendingWhenSigningFails`: `keyFor` returns an error. `TxSign` returns `ErrCAK`, no outbox row exists, and the binding is still `unenrolled` after rollback.
  - `TestEnrollNewSameIntentTwiceStoresOneRow`: the second call returns the stored row before the precondition (the binding is already `pending` and no `ErrEnrollPending` is returned).
  - `TestEnrollNewAnotherIntentSameIDIsAConflict`: `errors.Is(err, ErrRequestConflict)` and `errors.Is(err, outbox.ErrDigestMismatch)`.
  - `TestEnrollNewSecondRequestWaitsAndRefuses` (Review Focus 1): two transactions, two request ids, one account. The second blocks on the binding until the first commits, then returns `ErrEnrollPending`. One outbox row exists.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/authorityclient/sign/txsign/ -run 'TestEnrollNew'`
- [ ] **Step 3: Implement `enroll_new.go` and the `txsign.go` changes.** The existing tests that used a test-only enabled precondition keep it.
- [ ] **Step 4: Run them and see them pass,** then `go test -race -count=1 -p 1 ./internal/authorityclient/sign/...`, which runs `TestExportedFunctionsAreTheEntryPoints`, `TestEntryImporterAllowlists` and `TestOnlyTheTreeImportsTheCAK`.
- [ ] **Step 5: Mutations.** Read the binding without `FOR UPDATE`: `TestEnrollNewSecondRequestWaitsAndRefuses` goes red (two rows). Skip the generation check: the generation-2 row goes red. Write receipt `unverified`: `TestEnrollNewSignsAndWritesPending` goes red. Set `PasswordLogin` from the column without the NOT: the evidence assertion goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(txsign): enable enroll_new with its precondition`.

### Task 9: The outbox `Receipts` hook

**Files:**
- Create: `services/control-plane/internal/authorityclient/outbox/receipts.go`
- Test: `services/control-plane/internal/authorityclient/outbox/receipts_test.go` (database, `package outbox`)
- Modify: `services/control-plane/internal/authorityclient/outbox/worker.go` (`NewWorker`, `Worker`, `recordFinal`; `claimDue` stays byte-for-byte, because `internal/presencehook/invariant_guards_test.go` pins its source)
- Modify: `services/control-plane/internal/authorityclient/outbox/outbox_test.go`, `store_integration_test.go`, `services/control-plane/internal/authorityclient/startup/startup.go` (`newWorker` passes `outbox.Receipts{}` until Task 12)

**Interfaces:**
- Produces in `receipts.go`:
  - `type Receipt interface { Prepare(ctx context.Context, tx *sql.Tx, body []byte) (proceed bool, err error); Apply(ctx context.Context, tx *sql.Tx, body []byte, state string, outcome []byte) (signal string, err error) }`. Standard types only, so `enroll` satisfies it without importing `outbox`.
  - `type Receipts struct { ByOp map[string]Receipt; OnSignal func(Key, string) }`
  - `func ReadFinalTx(ctx context.Context, tx *sql.Tx, key Key) (op string, body []byte, o Outcome, err error)`: one plain `SELECT` with no lock. Pending is `ErrPending`, absent is `ErrNotFound`, and a stored outcome that fails `storedOutcomeHolds` is `ErrUnverifiedOutcome`.
- `func NewWorker(db *sql.DB, p Poster, onSecurityEvent func(Key, State), onError func(op string, err error), receipts Receipts) (*Worker, error)`: refuses a non-empty `ByOp` with a nil `OnSignal` or a nil `Receipt` value.
- `recordFinal`, for a row whose op has a receipt: read `op` and `body` with a plain `SELECT`; `Prepare`; `RecordOutcomeTx`; when it applied and `Prepare` returned `proceed`, `Apply`; commit. An error from `Prepare` or `Apply` rolls the whole transaction back and returns the error, so the row stays pending and is sent again. A non-empty signal goes to `OnSignal` once the record applied, even when the commit result is unknown, as the existing security-event rule does. A row whose op has no receipt records exactly as today.

- [ ] **Step 1: Write the failing tests** with a recording fake `Receipt`.
  - `TestReceiptRunsAroundTheRecord`: the fake sees `Prepare`, then (from inside `Apply`) the row already `committed` in the same tx. Order is `Prepare`, record, `Apply`.
  - `TestReceiptApplyErrorRollsBackTheRecord`: `Apply` fails. The row is still `pending`, and the next `Run` step sends it again (the fake poster counts two posts).
  - `TestReceiptPrepareFalseSkipsApply`: the record still applies.
  - `TestReceiptNotRunWhenAlreadyRecorded`: a second `Deliver` of a resolved row calls neither method.
  - `TestReceiptReachedByDeliverAndRun`: both entry points call it.
  - `TestReceiptSignalAfterApply`: `OnSignal` gets the key and the signal once.
  - `TestRowsWithoutAReceiptRecordAsBefore`: an op with no entry is recorded, and the fake is never called.
  - `TestReadFinalTx`: pending, absent, a committed row, and a row whose stored outcome names another request (`ErrUnverifiedOutcome`). `TestReadFinalTxTakesNoLock`: tx A holds the row `FOR UPDATE`; `ReadFinalTx` in tx B returns within 1 s.
  - `TestNewWorkerRefusesAReceiptWithoutASignalHook` in `outbox_test.go`, beside the existing nil-hook table.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/authorityclient/outbox/ -run 'TestReceipt|TestReadFinal|TestNewWorker|TestRowsWithout'`
- [ ] **Step 3: Implement.** Update every `NewWorker` caller to pass `Receipts{}`.
- [ ] **Step 4: Run them and see them pass,** then `go test -race -count=1 -p 1 ./internal/authorityclient/... ./internal/presencehook/...`.
- [ ] **Step 5: Mutations.** Run `Apply` in its own transaction after the commit: `TestReceiptApplyErrorRollsBackTheRecord` goes red. Call `Apply` when the record did not apply: `TestReceiptNotRunWhenAlreadyRecorded` goes red. Add `FOR UPDATE` to `ReadFinalTx`: the no-lock test goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(outbox): run an op's receipt in the record transaction`.

### Verification point D

- [ ] `go test -race -count=1 -p 1 ./internal/authorityclient/...` is green, including `dormancy_test.go` and `sign/imports_test.go`, both unchanged so far.
- [ ] `go build ./...` succeeds.

## Batch E: the `enroll` package and its wiring

### Task 10: The receipt

**Files:**
- Create: `services/control-plane/internal/authorityclient/enroll/receipt.go`
- Test: `services/control-plane/internal/authorityclient/enroll/receipt_test.go` (database; answers from `authorityinproc`)
- Create: `services/control-plane/internal/authorityclient/enroll/enroll.go` with only the package doc, `Runtime` and `New` (Task 11 adds the route backend)

**Interfaces:**
- Consumes: `Live.VerifyPublished`, `Verdict*`, `Signal*` (Task 7); the binding columns (Task 1); `ac.CheckCommitted`, `ac.DecodeResult`, `ac.DecodeDeviceResult`, `ac.DecodeSubmit`, `ac.DecodeIntent`, `ac.DecodeEKBinding`.
- Produces:
  - `type Runtime interface { Live() *authorityclient.Live; Logger() *slog.Logger; Deliver(ctx context.Context, accountID, requestID string) (state string, err error) }`. `Deliver` returns `"pending"` with a nil error while the row is pending.
  - `type Enroller struct` (unexported fields) and `func New(rt Runtime, db *sql.DB) (*Enroller, error)`, which refuses nil inputs
  - `func (e *Enroller) Prepare(ctx context.Context, tx *sql.Tx, body []byte) (bool, error)`: `SET LOCAL lock_timeout = '3s'`, decode the stored submit's intent, lock `users` `FOR SHARE`. No row: log `enroll_receipt_orphan` and return `false, nil`.
  - `func (e *Enroller) Apply(ctx context.Context, tx *sql.Tx, body []byte, state string, outcome []byte) (string, error)`: a thin wrapper over the unexported `applyTx`, which the sweep reuses
  - unexported `func bundleOf(s ac.Submit, c ac.Committed) ac.Bundle`: submit positions 3-15, then `Result`, `ResultSig`, `HeldStatus` nil
- `applyTx` locks the binding `FOR UPDATE` and does nothing unless it is `pending` under this request id with receipt `none` or `unverified`. Then it acts on the § 5.3 table, in this order for `committed`:
  1. `CheckCommitted`, then the verdict of `VerifyPublished(bundleOf(…), realm, account)`. Inconclusive: receipt `unverified`, warn `enroll_receipt_unverified`. Superseded: receipt `superseded`, warn `enroll_receipt_superseded`. Refused: `blocked`/`receipt_mismatch`, receipt `refused`, signal `SignalReceiptRefused`.
  2. Verified: the decision 15 field checks (result realm, account, request, op `enroll_new`, `seq` 1, state `active`; `intent_digest`; `ek_binding_digest` and the stored EK binding's generation 1; `active_root` equals `intent.CandidateRoot`; the device result decodes and names the same realm, account, request and op, `Digest(stored device intent)` and `chain_seq` 1). Compare account and request ids as parsed UUIDs. Any mismatch is treated as Refused.
  3. Under the locks: `public_keys.key_version` `FOR SHARE` against the binding: moved is `blocked`/`key_moved`, receipt `verified`, `SignalReceiptRefused`. Then `EpochDigest(users.credential_epoch)` against the binding: moved is `blocked`/`credential_moved`, receipt `verified`, `SignalBindingBlocked`.
  4. Otherwise `active`, `activated_at = NOW()`, receipt `verified`, info log.
- `refused` or `rejected`: `unenrolled`, request fields NULL, marker kept, receipt `none`. `conflict`: `blocked`/`request_conflict`, receipt `none`. Every write sets `updated_at = NOW()`.

- [ ] **Step 1: Write the failing tests.** A fixture builds a user with a marker, runs the real `TxSign` (Task 8) to reach `pending`, submits the stored body to `authorityinproc`, and hands the answer to `Prepare`/`Apply` in one transaction as the worker does.
  - `TestReceiptActivatesAVerifiedEnrollment`.
  - One mutation test per check of decision 15. The result is signed, so each test changes the control plane's side instead: a binding column (`intent_digest`, `ek_binding_digest`, `realm_id`), or the `body` passed to `Apply` (a submit whose EK binding has generation 2, whose `candidate_root` differs, or whose device intent differs, which breaks the device digest). For `seq`, `state`, `op` and `chain_seq`, call the unexported field check directly with a decoded result whose one field is changed. Each ends `blocked`/`receipt_mismatch` (or `false` from the check), never `active`.
  - One test per remaining § 5.3 row: tampered result (refused verdict); inconclusive (a `Live` with no trust read); superseded; key version moved (update `public_keys.key_version` with the binding demoted and restored inside the fixture, so the trigger allows it); credential epoch moved (update `users.credential_epoch`); `refused`; `rejected`; `conflict`.
  - `TestReceiptOrphanForAnErasedAccount`: the user is deleted first. `Prepare` returns false; no binding exists; the log has `enroll_receipt_orphan`.
  - `TestReceiptIgnoresAnotherRequest`: a binding pending under another request id is unchanged.
  - `TestReceiptLogLinesCarryNoAccountOrDigest`: no log line holds the account id or any binding digest in hex or base64.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/authorityclient/enroll/ -run 'TestReceipt'`
- [ ] **Step 3: Implement `receipt.go` and the stub of `enroll.go`.**
- [ ] **Step 4: Run them and see them pass,** then `go test -race -count=1 ./internal/authorityclient/` for `TestOnlyTheSignerImportsTheOutbox` (enroll must not appear).
- [ ] **Step 5: Mutations.** Skip the verdict and check fields only: the tampered-result test goes red. Check the epoch before verifying: the field tests still pass, so also assert the receipt column (`refused`, not `verified`) in the tampered test. Activate on `Inconclusive`: its test goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(enroll): verify the authority's answer before activating`.

### Task 11: The route backend

**Files:**
- Modify: `services/control-plane/internal/authorityclient/enroll/enroll.go`
- Test: `services/control-plane/internal/authorityclient/enroll/enroll_test.go` (unit, error mapping) and `enroll_integration_test.go` (database)
- Modify: `services/control-plane/internal/authorityclient/sign/imports_test.go` (`importerAllowlist[txsignPkg]` becomes `{moduleInternal + "authorityclient/enroll"}`)

**Interfaces:**
- Consumes: `txsign.TxSign` and its errors (Task 8), `Runtime` (Task 10), `keystatus.StatusOf` (Task 2).
- Produces: `func (e *Enroller) Enroll(ctx context.Context, userID, tokenEpoch string, body []byte) (int, map[string]string)`. It satisfies `users.AuthorityEnroller` (Task 13).
- The body is JSON with standard base64 fields `intent`, `sig_candidate`, `ek_binding`, `ek_binding_sig`, `device_intent`, `sig_new_device`. Unknown fields are refused. The route caps the body (Task 13); `Enroll` refuses any decode failure with 400 `{"error": "Invalid enrollment request"}` and no code.
- Flow: one READ COMMITTED transaction whose first statement is `SET LOCAL lock_timeout = '3s'`; `TxSign` with `Actor: ac.ActorUser`, `Lane: send.LaneRegistration`, `AssertedAt: time.Now()`; commit; log `enroll_submitted`; `rt.Deliver` under a 5 s context. `"pending"` (or a Deliver error) answers 202 `{"request_id", "key_status": "pending"}`. A final state answers 200 with `StatusOf`.
- Error mapping (`errors.Is`):

| Error | Status | Code |
|---|---|---|
| `authorityclient.ErrSigningFenced`, `txsign.ErrCAK` | 503 | `authority_unavailable` |
| `*pq.Error` with code `55P03` | 503 | `authority_busy` |
| `credepoch.ErrEpochMismatch`, `credepoch.ErrBlocked` | 401 | none (the users package's unauthorized answer) |
| `txsign.ErrEnrollNotEligible` | 403 | `authority_enroll_not_eligible` |
| `txsign.ErrEnrollPending` | 409 | `authority_enroll_pending` |
| `txsign.ErrAlreadyEnrolled` | 409 | `authority_already_enrolled` |
| `txsign.ErrRequestConflict` | 409 | `authority_request_conflict` |
| `txsign.ErrEnrollKeyMismatch` | 422 | `authority_enroll_key_mismatch` |
| `txsign.ErrBody`, `ErrRealm`, `ErrAccount`, `ErrEnrollShape` | 400 | none |
| anything else | 500 | none, logged by class only |

- [ ] **Step 1: Write the failing tests.**
  - `TestEnrollErrorMapping` (unit): the table above, through an unexported `answerFor(err error) (int, map[string]string)`. A wrapped error maps as its sentinel.
  - Integration, with an open `Live` and a fake `Runtime` whose `Deliver` returns `"pending"` (Task 12 adds the end-to-end 200 case once `startup.Running` exists):
    - `TestEnrollAnswers202WhilePending`.
    - `TestEnrollSameIntentTwiceStoresOneRow`.
    - `TestEnrollAnotherIntentSameIDIs409`.
    - `TestEnrollCAKUnreadableStoresNothing`: the CAK file is removed; 503 `authority_unavailable`, no outbox row, binding `unenrolled`.
    - `TestEnrollLockTimeoutIs503Busy`: another tx holds the binding `FOR UPDATE` for 4 s.
    - `TestEnrollStaleEpochIs401` (Review Focus 2).
    - `TestEnrollNeverReadsTheAccountFromTheBody`: an intent for another account answers 400 and stores nothing.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/authorityclient/enroll/ -run 'TestEnroll'`
- [ ] **Step 3: Implement `Enroll` and update the allowlist.**
- [ ] **Step 4: Run them and see them pass,** then `go test -race -count=1 ./internal/authorityclient/sign/...` (`TestEntryImporterAllowlists` is green with the new entry and red without it).
- [ ] **Step 5: Mutations.** Map `ErrSigningFenced` to 500: the mapping test goes red. Commit before `TxSign` returns (sign outside the transaction): `TestEnrollCAKUnreadableStoresNothing` goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(enroll): sign and store enroll_new from the route`.

### Task 11a: Proof of possession of the EK (spec § 15, decision 25)

**Files:**
- Modify: `services/control-plane/migrations/000260_account_key_bindings.up.sql` and `.down.sql` (unpushed, edit in place), `internal/database/migration_000260_test.go`
- Modify: `internal/authorityclient/sign/txsign/enroll_new.go` and `enroll_new_test.go`, `internal/authorityclient/enroll/enroll.go` and its tests
- Modify (Task 13 adds the route): `internal/users/authority_enrollment.go`

**Interfaces:**
- Schema: `challenge_digest BYTEA` (48 bytes) and `challenge_expires_at TIMESTAMPTZ`, NULL together. Runtime UPDATE on both, asserted in the grants block. The transition trigger admits a change to them only on an `unenrolled` row that stays `unenrolled`, and refuses any non-`unenrolled` row whose challenge columns are not NULL.
- `func (e *Enroller) Challenge(ctx context.Context, userID, tokenEpoch string) (int, map[string]string)`: takes the login-family fence (`credepoch.GuardFamilyTx`; a revoked or stale session answers 401), then the binding `FOR UPDATE`; eligibility as the precondition (403/409), and it refuses a `key_version` other than 1 or a registration older than 7 days with 403; `crypto/rand` 32 bytes; stores `SHA-384` and `NOW() + 5 min`; answers 200 `{"alg": "rsa-oaep-4096-sha256", "ciphertext": base64}` with `rsa.EncryptOAEP(sha256.New(), rand.Reader, ek, nonce, label)` and label `"concord-enroll-challenge-v1:" + userID`. It parses the key from `public_keys` with the same parser the precondition uses.
- `users.AuthorityEnroller` gains `Challenge`; route `POST /me/keys/enrollment/challenge` with `RateLimitByUser(redis, 3, 1*time.Minute)`.
- Submit body gains `challenge_response` (base64, 32 bytes). `txsign.Request` (or the precondition input) carries it. The precondition checks it right after locking the binding: digest set, not expired (`challenge_expires_at > NOW()`), `subtle.ConstantTimeCompare(SHA-384(response), digest) == 1`, else `txsign.ErrEnrollChallenge` → 403 `authority_enroll_challenge_failed`. `unenrolled→pending` sets both columns NULL.

- [ ] **Step 1: Failing tests.**
  - Migration: runtime can set and clear a challenge on `unenrolled`; refused on a bound row; a bound row with a non-NULL challenge is refused; the NULL-together CHECK; grants assert UPDATE on both columns.
  - `TestEnrollNeedsTheChallenge`: no challenge, a wrong response, an expired challenge (set `challenge_expires_at` in the past through the owner pool), and a reused challenge each answer 403 `authority_enroll_challenge_failed` and store no outbox row; the right response under a fresh challenge answers 202.
  - `TestChallengeDecryptsWithTheEK`: the test holds the EK private key, decrypts the ciphertext with the label, and the result submits; decrypting with a label for another account fails.
  - `TestChallengeRefusesIneligible`: no marker 403, pending 409.
  - `TestSessionOnlyAttackerCannotEnroll`: an attacker-made root and device keys, the victim's public EK, no private EK: refused, binding stays `unenrolled`.
- [ ] **Step 2: Run and see them fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run and see them pass,** with the full `./internal/authorityclient/...` and the 000260 tests.
- [ ] **Step 5: Mutations.** Skip the check: `TestEnrollNeedsTheChallenge` red. Drop the expiry clause: the expired case red. Do not clear on `pending`: the reused case red. Use `bytes.Equal`: no test, but `grep -n ConstantTimeCompare` pins it in a source test. Revert each.
- [ ] **Step 6: Commit.** `feat(enroll): require proof of possession of the EK`.

### Task 12: The sweep and the startup wiring

**Files:**
- Create: `services/control-plane/internal/authorityclient/enroll/sweep.go`
- Test: `services/control-plane/internal/authorityclient/enroll/sweep_test.go` (database)
- Modify: `services/control-plane/internal/authorityclient/startup/startup.go`
- Modify: `services/control-plane/internal/authorityclient/poll.go` (`PollHooks.Ticked func()`, called once at the end of every tick; `complete()` requires it)
- Modify: `services/control-plane/internal/authorityclient/poll_test.go`, `startup/startup_test.go`, `startup/startup_integration_test.go`, `startup/renewal_integration_test.go` (new hook and signature)
- Modify: `services/control-plane/cmd/server/main.go` and `cmd/server/main_authority_client_test.go` (the new `Start` call with a nil factory; see Verification point E)

**Interfaces:**
- Produces in `enroll`: `func (e *Enroller) Sweep(ctx context.Context, read func(ctx context.Context, tx *sql.Tx, accountID, requestID string) (body []byte, state string, outcome []byte, err error), onSignal func(requestID, signal string)) error`, with `const sweepBatch = 16`. It selects `user_id, request_id` of at most 16 bindings `WHERE status = 'pending' AND receipt = 'unverified' ORDER BY updated_at LIMIT 16` on the pool, then one transaction each: `SET LOCAL lock_timeout = '3s'`, users `FOR SHARE`, `read`, and `applyTx` when the state is final. A database error logs `enroll_sweep` and moves on to the next row.
- Produces in `startup`:
  - `type ReadFinal = func(ctx context.Context, tx *sql.Tx, accountID, requestID string) ([]byte, string, []byte, error)`, an alias so `*enroll.Enroller` matches without importing `startup`
  - `type Enrollment interface { outbox.Receipt; Sweep(ctx context.Context, read ReadFinal, onSignal func(requestID, signal string)) error }`
  - `type Running struct` with `func (r *Running) Live() *authorityclient.Live`, `Logger() *slog.Logger`, `Deliver(ctx context.Context, accountID, requestID string) (string, error)` (maps `outbox.ErrPending` to `"pending"`)
  - `func Start(ctx context.Context, cfg *authorityclient.Config, db *sql.DB, events securityevent.Emitter, log *slog.Logger, enrollment func(*Running) (Enrollment, error)) (*Running, func(), error)`. A nil cfg returns `nil`, a no-op wait and nil, and never calls `enrollment`. Otherwise `launch` builds `Live`, then `Running`, then calls `enrollment(running)`, then builds the worker with `outbox.Receipts{ByOp: {ac.OpEnrollNew: e}, OnSignal: h.receiptSignal}`, and only then starts the worker, the poll and a sweep goroutine.
  - The poll's `Ticked` sends on a buffer-1 channel; the sweep goroutine runs `e.Sweep(ctx, readFinal, h.sweepSignal)` per receive. `wait` joins it.
  - `h.receiptSignal` and `h.sweepSignal` log the signal by class for now. Task 16 turns them into events.

- [ ] **Step 1: Write the failing tests.**
  - `TestSweepReverifiesAnInconclusiveReceipt`: a binding left `unverified` because the `Live` had no trust; after a good trust read, one `Sweep` makes it `active`.
  - `TestSweepSkipsARowStillPending`: `read` returns `"pending"`; the binding and `updated_at` are unchanged.
  - `TestSweepRotatesPastTheBatch` (Review Focus 5): 17 unverified bindings with the trust still unavailable. After two `Sweep` calls every binding's `updated_at` moved at least once.
  - `TestSweepDatabaseErrorLogsAndContinues`: `read` fails for the first row; the second row is still applied and one `enroll_sweep` line is logged.
  - `TestStartWiresTheReceiptBeforeTheWorker` (startup): the `enrollment` callback runs before the worker's first claim (a recording poster sees no post before the callback returns).
  - `TestStartUnsetNeverCallsEnrollment`.
  - `TestStartNilEnrollmentRegistersNoReceipt`: a set cfg with a nil factory starts the worker and the poll, and no sweep goroutine.
  - `TestTickedRunsTheSweep`: a tick leads to one `Sweep` call; ten fast ticks while a sweep runs lead to at most two more.
  - `TestRunningDeliverMapsPending`.
  - `TestStartWaitJoinsTheSweep`.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 -p 1 ./internal/authorityclient/enroll/ ./internal/authorityclient/startup/ ./internal/authorityclient/ -run 'TestSweep|TestStart|TestTicked|TestRunning|TestPoll'`
- [ ] **Step 3: Implement.** Then switch the Task 11 integration tests from the fake `Runtime` to a `Running` from `startup.Start` against `authorityinproc`, and add `TestEnrollAnswers200Active`: the route's synchronous `Deliver` ends at 200 `active`.
- [ ] **Step 4: Run them and see them pass,** then `go test -race -count=1 -p 1 ./internal/authorityclient/...`. `TestOnlyTheSignerImportsTheOutbox` is unchanged and green: `startup` still imports nothing under `sign`, and `enroll` does not import `outbox`.
- [ ] **Step 5: Mutations.** Start the worker before calling `enrollment`: `TestStartWiresTheReceiptBeforeTheWorker` goes red. Drop the `updated_at` write on an inconclusive verdict: `TestSweepRotatesPastTheBatch` goes red. Run `Sweep` inside the poll goroutine: `TestTickedRunsTheSweep` (which blocks the sweep) sees the poll stall and goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(authorityclient): wire the enroll receipt and the re-verify sweep`.

### Verification point E

- [ ] `go test -race -count=1 -p 1 ./internal/authorityclient/...` is green.
- [ ] `go build ./...` succeeds. Task 12 changes the `cmd/server` call to `_, waitAuthorityClient, err := startup.Start(cleanupCtx, authorityConfig, db, securityEvents, log.Logger, nil)` and updates the pinned line in `cmd/server/main_authority_client_test.go`. A nil `enrollment` registers no receipt and runs no sweep (`TestStartNilEnrollmentRegistersNoReceipt`, add it in Step 1). No `enroll_new` row can exist yet, because the route is wired in Task 14, which passes the real factory.

## Batch F: the route, the server wiring and end to end

### Task 13: `POST /api/v1/users/me/keys/enrollment`

**Files:**
- Create: `services/control-plane/internal/users/authority_enrollment.go`
- Test: `services/control-plane/internal/users/authority_enrollment_test.go` (unit, a fake enroller) and `services/control-plane/internal/api/authority_enrollment_route_test.go` (route registration)
- Modify: `services/control-plane/internal/api/router.go` (`RouterDependencies.AuthorityEnroller users.AuthorityEnroller`; `usersHandler.SetAuthorityEnroller(dependencies.AuthorityEnroller)`; the route beside `PUT /me/keys`)

**Interfaces:**
- Produces in `users`:
  - `type AuthorityEnroller interface { Enroll(ctx context.Context, userID, tokenEpoch string, body []byte) (int, map[string]string) }`
  - `func (h *Handler) SetAuthorityEnroller(e AuthorityEnroller)`
  - `func (h *Handler) EnrollMyKey(c *gin.Context)`; `const enrollmentBodyCap = 64 << 10`
- `EnrollMyKey`: the user id from `c.Get("user_id")`, the token epoch from `middleware.TokenCredentialEpoch(c)`, the body through `http.MaxBytesReader` at the cap. A nil enroller answers 404 `{"error": "Account authority is not configured", "code": "authority_not_configured"}`. Otherwise it writes the enroller's status and map as JSON, unchanged.
- Route: `userRoutes.POST("/me/keys/enrollment", middleware.RateLimitByUser(redis, 3, 1*time.Minute), usersHandler.EnrollMyKey)`.

- [ ] **Step 1: Write the failing tests.**
  - `TestEnrollMyKeyPassesTheSessionUser`: the fake sees the authenticated user id and token epoch, and the body bytes exactly.
  - `TestEnrollMyKeyIgnoresABodyAccount`: a JSON body that names another `user_id` field still passes the session's id.
  - `TestEnrollMyKeyNotConfigured`: nil enroller, 404 with the code.
  - `TestEnrollMyKeyRefusesBadBodies` (Review Focus 4): a body over 64 KiB answers 413 or 400 without calling the fake; with the real `enroll.Enroller` (in Task 15's end-to-end file), non-JSON and bad base64 answer 400 and the answer echoes no input byte.
  - `TestEnrollmentRouteIsRateLimitedAndAuthenticated` (api): the route exists, needs a bearer token, and its fourth call in a minute answers 429.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 ./internal/users/ -run TestEnrollMyKey` and `go test -race -count=1 -p 1 ./internal/api/ -run TestEnrollmentRoute`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them and see them pass,** then `go test -race -count=1 -p 1 ./internal/users/... ./internal/api/...` and `go test -race -count=1 ./internal/authorityclient/ -run TestOnlyTheServerDependsOnTheClient` (`internal/api` still reaches no client package).
- [ ] **Step 5: Mutation.** Read the user id from the body: `TestEnrollMyKeyIgnoresABodyAccount` goes red. Revert.
- [ ] **Step 6: Commit.** `feat(users): add the key enrollment route`.

### Task 14: `cmd/server` wiring and the guard amendments

**Files:**
- Create: `services/control-plane/cmd/server/authority_enroller.go`
- Test: `services/control-plane/cmd/server/authority_enroller_test.go`
- Modify: `services/control-plane/cmd/server/main.go`, `cmd/server/main_authority_client_test.go`
- Modify: `services/control-plane/internal/authorityclient/dormancy_test.go` (`TestOnlyTheServerDependsOnTheClient`)

**Interfaces:**
- Consumes: `enroll.New` (Task 10), `startup.Start` and `startup.Enrollment` (Task 12), `users.AuthorityEnroller` (Task 13), `RouterDependencies.AuthorityConfigured` (Task 3).
- Produces in `cmd/server` (the router is built before `startup.Start`, so the enroller binds later, in the shape of `deferredAdminOpsMetricsReader`):
  - `type deferredAuthorityEnroller struct{ mu sync.RWMutex; e users.AuthorityEnroller }`
  - `func (d *deferredAuthorityEnroller) Bind(e users.AuthorityEnroller) error`: refuses nil and a second bind
  - `func (d *deferredAuthorityEnroller) Enroll(ctx context.Context, userID, tokenEpoch string, body []byte) (int, map[string]string)`: unbound answers 404 `authority_not_configured`
  - `func bindAuthorityEnroller(d *deferredAuthorityEnroller, db *sql.DB) func(*startup.Running) (startup.Enrollment, error)`: builds `enroll.New(r, db)`, binds it, returns it
- `main.go`: `RouterDependencies{…, AuthorityEnroller: authorityEnroller, AuthorityConfigured: authorityConfig != nil}`, and the pinned line becomes exactly `_, waitAuthorityClient, err := startup.Start(cleanupCtx, authorityConfig, db, securityEvents, log.Logger, bindAuthorityEnroller(authorityEnroller, db))`. The bind runs before the HTTP listener starts.
- `TestOnlyTheServerDependsOnTheClient`: `cmd/server` may reach `sign/txsign`, `sign/internal/cak` and `sign/internal/authz`, and no other package under `sign/`. A positive control requires `roots[server]` to contain `…/sign/txsign`. `relaysign`, `authority/signer` and `authority/store` stay refused.

- [ ] **Step 1: Write the failing tests.**
  - `TestDeferredEnrollerAnswers404UntilBound`, `TestDeferredEnrollerBindsOnce`, `TestDeferredEnrollerPassesThrough`.
  - Update `main_authority_client_test.go` to the new pinned line; it fails against today's `main.go`.
  - Change `TestOnlyTheServerDependsOnTheClient` as above; with today's `main.go` its new positive control fails.
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 ./cmd/server/ -run 'TestDeferredEnroller|Authority'` and `go test -race -count=1 ./internal/authorityclient/ -run TestOnlyTheServerDependsOnTheClient`
- [ ] **Step 3: Implement the wiring.**
- [ ] **Step 4: Run them and see them pass,** then `go test -race -count=1 ./cmd/... ./internal/authorityclient/...` and `go build ./...`.
- [ ] **Step 5: Mutations.** Import `sign/relaysign` from `authority_enroller.go`: the guard goes red. Pass the router a nil enroller: `TestDeferredEnrollerAnswers404UntilBound` still passes, so also assert in `main_authority_client_test.go` that `AuthorityEnroller: authorityEnroller` appears once in `main.go`. Revert each.
- [ ] **Step 6: Commit.** `feat(server): wire key enrollment to the authority client`.

### Task 15: End to end, lock pairs and the writers scan

**Files:**
- Test: `services/control-plane/internal/authorityclient/enroll/enroll_integration_test.go` (extend), `services/control-plane/internal/authorityclient/enroll/writers_scan_test.go` (new)
- Modify: `services/control-plane/internal/testhelpers/testserver.go` (`SetupTestServerWithAuthority(t *testing.T, enroller users.AuthorityEnroller, configured bool) *TestServer`, which sets the two router dependencies)

**Interfaces:**
- Consumes: everything above. The authority is `authorityinproc` behind `authoritytest.NewSignerServer`; the CP side is `startup.Start` with `bindAuthorityEnroller`'s equivalent built in the test, and a test server from `SetupTestServerWithAuthority`.

- [ ] **Step 1: Write the tests.**
  - `TestPasswordSignUpEnrollsToActive`: register and confirm through the HTTP routes with `public_key` set to an `authoritytest.FakeEKSPKI`, sign in, `POST /users/me/keys/enrollment` with the client half built for that user id and key. The answer is 200 `active`, and `GET /users/{id}/public-key` reports `key_status: active`.
  - `TestSSOSignUpEnrollsToActive`: the same through the SSO create path the `oauth` integration tests drive.
  - `TestAccountCreatedWhileUnsetIsNotEligible`: a user made with `configured == false` gets 403 `authority_enroll_not_eligible`.
  - `TestEnrollMyKeyRefusesBadBodies` (the real-enroller half of Review Focus 4).
  - Lock pairs, each run 50 times under `-race` with a 10 s deadline per run. None may deadlock or time out, and the end state must match spec § 6's order:
    - `TestLocksSubmitAndReplaceMyKeys`: either the submit wins (ReplaceMyKeys gets 409) or ReplaceMyKeys wins (the submit gets 422 key mismatch).
    - `TestLocksReceiptAndChangePassword`: either `active` (receipt first) or `blocked`/`credential_moved` (password first).
    - `TestLocksReceiptAndRecoveryResetAccount`: either `superseded` after `active`, or `superseded` with the receipt a no-op.
    - `TestLocksReceiptAndErasure`: either the binding is gone and the receipt logged `orphan`, or erasure removed an `active` binding.
    - `TestLocksSweepAndReceipt`: one of the two applies; the other is a no-op.
  - `TestOnlyFourWritersTouchPublicKeys` (`writers_scan_test.go`): walk every non-test `.go` file of the module through `os.OpenRoot`, as `TestOnlyTheClientNamesTheOutboxTable` does. Match case-insensitively, with any whitespace, `INSERT INTO public_keys`, `UPDATE public_keys` and the delete form. Allowed: `internal/auth/pending.go`, `internal/oauth/handler.go`, `internal/users/keymaterial.go`, `internal/auth/handlers.go`, and `internal/testhelpers/testserver.go`. Positive control: each allowed file matches. If the first run finds another match, list it with its reason or remove it, and say which in the commit message.
- [ ] **Step 2: Run them.** `go test -race -count=1 -p 1 ./internal/authorityclient/enroll/...`. A failure here is a bug in an earlier task: fix it there, with its own failing test first.
- [ ] **Step 3: Mutations.** Make `RecoveryResetAccount` skip `SupersedeTx`: `TestLocksReceiptAndRecoveryResetAccount` ends with a fence error. Add a `public_keys` UPDATE to a new non-test file under `internal/users`: the scan goes red. Revert each.
- [ ] **Step 4: Commit.** `test(enroll): cover enrollment end to end and the lock order`.

### Verification point F

- [ ] `go test -race -count=1 -p 1 ./...` from `services/control-plane` is green (with both database URLs set).
- [ ] `go vet ./...` and `golangci-lint run ./...` are clean.

## Batch G: events and docs

### Task 16: Three security-event reason codes

**Files:**
- Modify: `services/control-plane/internal/securityevent/securityevent.go` (three constants beside `ReasonAuthorityTrustUnreadable`, and their entries in `reasons`)
- Test: `services/control-plane/internal/securityevent/securityevent_test.go`
- Modify: `services/control-plane/internal/authorityclient/startup/startup.go`, test `startup/startup_test.go`
- Modify: `services/control-plane/internal/auth/handlers.go` (`RecoveryResetAccount`), test `auth/recovery_binding_integration_test.go`

**Interfaces:**
- Produces: `securityevent.ReasonAuthorityEnrollReceiptRefused = "authority_enroll_receipt_refused"`, `ReasonAuthorityKeyBindingBlocked = "authority_key_binding_blocked"`, `ReasonAuthorityKeyBindingSuperseded = "authority_key_binding_superseded"`.
- `startup`: `receiptSignal` and `sweepSignal` both call one `func (h *hooks) emitWithRef(sev securityevent.Severity, outcome securityevent.Outcome, reason securityevent.ReasonCode, requestID string)`, which shares the existing `refusalRefsPerSecond` (8) counter with `securityEvent`. `SignalReceiptRefused` maps to the refused code at `SeverityCritical`, `SignalBindingBlocked` to the blocked code at `SeverityMedium`, both `OutcomeDenied`. Any other signal logs class `authority_enroll_unknown_signal` and emits nothing.
- `auth`: after `runRecoveryTransaction` returns a nil error (a definite commit) and `result.SupersededRequestID != ""`, `h.emitSecurityEvent(ctx, securityevent.Event{EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonAuthorityKeyBindingSuperseded, EvidenceRef: result.SupersededRequestID})`. An error return raises nothing.

- [ ] **Step 1: Write the failing tests.**
  - `TestWriterAcceptsAuthorityEnrollReasons`, in the shape of `TestWriterAcceptsAuthorityTrustReasons`: each code at its severity and outcome with a request-id `EvidenceRef`; `ValidationFailures == 0`; the unknown-code control stays.
  - `TestReceiptSignalsMapToCodes` (startup): one row per signal, asserting type, outcome, severity, code and `EvidenceRef`, and no account id in the event or the log.
  - `TestReceiptSignalsShareTheRefLimit`: 8 refusals and 4 receipt signals in one second; the twelfth event and later ones carry an empty `EvidenceRef`.
  - `TestUnknownSignalEmitsNothing`.
  - `TestRecoveryResetAccountRaisesSupersededAfterCommit` and `TestRecoveryResetAccountRaisesNothingWhenNotBound`; `TestRecoveryResetAccountRaisesNothingOnRollback` (the failing-op trigger of Task 5).
- [ ] **Step 2: Run them and see them fail.** `go test -race -count=1 ./internal/securityevent/ ./internal/authorityclient/startup/` and `go test -race -count=1 -p 1 ./internal/auth/ -run TestRecoveryResetAccountRaises`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them and see them pass.** Then `go test -race -count=1 -p 1 ./internal/authorityclient/enroll/...`: the Task 15 tests now also assert the events (add one assertion each to the refused-receipt and blocked-receipt rows of Task 10 through the startup hooks in the end-to-end file).
- [ ] **Step 5: Mutations.** Remove one code from `reasons`: the writer test goes red with `ValidationFailures == 1`. Emit the refused code at `SeverityHigh`: the mapping test goes red. Raise the supersede event before the commit result is known: the rollback test goes red. Revert each.
- [ ] **Step 6: Commit.** `feat(securityevent): add the enrollment reason codes`.

### Task 17: Docs

**Files:**
- Modify: `CHANGELOG.md` (`[Prerelease]` / `### Added`, the line of spec § 12 verbatim)
- Modify: `services/control-plane/README.md` (the `authorityclient` entry names `enroll`, the receipt and the sweep; a new `internal/keystatus` entry)
- Modify: `docs/api/openapi.yaml` (the new `POST /users/me/keys/enrollment` with every status of the Global Constraints list plus 202, 200, 400, 401 and 429; `key_status` with its seven-value enum on `/users/{user_id}/public-key` and `/servers/{id}/member-public-keys`; the 409 `authority_key_bound` on `PUT /users/me/keys`)
- Modify: `docs/api/README.md` (Users count 23 to 25, both enrollment routes in the route list; every `[internal]` line stays byte-for-byte)
- Modify: `.claude/rules/domains/migrations.md` (a 000260 section: the guarded down, the `force 260` recovery, the Key Tables entry)
- Modify: `.claude/rules/domains/backend.md` (the lock order of spec § 6 and the trigger inversion argument)
- Modify: `docs/self-hosting/authority-key-succession.md` (residual 1: a renewal race can leave an enrollment `pending`; key replacement stays refused and account reset still works)
- Modify: `.claude/repo-config.json` (add `keystatus` to the `internal/(…)/` alternation in `.protected_patterns`; one line)

- [ ] **Step 1: Write the edits.** `.claude/repo-config.json` is protected: use the Edit tool. If the hook blocks it, stop and show the maintainer the exact one-line change; do not stage it another way.
- [ ] **Step 2: Validate.** `npx --yes @redocly/cli@latest lint docs/api/openapi.yaml` (or the repository's existing OpenAPI check, if `package.json` names one) reports no new error. `python3 -I -c "import json,sys; json.load(open('.claude/repo-config.json'))"` succeeds.
- [ ] **Step 3: Run the `[internal]` placeholder check** from `.claude/rules/internal-placeholders.md`. It prints nothing.
- [ ] **Step 4: Check the text.** The CHANGELOG line matches spec § 12 byte for byte. No doc names a private tracker, the hosted product or a competitor.
- [ ] **Step 5: Commit.** `docs: document key enrollment and key_status`.

### Task 18: Final verification

- [ ] **Step 1: Full suite.** From `services/control-plane`, with both database URLs set by the executor: `go test -race -count=1 -p 1 ./...`. From the repository root: `npm test`, `npm run typecheck`, `npm run lint`, `npm run format:check`.
- [ ] **Step 2: Lint.** `golangci-lint run ./...` and `go vet ./...` in `services/control-plane`; `squawk services/control-plane/migrations/000260_account_key_bindings.up.sql` from the root.
- [ ] **Step 3: Guards.** Run by name and see each green: `TestOnlyTheServerDependsOnTheClient`, `TestOnlyTheSignerImportsTheOutbox`, `TestOnlyTheClientNamesTheOutboxTable`, `TestEntryImporterAllowlists`, `TestExportedFunctionsAreTheEntryPoints`, `TestOnlyTheStartupCheckAndTheSigningTreeReadTheCAK`, `TestKeystatusImportsOnlyTheStandardLibrary`, `TestFreshnessCheckNeverNamesTheBinding`, `TestOnlyFourWritersTouchPublicKeys`, and the `presencehook` pooled-lock guard.
- [ ] **Step 4: Spec walk.** For each of decisions 1-24 and each § 10 test group, name the task and test that covers it in the PR description.
- [ ] **Step 5: Diff check.** `git diff main --stat` lists only files this plan names. Every new file under a protected path is one of the names in the executor's allowlist.

## Acceptance criteria

| Criterion | Target |
|---|---|
| New blocker or critical issues | 0 |
| New high-confidence security hotspots | 0 |
| New-code coverage | at least 80% |
| Migration lint | squawk clean on 000260 |
| Docs | Task 17 merged with the code |

## Allowlist additions needed

None. Every new file under a protected path uses an allowlisted name:

- `internal/authorityclient/verify.go`, `verify_test.go` (Task 7)
- `internal/authorityclient/sign/txsign/enroll_new.go`, `enroll_new_test.go` (Task 8)
- `internal/authorityclient/outbox/receipts.go`, `receipts_test.go` (Task 9)
- `internal/authorityclient/enroll/{enroll,enroll_test,enroll_integration_test,receipt,receipt_test,sweep,sweep_test,writers_scan_test}.go` (Tasks 10-12, 15)
- `internal/auth/registration_marker_test.go`, `recovery_binding_test.go`, `recovery_binding_integration_test.go` (Tasks 3, 5, 16)
- `internal/oauth/registration_marker_test.go` (Task 3)

The plan does not edit `internal/authority/authoritytest/signer.go`: the in-process authority helper lives in `internal/testhelpers/authorityinproc`, which is not protected, because `authoritytest` cannot import `authority/store` (the store's internal tests import `authoritytest`, which would make a cycle). Every other protected file the plan edits is already tracked under `internal/authorityclient/` or `internal/securityevent/`, or is `auth/pending.go`, `auth/handlers.go` or `oauth/handler.go`. `.claude/repo-config.json` (Task 17) is a protected config path outside the Go allowlist; it is edited with the Edit tool or handed to the maintainer.
