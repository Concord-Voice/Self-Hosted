# Account-Authority Client: Enroll New Accounts — Design

**Date:** 2026-12-22
**Status:** Approved design (Phase 2). Decisions 1–12 and 20–24 are the maintainer's; 13–19 are design calls for review.
**Builds on:** [Signer Poll and CAK Fence](2026-12-21-authority-signer-poll-design.md), [Client Wiring](2026-12-20-authority-client-wiring-design.md), [Config and Outbox](2026-12-18-authority-client-outbox-design.md)

---

## 1. Problem and goal

The client can sign, store and send, and it follows a renewal. No operation is enabled, so the authority holds no account and nothing ties a control plane (CP) account's E2EE public key to an authority record.

This slice enables the first operation, `enroll_new`, for accounts created on this CP while the client is configured. It adds:

- a registration marker written at sign-up;
- one authenticated route that signs and stores a client-built `enroll_new`;
- a receipt step that verifies the authority's answer before it marks the binding active;
- a fence on `public_keys`, so a local key change cannot silently diverge from an enrolled key;
- an additive `key_status` on the key reads.

Sign-up and login never wait on the authority. No Desktop code ships here.

**Corrections to the scout.** Two scout findings did not hold against the code:

- `enroll_new` is a `submit` on `POST /v1/transactions` (`send.EndpointTransactions`) on the registration lane. It carries an attached device intent (`devicePartOf` gives it `newDevice`), so the answer is `committed` with a `device_result`. It is not a device-endpoint request.
- The receipt's entry point is `ac.VerifyBundle` from `ac.GenesisHead(realm, account)`. `AuthenticateBundle` and `AuthenticateDeviceBundle` are authority-only (`TestAuthorityOnlyExportsStayInTheAuthority`).

## 2. Scope

| Lands in this slice | Deferred |
|---|---|
| Migration 000260: `account_key_bindings` and the `public_keys` fence trigger | `rotate_ek`, `replace_root`, `recover`, `erase` |
| The registration marker in both sign-up paths | Additive enrollment of accounts that have no marker |
| `POST /api/v1/users/me/keys/enrollment` and `POST /api/v1/users/me/keys/enrollment/challenge` (decision 25) | The `suspended` status (reserved, never written) |
| The `enroll_new` precondition in `sign/txsign` | Client-side chain and device-ledger verification |
| The receipt step and the re-verify sweep | The Desktop ceremony |
| `Live.VerifyPublished`, the trust seam | A CAK preload before renew deletes it |
| `key_status` on the single and batch key reads | Any change to the distribution freshness check (decision 22) |
| The 409 on `ReplaceMyKeys` and the demotion on `RecoveryResetAccount` | |
| Three security-event reason codes | |

## 3. Decisions

Decisions 1–4 are the maintainer's of 2026-12-22. Decisions 5–12 are defaults the maintainer accepted. Decisions 13–19 are design calls this spec makes; reviewers may challenge them.

1. **Enrollment is a separate authenticated ceremony after login.** The account id comes from `AuthRequired`, never from the body. Sign-up and login never call the authority. One path covers password and SSO sign-up.
2. **Only marked accounts may claim the `registration` factor.** An account gets a marker at sign-up only while the client is configured. Older accounts, and accounts created while it was unset, wait for the additive-enrollment slice.
3. **Key changes once an account's binding is `pending`, `active` or `blocked`:**
   - `ReplaceMyKeys` answers 409 until `rotate_ek` ships.
   - `RecoveryResetAccount` proceeds. It demotes the binding to `superseded` and raises `authority_key_binding_superseded` (high).
   - An unchanged-key rewrap (`ChangePassword`, `RecoveryResetPassword`) touches only `user_keys` and stays allowed. It blocks a pending activation: the receipt finds the credential epoch moved and writes `blocked`.
4. **Key reads never drop a recipient.** The single and batch reads keep returning key bytes and gain an additive `key_status`: `missing`, `unenrolled`, `pending`, `active`, `blocked`, `superseded`. `suspended` is reserved. A read never filters on the status.
5. **Fence option A.** The fence is the `account_key_bindings` side table and a `BEFORE INSERT OR UPDATE OR DELETE` trigger on `public_keys`. While the user's binding is `pending`, `active` or `blocked` (decision 21), the trigger refuses a change of `public_key`, `key_version` or `user_id`, any inserted row (a first one included, so a delete then an insert cannot swap the key), and any delete. The one delete that passes is the cascade from deleting the `users` row (decision 8). A binding demoted earlier in the same transaction passes. The runtime role holds no DELETE on the binding table and only column-scoped INSERT and UPDATE (the migration asserts this, in the 000258 shape). The trigger's waits are bounded at 3 s, and every writer locks the `users` row first (§ 6).
6. **A source scan pins the four `public_keys` writers.** They are `auth/pending.go` `Promote`, `oauth/handler.go` `createSSOUser`, `users/keymaterial.go` `replaceKeyMaterialTx` and `auth/handlers.go` `RecoveryResetAccount`.
7. **The down migration refuses while any binding is `pending`, `active` or `blocked`.**
8. **Erasing an enrolled account is allowed.** The binding cascades with the user. The authority keeps its record until `erase` ships. The outbox row has no foreign key, so it keeps the committed answer as the CP's evidence. Changed by #884: an answered row ends after 30 days.
9. **The refuse-to-start rule stays.** An invalid configuration still stops the server (wiring decision 2), although enrollment now depends on the client.
10. **No CAK preload.** If the CAK cannot be read when the route signs, the submit answers 503 and stores nothing. The account keeps its marker and its `unenrolled` status and may retry. `TxSign` already nudges the poll to read the CAK again.
11. **Deferred:** `rotate_ek`, `replace_root`, `recover`, additive enrollment, `erase`, `suspended`, client-side chain verification and the Desktop ceremony.
12. **No new environment variable.** The route exists whether or not the client is configured. With the client unset it answers 404 `authority_not_configured`.
13. **The precondition writes the pending state.** The `enroll_new` entry in `txsign.preconditions` checks the request and moves the binding to `pending` in the same transaction. If signing or the insert then fails, the rollback undoes it. So no stored `enroll_new` row can exist beside an `unenrolled` binding. The package doc changes from "may narrow req.Evidence" to "may narrow req.Evidence and write its op's own state".
14. **The receipt runs in the worker's record transaction, in two phases.** `outbox.NewWorker` takes a `Receipts` hook keyed by op:
    - `Prepare` runs before `RecordOutcomeTx` and takes the `users` lock.
    - `Apply` runs after it, only when the record applied.

    `Deliver` and `Run` both reach it through `recordFinal`. An `Apply` error rolls the record back, so the row stays pending and is sent again. The authority replays the same answer.
15. **The receipt verifies before it activates.** It verifies the published bundle with `ac.VerifyBundle` (§ 7). The bundle is the stored `submit`'s published positions plus the committed `result` and `result_sig`. Then it requires all of these:
    - the result names `enroll_new`, `seq` 1 and state `active`, for the binding's account and request;
    - `intent_digest` equals the binding's;
    - `ek_binding_digest` equals the binding's, and the stored EK binding has generation 1;
    - `active_root` is the intent's `candidate_root`;
    - the `device_result` pairs with its signature (`CheckCommitted`), decodes, and names the same realm, account, request and op, the stored device intent's digest, and `chain_seq` 1.

    Last, under the locks, `public_keys.key_version` and the credential-epoch digest must still equal what the binding recorded at submit. Any mismatch never activates.
16. **One route.** `POST /api/v1/users/me/keys/enrollment` is keyed on (account, request id). The request id is inside the intent. The same intent under the same id returns the stored row. Another intent under that id answers 409 (`outbox.ErrDigestMismatch`).
17. **The application side of the binding lives in a leaf package, `internal/keystatus`.** It imports only the standard library. It holds the status vocabulary, the `Select` SQL fragment the reads join, `MarkRegisteredTx`, `RefuseIfBoundTx` and `SupersedeTx`. `internal/users`, `internal/members`, `internal/auth` and `internal/oauth` import it, so `internal/api` still reaches nothing under `authorityclient`. The reads take no lock on the binding, so they add no lock edge.
18. **Wiring keeps `internal/api` free of the client.** `startup.Start` also returns a `*startup.Running` handle (nil when unset). `cmd/server` builds `enroll.New(running, db)` from the new `internal/authorityclient/enroll` package and passes it to the router as the `users.AuthorityEnroller` interface, whose methods use only standard types. The server binary now reaches `sign/txsign`, which the guard admits (§ 9).
19. **Signing evidence.** The route reads the locked `users` row and builds cp-evidence from it:
    - factors `[registration]`;
    - `mfa_enrolled` and `password_login` as stored;
    - `recovery_window_clear` 0 and `operator_assisted` 0;
    - `credential_epoch_digest` as `keystatus.EpochDigest(users.credential_epoch)`.

    The implementer confirms that this evidence passes floor REG. A test pins it with `authoritytest`.

## 4. Data model (migration 000260)

`000260_account_key_bindings.up.sql` opens with `SET LOCAL lock_timeout = '3s'`. Then:

```sql
CREATE TABLE account_key_bindings (
  user_id                 UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  status                  TEXT NOT NULL CHECK (status IN
                            ('unenrolled','pending','active','blocked','superseded','suspended')),
  registered_at           TIMESTAMPTZ,      -- the registration marker; NULL = none
  realm_id                UUID,
  request_id              UUID,
  intent_digest           BYTEA CHECK (octet_length(intent_digest) = 48),
  root_digest             BYTEA CHECK (octet_length(root_digest) = 48),
  ek_binding_digest       BYTEA CHECK (octet_length(ek_binding_digest) = 48),
  key_version             INTEGER,          -- public_keys.key_version at submit
  credential_epoch_digest BYTEA,            -- the signed evidence's value, '' for a NULL epoch
  receipt                 TEXT NOT NULL DEFAULT 'none'
                            CHECK (receipt IN ('none','unverified','superseded','verified','refused')),
  blocked_reason          TEXT CHECK (blocked_reason IN
                            ('credential_moved','key_moved','receipt_mismatch','request_conflict')),
  activated_at            TIMESTAMPTZ,
  created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

Shape CHECKs:

- `unenrolled` has no request fields and receipt `none`.
- `pending`, `active` and `blocked` have every request field.
- `active` has `activated_at` and receipt `verified`.
- `blocked` has a `blocked_reason`, and only `blocked` has one.
- `suspended` is admitted and never written.

A partial index on `(updated_at) WHERE status = 'pending' AND receipt = 'unverified'` feeds the sweep. The table is new, so a plain `CREATE INDEX` is fine. There is no backfill: an existing user has no row and reads `unenrolled`.

**The fence.** Function `account_key_binding_fence()` is plpgsql with `SET search_path` pinned (the 000230 shape) and `SET lock_timeout = '3s'`. The function `SET` scopes the timeout to the call and leaves the caller's transaction untouched. It reads the binding of `NEW.user_id`, and on UPDATE also of `OLD.user_id`, `FOR SHARE`. Reading with a lock makes it wait out an uncommitted transition instead of missing it. While a binding is `pending`, `active` or `blocked`, it refuses:

- on INSERT, any new `public_keys` row for the user, a first one included;
- on UPDATE, when `(public_key, key_version, user_id)` is distinct from OLD;
- on DELETE, any row, except the cascade from deleting the `users` row (decision 8).

The fence does not police an unbound key: decision 26 holds because every `public_keys` writer either inserts version 1 for a new account or raises `key_version`, which the writers scan and `TestReplacedOrResetKeyIsNotEligible` pin. Holding it in the database too would need a unique index on `public_keys(user_id)`, which existing multi-row fixtures rule out for this PR.

A refusal raises `restrict_violation` with the fixed message `account_key_binding_fence`. The message carries no key bytes.

Trigger `account_key_binding_fence` is `BEFORE INSERT OR UPDATE OR DELETE ON public_keys FOR EACH ROW`, then `ENABLE ALWAYS` (as in 000189), so `session_replication_role = replica` cannot skip it. A table owner can still `DISABLE TRIGGER`; that is the accepted boundary.

**The transition trigger.** A second trigger, `account_key_binding_transition` on `account_key_bindings`, admits only the binding's allowed status moves and the columns each may change. `.claude/rules/domains/migrations.md` § "Account key bindings" lists its rules.

The up revokes the default runtime privileges and grants SELECT, INSERT of `(user_id, status, registered_at)` and UPDATE of every column but `user_id`, `registered_at` and `created_at`, with no DELETE, then asserts them in the 000258 shape.

**Locks while applying.** The inline foreign key takes `SHARE ROW EXCLUSIVE` on `users`, then `CREATE TRIGGER` takes the same on `public_keys`. That order is users first, under the 3 s timeout. Apply 000260 before the binary: sign-up writes the marker.

**Down.** It opens with `SET LOCAL lock_timeout = '3s'`. Under a `to_regclass(format('%I.account_key_bindings', current_schema()))` guard it runs, in order:

1. `LOCK TABLE … IN ACCESS EXCLUSIVE MODE`, before the check;
2. `RAISE … USING ERRCODE = 'restrict_violation'` while any binding is `pending`, `active` or `blocked`;
3. drop both triggers, then both functions, then the table.

It locks `users` and `public_keys` first and must run with the control plane stopped.

The down loses every registration marker, so those accounts are no longer eligible after a later up. A refused down leaves 259 dirty: confirm that the table exists, then `force 260`, never 259. An image built before 000260 refuses to boot against it, as for 000158.

## 5. Flows

### 5.1 Sign-up writes the marker

`Promote` (`internal/auth/pending.go`) and `createSSOUser` (`internal/oauth/handler.go`) take an `authorityConfigured bool` from `cmd/server`. It is `running != nil`. When it is true, each calls `keystatus.MarkRegisteredTx` after its `public_keys` INSERT, in the same transaction. The row is `unenrolled` with `registered_at = NOW()`. Sign-up sends nothing to the authority. If the marker INSERT fails, sign-up fails as a failed key INSERT does today, so no account can exist half-marked.

### 5.2 Submit: `POST /api/v1/users/me/keys/enrollment`

Behind `AuthRequired` and `RateLimitByUser` at 3 per minute, as `PUT /me/keys`. The body is the client's half of a `submit`: the intent, `sig_candidate`, the EK binding and its signature, the device intent and `sig_new_device`, and `challenge_response` (§ 15). A body over 64 KiB, or a signed request over the authority route's cap, answers 413 `Request body too large`. One READ COMMITTED transaction:

1. `TxSign` runs as today: `Live.Signing`, then parse, realm, `sameAccount` against the authenticated id, then `credepoch.GuardTx` (users `FOR SHARE`), then `outbox.ClaimForWriteTx`. The same intent under the same request id returns the stored row here, before any precondition.
2. The `enroll_new` precondition runs, in this order:
   - the request is a `submit` on the registration lane, and its request id is no account's id (§ 8), else 400 `Invalid enrollment request`;
   - both routes take the login-family fence (`credepoch.GuardFamilyTx`), so a revoked session gets 401;
   - the binding row exists, is locked `FOR UPDATE` and carries a marker, else 403 `authority_enroll_not_eligible`;
   - its `registered_at` is no more than 7 days old, else 403 `authority_enroll_not_eligible` (decision 27);
   - it is `unenrolled`, else 409 `authority_enroll_pending` or 409 `authority_already_enrolled`;
   - the EK binding names the account and realm and has generation 1 and algorithm `rsa-oaep-4096-sha256`;
   - the `public_keys` row, read `FOR SHARE`, still holds the sign-up key (`key_version` 1), else 403 `authority_enroll_not_eligible` (decision 26);
   - its public key is byte-equal to the `public_keys` row, read `FOR SHARE`, else 422 `authority_enroll_key_mismatch`.

   It then writes the evidence of decision 19 into `req.Evidence` and moves the binding to `pending` with the request fields.
3. `TxSign` signs and inserts the outbox row. Commit.
4. After the commit the route calls `Worker.Deliver` with a 5 s bound. Its outcome decides the answer: 202 `{request_id, key_status: "pending"}` while it is pending, else 200 with the status the receipt wrote.

`Live.Signing` refusing (halted, CAK unreadable, outside the window) answers 503 `authority_unavailable`. Nothing is stored, and the binding stays `unenrolled`. Another intent under a stored request id answers 409 `authority_request_conflict`. The client reads its status back through `GET /users/{own id}/public-key`. No new read route exists.

### 5.3 Receipt

The worker records a final answer for an `enroll_new` row in one transaction:

1. `Prepare` decodes the stored intent's account and locks its `users` row `FOR SHARE`. No row means the account was erased; the receipt logs `orphan` and does nothing more.
2. `RecordOutcomeTx` records the answer. `false` (already recorded) ends the step.
3. `Apply` locks the binding `FOR UPDATE`. It does nothing unless the binding is `pending` for this request id. It then acts on the outcome:

| Outcome | Binding after | Receipt | Signal |
|---|---|---|---|
| `committed`, verified, every check of decision 15 holds | `active`, `activated_at` set | `verified` | info log |
| `committed`, verified, credential epoch moved | `blocked`, `credential_moved` | `verified` | `authority_key_binding_blocked` |
| `committed`, verified, key version moved | `blocked`, `key_moved` | `verified` | `authority_enroll_receipt_refused` |
| `committed`, verification refused or a field mismatches | `blocked`, `receipt_mismatch` | `refused` | `authority_enroll_receipt_refused` |
| `committed`, verification inconclusive | stays `pending` | `unverified` | warn log, then the sweep |
| `committed`, `superseded_uncovered` | stays `pending` | `superseded` | warn log (decision 20) |
| `refused` or `rejected` | `unenrolled`, request fields cleared, marker kept | `none` | the worker's existing events |
| `conflict` | `blocked`, `request_conflict` | `none` | the worker's existing `authority_request_conflict` (decision 24) |

Inconclusive means the trust read is halted or unavailable, or the delegation is not yet known to this process. A refused or rejected account may submit again under a new request id.

### 5.4 The re-verify sweep

`startup` runs the sweep after each poll tick. It takes at most 16 bindings that are `pending` with receipt `unverified`, oldest `updated_at` first, one transaction each:

1. lock `users` `FOR SHARE`;
2. read the stored body and answer through a new `outbox.ReadFinalTx`, which takes no lock;
3. run `Apply` as in § 5.3.

A database error logs the class `sweep` and leaves the row for the next tick. `delegation_unknown` clears once the poll has read the new delegation.

### 5.5 Key changes

- **`ChangePassword` and `RecoveryResetPassword`** are unchanged. They rotate the credential epoch under the user lock and touch only `user_keys`. A test pins that each moves `credential_epoch`, because the receipt's check depends on it.
- **`ReplaceMyKeys`** calls `keystatus.RefuseIfBoundTx` right after `lockCredentialUserTx`, before step-up and any write. A `pending`, `active` or `blocked` binding answers 409 `authority_key_bound` and changes nothing. A pool pre-check runs the same read before the MFA charge, so a certain refusal spends no factor. It only refuses; a pool error falls through to the transaction. The trigger refuses the same write if the call is ever dropped.
- **`RecoveryResetAccount`** runs `runRecoveryTransaction` with `recoveryWork(..., supersede=true)`. Its `recoveryWritesTx` calls `keystatus.SupersedeTx` after `BeginForcedSecurityClear` and before the ops list. A `pending`, `active` or `blocked` binding becomes `superseded` with its request fields kept. The `public_keys` UPDATE in the ops list then passes the trigger. After a definite commit it raises `authority_key_binding_superseded`.
- **Erasure** deletes the user. The binding cascades with it. A receipt that arrives later is an orphan (§ 5.3, step 1).

### 5.6 Reads

`GetPublicKey` and `ListMemberPublicKeys` add `LEFT JOIN account_key_bindings b ON b.user_id = pk.user_id` and `keystatus.Select`. That maps no row to `unenrolled` and a row to its status. They take no lock on the binding. Their answers are unchanged: the single read still answers 404 for no key, and the batch read still answers 409 when a member has no key. So neither emits `missing` today. The value is in the enum for a later read that reports a keyless recipient. Neither read filters on status, so every recipient with a key is returned.

The distribution freshness check (`recipientKeyFresh`, `currentPublicKeyVersionsTx`) returns no key bytes and stays unchanged (decision 22).

## 6. Lock order

Every new transaction locks the `users` row first, as `.claude/rules/domains/backend.md` requires for the credential-epoch fence and issuance binding. Every read inside a transaction runs on that `*sql.Tx`. The order after `users` is fixed: `authority_outbox`, then `account_key_bindings`, then `user_keys`, then `public_keys`.

| Transaction | Order |
|---|---|
| Challenge | users `FOR SHARE` (`GuardFamilyTx`) → binding `FOR UPDATE` → public_keys read, no lock |
| Submit | users `FOR SHARE` (`GuardFamilyTx`, then `TxSign`'s `GuardTx` on the held row) → outbox advisory key and row (`ClaimForWriteTx`) → binding `FOR UPDATE` → public_keys `FOR SHARE` → outbox INSERT |
| Receipt | users `FOR SHARE` (`Prepare`) → outbox row (`RecordOutcomeTx` UPDATE) → binding `FOR UPDATE` → public_keys `FOR SHARE` |
| Sweep | users `FOR SHARE` → outbox read, no lock → binding `FOR UPDATE` → public_keys `FOR SHARE` |
| Sign-up | new users row → user_keys → public_keys INSERT (trigger reads no binding) → binding INSERT |
| `ReplaceMyKeys` | users `FOR NO KEY UPDATE` → binding `FOR SHARE` (refuse) → user_keys → public_keys (trigger: binding `FOR SHARE`) |
| `RecoveryResetAccount` | users `FOR NO KEY UPDATE` → its existing chain → binding `FOR UPDATE` (supersede) → user_keys → public_keys (trigger) |
| Reads | public_keys and binding, no lock |

**The one inversion is safe.** The trigger reads the binding after the `public_keys` row lock, against the order above. The inversion only runs in a key writer. Every key writer holds `users` `FOR NO KEY UPDATE`, which conflicts with the `FOR SHARE` the submit, receipt and sweep take first. So a writer and a binding transaction for one account never hold locks at once, and no cycle can form. Sign-up's new `users` row is invisible to every other transaction until it commits.

**The freshness check stays out of it.** The distribution transaction locks `public_keys` `FOR SHARE` and holds no `users` lock. It must never read the binding. The receipt's `FOR SHARE` on `public_keys` is compatible with it. A source test pins that the freshness check names no `account_key_bindings`.

**Timeouts.** The trigger bounds its own wait at 3 s. The challenge, the submit and the receipt run `SET LOCAL lock_timeout = '3s'` as their first statement. A timeout in a route answers 503 `authority_busy`. In the receipt it rolls back, and the row is sent again.

## 7. The trust seam

C3 decision 18 keeps `Trust` out of an issued `Config`, and `ac.Trust` is not safe for concurrent mutation. Verification still needs a `Trust`. This slice adds one method and one snapshot field.

- **The snapshot keeps the newest good `Trust`.** When a poll's trust read is authenticated and not halted, the published snapshot keeps that read's `*ac.Trust`, even when the read refuses our signing (for example `cak_unlisted`): a signing refusal is about this server's key, not about the authority's chain, so a newer delegation's `min_valid_serial` must still govern verification. The poll already builds a fresh `Trust` from the anchors on every read, so it never mutates a published one. A halted or unreadable read publishes `nil`.
- **`Live.VerifyPublished(b ac.Bundle, realm, account string) Verdict`** loads the snapshot. It returns `Unavailable` when the `Trust` is nil. Otherwise it takes a mutex owned by `Live` and runs `ac.VerifyBundle(t, t.HighWater(), ac.GenesisHead(realm, account), b, nil)`. The mutex covers any state `VerifyBundle` keeps on `t`.
- **The verdict is one of four.** `Verified`; `Inconclusive` for `delegation_unknown` and `Unavailable`; `Superseded` for `ReasonSupersededUncovered`; `Refused` for any other reason. The implementer takes the reason names from `chain.go`, and a table test pins the mapping.
- **Genesis is the right head.** A new account has no pin and no prior entry, so `GenesisHead` is the head the authority signed against.
- **`enroll` builds the bundle.** It takes the stored `submit`'s published positions, `result` and `result_sig` from the committed answer, and `held_status` empty. The authority's `AuthenticateBundle` stays authority-only.

**Rejected: verify against the `Trust` of whichever accepted delegation signed the result.** It would accept a result that T7 calls superseded, which weakens the authority's own rule. **Rejected: put `Trust` back into the issued `Config`.** It reverses C3 decision 18 and shares a mutable `Trust` with the signer.

The device result is checked for structure only (decision 15). Its signature needs `VerifyDeviceLedger` and a device status, both deferred (decision 23).

## 8. Signals

| Log class | Level | When |
|---|---|---|
| `enroll_submitted` | info | the submit committed |
| `enroll_receipt_unverified` | warn | an inconclusive verdict |
| `enroll_receipt_superseded` | warn | a `Superseded` verdict |
| `enroll_receipt_orphan` | info | a receipt for an erased account |
| `enroll_sweep` | error | the sweep failed a database step |

Each line carries the request id and the class. None carries an account id, a key or a digest.

| Reason code | Event | Evidence |
|---|---|---|
| `authority_enroll_receipt_refused` | `security_control` / `denied` / `critical` | the request id |
| `authority_key_binding_blocked` | `security_control` / `denied` / `medium` | the request id |
| `authority_key_binding_superseded` | `security_control` / the vocabulary's non-denial outcome / `high` | the superseded request id |

No event carries an account id. The three codes join the closed vocabulary in `internal/securityevent`. The receipt and the sweep raise them through the worker's existing `onSecurityEvent` path, which keeps its 8 per second limit. The supersede event is raised after a definite commit only. An ambiguous commit logs and raises nothing, since the reset may not have landed.

## 9. Guards

- **Writers.** A new source scan, `TestOnlyFourWritersTouchPublicKeys`, fails on any non-test `INSERT INTO public_keys`, `UPDATE public_keys` or `DELETE FROM public_keys` outside the four writers of decision 6. `internal/testhelpers/testserver.go` is the one listed exception. Any other match the first run finds is listed with its reason or removed.
- **Server closure.** `TestOnlyTheServerDependsOnTheClient` changes. `cmd/server` may now reach `sign/txsign` and its `sign/internal/cak`, and still never `sign/relaysign` or the authority's `store`. The authority's `signer` package is admitted only as `sign/internal/cak`'s dependency: it is an in-memory P-384 sign-and-verify primitive whose imports are the standard library and `authoritycontract`, with no key store, and the CAK's key comes from the credential file. The guard pins both facts: `cak` is the only server dependency that imports `signer`, and `signer` imports nothing outside the standard library and `authoritycontract`. `internal/api` and `cmd/account-authority` still reach no client package.
- **Importers.** `importerAllowlist[txsignPkg]` becomes `{enroll}`. `TestOnlyTheSignerImportsTheOutbox` is unchanged: the receipt hook's methods use standard types only, so `enroll` never imports `outbox`, and only `startup` reads the outbox for the sweep.
- **Leaf.** A new test pins that `internal/keystatus` imports only the standard library.
- **Freshness.** A source test pins that `channels` never names `account_key_bindings`.
- **Custody.** The CAK custody test is unchanged. `enroll` never reads the CAK.

## 10. Testing

All database tests run with `-p 1` and use real P-384 points from `authoritytest`. The answers come from `authoritytest.EnrollNew` and the in-process authority, not hand-built JSON.

- **Migration.** Up then down then up. The down refuses under a `pending` and an `active` binding, after taking its lock, and drops an empty table. Each shape CHECK refuses its bad row.
- **Trigger.** It refuses a key change and a second row under `pending`, `active` and `blocked` (a fenced status, decision 21), and with `session_replication_role = replica`. Controls: `unenrolled` and `superseded` pass, and a demote earlier in the same transaction passes. The runtime role cannot disable it.
- **Submit.** One test per refusal of § 5.2, each with a control that passes. The same intent twice stores one row. Another intent under the same id is a 409. A CAK read failure stores nothing.
- **Receipt.** Each check of decision 15 has a mutation test: change one field, and the binding never becomes `active`. One test per row of the § 5.3 table. An `Apply` error rolls back the record, and the row is resent.
- **Seam.** `VerifyPublished` under a halted read, a new delegation not yet read, a renewal that moved the minimum serial, and two concurrent callers.
- **Locks.** Concurrent pairs, each run many times: submit and `ReplaceMyKeys`, receipt and `ChangePassword`, receipt and `RecoveryResetAccount`, receipt and erasure, sweep and receipt. None deadlocks, and the result matches the order of § 6.
- **Reads.** A member in each status is returned with key bytes. The member count is unchanged.
- **End to end.** Password sign-up and SSO sign-up, then the submit, end at `active` against the in-process authority. An account created while the client was unset is refused.

## 11. Residuals

1. **A renewal race can leave a binding `pending` for good** (decision 20). Fail closed: `ReplaceMyKeys` stays refused, and `RecoveryResetAccount` still works. Resolved by the superseded sweep of [Head Monitor](2026-12-24-authority-monitor-design.md) (§ 5.1).
2. **The device result's signature is not checked** (decision 23).
3. **The authority keeps an erased account's record** until `erase` ships.
4. **A `blocked` or `superseded` account cannot enroll again.** The authority already holds sequence 1 for it. `rotate_ek` or `recover` clears it.
5. **Accounts without a marker stay `unenrolled`** until the additive-enrollment slice.
6. **Before the authority seals its legacy population,** it answers `not_sealed`. The row stays pending and is retried, so enrollments flow after the seal.
7. **A table owner can disable the trigger.** The source scan and the route checks are the second line.
8. **The down migration loses every marker** (§ 4).

## 12. Docs to update

- `CHANGELOG.md`, under `[Prerelease]` / `### Added`: "**Account authority:** an account created while the authority client is configured can enroll its E2EE key with the authority after sign-in. Key reads now report `key_status`, and a key replacement is refused while the key is enrolled. To enroll, the client first decrypts a challenge sent to that key, which proves that it holds the private key."
- `services/control-plane/README.md`: the `authorityclient` entry names `enroll`, the receipt and the sweep. A new entry names `internal/keystatus`.
- `docs/api/openapi.yaml`: the new `POST /users/me/keys/enrollment` and `POST /users/me/keys/enrollment/challenge` with every status of § 5.2; `key_status` on `/users/{user_id}/public-key` and `/servers/{id}/member-public-keys`; the new 409 on `PUT /users/me/keys`.
- `docs/api/README.md`: the Users count goes from 23 to 25, and the route list gains both enrollment routes. Leave any `[internal]` line byte-for-byte.
- `.claude/rules/domains/migrations.md`: a 000260 section with the guarded down, the `force 260` recovery and the Key Tables entry.
- `.claude/rules/domains/backend.md`: the lock order of § 6 and the trigger inversion argument.
- `docs/self-hosting/authority-key-succession.md`: what a renewal does to a pending enrollment (residual 1).

**Protected paths, applied in this PR under the maintainer's marker.** `internal/auth/`, `internal/oauth/`, `internal/authorityclient/` (including `sign/txsign`, `startup`, `outbox` and the new `enroll`) and `internal/securityevent/`. The new migration is a new file, so the applied-migration guard allows it. `internal/keystatus/` matches no protected pattern. Adding it to `.protected_patterns` in `.claude/repo-config.json` is one line in this PR.

## 13. Phase-8 reviewers

From the dispatch table in `.claude/skills/_shared/pr-review-agent-dispatch.md`:

- `@red-team`, mandatory (`**/auth/**` files, key-lifecycle content). It owns the fence, the receipt and the key reads.
- `@security-reviewer`, always on. It shares that ownership. This repository has no e2ee reviewer row, so these two cover what such a reviewer would.
- `@migration-reviewer`, for 000260.
- `@pr-review-toolkit:silent-failure-hunter`, for the Go changes, the receipt's error paths above all.
- `@test-reviewer` (or the plugin test analyser), `@docs-reviewer`, `@code-reviewer` unless Codex code review covers the head, and `@scope-reviewer` for a `type: feature` label.

## 14. Decisions on the items left open in the draft

The maintainer took the recommended answer on each (2026-12-22).

20. **A result superseded by a renewal race stays `pending`.** The authority signs under delegation N and the CP reads N+1 before it verifies, so T7 calls the result superseded. The binding stays `pending` with receipt `superseded`, which fails closed. Clearing it needs a head read and `VerifyChain` with a covering status, which belong to the client-side chain verification slice. [Head Monitor](2026-12-24-authority-monitor-design.md) adds both (its decisions 10-13).
21. **`blocked` is fenced like `pending` and `active`.** The authority may hold a blocked account as active. The trigger, `RefuseIfBoundTx` and the down guard treat `blocked` as bound, and `SupersedeTx` demotes it to `superseded`. The bound status set, used in § 4, § 5.5 and decision 5, is `pending`, `active`, `blocked`.
22. **The distribution freshness check gets no `key_status`.** Decision 4 names it among the reads, but it returns no key bytes, only counts and stale user ids, and the status would add a binding read to the distribution transaction. It stays unchanged, and a source test pins that it never filters on or reads the binding (§ 9).
23. **The device result's signature is checked structurally only.** Full verification needs `VerifyDeviceLedger` and a device status, both deferred. This slice accepts the structural check of decision 15.
24. **A `conflict` answer blocks the binding.** The authority holds another intent under this request id, so its state for the account is unknown. The binding goes to `blocked` with reason `request_conflict`. Returning it to `unenrolled` could let a second enrollment race the first.

## 15. Decision 25: proof of possession of the EK

The maintainer chose this on 2026-12-23, after a security review of the precondition.

**The gap.** The precondition checks that the EK binding's public key equals the `public_keys` row. That key is public. A stolen session alone, without the password or the device, could make its own root and device keys and submit an EK binding that names the victim's key. The authority would then record the attacker's root for the account. Step-up does not close this: SSO accounts have no password, and a new account rarely has MFA.

**The rule.** `enroll_new` needs proof that the caller holds the EK private key:

1. `POST /api/v1/users/me/keys/enrollment/challenge`, behind `AuthRequired` and `RateLimitByUser` at 3 per minute. In one transaction it takes the login-family fence (`credepoch.GuardFamilyTx`, users `FOR SHARE`, as the submit does; a revoked or stale session answers 401), then locks the binding `FOR UPDATE`. The binding must carry a marker and be `unenrolled`, else the same 403 or 409 codes as § 5.2. It draws 32 random bytes from `crypto/rand`, stores `challenge_digest = SHA-384(nonce)` and `challenge_expires_at = NOW() + 5 minutes` (a new challenge replaces the old one), and answers `{"alg": "rsa-oaep-4096-sha256", "ciphertext": <base64>}`. The ciphertext is RSA-OAEP with SHA-256 under the `public_keys` row's key, with the OAEP label `concord-enroll-challenge-v1:` followed by the account id.
2. The submit body gains `challenge_response`, the decrypted 32 bytes in standard base64. The `enroll_new` precondition checks it right after it locks the binding: the digest must be set, unexpired, and equal `SHA-384(response)` in constant time, else 403 `authority_enroll_challenge_failed`. The move to `pending` clears both columns, so a challenge is used once.
3. The same intent under a stored request id still returns the stored row before the precondition (§ 5.2 step 1). That replay creates nothing new, so it needs no challenge.

**Schema.** Migration 000260 gains `challenge_digest BYTEA CHECK (octet_length(challenge_digest) = 48)` and `challenge_expires_at TIMESTAMPTZ`, both NULL together (a CHECK). The runtime role may UPDATE both. The transition trigger allows a change to them only while the status stays `unenrolled`, and requires them NULL on any row that is not `unenrolled`.

**PQC.** The `alg` tag is the seam for Self-Hosted#46. An ML-KEM EK answers with an encapsulation as the `ciphertext`, and the client returns the shared secret as the `challenge_response`. The digest, the expiry and the precondition check stay the same.

**Residuals.** The challenge stops a session-only attacker. It does not stop an attacker who also holds the device's EK private key, who can already decrypt everything sent to the account. The Desktop ceremony (deferred) must implement the decrypt step.

## 16. Decisions 26-27: the registration factor attests a fresh sign-up and its key

26. **The registration factor attests the key written at sign-up.** An account whose `key_version` is not 1 (replaced or reset before enrolling) is not eligible for `enroll_new`; it waits for the additive enrollment path, as decision 2's unmarked accounts do. Found by the Phase 4 red-team: email-only recovery could otherwise enroll an attacker's key as the account's root.

Both sign-up paths write `public_keys.key_version = 1`, and `ReplaceMyKeys` and `RecoveryResetAccount` raise it. The marker survives both, because `SupersedeTx` leaves an `unenrolled` binding as it is. The challenge route and the `enroll_new` precondition (§ 5.2) therefore each read `key_version` with the key and answer 403 `authority_enroll_not_eligible` when it is not 1.

27. **The registration factor attests a fresh sign-up.** Both enrollment routes refuse an account whose `registered_at` is more than 7 days old (403 `authority_enroll_not_eligible`); it waits for the additive enrollment path, as decision 2's unmarked accounts do. Found by the Phase 8 security review: without a bound, a password stolen months later could enroll an attacker's root first.
