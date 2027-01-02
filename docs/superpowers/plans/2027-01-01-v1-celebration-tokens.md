# V1.0 Celebration Promotional Tokens & Campaign CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enable Concord Voice's New Year / v1.0 celebration campaign granting every active verified account (`users.disabled = FALSE AND users.email_verified = TRUE`) a single-use, account-bound token for 60 days of **Hypersonic (Mach 1)** — with no credit card required, a configurable 90-day redemption deadline (default `2027-04-01T00:00:00Z`), crash-resumable SMTP delivery via `cmd/promo-campaign`, expiry-sweep boost-slot cleanup, and Desktop `BoostSlotPanel` support for code-sourced bundled subscriptions.

**Architecture:** Generic schema migrations, redemption/credit/boost-slot/expiry-sweep engine changes, branded email template, OpenAPI contract updates, and the resumable campaign CLI live upstream in `Concord-Voice/Self-Hosted` (mirrored to `Hosted` via `upstream-import.yml`). A small UI update in `Concord-Voice/Desktop` surfaces `code.plan` and renders `BoostSlotPanel` for code-sourced bundled plans without requiring a Stripe row.

**Tech Stack:** Go 1.24, PostgreSQL 16 (`golang-migrate`, `squawk`), Gin, `html/template`, React, TypeScript, Zustand, Zod, Vitest.

**Spec:** [`docs/superpowers/specs/2027-01-01-v1-celebration-tokens-design.md`](../specs/2027-01-01-v1-celebration-tokens-design.md)

## Global Constraints

- Public repositories (`Self-Hosted`, `Desktop`): **zero competitor names** anywhere in code, comments, tests, docs, or templates.
- All SQL is parameterized (`$1`, `$2`); no `fmt.Sprintf` SQL.
- Plaintext redemption codes and SHA-256 code hashes MUST NEVER be stored in `promo_campaign_deliveries`, `redemption_code_issuance`, logs, or dev-mode email output.
- No-oracle property preserved: wrong-account redemption of a `target_user_id`-bound code MUST return generic `ErrCodeNotValid` (HTTP 400 `"That code is not valid."`).
- Canonical lock order `users -> servers` preserved in `grantPremiumSubscription` (when extending an assigned boost slot) and `ExpirySweeper.expireOne`.
- Migrations follow PostgreSQL 16 and `.squawk.toml` rules (`SET LOCAL lock_timeout = '3s'`, FKs to live tables added `NOT VALID` and validated in a separate migration, `CREATE INDEX CONCURRENTLY` on existing live tables in its own single-statement file, paired `.down.sql` for every `.up.sql`).
- Conventional Commits with bare `type:` (no parenthesized scope) + `Co-Authored-By` trailer; never bypass hooks with `--no-verify`.
- Quality Gate thresholds: ≥ 80% new code coverage, 0 new blocker/critical issues, 0 new high-confidence security hotspots.
- Zero edits to any path in `.claude/agentic-protected-paths.json`.

## Review Focus

1. **Partial-crash / SMTP-failure retry after minting a code whose plaintext was never persisted:** If a user's delivery row is `'minted'` or `'failed'` and its old code has `redemption_count = 0`, re-running the campaign revokes the old code and mints a fresh replacement so only one valid code ever exists; if the old code already has `redemption_count > 0`, re-running marks the row `'sent'` without revoking or minting a second code. *(Pinned in Task 6 tests)*
2. **Account-bound code redeemed by a different user:** Attempting to redeem another user's `target_user_id`-bound code returns `ErrCodeNotValid` (never an oracle error), leaves `redemption_count = 0`, and allows the rightful owner to redeem afterward. *(Pinned in Task 2 tests)*
3. **Stacking a legacy `supersonic` code on top of an existing `hypersonic_mach1` code grant (and vice versa):** Stacking a `supersonic` code onto an active `hypersonic_mach1` code row extends both `subscriptions.current_period_end` and any assigned `server_subscriptions.current_period_end` without downgrading `subscriptions.plan` or losing the boost slot; stacking `hypersonic_mach1` onto an existing `supersonic` code row upgrades `plan` to `hypersonic_mach1` and provisions the `bundle_boost_slots` row. *(Pinned in Task 3 tests)*
4. **Code-sourced `hypersonic_mach1` boost slot assigned to a server when the 60-day grant lapses:** `ExpirySweeper.SweepExpired` locks `users -> servers`, flips `subscriptions.status = 'expired'`, clears `bundle_boost_slots.assigned_server_id`, cancels the linked `server_subscriptions` (`source = 'bundle_slot'`), and fires both `OnTierChangeVersioned` and `OnServerTierChange` post-commit; a concurrent code extension under the user lock aborts expiry cleanly. *(Pinned in Task 5 tests)*
5. **Renewing Stripe subscriber redeeming a 60-day `hypersonic_mach1` code on a different plan vs. same plan:** Same-plan renewing `hypersonic_mach1` subscriber receives exact 2-month credit (with Founders discount if active) without confirmation; a `supersonic` or `wing` renewing subscriber receives `409 credit_confirmation_required` quoting `$23.98` USD (`2398` cents) and leaves the code unconsumed until `confirm_credit: true` is sent. *(Pinned in Task 3 tests)*

---

### Task 1: Squawk-Clean Schema Migrations `000311`–`000314` & Round-Trip Tests (`Self-Hosted`)

**Files:**
- Create: `services/control-plane/migrations/000311_redemption_code_target_user.up.sql`
- Create: `services/control-plane/migrations/000311_redemption_code_target_user.down.sql`
- Create: `services/control-plane/migrations/000312_promo_campaign_deliveries.up.sql`
- Create: `services/control-plane/migrations/000312_promo_campaign_deliveries.down.sql`
- Create: `services/control-plane/migrations/000313_validate_promo_campaign_fks.up.sql`
- Create: `services/control-plane/migrations/000313_validate_promo_campaign_fks.down.sql`
- Create: `services/control-plane/migrations/000314_idx_redemption_codes_target_user.up.sql`
- Create: `services/control-plane/migrations/000314_idx_redemption_codes_target_user.down.sql`
- Test: `services/control-plane/internal/database/migration_000311_promo_campaign_test.go`

**Interfaces:**
- Produces:
  - Column `redemption_codes.target_user_id UUID NULL` with FK `redemption_codes_target_user_id_fkey` (`ON DELETE CASCADE`) and partial index `idx_redemption_codes_target_user`
  - Table `promo_campaign_deliveries (campaign_id, user_id, code_id, status, attempts, last_error_class, sent_at, created_at, updated_at)` with `PRIMARY KEY (campaign_id, user_id)`, index `idx_promo_campaign_deliveries_campaign_status`, and guarded down migration

- [ ] **Step 1: Write the failing migration test**

Create `services/control-plane/internal/database/migration_000311_promo_campaign_test.go`:

```go
package database_test

import (
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func migration000311SQL(t *testing.T, direction string) string {
	t.Helper()
	m285 := migrationReadFile(t, "../../migrations/000311_redemption_code_target_user."+direction+".sql")
	m286 := migrationReadFile(t, "../../migrations/000312_promo_campaign_deliveries."+direction+".sql")
	m287 := migrationReadFile(t, "../../migrations/000313_validate_promo_campaign_fks."+direction+".sql")
	if direction == "down" {
		return m287 + "\n" + m286 + "\n" + m285
	}
	return m285 + "\n" + m286 + "\n" + m287
}

func TestMigration000311_UpDownUpRoundTripAndConstraints(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	db := testhelpers.AdminDB(t)
	tx, err := db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { migrationRollback(t, tx) })

	_, err = tx.Exec(migration000311SQL(t, "down"))
	require.NoError(t, err, "down must succeed when promo_campaign_deliveries has no sent rows")

	var colExists, tableExists bool
	require.NoError(t, tx.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM information_schema.columns
		WHERE table_name = 'redemption_codes' AND column_name = 'target_user_id')`).Scan(&colExists))
	require.NoError(t, tx.QueryRow(`SELECT to_regclass('promo_campaign_deliveries') IS NOT NULL`).Scan(&tableExists))
	assert.False(t, colExists)
	assert.False(t, tableExists)

	_, err = tx.Exec(migration000311SQL(t, "up"))
	require.NoError(t, err, "up must reapply cleanly after down")

	for _, name := range []string{
		"redemption_codes_target_user_id_fkey",
		"promo_campaign_deliveries_user_id_fkey",
		"promo_campaign_deliveries_code_id_fkey",
	} {
		var validated bool
		err := tx.QueryRow(`SELECT convalidated FROM pg_constraint WHERE conname = $1`, name).Scan(&validated)
		require.NoError(t, err, "constraint %s must exist", name)
		assert.True(t, validated, "constraint %s must be validated", name)
	}

	user := ts.CreateTestUser(t, "m285_user")
	var codeID uuid.UUID
	require.NoError(t, tx.QueryRow(`
		INSERT INTO redemption_codes (code_hash, grant_kind, single_use, max_redemptions, target_user_id)
		VALUES ($1, 'premium:subscription', TRUE, 1, $2)
		RETURNING id`, "hash-"+uuid.NewString(), user.ID).Scan(&codeID))

	// Invalid status must be rejected by CHECK.
	_, err = tx.Exec(`SAVEPOINT m285_bad_status`)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO promo_campaign_deliveries (campaign_id, user_id, code_id, status)
		VALUES ('camp-1', $1, $2, 'unknown')`, user.ID, codeID)
	migrationRequirePQError(t, err, "23514", "")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT m285_bad_status`)
	require.NoError(t, err)

	// Negative attempts must be rejected by CHECK.
	_, err = tx.Exec(`SAVEPOINT m285_bad_attempts`)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO promo_campaign_deliveries (campaign_id, user_id, code_id, status, attempts)
		VALUES ('camp-1', $1, $2, 'failed', -1)`, user.ID, codeID)
	migrationRequirePQError(t, err, "23514", "")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT m285_bad_attempts`)
	require.NoError(t, err)

	// Guarded down must refuse to drop when a 'sent' row exists.
	_, err = tx.Exec(`
		INSERT INTO promo_campaign_deliveries (campaign_id, user_id, code_id, status, attempts, sent_at)
		VALUES ('camp-1', $1, $2, 'sent', 1, NOW())`, user.ID, codeID)
	require.NoError(t, err)

	_, err = tx.Exec(`SAVEPOINT m285_guarded_down`)
	require.NoError(t, err)
	_, err = tx.Exec(migration000311SQL(t, "down"))
	migrationRequirePQError(t, err, "23001", "")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT m285_guarded_down`)
	require.NoError(t, err)
}

func TestMigration000314_IndexExists(t *testing.T) {
	testhelpers.SetupTestServer(t)
	var exists bool
	err := testhelpers.AdminDB(t).QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM pg_indexes
			WHERE tablename = 'redemption_codes'
			  AND indexname = 'idx_redemption_codes_target_user'
		)`).Scan(&exists)
	require.NoError(t, err)
	assert.True(t, exists)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/database -run 'TestMigration000311|TestMigration000314'`
Expected: FAIL because migrations `000311`–`000314` do not exist yet.

- [ ] **Step 3: Create migrations `000311`–`000314`**

`000311_redemption_code_target_user.up.sql`:
```sql
SET LOCAL lock_timeout = '3s';

ALTER TABLE redemption_codes
    ADD COLUMN IF NOT EXISTS target_user_id UUID NULL;

ALTER TABLE redemption_codes
    ADD CONSTRAINT redemption_codes_target_user_id_fkey
        FOREIGN KEY (target_user_id) REFERENCES users(id) ON DELETE CASCADE NOT VALID;
```

`000311_redemption_code_target_user.down.sql`:
```sql
SET LOCAL lock_timeout = '3s';

ALTER TABLE redemption_codes
    DROP CONSTRAINT IF EXISTS redemption_codes_target_user_id_fkey;

ALTER TABLE redemption_codes
    DROP COLUMN IF EXISTS target_user_id;
```

`000312_promo_campaign_deliveries.up.sql`:
```sql
SET LOCAL lock_timeout = '3s';

CREATE TABLE IF NOT EXISTS promo_campaign_deliveries (
    campaign_id      VARCHAR(64) NOT NULL,
    user_id          UUID        NOT NULL,
    code_id          UUID        NOT NULL,
    status           VARCHAR(16) NOT NULL
                         CONSTRAINT promo_campaign_deliveries_status_check
                         CHECK (status IN ('minted', 'sent', 'failed')),
    attempts         INT         NOT NULL DEFAULT 0
                         CONSTRAINT promo_campaign_deliveries_attempts_check
                         CHECK (attempts >= 0),
    last_error_class VARCHAR(64) NULL,
    sent_at          TIMESTAMPTZ NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (campaign_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_promo_campaign_deliveries_campaign_status
    ON promo_campaign_deliveries (campaign_id, status);

ALTER TABLE promo_campaign_deliveries
    ADD CONSTRAINT promo_campaign_deliveries_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE NOT VALID,
    ADD CONSTRAINT promo_campaign_deliveries_code_id_fkey
        FOREIGN KEY (code_id) REFERENCES redemption_codes(id) ON DELETE CASCADE NOT VALID;
```

`000312_promo_campaign_deliveries.down.sql`:
```sql
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regclass('promo_campaign_deliveries') IS NOT NULL THEN
        LOCK TABLE promo_campaign_deliveries IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (SELECT 1 FROM promo_campaign_deliveries WHERE status = 'sent') THEN
            RAISE EXCEPTION 'refusing to drop promo_campaign_deliveries with sent audit rows'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
END
$$;

DROP TABLE IF EXISTS promo_campaign_deliveries;
```

`000313_validate_promo_campaign_fks.up.sql`:
```sql
SET LOCAL lock_timeout = '5s';

ALTER TABLE redemption_codes
    VALIDATE CONSTRAINT redemption_codes_target_user_id_fkey;

ALTER TABLE promo_campaign_deliveries
    VALIDATE CONSTRAINT promo_campaign_deliveries_user_id_fkey,
    VALIDATE CONSTRAINT promo_campaign_deliveries_code_id_fkey;
```

`000313_validate_promo_campaign_fks.down.sql`:
```sql
-- No-op: constraint validation cannot be undone; 000311/000312 down drops the FKs.
```

`000314_idx_redemption_codes_target_user.up.sql`:
```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_redemption_codes_target_user
    ON redemption_codes (target_user_id)
    WHERE target_user_id IS NOT NULL;
```

`000314_idx_redemption_codes_target_user.down.sql`:
```sql
DROP INDEX CONCURRENTLY IF EXISTS idx_redemption_codes_target_user;
```

- [ ] **Step 4: Run migration tests and pairing check**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/database -run 'TestMigrationVersionsAreUniqueAndPaired|TestMigration000311|TestMigration000314'`
Expected: PASS.
Also run `squawk --config .squawk.toml services/control-plane/migrations/000311_redemption_code_target_user.up.sql services/control-plane/migrations/000312_promo_campaign_deliveries.up.sql services/control-plane/migrations/000313_validate_promo_campaign_fks.up.sql services/control-plane/migrations/000314_idx_redemption_codes_target_user.up.sql` if `squawk` is installed.

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/migrations/000311_* services/control-plane/migrations/000312_* services/control-plane/migrations/000313_* services/control-plane/migrations/000314_* services/control-plane/internal/database/migration_000311_promo_campaign_test.go
git commit -m "feat: add target_user_id and promo_campaign_deliveries migrations

Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 2: Account-Bound Code Issuance & Claiming (`Self-Hosted` `internal/redemption`)

**Files:**
- Modify: `services/control-plane/internal/redemption/issuer.go`
- Modify: `services/control-plane/internal/redemption/engine.go`
- Modify: `services/control-plane/internal/redemption/handler.go`
- Test: `services/control-plane/internal/redemption/target_user_integration_test.go`

**Interfaces:**
- Consumes: `redemption_codes.target_user_id` (Task 1)
- Produces:
  - `IssueSpec.TargetUserID uuid.NullUUID`
  - `errIssueTargetUserInvalid`
  - `func (i *Issuer) IssueTx(ctx context.Context, tx *sql.Tx, spec IssueSpec) ([]IssuedCode, error)`
  - `func (e *Engine) claimCode(ctx context.Context, tx *sql.Tx, codeHash string, userID uuid.UUID) (claimResult, error)`

- [ ] **Step 1: Write the failing integration test**

Create `services/control-plane/internal/redemption/target_user_integration_test.go`:

```go
package redemption

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTargetUserCode_NoOracleRejectionAndOwnerSuccess(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "target_owner")
	other := ts.CreateTestUser(t, "target_other")
	ownerID := uuid.MustParse(owner.ID)
	otherID := uuid.MustParse(other.ID)

	issuer := NewIssuer(ts.DB, NewCatalog(), NewDBAuditSink())
	codes, err := issuer.Issue(ctx, IssueSpec{
		GrantKind:    GrantPremiumSubscription,
		GrantParams:  map[string]any{"months": 1},
		Count:        1,
		Prefix:       "V1",
		SingleUse:    true,
		TargetUserID: uuid.NullUUID{UUID: ownerID, Valid: true},
		BatchID:      "test-target-user",
		Context:      IssuerContextCLI,
	})
	require.NoError(t, err)
	require.Len(t, codes, 1)

	engine := NewEngine(ts.DB, NewCatalog(), nil)

	// Wrong user must see generic ErrCodeNotValid and leave redemption_count = 0.
	_, err = engine.Redeem(ctx, otherID, codes[0].Plaintext)
	assert.ErrorIs(t, err, ErrCodeNotValid)

	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT redemption_count FROM redemption_codes WHERE id = $1`, codes[0].ID).Scan(&count))
	assert.Equal(t, 0, count)

	// Rightful owner succeeds.
	outcome, err := engine.Redeem(ctx, ownerID, codes[0].Plaintext)
	require.NoError(t, err)
	assert.NotEmpty(t, outcome.Description)
}

func TestTargetUserCode_ValidationRejectsMultiCodeOrMultiUse(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	issuer := NewIssuer(ts.DB, NewCatalog(), NewDBAuditSink())
	uid := uuid.NullUUID{UUID: uuid.New(), Valid: true}

	_, err := issuer.Issue(context.Background(), IssueSpec{
		GrantKind:    GrantPremiumSubscription,
		Count:        2,
		SingleUse:    true,
		TargetUserID: uid,
	})
	assert.ErrorIs(t, err, errIssueTargetUserInvalid)

	_, err = issuer.Issue(context.Background(), IssueSpec{
		GrantKind:    GrantPremiumSubscription,
		Count:        1,
		SingleUse:    false,
		MaxRedeems:   intPtr(2),
		TargetUserID: uid,
	})
	assert.ErrorIs(t, err, errIssueTargetUserInvalid)
}

func TestIssueTx_RollsBackWithCallerTx(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	user := ts.CreateTestUser(t, "tx_rollback_user")
	issuer := NewIssuer(ts.DB, NewCatalog(), NewDBAuditSink())

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	codes, err := issuer.IssueTx(ctx, tx, IssueSpec{
		GrantKind:    GrantPremiumSubscription,
		Count:        1,
		SingleUse:    true,
		TargetUserID: uuid.NullUUID{UUID: uuid.MustParse(user.ID), Valid: true},
		BatchID:      "tx-rollback-batch",
		Context:      IssuerContextCLI,
	})
	require.NoError(t, err)
	require.Len(t, codes, 1)
	require.NoError(t, tx.Rollback())

	var exists bool
	require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS (SELECT 1 FROM redemption_codes WHERE id = $1)`, codes[0].ID).Scan(&exists))
	assert.False(t, exists)
}

func intPtr(n int) *int { return &n }
```

- [ ] **Step 2: Run test to verify it fails**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/redemption -run 'TestTargetUserCode|TestIssueTx'`
Expected: FAIL because `TargetUserID`, `errIssueTargetUserInvalid`, and `IssueTx` are undefined.

- [ ] **Step 3: Implement minimal changes in `issuer.go`, `engine.go`, and `handler.go`**

In `services/control-plane/internal/redemption/issuer.go`:
- Add `TargetUserID uuid.NullUUID` to `IssueSpec`.
- Add `errIssueTargetUserInvalid = errors.New("redemption: target_user_id requires count=1 and single_use=true")`.
- In `normalizeAndValidateSpec`:
  ```go
  if spec.TargetUserID.Valid && (spec.Count != 1 || !spec.SingleUse) {
      return IssueSpec{}, errIssueTargetUserInvalid
  }
  ```
- Extract `IssueTx(ctx context.Context, tx *sql.Tx, spec IssueSpec) ([]IssuedCode, error)`:
  - Calls `normalizeAndValidateSpec`, marshals params, re-checks `spec.Count < 1 || spec.Count > MaxBatchSize`, inserts into `redemption_codes` including `target_user_id` (`nullableUUID(spec.TargetUserID)`), calls `i.audit.RecordGeneration(ctx, tx, ...)`, returns `issued` without committing.
- Update `Issue` to begin a tx, call `i.IssueTx(ctx, tx, spec)`, and commit.

In `services/control-plane/internal/redemption/engine.go`:
- Update `claimCode` signature to `claimCode(ctx context.Context, tx *sql.Tx, codeHash string, userID uuid.UUID) (claimResult, error)`.
- Add `AND (target_user_id IS NULL OR target_user_id = $2)` to the `WHERE` clause and pass `userID` as `$2`.
- Update the call site in `RedeemConfirmed` to `e.claimCode(ctx, tx, codeHash, userID)`.

In `services/control-plane/internal/redemption/handler.go`:
- Add `errors.Is(err, errIssueTargetUserInvalid)` to the HTTP 400 switch in `handleIssueError`.

- [ ] **Step 4: Run test to verify it passes**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/redemption -run 'TestTargetUserCode|TestIssueTx'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/internal/redemption/issuer.go services/control-plane/internal/redemption/engine.go services/control-plane/internal/redemption/handler.go services/control-plane/internal/redemption/target_user_integration_test.go
git commit -m "feat: support account-bound single-use redemption codes and IssueTx

Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 3: `hypersonic_mach1` & Exact-Day Grants, Boost-Slot Provisioning, Day-Based Code Credit & `cmd/issue-codes` (`Self-Hosted`)

**Files:**
- Modify: `services/control-plane/internal/redemption/credit.go`
- Modify: `services/control-plane/internal/redemption/grants.go`
- Modify: `services/control-plane/internal/redemption/issuer.go`
- Modify: `services/control-plane/internal/redemption/handler.go`
- Modify: `services/control-plane/internal/billing/credit.go`
- Modify: `services/control-plane/cmd/issue-codes/main.go`
- Test: `services/control-plane/internal/redemption/hypersonic_integration_test.go`
- Test: `services/control-plane/internal/billing/credit_test.go`
- Test: `services/control-plane/cmd/issue-codes/main_test.go`

**Interfaces:**
- Consumes: `IssueSpec`, `IssueTx` (Task 2), `bundle_boost_slots` and `server_subscriptions` schemas (existing `000245`–`000249`)
- Produces:
  - `redemption.PlanHypersonicMach1 = "hypersonic_mach1"`
  - `redemption.CreditRequest.Days int`
  - `errIssueDurationInvalid`
  - `-days` flag in `cmd/issue-codes`

- [ ] **Step 1: Write the failing tests**

Create `services/control-plane/internal/redemption/hypersonic_integration_test.go`:

```go
package redemption

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGrantHypersonicMach1_60DaysAndStackingInvariants(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	user := ts.CreateTestUser(t, "hypersonic_user")
	userID := uuid.MustParse(user.ID)
	serverID := uuid.MustParse(ts.CreateTestServer(t, user.ID, "Boosted"))

	issuer := NewIssuer(ts.DB, NewCatalog(), NewDBAuditSink())
	engine := NewEngine(ts.DB, NewCatalog(), nil)

	// Mint & redeem 60-day hypersonic_mach1 code.
	hypCodes, err := issuer.Issue(ctx, IssueSpec{
		GrantKind:   GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": PlanHypersonicMach1, "days": 60},
		Count:       1,
		SingleUse:   true,
		Context:     IssuerContextCLI,
	})
	require.NoError(t, err)
	before := time.Now()
	out, err := engine.Redeem(ctx, userID, hypCodes[0].Plaintext)
	require.NoError(t, err)
	assert.Equal(t, "Hypersonic (Mach 1) unlocked for 60 days", out.Description)

	var subID, slotID uuid.UUID
	var plan string
	var periodEnd time.Time
	require.NoError(t, ts.DB.QueryRow(`
		SELECT id, plan, current_period_end FROM subscriptions
		WHERE user_id = $1 AND source = 'code' AND status = 'active'`, userID).Scan(&subID, &plan, &periodEnd))
	assert.Equal(t, PlanHypersonicMach1, plan)
	assert.WithinDuration(t, before.AddDate(0, 0, 60), periodEnd, 15*time.Second)

	var tier string
	require.NoError(t, ts.DB.QueryRow(`
		SELECT id, tier FROM bundle_boost_slots WHERE subscription_id = $1`, subID).Scan(&slotID, &tier))
	assert.Equal(t, "mach1", tier)

	// Assign the slot to a server so stacking must extend server_subscriptions too.
	_, err = ts.DB.Exec(`UPDATE bundle_boost_slots SET assigned_server_id = $1, assigned_at = NOW() WHERE id = $2`, serverID, slotID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'bundle_slot', $3, NOW(), $4)`, serverID, userID, slotID, periodEnd)
	require.NoError(t, err)

	// Stack a legacy supersonic 1-month code: plan stays hypersonic_mach1 and server sub extends.
	supCodes, err := issuer.Issue(ctx, IssueSpec{
		GrantKind:   GrantPremiumSubscription,
		GrantParams: map[string]any{"months": 1},
		Count:       1,
		SingleUse:   true,
		Context:     IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = engine.Redeem(ctx, userID, supCodes[0].Plaintext)
	require.NoError(t, err)

	var afterPlan string
	var afterEnd, srvEnd time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT plan, current_period_end FROM subscriptions WHERE id = $1`, subID).Scan(&afterPlan, &afterEnd))
	assert.Equal(t, PlanHypersonicMach1, afterPlan)
	assert.True(t, afterEnd.After(periodEnd.AddDate(0, 0, 27)))
	require.NoError(t, ts.DB.QueryRow(`
		SELECT current_period_end FROM server_subscriptions
		WHERE bundle_slot_id = $1 AND source = 'bundle_slot' AND status = 'active'`, slotID).Scan(&srvEnd))
	assert.WithinDuration(t, afterEnd, srvEnd, time.Second)

	// Stacking hypersonic_mach1 onto an existing supersonic code upgrades plan & creates boost slot.
	user2 := ts.CreateTestUser(t, "upgrade_user")
	user2ID := uuid.MustParse(user2.ID)
	supOnly, err := issuer.Issue(ctx, IssueSpec{
		GrantKind:   GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": PlanSupersonic, "months": 1},
		Count:       1,
		SingleUse:   true,
		Context:     IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = engine.Redeem(ctx, user2ID, supOnly[0].Plaintext)
	require.NoError(t, err)

	upgCode, err := issuer.Issue(ctx, IssueSpec{
		GrantKind:   GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": PlanHypersonicMach1, "days": 60},
		Count:       1,
		SingleUse:   true,
		Context:     IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = engine.Redeem(ctx, user2ID, upgCode[0].Plaintext)
	require.NoError(t, err)

	var upgPlan string
	var upgSubID uuid.UUID
	require.NoError(t, ts.DB.QueryRow(`SELECT id, plan FROM subscriptions WHERE user_id = $1 AND source = 'code'`, user2ID).Scan(&upgSubID, &upgPlan))
	assert.Equal(t, PlanHypersonicMach1, upgPlan)
	var gotTier sql.NullString
	require.NoError(t, ts.DB.QueryRow(`SELECT tier FROM bundle_boost_slots WHERE subscription_id = $1`, upgSubID).Scan(&gotTier))
	assert.Equal(t, "mach1", gotTier.String)
}

func TestIssueDurationValidation(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	issuer := NewIssuer(ts.DB, NewCatalog(), NewDBAuditSink())
	_, err := issuer.Issue(context.Background(), IssueSpec{
		GrantKind:   GrantPremiumSubscription,
		GrantParams: map[string]any{"days": 60, "months": 2},
		Count:       1,
		SingleUse:   true,
	})
	assert.ErrorIs(t, err, errIssueDurationInvalid)

	_, err = issuer.Issue(context.Background(), IssueSpec{
		GrantKind:   GrantPremiumSubscription,
		GrantParams: map[string]any{"days": 0},
		Count:       1,
		SingleUse:   true,
	})
	assert.ErrorIs(t, err, errIssueDurationInvalid)
}
```

Add to `services/control-plane/internal/billing/credit_test.go`:

```go
func TestCodeCreditAmount_DaysHypersonicMach1(t *testing.T) {
	// Different plan (supersonic subscribed, 60-day hypersonic_mach1 code) -> $23.98 face value.
	amt, matched, err := codeCreditAmount(redemption.CreditRequest{
		SubscribedPlan: PlanSupersonic,
		Interval:       "month",
		CodePlan:       redemption.PlanHypersonicMach1,
		Days:           60,
	})
	require.NoError(t, err)
	assert.False(t, matched)
	assert.Equal(t, int64(2398), amt)

	// Same plan monthly -> exact 2 monthly renewals.
	amt, matched, err = codeCreditAmount(redemption.CreditRequest{
		SubscribedPlan: PlanHypersonicMach1,
		Interval:       "month",
		CodePlan:       redemption.PlanHypersonicMach1,
		Days:           60,
	})
	require.NoError(t, err)
	assert.True(t, matched)
	assert.Equal(t, int64(2398), amt)

	// Same plan yearly (13189 cents/yr) -> ceil(60*13189 / 360).
	amt, matched, err = codeCreditAmount(redemption.CreditRequest{
		SubscribedPlan: PlanHypersonicMach1,
		Interval:       "year",
		CodePlan:       redemption.PlanHypersonicMach1,
		Days:           60,
	})
	require.NoError(t, err)
	assert.True(t, matched)
	assert.Equal(t, int64((60*13189+359)/360), amt)
}
```

Add to `services/control-plane/cmd/issue-codes/main_test.go`: a test asserting `-days=60 -plan=hypersonic_mach1` sets `GrantParams{"days": 60, "plan": "hypersonic_mach1"}` and passing both `-days=60 -months=2` returns an error.

- [ ] **Step 2: Run tests to verify they fail**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/redemption -run 'TestGrantHypersonicMach1|TestIssueDurationValidation' && go -C services/control-plane test -v -race ./internal/billing -run TestCodeCreditAmount_DaysHypersonicMach1 && go -C services/control-plane test -v -race ./cmd/issue-codes`
Expected: FAIL because `PlanHypersonicMach1`, `Days`, and `-days` are undefined.

- [ ] **Step 3: Implement minimal changes**

- `services/control-plane/internal/redemption/credit.go`:
  - Add `PlanHypersonicMach1 = "hypersonic_mach1"`.
  - Admit `PlanHypersonicMach1` in `codePlanFromParams`.
  - Add `Days int` to `CreditRequest`.
  - In `creditGrant`, pass `Days: daysFromParams(params)` and `Months: monthsFromParams(params)` (with `Months: 0` when `days > 0`).
- `services/control-plane/internal/redemption/grants.go`:
  - Add `const maxPremiumDays = 36500`.
  - Add `daysFromParams(params map[string]any) int` and `validateDurationParams(params map[string]any) error` (rejects both `"days"` and `"months"` present, rejects non-integer or out-of-range `"days"` outside `[1, maxPremiumDays]`).
  - Add `includedMachTierForPlan(plan string) string` returning `"mach1"` for `PlanHypersonicMach1`, else `""`.
  - In `grantPremiumSubscription`:
    - Read `SELECT id, current_period_end, plan FROM subscriptions WHERE user_id = $1 AND source = 'code' AND status IN ('active', 'trialing', 'past_due')`.
    - Compute `newEnd`: `base.AddDate(0, 0, days)` if `days > 0`, else `base.AddDate(0, months, 0)`.
    - Compute `effectivePlan`: if `includedMachTierForPlan(requestedPlan) != ""` use `requestedPlan`; else if `hasExisting && existingPlan.Valid && includedMachTierForPlan(existingPlan.String) != ""` keep `existingPlan.String`; else `requestedPlan`.
    - Write `plan = $effectivePlan` on both `UPDATE` and `INSERT`.
    - If `machTier := includedMachTierForPlan(effectivePlan); machTier != ""`:
      - Upsert `bundle_boost_slots (subscription_id, owner_user_id, tier)` (`ON CONFLICT (subscription_id) DO UPDATE SET tier = EXCLUDED.tier, updated_at = NOW()`) returning `(slotID, assignedServerID)`.
      - If `assignedServerID.Valid`: lock server `SELECT 1 FROM servers WHERE id = $1 FOR SHARE` (after the already-held `users` lock), then update live `server_subscriptions` (`WHERE bundle_slot_id = $1 AND source = 'bundle_slot' AND status IN ('active', 'trialing', 'past_due') SET tier = $2, current_period_end = $3, updated_at = NOW()`).
    - Format `Description`:
      - `effectivePlan == PlanHypersonicMach1 && days > 0` → `fmt.Sprintf("Hypersonic (Mach 1) unlocked for %d %s", days, dayPlural)`
      - `effectivePlan == PlanHypersonicMach1 && days == 0` → `fmt.Sprintf("Hypersonic (Mach 1) unlocked for %d %s", months, monthPlural)`
      - Otherwise → `fmt.Sprintf("Premium unlocked for %d %s", months, monthPlural)` (or `days` if `days > 0`).
- `services/control-plane/internal/redemption/issuer.go` & `handler.go`:
  - Add `errIssueDurationInvalid = errors.New("redemption: grant_params days (1..36500) and months are mutually exclusive")`.
  - Update `errIssuePlanUnknown` message to `"redemption: premium plan must be supersonic, wing, or hypersonic_mach1"`.
  - Call `validateDurationParams(spec.GrantParams)` in `normalizeAndValidateSpec` when `spec.GrantKind == GrantPremiumSubscription`.
  - Map `errIssueDurationInvalid` to HTTP 400 in `handleIssueError`.
- `services/control-plane/internal/billing/credit.go`:
  - Update `codeCreditAmount` to compute day-based amounts when `req.Days > 0`:
    - Matched yearly: `(days*unit + 359) / 360`
    - Matched monthly: `(days*unit + 29) / 30`
    - Different plan face value: `(days*o.unitAmount + 29) / 30`
  - Update `QuoteCredit` `StripeDescription` to `"Concord code credit: %d day(s) of %s"` when `req.Days > 0`.
- `services/control-plane/cmd/issue-codes/main.go`:
  - Add `-days` flag, reject both `-days > 0` and `-months > 0` in `buildSpec`, set `params["days"] = opts.Days` when `opts.Days > 0`, and update `-plan` help text to include `hypersonic_mach1`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/redemption ./internal/billing -run 'TestGrant|TestIssue|TestCodeCreditAmount' && go -C services/control-plane test -v -race ./cmd/issue-codes`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/internal/redemption/credit.go services/control-plane/internal/redemption/grants.go services/control-plane/internal/redemption/issuer.go services/control-plane/internal/redemption/handler.go services/control-plane/internal/redemption/hypersonic_integration_test.go services/control-plane/internal/billing/credit.go services/control-plane/internal/billing/credit_test.go services/control-plane/cmd/issue-codes/main.go services/control-plane/cmd/issue-codes/main_test.go
git commit -m "feat: support hypersonic_mach1 and day-based redemption grants and credit

Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 4: Code-Sourced Boost Slot Reads/Assignment & OpenAPI Contract (`Self-Hosted`)

**Files:**
- Modify: `services/control-plane/internal/subscriptions/boost_slots.go`
- Modify: `services/control-plane/internal/subscriptions/handler.go`
- Modify: `services/control-plane/internal/billing/boost_slots.go`
- Modify: `docs/api/openapi.yaml`
- Test: `services/control-plane/internal/subscriptions/handler_test.go`
- Test: `services/control-plane/internal/billing/boost_slots_integration_test.go`

**Interfaces:**
- Consumes: `source = 'code'` rows with `plan = 'hypersonic_mach1'` and `bundle_boost_slots` (Task 3)
- Produces:
  - `subscriptions.CodeDTO.Plan *string` (`json:"plan,omitempty"`)
  - Code-sourced `BoostSlotDTO` on `GET /api/v1/subscriptions/me`
  - Code-sourced `PUT`/`DELETE /api/v1/billing/boost-slot/server`

- [ ] **Step 1: Write the failing tests**

- In `services/control-plane/internal/subscriptions/handler_test.go`: add `TestGetMe_CodeSourcedHypersonicMach1ReturnsPlanAndBoostSlot` verifying a live `source = 'code'`, `plan = 'hypersonic_mach1'` row with a `bundle_boost_slots` row returns `code.plan == "hypersonic_mach1"` and `boost_slot.tier == "mach1"`, and an expired code row returns `boost_slot == nil`.
- In `services/control-plane/internal/billing/boost_slots_integration_test.go`: add `TestBoostSlot_CodeSourcedAssignMoveRevoke` seeding a `source = 'code'`, `plan = 'hypersonic_mach1'`, `stripe_subscription_id = NULL` subscription + `bundle_boost_slots` row, then assigning to Server A (200), moving to Server B (200, sets `cooldown_until`), attempting immediate move back (409 `boost_cooldown`), and revoking (204).

- [ ] **Step 2: Run tests to verify they fail**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/subscriptions -run TestGetMe_CodeSourcedHypersonicMach1ReturnsPlanAndBoostSlot && DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/billing -run TestBoostSlot_CodeSourcedAssignMoveRevoke`
Expected: FAIL because `boostSlotQuery` / `loadCallerBoostSlotSQL` require `s.source = 'stripe'`.

- [ ] **Step 3: Update SQL predicates, `CodeDTO`, and `openapi.yaml`**

- `services/control-plane/internal/subscriptions/boost_slots.go`:
  ```sql
  AND (
      (s.source = 'stripe' AND s.current_period_end > NOW() - INTERVAL '6 hours')
      OR (s.source = 'code' AND (s.current_period_end IS NULL OR s.current_period_end > NOW()))
  )
  ORDER BY CASE WHEN s.source = 'stripe' THEN 0 ELSE 1 END,
           s.current_period_end DESC NULLS FIRST,
           s.created_at DESC,
           s.id
  ```
- `services/control-plane/internal/subscriptions/handler.go`:
  - Add `Plan *string `json:"plan,omitempty"`` to `CodeDTO`.
  - Populate `&CodeDTO{CurrentPeriodEnd: nullTimeString(live[i].periodEnd), Plan: nullStringPtr(live[i].plan)}`.
- `services/control-plane/internal/billing/boost_slots.go`:
  - In `loadCallerBoostSlotSQL` and `lockCallerBoostSlotSQL`: select `COALESCE(s.stripe_subscription_id, s.id::text)` into `lockKey` (replacing raw `s.stripe_subscription_id` scan so NULL Stripe IDs on code rows scan cleanly) and use the same Stripe-or-code liveness predicate + Stripe-first ordering.
  - Keep `stripeSubID` as `lockKey` for `seatAdvisoryLockSQL` and pass `""` if `source = 'code'` when calling `pushServerTier` if needed (safe either way; `pushServerTier` only uses it as a log/event field).
- `docs/api/openapi.yaml`:
  - Under `SubscriptionCode.properties`, add optional `plan: { type: string, description: "Optional plan identifier for bundled code-sourced grants (for example, hypersonic_mach1)." }`.
  - Under `/admin/redemption/codes` `grant_params` description, note `days` (1..36500, mutually exclusive with `months`) and `plan: "hypersonic_mach1"`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/subscriptions ./internal/billing -run 'TestGetMe_CodeSourced|TestBoostSlot_CodeSourced'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/internal/subscriptions/boost_slots.go services/control-plane/internal/subscriptions/handler.go services/control-plane/internal/subscriptions/handler_test.go services/control-plane/internal/billing/boost_slots.go services/control-plane/internal/billing/boost_slots_integration_test.go docs/api/openapi.yaml
git commit -m "feat: allow code-sourced bundled boost slots and expose code plan

Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 5: Code-Sourced Boost-Slot Detachment in `ExpirySweeper` & Server Wiring (`Self-Hosted`)

**Files:**
- Modify: `services/control-plane/internal/subscriptions/expiry_sweep.go`
- Modify: `services/control-plane/cmd/server/main.go`
- Test: `services/control-plane/internal/subscriptions/expiry_sweep_test.go`

**Interfaces:**
- Consumes: `entitlements.OnServerTierChange`, `entitlements.ResolveServerTierCheckedTx`, `entitlements.ForServer`
- Produces:
  - `type ServerTierChanger interface { OnServerTierChange(ctx context.Context, serverID uuid.UUID, oldTier, newTier string) error }`
  - `func (s *ExpirySweeper) SetServerTierChanger(c ServerTierChanger)`
  - `func StartExpirySweepWorkerWithServer(ctx context.Context, db *sql.DB, log *logger.Logger, cache *entitlements.Cache, notifier entitlements.SessionNotifier, serverCache *entitlements.ServerCache, serverNotifier entitlements.ServerTierNotifier, interval time.Duration)`

- [ ] **Step 1: Write the failing test**

Add `TestExpirySweeper_DetachesCodeBoostSlotOnExpiry` to `services/control-plane/internal/subscriptions/expiry_sweep_test.go`:
- Seed a user with an expired `source = 'code'`, `plan = 'hypersonic_mach1'` subscription, an assigned `bundle_boost_slots` row pointing at a server, and a live `server_subscriptions` (`source = 'bundle_slot'`, `tier = 'mach1'`) row.
- Inject a recording `ServerTierChanger` via `sweeper.SetServerTierChanger(srvRec)`.
- Run `sweeper.SweepExpired(ctx)`.
- Assert `subscriptions.status == 'expired'`, `bundle_boost_slots.assigned_server_id IS NULL`, `server_subscriptions.status == 'canceled'`, `server_subscriptions.server_id IS NULL`, and `srvRec` observed `(serverID, "mach1", "groundspeed")`.
- Add a negative control asserting a non-expired extended code row leaves its boost slot assigned and fires no server downgrade.

- [ ] **Step 2: Run test to verify it fails**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/subscriptions -run TestExpirySweeper_DetachesCodeBoostSlotOnExpiry`
Expected: FAIL because `SetServerTierChanger` is undefined and boost slots are not detached.

- [ ] **Step 3: Implement boost-slot detachment in `expiry_sweep.go` and wire in `cmd/server/main.go`**

In `services/control-plane/internal/subscriptions/expiry_sweep.go`:
- Add `ServerTierChanger` interface and `serverTierChangeAdapter` calling `entitlements.OnServerTierChange(ctx, a.cache, a.notifier, serverID, oldTier, newTier)`.
- Add `serverChanger ServerTierChanger` field to `ExpirySweeper` and `func (s *ExpirySweeper) SetServerTierChanger(c ServerTierChanger)`.
- In `expireOne`, after `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`:
  1. Look up `SELECT id, assigned_server_id FROM bundle_boost_slots WHERE subscription_id = $1`.
  2. If `assigned_server_id.Valid`: lock `SELECT 1 FROM servers WHERE id = $1 FOR SHARE` (preserving `users -> servers` lock order!) and read `oldServerTier, err = entitlements.ResolveServerTierCheckedTx(ctx, tx, assignedServerID.UUID.String())`.
  3. Run the conditional `UPDATE subscriptions SET status = 'expired' ...`; if `RowsAffected() == 0`, return `nil`.
  4. If slot exists and `assigned_server_id.Valid`:
     - Clear `UPDATE bundle_boost_slots SET assigned_server_id = NULL, requested_by_user_id = NULL, updated_at = NOW() WHERE id = $1`.
     - Cancel `UPDATE server_subscriptions SET server_id = NULL, status = 'canceled', updated_at = NOW() WHERE bundle_slot_id = $1 AND source = 'bundle_slot' AND status <> 'canceled'`.
     - Resolve `newServerTier, err = entitlements.ResolveServerTierCheckedTx(ctx, tx, assignedServerID.UUID.String())`.
     - If `oldServerTier != newServerTier` and `entitlements.ForServer(oldServerTier).AllowVanityInvite != entitlements.ForServer(newServerTier).AllowVanityInvite` and `!entitlements.ForServer(newServerTier).AllowVanityInvite`, set `grace_expires_at = NOW() + INTERVAL '30 days'` on `server_vanity_invites` where `server_id = $1 AND slug IS NOT NULL AND grace_expires_at IS NULL`.
  5. Resolve `newUserTier`, bump `users.entitlement_version`, commit.
  6. Post-commit, fire `OnTierChangeVersioned`/`OnTierChange` and, if `s.serverChanger != nil && assignedServerID.Valid && oldServerTier != newServerTier`, fire `s.serverChanger.OnServerTierChange(ctx, assignedServerID.UUID, oldServerTier, newServerTier)`. Log any notify error without aborting the sweep.
- Add `StartExpirySweepWorkerWithServer` calling `sweeper.SetServerTierChanger(serverTierChangeAdapter{cache: serverCache, notifier: serverNotifier})`, and call it from `services/control-plane/cmd/server/main.go` passing `entitlements.NewServerCacheForInstance(redisClient, db, cfg.InstanceType)` and `expiryNotifier` (or the existing server tier notifier).

- [ ] **Step 4: Run test to verify it passes**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/subscriptions -run TestExpirySweeper`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/internal/subscriptions/expiry_sweep.go services/control-plane/internal/subscriptions/expiry_sweep_test.go services/control-plane/cmd/server/main.go
git commit -m "feat: detach code-sourced boost slots during subscription expiry sweep

Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 6: Promotional Grant Email Template & Resumable `cmd/promo-campaign` CLI (`Self-Hosted`)

**Files:**
- Create: `services/control-plane/internal/email/templates/promotional_grant.html`
- Modify: `services/control-plane/internal/email/service.go`
- Modify: `services/control-plane/internal/email/service_test.go`
- Create: `services/control-plane/cmd/promo-campaign/main.go`
- Create: `services/control-plane/cmd/promo-campaign/main_test.go`

**Interfaces:**
- Consumes: `redemption.Issuer.IssueTx`, `redemption.PlanHypersonicMach1`, `promo_campaign_deliveries` (Task 1), `redemption_codes.target_user_id` (Task 2)
- Produces:
  - `email.PromotionalGrantParams`
  - `func (s *email.Service) SendPromotionalGrant(to string, p email.PromotionalGrantParams) error`
  - CLI binary `cmd/promo-campaign`

- [ ] **Step 1: Write the failing tests**

- In `services/control-plane/internal/email/service_test.go`: test `SendPromotionalGrant`:
  - Renders `promotional_grant.html` with HTML-escaped fields and CRLF-stripped `Subject`.
  - In `devMode` with `Environment == "development"`, returns `nil` and **does not** log the plaintext `Code`.
  - In `devMode` with `Environment == "staging"` / `"production"`, returns `ErrDeliveryNotConfigured`.
- Create `services/control-plane/cmd/promo-campaign/main_test.go`:
  - Dry-run (`Execute: false`) reports eligible/sent/pending counts, mints 0 codes, sends 0 emails.
  - Excludes `disabled = TRUE` and `email_verified = FALSE` users.
  - `--only-user-id` sends to only that user.
  - Successful send records `status = 'sent'`, `attempts = 1`, `sent_at IS NOT NULL`; re-run skips that user and sends 0 emails.
  - Simulated SMTP failure marks `status = 'failed'` with closed `last_error_class` (`smtp_send_failed`); re-run revokes the unredeemed prior code (`revoked_at IS NOT NULL`), mints a fresh replacement code, and marks `'sent'` when SMTP succeeds.
  - If a prior `'minted'` row's code already has `redemption_count > 0`, re-run marks `status = 'sent'` without revoking or minting a second code.
  - Neither stdout summary nor error output contains any user email address or plaintext redemption code.

- [ ] **Step 2: Run tests to verify they fail**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/email -run TestSendPromotionalGrant && DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./cmd/promo-campaign`
Expected: FAIL because `SendPromotionalGrant` and `cmd/promo-campaign` do not exist yet.

- [ ] **Step 3: Implement template, email method, and `cmd/promo-campaign`**

- `services/control-plane/internal/email/templates/promotional_grant.html`: dark-indigo `#0d0821` / `#1a0f3a` card with `#fa709a → #ffe13f` divider matching `verification.html`, rendering `{{.Headline}}`, `{{.Username}}`, `{{.Message}}`, `{{.PlanLabel}}`, `{{.DurationLabel}}`, monospace `{{.Code}}`, Settings ▸ Account ▸ Subscription redemption instructions, and `{{.ExpiresLabel}}`. Zero competitor names.
- `services/control-plane/internal/email/service.go`:
  - Embed & parse `promotionalGrantTmpl = template.Must(template.ParseFS(templateFS, "templates/promotional_grant.html"))`.
  - Add `PromotionalGrantParams` struct (`Subject`, `Username`, `Headline`, `Message`, `PlanLabel`, `DurationLabel`, `ExpiresLabel`, `Code`).
  - Add `SendPromotionalGrant(to string, p PromotionalGrantParams) error`:
    - If `s.devMode`: if `!s.logCodes`, return `ErrDeliveryNotConfigured`; else `s.log.Info("DEV MODE — promotional grant email", "to", to, "plan", p.PlanLabel, "duration", p.DurationLabel, "expires", p.ExpiresLabel)` (NEVER log `p.Code`).
    - Sanitize `Subject`, `Username`, `Headline`, `PlanLabel`, `DurationLabel`, `ExpiresLabel` via `stripControlChars`, then call `s.sendTemplatedEmail(to, subject, promotionalGrantTmpl, safe)`.
- `services/control-plane/cmd/promo-campaign/main.go`:
  - Flags: `--campaign-id` (required, ≤64 chars), `--batch-id` (default `--campaign-id`), `--plan` (default `hypersonic_mach1`), `--days` (default `60`), `--prefix` (default `V1`), `--expires` (default `2027-04-01T00:00:00Z`), `--subject`, `--headline`, `--message`, `--rate-per-sec` (default `5`), `--limit` (default `0`), `--only-user-id` (optional UUID), `--execute` (default `false`).
  - Extract testable `runCampaign(ctx, db, issuer, sender, opts, out)` taking a `grantSender` interface (`SendPromotionalGrant(to string, p email.PromotionalGrantParams) error`).
  - Closed error-class helper `classifySendError(err error) string` returning only fixed identifiers (`"delivery_not_configured"`, `"smtp_send_failed"`).
  - Mint-tx + send + record-outcome sequence exactly per spec §5.2.
  - Print PII-safe summary: `eligible=%d sent=%d failed=%d skipped=%d` (dry-run prints `dry_run=true eligible=%d already_sent=%d pending=%d`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `DATABASE_URL="$TEST_DATABASE_URL" go -C services/control-plane test -v -race ./internal/email ./cmd/promo-campaign`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/internal/email/templates/promotional_grant.html services/control-plane/internal/email/service.go services/control-plane/internal/email/service_test.go services/control-plane/cmd/promo-campaign/main.go services/control-plane/cmd/promo-campaign/main_test.go
git commit -m "feat: add promotional grant email template and resumable promo-campaign CLI

Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 7: Desktop Client Support for Code-Sourced Hypersonic Mach 1 Boost Slots (`Desktop`)

**Files:**
- Modify: `desktop/src/renderer/stores/auth/billingStore.ts`
- Modify: `desktop/src/renderer/hooks/ui/useSubscription.ts`
- Modify: `desktop/src/renderer/components/Settings/subscription/PlanCard.tsx`
- Test: `desktop/tests/unit/hooks/useSubscription.test.ts`
- Test: `desktop/tests/unit/components/Settings/subscription/PlanCard.test.tsx`

**Interfaces:**
- Consumes: `GET /api/v1/subscriptions/me` returning `code.plan` and `boost_slot` without `stripe` (Task 4)
- Produces: `SubscriptionInfo.codePlan?: PlanId` and code-sourced `BoostSlotPanel` rendering in `PlanCard`

- [ ] **Step 1: Write the failing tests**

- In `desktop/tests/unit/hooks/useSubscription.test.ts`: assert `me.code = { current_period_end: '2027-03-02T00:00:00Z', plan: 'hypersonic_mach1' }` maps to `result.current.codePlan === 'hypersonic_mach1'`, and unknown `plan` values fall back to `undefined`.
- In `desktop/tests/unit/components/Settings/subscription/PlanCard.test.tsx`: assert a `source: 'code'`, `tier: 'premium'`, `codePlan: 'hypersonic_mach1'`, `boostSlot: { slot_id: 'slot-1', tier: 'mach1' }`, `billing: 'available'`, `stripe: undefined` subscription renders heading `"Hypersonic (Mach 1)"` and renders `BoostSlotPanel`, while `billing: 'not_configured'` hides `BoostSlotPanel`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm --prefix /Users/markd/.gemini/antigravity/worktrees/Desktop/v1_release_celebration_tokens/desktop test -- useSubscription PlanCard`
Expected: FAIL because `codePlan` is missing and `showBoostWell` requires `info.stripe`.

- [ ] **Step 3: Implement minimal edits**

- `desktop/src/renderer/stores/auth/billingStore.ts`:
  ```ts
  code: z
    .object({
      current_period_end: z.string().nullable(),
      plan: z.enum(PLAN_IDS).optional().catch(undefined),
    })
    .optional(),
  ```
- `desktop/src/renderer/hooks/ui/useSubscription.ts`:
  - Add `codePlan?: BillingMe['code'] extends { plan?: infer P } ? P : never` (or import `PlanId` from `billingStore.ts`) to `SubscriptionInfo` and return `codePlan: me.code?.plan`.
- `desktop/src/renderer/components/Settings/subscription/PlanCard.tsx`:
  - In `CodeState`: change `<PlanHeader name={tierDisplayName(info.tier)}>` to `<PlanHeader name={planDisplayName(info.codePlan) ?? tierDisplayName(info.tier)}>`.
  - Change `const showBoostWell = !pending && info.stripe && info.boostSlot !== undefined;` to `const showBoostWell = !pending && info.boostSlot !== undefined;`.

- [ ] **Step 4: Run tests, typecheck, and lint**

Run: `npm --prefix /Users/markd/.gemini/antigravity/worktrees/Desktop/v1_release_celebration_tokens/desktop test -- useSubscription PlanCard && npm --prefix /Users/markd/.gemini/antigravity/worktrees/Desktop/v1_release_celebration_tokens/desktop run typecheck && npm --prefix /Users/markd/.gemini/antigravity/worktrees/Desktop/v1_release_celebration_tokens/desktop run lint`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -C /Users/markd/.gemini/antigravity/worktrees/Desktop/v1_release_celebration_tokens add desktop/src/renderer/stores/auth/billingStore.ts desktop/src/renderer/hooks/ui/useSubscription.ts desktop/src/renderer/components/Settings/subscription/PlanCard.tsx desktop/tests/unit/hooks/useSubscription.test.ts desktop/tests/unit/components/Settings/subscription/PlanCard.test.tsx
git -C /Users/markd/.gemini/antigravity/worktrees/Desktop/v1_release_celebration_tokens commit -m "feat: show plan name and boost slot for code-sourced bundles

Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 8: End-to-End Verification & Quality Gate Readiness (`Self-Hosted` & `Desktop`)

- [ ] **Step 1: Run full targeted Go test suite with `-race` and coverage**

```bash
DATABASE_URL="$TEST_DATABASE_URL" go -C /Users/markd/.gemini/antigravity/worktrees/Self-Hosted/v1_release_celebration_tokens/services/control-plane test -race -cover \
  ./internal/database \
  ./internal/redemption \
  ./internal/billing \
  ./internal/subscriptions \
  ./internal/email \
  ./cmd/issue-codes \
  ./cmd/promo-campaign
```
Expected: All PASS, new-code coverage ≥ 80%.

- [ ] **Step 2: Run Go vet & migration checks**

```bash
go -C /Users/markd/.gemini/antigravity/worktrees/Self-Hosted/v1_release_celebration_tokens/services/control-plane vet ./...
```
Run `squawk --config .squawk.toml` on `000311`–`000314` `.up.sql` and verify OpenAPI schema check passes.

- [ ] **Step 3: Visual verification for `Desktop`**

Run the Desktop app (or component preview) and visually verify `PlanCard` rendering a code-sourced `hypersonic_mach1` subscription with `BoostSlotPanel` in the supported theme before opening the PR.

- [ ] **Step 4: Confirm zero protected-path edits & zero competitor names**

Verify `git diff --name-only` in both repos touches nothing in `.claude/agentic-protected-paths.json` and `rg` finds zero competitor names across changed files.
