# V1.0 Celebration Promotional Tokens & Campaign CLI — Design Spec

**Date:** 2027-01-01
**Status:** draft (awaiting review)
**Mode:** ad-hoc `dynamic` / `On-the-Loop`
**Repositories:** `Concord-Voice/Self-Hosted` (engine, migrations, email template, CLI, API spec) · `Concord-Voice/Desktop` (code-sourced boost slot UI)

## 1. Context & Intent

To celebrate New Year's Day 2027 and the Concord Voice v1.0 release, every currently active account (`users.disabled = FALSE AND users.email_verified = TRUE`) receives a **single-use, account-bound promotional redemption code** granting **60 days of Hypersonic (Mach 1)** with no credit card required.

- **Redemption clock:** Starts on redemption, not at issuance.
- **Redemption deadline:** Configurable 90-day window (default `2027-04-01T00:00:00Z`).
- **Delivery:** Branded thank-you HTML email sent through the control plane's existing SMTP service by a crash-resumable operator CLI.
- **Existing redemption semantics preserved:**
  - Free or canceling-Stripe accounts receive 60 days of code-sourced `hypersonic_mach1` (`TierPremium` + 1 `TierMach1` boost slot). Stacking on an existing code grant extends from the later of `NOW()` and `current_period_end`; a canceling Stripe subscription pushes the start out to where the paid period ends.
  - Renewing Stripe payers receive equivalent customer-balance credit (`60 days = 2 monthly renewals` for `hypersonic_mach1`, or `$23.98` USD face value with the existing `409 credit_confirmation_required` quote on any other plan).
  - Active Wing/Squadron seat members receive `409 seat_member` and keep their token unredeemed for use if their seat ends before `expires_at`.
- **Ownership boundary:** Generic control-plane capabilities, migrations, email template, OpenAPI updates, and the CLI live upstream in `Concord-Voice/Self-Hosted` and mirror to `Hosted` via `upstream-import.yml`. The focused UI change lives in `Concord-Voice/Desktop`.

## 2. Database Schema (`Self-Hosted` migrations `000310`–`000313`)

Migrations follow PostgreSQL 16 and `.squawk.toml` safety rules: `SET LOCAL lock_timeout = '3s'`, `TIMESTAMPTZ` everywhere, explicit `ON DELETE` behavior, FKs to live tables added `NOT VALID` and validated in a separate migration (`000312`), concurrent index on existing live table in its own single-statement file (`000313`), and paired `.up.sql` / `.down.sql` files.

### 2.1 `000310_redemption_code_target_user`

Adds optional account binding to `redemption_codes`:

- **Up:**
  - `ALTER TABLE redemption_codes ADD COLUMN IF NOT EXISTS target_user_id UUID NULL;`
    - Metadata-only nullable column addition on PostgreSQL 16 (no table rewrite, no backfill).
  - `ALTER TABLE redemption_codes ADD CONSTRAINT redemption_codes_target_user_id_fkey FOREIGN KEY (target_user_id) REFERENCES users(id) ON DELETE CASCADE NOT VALID;`
- **Down:**
  - `ALTER TABLE redemption_codes DROP CONSTRAINT IF EXISTS redemption_codes_target_user_id_fkey;`
  - `ALTER TABLE redemption_codes DROP COLUMN IF EXISTS target_user_id;`

Lock order note: `redemption_codes.target_user_id` references `users(id)`. Claiming locks `users` first (`lockUser`), then updates `redemption_codes`, matching the canonical `users -> domain` lock order.

### 2.2 `000311_promo_campaign_deliveries`

Tracks per-user campaign issuance and SMTP delivery state without ever storing code plaintext or hashes:

- **Up:**
  ```sql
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
- **Down (guarded):**
  - `LOCK TABLE promo_campaign_deliveries IN ACCESS EXCLUSIVE MODE` (inside a `to_regclass` existence check) and `RAISE EXCEPTION` if any row with `status = 'sent'` exists, preventing accidental loss of delivery audit evidence (following the 000098/000155 guarded-down pattern). Otherwise `DROP TABLE IF EXISTS promo_campaign_deliveries`.
- **Privacy:** Neither code plaintext nor `code_hash` is stored in `promo_campaign_deliveries`.

### 2.3 `000312_validate_promo_campaign_fks`

- **Up:** Separate transaction releasing `000310`–`000311` locks before running `VALIDATE CONSTRAINT` (under `SHARE UPDATE EXCLUSIVE`, `SET LOCAL lock_timeout = '5s'`) for `redemption_codes_target_user_id_fkey`, `promo_campaign_deliveries_user_id_fkey`, and `promo_campaign_deliveries_code_id_fkey`.
- **Down:** Documented no-op (matching `000284`).

### 2.4 `000313_idx_redemption_codes_target_user`

- **Up (single statement):** `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_redemption_codes_target_user ON redemption_codes (target_user_id) WHERE target_user_id IS NOT NULL;`
- **Down (single statement):** `DROP INDEX CONCURRENTLY IF EXISTS idx_redemption_codes_target_user;`

## 3. Redemption Engine & Bundled Code Grants (`services/control-plane/internal/redemption/`)

### 3.1 Account-Bound Code Issuance & Claiming (`issuer.go`, `engine.go`)

- Add `TargetUserID uuid.NullUUID` to `IssueSpec`.
- Validation in `normalizeAndValidateSpec`: when `TargetUserID.Valid`, require `Count == 1` and `SingleUse == true`. Reject violations before any DB write.
- Persist `target_user_id` on `INSERT INTO redemption_codes` (`NULL` when unset).
- Update `Engine.claimCode(ctx, tx, codeHash, userID)`:
  ```sql
  UPDATE redemption_codes
     SET redemption_count = redemption_count + 1
   WHERE code_hash = $1
     AND revoked_at IS NULL
     AND valid_from <= NOW()
     AND (expires_at IS NULL OR expires_at > NOW())
     AND (max_redemptions IS NULL OR redemption_count < max_redemptions)
     AND (NOT single_use OR redemption_count = 0)
     AND (target_user_id IS NULL OR target_user_id = $2)
  RETURNING id, grant_kind, grant_params
  ```
  Wrong-account redemption attempts match zero rows and collapse to `ErrCodeNotValid`, preserving the no-oracle invariant.
- Expose `Issuer.IssueTx(ctx, tx, spec)` (used internally by `Issue` and by `cmd/promo-campaign`) so the campaign CLI can revoke an aborted unredeemed code, mint its replacement, record the `redemption_code_issuance` audit row (`issuer_context = 'cli'`), and upsert `promo_campaign_deliveries` inside a single atomic transaction.

### 3.2 Bundled Plans & Exact-Day Durations (`credit.go`, `grants.go`, `issuer.go`, `cmd/issue-codes/main.go`)

- Add `PlanHypersonicMach1 = "hypersonic_mach1"` alongside `PlanSupersonic` and `PlanWing` in `redemption/credit.go` and admit it in `codePlanFromParams`.
- Support `grant_params {"days": N}` as an integer in `[1, 36500]`:
  - Mutually exclusive with `"months"`. `normalizeAndValidateSpec` rejects specs that set both `"days"` and `"months"` or pass an out-of-range / non-integer value.
  - Add `-days` flag to `cmd/issue-codes/main.go` (rejecting both `-days` and `-months` > 0).
- In `grantPremiumSubscription`:
  - Compute `newEnd = base.AddDate(0, 0, days)` when `days > 0`, otherwise `base.AddDate(0, months, 0)`.
  - Read existing `source = 'code'` live row's `(id, current_period_end, plan)`.
  - Resolve `effectivePlan`:
    - If the new grant includes a Mach tier (`hypersonic_mach1`), `effectivePlan` is the new grant's plan.
    - If the existing row already holds a bundled plan (e.g. `hypersonic_mach1`) and the new grant is `supersonic`, retain the existing bundled plan rather than silently downgrading it.
    - Otherwise write the new grant's plan (`supersonic`, `wing`, or `hypersonic_mach1`).
  - Write `plan = effectivePlan` on both `INSERT` and `UPDATE` of the `source = 'code'` subscription row.
  - When `effectivePlan` maps to a Mach tier (`hypersonic_mach1` -> `mach1`):
    - Upsert `bundle_boost_slots (subscription_id, owner_user_id, tier)` inside the same transaction (`ON CONFLICT (subscription_id) DO UPDATE SET tier = EXCLUDED.tier, updated_at = NOW()`).
    - If the slot already has an `assigned_server_id`, lock that server `FOR SHARE` (after the already-held `users` lock, preserving canonical `users -> servers` lock order) and extend its live `server_subscriptions` (`source = 'bundle_slot'`) `current_period_end = newEnd` in the same transaction.
  - User-facing `Description`:
    - For `plan == "hypersonic_mach1"` and `days > 0`: `"Hypersonic (Mach 1) unlocked for <N> day(s)"` (e.g. `"Hypersonic (Mach 1) unlocked for 60 days"`).
    - For `plan == "hypersonic_mach1"` and `months > 0`: `"Hypersonic (Mach 1) unlocked for <N> month(s)"`.
    - For legacy `supersonic`/`wing` month grants: keep `"Premium unlocked for <N> month(s)"` unchanged so existing tests stay green.

### 3.3 Renewing Stripe Payers & Code Credit (`redemption/credit.go`, `billing/credit.go`)

- Extend `redemption.CreditRequest` with `Days int`. Populate it from `grant_params` in `creditGrant`.
- Update `billing/credit.go` (`codeCreditAmount` + `QuoteCredit`):
  - When `req.Days > 0`:
    - Matched plan (`CodePlan == SubscribedPlan`):
      - Monthly interval: `(days * unit + 29) / 30` (rounded up to the whole cent in the user's favor).
      - Yearly interval: `(days * unit + 359) / 360` (rounded up to the whole cent).
      - For 60 days this equals exactly 2 monthly renewals or 2/12 of the yearly renewal.
    - Different plan (`CodePlan != SubscribedPlan`):
      - Face value from the code plan's monthly list price: `(days * monthlyUnit + 29) / 30`.
      - For 60 days of `hypersonic_mach1` at `$11.99/mo` (`1199` cents) this equals `$23.98` USD (`2398` cents), triggering the existing `409 credit_confirmation_required` quote.
    - Stripe balance transaction description: `"Concord code credit: %d day(s) of %s"`.
- Ensure `billing`'s `findOffer` (or a dedicated catalog lookup for code credit) can resolve `PlanHypersonicMach1` monthly list price (`1199` cents).
- Seat members remain handled by `refuseSeatMember`, which returns `409 seat_member` and rolls back the claim so the code stays unredeemed.

## 4. Code-Sourced Boost Slots & Expiry Sweep

### 4.1 Read & Manage Boost Slots (`internal/subscriptions/`, `internal/billing/`)

- **`subscriptions/boost_slots.go` (`boostSlotQuery`):**
  - Match either a live Stripe row (`s.source = 'stripe' AND s.current_period_end > NOW() - INTERVAL '6 hours'`) or a live code row (`s.source = 'code' AND (s.current_period_end IS NULL OR s.current_period_end > NOW())`).
  - Order with Stripe preferred before code (`CASE WHEN s.source = 'stripe' THEN 0 ELSE 1 END`), then `s.current_period_end DESC NULLS FIRST, s.created_at DESC, s.id`, matching `getMeQuery`.
- **`billing/boost_slots.go` (`loadCallerBoostSlotSQL`, `lockCallerBoostSlotSQL`, `lockBoostSlotPreludeTx`):**
  - Apply the same Stripe-or-code liveness predicate and ordering.
  - Select `COALESCE(s.stripe_subscription_id, s.id::text)` into the lock key field so `seatAdvisoryLockSQL` works without failing to scan `NULL` on code-sourced rows.
  - Pass `""` (not a synthetic ID) where a Stripe subscription ID is only informational in logging/push helpers.

### 4.2 API Contract (`subscriptions/handler.go`, `docs/api/openapi.yaml`)

- Add `Plan *string` (`json:"plan,omitempty"`) to `subscriptions.CodeDTO`, populated from `liveRow.plan` when non-null.
- Update `docs/api/openapi.yaml`:
  - Add optional `plan` property to `SubscriptionCode`.
  - Document `days` and `hypersonic_mach1` under `/admin/redemption/codes` `grant_params`.

### 4.3 Expiry Sweep Detachment (`subscriptions/expiry_sweep.go`, `cmd/server/main.go`)

- Add a `ServerTierChanger` interface (matching `entitlements.OnServerTierChange`) and an optional setter/constructor option on `ExpirySweeper`.
- In `ExpirySweeper.expireOne`, after locking `users FOR UPDATE`:
  1. Look up any `bundle_boost_slots` row belonging to `e.id` (`subscription_id = $1`).
  2. If `assigned_server_id` is non-null, lock that server `FOR SHARE` (respecting canonical `users -> servers` lock order) and read `oldServerTier`.
  3. Conditionally flip `subscriptions.status = 'expired'` (same predicate as today). If `RowsAffected() == 0`, return `nil`.
  4. If a boost slot exists and is assigned:
     - Clear `bundle_boost_slots.assigned_server_id = NULL, requested_by_user_id = NULL, updated_at = NOW()`.
     - Cancel the linked `server_subscriptions` row (`SET server_id = NULL, status = 'canceled', updated_at = NOW() WHERE bundle_slot_id = $1 AND source = 'bundle_slot' AND status <> 'canceled'`).
     - Resolve `newServerTier` and sync vanity-invite grace if `oldServerTier != newServerTier`.
  5. Resolve `newUserTier`, bump `users.entitlement_version`, and commit.
  6. Post-commit, fire `OnTierChangeVersioned` (user axis) and, when `oldServerTier != newServerTier`, fire `ServerTierChanger.OnServerTierChange` (server axis). Log notification errors without aborting the sweep.
- Wire `serverEntCache` and the server tier notifier into `StartExpirySweepWorker` in `services/control-plane/cmd/server/main.go`.

## 5. Email Template & Resumable Campaign CLI

### 5.1 Email Template & Service (`internal/email/`)

- Add `internal/email/templates/promotional_grant.html` matching `verification.html`'s dark-indigo card and `#fa709a -> #ffe13f` gradient accent:
  - Headline and thank-you message.
  - Plan and duration summary (`60 days of Hypersonic (Mach 1) — no credit card required`).
  - Single-use code displayed in a monospace block.
  - Concise redemption instructions (`Settings > Account > Subscription`).
  - Redemption deadline and note that the 60-day clock starts upon redemption.
- Add `PromotionalGrantParams` and `Service.SendPromotionalGrant(to string, p PromotionalGrantParams) error` to `internal/email/service.go`:
  - Fields: `Subject`, `Username`, `Headline`, `Message`, `PlanLabel`, `DurationLabel`, `ExpiresLabel`, `Code`.
  - Sanitize header/display fields (`Subject`, `Username`, `Headline`, `PlanLabel`, `DurationLabel`, `ExpiresLabel`) via `stripControlChars` (CRLF header-injection defense). All HTML rendering goes through `html/template`.
  - In `devMode`: return `ErrDeliveryNotConfigured` outside `development`/`test`. In `development`/`test`, log delivery metadata (`to`, `plan`, `duration`, `expires`) **without logging the plaintext code**.

### 5.2 Campaign CLI (`services/control-plane/cmd/promo-campaign/main.go`)

Uses `config.Load()` (`DATABASE_URL` + SMTP env vars) under the same operator-on-the-box trust model as `cmd/issue-codes`.

- **Flags:**
  - `--campaign-id` (required, ≤64 chars)
  - `--batch-id` (defaults to `--campaign-id`, ≤64 chars)
  - `--plan` (default `hypersonic_mach1`)
  - `--days` (default `60`)
  - `--prefix` (default `V1`, ≤16 chars)
  - `--expires` (default `2027-04-01T00:00:00Z`, RFC3339)
  - `--subject` (default `"Thank you for supporting Concord Voice v1.0 — 60 days of Hypersonic on us"`)
  - `--headline` (default `"Thank you for being here for v1.0"`)
  - `--message` (configurable body paragraph celebrating New Year's and v1.0)
  - `--rate-per-sec` (default `5`, positive float/int)
  - `--limit` (default `0` = unlimited)
  - `--only-user-id` (optional UUID for single-account smoke testing)
  - `--execute` (default `false`; dry-run unless explicitly passed)
- **Dry-run mode (default):** Queries eligible count, already-sent count, pending count, and prints the campaign summary without minting codes or sending email.
- **Eligibility query:**
  ```sql
  SELECT u.id, u.email, u.username
    FROM users u
   WHERE u.disabled = FALSE
     AND u.email_verified = TRUE
     AND NOT EXISTS (
         SELECT 1 FROM promo_campaign_deliveries d
          WHERE d.campaign_id = $1
            AND d.user_id = u.id
            AND d.status = 'sent'
     )
     AND ($2::uuid IS NULL OR u.id = $2)
   ORDER BY u.created_at ASC, u.id ASC
  ```
- **Per-user crash-resumable loop (plaintext-never-stored invariant):**
  1. **Mint tx:** Check/lock `promo_campaign_deliveries` for `(campaign_id, user_id)`.
     - If `status == 'sent'`, skip.
     - If a prior row exists with `status IN ('minted', 'failed')`, inspect its linked `redemption_codes` row:
       - If `redemption_count > 0` (the user already received and redeemed it before a crash), mark `status = 'sent'`, commit, and skip.
       - Otherwise set `revoked_at = NOW()` on that unredeemed prior code so only one live token ever exists per account for the campaign.
     - Mint 1 fresh single-use account-bound code (`TargetUserID = user_id`, `BatchID = batchID`, `ExpiresAt = expires`) via `Issuer.IssueTx`, writing the `redemption_code_issuance` audit row (`issuer_context = 'cli'`) in the same transaction.
     - Upsert `promo_campaign_deliveries` with `status = 'minted'`, `code_id = newCodeID`, `updated_at = NOW()`. Commit.
  2. **Send SMTP:** Respect `--rate-per-sec` pacing and call `emailSvc.SendPromotionalGrant(user.Email, params)`. The plaintext code lives in memory only for this call and is never logged or persisted.
  3. **Record outcome:**
     - On success: `UPDATE promo_campaign_deliveries SET status = 'sent', sent_at = NOW(), attempts = attempts + 1, last_error_class = NULL, updated_at = NOW()`.
     - On failure: `UPDATE promo_campaign_deliveries SET status = 'failed', attempts = attempts + 1, last_error_class = $3, updated_at = NOW()` using a closed error-class helper (no raw SMTP response bodies or email addresses in the column).
- **Output:** Prints PII-safe summary counts (`eligible`, `sent`, `failed`, `skipped`). Never logs email addresses or plaintext codes.

## 6. Desktop Client Update (`Concord-Voice/Desktop`)

- `desktop/src/renderer/stores/auth/billingStore.ts`:
  - Extend `MeSchema.code` to `z.object({ current_period_end: z.string().nullable(), plan: z.enum(PLAN_IDS).optional().catch(undefined) }).optional()`.
- `desktop/src/renderer/hooks/ui/useSubscription.ts`:
  - Expose `codePlan?: PlanId` on `SubscriptionInfo` (populated from `me.code?.plan`).
- `desktop/src/renderer/components/Settings/subscription/PlanCard.tsx`:
  - Update `CodeState` heading from `tierDisplayName(info.tier)` to `planDisplayName(info.codePlan) ?? tierDisplayName(info.tier)` so code-sourced `hypersonic_mach1` renders as **Hypersonic (Mach 1)**.
  - Relax `showBoostWell` from `!pending && info.stripe && info.boostSlot !== undefined` to `!pending && info.boostSlot !== undefined` (keeping `info.billing === 'available'` on render) so `BoostSlotPanel` renders for code-sourced bundled plans.
- Tests: add unit tests in `PlanCard.test.tsx` and `useSubscription.test.ts` covering a code-sourced `hypersonic_mach1` subscription with an active `boostSlot`.

## 7. Security, Privacy & Quality-Gate Acceptance Criteria

### Security & Privacy Invariants
- **No-oracle preservation:** Wrong-user redemption of an account-bound token returns the identical `ErrCodeNotValid` / HTTP 400 generic message as an invalid, expired, or revoked code.
- **Plaintext secrecy:** Redemption code plaintexts and hashes are never written to `promo_campaign_deliveries`, `redemption_code_issuance`, stdout summary logs, or dev-mode email logs.
- **Parameterized SQL & lock ordering:** All SQL is parameterized (`$1`, `$2`). Both `grantPremiumSubscription` (when extending an assigned boost slot) and `ExpirySweeper` preserve the canonical `users -> servers` lock order.
- **Header-injection & XSS defense:** Email header/display fields pass through `stripControlChars`; template rendering uses `html/template`.
- **No protected-path edits:** Zero changes to any file listed in `.claude/agentic-protected-paths.json`.

### Quality-Gate Thresholds (Mandatory)
| Gate Condition | Threshold |
| --- | --- |
| New blocker/critical issues | ≤ 0 |
| New high-confidence security hotspots | ≤ 0 |
| New code coverage | ≥ 80% |

### Verification Plan
- `Self-Hosted`:
  - Migration up/down/up round-trip and guarded-down tests for `000310` and `000311`.
  - `go -C services/control-plane test -race` (against an isolated `DATABASE_URL`) covering `internal/redemption`, `internal/billing`, `internal/subscriptions`, `internal/email`, and `cmd/promo-campaign` (including dry-run, `--only-user-id`, crash/SMTP-failure retry revoking the unredeemed prior code, and already-redeemed skip).
  - OpenAPI validation and `squawk` migration lint.
- `Desktop`:
  - Vitest unit tests (`useSubscription.test.ts`, `PlanCard.test.tsx`), `typecheck`, and `lint`.
  - Visual verification of `PlanCard` rendering a code-sourced `hypersonic_mach1` subscription with `BoostSlotPanel`.
