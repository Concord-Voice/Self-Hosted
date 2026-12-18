# Per-Channel NSFW Flag, Account NSFW Access Gate & 1/3 Server NSFW Ratio — Design (Issue #718)

**Issue:** `Concord-Voice/Self-Hosted#718` (Parent: `Concord-Voice/Hosted#4676`)  
**Date:** 2026-12-17  
**Status:** Approved (Phase 2)

---

## 1. Problem & Goal

Concord has cryptographic 18+ age verification (`age_verification_records.nsfw_auth`), but channels have no `is_nsfw` flag, the account-level NSFW Access toggle is not persisted or enforced server-side, and there is no transactional 1/3 NSFW channel ratio evaluator for Airspace directory listings (`#719`).

This design adds:
1. `channels.is_nsfw` and `privacy_settings.nsfw_access_enabled` (`000237` + `000238`).
2. Fail-closed `age.HasNSFWEligibility` and `age.CanAccessNSFW` helpers.
3. Server-side `PATCH /api/v1/users/me/privacy` enforcement (`403 nsfw_age_verification_required`).
4. Channel CRUD + voice-linked text channel inheritance/sync + transactional 1/3 ratio evaluator (`ShouldAutoTagNSFW`) + `NSFWRatioChangeHook`.
5. Fail-closed `403 nsfw_access_required` enforcement on NSFW channel message, reaction, pin, voice-join, and channel media routes.

---

## 2. Schema & Migration Design

- **`000237_channel_nsfw_and_privacy_gate.up.sql`** (`SET LOCAL lock_timeout = '3s'`):
  - `privacy_settings.nsfw_access_enabled BOOLEAN NOT NULL DEFAULT FALSE`
  - `channels.is_nsfw BOOLEAN NOT NULL DEFAULT FALSE`
- **`000237_channel_nsfw_and_privacy_gate.down.sql`** (guarded down):
  - `LOCK TABLE privacy_settings, channels IN ACCESS EXCLUSIVE MODE` before checking for any `TRUE` rows; raises `restrict_violation` if any exist.
- **`000238_channels_top_level_idx.{up,down}.sql`** (single-statement `CONCURRENTLY`):
  - `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_channels_server_top_level ON channels (server_id) WHERE linked_voice_channel_id IS NULL;`

---

## 3. Fail-Closed NSFW Access Contract (`internal/age/nsfw_access.go`)

- `HasNSFWEligibility(ctx, q, userID)`: queries `age_verification_records` for `valid_age AND nsfw_auth` (`sql.ErrNoRows` -> `false, nil`; any DB error -> `false, err`).
- `CanAccessNSFW(ctx, q, userID)`: joins `age_verification_records` and `privacy_settings` requiring `a.valid_age AND a.nsfw_auth AND p.nsfw_access_enabled` (`sql.ErrNoRows` -> `false, nil`; any DB error -> `false, err`).
- Missing rows in either table always fail closed.

---

## 4. Account Privacy Gate (`internal/users/handlers.go`)

- `privacySettingsResponse.NSFWAccessEnabled` (default `false` when no row exists).
- `updatePrivacyRequest.NSFWAccessEnabled *bool` (satisfies `#2765` AST struct guard).
- Enabling `nsfw_access_enabled: true` checks `age.HasNSFWEligibility` inside the transaction *before* ensuring the `privacy_settings` row, returning `403 nsfw_age_verification_required` without leaving a row if ineligible. Disabling (`false`) is always allowed.

---

## 5. Channel `is_nsfw` & 1/3 Ratio (`internal/channels/`)

- `CreateChannel`, `UpdateChannel` (`executeOrdinaryChannelUpdate` and `moveSyncedChannel`), `GetServerChannels`, `GetChannel`, and WS `channel_created` / `channel_updated` carry `is_nsfw`.
- Hidden voice-linked text channels (`linked_voice_channel_id IS NOT NULL`) inherit `is_nsfw` on creation and sync in-transaction when their parent voice channel updates.
- `ShouldAutoTagNSFW(nsfwCount, totalCount int) bool`: `totalCount > 0 && nsfwCount*3 >= totalCount` over `linked_voice_channel_id IS NULL`.
- `SetNSFWRatioHook(hook)` invokes `ComputeServerNSFWRatioTx` inside `createChannelTx`, `UpdateChannel` (on top-level `is_nsfw` change), and `deleteChannelTx` under `users -> servers -> channels` lock order.

---

## 6. Channel Content & Voice Enforcement (`403 nsfw_access_required`)

- Channel metadata listing (`GET /servers/:id/channels`, `GET /channels/:id`) keeps returning `is_nsfw` so clients can render `18+` badges and gate notices.
- Message read/bulk/send/edit/delete/suppress-embeds/pin/react (server channels only, never DMs), voice `AuthorizeJoin`, and channel-scoped media routes enforce `age.CanAccessNSFW` when `channels.is_nsfw = TRUE`.

---

## 7. Quality Gate

| Gate Condition | Threshold |
| --- | --- |
| New blocker/critical issues | <= 0 |
| New high-confidence security hotspots | <= 0 |
| New code coverage | >= 80% |
