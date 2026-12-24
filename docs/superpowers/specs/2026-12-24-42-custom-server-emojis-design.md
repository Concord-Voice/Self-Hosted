# Custom Server Emojis — Design Spec (Issue #42)

**Issue:** `Concord-Voice/Self-Hosted#42`
**Milestone:** `v1.0.0` (`release: 1.0`)
**Date:** `2026-12-24`
**Scope:** `Self-Hosted` backend (`services/control-plane`), `@concord-voice/protocol`, `docs/api/openapi.yaml`, `docs/threat-model.md`. Desktop and Mobile client UI work (`stepUpPurpose.ts` mirror, emoji picker tab, Server Settings UI, message-body rendering, and client-side `PermUseExternalEmoji` picker/render gating) is tracked separately in `Concord-Voice/Desktop` and `Concord-Voice/Mobile`.

---

## 1. Subscription Limits & Entitlements

Server-axis custom emoji limits match current pricing ground truth across `Hosted`, `Desktop`, and `concordvoice-com`:

| Tier | `MaxServerCustomEmoji` | Animated GIFs | Notes |
| --- | --- | --- | --- |
| `groundspeed` (Free) | `100` | Included | Updated from stale `75` in `server_entitlements.go` + tests |
| `mach1` (\$4.99/mo) | `250` | Included | |
| `mach2` (\$14.99/mo) | `350` | Included | |
| `mach3` (\$34.99/mo) | `500` | Included | |
| `selfhost` (`INSTANCE_TYPE=self-hosted`) | `-1` (`ServerLimitUnlimited`) | Included | Hardware-limited |

- Creation is gated via `ServerEntitlement.AllowsCosmetic(CosmeticEmoji, count)` and `CosmeticCapError`.
- **Self-host transactional invariant:** `ResolveServerTierCheckedTx` queries `server_subscriptions` without inspecting `INSTANCE_TYPE`. All transactional tier lookups use `ResolveServerTierForInstanceTx(ctx, q, serverID, instanceType)`, which short-circuits `config.IsSelfHostedInstance(instanceType)` to `TierSelfHost` before querying `server_subscriptions`.

---

## 2. Downgrade Behavior — Live-Derived "Disable Excess"

Server emojis are ordered deterministically by `(created_at ASC, id ASC)`. Availability is computed live from the server's resolved tier limit (`limit := entitlements.ForServer(tier).MaxServerCustomEmoji`):
- If `limit < 0` (`selfhost`), every emoji has `available = true`.
- Otherwise, 0-based rank `< limit` → `available = true`; rank `>= limit` → `available = false` (locked).

| Operation | Behavior on Locked (`available == false`) Emoji |
| --- | --- |
| `GET /api/v1/servers/:id/emojis` | Returns all emojis ordered `created_at ASC, id ASC` with live `available`, `count`, and `limit`. |
| `GET /api/v1/users/me/emojis` | Returns all joined servers with ≥1 emoji, with live `available`, `count`, and `limit` per server. |
| `POST /api/v1/servers/:id/emojis` | Rejected with `403` (`code: "cosmetic_cap_reached"`, `kind: "emoji"`, `limit`) whenever `count >= limit`. |
| `PATCH /api/v1/servers/:id/emojis/:emoji_id` | Allowed (pure metadata rename; availability derives from `(created_at, id)`, never `updated_at`, so renaming cannot unlock an excess emoji). |
| `DELETE /api/v1/servers/:id/emojis/:emoji_id` | Always allowed so admins can prune excess emojis down to cap (deleting an active emoji promotes the oldest locked emoji). |
| `PUT /api/v1/messages/:id/reactions` (Remove) | Always allowed, even if the emoji is locked, deleted, or permissions/membership changed. |
| `PUT /api/v1/messages/:id/reactions` (Add) | Rejected with `403` (`code: "emoji_unavailable"`) when the emoji's rank `>= limit`. |
| `GET /api/v1/media/emojis/:server_id/:emoji_id` | Still serves bytes while the row exists so historical messages, reactions, and Server Settings do not 404. |

---

## 3. Data Model & Migration (`000261_create_server_emojis`)

- **Dedicated `server_emojis` table** (bypasses `media_files` to eliminate `media_files.uploader_id ON DELETE CASCADE` GDPR account-erasure hazard):
  - `id UUID PRIMARY KEY DEFAULT gen_random_uuid()`
  - `server_id UUID NOT NULL`
  - `name VARCHAR(32) NOT NULL` (`^[a-z0-9_]{2,32}$`)
  - `storage_key TEXT NOT NULL` (`emojis/{server_id}/{id}`)
  - `storage_backend TEXT NULL` (ADR-0038)
  - `mime_type VARCHAR(32) NOT NULL CHECK (mime_type IN ('image/png', 'image/gif'))`
  - `file_size INTEGER NOT NULL CHECK (file_size > 0)`
  - `width SMALLINT NOT NULL CHECK (width > 0 AND width <= 128)`
  - `height SMALLINT NOT NULL CHECK (height > 0 AND height <= 128)`
  - `is_animated BOOLEAN NOT NULL DEFAULT FALSE`
  - `uploader_id UUID NULL`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - **Canonical lock order:** `uploader_id` FK (`REFERENCES users(id) ON DELETE SET NULL`) declared before `server_id` FK (`REFERENCES servers(id) ON DELETE CASCADE`).
  - Indexes: `uq_server_emojis_server_name (server_id, name)`, `idx_server_emojis_server_created (server_id, created_at ASC, id ASC)`, `uq_server_emojis_storage_key (storage_key)`, partial `idx_server_emojis_uploader_id`.
- **Reaction column widening:** Metadata-only `ALTER COLUMN emoji TYPE VARCHAR(64)` on `message_reactions` then `dm_message_reactions` for 43-char `custom:<lowercase-uuid>` tokens (`-- squawk-ignore changing-column-type`).
- **Guarded down migration:** Acquires `ACCESS EXCLUSIVE` locks on `server_emojis`, `message_reactions`, and `dm_message_reactions` before checking emptiness (`restrict_violation` if any emoji rows or wide/`custom:` reactions remain).

---

## 4. Media Processing, Proxy & Orphan Reclamation (`internal/media/`)

- **`EmojiMaxDim = 128`**, **`EmojiMaxUploadBytes = 2 MiB`**, **`EmojiMaxStaticOutputBytes = 256 KiB`** (PNG), **`EmojiMaxAnimatedOutputBytes = 512 KiB`** (animated GIF).
- `ProcessEmojiImage(raw)` sniffs magic bytes (PNG/JPEG/WebP/GIF only; rejects SVG):
  - Animated GIFs allowed at **every** tier via `isAnimatedGIFStructure`, `tryAcquireGIFProcessing`, `safeDecodeGIF` (`scanGIFFrameBudget`, `maxGifFrames = 120`, `maxGifTotalPixels = 50M`), and `processDecodedGIF`.
  - Static PNG/JPEG/WebP/1-frame GIFs re-encode via `ProcessImagePNG` (preserving transparency, stripping metadata/EXIF).
  - Enforces output byte caps before writing to object storage.
- **`GET /api/v1/media/emojis/:server_id/:emoji_id`**: Public-by-UUID (enables cross-server `PermUseExternalEmoji` rendering in `<img>` tags without auth headers, matching `ProxyServerIcon`), `300/min/IP` rate limit, canonical lowercase UUID validation, `X-Content-Type-Options: nosniff`, `Cache-Control: public, max-age=86400, immutable`, `404` (`Cache-Control: no-store`) when deleted/missing, `503` when storage unconfigured/unknown backend.
- **`OrphanReaper`**: Extended to sweep prefix `"emojis/"` against `server_emojis` (`UNION` with `media_files`) as the durable 24h backstop for `DeleteServer` cascade, failed post-commit deletes, and ambiguous `tx.Commit()` errors.

---

## 5. CRUD, `#3454` MFA, Audit Log & WebSocket (`internal/emojis/`, `internal/stepup/`)

- **Endpoints:**
  - `GET /api/v1/users/me/emojis` (`30/min/user`)
  - `GET /api/v1/servers/:id/emojis` (`60/min/user`, member-gated)
  - `POST /api/v1/servers/:id/emojis` (`10/min/user`, `PermManageServer` + `#3454` `servers.emoji_create`)
  - `PATCH /api/v1/servers/:id/emojis/:emoji_id` (`10/min/user`, `PermManageServer` + `#3454` `servers.emoji_update`)
  - `DELETE /api/v1/servers/:id/emojis/:emoji_id` (`10/min/user`, `PermManageServer` + `#3454` `servers.emoji_delete`)
- **Step-Up MFA (`#3454`):** Add `PurposeServerEmojiCreate`, `PurposeServerEmojiUpdate`, `PurposeServerEmojiDelete` to `allPurposes` and `graceEligiblePurposes`, sharing `DangerousActionGraceScope(serverUUID, int64(rbac.PermManageServer))`. Wire `emojisHandler` into `requireDangerousActionGatesWired` / `dangerousActionGateGap`.
- **In-Tx `PutObject` Safeguards (`POST`):**
  - Image decode/resize/re-encode runs *before* any DB/Redis lock.
  - Permission precheck runs *before* charging MFA budget (invariant I7).
  - Tx uses `SET LOCAL lock_timeout = '3s'`, `pg_advisory_xact_lock`, `mfaenforce.LockGateTx`, `ResolveServerPermissionsTx` (before `mfaenforce.Require`), cap/name checks, `mfaenforce.Require`, bounded 5s `PutObject`, `INSERT INTO server_emojis`, and `INSERT INTO audit_log` (`emoji_created`).
  - Pre-commit DB failure after `PutObject` triggers detached compensating `DeleteObject`; ambiguous `tx.Commit()` error does NOT call `DeleteObject` (defers to `OrphanReaper`).
- **Audit Log & WebSocket:** In-tx `audit_log` rows (`target_type = 'emoji'`, actions `emoji_created`, `emoji_updated`, `emoji_deleted`). Post-commit `hub.BroadcastToServer` emits `server_emoji_created`, `server_emoji_updated`, `server_emoji_deleted`.

---

## 6. Custom Emoji Reactions & `PermUseExternalEmoji` (`internal/messages/`)

- Canonical token: `custom:<canonical-lowercase-uuid>` (43 chars).
- **Remove-first toggle** inside existing `lockChannelMessageMutationTx` and `withDMMessageMutation` fences.
- **Add-path authorization (unlocked `SELECT`s, zero added lock edges):**
  1. Join `server_emojis` with `server_members` (`se.server_id = sm.server_id AND sm.user_id = $2`) → uniform `404 code: "emoji_not_found"` for both nonexistent UUID and non-member source server (closes cross-server existence oracle).
  2. Live rank check via `ResolveServerTierForInstanceTx` + `(created_at, id) < ($2, $3::uuid)` → `403 code: "emoji_unavailable"` when locked.
  3. On channel messages where `sourceServerID != targetServerID`, verify `rbac.PermUseExternalEmoji` in-tx → `403 code: "external_emoji_forbidden"` (DMs skip server RBAC).
- **Batch Hydration:** `ReactionSummary.CustomEmoji` (`*CustomEmojiSummary`, `json:"custom_emoji,omitempty"`) hydrated in one `WHERE id = ANY($1::uuid[])` query across `GetMessages`, `GetChannelPins`, `dm.GetMessages`, `GetReactions`, `ToggleReaction`, and WS reaction broadcasts (deleted emojis omit `custom_emoji` gracefully).

---

## 7. Protocol & Acceptance Criteria

- `@concord-voice/protocol` (`ws-events.ts`): `CustomEmojiSummarySchema`, `ServerEmojiPayloadSchema`, `ReactionSummarySchema.custom_emoji`, and `server_emoji_{created,updated,deleted}` WS events.
- **Mandatory Acceptance Criteria:**
  - 0 new blocker/critical issues (SonarCloud / linters)
  - 0 new high-confidence security hotspots (Semgrep / `@security-reviewer`)
  - ≥80% new-code test coverage
  - `scripts/api/check-openapi-coverage.sh` exits 0
  - `TestForServer_LadderValues`, `TestAllowsCosmetic_CountGates`, `TestPurposes_ClosedSet`, `TestGraceEligiblePurposes_ClosedSet`, `requireDangerousActionGatesWired` all pass
  - `docs/api/openapi.yaml`, `services/control-plane/migrations/README.md`, and `docs/threat-model.md` updated in the same PR.
