# Custom Server Emojis — Implementation Plan (Issue #42)

**Spec:** `docs/superpowers/specs/2026-12-24-42-custom-server-emojis-design.md`
**Branch:** `feature/42-custom-server-emojis`
**Approach:** Dynamic (`approach=dynamic`, `mode=on-the-loop`)

---

## Tasks

### Task 1: Migration `000259_create_server_emojis` (`@database-migration`)
- Create `services/control-plane/migrations/000259_create_server_emojis.up.sql` (`server_emojis` table with `uploader_id` FK before `server_id` FK, lowercase `name` check, indexes, metadata-only `VARCHAR(64)` widening on `message_reactions.emoji` and `dm_message_reactions.emoji` with `-- squawk-ignore changing-column-type`).
- Create `services/control-plane/migrations/000259_create_server_emojis.down.sql` (guarded `ACCESS EXCLUSIVE` lock + emptiness check with `restrict_violation`).
- Update `services/control-plane/migrations/README.md`.

### Task 2: Entitlements, Models & Step-Up Purposes (inline)
- `services/control-plane/internal/entitlements/server_entitlements.go`: `groundspeedServerEntitlement.MaxServerCustomEmoji` `75` → `100`, update mirror comment.
- `services/control-plane/internal/entitlements/server_resolver.go`: add `ResolveServerTierForInstanceTx(ctx, q, serverID, instanceType)`.
- Update `server_entitlements_test.go` and `cosmetics_test.go` (`75` → `100`).
- Create `services/control-plane/internal/models/emojis.go` (`ServerEmoji`, `CustomEmojiSummary`, token/name/URL/key helpers).
- Update `services/control-plane/internal/models/reactions.go` (`CustomEmoji *CustomEmojiSummary`).
- Update `services/control-plane/internal/stepup/purpose.go` and `purpose_test.go` (add `PurposeServerEmojiCreate`, `PurposeServerEmojiUpdate`, `PurposeServerEmojiDelete` to `allPurposes` and `graceEligiblePurposes`).

### Task 3: Media Processing, Proxy & Orphan Reaper (`@backend-developer`)
- Create `services/control-plane/internal/media/emoji.go` (`EmojiMaxDim = 128`, `EmojiMaxUploadBytes = 2 MiB`, `EmojiMaxStaticOutputBytes = 256 KiB`, `EmojiMaxAnimatedOutputBytes = 512 KiB`, `ProcessEmojiImage`, `ProxyServerEmoji`).
- Update `services/control-plane/internal/media/orphan_reaper.go` (`emojiKeyPrefix = "emojis/"`, `isRecognizedEmojiKey`, `claimedKeysQuery` `UNION` against `server_emojis`).

### Task 4: Emoji CRUD Handler (`@backend-developer`)
- Create `services/control-plane/internal/emojis/handler.go` (`ListMyEmojis`, `ListEmojis`, `CreateEmoji`, `UpdateEmoji`, `DeleteEmoji` with `#3454` MFA, advisory lock, `ResolveServerTierForInstanceTx`, `audit_log`, WS broadcasts, post-commit/pre-commit blob cleanup).

### Task 5: Custom Emoji Reactions & Batch Hydration (`@backend-developer`)
- Update `services/control-plane/internal/messages/handlers.go` (`SetInstanceType`).
- Update `services/control-plane/internal/messages/reactions.go` (`isValidEmoji`, remove-first toggle, `authorizeCustomEmojiReactionAddTx` with uniform 404 + live rank + `PermUseExternalEmoji`, single-query `hydrateCustomEmojiMap` across all read/broadcast paths).

### Task 6: Router, OpenAPI, Threat Model & Protocol (inline)
- Update `services/control-plane/internal/api/router.go` and dangerous-action boot guard (`newEmojisHandler`, `registerEmojiRoutes`, inline literal routes, `503` fallback for `mediaHandler == nil`, `requireDangerousActionGatesWired`).
- Update `docs/api/openapi.yaml` and `docs/threat-model.md`.
- Update `packages/protocol/src/renderer/types/ws-events.ts` (`CustomEmojiSummarySchema`, `ServerEmojiPayloadSchema`, `ReactionSummarySchema.custom_emoji`, `server_emoji_{created,updated,deleted}`).

### Task 7: Dedicated Test Suite (`@test-writer`)
- Unit & integration tests across `entitlements`, `models`, `media`, `database` (`migration_000259_test.go`), `emojis`, `messages`, `api`, and `packages/protocol`.

---

## Verification Commands
```bash
cd services/control-plane
go vet ./...
go test ./internal/entitlements/... ./internal/stepup/... ./internal/models/... ./internal/media/... ./internal/emojis/... ./internal/messages/... ./internal/dm/... ./internal/api/...
go test ./internal/database/... -run TestMigration000259

cd ../..
bash scripts/api/check-openapi-coverage.sh
pre-commit run squawk --files services/control-plane/migrations/000259_create_server_emojis.up.sql
npm test --workspace=@concord-voice/protocol
npm run typecheck
npm run lint
npm run format:check
```
