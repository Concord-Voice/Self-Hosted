# Per-Channel NSFW Flag, Account NSFW Access Gate & 1/3 Server NSFW Ratio — Plan (Issue #718)

**Issue:** `Concord-Voice/Self-Hosted#718`  
**Spec:** `docs/superpowers/specs/2026-12-17-718-per-channel-nsfw-gate-design.md`

## Tasks

1. **Migrations (`000238`–`000239`) & `migrations/README.md`:** Add `privacy_settings.nsfw_access_enabled`, `channels.is_nsfw`, guarded down, and `CONCURRENTLY` partial index on `channels(server_id) WHERE linked_voice_channel_id IS NULL`.
2. **Shared NSFW Gate (`internal/age/nsfw_access.go`):** Implement `QueryRower`, `HasNSFWEligibility`, and `CanAccessNSFW`.
3. **Account Privacy Gate (`internal/users/handlers.go`):** Wire `nsfw_access_enabled` into `GetPrivacySettings` and `UpdatePrivacySettings` (`403 nsfw_age_verification_required` when ineligible).
4. **Channel `is_nsfw` & 1/3 Ratio (`internal/models/server.go`, `internal/channels/`):** Add `IsNSFW`, `nsfw_ratio.go` (`ShouldAutoTagNSFW`, `ComputeServerNSFWRatioTx`, `SetNSFWRatioHook`), linked-text inheritance/sync, and WS/audit updates.
5. **Channel Content & Voice Enforcement (`internal/messages/`, `internal/voice/`, `internal/media/`):** Enforce `age.CanAccessNSFW` (`403 nsfw_access_required`) on NSFW server channels.
6. **Tests (`test-writer`):** Unit + integration tests across `age`, `database`, `users`, `channels`, `messages`, `voice`, and `media`.
7. **Docs:** Update `docs/api/openapi.yaml`, `services/control-plane/migrations/README.md`, and `docs/threat-model.md`.
8. **Validation:** Isolated Postgres `go test -race`, `go vet`, `golangci-lint`, coverage >= 80%, and independent `security-reviewer` + `code-reviewer`.
