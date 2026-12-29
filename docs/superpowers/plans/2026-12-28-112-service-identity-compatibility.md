# Service Identity & Client Compatibility Negotiation — Implementation Plan (Issue #112)

**Spec:** [2026-12-28-112-service-identity-compatibility-design.md](../specs/2026-12-28-112-service-identity-compatibility-design.md)
**Issue:** `Concord-Voice/Self-Hosted#112` (parent `Self-Hosted#59`)

## PR 1 — `Concord-Voice/Self-Hosted`

1. Migration `000278_server_identity_public_service_id.{up,down}.sql` + `internal/database/server_identity.go` (`PublicServiceID`).
2. Optional config env vars (`SERVICE_DISPLAY_NAME`, `CLIENT_MIN_IPC_CONTRACT`, `CLIENT_MIN_SPA_VERSION`) in `pkg/config/config.go` + compose/`.env.example`.
3. `internal/servicedescriptor/handlers.go` (`GET /api/v1/service/descriptor`), router wiring (`router.go`, `cmd/server/main.go`), `web_origin_scope.go`.
4. Unit + router tests, OpenAPI + docs updates, and all repo guard checks.

## PR 2 — `Concord-Voice/Desktop`

5. Shared pure modules: `selfHostedEndpoint.ts`, `serviceDescriptor.ts`, `serviceCompatibility.ts` + unit tests.
6. Main process: `selfHostedApprovals.ts` (v2), `selfHostedProfile.ts`, `selfHostedProbe.ts` (descriptor + `404`/`405`/`501` legacy fallback), `connectionRegistry.ts` (`ServiceRecord.capabilities.media` + `descriptor`), `updater.ts` (`allowDowngrade = false`).
7. IPC contract v43 (`SPA_MIN_CONTRACT = 19`): `ipcContract.ts`, `channelClassification.ts`, `ipc/connection.ts`, `main.ts`, `preload/preload.ts`.
8. Renderer: `ServerInput.tsx` (optional Port 443, conflict/mismatch/incompatible UX), `clientConfigService.ts` / `clientConfigStore.ts`, `ForceUpdateOverlay.tsx`.
9. Tests, docs (`docs/self-hosted-client.md`, `docs/architecture.md`), typecheck, lint, and Phase 4 independent `security-reviewer`.
