# Service Identity & Client Compatibility Negotiation — Design Spec (Issue #112)

**Issue:** `Concord-Voice/Self-Hosted#112` (parent epic `Concord-Voice/Self-Hosted#59`, milestone `v1.0.0`)
**Date:** 2026-12-28
**Status:** Approved for implementation (`approach=dynamic`, `mode=on-the-loop`, paired PRs in `Self-Hosted` and `Desktop`).

## Architecture Summary (Option A)

Introduce a dedicated, bounded, versioned, pre-auth endpoint **`GET /api/v1/service/descriptor`** (`schemaVersion: 1`, `protocolVersion: 1`) on `Concord-Voice/Self-Hosted`, paired with an explicit `404`/`405`/`501` **Legacy Discovery Adapter** on `Concord-Voice/Desktop`. Existing `/api/v1/client/config` and `/api/v1/server/capabilities` remain backward-compatible.

## Key Decisions

1. **Public service identity (`service.id`):** Dedicated `public_service_id UUID NOT NULL DEFAULT gen_random_uuid()` column on `server_identity` (migration `000267`). Never exposes `credential_realm` or derives from secret `synthetic_key` (ADR-0051 domain separation).
2. **Optional env vars (soft defaults, 5-surface discipline):**
   - `SERVICE_DISPLAY_NAME` (trimmed 1–64 Unicode runes, no control/bidi/newline; default `"Concord Voice"`; pinned on `saas`; emitted only on `/api/v1/service/descriptor`, keeping `/api/v1/server/capabilities` `server.name` constant).
   - `CLIENT_MIN_IPC_CONTRACT` (unsigned int `0..1000000`, default `0` = unenforced; distinct from `SPA_IPC_CONTRACT`).
   - `CLIENT_MIN_SPA_VERSION` (strict `X.Y.Z` via `clientversion.Parse`, default `""` = unenforced).
3. **Canonical URL + optional port normalization (`desktop/src/shared/selfHostedEndpoint.ts`):**
   - IPv4, IPv6 (bracketed `[fd00::20]` and bare literals), ordinary domains, local-only names (`.home.arpa`, `.local`, single-label), default HTTPS port `443`.
   - Raw URL authority parsed **before** `new URL()` strips `:443`/`:80` so URL-vs-port conflicts fail explicitly with `port_conflict`.
   - Preserves loopback-only HTTP, embedded-credential rejection, unsafe-scheme rejection, hostname ≤253, and dial-time SSRF/rebinding checks.
4. **Origin-bound identity & anti-downgrade (`self-hosted-approvals.json` v2):**
   - `ServiceId` and `profiles/<dirKey>/` derive exclusively from canonical `URL.origin`. Self-advertised `instanceType: "saas"`, display name `"Concord Voice"`, or a reused `service.id` on another origin cannot inherit CVNet or another origin's authority.
   - `null → uuid` on same approved origin ratchets automatically after valid compatible discovery.
   - `uuid1 → uuid2` **or** `uuid1 → null` (legacy downgrade) fails closed with `service_identity_mismatch`.
   - Explicit opt-in replacement clears that origin's stored credentials and disposes its live view before committing the replacement v2 approval.
5. **Compatibility floors, updater immutability & scoped refusal:**
   - Strict stable `X.Y.Z` semver comparison for `minDesktopVersion` and `minSpaVersion` against `extractStableDesktopBase(app.getVersion())` (never unorderable `sha7` from `getSpaVersion()`).
   - `minIpcContract` compared against `IPC_CONTRACT_VERSION` (never `SPA_MIN_CONTRACT`).
   - Pin `autoUpdater.allowDowngrade = false` in `updater.ts`; keep `UPDATE_ENDPOINT_URL` and `HOSTED_SPA_ORIGIN` immutable.
   - Bump `IPC_CONTRACT_VERSION` `42 → 43`, keep `SPA_MIN_CONTRACT = 19` (feature-detected).
   - Scoped refusal UI in `ServerInput.tsx` and `ForceUpdateOverlay.tsx` with immediate **"Switch to Concord Voice"** escape and no auto-download on self-hosted views.

## Context7 References

- Gin (`/gin-gonic/gin`, repo pins `v1.12.0`): set `Cache-Control` via `c.Header` before `c.JSON`; group middleware scoped to public `v1` group.
- Zod (`/colinhacks/zod`, repo pins `^4.6.7`): default `z.object()` strips unknown keys; `.catch(fb).optional()` preserves absent keys while falling back on invalid present values.
- Electron (`/electron/electron`, repo pins `^45.6.1`): validate `event.senderFrame` synchronously before any `await`; re-check sender/generation after every `await`.
- electron-builder (`/electron-userland/electron-builder`, repo pins `^6.8.11`): explicitly set `autoUpdater.allowDowngrade = false` because setting `channel` flips it to `true`.

## Quality Gate

| Gate Condition | Threshold |
| --- | --- |
| New code coverage | ≥ 80% (Go `-race -cover` / Vitest) |
| New blocker/critical SonarQube issues | ≤ 0 |
| New high-confidence security hotspots | ≤ 0 |

## Docs to Update

- `Self-Hosted`: `docs/api/openapi.yaml`, `docs/api/README.md`, `docs/api/server-capabilities.md`, `docs/architecture.md`, `docs/runbooks/selfhost-quickstart.md`.
- `Desktop`: `docs/self-hosted-client.md`, `docs/architecture.md`.
