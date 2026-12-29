# Jurisdiction Obligation Policy & Client Resolver Design (`#60`)

**Issue:** `Concord-Voice/Self-Hosted#60` (child of epic `#44`)  
**Status:** Approved (Phase 2)  
**Date:** 2026-12-28

## Architectural Invariant: Zero Server-Side Location Detection

The control plane performs **zero** IP geolocation, **zero** reverse-proxy geo-header inspection (`CF-IPCountry`, `CF-Region-Code`, `X-Geo-*`, `Accept-Language`), **zero** MMDB lookups, **zero** outbound geo-IP API calls, and **zero** location telemetry or analytics.

- The server stores only `age_verification_records.jurisdiction_obligation` (`0 | 1 | 2`) inside the signed Age Attestation/Claim (`PUT /api/v1/age/claim`, strictly `age-claim/v1` in `#60`; `age-claim/v2` metadata signing is deferred to `#61`).
- No database migration is required (`000069_age_verification.up.sql` already exists).
- `GET /api/v1/age/status` and `POST /api/v1/auth/register` remain unchanged.
- `GET /api/v1/age/policy` is public, pre-auth, IP-blind, header-blind, and user-blind: it serves pre-marshaled immutable JSON (`Cache-Control: public, max-age=3600`) with zero DB/Redis reads.
- `middleware.RateLimitByIP(redis, 30, 1*time.Minute)` provides ephemeral 60-second DoS throttling matching `/client/config` and `/server/capabilities`.
- `middleware.Logger` emits only `(timestamp, path, status_class, latency_bucket)` with zero client IPs (locked by regression test across `/api/v1/age/*`).

## Control-Plane Surface

- **`services/control-plane/pkg/config/age_policy.go`:** Optional `AGE_LEVEL2_VERIFIER_URL` (default empty → fail-closed `"block"`). Validates HTTPS scheme, no userinfo/fragment/whitespace/control chars, ASCII public FQDN (rejects `localhost`, `*.localhost`, `*.local`, `*.internal`, single-label hosts, and IPv4/IPv6 literals).
- **`services/control-plane/internal/age/policy.go`:** Pre-builds `JurisdictionPolicy` once at handler construction (`NewHandlerWithPolicy`):
  - `policy_version`: `"2026-12-28.1"`
  - `obligation_schema_version`: `"v1"`
  - `jurisdictions`: sorted (`AU` L2 `2025-12-10`, `SG` L2 `2026-03-31`, `US-LA` L1 `2026-07-01`, `US-TX` L1 `2026-01-01`, `US-UT` L1 `2026-05-06`)
  - `vpn_policy`: `{ requires_negative_certification: true, forces_level_2: false, confidence_cap: "medium" }`
  - `level_2_policy`: `{ action: "block" }` (default, fail-closed) or `{ action: "redirect", verifier_url }`
- **`GET /api/v1/age/policy`:** Mounted on public `v1` in `router.go` via `age_wiring.go` (`buildAgeHandler` helper keeps `NewRouter` cognitive complexity unchanged). Already covered by `webOriginScope` (`"/api/v1/age": true`).
- **Cross-language parity fixture:** `services/control-plane/internal/age/testdata/age-jurisdiction-policy-v1.json`.

## Shared Client-Side Resolver (`@concord-voice/protocol`)

- `packages/protocol/src/renderer/services/age/jurisdictionPolicySchema.ts`: Zod v4 wire schema, `isValidPublicHttpsVerifierUrl`, `DEFAULT_AGE_JURISDICTION_POLICY`, `parseAgeJurisdictionPolicy`, and fail-closed `safeParseAgeJurisdictionPolicy`.
- `packages/protocol/src/renderer/services/age/jurisdictionObligation.ts`: Pure `resolveJurisdictionObligation(input, policy?)`.
  - Inputs are transient and immediately discarded. Output never contains `countryCode`, `regionCode`, `code`, `label`, `ip`, or `timezone`.
  - `vpnDetected: true` lowers confidence, sets `vpnFlagged: true` and `requiresNegativeCertification: true`, and **never** directly forces Level 2.
  - Conflict (`inferredLevel >= 1 && negativeCertification === 'certified_non_resident'`) sets `conflictFlag: true`, appends `'conflict_declared_non_resident'`, drops confidence to `'low'`, and preserves the conservative (higher) level.
  - Level-2 gate fails closed to `'level_2_block'` unless `level_2_policy.action === 'redirect'` with a valid public HTTPS `verifier_url`.
  - Companion `Concord-Voice/Desktop` issue owns registration UI, negative-certification checkbox, client-side estimator (OS region/timezone/locale + optional offline MIT X4BNet VPN check), and Level 0/1/2 UI gates.

## Runtime Outcomes

1. **Sign Up:** Client fetches `GET /api/v1/age/policy`, evaluates locally, discards raw signals. Level 0 = honor-system checkbox; Level 1 = hard gate (SSO assurance or DOB attestation); Level 2 = fail-closed block or configured third-party redirect before account creation.
2. **Grandfathered account without NSFW attestation:** Normal usage unaffected; NSFW stays fail-closed blocked on the server until DOB attestation via `NsfwContentGate`.
3. **Grandfathered account with NSFW attestation:** Completely uninterrupted (`GET /api/v1/age/status` returns `{ verified: true, valid_age: true, nsfw_auth: true }`).
4. **Level 1 account moving to Level 2 while active:** No server-side interruption or location monitoring; registration-scoped obligation stays `1`.
