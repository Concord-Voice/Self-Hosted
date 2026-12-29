# Age-Signal Precedence Enforcement & Manual Resync Plan (`#61`)

**Spec:** `docs/superpowers/specs/2026-12-28-61-age-precedence-resync-design.md`  
**Branch:** `feature/61-age-precedence-resync` (from `origin/main` `8f4205a77`)

## Tasks

1. Extend `services/control-plane/internal/age/canonical.go` + `replay.go` with `age-claim/v2`, `ComputeAssuranceSubHash`, `CheckClaimDates`, and committed RSA-4096 parity fixture `testdata/age-claim-canonical-v2.json`.
2. Add pure Model A precedence state machine `services/control-plane/internal/age/precedence.go` with transition table tests and permutation property tests (`precedence_test.go`).
3. Wire `persistWithMode`, SSO `user_sso_identities` subject-hash binding, `POST /api/v1/age/resync` (`RateLimitByUserFailClosed(3, 24h)`), enriched `PUT /api/v1/age/claim` & `GET /api/v1/age/status` responses, and literal route registration in `internal/api/router.go`.
4. Add unit, zero-IP logger, and real Postgres/Redis integration tests covering v1/v2 ingest, SSO binding, precedence, resync, and `429`/`503` fail-closed rate limiting.
5. Add shared `@concord-voice/protocol` helper `ageClaimCanonicalV2.ts` with WebCrypto RSA-PSS parity test against `age-claim-canonical-v2.json`.
6. Update `docs/age-claim-canonical-form.md`, `docs/api/openapi.yaml`, and `CHANGELOG.md` (`## [Prerelease]`).
7. Verify locally, run independent `security-reviewer`, commit, push, open PR on `Concord-Voice/Self-Hosted`, and watch CI/bots settle.
