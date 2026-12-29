# Jurisdiction Obligation Policy & Client Resolver Plan (`#60`)

**Spec:** `docs/superpowers/specs/2026-12-28-60-jurisdiction-obligation-policy-design.md`  
**Branch:** `feature/60-jurisdiction-obligation-policy` (from `origin/main` `a5bd1ab7c`)

## Tasks

1. Add `AGE_LEVEL2_VERIFIER_URL` config loader and `ValidateAgeLevel2VerifierURL` (`services/control-plane/pkg/config/age_policy.go`, `config.go`, `age_policy_test.go`), plus `.env.example` and `docker-compose.yml` entries (leaving `docker-compose.production.yml` untouched).
2. Add static, IP-blind `BuildPolicy` and `GetPolicy` (`services/control-plane/internal/age/policy.go`, `handler.go`, `testdata/age-jurisdiction-policy-v1.json`) and wire `GET /api/v1/age/policy` via `internal/api/age_wiring.go` and `router.go`.
3. Add Go unit/privacy tests (`internal/age/policy_test.go`, `internal/api/age_wiring_test.go`, `internal/api/router_client_version_wiring_test.go`) covering default/redirect/fail-closed policy, byte-identical IP/header blindness, zero DB/Redis I/O, and zero-IP logger output across `/api/v1/age/*`.
4. Add `@concord-voice/protocol` Zod schema and pure resolver (`packages/protocol/src/renderer/services/age/{jurisdictionPolicySchema,jurisdictionObligation,index}.ts`) with full 30-row truth-table, parity-fixture, normalization, fail-closed URL, and structural privacy unit tests.
5. Update `docs/api/openapi.yaml` (`GET /age/policy` + schemas) and add `docs/privacy/age-jurisdiction-policy.md`.
6. Verify locally (`go test -race`, coverage, `check-openapi-coverage.sh`, `npm test`, `npm run test:coverage`, `npm run typecheck`, `npm run lint`, `npm run format:check`), run independent `security-reviewer`, open PR on `Concord-Voice/Self-Hosted`, and watch CI/bots settle.
