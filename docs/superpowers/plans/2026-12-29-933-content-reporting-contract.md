# Content Reporting API Contract & Self-Hosted Disablement Plan (`#933`)

**Issue:** `Concord-Voice/Self-Hosted#933`  
**Spec:** [`docs/superpowers/specs/2026-12-29-933-content-reporting-contract-design.md`](../specs/2026-12-29-933-content-reporting-contract-design.md)  
**Date:** 2026-12-29

## Tasks

### Task 1 — Branch, Mode State, Spec & Plan (inline)
- Create branch `feature/933-content-reporting-contract`.
- Record `approach=dynamic` / `mode=on-the-loop` in gitignored `.claude/state/`.
- Commit design spec and implementation plan.

### Task 2 — `services/control-plane/internal/reportcontract/` (inline + `test-writer`)
- Implement `canonical.go` (`ContextType`, `Category`, `MessageEvidence`, `DigestRef`, `Envelope`, validation, canonical byte builders).
- Implement `verify.go` (`ParsePublicKey`, `VerifySignature`, `LoadCurrentKey`).
- Implement `freshness.go` (`WindowPast`, `WindowFuture`, `NonceTTL`, `CheckTimestamp`).
- Implement `disabled_handler.go` (`Handler` interface, `DisabledHandler`, `NewDisabledHandler()`).
- Add `testdata/report-canonical-v1.json` + `fixture_test.go` and backfill fixture signature/key.
- Dispatch `test-writer` (D3 isolation) for `canonical_test.go`, `verify_test.go`, `freshness_test.go`, `selfhost_disabled_test.go`, and fixture parity checks (`>= 80%` coverage).

### Task 3 — `services/control-plane/internal/servercapabilities/` (inline + `test-writer`)
- Add `contentReportingSupported` field, `SetContentReportingSupported(v bool)`, and non-`omitempty` `FeaturesInfo.ContentReportingSupported` clamped to `!selfHosted && h.contentReportingSupported`.
- Add unit tests verifying default `false`, explicit JSON key presence, self-hosted clamp (including case/whitespace variants), and SaaS opt-in.

### Task 4 — `services/control-plane/internal/api/` Wiring & Web Origin Scope (inline + `test-writer`)
- Add `report_wiring.go` (`buildReportHandler`).
- Add `RouterDependencies.ReportHandler`, wire capability flag, and register `POST /reports` + `POST /reports/screenshots` string-literal routes in `router.go`.
- Register `"/api/v1/reports": true` in `web_origin_scope.go` and `web_origin_scope_test.go`.
- Add `report_wiring_test.go` covering nil/disabled/self-hosted clamp, capability advertisement, unauthenticated `401`, and authenticated `503 reporting_disabled` with `Cache-Control: no-store`.

### Task 5 — OpenAPI & API Docs (inline)
- Update `docs/api/openapi.yaml` (`/server/capabilities`, `/reports`, `/reports/screenshots`).
- Update `docs/api/server-capabilities.md` and `docs/api/README.md`.

## Verification Commands
```bash
cd services/control-plane
go vet ./...
go test -race -cover ./internal/reportcontract/... ./internal/servercapabilities/... ./internal/api/...
golangci-lint run ./...
cd ../..
bash scripts/api/check-openapi-coverage.sh
bash scripts/check-no-single-return-json-assertion.sh
```
