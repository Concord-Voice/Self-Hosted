# Content Reporting API Contract & Self-Hosted Disablement Design (`#933`)

**Issue:** `Concord-Voice/Self-Hosted#933`  
**Status:** Approved (Phase 2)  
**Date:** 2026-12-29

## Architectural Invariant: Self-Hosted Fail-Closed Isolation

Standalone self-hosted instances remain outside Concord Voice LLC's jurisdiction. This repository ships **zero** Trust & Safety secrets, **zero** reporting database tables/migrations, **zero** review workflows, and **zero** environment flags capable of enabling remote reporting on a self-hosted deployment.

- `GET /api/v1/server/capabilities` exposes an explicit, non-`omitempty` boolean `features.contentReportingSupported` whose zero value is `false`. On `INSTANCE_TYPE=self-hosted`, it is always `false` regardless of any setter call (defense-in-depth).
- `RouterDependencies.ReportHandler` accepts an optional `reportcontract.Handler`. Whenever `INSTANCE_TYPE=self-hosted`, the field is `nil`, or `Enabled()` returns `false`, `buildReportHandler` unconditionally mounts `reportcontract.NewDisabledHandler()`.
- Both `POST /api/v1/reports` and `POST /api/v1/reports/screenshots` authenticate first (`401 unauthorized`), then abort with HTTP `503 {"error":"reporting_disabled"}` and `Cache-Control: no-store` **before** reading request bodies, logging payload bytes, or touching storage.
- Clients MUST fail closed and hide reporting entry points whenever `features.contentReportingSupported` is omitted or `false`.

## Canonical Wire & Signing Contract (`services/control-plane/internal/reportcontract/`)

Mirrors `services/control-plane/internal/age/` (`canonical.go`, `verify.go`, `replay.go`, `fixture_test.go`) and `services/control-plane/internal/feedback/` (`selfhost_disabled_test.go`):

1. **Closed Enums (`canonical.go`)**
   - `ContextType`: `channel`, `dm`, `user`, `server`.
   - `Category` (13 values): `nsfw_labeling_failure`, `csam`, `child_exploitation_grooming`, `non_consensual_intimate_imagery`, `human_trafficking`, `terrorism_violent_extremism`, `credible_threat_violence`, `illegal_services_markets`, `harassment`, `hate_speech`, `doxxing`, `impersonation`, `spam_automation`.
2. **Per-Message Digest (`msg-digest/v1`)**
   - ASCII `\n`-joined canonical string (no trailing newline):
     `msg-digest/v1\n<message_id>\n<author_id>\n<created_at_rfc3339utc>\n<key_version>\n<sha256_hex(utf8_plaintext)>`
   - Computed over valid UTF-8 plaintext with lowercase RFC4122 UUIDs, strict `2006-01-02T15:04:05Z` UTC timestamp, and positive `key_version`.
   - **Honest cryptographic framing:** A SHA-256 digest detects post-hashing byte modifications and binds to message metadata; it does not establish authorship or rule out changes made before hashing under shared E2EE channel keys.
3. **Report Envelope (`report/v1`)**
   - ASCII `\n`-joined canonical string (no trailing newline):
     `report/v1`, `canonical_version=1`, `reporter_id` (always taken from auth context, never body), `context_type`, `context_id`, `target_user_id` (lowercase UUID or `none`), `category`, `nonce` (64 lowercase hex), `timestamp` (Unix seconds), `key_version`, `client_version` (`^[0-9A-Za-z.+\-]{1,32}$`), `message_digests` (≤ 50 unique sorted `id:sha256` pairs or `none`), `screenshot_digests` (≤ 4 unique sorted `id:sha256` pairs or `none`).
   - Caller slices are copied before sorting (never mutated). Coarse validation errors prevent field-level oracles.
4. **Signature Verification (`verify.go`)**
   - RSA-PSS 4096-bit (`pub.N.BitLen() >= 4096`, SHA-256, `PSSSaltLengthEqualsHash` = 32) against the user's latest `public_keys` row (`ORDER BY key_version DESC LIMIT 1`).
5. **Asymmetric Freshness Window (`freshness.go`)**
   - Accepts `-300s` past and `+30s` future skew (`NonceTTL = 360s`). Pure function with zero Redis keys added to this repository's ACL manifest.
6. **Cross-Implementation Parity Fixture (`testdata/report-canonical-v1.json`)**
   - Locks both `msg-digest/v1` and `report/v1` canonical strings, SHA-256 digest, 4096-bit RSA-PSS signature, and SPKI public key (private key discarded at backfill time).

## Routing, Web Origin Scope & OpenAPI

- `services/control-plane/internal/api/report_wiring.go`: `buildReportHandler(cfg, dependencies)`.
- `services/control-plane/internal/api/router.go`: mounts `protected.POST("/reports", RateLimitByUserFailClosed(redis, 10, 1*time.Hour), reportHandler.Submit)` and `protected.POST("/reports/screenshots", RateLimitByUserFailClosed(redis, 20, 1*time.Hour), reportHandler.UploadScreenshot)`.
- `services/control-plane/internal/api/web_origin_scope.go` & `web_origin_scope_test.go`: registers `"/api/v1/reports": true`.
- `docs/api/openapi.yaml`, `docs/api/server-capabilities.md`, and `docs/api/README.md`: full contract documentation matching the live router.

## Quality-Gate Acceptance Criteria

| Gate Condition | Threshold |
| --- | --- |
| New blocker/critical issues | ≤ 0 |
| New high-confidence security hotspots | ≤ 0 |
| New code coverage | ≥ 80% |

- `go vet ./...`, `golangci-lint run ./...`, and `go test -race -cover ./internal/reportcontract/... ./internal/servercapabilities/... ./internal/api/...` pass cleanly.
- `bash scripts/api/check-openapi-coverage.sh` and `bash scripts/check-no-single-return-json-assertion.sh` exit 0.
- No private repository names, internal hostnames, or unrelated product names appear in any changed file.
