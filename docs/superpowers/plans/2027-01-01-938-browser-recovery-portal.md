# Implementation Plan — Standalone Browser Account Recovery Portal (`#938`)

- **Spec:** [`docs/superpowers/specs/2027-01-01-938-browser-recovery-portal-design.md`](../specs/2027-01-01-938-browser-recovery-portal-design.md)
- **Branch:** `feature/938-browser-recovery-portal`
- **Date:** 2027-01-01

## Wave 1 — Parallel Foundations

### 1A. Frontend Config, Styles, API Contract & Fixtures (`client/admin/`)
- Add `client/admin/vite.recovery.config.ts` (`base: "/recovery/"`, output `dist-recovery/`, **no** `/src` alias).
- Add `client/admin/tsconfig.recovery.json`.
- Update `client/admin/tsconfig.json`, `client/admin/tsconfig.node.json`, `client/admin/package.json` (`build:recovery`, include `recovery` in `format`/`format:check`), `client/admin/eslint.config.mjs` (ignore `dist-recovery/**`), `client/admin/vite.config.ts` (include `recovery/**/*.test.{ts,tsx}` in Vitest/coverage), and `client/admin/.dockerignore` (ignore `dist-recovery`).
- Create:
  - `client/admin/recovery/index.html`
  - `client/admin/recovery/styles.css` (mobile-first, 320px safe, system fonts, reduced-motion, visible focus)
  - `client/admin/recovery/contracts.ts` (TypeScript types + closed runtime response validators for all 14 portal endpoints)
  - `client/admin/recovery/api.ts` (`fetch` wrapper: `credentials: "same-origin"`, `Content-Type: application/json`, typed errors, zero raw server error rendering)
  - `client/admin/recovery/test/fixtures.ts`
  - `client/admin/recovery/contracts.test.ts`
  - `client/admin/recovery/api.test.ts`

### 1B. Go Static Serving (`services/control-plane/internal/api/`)
- Create `services/control-plane/internal/api/recovery_portal_static.go` mirroring `internal/admin/ui.go`:
  - Default `os.DirFS("/home/appuser/recovery-ui")`.
  - Mount `/recovery` (`308` → `/recovery/`), `/recovery/`, and `/recovery/assets/*filepath` only when `ACCOUNT_RECOVERY_WINDOW=true`.
  - Reject query strings on `/recovery` and `/recovery/` with `400 Bad Request`.
  - Strict CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`.
  - Symlink/path-traversal rejection (`fs.ValidPath`, reject `\`, `%2f`, `%5c`, non-regular files).
- Wire `router *gin.Engine` into `recoveryPortalWiring` / `router.go`.
- Create `services/control-plane/internal/api/recovery_portal_static_test.go`.

### 1C. Packaging, Nginx & CI Wiring
- `services/control-plane/Dockerfile`: copy `dist-recovery/` into `/home/appuser/recovery-ui`.
- `infrastructure/deploy/nginx/concordvoice.conf`: add `~^/recovery(/|$) recovery_portal;` to `map $uri $log_route`; add `location = /recovery` and `location ^~ /recovery/` proxying to `http://control_plane` with zero `add_header` directives.
- `.github/workflows/build.yml`: add `npm run build:recovery` in `admin` job and `test -f /home/appuser/recovery-ui/index.html` in `production-compose-docker` job.
- `scripts/test-admin-ui-production-wiring.sh`: verify `/recovery` static artifact wiring.

## Wave 2 — Parallel Components & Documentation

### 2A. Recovery Wizard Components (`client/admin/recovery/components/`)
- `StepIndicator.tsx` (+ `.test.tsx`)
- `ContainmentStep.tsx` (+ `.test.tsx`) — Steps 1a & 1b (clean-device warning, info-stealer risks, Recovery Mode explanation, auth form, uniform `401` error, SSO unavailable note)
- `CrucibleStep.tsx` (+ `.test.tsx`) — Step 4a (device-switch re-verification, server-driven channels, primary-only fallback, phone `503` notice, old password, pre-change MFA)
- `AnomalyList.tsx` (+ `.test.tsx`) — 48h session anomalies with icon+text badges and accessible `"This wasn't me"` checkbox/tooltip
- `RemediationStep.tsx` (+ `.test.tsx`) — Step 4b (email/phone restore, password + local strength + E2EE reset confirmation, read-only MFA panel with `503` notice, `AnomalyList`, IOC submission)
- `CompleteStep.tsx` (+ `.test.tsx`) — Steps 6 & 7 (summary, curated external IRP links with `noopener noreferrer`, affirmation checkboxes, `post_recovery_until` 72h lock notice, app handoff)

### 2B. Documentation (Same PR)
- `docs/architecture.md`: add `/recovery` SPA serving architecture note.
- User-facing account recovery & compromised-device IRP help doc (verify exact location in `docs/`).
- `docs/adr/0046-account-authentication-and-recovery.md`: record `#938` browser portal implementation.
- `infrastructure/deploy/` docs: document `ACCOUNT_RECOVERY_WINDOW=true`, `/recovery` nginx proxy, and `ALLOWED_ORIGINS` requirement.
- `CHANGELOG.md`: add entry under `## [Prerelease]` / `### Added`.

## Wave 3 — App Integration & End-to-End Component Tests

- `client/admin/recovery/main.tsx`
- `client/admin/recovery/RecoveryApp.tsx` (boot hydration via `GET /status`, step routing, focus management, in-memory wipe on exit/logout/completion/`401`/unmount/`pagehide`)
- `client/admin/recovery/RecoveryApp.test.tsx` (MSW-backed full flow, reload hydration, device-switch re-verify, primary-only fallback, uniform errors, `503` handling, accessibility assertions)

## Verification Checklist (Phase 4)

- `cd client/admin && npm run format:check && npm run lint && npm run typecheck && npm run test:coverage && npm run build && npm run build:setup && npm run build:recovery`
- Verify `dist-recovery/` contains zero references to admin panel modules or third-party URLs.
- `cd services/control-plane && go test -race ./internal/api -run RecoveryPortal`
- `./scripts/test-admin-ui-production-wiring.sh`
- `./scripts/check-feature-wiring.sh`
