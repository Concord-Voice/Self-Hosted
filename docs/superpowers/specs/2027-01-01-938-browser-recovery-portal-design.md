# Design Spec — Standalone Browser Account Recovery Portal (`#938`)

- **Issue:** `Concord-Voice/Self-Hosted#938` (parent epic: Account Email & Password Update Flows + 24h Recovery Window + Hardened Containment + Browser Recovery Portal + 72h Post-Recovery + IOCs + SSO)
- **Branch:** `feature/938-browser-recovery-portal`
- **Status:** Draft — Phase 2 Plan Gate
- **Date:** 2027-01-01

## 1. Context & Locked Decisions

Users who suspect device compromise (malware or info-stealer) need a lightweight, browser-accessible Account Recovery Portal that runs cleanly on a separate device (such as a phone on cellular data) without installing or unlocking the desktop or mobile app.

Locked architectural decisions:

1. **Isolated secondary Vite SPA inside `client/admin/`:**
   - Source directory: `client/admin/recovery/`
   - Vite config: `client/admin/vite.recovery.config.ts` → `dist-recovery/` with `base: "/recovery/"`
   - Do **not** alias `/src` in `vite.recovery.config.ts` so zero admin-panel code is bundled.
   - Zero new npm dependencies and zero `package-lock.json` changes.
2. **Served by `services/control-plane` at `/recovery`:**
   - Static handler `internal/api/recovery_portal_static.go` mirroring `internal/admin/ui.go` (`fs.ValidPath`, symlink/non-regular-file rejection, explicit MIME types, no `http.FileServer`).
   - Built `dist-recovery/` copied into `services/control-plane/Dockerfile` at `/home/appuser/recovery-ui`.
   - Gated on `ACCOUNT_RECOVERY_WINDOW=true`; omit `/recovery` route registrations when disabled so requests return `404`.
3. **Security & hygiene invariants:**
   - Zero tokens or secrets in URLs (reject query strings on `/recovery` with `400 Bad Request`).
   - Zero `localStorage`, `sessionStorage`, IndexedDB, Cache API, or Service Worker usage. All wizard state lives strictly in React in-memory state and is wiped on Exit, Logout, Completion, `401 portal_session_invalid`, and unmount/`pagehide`.
   - Zero `dangerouslySetInnerHTML`, zero third-party scripts/fonts/trackers, zero competitor product names, and zero private repo names, issue numbers, or paths.
4. **Strict server-authoritative API contract:**
   - All `POST` requests send `credentials: "same-origin"`, `Content-Type: application/json`, and exact JSON keys only (backend enforces `DisallowUnknownFields()`).
   - Runtime validation of every API response before it enters React state. Never render raw server `error` strings.

## 2. Security Headers & Reverse Proxy

### 2.1 Go-Owned Response Headers (`internal/api/recovery_portal_static.go`)

| Surface | Header | Value |
| --- | --- | --- |
| `GET /recovery` | Redirect | `308 Permanent Redirect` → `/recovery/` (when no query string) |
| `GET /recovery?...` | Reject | `400 Bad Request` (`no-store`, `no-referrer`, strict CSP) |
| `GET /recovery/` HTML | `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` |
| `GET /recovery/` HTML | `Referrer-Policy` | `no-referrer` |
| `GET /recovery/` HTML | `Cache-Control` | `no-store` |
| `GET /recovery/` HTML | `X-Content-Type-Options` | `nosniff` |
| `GET /recovery/` HTML | `Cross-Origin-Resource-Policy` | `same-origin` |
| `GET /recovery/` HTML | `X-Frame-Options` | `DENY` |
| `GET /recovery/` HTML | `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()` |
| `GET /recovery/assets/*filepath` | `Cache-Control` | `private, max-age=31536000, immutable` |
| `GET /recovery/assets/*filepath` | `X-Content-Type-Options` | `nosniff` |
| `GET /recovery/assets/*filepath` | `Cross-Origin-Resource-Policy` | `same-origin` |

### 2.2 Reverse Proxy (`infrastructure/deploy/nginx/concordvoice.conf`)

- Add `~^/recovery(/|$) recovery_portal;` to `map $uri $log_route` so access logs stay within the closed route-class allowlist.
- Add `location = /recovery` and `location ^~ /recovery/` proxying to `http://control_plane` with standard proxy headers and **zero** `add_header` directives (preserves Go header ownership and server-level HSTS inheritance).
- Operator requirement: `ALLOWED_ORIGINS` must include the `/recovery` serving origin because `middleware.LoginCSRF` validates exact `Origin` membership on same-origin `POST` requests.

## 3. Wizard State Machine & Screen Flow

```mermaid
stateDiagram-v2
    [*] --> BootCheck: GET /recovery/
    BootCheck --> Warning_1a: 401 portal_session_invalid
    BootCheck --> Crucible_4a: 200 in_recovery, crucible_verified=false
    BootCheck --> Remediation_4b: 200 in_recovery, crucible_verified=true
    BootCheck --> Complete_7: 200 post_recovery

    Warning_1a --> Containment_1b: Continue
    Warning_1a --> Exited: Exit (wipe memory)

    Containment_1b --> Crucible_4a: 200 POST /containment/confirm
    Containment_1b --> Containment_1b: 401 recovery_containment_failed (uniform)
    Containment_1b --> Exited: Exit (wipe memory)

    Crucible_4a --> DeviceReverify: 403 device_reverify_required
    DeviceReverify --> Crucible_4a: 200 POST /crucible/reverify
    Crucible_4a --> Remediation_4b: crucible_passed=true

    Remediation_4b --> Affirmation_6: Password remediated & Review
    Affirmation_6 --> Remediation_4b: Back
    Affirmation_6 --> Complete_7: 200 POST /complete
    Complete_7 --> [*]: App handoff (wipe memory)
```

### Steps

1. **Boot hydration (`GET /api/v1/auth/recovery/portal/status`):** Resumes at the exact server-authoritative stage from the `HttpOnly` `concord_recovery_portal` cookie without browser storage. On `401`, starts at Step 1a.
2. **Step 1a (`ContainmentStep` warning view):**
   - Malware / clean-device / cellular-network guidance.
   - Info-stealer risk explanation (email access, deleted codes, forwarding rules).
   - Recovery Mode consequences + **Continue** / **Exit** buttons.
3. **Step 1b (`ContainmentStep` auth form):**
   - Collects old primary `email`, `old_password`, pre-change `mfa_method` (`totp` / `backup_code`) + `mfa_code`, and optional `reason`.
   - Google/Apple SSO branch shown cleanly as currently unavailable until unauthenticated `sso_state` issuance ships.
   - Displays one uniform generic message on `401 recovery_containment_failed` (Principle-7 posture); displays factual message on `409 recovery_unavailable_no_channel`.
4. **Step 4a (`CrucibleStep`):**
   - Handles `403 device_reverify_required` with an inline re-verification form calling `POST /crucible/reverify`.
   - Drives channel verification strictly from server-returned `required_channels`, `verified_channels`, and `crucible_passed` (does not hardcode client-side 2-of-3).
   - Gracefully notes primary-only fallback when only `primary_email` is required.
   - Shows clear `503` unavailable notice if `phone` OTP send returns `service_unavailable`.
   - Collects `old_password` verification and 1 (or 2 distinct non-channel families) pre-change MFA verification(s).
5. **Step 4b (`RemediationStep` + `AnomalyList`):**
   - **Primary & backup email review:** shows `original_primary_email`, `changed_primary_emails[]`, `original_backup_emails[]`, restore/keep actions (`POST /remediation/email`), and optional `"This wasn't me"` IOC checkboxes (`kind: "email_change"`).
   - **Phone review:** shown when `has_original_phone` is true; restore/keep (`POST /remediation/phone`) and optional `"This wasn't me"` IOC checkbox (`kind: "phone"`).
   - **Mandatory new password & E2EE panel:** new password + confirm + local strength heuristic (`POST /remediation/password`), plus explicit destructive E2EE reset confirmation option (`reset_e2ee: true`) or password-only fallback when no key wrap is supplied.
   - **MFA factors panel:** highlights `post_change_mfa_methods[]` with icon + text badge `"Added after change"` and `"This wasn't me"` IOC checkbox (`kind: "mfa_factor"`). Shows non-blocking unavailable notice because `RemediateMFA` is currently unwired (`503`).
   - **48-hour session anomalies (`AnomalyList`):** highlights rows with `used_new_credentials` or `is_suspicious` (icon + text badge, never color alone) and `"This wasn't me"` IOC checkbox (`kind: "session"`). Displays only opaque `evidence_ref` confirmation after submission.
6. **Step 6 (`CompleteStep` affirmation):**
   - Summary of remediation actions taken.
   - Reviewable security recommendations and curated external IRP links (CISA, NIST, EFF, OWASP, Google, Apple, Microsoft) with `target="_blank" rel="noopener noreferrer"`.
   - Required affirmation checkboxes mapping to backend `affirm_reviewed_items` and `affirm_sessions_reviewed` (`POST /complete`).
7. **Step 7 (`CompleteStep` post-recovery notice):**
   - Displays formatted `post_recovery_until` timestamp and 72-hour lock warning (no primary/backup email or password changes).
   - Wipes all in-memory sensitive state and prompts the user to sign in fresh in the desktop or mobile app.

## 4. Accessibility & Responsive Design (WCAG 2.1 AA)

- Mobile-first single-column layout (`max-width: 40rem`, `1rem` padding at `320px`, zero horizontal overflow, ≥44×44px touch targets, system font stack).
- Programmatic focus movement to step heading (`tabIndex={-1}`) on every step transition.
- `role="alert"` (`aria-live="assertive"`) for errors and `role="status"` (`aria-live="polite"`) for non-blocking status confirmations.
- Click/Enter/Space/Escape accessible tooltips (never hover-only) for every `"This wasn't me"` IOC checkbox.
- Icon + text badges for all state indicators; honors `@media (prefers-reduced-motion: reduce)`.

## 5. Known Backend Gaps & Adjudicated Open Decisions

1. **`username` on Step 1b:** Backend `containmentConfirmReq` uses `DisallowUnknownFields()` and has no `username` field. **Decision (Option A):** Omit `username` from the `#938` request payload to stay decoupled from backend schema changes; document as deferred if product later requests it.
2. **E2EE key handling on Step 4b:** **Decision (Option A):** Do not bundle Argon2id WASM/WebCrypto key-rewrap machinery into `client/admin/recovery/` (keeps zero new deps and strict CSP without `wasm-unsafe-eval`). Support explicit destructive reset (`reset_e2ee: true` with irreversible warning & confirmation checkbox) and password-only update. Note: verify `users.ResetKeyMaterialForRecoveryTx` behavior with empty key slices before/during Phase 3.
3. **Step 6 affirmation checkboxes:** Backend `CompleteRecovery` requires both `affirm_reviewed_items` and `affirm_sessions_reviewed`. **Decision (Option A):** Render two clearly labeled checkboxes corresponding to the two backend booleans (or confirm single-checkbox mapping if desired at Phase 2 gate).
4. **Backend-gated `503` / unimplemented paths (`RemediateMFA`, `phone` OTP send, unauthenticated `sso_state` issuance, `webauthn` pre-change MFA):** **Decision (Option A):** Surface honest, accessible, non-blaming unavailable states matching the `#937` contract while keeping `ACCOUNT_RECOVERY_WINDOW` defaulted `false` until those backend paths ship.
5. **`ALLOWED_ORIGINS` deployment note:** Document in deploy docs that operators enabling `/recovery` must include the portal origin in `ALLOWED_ORIGINS` for `middleware.LoginCSRF`.

## 6. Testing & Verification Strategy

- **Frontend (Vitest + RTL + MSW):** Unit/component tests covering every wizard step, uniform `401` errors, `409 no_channel`, `403 device_reverify_required`, primary-only fallback, `503` handling (MFA/phone/SSO), IOC checkbox/tooltip keyboard interaction, affirmation gating, in-memory state wipe, and response schema validation. Istanbul coverage ≥ 80% (`statements`/`branches`/`functions`/`lines`).
- **Go:** Unit tests in `internal/api/recovery_portal_static_test.go` covering `/recovery` redirect (`308`), query-string rejection (`400`), CSP/Referrer-Policy/Cache-Control/Permissions-Policy headers, hashed asset caching, path traversal/symlink rejection, and `ACCOUNT_RECOVERY_WINDOW=false` (`404`).
- **Packaging / nginx / CI:** `scripts/test-admin-ui-production-wiring.sh`, `scripts/check-feature-wiring.sh`, and `npm run build` + `build:setup` + `build:recovery`.
