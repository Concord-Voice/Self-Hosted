# ADR 0053: CVNet OIDC SSO for Independently Operated Self-Hosted Services

- **Status:** Accepted
- **Date:** 2026-12-31
- **Issue:** [Concord-Voice/Self-Hosted#117](https://github.com/Concord-Voice/Self-Hosted/issues/117)
- **Parent Epic:** [Concord-Voice/Self-Hosted#59](https://github.com/Concord-Voice/Self-Hosted/issues/59)

## Context

Self-hosted Concord Voice instances suppress Google and Apple SSO (`INSTANCE_TYPE=self-hosted`) because those providers assume Concord's centralized SaaS OAuth configuration. Operators and users still need an opt-in, standards-based way to sign in to an independently operated self-hosted service using a CVNet account without:

- sharing CVNet passwords, ordinary access/refresh tokens, private E2EE keys, or unrelated memberships/profiles;
- leaking cross-service correlation via global user UUIDs;
- lifting Google/Apple suppression on self-hosted instances;
- allowing CVNet SaaS to authenticate against itself as a relying party;
- requiring CVNet to initiate outbound network connections into private/LAN self-hosted deployments.

## Decision

### 1. Vetted Standards-Based OIDC Stack (Zero New Dependencies)

- **CVNet Identity Provider (OP, `services/control-plane/internal/cvnetoidc/`):** Built on the already-pinned `github.com/go-jose/go-jose/v4` (`v4.1.9`) for JWS signing and RFC 7517 JWKS serialization plus Go 1.27.5 stdlib (`crypto/ecdsa` P-384 / `ES384`, `crypto/hkdf` RFC 5869, `crypto/aes` / `crypto/cipher` AES-256-GCM, `crypto/subtle`). No custom cryptographic primitives and no new third-party OP framework dependency are introduced.
- **Self-Hosted Relying Party (RP, `services/control-plane/internal/oauth/cvnet.go`):** Uses the already-pinned `github.com/coreos/go-oidc/v3` (`v3.22.0`) verifier pinned strictly to `ES384`, exact `Issuer`, and exact `ClientID` (`aud`), paired with **caller-owned constant-time `nonce` verification** and **Redis `jti` single-use replay protection** (`cvnet_oidc_jti:*`).

### 2. Two-Role Deployment Isolation

| Setting | SaaS (`INSTANCE_TYPE=saas`) | Self-Hosted (`INSTANCE_TYPE=self-hosted`) |
| --- | --- | --- |
| `CVNET_OIDC_ISSUER_ENABLED` | Optional (`false` default) | **Forbidden** (`config.Load` fatal + `404 oidc_issuer_disabled`) |
| `CVNET_SSO_ENABLED` | **Forbidden** (`config.Load` fatal + `403 cvnet_sso_forbidden_on_saas`) | Optional (`false` default) |
| Google / Apple SSO | Unchanged | Always suppressed (`403 sso_disabled_self_hosted`) |
| Allowed RP routes for `cvnet` | None | `POST /initiate`, `POST /cancel`, `POST /session`, `POST /complete-registration` only |

### 3. Path-Scoped Issuer, Consent, and Inert Token Response

- Canonical issuer: `https://<host>/api/v1/oidc` (no trailing slash), advertised with `authorization_response_iss_parameter_supported: true` (RFC 9207).
- `authorization_endpoint` points to the configured CVNet browser consent page (`CVNET_OIDC_AUTHORIZATION_ENDPOINT`), which calls authenticated `POST /api/v1/oidc/authorize/preview` and `POST /api/v1/oidc/authorize`.
- Those authorize routes sit outside `RequireAttestation` so browser-based consent flows work on SaaS production, while enforcing `LoginCSRF`, `AuthRequired`, `RequireSessionHeaderMatchesToken`, `RequireVerifiedEmailForPolicy`, `RequireSetupCompleted`, and fail-closed per-user/per-IP rate limits.
- `POST /api/v1/oidc/token` requires `application/x-www-form-urlencoded`, public clients only (no `client_secret`/`Authorization`), strict `grant_type=authorization_code`, atomic `GETDEL` code consumption, exact `client_id` + `redirect_uri` binding, and constant-time PKCE `S256` verification.
- For RFC 6749 §5.1 compatibility with standard OAuth2 clients, `/token` returns a random non-JWT opaque `access_token` (`cvnet_inert_*`) that carries **zero** CVNet API privilege and is never stored. No `refresh_token` or `/userinfo` endpoint is issued.

### 4. Stable Service-Specific Pairwise Subjects

Pairwise `sub` values are derived deterministically via RFC 5869 HKDF-SHA256:

```text
sub = "cvp1_" + base64url(HKDF-SHA256(
    ikm  = CVNET_OIDC_PAIRWISE_SECRET,
    salt = cvnet_oidc_clients.pairwise_sector_salt,
    info = "concord-cvnet-oidc-pairwise-sub-v1\0" + client_id + "\0" + user_uuid,
))
```

- Same CVNet user across devices/sessions on the same relying service receives the **same** `sub`, resolving the same local account.
- Same CVNet user across two distinct services receives **distinct** `sub` values.
- A DB backup alone cannot correlate external subjects back to CVNet UUIDs because the master secret lives only in environment configuration.
- `client_id`, `public_service_id`, and `pairwise_sector_salt` are enforced immutable at the database level via trigger.

### 5. Registered Relying-Service & Key Lifecycle + Private/LAN Topology

- No dynamic client registration. Relying services and signing keys are managed via host-shell CLI (`control-plane admin oidc-client` and `control-plane admin oidc-key`), audited to `admin_audit_log`.
- `service_origin` on registered clients is consent/audit metadata only; CVNet never dials a relying service. Private/LAN/Tailscale services work via RFC 8252 loopback redirects (`http://127.0.0.1:<1024-65535>/oauth/callback`).
- Signing keys are ECDSA P-384 (`ES384`) wrapped at rest with AES-256-GCM under a dedicated versioned keyring (`CVNET_OIDC_KEY_ENCRYPTION_KEY*`, binding `kid` and `alg` as GCM AAD). Zero-downtime rotation uses `stage` → `promote` → `verify_only` → `revoke`, enforced by a single-active partial unique index in Postgres.
- Self-hosted RP discovery/JWKS uses lazy resilient initialization (`singleflight` + cooldown) so CVNet outages never prevent self-hosted boot or local password login, over an SSRF-safe HTTP client that blocks private/loopback/link-local/CGNAT/ULA/multicast IPs, dials validated IP literals directly (preventing DNS rebinding), and disables redirects.

### 6. Local Account Resolution, Policies, and E2EE Custody

- `user_sso_identities.provider_issuer` (migration `000300`–`000302`) scopes uniqueness to `(provider, provider_issuer, provider_user_id)` and is classified as material in the `000189` `accountguard` trigger.
- Disabled/banned accounts are refused with `403 account_disabled` before issuing MFA challenges or consuming invites.
- `EMAIL_POLICY=disabled` requests only `openid`, strips any upstream email claim on RP, stores `users.email = NULL` and `email_verified = FALSE`.
- `AGE_POLICY=enabled` requires `age_acknowledged: true` on `complete-registration` and stamps `age_acknowledged_at`.
- New self-hosted SSO accounts require valid independent local E2EE key custody (`wrapped_private_key`, `key_derivation_salt`, `public_key`) before session issuance, and set `password_login_disabled = FALSE` so the local passphrase works for native login.

## Consequences

- Zero new external Go dependencies; compact auditable surface (~2,000 LOC across OP and RP).
- CVNet participates in authentication and sees which registered relying service requested sign-in; consent disclosures explicitly state this boundary and do not claim absolute unlinkability.
- Desktop client journeys (consent UI, loopback listener, PKCE controller) live in the separate companion issue `Concord-Voice/Desktop#90`.
