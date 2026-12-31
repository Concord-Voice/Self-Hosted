# Age-Signal Precedence Enforcement & Manual Resync Design (`#61`)

**Issue:** `Concord-Voice/Self-Hosted#61` (child of epic `#44`)  
**Status:** Approved (Phase 2)  
**Date:** 2026-12-28

## Scope & Zero-Migration Boundary

- Delivers the `Concord-Voice/Self-Hosted` control-plane precedence engine, `age-claim/v2` canonical signing form, `POST /api/v1/age/resync`, enriched non-PII `GET /api/v1/age/status`, and shared `@concord-voice/protocol` v2 canonical helper.
- **Zero database migrations and zero new environment variables:** reuses existing columns in `age_verification_records` (`000069_age_verification.up.sql`) and read-only SSO linkage in `user_sso_identities` (`000061_user_sso_identities.up.sql`).
- Persists verified client RSA-PSS signatures into `assurance_signature` (assurance writes) and `attestation_signature` (attestation writes), alongside `client_signature` (latest winning write).
- Companion `Concord-Voice/Desktop` issue owns Desktop `age-claim/v2` signing and the Settings Manual Resync UI.

## Backward Compatibility (`age-claim/v1` vs `age-claim/v2`)

- `PUT /api/v1/age/claim` continues accepting `canonical_version = 1` byte-for-byte, ignoring any unsigned outer JSON fields (no S6/C17 unsigned-metadata trust) and normalizing `v1` claims strictly as `attestation`-tier (`confidence = "low"`, `obligation_sources = []`, `conflict_flag = false`, `attestation_date = unix(timestamp)`).
- `canonical_version = 2` cryptographically binds `claim_kind`, canonically sorted CSV `obligation_sources`, `confidence`, `conflict_flag`, and kind-specific provenance fields (`assurance_provider`, `assured_date`, `assurance_sub_hash` OR `attestation_date`) inside the RSA-PSS signed bytes (`saltLength = 32`).
- Rejects inconsistent flags (`valid_age = false && nsfw_auth = true`) and far-future claim dates (`> now + 30s`).
- For `claim_kind = "assurance"`, `persist` verifies `user_sso_identities` contains `(user_id, provider)` and constant-time compares `assurance_sub_hash` against `SHA-256("concord-age-assurance-sub/v1:" + provider + ":" + provider_user_id)` (matching `Desktop#50`).

## Precedence Model A (Strict Tier Dominance)

Pure deterministic `Reconcile(existing, incoming, mode)`:
1. **Rule 1 (Tier dominance):** SSO `assurance` always overwrites `attestation` (the earlier `attestation_date`/`attestation_signature` are dropped since #873). Once an `assurance` exists, later `attestation` claims (including `v1`) are non-mutating idempotent no-ops (`Changed = false`, `last_change` preserved, no WS/voice kick).
2. **Rule 2 (First provider authoritative):** `assurance_provider` pins to the first SSO provider (`p1`) and never changes on a later `p2`. If `p1` is later unlinked, resync fails closed (`422 provider_not_linked` / `409 provider_mismatch`).
3. **Rule 3 (More-restrictive-wins on ingest):** Same-tier ingest merges `valid_age = e && i`, `nsfw_auth = e && i`, `jurisdiction_obligation = max(e, i)`, `obligation_sources = union`, sets `conflict_flag = true` on flag disagreement, and lowers `confidence` on conflict.
4. **Rule 4 (Manual Resync — `POST /api/v1/age/resync`):** Fail-closed rate limit `3 / 24h` per user (`middleware.RateLimitByUserFailClosed`). Accepts only `v2` `assurance` claims from the authoritative provider with `assured_date >= existing.assured_date` on an active (`disabled = FALSE`) account. Allows promoting `nsfw_auth: false -> true` as well as stricter updates, and is idempotent when nothing changes. Never re-enables disabled accounts (`#62`).
