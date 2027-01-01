# Age & Jurisdiction Policy — Privacy Design Rationale (`#60`)

## Zero Server-Side Location Detection

Concord Voice Self-Hosted performs **zero** location detection, estimation, or analytics on the server:

- **No** IP geolocation databases (no MaxMind/MMDB or third-party geo-IP APIs).
- **No** reading of reverse-proxy geolocation headers (`CF-IPCountry`, `CF-Region-Code`, `X-Geo-*`, `Accept-Language`).
- **No** location columns in PostgreSQL (`age_verification_records` stores only `jurisdiction_obligation` `0 | 1 | 2`, booleans `valid_age`/`nsfw_auth`, and signing metadata).
- **No** client IPs in control-plane HTTP access logs (`middleware.Logger` emits only timestamp, route template, status class, and latency bucket). The supplied nginx virtual hosts also log no client address ([check](../runbooks/selfhost-quickstart.md#check-the-proxy-logs)). Operators who use another proxy, a CDN or other sites on the same nginx must configure those logs themselves.

`GET /api/v1/age/policy` is a public, pre-auth, immutable JSON rulebook (`Cache-Control: public, max-age=3600`). It performs zero database or Redis reads and returns byte-for-byte identical output to every caller.

> **DoS throttling note:** `GET /api/v1/age/policy` applies `middleware.RateLimitByIP(redis, 30, 1*time.Minute)` matching `/client/config` and `/server/capabilities`. Those keys are ephemeral 60-second bucketed rate-limit counters with zero geolocation, zero user association, and zero durable persistence.

## Client-Side Evaluation & Negative Certification

The shared pure resolver in `@concord-voice/protocol` (`packages/protocol/src/renderer/services/age/`) runs entirely on-device:

1. **Transient inputs:** Country/region hints, optional client-side VPN/proxy detection, and the user's negative-certification answer are evaluated synchronously in memory and immediately discarded.
2. **Location-free output:** The resolver output contains only `obligationLevel`, `confidence`, `obligationSources`, `conflictFlag`, `vpnFlagged`, `requiresNegativeCertification`, `gateAction`, optional validated `verifierUrl`, and `policyVersion` — never country codes, state codes, IPs, or timezones.
3. **Negative certification framing:** When a client signal is ambiguous (e.g., `US` without subdivision), unknown, or VPN-flagged, the UI asks *"I certify I am NOT a resident of..."* rather than asking users to disclose their actual state or country. This minimizes data collection even on the client while recording an unambiguous misrepresentation boundary where required by statute.
4. **VPN non-escalation:** `vpnDetected: true` lowers confidence and prompts negative certification, but **never** directly escalates to Level 2. This avoids falsely blocking iCloud Private Relay, corporate VPN, and privacy-conscious users.
5. **Conservative conflict handling:** If a local estimate matches Level 1 or Level 2 and the user certifies non-residency, the resolver sets `conflictFlag: true`, appends `conflict_declared_non_resident`, lowers confidence to `low`, and retains the conservative (higher) obligation level.
6. **Fail-closed Level 2:** When `AGE_LEVEL2_VERIFIER_URL` is unset or invalid, the policy defaults to `action: "block"`. Redirects are emitted only for validated public HTTPS FQDNs (no userinfo, no fragments, no localhost/private/IP literals).
