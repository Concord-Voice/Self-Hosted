# Server Capabilities Discovery — `GET /api/v1/server/capabilities`

A **public, pre-auth** endpoint that advertises what the server supports. Clients
fetch it before/at login to render the correct auth form and to clamp their
feature surface to what the server advertises (important when an auto-updated
desktop client connects to an older self-hosted server).

- **Auth:** none required. The response is identical with or without an
  `Authorization` header — it carries no user-specific data.
- **Caching:** `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`;
  `Pragma: no-cache` (capability changes must be visible immediately during
  rollouts).
- **Rate limit:** 30 requests/minute/IP (matches the sibling `/client/config`).
  The descriptor is constant and auth-state-independent, so there is nothing to
  enumerate. The limit is abuse/DoS throttling. It is deliberately not tighter
  than `/client/config` because this is the first pre-auth request and
  self-hosted deployments commonly egress many clients through one NAT IP.
- **Introduced:** #662 (child of epic #1615, self-hosted deployment).

## Compatibility declaration and reader floor

`X-Concord-Client-Version` on authenticated REST requests and `client_version` on
authenticated WebSocket admission are untrusted compatibility declarations. They
are exact stable ASCII `X.Y.Z` values, are forgeable, and are never signed
attestation, authentication, authorization, entitlement, or cryptographic evidence.

When configured, the server rejects missing, malformed, or below-floor declarations
with HTTP 403 `CLIENT_VERSION_TOO_OLD`. Mobile clients also send
`X-Concord-Client-Platform` (REST) or `client_platform` (WebSocket) as `ios` or
`android` and are checked against `CLIENT_MIN_VERSION_IOS` or
`CLIENT_MIN_VERSION_ANDROID`; with no platform the desktop floor
`CLIENT_MIN_VERSION` applies. Any other platform value is refused with HTTP 400
`Unsupported client platform`, even when no floor is set. Public config, authentication, update, and
recovery routes remain available. `GET /api/v1/client/config`
reports all three as `minVersion`, `minVersionIos` and `minVersionAndroid`, so that an app
can check its own minimum before it sends a password. `/attestation/verify` remains AuthRequired-only
and is explicitly outside the floor so attestation bootstrap remains possible.

The floor protects attachment readability: stored v1/v2 objects remain readable
forever. An armed R2 selector rejects only new v2 chunked session initialization
before allocation; it does not change existing rows or reads.

## Response schema

| Field | Type | Notes |
|---|---|---|
| `server.name` | string | Constant `"Concord Voice"`. |
| `server.version` | string | Advertised server version (`SERVER_VERSION`; `"dev"` when unset). Used for client version-skew clamping. |
| `server.instanceType` | string | `"saas"` or `"self-hosted"` (`INSTANCE_TYPE`; unknown/empty normalizes to `"saas"`). |
| `auth.emailVerificationRequired` | boolean | Always `true` — password registration always requires email verification; SMTP only changes delivery (real email vs the dev stdout/Redis code path). |
| `auth.mfaEnabled` | boolean | Always `true` (MFA is structurally available). |
| `auth.mfaMethods` | string[] | `["totp"]`, plus `"webauthn"` when a WebAuthn RP is configured. Always present (never `null`). |
| `auth.phoneMfa` | object, optional | Present only after a complete, enabled phone-MFA configuration has passed startup validation. Its `enabled` value is `true`; `routes` lists the available `text` and/or `whatsapp` choices; `consentVersion`, `consentRetentionDays`, `termsUrl`, and `privacyUrl` are the operator's delivery disclosure; `recoverySupported` says the server supports the phone leg of hardened recovery. `enrollmentPolicyVersion: 1` means clients must read the authenticated enrollment decision before offering setup or replacement. It never includes a provider identifier, credential, enrolled number, or account-specific state. A missing object means the client must not render phone enrollment or delivery controls. |
| `auth.oauthProviders` | string[] | Subset of `["google","apple"]` per server SSO config on SaaS. Always `[]` on self-hosted, even when provider enable flags are true. Empty array (not `null`) suppresses the primary SSO options. |
| `auth.ldapEnabled` | boolean | Currently always `false` (no backend yet; additive). |
| `auth.samlEnabled` | boolean | Currently always `false` (no backend yet; additive). |
| `features.voiceTiersSupported` | boolean | `true` on SaaS; `false` on self-hosted (all features unlocked, tiers moot). |
| `features.e2eeEnforcedEverywhere` | boolean | Always `true` (E2EE-everywhere, #201). |
| `features.maxMembersPerServer` | integer | Advisory ceiling. |
| `features.maxGroupDMMembers` | integer | Most participants one group DM may hold, the creator included (`25`; not `omitempty`). A server that predates the field omits it and holds 10, so a client reads its absence as `10`. The server enforces the limit on create and add. |
| `features.entitlementMode` | string | `"saas"` or `"self-hosted-unlocked"` (derived from `instanceType`). On self-hosted, the control-plane entitlement resolver returns the maximal current entitlement set for every user. |
| `features.activityHistorySupported` | boolean, optional | Emitted as `true` only when the cluster gate is enabled and the replica count was explicitly set to one. Otherwise omitted; the backend does not emit `false`. |
| `features.memberManagement` | integer, optional | Version `1` advertises the additive member-management routes. Missing or a version the client does not understand leaves the extension unavailable. It does not promise pruning availability. The authenticated management read reports usable prune bases and their coverage. |
| `features.linkPreviewPolicySync` | boolean, optional | Emitted as `true` only when the independent encrypted link-preview-policy endpoint and its password-rotation contract are both available. Missing or `false` means confirmed unsupported; a request, status, or schema failure is not confirmation and clients must fail closed to no automatic previews. |
| `features.connectionVaultSync` | boolean | Whether this CVNet (SaaS) deployment supports the opt-in encrypted connection descriptor vault (`GET`/`PUT`/`DELETE /api/v1/users/me/connection-vault`) and atomic password rotation (`Desktop#91`). Always emitted: `true` on SaaS, `false` on standalone self-hosted instances. |
| `features.chunkedAttachmentUpload` | boolean | Whether the chunked upload session routes are reachable on this deployment (#2157). Always emitted — deliberately not `omitempty`, because an explicit `false` is the useful answer when object storage or the session Redis is absent. Mirrors the route-registration condition exactly (`internal/api/router.go:816`). A server that predates the field omits it; the client's zero value is `false`, so it fails closed to the single-shot path. |
| `features.serverTagsSupported` | boolean | Whether this deployment supports server tags (always `true` on current builds; not `omitempty`). A client talking to an older server reads an omitted field as `false` and hides server-tag controls. |
| `features.vanityInvitesSupported` | boolean | Whether this deployment supports custom invite links (always `true` on current builds; not `omitempty`). A client talking to an older server reads an omitted field as `false`. |
| `features.airspaceSupported` | boolean | Whether this deployment has the public server directory (always `true` on current builds; not `omitempty`). A client talking to an older server reads an omitted field as `false` and hides Airspace. |
| `features.contentReportingSupported` | boolean | Whether policy violation content reporting (`POST /api/v1/reports`, `POST /api/v1/reports/screenshots`) is enabled on this deployment (#933). Always emitted (not `omitempty`) and always `false` on standalone self-hosted instances. Clients MUST treat missing or `false` values as disabled and hide reporting entry points. |
| `customizedSettings` | object[], optional | Self-hosted only: the settings that the operator changed from their defaults and that people notice, each with `setting`, `value` and `default`. Omitted when there are none. The first is `attachmentMaxBytes`, the largest file each user can send, in bytes. Clients should tell people about the settings they know and ignore the others. |
| `policyVersion` | string | Bumped when the server policy set changes. Current value: `"2026-10-01"`, including the self-hosted SSO policy. |

### SSO deployment policy

`INSTANCE_TYPE=self-hosted` forces Google and Apple SSO unavailable. Requests
that reach the registered `/api/v1/auth/sso/:provider` group, including its
session, registration, linking, and secret-signing paths, return HTTP 403 with
`{"error_code":"sso_disabled_self_hosted"}` before its handler runs, regardless
of the provider path value. Existing parent authentication checks can reject
requests earlier. Raw-enabled providers still require the credential fields
checked by configuration loading; suppressed Apple providers are not constructed,
so their private keys are not parsed by the provider at startup.
Unknown or empty instance types retain the existing SaaS fallback.

Self-hosted password login remains available even when an existing account stores
`password_login_disabled=true`. Password verification, account lockout, disabled
account checks, and MFA still apply. `GET /users/me/security` reports the effective
password-disable flag as `false`; attempting to set it to `true` returns HTTP 403
with `password_login_required_self_hosted`. Explicitly enabling password login and
unlinking an old SSO identity remain available. Unlinking the final identity on a
self-hosted instance clears the stored password-disable flag in the same
transaction, so password login remains available if the instance returns to SaaS.
Partial unlink, login, security reads and recovery preserve the stored preference.
Recovery can replace the password without a separate flag reset before native login.

### Activity History support state

The desktop treats a schema-valid `true` as supported and a schema-valid
missing/`false` value as confirmed unsupported. A fetch failure, non-2xx
response, or malformed payload is an error, not an unsupported result, and
preserves the last confirmed support state. Capability `true` does not prove
that operator disclosure is usable: `GET /users/me/presence-history/settings`
can separately return `available:false`, which the client presents as an
operator/disclosure-unavailable state.

## Additive-evolution contract

The schema is **versioned by addition**: new fields are optional. **Old clients
ignore unknown fields, and new clients tolerate missing *optional* fields**. The
rule covers additive fields only — the table above marks `auth.phoneMfa`,
`features.activityHistorySupported` and `customizedSettings` optional,
and the rest are always emitted. A client MUST NOT treat a missing
`auth.mfaEnabled` or `features.e2eeEnforcedEverywhere` as a tolerable absence and
degrade its posture; an absent non-optional field is a malformed response. The
exceptions for additive capability booleans introduced after initial launch are
`features.chunkedAttachmentUpload` (any server predating #2157 omits it; a
client reads absence as `false` and keeps the single-shot upload path) and
`features.serverTagsSupported` (any older server omits it; a client reads
absence as `false` and hides server-tag controls), and
`features.linkPreviewPolicySync` (absence/`false` confirms that cross-device
policy sync is unavailable), `features.contentReportingSupported` (absence/`false` confirms that content reporting is unavailable and must remain hidden), and `features.memberManagement` (absence or an
unknown version leaves the management extension unavailable), rather than calling
the response malformed. Clients MUST validate
at the boundary (zod per `[internal]rules/frontend.md`) and degrade gracefully rather
than erroring on an unexpected shape. This is the single handshake that the
self-hosted epic's SSO-suppression (#1619) and entitlement-unlock (#1620) children
ride — they read `auth.oauthProviders` and `features.entitlementMode` respectively,
rather than adding their own round-trips. `features.entitlementMode = "self-hosted-unlocked"`
means `/api/v1/entitlements`, entitlement JWT claims, `entitlements_changed`,
server entitlements, channel audio ceilings, and media join authorization resolve
the current maximal entitlement set server-side.

## Example — SaaS instance

```http
GET /api/v1/server/capabilities
```

```json
{
  "server": { "name": "Concord Voice", "version": "dev", "instanceType": "saas" },
  "auth": {
    "emailVerificationRequired": true,
    "mfaEnabled": true,
    "mfaMethods": ["totp", "webauthn"],
    "phoneMfa": {
      "enabled": true,
      "routes": ["text", "whatsapp"],
      "consentVersion": "2026-12",
      "consentRetentionDays": 30,
      "termsUrl": "https://example.com/terms",
      "privacyUrl": "https://example.com/privacy",
      "recoverySupported": true,
      "enrollmentPolicyVersion": 1
    },
    "oauthProviders": ["google", "apple"],
    "ldapEnabled": false,
    "samlEnabled": false
  },
  "features": {
    "voiceTiersSupported": true,
    "e2eeEnforcedEverywhere": true,
    "maxMembersPerServer": 500,
    "maxGroupDMMembers": 25,
    "entitlementMode": "saas",
    "activityHistorySupported": true,
    "linkPreviewPolicySync": true,
    "chunkedAttachmentUpload": true,
    "serverTagsSupported": true,
    "contentReportingSupported": false
  },
  "policyVersion": "2026-10-01"
}
```

## Example — self-hosted instance (no SMTP, no SSO, no object storage)

```json
{
  "server": { "name": "Concord Voice", "version": "1.4.0", "instanceType": "self-hosted" },
  "auth": {
    "emailVerificationRequired": true,
    "mfaEnabled": true,
    "mfaMethods": ["totp"],
    "oauthProviders": [],
    "ldapEnabled": false,
    "samlEnabled": false
  },
  "features": {
    "voiceTiersSupported": false,
    "e2eeEnforcedEverywhere": true,
    "maxMembersPerServer": 500,
    "maxGroupDMMembers": 25,
    "entitlementMode": "self-hosted-unlocked",
    "linkPreviewPolicySync": true,
    "chunkedAttachmentUpload": false,
    "serverTagsSupported": true,
    "contentReportingSupported": false
  },
  "policyVersion": "2026-10-01"
}
```

## Configuration

| Env var | Default | Meaning |
|---|---|---|
| `INSTANCE_TYPE` | `saas` | `saas` or `self-hosted`. The self-hosted deploy sets `self-hosted`; unknown values normalize to `saas` before capabilities and entitlement resolution. |
| `SERVER_VERSION` | `dev` | Advertised server version. Sourced from the optional `vars.SERVER_VERSION` repository/environment variable and resolved to `dev` when unset (`provision-secrets.yml:499`). The variable is **currently unset, so production advertises `"dev"`** — the deploy pipeline does not stamp the release tag. |
| `ACTIVITY_HISTORY_CLUSTER_ENABLED` | `false` | Activity History rollout gate. Support is advertised only when this is `true`. |
| `CONTROL_PLANE_REPLICA_COUNT` | unset | Must be explicitly set to `1`, together with the enabled cluster gate, before Activity History support is advertised. Independently of that gate (#2178), any explicitly set value other than `1` now fails control-plane startup unconditionally — `validateControlPlaneReplicaCount()` rejects it regardless of environment or feature flags, because the WebSocket hub holds per-connection session state in process memory. Horizontal scaling is tracked in [#2757](internal development reference omitted). |
| `UPLOAD_MAX_SIZE` | unset | Self-hosted only. The largest file each user can send, a whole number of bytes from `1048576` (1 MiB) to `4294967296` (4 GiB). It replaces the plan limits in channels and direct messages, and is listed in `customizedSettings` unless it equals the 1 GiB default. The control plane refuses to start on any other value. |

## Relationship to `GET /api/v1/service/descriptor`

Newer multi-service clients probe `GET /api/v1/service/descriptor` (`schemaVersion: 1`, `protocolVersion: 1`) first to obtain the instance's immutable public service ID (`server_identity.public_service_id`), optional display name (`SERVICE_DISPLAY_NAME`), registration policy preview, and optional compatibility floors (`CLIENT_MIN_VERSION`, `CLIENT_MIN_IPC_CONTRACT`, `CLIENT_MIN_SPA_VERSION`). `/api/v1/server/capabilities` remains unchanged and backward-compatible for older clients and legacy fallback discovery; its `server.name` stays constant `"Concord Voice"`. `CLIENT_MIN_IPC_CONTRACT` is independent of SaaS's `SPA_IPC_CONTRACT`.

These values are non-secret and flow through the deployment configuration.
Other fields derive from existing server config (SMTP, SSO, WebAuthn presence).
Activity History operator disclosure has its own settings-level availability
contract and is not collapsed into this capability bit. Member-management
metadata can be available while pruning remains withheld for missing coverage or
the single-writer safety gate. See [member activity and pruning rollout](../runbooks/member-activity-pruning.md).
