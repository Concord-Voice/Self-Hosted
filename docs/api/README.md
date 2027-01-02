# API Documentation

OpenAPI 3.0 specifications for the supported Concord Voice control-plane
surfaces. A drift gate mechanically checks the specs against the router, but they do not
cover every control-plane surface.

## Files

- [openapi.yaml](./openapi.yaml) — supported public `/api/v1` operations
- [admin-metrics.openapi.yaml](./admin-metrics.openapi.yaml) — supported admin metrics `/admin/api/v1` GET operations
- [member-management.md](./member-management.md) — member-management supplement, activity privacy, and pruning receipt contract

The specs intentionally exclude other control-plane surfaces, including admin
authentication, enrollment and the self-hosted Server routes
(`/admin/api/v1/server/*`, described in `docs/architecture.md`). Explicit method-denial registrations on the four
admin metrics paths are enforcement behavior, not supported operations.

> **Drift gate (#822):** `scripts/api/check-openapi-coverage.sh` runs in the pr-ci `verify-openapi-coverage` job. It independently checks the public router against `openapi.yaml`, and the supported admin metrics GET routes against `admin-metrics.openapi.yaml`, in both drift directions. Unlisted public delegated registrars fail extraction rather than silently dropping routes. Inventory tooling is `scripts/api/extract-routes.py` (`--list` / `--missing` / `--stale` / `--check`). The `--list` flag prints the union of supported operations from both surfaces.

## Content Reporting Contract (`#933`)

`openapi.yaml` documents `POST /api/v1/reports` and `POST /api/v1/reports/screenshots`
alongside the shared canonical signing package `services/control-plane/internal/reportcontract/`.
Standalone self-hosted deployments always advertise `features.contentReportingSupported: false`
and mount a fail-closed disabled handler that returns HTTP `503 {"error":"reporting_disabled"}`
with `Cache-Control: no-store` before reading request bodies or touching storage.

## Viewing the Spec

**Swagger Editor** (browser):

```text
https://editor.swagger.io
# Paste or import the openapi.yaml file
```

**Redoc CLI** (local):

```bash
npx @redocly/cli preview-docs docs/api/openapi.yaml
# Opens interactive docs at http://127.0.0.1:8080
```

**Validate**:

```bash
npx @redocly/cli lint docs/api/openapi.yaml
npx @redocly/cli lint docs/api/admin-metrics.openapi.yaml
```

## Public Authentication Flow

1. **Register** or **Login** creates a logical login family and refresh session and returns `access_token` plus its `session_id`. A login response that mints a session sets `X-Concord-Session-Issued: true`. It exposes that exact row as `X-Concord-Session-ID`, so a client can clean up even when a successful response body is malformed.
   An app that never sends the password reads `POST /auth/credential-settings` first and then logs in with `auth`, `legacy_proof` and `nonce` ([ADR-0051](../adr/0051-nonmedia-e2ee-context-and-credential-domains.md)). For a legacy account the login answers `credential_upgrade` and no session; the app sends `POST /auth/credential-upgrade` and logs in again.
2. Pass `Authorization: Bearer <access_token>` on protected endpoints.
3. **Refresh** with the HttpOnly `refresh_token` cookie, or `X-Refresh-Token` for non-browser clients. Rotation returns the successor `session_id` and the replaced `previous_session_id`, retaining the same family through normal and grace recovery. Clients must accept the result only for that exact lineage.
4. **Logout** selects explicit `X-Refresh-Token`, then `X-Session-ID` authorized by its owning bearer or exact refresh cookie, then the cookie alone. With no selected target, a valid bearer may select its live family. Invalid explicit targets refuse without fallback. Logout terminalizes the whole selected family, including rotating predecessor/successor SIDs. Explicit credentials never clear an ambient cookie; cookie cleanup still requires the exact matched row. An unrelated bearer family survives selection of another family.

Selected-session revocation uses the selected SID's server-owned family. Revoke
all-other preserves the entire validated current family; delayed delivery uses
the captured frontier and cannot revoke a later fresh login. Family identity is
resolved from signed SID membership, not a new client/JWT family claim. Terminal
state denies new productive authority. Before revoke-one or revoke-all reports
success, the handling process synchronously fences and closes its control
WebSockets for the revoked families; other families stay connected. If that
bounded fence cannot be confirmed after commit, these endpoints return 503 and
report that revocation already occurred; a still-pending durable owner can retry
disconnection. If a commit outcome is unknown, the endpoints return 503 and
conservatively close the captured local target sockets even if the transaction
ultimately rolled back; that transaction did not revoke the sessions in that
case. Logout, recovery reset and account erasure attempt the same close but
retain their existing best-effort response behavior. Fences
are process-local and do not guarantee closure on another control-plane process
during an overlap; see the [overlap analysis](../superpowers/specs/2026-11-14-253-control-plane-overlap-analysis.md).
Native media closes through durable exact delivery, so success does not promise
instantaneous media packet cessation. Suspected refresh-token theft disconnects
every socket of the user immediately, even while its revocation is deferred. Redis-dependent auth fences still apply and may
return 503 before the handler during an outage; #2271's separate budget and
availability work is not delivered by #2272.

Internal media ownership uses strict signed protocol 4 with exact boot,
connection and room generations. Prepared transport capability is distinct from
productive admission, and signed release/boot-retirement receipts require their
retained native/inflight owners. See the
[implemented contract](../reference/as-built-ledger.md) and
[cutover/rollback procedure](../runbooks/deploys.md#logical-login-session-cutover-and-rollback-2272).
Broad validation remains pending; these crosslinks do not claim complete
generated-schema coverage or live commissioning.

The response bodies, security alternatives, header requirements, and error
shapes are canonical in [openapi.yaml](./openapi.yaml). Keep client integrations
bound to those operation definitions rather than duplicating them here.

### Email and phone verification

A boolean `email_phone_hardened` in `GET /mfa/status` signals support for independent settings. Use `POST /mfa/email-sms/disable` with `method` set to `email` to keep the verified phone. Older servers can remove both. Use `PUT /mfa/recovery-hardened` with `scope` set to `email_phone` and the desired `enabled` value to pair or separate the factors. Both changes require the usual settings verification. Enabling pairing requires both factors to be eligible for sign-in, plus an authenticator app or security key that is not reserved for recovery, so that the user can still sign in when phone delivery is unavailable. Recovery also requires both while paired. Turning off pairing restores the independent recovery preference, even if delivery is unavailable. The `recovery_hardened` response reports the effective recovery requirement. It never implies paired sign-in.

While paired and phone verification is enabled on the server, the server returns `409 Conflict` if you try to remove either method, reserve either for recovery only, lower the recovery requirement, or reserve or remove the last authenticator app or security key available for sign-in. Turn off pairing before making those changes. While phone verification is disabled on the server, `GET /mfa/status` reports `email_phone_hardened` as `false`, pairing cannot be enabled, and email/phone settings mutations clear any stale pairing flag while incrementing its revision. Existing sign-in and recovery checks remain fail-closed until settings are changed or phone verification is enabled again. That still does not let you remove the account's only authenticator app or security key: the server always answers `409` with `inline_factor_required: true`, so add another one first.

When the server offers `email_phone`, present one choice alongside the other offered methods. Request an email code at `POST /auth/mfa/email/send` and verify it at `POST /auth/mfa/verify` with method `email_phone`. The response `{"mfa_required":true,"next_method":"sms"}` means the challenge is still open. Keep its token, choose an offered route from `phone_mfa` and call `POST /auth/mfa/phone/send`. Verify the phone code with method `sms` and the same token. A different eligible method can still complete the challenge. Use `default_method` only when offered.

Self-Hosted administrators can leave phone verification disabled. Text may arrive as RCS or SMS from the first attempt.

### Private DM Icon Reads

`GET /media/dm-icons/{conversationId}` requires Bearer authentication and current
conversation membership, after the inherited client-version, enabled attestation,
and verified-email gates. Hidden current participants remain members. Unknown
conversations, nonmembers, removed participants, and missing icons return the same
generic `404`. An admitted member receives `503` when object storage is absent.

Every matched GET response carries `Cache-Control: private, no-store`, including
middleware refusals. Successful reads return complete bytes only after bounded
retrieval, checked reader Close, and transaction Commit. A GET admitted before
removal may finish afterward; membership locks are released before HTTP output.
See `mediaProxyDMIcon` in [openapi.yaml](./openapi.yaml) for the full response,
size, deadline, and rate-limit contract. Public image reads and upload authorization
keep their existing policies. The path and operation ID remain unchanged, so this
protection does not add an operation to the inventory.

## Endpoint Groups

The public rows below are the OpenAPI **tags used by operations** in
[openapi.yaml](./openapi.yaml), followed by the admin metrics tag. Not every used
tag appears in the public spec's top-level `tags` list. **This table is a hand-maintained
orientation aid, not the inventory.** For the authoritative list, run the extractor:

```bash
scripts/api/extract-routes.py --list
```

The extractor lists each supported operation once across the public and admin
metrics APIs and prints the total. The `verify-openapi-coverage` CI job checks
both APIs against the router. An operation can have multiple tags, so adding
the counts below can count the same operation twice.

| Tag | Ops | Representative paths | Auth |
| --- | ---: | --- | --- |
| Auth | 38 | `/auth/{register,login,refresh,logout,ws-ticket}`, `/auth/credential-{settings,upgrade}`, `/auth/register/*`, `/auth/recovery/*`, `/auth/sso/{provider}/*`, `/auth/mfa/{verify,email/send}`, `/auth/passkey/{begin,finish}`, `/auth/backup-email/remove/*` | Mixed — public (rate-limited), refresh cookie or `X-Refresh-Token`, MFA challenge token, Bearer for `ws-ticket` |
| MFA | 51 | `/mfa/{status,totp,totp/*,totp/rotate/*,webauthn/*,backup-codes/*,trusted-devices/*,recovery-*,backup-email,backup-emails*,email-target,email-sms/*}` | Bearer |
| Users | 34 | `/users/me`, `/users/me/{keys,password,preferences,link-preview-policy,connection-vault,security,saved-gifs,sso-identities,friend-organization,email/*,password/forgot/send-code,account-change/secondary-mfa/send}`, `/users/me/keys/enrollment`, `/users/me/keys/enrollment/challenge`, `/users/me/credential-upgrade/ticket`, `/users/search`, `/users/{user_id}/{profile,public-key,friend-request-eligibility}` | Bearer |
| Sessions | 4 | `/sessions`, `/sessions/{id}`, `/sessions/{revoke-all,revocation-mode}` | Bearer |
| Servers | 26 | `/servers`, `/servers/{id}`, `/servers/unread-status`, `/servers/{id}/{roles,roles/{role_id},roles/reorder,permissions,audit-log,entitlements,mute-states,transfer-ownership}`, `/ownership/reverse/{token}` | Bearer |
| Directory | 7 | `/directory/servers`, `/servers/{id}/directory`, `/servers/{id}/directory/rotate-invite`, `/admin/directory/servers/*` | Mixed — public directory search, Bearer (`Manage Server` + MFA) for listing management, Admin token for moderation |
| Members | 15 | `/servers/{id}/members`, `/servers/{id}/members/{userId}`, `/servers/{id}/bans`, `/servers/{id}/member-public-keys`, `/servers/{id}/member-management`, `/servers/{id}/member-prune/{preview,confirm,:preview_id}` | Bearer. The last four routes require the member-management capability and their documented authority. |
| Invites | 10 | `/servers/{id}/invites`, `/servers/{id}/vanity-invite`, `/invites/join`, `/invites/{code}`, `/invites/{code}/{icon,preview}` | Mixed — preview/icon public, the rest Bearer |
| Channels | 15 | `/channels`, `/channels/{id}`, `/channels/{id}/{read,overrides}`, `/channels/{id}/overrides/effective` | Bearer. Channel overrides, and their effective-permissions read: Manage Channels at server scope, or Manage Channel Permissions (bit 30) on the channel under the delegation rules (#452). PATCH and DELETE `/channels/{id}`: Manage Channels on the channel; a category move also needs it at server scope |
| ChannelGroups | 9 | `/servers/{id}/channel-groups`, `/categories/{id}/overrides`, `/categories/{id}/overrides/{override_id}`, `/categories/{id}/overrides/effective` | Bearer. Category overrides, and their effective-permissions read, stay server-scope Manage Channels |
| Messages | 13 | `/channels/{id}/messages`, `/channels/{id}/messages/bulk`, `/channels/{id}/pins`, `/messages/{id}` | Bearer |
| DM | 31 | `/dm/conversations`, `/dm/conversations/{personal,group}`, `/dm/conversations/{id}/{hide,clear}`, `/dm/conversations/{id}/{messages,members,keys,read}` | Bearer |
| Direct Messages | 2 | `/dm/conversations/{id}/members/{userId}` | Bearer — a stray tag spelling of `DM` in the spec, listed so the row count reconciles |
| E2EE | 9 | `/e2ee/pending-keys`, `/channels/{id}/keys`, `/channels/{id}/rotate-key`, `/dm/conversations/{id}/rotate-key` | Bearer |
| Voice | 32 | `/channels/{id}/voice/{join,participants}`, `/servers/{id}/voice/{userId}/{mute,deafen,move,disconnect,temp-access}`, `/dm/conversations/{id}/voice/{join,ring,decline,cancel,participants}`, `/internal/voice/entitlements/resolve` | Bearer (HMAC service proof for `/internal/voice/*`) |
| Media | 19 | `/media/{file_id}`, `/media/{attachments,avatars,banners,server-icons,server-banners,dm-icons}/…`, `/media/upload/{avatar,banner,attachment,server-icon,server-banner,dm-icon}`, `/media/upload/attachment/session/*` (chunked upload, #2157) | Mixed — DM-icon reads Bearer + current membership; public image reads remain public, uploads Bearer |
| Friends | 6 | `/friends`, `/friends/request`, `/friends/request/{id}` | Bearer |
| FriendCodes | 7 | `/friends/codes`, `/friends/codes/{code}`, `/friends/codes/{code}/{avatar,preview,claim}` | Mixed — preview/avatar public, the rest Bearer |
| Presence | 8 | `/users/me/presence-history`, `/users/me/presence-history/settings` (Activity History), `/users/me/presence-overrides/{category}` (Custom Status) | Bearer; authenticated subject only |
| Privacy | 4 | `/users/me/privacy`, `/privacy/erase-account`, `/privacy/erase-account/owned-servers` | Bearer |
| Notifications | 2 | `/notifications/{mute,preferences}` | Bearer |
| GIFs | 11 | `/klipy/gifs/{items,categories,trending}`, `/klipy/customer-id` | Bearer |
| Age Verification | 2 | `/age/claim`, `/age/status` | Bearer + verified email |
| Attestation | 4 | `/attestation/verify`, `/internal/attestation/publish/{binary,spa}` | Bearer |
| Redemption | 2 | `/redeem`, `/admin/redemption/codes` | Bearer; the admin path additionally requires an admin token |
| Feedback | 2 | `/feedback`, `/feedback/screenshots/{id}` (withdrawal, self-hosted only) | Bearer |
| Reports | 2 | `/reports`, `/reports/screenshots` | Bearer (self-hosted always returns `503 reporting_disabled`) |
| Platform | 26 | `/client/config`, `/server/capabilities`, `/service/descriptor`, `/authority/relay`, `/entitlements`, `/subscriptions/me`, `/updates/{filename}` | Mixed — `client/config`, `server/capabilities`, `service/descriptor`, `authority/relay` and the update downloads need no bearer token, the billing webhook is signed, the rest Bearer |
| WebSocket | 1 | `/ws` | Ticket or Bearer |
| Admin Metrics | 4 | `/admin/api/v1/*` — see [admin-metrics.openapi.yaml](./admin-metrics.openapi.yaml) | Admin token |

## Base URL

Public API:

```text
http://localhost:8080/api/v1
```

Admin metrics API:

```text
https://{adminHost}/admin/api/v1
http://localhost:8080/admin/api/v1
```

## Quick Reference

### Authentication

```http
POST /api/v1/auth/register
POST /api/v1/auth/login
POST /api/v1/auth/credential-settings
POST /api/v1/auth/credential-upgrade
POST /api/v1/auth/logout
POST /api/v1/auth/refresh
POST /api/v1/auth/ws-ticket        # Protected (Bearer + verified email)
GET  /api/v1/sessions
DELETE /api/v1/sessions/:id
```

### WebSocket

Get a 30-second single-use ticket via `POST /auth/ws-ticket`, then connect:

```text
ws://localhost:8080/api/v1/ws?ticket=<ticket>
```

Do NOT pass raw JWT tokens in the URL.

#### WebSocket expiry events

The OpenAPI WebSocket contract documents both legacy manual purge payloads and
strict expiry payloads. Expiry `dm_purged` and `server_purged` events identify
the scope UUID in `conversation_id` or `server_id`, set `reason` to `expiry`, set `purged_by` to `null`,
and carry `expires_before`; they do not carry counts, ranges, channel IDs, or a
synthetic system actor. Manual server message purges send `channel_purged` for
changed channels and send nothing when no rows change. Known legacy field
shapes remain accepted, but hybrid legacy/expiry payloads and unknown fields in
the strict purge `data` objects are rejected. `expires_before` must be an ISO
timestamp. These events are invalidation signals; clients refetch current data.

### Rate Limits

| Endpoint class | Limit |
| --- | --- |
| Auth endpoints | 5–30 requests / 15 min |
| Read operations | 30 requests / min |
| `GET /users/{id}/public-key` and `GET /users/{id}/mutual-servers` | 75 requests / min per user, each |
| DM-icon reads | 60 requests / min per IP, method, and route template (all conversation IDs share the bucket) |
| Write operations | 10 requests / min |
| Destructive operations | 5 requests / min |

### Error Responses

There is no universal error envelope. Most legacy handlers and shared auth/rate-limit middleware use:

```json
{
  "error": "Error message description"
}
```

Activity History handler errors instead use a stable code and may include the current disclosure for a consent mismatch:

```json
{
  "code": "activity_history_invalid_request"
}
```

Its bearer-token and rate-limit failures still use the existing `error` envelope. Global header validation, account state, email verification, and client-attestation gates retain their own documented shapes. See each OpenAPI operation for its exact response schema. The Activity History routes do not expose Custom Status delivery or quarantine error codes.

Common status codes: `200 OK`, `201 Created`, `400 Bad Request`, `401 Unauthorized`, `403 Forbidden`, `404 Not Found`, `429 Too Many Requests`, `500 Internal Server Error`, `503 Service Unavailable`.

## Postman Collection

There is no checked-in Postman collection. Both specs are OpenAPI 3.0.3 and Postman
imports OpenAPI directly, so import [openapi.yaml](./openapi.yaml) (or
[admin-metrics.openapi.yaml](./admin-metrics.openapi.yaml)) through
**File → Import → OpenAPI**.

## Related Docs

- [Architecture](../architecture.md) — System diagrams, database ERD, message flows
- [Development Guide](../development.md) — Local setup, running tests
- [Member management API](./member-management.md) — activity fields, pruning, and receipt handling
- [Member activity and pruning rollout](../runbooks/member-activity-pruning.md) — operator rollout and rollback checks
