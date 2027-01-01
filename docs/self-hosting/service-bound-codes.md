# Service-Bound Community Invites and Friend Codes

[Self-Hosted#114](https://github.com/Concord-Voice/Self-Hosted/issues/114) binds
community (server) invites and friend codes to their owning service identity using
versioned, dot-delimited envelopes alongside the existing service admission invite
format from [Self-Hosted#115](https://github.com/Concord-Voice/Self-Hosted/issues/115).

## Envelope Formats

| Kind | Format | Secret Shape |
| --- | --- | --- |
| Service admission invite (`#115`) | `cvsi1.<m\|o>.<serviceUUID>.<b64url(24B)>` | 24-byte CSPRNG |
| Community invite (`#114`) | `cvci1.<serviceUUID>.<secret>` | 8-char code or 3–32 char vanity slug |
| Friend code (`#114`) | `cvfc1.<serviceUUID>.<secret>` | 8-char ambiguity-stripped code |
| Legacy bare code | `<secret>` | Same (routed only to the selected service) |

`<serviceUUID>` is the canonical lowercase RFC 4122 UUID served by
`GET /api/v1/service/descriptor` (`service.id`). The three code kinds are disjoint
and never interchangeable.

## API Compatibility & Migration

- **Zero database migrations:** `server_invites.code` and `friend_codes.code` stay
  `VARCHAR(8)`.
- **Additive emission:** Invite and friend-code create/list/preview responses retain
  the existing `code` field and add `structured_code` and `service_id` when the
  control plane's service identity is configured.
- **Privacy-indistinguishable refusal:**
  - Kind mismatches and malformed envelopes return `400` without touching the DB.
  - Issuer mismatches (valid envelope naming another service UUID) return `404`
    with the same generic message as an unknown code, without touching the DB.
- **Body-carrying routes (secrets out of URLs):**
  - `POST /api/v1/invites/preview` (`{"code": "..."}`) — 30/min per user
  - `POST /api/v1/friends/codes/preview` (`{"code": "..."}`) — 30/min per user
  - `POST /api/v1/friends/codes/claim` (`{"code": "..."}`) — 10/min per user
  - Legacy `GET /api/v1/invites/:code`, `GET /api/v1/friends/codes/:code`, and
    `POST /api/v1/friends/codes/:code/claim` remain available for older clients.
