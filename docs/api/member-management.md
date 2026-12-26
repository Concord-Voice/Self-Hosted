# Server member management API

This reference describes the additive management supplement for a server roster. It does not replace `GET /api/v1/servers/:id/members`.

## Availability and authority

A client checks `features.memberManagement === 1` from `GET /api/v1/server/capabilities` before using this extension. Missing, malformed, or an unsupported version keeps the extension unavailable. The base roster, roles, live presence, name search, and join date stay available during an incomplete rollout.

Every route below requires an authenticated current server member and returns `Cache-Control: private, no-store`. The server resolves effective server permissions for every request.

| Authority | Access |
| --- | --- |
| Assign Roles, Kick Members, or View Member Activity | Enter the Members surface and read ordinary roster data, including account creation and server join dates |
| Assign Roles | Add or remove assignments through the existing role routes |
| View Member Activity | Read Last visibly online and Last Server Activity data |
| View Member Activity and Kick Members | Request a prune preview, confirm a selected subset, and read its receipt |

`View Member Activity` is server-only permission bit 38. It is available to the owner and Administrators, or through an explicit role delegation. It is absent from automatic presets and channel or category overrides. It authorizes aggregate activity from all server channels. Responses never reveal a channel, message, call, device, content, private disconnect time, hidden status, or personal Activity History.

## Management read

`GET /api/v1/servers/:id/member-management` returns one management projection for the loaded roster.

```json
{
  "server_time": "2026-12-26T12:00:00.000000Z",
  "can_view_activity": true,
  "prune_bases": ["server_activity"],
  "coverage": {
    "server_activity": {
      "observed_since": "2026-12-01T00:00:00Z",
      "fresh_until": "2026-12-26T12:05:00Z",
      "periods": ["7d", "15d"]
    }
  },
  "members": [
    {
      "user_id": "uuid",
      "joined_at": "2026-11-01T00:00:00Z",
      "account_created_at": "2025-01-01T00:00:00Z",
      "last_server_activity_at": "2026-11-20T10:00:00Z"
    }
  ]
}
```

The client matches a metadata row by both `user_id` and `joined_at`. Timestamps are RFC 3339 instants. Activity fields are omitted or null when the caller lacks the permission or no qualifying event exists. `prune_bases` stays empty until the server can prove the basis is ready for pruning.

## Preview and confirmation

`POST /api/v1/servers/:id/member-prune/preview` accepts exactly one JSON object.

```json
{"basis":"server_activity","period":"30d"}
```

Allowed bases are `server_activity` and `visible_online`. Allowed periods are `7d`, `15d`, `30d`, `60d`, `90d`, `6mo`, and `1y`. The server calculates the UTC cutoff. Day periods are elapsed 24-hour periods. Calendar periods clamp to the last valid day. A preview changes no membership.

A preview is bound to the actor, server, and authenticated session. It expires after five minutes. The server stores the coverage generation. It returns the frozen cutoff, total eligible count, exclusion counts, and at most 25 oldest candidates. Unknown evidence, insufficient coverage, current visible presence, self, owner, administrators, equal or higher ranked members, and members with recent qualifying activity are excluded. Voice occupancy is omitted for channels the caller cannot view.

`POST /api/v1/servers/:id/member-prune/confirm` accepts an unmodified preview ID with an explicit, nonempty, distinct subset of its returned candidates. The subset has at most 25 members. The first successful submission binds the selection. A repeated submission with the same selection reads the durable receipt and cannot start another removal.

Each selected target is rechecked under the ordinary non-purging kick transaction. The check includes membership incarnation, effective permission, rank, current voice state, current public presence, coverage generation, and qualifying aggregate evidence. A member who is currently participating in server voice is protected even when that occupancy was not visible to the caller. A confirmation removes membership only. It does not ban, delete an account, delete messages, or run automatically.

Target work has its own limit of 25 members per actor per minute. This is independent of the optional message-purge budget.

## Receipt

`GET /api/v1/servers/:id/member-prune/:preview_id` reads the actor and session-bound receipt. It never starts work. A response has `preview`, `processing`, or `completed` status plus per-target results and counts.

| Outcome | Meaning |
| --- | --- |
| `removed` | Membership removal committed and normal deauthorization completed |
| `delivery_pending` | Membership removal committed and a delivery follow-up remains pending |
| `skipped` | A current safety or authority check prevented removal |
| `failed` | The target transaction did not complete |
| `unconfirmed` | Confirmation was accepted and the target has no terminal receipt yet |

Expired or unavailable previews require a fresh management read and preview. Receipts are retained for 24 hours after confirmation. Clients must query a receipt after a lost response and must not repeat destructive work automatically.

## Activity semantics and privacy

Last Server Activity advances only for a committed server-channel message or an accepted server voice join for the current membership. Direct messages, private calls, typing, reads, reactions, edits, rejected work, voice heartbeats, and duplicate admissions do not advance it.

Last visibly online records public Online and DND observation. Invisible appears as Offline to peers. Hidden connects, heartbeats, and disconnects never add evidence. A null activity value is Unknown. It is not evidence of inactivity.
