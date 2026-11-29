# Linked voice chat follows its voice channel — Final Spec (Issue #467)

- **Status:** Phase 2 final spec, ready for the plan gate. Two lead decisions are open (§3.2).
- **Base:** stacked on PR #460 (`feature/channel-scoped-overrides-catalog`, #452 PR 1). This change does not edit PR #460. Its PR targets #460's branch until #460 merges, then rebases on `main`.
- **Inputs:** issue #467 and its failing test, the architect's Phase-3 dossier (mapping T, options A/B/C), the system-engineer's approach (option C), and the lead's binding design.
- **Paths:** paths under `internal/` are relative to `services/control-plane/`. Paths under `migrations/` are relative to `services/control-plane/migrations/`.
- **Client:** no UI change. The one client-visible change is a new 400 (§6.6).

## 1. Problem

Creating a voice channel also creates a hidden text channel, its chat (`internal/channels/handlers.go:1028-1044`). The chat is a separate `'text'` row with `linked_voice_channel_id` set and `ON DELETE CASCADE`. Every resolver reads the chat's own override rows and checks View Text (bit 10) on it. None of them looks at the voice channel.

So a member who cannot see a voice channel can still read its chat. `internal/channels/linked_chat_visibility_gap_test.go` proves it. A member with View Voice (bit 9) denied on the voice channel gets 200 on the chat's message history, is returned by `FilterVisibleUserIDsForChannelFresh`, and passes `CanDistributeChannelKeyTx`. That last one hands them the chat's E2EE key.

## 2. Goals and non-goals

### Goals
1. A linked chat has no authority of its own. Every Go and SQL resolver derives its permissions from its voice channel through one mapping, T (§6.1). Go and SQL agree.
2. The chat holds no override rows and is never synced to a category. Writes that would give it its own authority are refused with a 400.
3. Every write that can remove a member's view of a voice channel also revokes that member's chat key, in the same transaction.
4. Members who hold a chat key today but cannot see the voice channel lose the key after the upgrade.

### Non-goals
- Unlinking a chat, or a chat with its own permissions.
- Changing voice-channel semantics, or anything in PR #460.
- Desktop changes. The Desktop client does not show linked chats as channels (U1 confirms it never writes their overrides).
- The pre-existing lock edge in account deletion (§8, R3).

## 3. Decisions

### 3.1 Lead decisions (binding)
| ID | Decision |
|---|---|
| L1 | The voice channel pushes enforcement to its chat, as a category pushes to synced channels. |
| L2 | The chat has no own overrides and no own role access. An override write on a chat returns 400. |
| L3 | Voice bits map onto the chat: bit 9 becomes bit 10, other voice-only bits are dropped. |
| L4 | Go and SQL agree. |
| L5 | Loss of access revokes the chat key. |
| L6 | Stack on PR #460 and do not change it. |

### 3.2 Open for the lead (plan gate)
| ID | Question | Options | Recommendation |
|---|---|---|---|
| Q1 | **Strict or intersect.** When is the chat visible? | **Strict:** iff the voice channel is visible. This is L3 read literally. Removing View Text from a role no longer hides voice chats, and a member with View Voice but no View Text can read them. **Intersect:** iff the voice channel is visible **and** the member holds View Text. View Text stays the "hide all text" lever. | **Strict.** It is L3's literal mapping, and "I can hear the room but not read its chat" is the surprising outcome. The cost of either is the same: one line in T and one mask in the list SQL (§6.1, §6.5). The plan is written for strict and names the intersect delta. |
| Q2 | **Does a temporary move grant (`move_granted`) count for the chat?** | **Count:** a moderator who moves a member into a voice channel also lets them read its chat for the grant's life. Removing the grant must revoke the chat key too. That edits `internal/voice/temp_grants.go` and `internal/voice/nats.go`, which open PR #459 also touches (it owns the callers of `LockServerVisibilityCapture`). It needs a heads-up to #459's owner first and will conflict on rebase. **Exclude:** the moved member is in the voice room but cannot read its chat. No voice-package edits and no #459 coordination. Instead, four resolver queries gain a second aggregate that skips `move_granted` rows for chats, and Go and SQL must stay equal on it. | **Count.** It keeps "chat = T(voice)" with no exceptions, so every resolver and the viewer SQL stay a plain remap. The #459 cost is a heads-up and a mechanical rebase. |

### 3.3 Architect decisions
| ID | Decision | Why |
|---|---|---|
| D1 | **Option C, the entry-point remap**, not the dossier's option B. | Adopted from the system-engineer (A1). |
| D2 | **T depends on the voice channel's current type.** | PR #460 allows a voice channel to become text (#452 D-P20). The chat stays linked. A fixed 9→10 map would then check bit 9 on a text parent, whose own deny of bit 10 the chat would ignore. That is #467 again, reached through a type change (A2). |
| D3 | **The chat's cache entry is keyed by its voice channel:** `perm:{server}:{user}:{voice}:linked`. | Every invalidation of the voice channel then covers the chat by pattern, and the cached value is T computed with the parent type at compute time. No invalidation site needs to know about chats (A3). |
| D4 | **An in-process memo maps a channel ID to its server and parent.** It is required. | WebSocket delivery calls `HasPermission` per recipient per message (`internal/websocket/hub.go:2868-2890`, via `internal/api/router.go:138`). A cache hit costs no SQL today. Without the memo every cached check on every channel would add a SQL read to learn whether it is a chat. It is safe because `channels.server_id` and `channels.linked_voice_channel_id` are set only by INSERT (grep: no `UPDATE channels` assigns either), channel IDs are UUIDs and are never reused, and a source-scan test pins this. |
| D5 | **The parent type is never memoized.** | It can change (D2). It is read at compute time only, on a cache miss. |
| D6 | **The fence adds linked chats centrally.** `fencePostStateLossTx` locks and adds the chats of every channel it is given. The three capture sites in `internal/channels` call the same helper. | The system-engineer proposed one edit per writer. One central step covers the override upsert and delete, both category cascades, sync enable, the admin cleanup runner and the ownership writers, and cannot be forgotten by a future fenced writer (A4). |
| D7 | **The override writer locks the voice channel and its chat in one ordered statement.** | Adopted from the system-engineer. The busiest writer then locks in canonical id order. |
| D8 | **Linked chats are refused, not filtered, at every write that could give them authority.** The refusal is its own 400 body with `linked_voice_chat: true`. It is decided after the route's authorization, on the pool and again under the row lock. | L2. `tests.md` § Vacuity: every refusal has its own observable. Authorize-before-reveal (#452 I2). |
| D9 | **A linked chat's `type` cannot change.** | A chat changed to `voice` would be checked against bit 9 by Go callers and against its parent by SQL. Go and SQL would disagree (L4). |
| D10 | **Migration 000210 keeps receipts, and its down restores what it deleted.** | `migrations.md` § Down Migrations: a down reverses all of the up. Without receipts a rollback would drop chat denies and widen access on the old binary (A5). |
| D11 | **Chat rows that carry bit 62 are not touched by the migration.** A new Go cleanup step deletes them, audited and revocation-aware, and writes them to the receipt with bit 62 cleared from allow and deny. | #452 D-M3 (binding): bit 62 is removed only by revocation-aware Go cleanup, never by SQL. Clearing allow and deny together is safe (#452 D-P1). Writing the receipt lets the down restore the row's other bits. |
| D12 | **A one-time key reconciliation runs per boot.** It purges chat keys held by members outside the new audience. | The upgrade itself narrows chat audiences, and no writer runs for that. Without it the hidden member keeps the chat key they already have (L5, A6). |
| D13 | **`revokeDeniedChannelKeyCandidatesTx` skips a channel that an earlier rotation in the same call deleted.** | When a voice channel with incomplete initial key distribution is deleted by the rotator, its chat is deleted by cascade (`internal/keyrotation/rotator.go:249-273`). The next loop iteration would then revoke a deleted channel. This is latent for server-wide writers today, and D6 makes it common. |
| D14 | **No CHECK constraint on `channels`.** | Adding one takes `ACCESS EXCLUSIVE` on `channels`, which #452 avoided for lock-order reasons. The refusals and the migration keep the data invariant. |

## 4. Adjudication

| # | Topic | Architect dossier | System-engineer | Winner and reason |
|---|---|---|---|---|
| A1 | Option | B: give the chat its own cache entries and add the chat at every invalidation. | C: swap the chat for its voice channel at the resolver entry points. Under B every voice-scoped invalidation must also name the chat (`internal/rbac/handlers.go:279, 2575, 3082, 3123, 3961`; `internal/voice/temp_grants.go:344, 361, 529, 555`), or a revoked member keeps a cached grant for the TTL. B still needs T in Go. | **System-engineer.** Its evidence is right: B's correctness depends on nine call sites, C's on a handful of entry points. |
| A2 | T | Fixed: bit 9 → bit 10. | Fixed: bit 9 → bit 10, applied after `mask.Apply`. | **Neither as written.** Both miss PR #460's voice→text type change. T takes the parent type (§6.1). Applying T after the mask, at every exit, is kept. |
| A3 | Cache key | Own key per chat. | Share `perm:{s}:{u}:{voice}` and apply T on read. | **Architect.** Sharing the key needs the parent type on every cached read, which is a SQL read on the hot path. A derived key holds T(value, type) computed on the miss, and `InvalidateChannel(voice)` removes it by pattern. |
| A4 | Fence scope | Not designed. | Per writer: `lockChannelOverrideAuthority` returns both rows, and the fence gets `[voice, chat]`. | **Both.** Per-writer locking for the override writer (D7), plus the central step (D6) for every other fenced writer. The system-engineer's list did not name the category cascades, sync enable, the synced move, the reorder or the group delete, which all change a voice audience. |
| A5 | Migration receipts | — | Delete non-bit-62 chat rows, "receipt table for down?" left open. | **Receipts, decided (D10).** Full row copies, plus the chat IDs whose sync flag was cleared. |
| A6 | Upgrade-time key purge | Not designed. | Not designed. Its key-revocation list covers future writers only. | **Architect (D12).** The gap test's hidden member already holds a chat key from voice-channel creation. Nothing else would remove it. |
| A7 | Bit-62 chat rows | — | Through the admin cleanup runner, actor NULL, a new cause `linked_chat_cleanup`. | **System-engineer, refined.** A separate step in the same runner deletes them (rather than stripping and leaving inert rows), and the admin runner's discovery skips linked chats so the two never touch the same rows. |
| A8 | `moveSyncedChannelTx` making a chat synced | Unverified. | Unverified. | **Verified: it cannot.** No code except sync enable (`replaceChannelOverridesForSyncTx`, `internal/rbac/handlers.go:3692`) sets `sync_permissions = TRUE`. The column defaults to FALSE (`migrations/000036`), and the chat INSERT does not set it. Sync enable is refused for chats (D8). |

## 5. Invariants

| ID | Invariant |
|---|---|
| I1 | **One authority.** For a linked chat `c` with parent `p`, every resolver returns `T(P(p), type(p))`, where `P(p)` is what it returns for `p`. No resolver reads `c`'s override rows or `c`'s `sync_permissions`. |
| I2 | **Go and SQL agree.** For every member and channel, `HasPermission(view bit of the channel's type)` matches membership in `FilterVisibleUserIDsForChannelFresh`, `GetVisibleChannelIDs` and `GetAllVisibleChannelIDs`. The same holds with bit 12 for the readable lists. |
| I3 | **Atomic loss.** Every write that removes a member's view of a voice channel records the chat's key revocation and purges the chat's wrapped and pending keys in the same transaction (#452 I3). |
| I4 | **Cross-server refusal.** A chat ID asked under another server is refused before any short-circuit (`ErrChannelNotInServer`), as today (#2869). A chat whose parent belongs to another server is refused too. |
| I5 | **MFA mask.** T runs after `mask.Apply`, once, at each exit. T never adds a bit outside bit 10, and only when the parent has its view bit. |
| I6 | **No widening in transition.** No step of the upgrade or its rollback widens a member's access. The upgrade narrows chat audiences to their voice audiences. The down restores the exact prior rows, less bit 62 (#452 D-P1). |
| I7 | **Immutable link.** No production code writes `channels.server_id` or `channels.linked_voice_channel_id` after INSERT. The memo depends on this. |

## 6. Design

### 6.1 Mapping T

New in `internal/rbac/types.go`:

```go
// C_voice &^ C_text: bits 9, 16-21, 28. 0x103F0200 = 272564736.
const VoiceOnlyChannelPermissions = VoiceChannelOverridablePermissions &^ TextChannelOverridablePermissions
```

New in `internal/rbac/linked_chat.go`: `LinkedChatPermissions(parent Permission, parentType string) Permission`.
- `view` is bit 9 when `parentType == "voice"`, otherwise bit 10.
- The result is `parent &^ (VoiceOnlyChannelPermissions | PermViewTextChannels)`, plus bit 10 when `parent.Has(view)`.
- `Has` keeps the Administrator short-circuit. Bit 62, if present, is kept.
- **Intersect delta (Q1):** add bit 10 only when `parent.Has(view) && parent.Has(PermViewTextChannels)`.

Worked rows (strict), pinned by a table test:

| Parent type | Parent bits | Chat bits |
|---|---|---|
| voice | 9, 10, 11, 12 | 10, 11, 12 |
| voice | 10, 11, 12 (bit 9 denied) | 11, 12 |
| voice | 9, 11, 12 (no View Text) | 10, 11, 12 (intersect: 11, 12) |
| voice | 9, 16, 17 | 10 |
| text | 10, 12 | 10, 12 |
| text | 9, 12 | 12 |
| any | 62 | 62, 10 |

### 6.2 Remap statement

`requireChannelsInServer` (`internal/rbac/resolver.go:44`) is replaced by `resolveChannelAuthority(ctx, q rowQuerier, serverID string, channelIDs []string) (map[string]channelAuthority, error)`. It runs one statement:

```sql
SELECT want.id::text, c.id IS NOT NULL,
       COALESCE(c.linked_voice_channel_id::text, ''), p.id IS NOT NULL, COALESCE(p.type, '')
FROM unnest($2::uuid[]) AS want(id)
LEFT JOIN channels c ON c.id = want.id AND c.server_id = $1
LEFT JOIN channels p ON p.id = c.linked_voice_channel_id AND p.server_id = $1
```

- It returns `ErrChannelNotInServer` when a channel is missing, or when it is linked and its parent is not in the same server (I4).
- `channelAuthority` holds `authorityID` (the parent for a chat, else the channel), `linked`, and `parentType`.
- It runs where `requireChannelsInServer` runs today: on the pool in `computeEffectivePermissions`, and on the caller's transaction or snapshot in `ResolveChannelPermissionsTx` and `ResolveEffectivePermissionsForChannelsFresh`.

### 6.3 Memo and cache key

- `channelLinkMemo`: a mutex-guarded `map[string]channelLink{serverID, parentID}` on the `Resolver`. `parentID` is `""` for an unlinked channel.
- Filled only from rows the statement found. A missing channel is not stored.
- Capacity `channelLinkMemoMax = 65536`. When it is full, the map is replaced by an empty one. No LRU.
- A memo entry whose `serverID` differs from the request is ignored (I4). The request then misses and the compute refuses it.
- Cache: new `PermissionCache.GetLinkedChat` / `SetLinkedChat` use the key `perm:{s}:{u}:{parent}:linked` and share `Get`/`Set`'s body and generation tags.
- `InvalidateChannel(s, ch)` scans two patterns: `perm:{s}:*:{ch}` and `perm:{s}:*:{ch}:linked`. `Invalidate`, `InvalidateServer`, `InvalidateUser` and the generation bumps already match the derived key.

### 6.4 Entry points

| Entry point | Change |
|---|---|
| `GetEffectivePermissions`, and so `HasPermission` | Memo lookup (pool statement on a memo miss). A chat uses the derived key. The compute returns T. |
| `ResolveEffectivePermissionsFresh` | Same key choice. It publishes under the derived key. |
| `ResolveEffectivePermissionsUncached` | No change; its channel arm delegates to the batch path. |
| `ResolveChannelPermissionsTx` | Remap statement on `tx`. Overrides come from the authority ID. T at the exit. |
| `ResolveEffectivePermissionsForChannelsFresh` | Remap statement in the snapshot. Dedupe onto authority IDs, compute once, fan out. Each chat entry is T of its parent's masked value. Result keys stay the requested canonical IDs. |
| `computeEffectivePermissions` | Remap statement replaces `requireChannelsInServer`. `applyChannelOverrides` reads the authority ID. T after `mask.Apply`. |
| `EnrollmentDenial` at channel scope (`internal/rbac/enrollment_denial.go:127`) | Reads the authority ID's overrides through the remap, and decides on the T-mapped value. |
| `FilterVisibleUserIDsForChannelFresh` / `Tx`, `CanDistributeChannelKeyTx` | §6.5. |
| `GetVisibleChannelIDs`, `GetReadableChannelIDs`, `GetAllVisibleChannelIDs`, `GetAllReadableChannelIDs` | §6.5. |

Every other caller (WebSocket subscribe, send, typing, prune and broadcast; messages; pins; reactions; purge; media; key distribution at `internal/channels/handlers.go:907` and `:2797`) reaches one of these and needs no change (system-engineer, verified).

### 6.5 SQL viewers and lists

- **`filterVisibleUserIDsForChannel`** (`internal/rbac/channel_viewers.go:48`). Add a `target` CTE: `SELECT COALESCE(c.linked_voice_channel_id, c.id) AS id FROM channels c WHERE c.id = $2 AND c.server_id = $1`. Override joins use `target.id`. The final join reads the type of `target.id`, which must be in server `$1`. The chat's audience is then exactly its parent's (strict). The `$4`/`$5`/`$6` arguments do not change.
- **`visibleChannelIDs`** (`internal/rbac/resolver.go:808`) and **`allVisibleChannelIDs`** (`:946`). For each channel `c`, join its authority row `p ON p.id = COALESCE(c.linked_voice_channel_id, c.id) AND p.server_id = c.server_id` (inner join, so a cross-server link is hidden). Overrides join on `p.id`. The required mask uses `p.type`. Owner and Administrator fast paths do not change.
- **Intersect delta (Q1):** for a linked `c` whose `p.type = 'voice'`, the required mask is bits 9 and 10 plus `alsoRequired`.
- `GetReadable*` needs nothing more. Bit 12 is in both catalogs and T keeps it.

### 6.6 Write refusals

One body for every route: 400 `{"error":"A voice channel's chat uses its voice channel's permissions","linked_voice_chat":true}`. Helper `respondLinkedVoiceChat(c)` and sentinel `errLinkedVoiceChat` in `internal/rbac/linked_chat.go`.

| Route | Pool stage (after the route's pool authorization) | Locked stage (after the route's in-transaction authorization, before any write) |
|---|---|---|
| `PUT /channels/{id}/overrides` | `loadChannelOverrideServer` also reads `linked_voice_channel_id IS NOT NULL`. | `lockChannelOverrideAuthority` (D7) reports the target is a chat. `respondChannelOverrideWriteError` maps it. |
| `DELETE /channels/{id}/overrides/{override_id}` | Its channel read (`internal/rbac/handlers.go:2760`) also reads the flag. | Same lock. |
| Channel permission sync enable | `getChannelSyncInfo` also reads the flag. | `revalidateChannelPermissionSyncTx` (`:3665`) reads it under `FOR UPDATE`. |
| `PATCH /channels/{id}` changing `type` | `admitUpdateChannel` reads the flag. | The locked channel read in the update path reads it. A rename or other field change on a chat is still allowed. |

Filters, not refusals, because no request names the chat:
- `syncedChannelsForCategory` and `syncedChannelsForCategoryTx` (`:3854`, `:178`) add `AND linked_voice_channel_id IS NULL`.
- The copy in `replaceCategoryOverridesForChannelsTx` (`:3895`) joins `channels` and skips linked chats, because `internal/channels` passes its own channel lists.
- The admin cleanup runner's discovery (`discoverAdministratorOverrideChannelsQuery`) adds `AND c.linked_voice_channel_id IS NULL` (A7).

`ListChannelOverrides` on a chat is unchanged. After the cleanup it returns an empty list.

### 6.7 Key-revocation fence

- **`LockLinkedChatsTx(ctx, tx, serverID string, channelIDs []string) ([]string, error)`**, exported, in `internal/rbac/linked_chat.go`. It runs `SELECT id FROM channels WHERE server_id = $1 AND linked_voice_channel_id = ANY($2::uuid[]) ORDER BY id FOR UPDATE` and returns the sorted, deduplicated union.
- **`lockChannelOverrideAuthority`** becomes `SELECT id, COALESCE(type,''), linked_voice_channel_id IS NOT NULL FROM channels WHERE (id = $1 OR linked_voice_channel_id = $1) AND server_id = $2 ORDER BY id FOR UPDATE`. It returns the target's type and whether the target is itself a chat (D7, D8).
- **`fencePostStateLossTx`** calls `LockLinkedChatsTx` before `CaptureChannelKeyCandidatesTx`, and uses the union for capture and revocation. This covers `FencePostStateLossTx` and `FencePostStateLossAsSystemTx` callers (`internal/rbac/handlers.go:2673, 2986, 3420, 3658, 3807`, `internal/rbac/admin_override_cleanup.go:463`, `internal/ownership/handlers.go:904, 1425`).
- **`internal/channels`** calls `rbac.LockLinkedChatsTx` before its own `CaptureChannelKeyCandidatesTx`, and passes the union to `RevokeDeniedChannelKeyCandidatesTx`: the group delete (`internal/channels/groups.go:643,650`), the reorder (`:1143,1150`), and the synced move and type change (`internal/channels/handlers.go:1709` with `:1664`).
- Server-wide writers already lock and fence every server channel, chats included (`serverChannelAuthorityTargetTx`, `internal/rbac/authority_tx.go:503`; `FenceKnownLossTx`). They need only D13.
- **D13:** `revokeDeniedChannelKeyCandidatesTx` (`:929`) keeps the set of IDs in every earlier rotation's `DeletedChannelIDs` and skips them.
- **Lock order.** Every fenced writer takes the server visibility advisory lock first (system-engineer, verified), so the chat lock after the voice lock cannot form a cycle among them. Message writers hold the chat `FOR SHARE` and never wait on the voice row.
- **Bound.** A category cascade's set can grow to twice its synced-child bound. It stays bounded.

### 6.8 Temporary move grants (Q2 = count)

- New `(r *Resolver) RevokeLinkedChatKeyIfDeniedTx(ctx, tx, voiceChannelID, reason, actorID, userID string) (*keyrotation.Rotation, error)` in `internal/rbac/linked_chat.go`. It locks the chat `FOR UPDATE` (returning its server). With no chat it returns nil. If the user is still in `FilterVisibleUserIDsForChannelTx` for the chat, it returns nil. Otherwise it calls `keyrotation.RecordKeyRevocationAndPurgeUserTx` on the chat.
- `deleteTemporaryGrantAlreadyLocked` and `deleteTemporaryGrantFenceAlreadyLocked` (`internal/voice/temp_grants.go:706, 738`) call it after the voice revocation. They return `[]keyrotation.Rotation` (voice first) instead of one pointer.
- `completeTemporaryGrantRevocation` broadcasts every rotation, revalidates the chat's WebSocket subscribers, and sends `channel_access_revoked` for the chat when it has a chat rotation. `completeAmbiguousTemporaryGrantRevocation` revalidates the chat's subscribers through a pool lookup.
- `internal/voice/nats.go` callers (`:285, 297, 4395, 4411, 4423, 6887, 8729`) carry the slice. The change is mechanical.
- `recordSupersededTemporaryGrantTx` (`internal/rbac/handlers.go:2721`) calls the helper when `targetLostView`, and keeps the chat rotation in `channelOverrideWriteState` for the completion.
- Lock order stays visibility → lifecycle → voice → chat.
- **Exclude delta (Q2):** none of the above. Instead, for a linked chat, `batchChannelOverrideQuery`, `applyChannelOverrides`, `filterVisibleUserIDsForChannel` and both list queries skip `target_type = 'user' AND is_temporary AND temporary_reason = 'move_granted'` rows. The list queries need a second set of FILTERed aggregate columns. The derived cache key (D3) keeps caching correct.

### 6.9 Migration 000210

`migrations/000210_linked_chat_voice_authority.{up,down}.sql`. The number is the next free one at implementation time (#452 D-P18). One file, one transaction.

Up:
1. `SET LOCAL lock_timeout = '3s';`. No table locks, to keep `channels` free of `ACCESS EXCLUSIVE`.
2. `CREATE TABLE linked_chat_override_receipts (LIKE channel_permission_overrides INCLUDING DEFAULTS);` with no FK and no CHECK (evidence-table pattern). `CREATE TABLE linked_chat_sync_receipts (channel_id UUID PRIMARY KEY);`.
3. Channels first, matching the application's channel-then-override order: record and clear `sync_permissions` on every linked chat where it is TRUE.
4. Record, then delete, every override row on a linked chat whose allow and deny both lack bit 62. Bit-62 rows stay for the Go step (D11).
5. `RAISE NOTICE` the counts.

Down:
1. The same `lock_timeout`.
2. Restore `sync_permissions = TRUE` from `linked_chat_sync_receipts`.
3. Re-insert receipt rows whose channel still exists, skipping user targets whose user no longer exists, `ON CONFLICT DO NOTHING`.
4. Drop both receipt tables.

The header states what the down cannot restore: bit 62 on rows the Go step deleted (they come back without it, which is safe by #452 D-P1, and the audit rows keep the old values). Receipts hold IDs and bitfields only.

### 6.10 Linked-chat cleanup step (D11, D12)

- File `internal/rbac/linked_chat_cleanup.go`. It runs inside the existing admin cleanup runner (`StartAdministratorOverrideCleanup`), after the bit-62 step of each pass, under the same single-flight lock, schedule and shutdown rules (#452 §7.1).
- A pass counts as empty only when both steps found nothing. The runner then stops for the process, as today.
- **Discovery** (pool, keyset, 100 per page): linked chats in server order.
- **Pre-check** (pool, non-authoritative): the chat has any override row, or any `channel_keys` / `pending_key_requests` user is missing from `FilterVisibleUserIDsForChannelFresh` for the chat.
- **Per chat** in `withAuthorityCapture(ctx, serverID, nil, nil, write)`. `write`:
  1. Locks the parent and the chat in id order.
  2. Calls `FencePostStateLossAsSystemTx(ctx, tx, serverID, [chat], fn)`, where `fn` locks the chat's override rows `FOR UPDATE`, copies them into `linked_chat_override_receipts` with bit 62 cleared from allow and deny, and deletes them.
  3. Returns `errNothingToClean` when, under the lock, there are no rows and no denied candidates.
- **After commit:** `CompleteChannelAuthorityMutationWithRotations`. Audit each deleted bit-62 row as `channel_override_administrator_revoked` with `override_deleted: true`, actor NULL and the new cause `StripCauseLinkedChatCleanup = "linked_chat_cleanup"`. An ambiguous commit uses the existing ambiguous path.
- Failures reuse the runner's `failure_class` literals and classifier, with a `step: linked_chat` field. Nothing is fatal.
- Revocations record `revoked_by` NULL and reason `permission_revocation` (#452 D-P11).

### 6.11 Post-commit effects

- Cache: covered by D3.
- WebSocket subscriptions are keyed by the chat ID. `invalidateSyncedChannelCaches` (`internal/rbac/handlers.go:3959`) also looks up the linked chats of its channels on the pool and calls `revalidateChannelSubscribers` for each. Every rbac completion, confirmed or ambiguous, goes through it.
- `CompleteChannelAuthorityMutationWithRotations` already broadcasts every rotation and sends `channel_access_revoked` per denied channel, chats included once they are fenced.

## 7. Acceptance criteria

### Mandatory
| Criterion | Target |
|---|---|
| New blocker or critical issues | 0 |
| New high-confidence security hotspots | 0 |
| Coverage on new code | ≥ 80 % |

### Feature
- [ ] `TestLinkedVoiceChat_FollowsVoiceVisibility` passes unchanged.
- [ ] Every entry point in §6.4 agrees with T for owner, Administrator, a voice-denied member, a control member, a member without View Text and a member without View Voice (I1, I2).
- [ ] A chat's own override rows, planted by SQL, change no answer.
- [ ] A cached chat grant is gone right after a voice deny, with no TTL wait.
- [ ] After a voice→text type change, the chat follows the text parent's view bit in Go and SQL.
- [ ] A chat of another server, and a chat linked to a parent in another server, are refused.
- [ ] Each §6.6 refusal returns its body, writes nothing and is decided after authorization, on both stages.
- [ ] Each fenced writer in §6.7 revokes the chat key of a member who loses the voice channel and keeps the control member's key.
- [ ] A voice channel deleted for incomplete distribution inside a fence that lists its chat completes without error.
- [ ] The Q2 choice is proven: for count, a temporary-grant removal revokes the chat key; for exclude, a moved member cannot read the chat.
- [ ] 000210 up, down and up succeed. The down restores rows and sync flags.
- [ ] The cleanup step purges a pre-upgrade chat key, deletes and audits bit-62 chat rows, and records no rotation for a chat with no work.
- [ ] **Docs to update** (§9) ship in this PR.

## 8. Risk register

| ID | Risk | Likelihood | Mitigation |
|---|---|---|---|
| R1 | A future writer changes `server_id` or `linked_voice_channel_id`, and the memo serves a stale parent. | Low | Source-scan test (I7). The memo ignores a server mismatch. |
| R2 | A resolver path still reads a chat's own rows. After the migration it sees none, so the chat would fall back to base View Text: the bug again. | Medium | The §7 agreement test covers every entry point. Plant-a-row test. A grep of `channel_permission_overrides` readers in `internal/rbac` is part of review. |
| R3 | `deleteIncompleteChannelsTx` (`internal/users/delete_account.go:1300-1328`) deletes voice and chat rows without the visibility lock. With a concurrent fenced writer on the same channel, PostgreSQL can abort one with 40P01. | Low | Pre-existing class: every server-wide writer has it today. It is a detected abort on a channel being deleted, not a hang. Recorded in `backend.md`. Not changed here. |
| R4 | Merge conflicts with PR #459 in `temp_grants.go` and `nats.go` (count only). | High | Heads-up first (§10). The edit is mechanical. |
| R5 | During a blue-green overlap the old binary writes chat rows or hands out chat keys after the cleanup pass. | Low (rail off by default) | The next boot's pass removes them. Runbook note. |
| R6 | The Desktop client writes chat overrides or changes a chat's type. It now gets a 400. | Low | U1. |
| R7 | Admins expect View Text to hide voice chats (strict). | Medium | Lead decision Q1. `backend.md` and API docs say it. |
| R8 | An install with more than 65536 active channels thrashes the memo. | Low | Each reset costs one SQL read per channel, the same as a cache miss today. |
| R9 | A category cascade doubles its fenced set. | Low | Still bounded by `maxChannelAuthorityChannels` per side. |

## 9. Docs to update

| File | Change |
|---|---|
| `.claude/rules/domains/backend.md` | New bullet: a linked chat has no authority of its own (#467). T and its parent-type rule, the remap seam, the memo and why it is safe, the derived cache key, the refusals, the fence step, D13, the cleanup step, R3. |
| `.claude/rules/domains/migrations.md` | § 000210: receipts, the down and what it cannot restore. |
| `services/control-plane/migrations/README.md` | 000210 entry and the header range. Check for `[internal]` lines first. |
| `docs/api/openapi.yaml` | The 400 `linked_voice_chat` on the four §6.6 routes. |
| `docs/runbooks/selfhost-backup-restore.md` | A "Migration 000210" section: what runs at boot, the down's limits, the blue-green note. |

No count-bearing surface needs a probe: the repo sets no `counts_script`.

## 10. Coordination

- **PR #459 (count only):** before any edit to `internal/voice/temp_grants.go` or `internal/voice/nats.go`, post a heads-up on #459 naming the functions in §6.8. Record it in the PR body.
- **PR #460:** no edits to that PR. This PR edits files #460 introduced, on its own branch.
- **Issue linkage:** the branch `feature/467-linked-chat-voice-authority` closes #467 on merge, which is intended. The PR body says `Closes #467` and `Refs #452`.

## 11. Unknowns

| ID | Question | Where to check |
|---|---|---|
| U1 | Does the Desktop client ever PUT or DELETE overrides on a linked chat's ID, enable its sync or change its type? | Desktop repo, the override editor and channel settings. |
| U2 | Exact placement of the pool refusal after the pool authorization in `DeleteChannelOverride` and the sync-enable handler. | `internal/rbac/handlers.go:2743-2800`, the sync handler. |
| U3 | Whether `ownership` passes every server channel to `FencePostStateLossTx`. D6 covers either case. | `internal/ownership/handlers.go:880-910, 1400-1430`. |
