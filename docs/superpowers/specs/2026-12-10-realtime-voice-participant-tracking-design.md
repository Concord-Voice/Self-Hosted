# Realtime Voice Participant Tracking & Soft-Presence — Reconciled Design Spec

**Date**: 2026-12-10
**Slug**: `realtime-voice-participant-tracking`
**Repos**: `Concord-Voice/Self-Hosted` (backend, media-plane, protocol), `Concord-Voice/Desktop` (Electron/React desktop client)
**Status**: Ready for User Review

---

## 1. Problem Statement & Goals

Voice participant tracking across `Self-Hosted` and `Desktop` currently suffers from four coupled defects:
1. **View-bound hydration & refetch ghosting**: `useVoiceStore.channelVoiceMembers` and `activeDMCalls` only hydrate when a server or DM view mounts, `voice_state_update` omits `avatar_url` and mute/deafen flags, `ChannelList.tsx` wipes `channelVoiceMembers` on server switch, and `useWebSocketMessages.ts` compensates with an unfenced 2-second `scheduleVoiceRefetch` that races rapid join→leave transitions and leaves users ghosted in a channel they just left.
2. **RBAC/SBAC count leak**: `websocket/hub.go` (`sendVoiceCountsSnapshot`, `queryServerVoiceCounts`) aggregates `voice_participants` per server without filtering by `PermViewVoiceChannels`, leaking hidden voice channel occupancy to unauthorized members.
3. **Conflated disconnect semantics & lost crash continuity**: `media-plane/src/index.ts` routes explicit `leave-room`, moderator kicks, and unclean socket drops through the same immediate-removal path, breaking crash/network-drop continuity, failing to hold `move_granted` temporary SBAC grants across a disconnect grace window, and silently auto-rejoining via in-memory `useConnectionRecovery.ts` (which is lost on full app crash).
4. **Sparse pre-join message area**: `VoiceView.tsx` (`JoinPrompt`) displays only a bare participant count and Join button with no live participant avatars or disconnect indicators.

This design establishes real-time, RBAC/SBAC-enforced voice rosters across Server VCs, 1:1 DMs, and Group DMs; a 60-second server-authoritative soft-presence disconnect grace with temporary SBAC (`move_granted`) preservation and atomic cleanup on ejection; a unified disconnect icon overlay across all 4 voice surfaces; a live pre-join participant avatar roster in `VoiceView`; and a non-interfering 10-second rejoin prompt on client return.

---

## 2. Reconciliation Decisions & Conflict Resolution Log

### 2.1 Backend & Protocol Decisions

| # | Conflict / Question | Resolution | Rationale |
|---|---|---|---|
| **P-a** | Hold empty DM call 60s for soft-disconnected peers vs. terminate immediately on last active peer drop | **Terminate DM call immediately via `voice.room_empty` when active occupancy reaches 0.** | Holding an empty DM room traps Redis `VoiceCallLease` (causing `409 Conflict` on re-ring) and collides with `DM_CALL_ID_TOMBSTONE_MS = 60_000`. Terminating clears all rows (including soft-disconnected), persists `call_event`, and frees the lease. Full 60s DM soft-presence applies whenever ≥1 active peer keeps the call alive. |
| **P-b** | Extend `disconnect_expires_at` on late WS reconnect vs. immutable `disconnected_at + 60s` | **`disconnect_expires_at` is strictly immutable (`disconnected_at + 60s`).** | Never extend or shorten server-side on WS reconnect. Eliminates ghost-seat squatting, keeps `move_granted` temp-SBAC bounds deterministic, and preserves the 60s ceiling for WCAG 2.2.1 pause-on-focus. |
| **P-c** | Replace Socket.IO `'user-left'` with `'user-soft-disconnected'` vs. additive `disconnectKind` on `'user-left'` | **Keep `'user-left'` with additive `disconnectKind: 'explicit' \| 'forced' \| 'unclean'`.** | Zero breakage for shipped clients during rolling deploys. SFU teardown is 100% immediate on every disconnect; v2 clients retain the tile in `soft_disconnected` state when `disconnectKind === 'unclean'` and reconcile against WS `soft_disconnected` / `left`. |
| **P-d** | Rely solely on 5s `activepresence.Reconciler` vs. dedicated 2s partial-index reaper + 5s safety net | **Dedicated 2s partial-index reaper + 5s `activepresence.Reconciler` boot-guarded safety net.** | Keeps expiry drift ≤2s past the 60s contract via tiny partial index scans (<0.2ms when idle) while preserving durable crash-recovery reconciliation. |
| **Q-1** | Classify Socket.IO `'server shutting down'` as `'unclean'` when `!forcedDisconnect`? | **Yes (`'unclean'` when `!forcedDisconnect`, else `'forced'`).** | Media-plane restarts/deploys are involuntary; users get a 60s soft-disconnect grace. Unknown disconnect reasons fail closed to `'explicit'`. |
| **Q-2** | Include unexpired soft-disconnected users in `server_voice_counts`? | **Yes (`disconnected_at IS NULL OR disconnect_expires_at > clock_timestamp()`).** | Keeps server-rail voice badges consistent with the visible channel sidebar roster and `voice_roster_snapshot`. Strictly per-viewer RBAC-filtered (`PermViewVoiceChannels`). |
| **Q-3** | Clear Rich Presence immediately on soft-disconnect? | **Yes (immediate clear on soft-disconnect).** | Preserves `#2444` privacy invariant: a dropped/crashed user is not in live media. Rich Presence restores on actual `voice.joined` reclaim. |
| **Q-4** | Auto-dismiss prior soft-disconnect on cross-channel / cross-kind join? | **Yes (authoritative server-side cleanup in join lifecycle).** | Enforces single-voice-seat invariant across multi-device and legacy clients. Joining scope B while holding soft-presence in scope A atomically finalizes scope A via its terminal transaction (temp-SBAC + CSK rotation for server VCs) and broadcasts `left` for scope A. |

### 2.2 Frontend & Cross-Service Contract Decisions

| # | Conflict / Escalation | Resolution | Rationale |
|---|---|---|---|
| **E-1** | Server TTL on WS reconnect vs. client 10s prompt | **Server keeps immutable 60s `disconnect_expires_at`; client owns the 10s countdown and calls `/dismiss` on `"Leave"` OR 10s timeout.** | Satisfies the user requirement that selecting No or timing out after 10 seconds immediately ejects soft-presence (and revokes temp-SBAC), while the 60s server catch-all handles clients that never return and bounds WCAG 2.2.1 pause-on-focus. |
| **E-2** | Cold-restart channel/DM names in `self_soft_disconnect` | **Include privacy-safe `channel_name`, `server_name`, `conversation_name`, `is_group` in `self_soft_disconnect`.** | Delivered exclusively to the authenticated caller after authorization checks: Server VC requires membership + `PermViewVoiceChannels`; Group DM returns nullable `dm_conversations.name` (client falls back to `"Group voice call"`); 1:1 DM returns peer display/username ONLY when active co-participant, not erased, and not blocked (`dmblock`), else `null` (client falls back to `"Direct message call"`). Never log name strings. |
| **E-3** | Unified participant schema & rapid join→leave fencing | **Canonical `VoiceRosterParticipant` schema + monotonic `event_ts_us` (Unix microseconds) across snapshot, WS deltas, and REST.** | Eliminates the 2s `scheduleVoiceRefetch` race; client fences deltas via `(event_ts_us, rank)` where `joined=1 < soft_disconnected=2 < left=3`. |
| **E-4** | Action enum & chime suppression | **`VoiceActionSchema` adds `'soft_disconnected'` (v2-gated); reclaim emits `action: 'joined'` with `reclaimed: true`.** | Client suppresses join/leave chimes on `'soft_disconnected'` and on `'joined'` when `reclaimed === true` or local store already holds `soft_disconnected` for that user. |
| **E-5** | REST participant endpoints | **Both `GET .../channels/:id/voice/participants` and `GET .../dm/conversations/:id/voice/participants` return `connection_state`, `disconnected_at`, `disconnect_expires_at`, `event_ts_us`.** | Prevents legacy fallback fetches or conversation-open probes from stripping soft-disconnect badges. |
| **E-6** | Reclaim endpoint & temp-SBAC expiry | **Reuse existing `POST .../voice/join` (`AuthorizeJoin` / `AuthorizeVoiceJoin`).** | Honors unexpired `move_granted` while `disconnect_expires_at > clock_timestamp()`; revoked/expired temp-SBAC returns `403`, clearing prompt with a concise non-blocking notice. |
| **UI-1** | Disconnect icon, color token, & name overlay | **`WifiOff` (`lucide-react`) + `var(--text-warning-strong)` + non-occluding `.voice-disconnect-name-chip` + `<VoiceDisconnectAvatar />`.** | Verified ≥ 4.60:1 AA across all 34 themes; zero new CSS tokens; `#3514` invariant preserved (desaturation `filter` applies ONLY to `<img>`, `.participant-tile__banner`, and `<video>`, never to cards, text, or initial-fallback circles). |
| **UI-2** | Pre-join `JoinPrompt` layout & `+N` overflow | **`76px` `<PreJoinParticipantCard />` mini-cards (`44px` avatar + truncated name chip), `MAX_VISIBLE = 8` (7 + inline `+N` expand), click → `MemberProfileCard`, NO `aria-live="polite"`.** | Displays disconnect overlays on BOTH avatar and name without hover, avoids popover stacking with `MemberProfileCard`, and prevents screen-reader chatter on busy channels. Adapts CTA to `"Switch to Voice"` + `"You'll leave [ActiveChannel]"` when already in another VC. |
| **UI-3** | `VoiceRejoinPrompt` placement, portal, copy, & late return | **Top-center floating non-modal card (`"Rejoin"` / `"Leave"`), dynamic portal (`SettingsOverlayHost` `<dialog>` when open, else `document.body`), `< 3s` passive 4s notice (no Join CTA), cold-restart rejoins muted.** | Zero `showModal()`, zero focus steal, zero global Escape/Enter hijack, reachable over Settings and `ui/Modal`, no client-side permission mirror on `< 3s` late return, privacy-safe muted rejoin after cold crash. |

---

## 3. Unified Cross-Repo Wire Contract

### 3.1 WebSocket Capability Gate (`?voice_roster_v2=1`)

- Desktop v2 appends `&voice_roster_v2=1` to `/api/v1/ws` upgrade query; control-plane stores `client.voiceRosterV2Capable bool`.
- **Gated strictly to `voiceRosterV2Capable == true`**:
  1. `voice_roster_snapshot` bootstrap event.
  2. `action: "soft_disconnected"` on `voice_state_update` and `dm_voice_state_update`.
- Shipped non-v2 clients never receive unknown union discriminators or enum actions (0 Zod `wireViolationCount`).
- All new properties on existing events/responses are strictly additive and optional. Unset `avatar_url` and `display_name` are omitted or `null` (NEVER `""`, which `MediaURL` rejects).

### 3.2 Canonical Participant Schema (`VoiceRosterParticipant`)

```json
{
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "alice",
  "display_name": "Alice",
  "avatar_url": "/api/v1/media/avatars/550e8400-e29b-41d4-a716-446655440000",
  "is_muted": false,
  "is_deafened": false,
  "is_video_on": false,
  "is_screen_sharing": false,
  "server_muted": false,
  "server_deafened": false,
  "joined_at": "2026-12-10T20:55:00.000000Z",
  "connection_state": "connected",
  "disconnected_at": null,
  "disconnect_expires_at": null,
  "event_ts_us": 1796936100000000
}
```
- `connection_state`: `'connected' | 'soft_disconnected'`.
- `event_ts_us`: int64 Unix microseconds from committed `lifecycle_event_at` (monotonic per row via `GREATEST(clock_timestamp(), lifecycle_event_at + INTERVAL '1 microsecond')`).

### 3.3 WebSocket Events (`86` schemas total in `packages/protocol` & `Desktop` `ws-events.ts`)

1. **`voice_roster_snapshot`** (new, v2-only, sent once during `runClientBootstrap` before buffered deltas):
```json
{
  "type": "voice_roster_snapshot",
  "data": {
    "snapshot_ts_us": 1796936224123456,
    "server_channels": {
      "<channel_uuid>": {
        "server_id": "<server_uuid>",
        "participants": []
      }
    },
    "dm_calls": {
      "<conversation_uuid>": {
        "call_id": "<call_uuid_or_null>",
        "is_group": false,
        "participants": []
      }
    },
    "self_soft_disconnect": {
      "scope": "server_channel",
      "server_id": "<server_uuid>",
      "server_name": "Ops",
      "channel_id": "<channel_uuid>",
      "channel_name": "Standup",
      "disconnected_at": "2026-12-10T20:57:00.123456Z",
      "disconnect_expires_at": "2026-12-10T20:58:00.123456Z"
    }
  }
}
```
- `self_soft_disconnect` union variants:
  - `'server_channel'`: `{ scope, server_id, server_name, channel_id, channel_name, disconnected_at, disconnect_expires_at }`
  - `'dm_call'`: `{ scope, conversation_id, conversation_name: string | null, is_group: boolean, call_id?: string | null, disconnected_at, disconnect_expires_at }`
  - `null` / omitted when caller has no unexpired soft-disconnect.

2. **`voice_state_update` & `dm_voice_state_update`** (extended):
- `VoiceActionSchema` adds `'soft_disconnected'`.
- Additive optional fields on `data`: `avatar_url`, `is_muted`, `is_deafened`, `is_video_on`, `is_screen_sharing`, `server_muted`, `server_deafened`, `joined_at`, `connection_state` (`'connected' | 'soft_disconnected'`), `disconnected_at`, `disconnect_expires_at`, `reclaimed`, `event_ts_us`.

3. **`server_voice_counts`** (unchanged wire shape `{ counts: Record<UUID, number> }`):
- Strictly per-viewer RBAC-filtered (`PermViewVoiceChannels`), counting active + unexpired soft-disconnected rows.

### 3.4 Media-Plane Signaling & NATS Additions

- **Socket.IO `'user-left'`**: adds `disconnectKind: 'explicit' | 'forced' | 'unclean'`.
- **NATS `voice.left`**: adds `disconnectKind: 'explicit' | 'forced' | 'unclean'` (missing/unknown fails closed to `'explicit'`).

### 3.5 New REST Endpoint: `POST /api/v1/voice/soft-presence/dismiss`

- **Auth & Limits**: `AuthRequired` + `credepoch` fence + `middleware.RateLimitByUser(redis, 30, 1*time.Minute)`.
- **Request JSON** (optional; empty body or `{}` dismisses any caller-owned soft-disconnect):
  `{ "scope"?: "server_channel" | "dm_call", "channel_id"?: "<uuid>", "conversation_id"?: "<uuid>" }`
  - Validates matching scope/UUID (`400 Bad Request` on invalid UUID or mismatched/dual IDs).
  - Deletes ONLY caller-owned rows where `disconnected_at IS NOT NULL` (never touches an active session).
- **Response**: `200 OK` `{ "dismissed": true | false, "scope"?: "server_channel" | "dm_call", "channel_id"?: "<uuid>", "conversation_id"?: "<uuid>" }` (idempotent). Executes full terminal cleanup (temp-SBAC + CSK rotation for server VCs, `left` broadcast, updated `server_voice_counts`).

---

## 4. Backend Specification (`Self-Hosted`)

### 4.1 Database Migration (`000216_voice_soft_presence.{up,down}.sql`)

- Single-transaction zero-downtime PG 16 DDL (next sequential number after `000215_message_id_quota_isolation`; no `CONCURRENTLY`):
  - `ALTER TABLE voice_participants` and `ALTER TABLE dm_voice_participants`:
    - `ADD COLUMN disconnected_at TIMESTAMPTZ NULL`, `ADD COLUMN disconnect_expires_at TIMESTAMPTZ NULL`
    - `CHECK ((disconnected_at IS NULL) = (disconnect_expires_at IS NULL))`
    - `CHECK (disconnect_expires_at IS NULL OR disconnect_expires_at >= disconnected_at)`
    - Partial reaper indexes on `(disconnect_expires_at) WHERE disconnect_expires_at IS NOT NULL`
    - Partial self-lookup indexes on `(user_id) WHERE disconnected_at IS NOT NULL`
  - Paired `.down.sql` drops the four indexes, four constraints, and four columns.

### 4.2 Media-Plane (`services/media-plane`)

- Configure Socket.IO `pingInterval: 10_000`, `pingTimeout: 10_000` (10s–20s dead-peer detection, down from 45s default).
- Classify disconnects:
  - `'forced'`: `socket.data.forcedDisconnect === true` (all enforcement handlers in `forceDisconnect.ts` + token expiry/auth revocation set `forcedDisconnect = true` and leave before disconnecting) or `reason === 'server namespace disconnect'`.
  - `'explicit'`: `leave-room` event, `reason === 'client namespace disconnect'`, or any unrecognized reason (fail closed).
  - `'unclean'`: `ping timeout`, `transport close`, `transport error`, or `server shutting down` when `!socket.data.forcedDisconnect`.
- **#2624 invariant preserved 100%**: Immediate mediasoup transport/producer/consumer teardown, `awaitNativeTermination`, and `releaseVoiceEnforcementSession` execute unconditionally on every disconnect.

### 4.3 Control-Plane (`services/control-plane`)

- **Unclean `voice.left` transition**:
  - **Server VC**: Under `LockServerVoiceLifecycleTx(userID)`, update row `disconnected_at = clock_timestamp(), disconnect_expires_at = clock_timestamp() + INTERVAL '60 seconds'`, advancing `lifecycle_event_at` and `lifecycle_observed_at` with `WHERE channel_id = $1 AND user_id = $2 AND disconnected_at IS NULL AND lifecycle_event_at <= $3`. Clear Rich Presence (`#2444`). Post-commit: broadcast `voice_state_update(action: 'soft_disconnected')` to v2 clients with `PermViewVoiceChannels` and schedule `server_voice_counts`.
  - **DM / Group DM**: If ≥1 active peer (`disconnected_at IS NULL`) remains, mark row soft-disconnected (`+60s`), record `activepresence.InsertPlanTx(CategoryPrivateCall)`, and broadcast `dm_voice_state_update(action: 'soft_disconnected')` to v2 DM participants. When 0 active peers remain, `voice.room_empty` immediately clears all rows (including soft-disconnected), writes `call_event`, and releases Redis `VoiceCallLease`.
- **Reclaim & Cross-Scope Cleanup (`voice.joined`)**:
  - Same-scope unexpired soft-disconnected row: clear `disconnected_at = NULL, disconnect_expires_at = NULL`, bump `lifecycle_event_at`, broadcast `action: 'joined'` with `reclaimed: true`.
  - Different-scope unexpired soft-disconnected row: atomically execute prior scope's terminal cleanup (temp-SBAC + CSK rotation for server VCs) and broadcast `left` for prior scope.
- **Bootstrap `voice_roster_snapshot` & RBAC-Filtered `server_voice_counts` (25-Conn PG Pool Budget)**:
  - `runClientBootstrap` (reusing `clientBootstrapSlots = 8`): queries only occupied server voice channels + viewer's DM voice calls, filters server channels via new `rbac.Resolver.FilterVisibleChannelIDsForUser(ctx, userID, occupiedChannelIDs)`, derives `server_voice_counts` in memory from the filtered roster, and resolves `self_soft_disconnect` with E-2 privacy rules. Per-client `voiceBootstrapMu` buffers live voice deltas during bootstrap and flushes `[voice_roster_snapshot (v2), server_voice_counts, ...buffered]` atomically.
  - Move `broadcastServerVoiceCounts` OFF `Hub.Run` onto a 250ms coalesced worker bounded by `voiceCountSlots = 2`, calling `rbac.Resolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, occupiedChannelIDs, subscriberUserIDs)`. Fail closed on RBAC query error (omit unverified channel count). Trigger resync on RBAC role/override/member changes.
- **2s Partial-Index Reaper + 5s `activepresence.Reconciler` Safety Net**:
  - Dedicated 2s ticker invokes `ReconcileExpiredSoftDisconnectedServerVoice` and `ReconcileExpiredSoftDisconnectedDMVoice` (`LIMIT 100`), plus wired into `activepresence.Reconciler` (5s tick + startup pass + boot guard).
  - Server VC expiry, `/dismiss`, `ServerDisconnect`, `RevokeTempAccess`, and membership/RBAC revocations run `withServerVoiceTerminalTransaction` preserving exact lock order (`LockServerVisibilityCapture` → `LockServerVoiceLifecycleTx` → temp-grant `FOR UPDATE` → channel/linked-chat `FOR UPDATE` + `RecordKeyRevocationAndPurgeUserTx` → `activepresence.InsertPlanTx` → `server_voice_terminal_outbox`).
  - DM expiry / dismiss locks `users FOR KEY SHARE` (sorted) before `DELETE FROM dm_voice_participants` + `activepresence.InsertPlanTx(CategoryPrivateCall)`.
- **Heartbeat, Room-Empty, Move, & Stale-Lease Guards**:
  - `reconcileServerHeartbeatParticipants`, `deleteGroupedPrivateVoiceTargetParticipants`, and server `handleResolvedRoomEmpty` preserve rows where `disconnected_at IS NOT NULL AND disconnect_expires_at > clock_timestamp()`.
  - `staleServerVoiceDiscoverySQL` restricts the 90s lease to `disconnected_at IS NULL`.
  - `ServerMove` (`verifyTemporaryGrantSource`) requires `vp.disconnected_at IS NULL` (refuses moving a soft-disconnected user with `400`).
  - `orphanTemporaryGrantEligibleTx` treats unexpired soft-disconnected rows as active occupancy, holding `move_granted` throughout the 60s window.
  - All `NATSSubscriber` logs in `nats.go` strictly obey `nats_rich_presence_log_guard_test.go` (closed allowlist keys only).

---

## 5. Frontend Specification (`Desktop`)

### 5.1 Stores & Lifecycle (Strict 45-Store Ceiling — Zero New Stores)

- **`voiceStore.ts`**:
  - Extend `VoiceParticipant` and `ChannelVoiceMember` with `connectionState: 'connected' | 'soft_disconnected'`, `disconnectedAt: string | null`, `disconnectExpiresAt: string | null`, `eventTsUs?: number`.
  - Extend `activeDMCalls` to `{ callId: string | null; isGroup: boolean; participantIds: string[]; participants: Record<string, ChannelVoiceMember>; total: number }`.
  - Add `hasVoiceRosterSnapshot: boolean`, `voiceEventCursor: Record<string, Record<string, { tsUs: number; rank: number }>>`, and `softDisconnectPrompt: SoftDisconnectPromptState | null` (typed union for `'server_channel'` vs `'dm_call'`, carrying names, timestamps, `coldStart`, `privacyIntent`, `authGeneration`, `mode: 'countdown' | 'expired_notice' | 'rejoining' | 'error'`, `errorMessage?`).
  - Marking a participant `soft_disconnected` immediately clears `isSpeaking: false` and clears `activeSpeakerId` if matching.
  - `voiceStore.reset()` (call leave / `emergencyCleanup`) preserves `channelVoiceMembers`, `activeDMCalls`, `softDisconnectPrompt`, `hasVoiceRosterSnapshot`, `voiceEventCursor`; `resetService.gracefulReset()` clears all of them on logout/account switch.
- **`settingsOverlayStore.ts`**:
  - Add non-persisted `dialogElement: HTMLDialogElement | null` + `setDialogElement` synced by `SettingsOverlayHost`.

### 5.2 WebSocket Ingestion, Rapid Join→Leave Fix & Recovery Routing

- `websocketService.ts`: append `voice_roster_v2=1` to WS upgrade query; validate `voice_roster_snapshot` and extended `voice_state_update` / `dm_voice_state_update` in `ws-events.ts` (`86` schemas).
- `useWebSocketMessages.ts`:
  - Delete 2s `scheduleVoiceRefetch` timer (keep single-channel fallback ONLY if a legacy server emits `joined` without `username`).
  - Seed rosters + `voiceEventCursor` + `self_soft_disconnect` atomically from `voice_roster_snapshot`.
  - Fence every delta with `(event_ts_us, rank)` (`joined=1`, `soft_disconnected=2`, `left=3`) AND local `voiceActionGeneration` in `voiceService.ts` so rapid join→immediate-leave removes self deterministically and late join/REST responses never ghost the user back into the list.
  - On `channel_access_revoked` / permission loss, prune unauthorized channel voice rosters immediately.
  - Clear `softDisconnectPrompt` on multi-device `joined`/`left` for `selfId`.
- `ChannelList.tsx`: remove `clearAllChannelVoiceMembers()` on server switch; gate REST participant fetch on `!hasVoiceRosterSnapshot`.
- `useConnectionRecovery.ts`: route sustained-outage reconnect (`recovery_a`/`preflight`) through `VoiceRejoinPrompt` (preserving captured `privacyIntent`) instead of silent auto-rejoin, while keeping `<15s` transient WS blips with intact media uninterrupted.
- `voiceService.ts`: manual `joinChannel` or `acceptIncomingCall` immediately dismisses `softDisconnectPrompt` (and calls `/dismiss` in background if targeting a different channel).

### 5.3 Unified 4-Surface Disconnect UI, Pre-Join `VoiceView`, & `VoiceRejoinPrompt`

1. **Shared Primitives (`VoiceDisconnectBadge.tsx` + `.css`)**:
   - `<VoiceDisconnectAvatar />` (`16|18|24|36|44|56`px): dashed `var(--text-warning-strong)` ring + `color-mix(in srgb, var(--bg-primary) ...)` scrim + `WifiOff` (opaque `var(--bg-secondary)` inner disc at `36px–56px`). Desaturate ONLY `<img>` / `.participant-tile__banner` / `<video>`, never cards, text, or initial-fallback circles (`#3514`).
   - `<VoiceDisconnectNameChip />`: non-occluding dashed warning chip (`12%` mix tint, `1px dashed var(--text-warning-strong)`, leading `WifiOff` + `var(--text-primary)` name + `sr-only` `" (disconnected)"`).
2. **4 Surfaces**:
   - **Channel Sidebar (`ChannelItem.tsx`, `ChannelList.tsx`)**: expanded voice sub-items, compact flyout, and `CollapsedVoiceAvatars` (`16px`). Suppresses speaking ring when disconnected.
   - **DM & Group DM (`ConversationList.tsx`, `DMChatArea.tsx`)**: inline `<ConversationCallParticipants />` sub-list under active 1:1 & Group DM rows (clicking opens `MemberProfileCard`), compact rail call/disconnect dot, and `<DMCallRosterBar />` below `.dm-chat-header` (fixing `.dm-chat-header-join-call-btn` to `var(--brand-fill)` / `var(--on-brand)`).
   - **In-Call Tiles (`ParticipantTile.tsx`)**: forces `hasVideo = false`, clears speaking glow, renders `<VoiceDisconnectAvatar />` + `<VoiceDisconnectNameChip />` (+ `"Disconnected"` caption on non-compact tiles).
   - **Pre-Join `VoiceView` (`JoinPrompt`)**: `76px` `<PreJoinParticipantCard />` mini-cards (`44px` avatar + truncated name chip), `MAX_VISIBLE = 8` (7 + inline `+N` expand), click → `MemberProfileCard`, live participant count with NO `aria-live="polite"`, `"Switch to Voice"` + `"You'll leave [ActiveChannel]"` when already in another VC.
3. **Non-Interfering Rejoin Prompt (`VoiceRejoinPrompt.tsx` + `.css`)**:
   - Mounted in `App.tsx` (authenticated, non-PiP). Top-center floating non-modal card (`top: 44px` in `document.body`, `top: 16px` inside `SettingsOverlayHost`'s `<dialog>` when Settings is open; never `showModal()`, never steals focus, never hijacks global `Escape`/`Enter`, uniform perimeter border).
   - `remainingServerGraceMs >= 3000`: countdown clamped to `min(10_000, remainingServerGraceMs)` with `"Rejoin"` (`--brand-fill`/`--on-brand`) and `"Leave"` (`--bg-tertiary`/`--text-primary`).
     - **`Rejoin`**: shifts navigation context to that Server+VC or DM/Group DM, closes Settings if `!isSettingsOverlayDismissBlocked`, joins voice (restoring `privacyIntent` on in-process drop, or fail-safe **muted** on cold restart with polite `"Rejoined [Name] muted."` announcement).
     - **`Leave` OR 10s timeout**: immediately calls `POST /api/v1/voice/soft-presence/dismiss` (ejecting soft-presence & revoking any held `move_granted` temp-SBAC), releases any held `#87` capture lease, and clears prompt.
     - **WCAG 2.2.1 Pause-on-Focus & `#87` Capture-Lease Pause**: pauses local 10s timer while focus is inside the prompt or capture-lease dialog is pending (strictly bounded by immutable server `disconnectExpiresAt`).
   - `0 < remainingServerGraceMs < 3000`: 4-second passive notice `"You were disconnected from [Name]."` with `"Close"` button only (no Join CTA).
   - GPU `scaleX` countdown bar with discrete 1s step fallback under `prefers-reduced-motion` / `[data-reduce-animations='true']`. All async callbacks fenced by `authGeneration`.

---

## 6. Protected Edits Inventory

Checked against `.claude/repo-config.json` `hooks.protected_patterns` in both target worktrees:

| Repo | Exact Checkout-Relative Path | Operation | Matching Pattern | Justification |
|---|---|---|---|---|
| `Self-Hosted` | `services/control-plane/internal/rbac/voice_visibility.go` | Create | `"/rbac/"` | Adds two read-only batched visibility helpers (`FilterVisibleChannelIDsForUser`, `FilterVisibleUsersForChannelsFresh`) reusing existing `PermViewVoiceChannels` RBAC/SBAC SQL predicates verbatim. Zero permission-bit, hierarchy, or cache-invalidation edits. |
| `Self-Hosted` | `services/control-plane/internal/rbac/voice_visibility_test.go` | Create | `"/rbac/"` | Unit/integration tests for the two batched visibility helpers. |
| `Self-Hosted` | `services/control-plane/migrations/000216_voice_soft_presence.up.sql` & `.down.sql` | Create | `migrations.dir` *(schema governance)* | Zero-downtime PG 16 nullable columns, CHECK constraints, and partial indexes. |
| `Desktop` | **None** | N/A | N/A | All Desktop edits live in `desktop/src/renderer/**` and `desktop/tests/**` (no `/crypto`, `/e2ee`, `/auth/`, `/rbac/`, `preload/`, or `main/` changes). |

---

## 7. Quality Gate Acceptance Criteria & Docs to Update

### 7.1 Mandatory Acceptance Criteria

| Gate Condition | Threshold | Verification |
|---|---|---|
| New blocker / critical issues | `≤ 0` | SonarCloud PR gate, `golangci-lint`, `eslint` |
| New high-confidence security hotspots | `≤ 0` | Semgrep SAST, `go test -race`, Vitest security/RBAC tests |
| New code coverage | `≥ 80%` | `go test -cover`, Vitest `--coverage`, SonarCloud new-code coverage |
| Wire & compatibility invariants | `0` wire violations on v2 & non-v2 clients; `86` schemas in both `packages/protocol` & `Desktop` `ws-events.ts` | Protocol + Desktop Zod tests, Go WS capability-gate tests |
| Store & UI/a11y invariants | `45` stores (0 new); `0` new CSS tokens; `var(--text-warning-strong)` ≥4.60:1 across all 34 themes; `#3514` preserved; visual captures in dark & light themes | Vitest component/a11y tests + Phase 4 visual verification |
| Migration & OpenAPI gates | `000216` up/down round-trip clean; `scripts/api/check-openapi-coverage.sh` passes | Control-plane migration test + OpenAPI coverage script |

### 7.2 Docs to Update (Ship in Same PRs)

- **`Self-Hosted`**:
  - `docs/api/openapi.yaml` — register `POST /api/v1/voice/soft-presence/dismiss`, update `GET .../voice/participants` schemas, document `/api/v1/ws?voice_roster_v2=1` and `voice_roster_snapshot`.
  - `packages/protocol/src/renderer/types/ws-events.ts` — update schema-count header (`85` → `86`).
  - `docs/architecture.md` — concise note covering immediate SFU teardown + 60s control-plane soft-presence grace and RBAC-filtered voice roster bootstrap.
- **`Desktop`**:
  - `desktop/src/renderer/types/ws-events.ts` — update schema-count header (`85` → `86`).
  - `docs/architecture.md` — concise note covering live WS voice roster bootstrap and soft-disconnect rejoin prompt (store count stays 45).
- Zero competitor brand names in any code, tests, commits, specs, or docs.
