# Realtime Voice Participant Tracking & Soft-Presence (`Self-Hosted`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver real-time, RBAC/SBAC-enforced voice rosters and server voice counts across Server VCs and DM/Group DM calls, plus a 60-second DB-authoritative soft-presence disconnect grace with temporary SBAC (`move_granted`) preservation and atomic cleanup on ejection.

**Architecture:** `services/media-plane` tunes Socket.IO heartbeats to 10s/10s, immediately tears down all mediasoup resources on every disconnect (preserving `#2624`), and classifies `voice.left` / Socket.IO `'user-left'` with `disconnectKind` (`explicit | forced | unclean`). `services/control-plane` persists soft-disconnect deadlines (`disconnected_at`, `disconnect_expires_at = +60s`, strictly immutable) on `voice_participants` and `dm_voice_participants`, serves capability-gated (`?voice_roster_v2=1`) `voice_roster_snapshot` + enriched deltas + off-Run RBAC-filtered `server_voice_counts`, and reaps expired soft-presence via a dedicated 2s partial-index reaper plus 5s `activepresence.Reconciler` safety net.

**Tech Stack:** Go 1.27 (`gin`, `gorilla/websocket`, `nats.go`, `go-redis/v9`, `lib/pq`), PostgreSQL 16 (`golang-migrate`), Node.js 24+ / TypeScript (`socket.io` 4.8.4, `mediasoup` 3.32.2, `nats`, `vitest`), `@concord-voice/protocol` (`zod` 4.6.7).

**Spec:** `docs/superpowers/specs/2026-12-10-realtime-voice-participant-tracking-design.md`

## Global Constraints

- **Zero new environment variables**: All bounds (`60s` grace, `2s` reaper, `100` batch limit, `250ms` count coalesce, `2` count worker slots, `10_000ms` Socket.IO pingInterval/pingTimeout) are compile-time constants (unexported vars for tests only).
- **Immediate SFU teardown (`#2624`)**: Media-plane MUST close all mediasoup transports/producers/consumers, satisfy `awaitNativeTermination`, and release `voice_enforcement_sessions` on EVERY disconnect regardless of `disconnectKind`.
- **Composite terminal lock order**: `rbac.LockServerVisibilityCapture` → `LockServerVoiceLifecycleTx` → temp-grant `FOR UPDATE` → channel/linked-chat `FOR UPDATE` + `RecordKeyRevocationAndPurgeUserTx` → `activepresence.InsertPlanTx` (`#3444/#3446`) → `server_voice_terminal_outbox`; zero Redis calls between `BEGIN` and `COMMIT`.
- **Client compatibility (`?voice_roster_v2=1`)**: Never send `voice_roster_snapshot` or `action: "soft_disconnected"` to non-v2 WS clients; omit or emit `null` (never `""`) for unset `avatar_url`/`display_name`.
- **AST log guard (`nats_rich_presence_log_guard_test.go`)**: Any log inside `(*NATSSubscriber)` methods in `nats.go` may use ONLY `failure_class`, `action`, `is_dm`, `context`, and `count` (zero UUIDs, names, or `err` values).
- **No competitor brand names** in code, comments, tests, commits, or docs.
- **Commits**: Bare Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`) with `Co-Authored-By: Antigravity <noreply@google.com>`; never `--no-verify`.

## Review Focus

1. **Duplicate / out-of-order `voice.left(unclean)` extending or clobbering a newer join**: A delayed unclean `voice.left` arriving after the user already rejoined (or delivered twice) must NOT overwrite `disconnected_at = NULL` or extend `disconnect_expires_at` past original `disconnected_at + 60s` (pinned in Task 4).
2. **RBAC/SBAC leak via `server_voice_counts` on private or temp-SBAC channels**: A server member denied `PermViewVoiceChannels` via role or channel override MUST receive count `0` (and zero snapshot entries) even while active or soft-disconnected users occupy that channel, and their count MUST update when overrides change (pinned in Task 3 & Task 6).
3. **DM last-active-peer drop leaving a stale soft-disconnected peer or trapping `VoiceCallLease`**: When Peer A is soft-disconnected and Peer B (the last active peer) leaves or crashes, `voice.room_empty` MUST delete BOTH Peer A and Peer B, write `call_event`, and release `VoiceCallLease` so re-ringing does not return `409` (pinned in Task 4).
4. **Moderator disconnect / `RevokeTempAccess` against a soft-disconnected user with no live SFU socket**: Calling `ServerDisconnect` or `RevokeTempAccess` while the target is soft-disconnected MUST delete the DB row directly in Postgres and rotate channel + linked-chat CSKs instead of waiting for a media-plane socket that no longer exists (pinned in Task 5).
5. **Cross-scope join while soft-disconnected (single-seat invariant)**: If a user is soft-disconnected in Server VC A (with a `move_granted` temp override) and joins Server VC B or DM Call C, control-plane MUST atomically finalize VC A (revoking `move_granted` + rotating CSK + emitting `left`) so the user never holds two seats or an orphaned temp grant (pinned in Task 4).

---

### Task 1: Database Migration `000215_voice_soft_presence`

**Files:**
- Create: `services/control-plane/migrations/000215_voice_soft_presence.up.sql`
- Create: `services/control-plane/migrations/000215_voice_soft_presence.down.sql`
- Test: `services/control-plane/internal/voice/soft_presence_migration_test.go`

**Interfaces:**
- Consumes: Existing `voice_participants` and `dm_voice_participants` tables at schema version `000214`.
- Produces: Nullable `disconnected_at TIMESTAMPTZ` and `disconnect_expires_at TIMESTAMPTZ` columns, pair/order CHECK constraints, and partial reaper & self-lookup indexes on both `voice_participants` and `dm_voice_participants`.

- [ ] **Step 1: Write the failing migration invariant test**

Create `services/control-plane/internal/voice/soft_presence_migration_test.go`:
```go
package voice_test

import (
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/require"
)

func TestVoiceSoftPresenceColumnsAndConstraints(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "softmig", "softmig@example.com")
	srv := ts.CreateTestServer(t, user, "SoftMigServer")
	ch := ts.CreateVoiceChannel(t, user, srv.ID, "SoftMigVC")

	// Default connected row has NULL pair.
	_, err := ts.DB.Exec(
		`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2)`,
		ch.ID, user.ID,
	)
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Microsecond)
	// Half-populated pair MUST violate CHECK constraint.
	_, err = ts.DB.Exec(
		`UPDATE voice_participants SET disconnected_at = $1 WHERE channel_id = $2 AND user_id = $3`,
		now, ch.ID, user.ID,
	)
	require.Error(t, err)

	// Inverted order MUST violate CHECK constraint.
	_, err = ts.DB.Exec(
		`UPDATE voice_participants SET disconnected_at = $1, disconnect_expires_at = $2 WHERE channel_id = $3 AND user_id = $4`,
		now, now.Add(-time.Second), ch.ID, user.ID,
	)
	require.Error(t, err)

	// Valid 60s pair succeeds.
	_, err = ts.DB.Exec(
		`UPDATE voice_participants SET disconnected_at = $1, disconnect_expires_at = $2 WHERE channel_id = $3 AND user_id = $4`,
		now, now.Add(60*time.Second), ch.ID, user.ID,
	)
	require.NoError(t, err)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd services/control-plane && go test -v -run TestVoiceSoftPresenceColumnsAndConstraints ./internal/voice/...`
Expected: FAIL because `disconnected_at` column does not exist yet.

- [ ] **Step 3: Create `000215_voice_soft_presence.up.sql` and `.down.sql`**

`services/control-plane/migrations/000215_voice_soft_presence.up.sql`:
```sql
ALTER TABLE voice_participants
    ADD COLUMN disconnected_at TIMESTAMPTZ NULL,
    ADD COLUMN disconnect_expires_at TIMESTAMPTZ NULL,
    ADD CONSTRAINT voice_participants_soft_disconnect_pair
        CHECK ((disconnected_at IS NULL) = (disconnect_expires_at IS NULL)),
    ADD CONSTRAINT voice_participants_soft_disconnect_order
        CHECK (disconnected_at IS NULL OR disconnect_expires_at >= disconnected_at);

CREATE INDEX idx_voice_participants_disconnect_expires
    ON voice_participants (disconnect_expires_at)
    WHERE disconnect_expires_at IS NOT NULL;

CREATE INDEX idx_voice_participants_user_soft_disconnect
    ON voice_participants (user_id)
    WHERE disconnected_at IS NOT NULL;

ALTER TABLE dm_voice_participants
    ADD COLUMN disconnected_at TIMESTAMPTZ NULL,
    ADD COLUMN disconnect_expires_at TIMESTAMPTZ NULL,
    ADD CONSTRAINT dm_voice_participants_soft_disconnect_pair
        CHECK ((disconnected_at IS NULL) = (disconnect_expires_at IS NULL)),
    ADD CONSTRAINT dm_voice_participants_soft_disconnect_order
        CHECK (disconnected_at IS NULL OR disconnect_expires_at >= disconnected_at);

CREATE INDEX idx_dm_voice_participants_disconnect_expires
    ON dm_voice_participants (disconnect_expires_at)
    WHERE disconnect_expires_at IS NOT NULL;

CREATE INDEX idx_dm_voice_participants_user_soft_disconnect
    ON dm_voice_participants (user_id)
    WHERE disconnected_at IS NOT NULL;
```

`services/control-plane/migrations/000215_voice_soft_presence.down.sql`:
```sql
DROP INDEX IF EXISTS idx_dm_voice_participants_user_soft_disconnect;
DROP INDEX IF EXISTS idx_dm_voice_participants_disconnect_expires;
ALTER TABLE dm_voice_participants
    DROP CONSTRAINT IF EXISTS dm_voice_participants_soft_disconnect_order,
    DROP CONSTRAINT IF EXISTS dm_voice_participants_soft_disconnect_pair,
    DROP COLUMN IF EXISTS disconnect_expires_at,
    DROP COLUMN IF EXISTS disconnected_at;

DROP INDEX IF EXISTS idx_voice_participants_user_soft_disconnect;
DROP INDEX IF EXISTS idx_voice_participants_disconnect_expires;
ALTER TABLE voice_participants
    DROP CONSTRAINT IF EXISTS voice_participants_soft_disconnect_order,
    DROP CONSTRAINT IF EXISTS voice_participants_soft_disconnect_pair,
    DROP COLUMN IF EXISTS disconnect_expires_at,
    DROP COLUMN IF EXISTS disconnected_at;
```

- [ ] **Step 4: Run migration test to verify it passes**

Run: `cd services/control-plane && go test -v -run TestVoiceSoftPresenceColumnsAndConstraints ./internal/voice/...`
Expected: PASS (also verify down/up idempotency if a local migration test exists).

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/migrations/000215_voice_soft_presence.up.sql services/control-plane/migrations/000215_voice_soft_presence.down.sql services/control-plane/internal/voice/soft_presence_migration_test.go
git commit -m "feat: add soft-presence disconnect columns to voice participant tables" -m "Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 2: Media-Plane Disconnect Classification & Heartbeat Tuning

**Files:**
- Modify: `services/media-plane/src/middleware/auth.ts:59-75`
- Modify: `services/media-plane/src/lib/roomManager.ts:1199-1205,2851-3066`
- Modify: `services/media-plane/src/lib/forceDisconnect.ts:238-333,845-975,1088-1165`
- Modify: `services/media-plane/src/lib/nats.ts:953-960`
- Modify: `services/media-plane/src/index.ts:1155-1183,2205-2307`
- Create: `services/media-plane/src/lib/disconnectClassification.ts`
- Test: `services/media-plane/tests/disconnectClassification.test.ts`
- Modify: `services/media-plane/tests/nats.test.ts`

**Interfaces:**
- Consumes: Socket.IO 4.8.4 `disconnect` reason strings and existing `RoomManager` / `forceDisconnect` / `NATSPublisher` lifecycles.
- Produces:
  - `export type VoiceDisconnectKind = 'explicit' | 'forced' | 'unclean';`
  - `export function classifySocketDisconnectReason(reason: string, forcedDisconnect: boolean): VoiceDisconnectKind`
  - `RoomEvent` `'user-left'` adds `disconnectKind: VoiceDisconnectKind`
  - Socket.IO `'user-left'` payload adds `disconnectKind`
  - NATS `'voice.left'` payload adds `disconnectKind`
  - `AuthenticatedSocketData.forcedDisconnect?: boolean`
  - Socket.IO server options `pingInterval: 10_000`, `pingTimeout: 10_000`

- [ ] **Step 1: Write failing tests for disconnect classification & NATS/Socket.IO propagation**

Create `services/media-plane/tests/disconnectClassification.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { classifySocketDisconnectReason } from '../src/lib/disconnectClassification.js';

describe('classifySocketDisconnectReason', () => {
  it('classifies forcedDisconnect flag or server namespace disconnect as forced', () => {
    expect(classifySocketDisconnectReason('transport close', true)).toBe('forced');
    expect(classifySocketDisconnectReason('server shutting down', true)).toBe('forced');
    expect(classifySocketDisconnectReason('server namespace disconnect', false)).toBe('forced');
  });

  it('classifies client namespace disconnect and unknown reasons fail-closed as explicit', () => {
    expect(classifySocketDisconnectReason('client namespace disconnect', false)).toBe('explicit');
    expect(classifySocketDisconnectReason('unexpected reason', false)).toBe('explicit');
    expect(classifySocketDisconnectReason('', false)).toBe('explicit');
  });

  it('classifies involuntary transport/ping/shutdown drops as unclean when not forced', () => {
    expect(classifySocketDisconnectReason('ping timeout', false)).toBe('unclean');
    expect(classifySocketDisconnectReason('transport close', false)).toBe('unclean');
    expect(classifySocketDisconnectReason('transport error', false)).toBe('unclean');
    expect(classifySocketDisconnectReason('server shutting down', false)).toBe('unclean');
  });
});
```
Also add a test case to `services/media-plane/tests/nats.test.ts` verifying `createRoomEventHandler()` publishes `disconnectKind: 'unclean'` on `'voice.left'` when receiving `{ type: 'user-left', ..., disconnectKind: 'unclean' }`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm --prefix services/media-plane test -- tests/disconnectClassification.test.ts tests/nats.test.ts`
Expected: FAIL (`disconnectClassification.js` not found, `disconnectKind` missing on NATS publish).

- [ ] **Step 3: Implement `disconnectClassification.ts` and thread `disconnectKind` across `auth.ts`, `roomManager.ts`, `forceDisconnect.ts`, `nats.ts`, `index.ts`**

Create `services/media-plane/src/lib/disconnectClassification.ts`:
```ts
export type VoiceDisconnectKind = 'explicit' | 'forced' | 'unclean';

const UNCLEAN_REASONS = new Set([
  'ping timeout',
  'transport close',
  'transport error',
  'server shutting down',
]);

export function classifySocketDisconnectReason(
  reason: string,
  forcedDisconnect: boolean
): VoiceDisconnectKind {
  if (forcedDisconnect || reason === 'server namespace disconnect') {
    return 'forced';
  }
  if (UNCLEAN_REASONS.has(reason)) {
    return 'unclean';
  }
  return 'explicit';
}
```
Update:
1. `services/media-plane/src/middleware/auth.ts`: add `forcedDisconnect?: boolean;` to `AuthenticatedSocketData`.
2. `services/media-plane/src/lib/roomManager.ts`:
   - Add `disconnectKind: VoiceDisconnectKind` to `RoomEvent` `'user-left'`.
   - Accept optional `disconnectKind: VoiceDisconnectKind = 'explicit'` on `leaveRoom`, `leaveRoomIfSocketOwned`, `removeParticipantIfSocketOwned`, and `removeParticipantSession`, forwarding it into `this.emitEvent({ type: 'user-left', ..., disconnectKind })`.
   - Preserve immediate mediasoup transport/producer/consumer teardown and `#2624` `awaitNativeTermination` unconditionally.
3. `services/media-plane/src/lib/forceDisconnect.ts`:
   - In `removeExactVoiceEnforcementSession`, `handleForceDisconnect`, and `handleCredentialEpochEviction`: mark `(socket.data as AuthenticatedSocketData).forcedDisconnect = true` before calling `leaveRoomIfSocketOwned(..., 'forced')` and `socket.disconnect(true)`.
4. `services/media-plane/src/lib/nats.ts`:
   - Include `disconnectKind: event.disconnectKind` in the `voice.left` publish object (`L953-959`).
5. `services/media-plane/src/index.ts`:
   - Add `pingInterval: 10_000, pingTimeout: 10_000` to `new SocketIOServer(httpServer, { ... })` (`L1155-1183`).
   - Update `user-left` Socket.IO room broadcast to emit `{ userId: event.userId, e2eeEpoch: event.e2eeEpoch, disconnectKind: event.disconnectKind }`.
   - Update `handleLeaveRoom(socket, disconnectKind: VoiceDisconnectKind)`: pass `'explicit'` from `leave-room` (`L2206`), pass `classifySocketDisconnectReason(reason, Boolean(socketData.forcedDisconnect))` from `socket.on('disconnect', reason)` (`L2216`), and forward `disconnectKind` into `leaveRoomIfSocketOwned` (and `voiceAuthConnections.releaseRoom` teardown path so `#2624` release still completes synchronously before socket cleanup).

- [ ] **Step 4: Run media-plane tests, typecheck, and lint**

Run: `npm --prefix services/media-plane test && npm --prefix services/media-plane run typecheck && npm --prefix services/media-plane run lint`
Expected: PASS across all unit tests (including `#2624` enforcement tests), 0 type errors, 0 lint errors.

- [ ] **Step 5: Commit**

```bash
git add services/media-plane/src/ services/media-plane/tests/
git commit -m "feat: classify media-plane disconnects and tune socket heartbeats" -m "Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 3: Batched RBAC/SBAC Voice Visibility Helpers *(Protected Edit: `internal/rbac/`)*

**Protected Edits in This Task** (authorized by user spec approval, matching `"/rbac/"` in `.claude/repo-config.json`):
- Create `services/control-plane/internal/rbac/voice_visibility.go` (checkout-relative, inside `Self-Hosted`)
- Create `services/control-plane/internal/rbac/voice_visibility_test.go` (checkout-relative, inside `Self-Hosted`)

**Files:**
- Create: `services/control-plane/internal/rbac/voice_visibility.go`
- Test: `services/control-plane/internal/rbac/voice_visibility_test.go`
- Modify: `services/control-plane/internal/websocket/hub.go:2185-2195`
- Modify: `services/control-plane/internal/api/router.go:135-178`

**Interfaces:**
- Consumes: `rbac.Resolver`, `PermViewVoiceChannels`, `PermViewTextChannels`, existing SBAC SQL semantics from `resolver.go:1421-1512` and `channel_viewers.go:48-175`.
- Produces:
  - `func (r *Resolver) FilterVisibleChannelIDsForUser(ctx context.Context, userID string, channelIDs []string) ([]string, error)`
  - `func (r *Resolver) FilterVisibleUsersForChannelsFresh(ctx context.Context, serverID string, channelIDs []string, candidateUserIDs []string) (map[string][]string, error)`
  - `websocket.VoiceVisibilityChecker` interface implemented by `permissionCheckerAdapter` in `router.go`.

- [ ] **Step 1: Write failing RBAC/SBAC visibility tests (Review Focus #2)**

Create `services/control-plane/internal/rbac/voice_visibility_test.go` testing:
1. `FilterVisibleChannelIDsForUser`: returns public voice channel + temp `move_granted` voice channel, **excludes** role-denied and user-override-denied private voice channels, returns empty slice cleanly on empty input.
2. `FilterVisibleUsersForChannelsFresh`: for a server with 1 public VC + 1 private SBAC VC, returns `[owner, member]` for the public VC and ONLY `[owner]` (or `[owner, grantedMember]`) for the private VC — immediately reflecting an override change without stale cache bleed.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd services/control-plane && go test -v -run TestFilterVisible.*Voice ./internal/rbac/...`
Expected: FAIL (`FilterVisibleChannelIDsForUser` and `FilterVisibleUsersForChannelsFresh` undefined).

- [ ] **Step 3: Implement `voice_visibility.go` and wire `permissionCheckerAdapter`**

Create `services/control-plane/internal/rbac/voice_visibility.go`:
- `FilterVisibleChannelIDsForUser(ctx, userID, channelIDs)`: deduplicates `channelIDs` (early return `nil, nil` if empty), executes the exact `allVisibleChannelIDs` CTE query from `resolver.go:1421-1512` scoped by `AND c.id = ANY($2::uuid[])`, and returns the visible channel IDs.
- `FilterVisibleUsersForChannelsFresh(ctx, serverID, channelIDs, candidateUserIDs)`: deduplicates inputs (early return empty map if either slice is empty), executes a single fresh SQL query generalizing `filterVisibleUserIDsForChannel` (`channel_viewers.go:48-175`) across `c.id = ANY($2::uuid[])` and `sm.user_id = ANY($3::uuid[])`, checking owner, administrator, role hierarchy, category+channel overrides (including `is_temporary = true` `move_granted` user overrides), and MFA enforcement mask against `PermViewVoiceChannels` (`1 << 9`), returning `map[channelID][]visibleUserID`.
- Add `VoiceVisibilityChecker` interface in `services/control-plane/internal/websocket/hub.go` and implement both methods on `permissionCheckerAdapter` in `services/control-plane/internal/api/router.go`.

- [ ] **Step 4: Run RBAC & API tests**

Run: `cd services/control-plane && go test -race -v -run TestFilterVisible ./internal/rbac/...`
Expected: PASS with `-race`.

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/internal/rbac/voice_visibility.go services/control-plane/internal/rbac/voice_visibility_test.go services/control-plane/internal/websocket/hub.go services/control-plane/internal/api/router.go
git commit -m "feat: add batched RBAC voice channel visibility helpers" -m "Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 4: Control-Plane Soft-Presence Lifecycle, Temp-SBAC Hold, & Enriched Deltas

**Files:**
- Modify: `services/control-plane/internal/voice/nats.go` (`voiceLeftEvent`, `handleServerVoiceJoined`, `handleServerVoiceLeft`, `handlePrivateVoiceJoined`, `handlePrivateVoiceLeft`, `handleResolvedRoomEmpty`, `handleDMRoomEmpty`, `reconcileServerHeartbeatParticipants`, `deleteGroupedPrivateVoiceTargetParticipants`, `staleServerVoiceDiscoverySQL`, broadcast helpers)
- Modify: `services/control-plane/internal/voice/temp_grants.go` (`verifyTemporaryGrantSource`, `orphanTemporaryGrantEligibleTx`)
- Modify: `services/control-plane/internal/websocket/messages.go` (`RequireVoiceRosterV2 bool` on `ServerBroadcastMessage`, `DMBroadcastMessage`, `UserBroadcastMessage`)
- Modify: `services/control-plane/internal/websocket/hub.go` (honor `RequireVoiceRosterV2` during fan-out)
- Test: `services/control-plane/internal/voice/soft_presence_lifecycle_test.go`

**Interfaces:**
- Consumes: `000215` columns (`disconnected_at`, `disconnect_expires_at`), `voice.left.disconnectKind`, `withServerVoiceTerminalTransaction`, `activepresence.InsertPlanTx`.
- Produces:
  - `softPresenceGraceTTL = 60 * time.Second`
  - Enriched `voice_state_update` & `dm_voice_state_update` payloads carrying `avatar_url` (omitted when empty), `is_muted`, `is_deafened`, `is_video_on`, `is_screen_sharing`, `server_muted`, `server_deafened`, `joined_at`, `connection_state`, `disconnected_at`, `disconnect_expires_at`, `reclaimed`, `event_ts_us`.
  - `RequireVoiceRosterV2` flag gating `action: "soft_disconnected"` exclusively to `?voice_roster_v2=1` clients.
  - `ReconcileExpiredSoftDisconnectedServerVoice(ctx context.Context, limit int) (int, error)` & `ReconcileExpiredSoftDisconnectedDMVoice(ctx context.Context, limit int) (int, error)` (wired in Task 5).

- [ ] **Step 1: Write failing integration tests covering Review Focus #1, #3, #5 + temp-SBAC hold**

Create `services/control-plane/internal/voice/soft_presence_lifecycle_test.go` with Postgres+Redis tests:
1. `TestServerVoiceUncleanDisconnectEntersSoftPresenceAndHoldsMoveGrant`:
   - Move user into restricted VC (`move_granted` override), age `granted_at` to `NOW() - 2 minutes` (past original 60s move grace), deliver `voice.left` with `disconnectKind: "unclean"`.
   - Assert `voice_participants.disconnected_at IS NOT NULL`, `disconnect_expires_at = disconnected_at + 60s`, `orphanTemporaryGrantEligibleTx` returns `false`, `ServerMove` returns `400`, `AuthorizeJoin` succeeds, v2 WS receives `action: "soft_disconnected"` with `event_ts_us`, legacy WS does NOT receive `soft_disconnected`.
   - Duplicate `voice.left(unclean)` does NOT extend `disconnect_expires_at` (Review Focus #1).
   - Stale `voice.left(unclean)` with older `Timestamp` after reclaim `voice.joined` is fenced and ignored (Review Focus #1).
   - Heartbeat (`voice.heartbeat`) and server `voice.room_empty` preserve the unexpired soft-disconnected row.
2. `TestServerVoiceReclaimEmitsReclaimedTrueAndClearsSoftDisconnect`:
   - Rejoining same channel clears `disconnected_at`/`disconnect_expires_at` and broadcasts `action: "joined"` with `reclaimed: true`, `connection_state: "connected"`, `avatar_url`, and bumped `event_ts_us`.
3. `TestCrossScopeJoinAutoDismissesPriorSoftDisconnectAndRevokesTempSBAC` (Review Focus #5):
   - User soft-disconnected in restricted Server VC A (with `move_granted`) joins Server VC B (or DM Call C) → VC A's row and `move_granted` override are deleted, CSK rotated (`key_revocations` row inserted), and `left` broadcast for VC A.
4. `TestDMVoiceSoftPresenceActivePeerVsLastPeerTermination` (Review Focus #3):
   - 2-peer DM call: Peer A drops `unclean` → `dm_voice_participants` marks Peer A soft-disconnected, v2 DM peers receive `dm_voice_state_update(action: "soft_disconnected")`, heartbeat preserves Peer A.
   - Peer B (last active peer) then leaves → `voice.room_empty` deletes BOTH Peer A and Peer B, persists `call_event`, releases `VoiceCallLease`, and subsequent `POST /dm/conversations/:id/voice/ring` succeeds (no `409`).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd services/control-plane && go test -v -run "TestServerVoiceUnclean|TestServerVoiceReclaim|TestCrossScopeJoin|TestDMVoiceSoftPresence" ./internal/voice/...`
Expected: FAIL (unclean disconnect deletes row immediately instead of setting soft-disconnect).

- [ ] **Step 3: Implement soft-presence transitions, enriched payloads, and guards**

1. `services/control-plane/internal/websocket/messages.go` & `hub.go`:
   - Add `RequireVoiceRosterV2 bool` to `ServerBroadcastMessage`, `DMBroadcastMessage`, and `UserBroadcastMessage`; skip delivery to clients with `!client.voiceRosterV2Capable` when `true`.
2. `services/control-plane/internal/voice/nats.go`:
   - Add `DisconnectKind string \`json:"disconnectKind,omitempty"\`` to `voiceLeftEvent`. Normalize empty/unknown to `"explicit"`.
   - In `handleServerVoiceLeft`: if `DisconnectKind == "unclean"`, acquire `LockServerVoiceLifecycleTx(userID)`, execute:
     ```sql
     UPDATE voice_participants
        SET disconnected_at = clock_timestamp(),
            disconnect_expires_at = clock_timestamp() + ($4::bigint * INTERVAL '1 second'),
            lifecycle_event_at = GREATEST($3, lifecycle_event_at + INTERVAL '1 microsecond'),
            lifecycle_observed_at = GREATEST(lifecycle_observed_at, clock_timestamp())
      WHERE channel_id = $1
        AND user_id = $2
        AND disconnected_at IS NULL
        AND lifecycle_event_at <= $3
     RETURNING disconnected_at, disconnect_expires_at, lifecycle_event_at
     ```
     Clear `server_voice` Rich Presence immediately (`#2444`), commit, then broadcast enriched `voice_state_update` (`action: "soft_disconnected"`, `RequireVoiceRosterV2: true`) and schedule `BroadcastServerVoiceCounts`.
   - In `handlePrivateVoiceLeft`: if `DisconnectKind == "unclean"` AND another active peer (`disconnected_at IS NULL`) exists in `dm_voice_participants` for `conversationID`, update row to soft-disconnected (`+60s`), insert `activepresence.Plan` (`CategoryPrivateCall`), commit, and broadcast `dm_voice_state_update` (`action: "soft_disconnected"`, `RequireVoiceRosterV2: true`). Otherwise run existing hard-delete.
   - In `handleServerVoiceJoined` & `handlePrivateVoiceJoined`: detect if caller had an unexpired soft-disconnected row in the same scope (`reclaimed = true`), clear `disconnected_at = NULL, disconnect_expires_at = NULL`, bump `lifecycle_event_at`, load renderable user/member metadata (`avatar_url` omitted if empty, mute/deafen/video/screen flags), and broadcast enriched `action: "joined"` (`reclaimed`, `connection_state: "connected"`, `event_ts_us`). Also check for any unexpired soft-disconnected row in a *different* scope (server VC or DM) and atomically finalize it via its terminal transaction (outside cross-domain lock nesting) so single-seat + temp-SBAC revocation holds (Review Focus #5).
   - Guard `reconcileServerHeartbeatParticipants`, `deleteGroupedPrivateVoiceTargetParticipants`, and server `handleResolvedRoomEmpty` with `AND (disconnected_at IS NULL OR disconnect_expires_at <= clock_timestamp())` (and suppress server `room_empty` broadcast while unexpired soft-disconnected rows remain).
   - Update `staleServerVoiceDiscoverySQL` (`L4114`) to add `AND participant.disconnected_at IS NULL`.
   - Keep `handleDMRoomEmpty` clearing **all** `dm_voice_participants` rows (including soft-disconnected) when active occupancy hits 0 (Review Focus #3).
   - Obey `nats_rich_presence_log_guard_test.go` strictly for every log statement in `nats.go`.
3. `services/control-plane/internal/voice/temp_grants.go`:
   - Update `verifyTemporaryGrantSource` (`L238`) to require `AND vp.disconnected_at IS NULL`.
   - Update `orphanTemporaryGrantEligibleTx` (`L492`) so `NOT EXISTS (SELECT 1 FROM voice_participants WHERE channel_id = $1 AND user_id = $2 AND (disconnected_at IS NULL OR disconnect_expires_at > clock_timestamp()))` holds `move_granted` across the entire 60s soft-disconnect window regardless of `granted_at` age.

- [ ] **Step 4: Run voice tests including AST log guard**

Run: `cd services/control-plane && go test -race -v -run "TestServerVoiceUnclean|TestServerVoiceReclaim|TestCrossScopeJoin|TestDMVoiceSoftPresence|TestNATSSubscriberRichPresenceLogGuard" ./internal/voice/...`
Expected: PASS with `-race` and 0 AST log-guard violations.

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/internal/voice/ services/control-plane/internal/websocket/messages.go services/control-plane/internal/websocket/hub.go
git commit -m "feat: implement control-plane soft-presence transitions and temp-SBAC hold" -m "Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 5: 2s Soft-Presence Reaper, `/soft-presence/dismiss`, REST Participant Fields, & Mod Ejection

**Files:**
- Modify: `services/control-plane/internal/voice/nats.go` (add `ReconcileExpiredSoftDisconnectedServerVoice`, `ReconcileExpiredSoftDisconnectedDMVoice`, `StartSoftPresenceReaper`)
- Modify: `services/control-plane/internal/voice/handlers.go` (add `DismissSoftPresence`, update `GetParticipants`, `ServerDisconnect`, `RevokeTempAccess`)
- Modify: `services/control-plane/internal/dm/handlers.go` (update `GetVoiceParticipants` with `connection_state`, `disconnected_at`, `disconnect_expires_at`, `event_ts_us`, filtering expired soft-disconnects)
- Modify: `services/control-plane/internal/api/router.go` (register `POST /api/v1/voice/soft-presence/dismiss`, wire soft-presence cleanup into `activePlanReconciler`)
- Modify: `services/control-plane/cmd/server/main.go` (start & cleanly stop the 2s `StartSoftPresenceReaper` worker under `cleanupCtx` + `waitBackgroundWorkers`)
- Test: `services/control-plane/internal/voice/soft_presence_dismiss_reaper_test.go`

**Interfaces:**
- Consumes: Task 4 soft-presence rows, `withServerVoiceTerminalTransaction`, `activepresence.Reconciler`, `expireStaleDMVoiceParticipantTx` lock order (`users FOR KEY SHARE`).
- Produces:
  - `POST /api/v1/voice/soft-presence/dismiss` (30/min per user, `AuthRequired`, `credepoch` fenced)
  - `ReconcileExpiredSoftDisconnectedServerVoice(ctx, limit)` & `ReconcileExpiredSoftDisconnectedDMVoice(ctx, limit)` (invoked every 2s AND inside `activepresence.Reconciler`)
  - Soft-disconnected direct Postgres terminal cleanup on `ServerDisconnect` and `RevokeTempAccess` (Review Focus #4)
  - Additive `connection_state`, `disconnected_at`, `disconnect_expires_at`, `event_ts_us` on `GET /api/v1/channels/:id/voice/participants` and `GET /api/v1/dm/conversations/:id/voice/participants`.

- [ ] **Step 1: Write failing tests for reaper, `/dismiss`, REST fields, and mod disconnect on soft-disconnected user (Review Focus #4)**

Create `services/control-plane/internal/voice/soft_presence_dismiss_reaper_test.go`:
1. `TestDismissSoftPresenceServerVCRevokesTempSBACAndIsIdempotent`:
   - Soft-disconnect user in restricted VC with `move_granted`.
   - `POST /api/v1/voice/soft-presence/dismiss` → `200 { dismissed: true, scope: "server_channel", channel_id: ... }`, DB row deleted, `move_granted` deleted, `key_revocations` entry created, `left` WS event broadcast.
   - Repeat call → `200 { dismissed: false }`.
   - Active (`disconnected_at IS NULL`) user calling `/dismiss` → `200 { dismissed: false }`, active row untouched.
   - Invalid UUID or dual IDs → `400 Bad Request`.
2. `TestSoftPresenceReaperExpiresServerAndDMParticipants`:
   - Backdate `disconnect_expires_at = NOW() - 1s` on both a `voice_participants` row (with `move_granted`) and a `dm_voice_participants` row.
   - Run `ReconcileExpiredSoftDisconnectedServerVoice` and `ReconcileExpiredSoftDisconnectedDMVoice`.
   - Assert both rows deleted, `move_granted` revoked + CSK rotated, `presence_active_pending_plans` inserted, `left` broadcast.
3. `TestServerDisconnectAndRevokeTempAccessOnSoftDisconnectedUser` (Review Focus #4):
   - Soft-disconnect user in VC with `move_granted` (no live SFU socket).
   - Admin calls `POST /api/v1/servers/:id/voice/:userId/disconnect` → deletes row directly in PG, revokes `move_granted`, rotates CSK, broadcasts `left`.
   - Repeat scenario with `DELETE /api/v1/servers/:id/voice/:userId/temp-access` → same direct PG terminal cleanup.
4. `TestGetVoiceParticipantsIncludesSoftDisconnectedMetadataAndExcludesExpired`:
   - Assert `GET /api/v1/channels/:id/voice/participants` and `GET /api/v1/dm/conversations/:id/voice/participants` return `connection_state: "soft_disconnected"`, `disconnected_at`, `disconnect_expires_at`, `event_ts_us` for unexpired rows and exclude expired rows.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd services/control-plane && go test -v -run "TestDismissSoftPresence|TestSoftPresenceReaper|TestServerDisconnectAndRevokeTempAccessOnSoftDisconnected|TestGetVoiceParticipantsIncludesSoftDisconnected" ./internal/voice/...`
Expected: FAIL (`404` on `/dismiss`, functions undefined).

- [ ] **Step 3: Implement reaper, `/dismiss`, REST updates, and mod cleanup**

1. `services/control-plane/internal/voice/nats.go`:
   - Implement `ReconcileExpiredSoftDisconnectedServerVoice(ctx, limit)`: queries `SELECT vp.channel_id, vp.user_id, c.server_id FROM voice_participants vp JOIN channels c ON c.id = vp.channel_id WHERE vp.disconnect_expires_at <= clock_timestamp() ORDER BY vp.disconnect_expires_at LIMIT $1` (hits partial index), processes each via `withServerVoiceTerminalTransaction` (`DELETE ... WHERE channel_id = $1 AND user_id = $2 AND disconnect_expires_at <= clock_timestamp()`) + `activepresence.InsertPlanTx(CategoryServerVoice, ResolutionConservative)` + outbox + post-commit `left` + `BroadcastServerVoiceCounts`.
   - Implement `ReconcileExpiredSoftDisconnectedDMVoice(ctx, limit)`: queries expired `dm_voice_participants` via partial index, locks `users FOR KEY SHARE` (sorted), deletes `WHERE conversation_id = $1 AND user_id = $2 AND disconnect_expires_at <= clock_timestamp()`, inserts `activepresence.InsertPlanTx(CategoryPrivateCall, ResolutionConservative)`, commits, broadcasts `dm_voice_state_update(action: "left")`.
   - Invoke both inside `ReconcileStaleServerVoiceParticipants` (keeping 5s `activepresence.Reconciler` safety net wired) AND add `StartSoftPresenceReaper(ctx context.Context, wg *sync.WaitGroup)` ticking every `softPresenceReaperInterval = 2 * time.Second`.
2. `services/control-plane/internal/voice/handlers.go`:
   - Implement `DismissSoftPresence(c *gin.Context)`: parses optional `{ scope, channel_id, conversation_id }`, validates scope/UUID parity (`400` on invalid/conflicting), enforces credential epoch, runs `withServerVoiceTerminalTransaction` (for `voice_participants WHERE user_id = $1 AND disconnected_at IS NOT NULL`) or DM terminal tx (`users FOR KEY SHARE` → `DELETE FROM dm_voice_participants WHERE user_id = $1 AND disconnected_at IS NOT NULL`), returns `200 OK { dismissed, scope?, channel_id?, conversation_id? }`.
   - Update `GetParticipants`: filter `AND (vp.disconnected_at IS NULL OR vp.disconnect_expires_at > clock_timestamp())` and return `connection_state`, `disconnected_at`, `disconnect_expires_at`, `event_ts_us`.
   - Update `ServerDisconnect` & `RevokeTempAccess`: when the target has a soft-disconnected row (`disconnected_at IS NOT NULL`), invoke the terminal PG cleanup directly (revoking `move_granted`, rotating CSK, emitting `left` + `BroadcastServerVoiceCounts`).
3. `services/control-plane/internal/dm/handlers.go`:
   - Update `GetVoiceParticipants`: filter unexpired rows and return `connection_state`, `disconnected_at`, `disconnect_expires_at`, `event_ts_us`.
4. `services/control-plane/internal/api/router.go` & `cmd/server/main.go`:
   - Register `POST /api/v1/voice/soft-presence/dismiss` with `AuthRequired`, `RateLimitByUser(redis, 30, 1*time.Minute)`.
   - Start `voiceSub.StartSoftPresenceReaper(cleanupCtx, &bgWG)` in `main.go` so shutdown drains cleanly via `waitBackgroundWorkers`.

- [ ] **Step 4: Run tests to verify pass**

Run: `cd services/control-plane && go test -race -v -run "TestDismissSoftPresence|TestSoftPresenceReaper|TestServerDisconnectAndRevokeTempAccessOnSoftDisconnected|TestGetVoiceParticipantsIncludesSoftDisconnected" ./internal/voice/... ./internal/dm/...`
Expected: PASS with `-race`.

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/internal/voice/ services/control-plane/internal/dm/ services/control-plane/internal/api/router.go services/control-plane/cmd/server/main.go
git commit -m "feat: add 2s soft-presence reaper, dismiss endpoint, and soft-disconnect mod cleanup" -m "Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 6: WS `?voice_roster_v2=1`, `voice_roster_snapshot`, & Off-Run RBAC-Filtered `server_voice_counts`

**Files:**
- Modify: `services/control-plane/internal/websocket/handler.go:146,188,337-343`
- Modify: `services/control-plane/internal/websocket/client.go:188` (add `voiceRosterV2Capable bool`, per-client `voiceBootstrapMu` / `voiceBootstrapActive` / `voiceBootstrapQueue`)
- Modify: `services/control-plane/internal/websocket/activity_bootstrap.go:413`
- Modify: `services/control-plane/internal/websocket/hub.go:1495,1835-1895,8135-8251`
- Test: `services/control-plane/internal/websocket/voice_roster_snapshot_test.go`

**Interfaces:**
- Consumes: `VoiceVisibilityChecker` (`FilterVisibleChannelIDsForUser`, `FilterVisibleUsersForChannelsFresh` from Task 3), `000215` columns, `clientBootstrapSlots = 8`.
- Produces:
  - `?voice_roster_v2=1` query flag → `client.voiceRosterV2Capable`
  - `voice_roster_snapshot` bootstrap frame with `snapshot_ts_us`, `server_channels`, `dm_calls`, `self_soft_disconnect` (E-2 privacy rules: verified membership + `PermViewVoiceChannels` for server VC; nullable `dm_conversations.name` for group DM; active unblocked non-erased peer name for 1:1 DM else `null`)
  - Off-Run `broadcastServerVoiceCounts` worker (`voiceCountCoalesceDelay = 250 * time.Millisecond`, `voiceCountSlots = make(chan struct{}, 2)`) strictly filtering counts per viewer via `PermViewVoiceChannels` (and triggered on RBAC role/override/member changes).

- [ ] **Step 1: Write failing tests for RBAC-scoped counts, capability gating, bootstrap ordering, and E-2 `self_soft_disconnect` privacy (Review Focus #2)**

Create `services/control-plane/internal/websocket/voice_roster_snapshot_test.go`:
1. `TestServerVoiceCountsFiltersHiddenSBACChannels`:
   - Server has Public VC (1 user) + Private SBAC VC (2 users, one active + one soft-disconnected).
   - Regular member (denied `PermViewVoiceChannels` on Private VC) connects → receives `server_voice_counts[srv] == 1` and `voice_roster_snapshot` with ONLY Public VC.
   - Authorized member (granted `PermViewVoiceChannels`) connects → receives `server_voice_counts[srv] == 3` and both channels (including soft-disconnected user's `connection_state`, `disconnected_at`, `disconnect_expires_at`, `event_ts_us`).
   - Revoking authorized member's override triggers `BroadcastServerVoiceCounts()` → count drops to `1` without reconnect.
2. `TestLegacyClientNeverReceivesVoiceRosterSnapshotOrSoftDisconnected`:
   - Client without `?voice_roster_v2=1` receives `server_voice_counts` (RBAC-filtered) and `joined`/`left`, NEVER receives `voice_roster_snapshot` or `action: "soft_disconnected"`.
3. `TestVoiceBootstrapBuffersLiveDeltasAfterSnapshot`:
   - Enqueue a `voice_state_update` while `voiceBootstrapActive == true`; assert client receives `voice_roster_snapshot`, then `server_voice_counts`, then the buffered `voice_state_update` in strict order.
4. `TestSelfSoftDisconnectNamePrivacy`:
   - Blocked 1:1 DM peer yields `conversation_name: null`; unblocked active peer yields display/username; revoked server VC suppresses `self_soft_disconnect` (`null`, fail closed).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd services/control-plane && go test -v -run "TestServerVoiceCountsFiltersHidden|TestLegacyClientNeverReceives|TestVoiceBootstrapBuffers|TestSelfSoftDisconnectNamePrivacy" ./internal/websocket/...`
Expected: FAIL (legacy `sendVoiceCountsSnapshot` counts all channels unfiltered; `voice_roster_snapshot` not emitted).

- [ ] **Step 3: Implement `?voice_roster_v2=1`, `sendVoiceBootstrapSnapshots`, and off-Run RBAC-filtered `broadcastServerVoiceCounts`**

1. `handler.go` & `client.go`:
   - Add `requestSupportsVoiceRosterV2(request *http.Request) bool` mirroring `requestSupportsActivityRichPresence`; populate `Client.voiceRosterV2Capable`.
   - Add `voiceBootstrapMu sync.Mutex`, `voiceBootstrapActive bool`, `voiceBootstrapQueue [][]byte` on `Client` (independent of `failClientBootstrap`). Outbound voice frames (`voice_state_update`, `dm_voice_state_update`, `server_voice_counts`) buffer while `voiceBootstrapActive == true` and flush atomically once bootstrap finishes.
2. `activity_bootstrap.go` & `hub.go`:
   - Replace `sendVoiceCountsSnapshot` (`hub.go:1835`) with `sendVoiceBootstrapSnapshots(ctx, client)`:
     - Queries occupied server voice channels across `client.UserID`'s memberships (`disconnected_at IS NULL OR disconnect_expires_at > clock_timestamp()`). Fast-path: 0 occupied channels skips RBAC query.
     - Filters distinct occupied channel IDs via `VoiceVisibilityChecker.FilterVisibleChannelIDsForUser`.
     - Queries active DM voice calls where `client.UserID` is in `dm_participants` (`disconnected_at IS NULL OR disconnect_expires_at > clock_timestamp()`).
     - Resolves `self_soft_disconnect` (E-2 privacy rules: server VC membership + `PermViewVoiceChannels`, Group DM `dm_conversations.name`, 1:1 DM unblocked active non-erased peer name else `null`).
     - Derives per-server `server_voice_counts` map directly from the RBAC-filtered server roster (0 extra DB queries).
     - Enqueues `voice_roster_snapshot` (if `client.voiceRosterV2Capable`) + `server_voice_counts` + flushed `voiceBootstrapQueue` atomically.
   - Move `broadcastServerVoiceCounts` OFF `Hub.Run`:
     - On `h.voiceCountSignal`, arm a 250ms coalesce timer on `Run`; when it fires, snapshot `(client, userID, subscribedServerIDs)` in memory and dispatch onto `h.voiceCountSlots` (`make(chan struct{}, 2)`).
     - Worker runs 1 occupancy query (`SELECT c.server_id, vp.channel_id, COUNT(vp.id) ... GROUP BY c.server_id, vp.channel_id`), runs 1 `FilterVisibleUsersForChannelsFresh` call per occupied server, computes each client's RBAC-filtered `counts` map (fail-closed: omit any channel whose RBAC lookup errored), deduplicates marshaled bytes via `voiceCountPayloadKey`, and enqueues outbound frames.
   - Trigger `h.BroadcastServerVoiceCounts()` from RBAC permission/override/member-removal mutation hooks where not already triggered.

- [ ] **Step 4: Run WebSocket tests with `-race`**

Run: `cd services/control-plane && go test -race -v ./internal/websocket/...`
Expected: PASS with `-race` (zero data races, zero Run-loop SQL stalls).

- [ ] **Step 5: Commit**

```bash
git add services/control-plane/internal/websocket/
git commit -m "feat: add RBAC-scoped voice roster snapshot and filtered server voice counts" -m "Co-Authored-By: Antigravity <noreply@google.com>"
```

---

### Task 7: Protocol Package, OpenAPI, & Architecture Documentation

**Files:**
- Modify: `packages/protocol/src/renderer/types/ws-events.ts:15,193-207,928-994,1978-2160`
- Modify: `packages/protocol/tests/ws-events.test.ts` (or matching protocol test file)
- Modify: `docs/api/openapi.yaml`
- Modify: `docs/architecture.md`

**Interfaces:**
- Consumes: Final wire contract from §3 of the reconciled spec.
- Produces:
  - Updated `packages/protocol` Zod v4 schemas (`86` total: `VoiceRosterSnapshotSchema`, `'soft_disconnected'` in `VoiceActionSchema`, additive optional fields on `VoiceStateUpdateSchema` & `DMVoiceStateUpdateSchema`, avoiding `.default()` inside `.optional()` per Zod v4).
  - Updated `docs/api/openapi.yaml` passing `scripts/api/check-openapi-coverage.sh`.
  - Updated `docs/architecture.md` documenting immediate SFU teardown + 60s soft-presence grace + RBAC-filtered bootstrap.

- [ ] **Step 1: Write failing protocol schema tests**

Add Vitest tests in `packages/protocol` asserting:
- `WebSocketEventSchema.options` length is `86`.
- `VoiceRosterSnapshotSchema` parses valid `server_channels`, `dm_calls`, and both `self_soft_disconnect` union variants (`server_channel`, `dm_call`, and `null`), and rejects `avatar_url: ""`.
- `VoiceStateUpdateSchema` and `DMVoiceStateUpdateSchema` accept `action: 'soft_disconnected'`, `connection_state`, `disconnected_at`, `disconnect_expires_at`, `reclaimed`, `event_ts_us`, `avatar_url`, and mute/deafen flags, while remaining backward-compatible when all new fields are omitted.

- [ ] **Step 2: Run protocol tests to verify they fail**

Run: `npm --prefix packages/protocol test`
Expected: FAIL (`VoiceRosterSnapshotSchema` missing, count is 85).

- [ ] **Step 3: Update `packages/protocol/src/renderer/types/ws-events.ts`, `docs/api/openapi.yaml`, and `docs/architecture.md`**

1. Update `packages/protocol/src/renderer/types/ws-events.ts`:
   - Update comment header `85 schemas total: 81 subscriber` → `86 schemas total: 82 subscriber`.
   - Add `'soft_disconnected'` to `VoiceActionSchema`.
   - Add `VoiceConnectionStateSchema = z.enum(['connected', 'soft_disconnected'])`, `VoiceRosterParticipantSchema`, `SelfSoftDisconnectSchema` (discriminated union on `scope`), and `VoiceRosterSnapshotSchema`.
   - Extend `VoiceStateUpdateSchema` & `DMVoiceStateUpdateSchema` with optional additive fields (`avatar_url: MediaURL.nullable().optional()`, `is_muted`, `is_deafened`, `is_video_on`, `is_screen_sharing`, `server_muted`, `server_deafened`, `joined_at`, `connection_state`, `disconnected_at`, `disconnect_expires_at`, `reclaimed`, `event_ts_us`).
   - Register `VoiceRosterSnapshotSchema` in `WebSocketEventSchema` and export `VoiceRosterSnapshotPayload`.
2. Update `docs/api/openapi.yaml`:
   - Add `POST /api/v1/voice/soft-presence/dismiss`.
   - Add `connection_state`, `disconnected_at`, `disconnect_expires_at`, `event_ts_us` to both `GET .../voice/participants` response schemas.
   - Document `voice_roster_v2=1` query parameter and `voice_roster_snapshot` / `soft_disconnected` under `/api/v1/ws`.
3. Update `docs/architecture.md`:
   - Add a concise paragraph under "Joining a voice channel" describing immediate SFU teardown, 60-second DB-authoritative soft-presence with temp-SBAC preservation, and RBAC-filtered voice roster bootstrap.

- [ ] **Step 4: Run protocol tests, typecheck, and OpenAPI coverage gate**

Run: `npm --prefix packages/protocol test && npm --prefix packages/protocol run typecheck && ./scripts/api/check-openapi-coverage.sh`
Expected: PASS across all three checks.

- [ ] **Step 5: Commit**

```bash
git add packages/protocol/ docs/api/openapi.yaml docs/architecture.md
git commit -m "docs: update protocol schemas, OpenAPI, and architecture for voice soft-presence" -m "Co-Authored-By: Antigravity <noreply@google.com>"
```
