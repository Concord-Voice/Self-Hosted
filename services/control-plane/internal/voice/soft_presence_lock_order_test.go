package voice

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type lockOrderProbeConnector struct {
	mu                      sync.Mutex
	events                  []string
	userExists              bool
	userID                  uuid.UUID
	rowExists               bool
	newerDMRowExists        bool
	deletedLifecycleEventAt time.Time
	expiredServerChannels   []staleServerVoiceParticipant
	commitCount             int
}

func (c *lockOrderProbeConnector) record(event string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, event)
}

func (c *lockOrderProbeConnector) snapshotEvents() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.events))
	copy(out, c.events)
	return out
}

func (c *lockOrderProbeConnector) Connect(context.Context) (driver.Conn, error) {
	return &lockOrderProbeConn{probe: c}, nil
}

func (*lockOrderProbeConnector) Driver() driver.Driver { return lockOrderProbeDriver{} }

type lockOrderProbeDriver struct{}

func (lockOrderProbeDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("use Connector")
}

type lockOrderProbeConn struct{ probe *lockOrderProbeConnector }

func (*lockOrderProbeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (*lockOrderProbeConn) Close() error                { return nil }
func (c *lockOrderProbeConn) Begin() (driver.Tx, error) { return &lockOrderProbeTx{probe: c.probe}, nil }
func (c *lockOrderProbeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.probe.record("BEGIN")
	return &lockOrderProbeTx{probe: c.probe}, nil
}

func (c *lockOrderProbeConn) ExecContext(
	_ context.Context, query string, _ []driver.NamedValue,
) (driver.Result, error) {
	c.probe.record(classifyLockOrderSQL(query))
	return driver.RowsAffected(1), nil
}

func (c *lockOrderProbeConn) QueryContext(
	_ context.Context, query string, _ []driver.NamedValue,
) (driver.Rows, error) {
	kind := classifyLockOrderSQL(query)
	c.probe.record(kind)
	switch {
	case strings.Contains(query, "pg_advisory_xact_lock"):
		return &lockOrderProbeRows{columns: []string{"pg_advisory_xact_lock"}, values: []driver.Value{nil}}, nil
	case strings.Contains(query, "FROM users WHERE id = $1 FOR KEY SHARE"):
		if !c.probe.userExists {
			return &lockOrderProbeRows{columns: []string{"id"}, done: true}, nil
		}
		return &lockOrderProbeRows{columns: []string{"id"}, values: []driver.Value{c.probe.userID.String()}}, nil
	case strings.Contains(query, "FROM channel_permission_overrides") && strings.Contains(query, "FOR UPDATE"):
		return &lockOrderProbeRows{
			columns: []string{"permanent", "temporary", "fresh"},
			values:  []driver.Value{false, false, false},
		}, nil
	case strings.Contains(query, "FROM channel_permission_overrides") && strings.Contains(query, "is_temporary"):
		return &lockOrderProbeRows{
			columns: []string{"temporary", "permanent"},
			values:  []driver.Value{false, false},
		}, nil
	case strings.Contains(query, "SELECT EXISTS") && strings.Contains(query, "FROM voice_participants"):
		return &lockOrderProbeRows{
			columns: []string{"exists"},
			values:  []driver.Value{c.probe.rowExists},
		}, nil
	case strings.Contains(query, "SELECT EXISTS") && strings.Contains(query, "FROM dm_voice_participants"):
		return &lockOrderProbeRows{
			columns: []string{"exists"},
			values:  []driver.Value{c.probe.newerDMRowExists},
		}, nil
	case strings.Contains(query, "SELECT vp.channel_id, c.server_id"):
		rowSets := make([][]driver.Value, 0, len(c.probe.expiredServerChannels))
		for _, ch := range c.probe.expiredServerChannels {
			rowSets = append(rowSets, []driver.Value{ch.channelID.String(), ch.serverID.String()})
		}
		return &lockOrderProbeRows{
			columns: []string{"channel_id", "server_id"},
			rowSets: rowSets,
		}, nil
	case strings.Contains(query, "DELETE FROM dm_voice_participants"):
		if !c.probe.rowExists {
			return &lockOrderProbeRows{columns: []string{"disconnected_at", "lifecycle_event_at"}, done: true}, nil
		}
		now := time.Now().UTC()
		lifecycleAt := c.probe.deletedLifecycleEventAt
		if lifecycleAt.IsZero() {
			lifecycleAt = now
		}
		return &lockOrderProbeRows{
			columns: []string{"disconnected_at", "lifecycle_event_at"},
			values:  []driver.Value{now, lifecycleAt},
		}, nil
	case strings.Contains(query, "DELETE FROM voice_participants"):
		if !c.probe.rowExists {
			return &lockOrderProbeRows{columns: []string{"disconnected_at"}, done: true}, nil
		}
		return &lockOrderProbeRows{
			columns: []string{"disconnected_at"},
			values:  []driver.Value{time.Now().UTC()},
		}, nil
	default:
		return &lockOrderProbeRows{columns: []string{"v"}, done: true}, nil
	}
}

func classifyLockOrderSQL(query string) string {
	switch {
	case strings.Contains(query, "pg_advisory_xact_lock"):
		return "ADVISORY_LOCK"
	case strings.Contains(query, "FROM users") && strings.Contains(query, "FOR KEY SHARE"):
		return "USERS_FOR_KEY_SHARE"
	case strings.Contains(query, "FROM users") && strings.Contains(query, "FOR SHARE"):
		return "USERS_FOR_SHARE"
	case strings.Contains(query, "DELETE FROM voice_participants"):
		return "DELETE_SERVER_VOICE_PARTICIPANT"
	case strings.Contains(query, "DELETE FROM dm_voice_participants"):
		return "DELETE_DM_VOICE_PARTICIPANT"
	case strings.Contains(query, "presence_active_pending_plans"):
		return "INSERT_ACTIVE_PRESENCE_PLAN"
	case strings.Contains(query, "server_voice_terminal_outbox"):
		return "INSERT_SERVER_VOICE_OUTBOX"
	case strings.Contains(query, "SELECT EXISTS") && strings.Contains(query, "FROM dm_voice_participants"):
		return "CHECK_NEWER_DM_VOICE_ROW"
	case strings.Contains(query, "SELECT vp.channel_id, c.server_id"):
		return "DISCOVER_USER_EXPIRED_SERVER_VOICE"
	case strings.Contains(query, "UPDATE voice_participants"):
		return "UPDATE_VOICE_PARTICIPANTS"
	default:
		return "OTHER:" + strings.TrimSpace(strings.Split(strings.TrimSpace(query), "\n")[0])
	}
}

type lockOrderProbeTx struct{ probe *lockOrderProbeConnector }

func (t *lockOrderProbeTx) Commit() error {
	t.probe.mu.Lock()
	t.probe.commitCount++
	t.probe.mu.Unlock()
	t.probe.record("COMMIT")
	return nil
}

func (t *lockOrderProbeTx) Rollback() error {
	t.probe.record("ROLLBACK")
	return nil
}

type lockOrderProbeRows struct {
	columns []string
	values  []driver.Value
	rowSets [][]driver.Value
	idx     int
	done    bool
}

func (r *lockOrderProbeRows) Columns() []string { return r.columns }
func (*lockOrderProbeRows) Close() error        { return nil }
func (r *lockOrderProbeRows) Next(dest []driver.Value) error {
	if r.rowSets != nil {
		if r.idx >= len(r.rowSets) {
			return io.EOF
		}
		copy(dest, r.rowSets[r.idx])
		r.idx++
		return nil
	}
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, r.values)
	return nil
}

func openLockOrderProbeDB(t *testing.T, probe *lockOrderProbeConnector) *sql.DB {
	t.Helper()
	db := sql.OpenDB(probe)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

// TestFinalizePrivateVoiceSoftDisconnectGuarded_EnforcesAdvisoryBeforeUsersLockOrder
// is an adversarial lock-order test proving DM soft-presence dismissal acquires
// canonical private-call advisory locks (set + user lifecycle) strictly BEFORE
// executing the credential guard (users FOR SHARE) or lockExistingServerVoiceUserTx
// (users FOR KEY SHARE), preventing AB-BA deadlocks with handlePrivateVoiceJoined
// and handleDMHeartbeat.
func TestFinalizePrivateVoiceSoftDisconnectGuarded_EnforcesAdvisoryBeforeUsersLockOrder(t *testing.T) {
	userID := uuid.New()
	convID := uuid.New()
	probe := &lockOrderProbeConnector{userExists: true, userID: userID, rowExists: false}
	db := openLockOrderProbeDB(t, probe)
	sub := &NATSSubscriber{db: db}

	removed, err := sub.finalizePrivateVoiceSoftDisconnectGuarded(
		context.Background(), convID, userID, false,
		func(_ context.Context, _ *sql.Tx) error {
			probe.record("CRED_GUARD_USERS_FOR_SHARE")
			return nil
		},
	)
	require.NoError(t, err)
	assert.False(t, removed)

	events := probe.snapshotEvents()
	advisoryIndexes := []int{}
	credGuardIdx := -1
	keyShareIdx := -1
	for i, ev := range events {
		switch ev {
		case "ADVISORY_LOCK":
			advisoryIndexes = append(advisoryIndexes, i)
		case "CRED_GUARD_USERS_FOR_SHARE":
			credGuardIdx = i
		case "USERS_FOR_KEY_SHARE":
			keyShareIdx = i
		}
	}
	require.Len(t, advisoryIndexes, 2, "must acquire both conversation-set and user-lifecycle advisory locks: %v", events)
	require.Greater(t, credGuardIdx, advisoryIndexes[1],
		"credential guard (users FOR SHARE) MUST run AFTER both advisory locks to prevent AB-BA deadlock: %v", events)
	require.Greater(t, keyShareIdx, credGuardIdx,
		"lockExistingServerVoiceUserTx (users FOR KEY SHARE) must run after credential guard: %v", events)
}

// TestFinalizeServerVoiceSoftDisconnectGuarded_EnforcesCanonicalLockOrderAndMissingUserNoOp
// proves:
//  1. Server soft-presence finalization acquires LockServerVisibilityCapture ->
//     LockServerVoiceLifecycleTx -> afterLifecycleLock (credepoch / authority) ->
//     lockExistingServerVoiceUserTx (users FOR KEY SHARE).
//  2. If the user row was concurrently erased (lockExistingServerVoiceUserTx
//     returns !userExists), finalization cleanly no-ops with zero DELETE from
//     voice_participants and zero FK-dependent outbox / activepresence writes.
func TestFinalizeServerVoiceSoftDisconnectGuarded_EnforcesCanonicalLockOrderAndMissingUserNoOp(t *testing.T) {
	serverID := uuid.New()
	channelID := uuid.New()
	userID := uuid.New()
	probe := &lockOrderProbeConnector{userExists: false, userID: userID, rowExists: true}
	db := openLockOrderProbeDB(t, probe)
	sub := &NATSSubscriber{db: db, tempGrant: &tempGrantManager{db: db}}

	removed, err := sub.finalizeServerVoiceSoftDisconnectGuarded(
		context.Background(), serverID, channelID, userID, false, "",
		func(_ context.Context, _ *sql.Tx) error {
			probe.record("AFTER_LIFECYCLE_GUARD")
			return nil
		},
	)
	require.NoError(t, err)
	assert.False(t, removed, "missing/erased user must cleanly no-op")

	events := probe.snapshotEvents()
	advisoryIndexes := []int{}
	guardIdx := -1
	keyShareIdx := -1
	for i, ev := range events {
		switch ev {
		case "ADVISORY_LOCK":
			advisoryIndexes = append(advisoryIndexes, i)
		case "AFTER_LIFECYCLE_GUARD":
			guardIdx = i
		case "USERS_FOR_KEY_SHARE":
			keyShareIdx = i
		case "DELETE_SERVER_VOICE_PARTICIPANT", "INSERT_ACTIVE_PRESENCE_PLAN", "INSERT_SERVER_VOICE_OUTBOX":
			t.Fatalf("erased user must not execute %s: %v", ev, events)
		}
	}
	require.Len(t, advisoryIndexes, 2, "must acquire visibility + lifecycle advisory locks: %v", events)
	require.Greater(t, guardIdx, advisoryIndexes[1],
		"afterLifecycleLock guard MUST run AFTER LockServerVisibilityCapture and LockServerVoiceLifecycleTx: %v", events)
	require.Greater(t, keyShareIdx, guardIdx,
		"lockExistingServerVoiceUserTx (users FOR KEY SHARE) MUST run AFTER afterLifecycleLock: %v", events)
}

func TestRefreshOnlyVoiceHandlers_ClearSoftDisconnectColumns(t *testing.T) {
	source, err := os.ReadFile("nats.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)

	for _, fnName := range []string{
		"func (s *NATSSubscriber) refreshOnlyHeartbeat(",
		"func (s *NATSSubscriber) refreshOnlyJoined(",
	} {
		start := strings.Index(text, fnName)
		require.GreaterOrEqual(t, start, 0, "missing %s", fnName)
		end := strings.Index(text[start+len(fnName):], "\nfunc ")
		require.Greater(t, end, 0)
		body := text[start : start+len(fnName)+end]
		assert.Contains(t, body, "disconnected_at = NULL", "%s must clear disconnected_at", fnName)
		assert.Contains(t, body, "disconnect_expires_at = NULL", "%s must clear disconnect_expires_at", fnName)
	}
}

func TestDeleteTemporaryGrantWithCaptureSoftCleanup_EnforcesUnifiedLockOrder(t *testing.T) {
	source, err := os.ReadFile("temp_grants.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)

	start := strings.Index(text, "func (m *tempGrantManager) deleteTemporaryGrantWithCaptureSoftCleanup(")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(text[start+1:], "\nfunc ")
	require.Greater(t, end, 0)
	body := text[start : start+1+end]

	visIdx := strings.Index(body, "rbac.LockServerVisibilityCapture(")
	lifeIdx := strings.Index(body, "LockServerVoiceLifecycleTx(")
	credIdx := strings.Index(body, "credepoch.GuardFamilyTx(")
	userIdx := strings.Index(body, "lockExistingServerVoiceUserTx(")
	ovIdx := strings.Index(body, "FOR UPDATE")

	require.Greater(t, visIdx, 0)
	require.Greater(t, lifeIdx, visIdx, "LockServerVoiceLifecycleTx must follow LockServerVisibilityCapture")
	require.Greater(t, credIdx, lifeIdx, "credepoch.GuardFamilyTx must follow LockServerVoiceLifecycleTx")
	require.Greater(t, userIdx, credIdx, "lockExistingServerVoiceUserTx must follow credepoch.GuardFamilyTx")
	require.Greater(t, ovIdx, userIdx, "override FOR UPDATE must follow users lock")
}

func TestVoiceSoftPresenceHandlers_NoRawErrorLogging(t *testing.T) {
	source, err := os.ReadFile("handlers.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)

	for _, fnName := range []string{
		"func (h *Handler) ServerDisconnect(",
		"func (h *Handler) disconnectSoftDisconnectedChannels(",
		"func (h *Handler) finalizeSoftDisconnectedChannelsBestEffort(",
		"func (h *Handler) DismissSoftPresence(",
	} {
		start := strings.Index(text, fnName)
		require.GreaterOrEqual(t, start, 0, "missing %s", fnName)
		end := strings.Index(text[start+len(fnName):], "\nfunc ")
		require.Greater(t, end, 0)
		body := text[start : start+len(fnName)+end]
		assert.NotContains(t, body, `"error",`, "%s must not log raw driver error values", fnName)
	}
}

// TestClearDMRoomEmptyParticipant_SoftDisconnectedBypassesActivityClearAndPreservesLockOrder
// proves S-1 without needing a live database:
//  1. When participant.hasDisconnectedAt is true, clearDMRoomEmptyParticipant does NOT
//     route through s.activity.ClearPrivateCallTerminal (s.activity is nil here and would
//     panic if invoked) and NEVER invokes DisconnectAllRichPresenceClients.
//  2. The direct delete transaction preserves canonical lock order:
//     advisory locks (set + lifecycle) -> users FOR KEY SHARE -> DELETE -> activepresence.InsertPlanTx -> COMMIT.
func TestClearDMRoomEmptyParticipant_SoftDisconnectedBypassesActivityClearAndPreservesLockOrder(t *testing.T) {
	userID := uuid.New()
	convID := uuid.New()
	eventAt := time.Now().UTC().Truncate(time.Microsecond)

	probe := &lockOrderProbeConnector{userExists: true, userID: userID, rowExists: true}
	db := openLockOrderProbeDB(t, probe)

	var disconnects atomic.Int32
	sub := &NATSSubscriber{
		db:  db,
		log: logger.New("test"),
		disconnectAllRichPresenceClientsHook: func() {
			disconnects.Add(1)
		},
	}

	var observedApplied bool
	var observedErr error
	sub.dmTerminalDeleteObservedHook = func(_ uuid.UUID, applied bool, err error) {
		observedApplied = applied
		observedErr = err
	}

	cleanupGuard := dmRoomEmptyCleanupGuard{
		subscriber:     sub,
		conversationID: convID,
		callID:         uuid.Nil,
	}
	applied := sub.clearDMRoomEmptyParticipant(
		context.Background(),
		voiceParticipantRecord{
			userID:            userID,
			lifecycleEventAt:  eventAt.Add(-time.Second),
			softDisconnected:  true,
			hasDisconnectedAt: true,
		},
		convID,
		uuid.Nil,
		eventAt,
		map[uuid.UUID]bool{userID: true},
		&cleanupGuard,
	)
	require.True(t, applied)
	require.True(t, observedApplied)
	require.NoError(t, observedErr)
	assert.Equal(t, int32(0), disconnects.Load(), "soft-disconnected DM terminal clear must not disconnect Rich Presence clients")

	events := probe.snapshotEvents()
	advisoryIndexes := []int{}
	keyShareIdx := -1
	deleteIdx := -1
	planIdx := -1
	commitIdx := -1
	for i, ev := range events {
		switch ev {
		case "ADVISORY_LOCK":
			advisoryIndexes = append(advisoryIndexes, i)
		case "USERS_FOR_KEY_SHARE":
			keyShareIdx = i
		case "DELETE_DM_VOICE_PARTICIPANT":
			deleteIdx = i
		case "INSERT_ACTIVE_PRESENCE_PLAN":
			planIdx = i
		case "COMMIT":
			commitIdx = i
		}
	}
	require.Len(t, advisoryIndexes, 2, "must acquire set + user advisory locks: %v", events)
	require.Greater(t, keyShareIdx, advisoryIndexes[1], "users FOR KEY SHARE must follow advisory locks: %v", events)
	require.Greater(t, deleteIdx, keyShareIdx, "DELETE must follow users FOR KEY SHARE: %v", events)
	require.Greater(t, planIdx, deleteIdx, "activepresence.InsertPlanTx must follow DELETE: %v", events)
	require.Greater(t, commitIdx, planIdx, "COMMIT must follow activepresence.InsertPlanTx: %v", events)

	// Adversarial check with non-nil callID: even when callID != uuid.Nil, a soft-disconnected
	// participant MUST NOT call s.activity.ClearPrivateCallTerminal (s.activity is nil; calling
	// it would panic) and MUST NOT invoke DisconnectAllRichPresenceClients.
	nonNilCallID := uuid.New()
	nonNilGuard := dmRoomEmptyCleanupGuard{
		subscriber:     sub,
		conversationID: convID,
		callID:         nonNilCallID,
		releaseCleanup: func() {}, // pre-acquired so cleanupGuard.begin is a no-op without Redis
	}
	_ = sub.clearDMRoomEmptyParticipant(
		context.Background(),
		voiceParticipantRecord{
			userID:            userID,
			lifecycleEventAt:  eventAt.Add(-time.Second),
			softDisconnected:  true,
			hasDisconnectedAt: true,
		},
		convID,
		nonNilCallID,
		eventAt,
		map[uuid.UUID]bool{userID: true},
		&nonNilGuard,
	)
	assert.Equal(t, int32(0), disconnects.Load(), "soft-disconnected DM room-empty with callID must never trigger DisconnectAllRichPresenceClients")
}

// TestBroadcastPrivateVoiceJoined_PopulatesActiveCallID proves S-5 for both
// explicit callID propagation and event.CallID resolution (including reclaimed: true).
func TestBroadcastPrivateVoiceJoined_PopulatesActiveCallID(t *testing.T) {
	convID := uuid.New()
	senderID := uuid.New()
	callID := uuid.New()
	eventAt := time.Now().UTC().Truncate(time.Microsecond)

	hub := websocket.NewHub(nil, nil)
	go hub.Run()
	defer hub.Shutdown()

	var joinedHookCalls atomic.Int32
	var stateHookAction string
	sub := &NATSSubscriber{
		hub: hub,
		log: logger.New("test"),
		privateJoinBroadcastHook: func(gotConv, gotSender uuid.UUID) {
			if gotConv == convID && gotSender == senderID {
				joinedHookCalls.Add(1)
			}
		},
		privateVoiceStateBroadcastHook: func(_, _ uuid.UUID, action string) {
			stateHookAction = action
		},
	}

	// Verify resolveActiveDMVoiceCallID parses valid event.CallID and fails closed on empty/invalid.
	assert.Equal(t, callID, sub.resolveActiveDMVoiceCallID(context.Background(), convID, callID.String()))
	assert.Equal(t, uuid.Nil, sub.resolveActiveDMVoiceCallID(context.Background(), convID, ""))
	assert.Equal(t, uuid.Nil, sub.resolveActiveDMVoiceCallID(context.Background(), convID, "not-a-uuid"))

	// Verify buildDMVoiceStateUpdateData carries call_id for both initial join and reclaimed=true.
	meta := &voiceParticipantBroadcastMeta{username: "alice", lifecycleEventAt: eventAt}
	initialData := buildDMVoiceStateUpdateData(convID.String(), senderID.String(), "joined", callID, meta, false, eventAt)
	assert.Equal(t, "joined", initialData["action"])
	assert.Equal(t, callID.String(), initialData["call_id"])
	_, hasReclaimed := initialData["reclaimed"]
	assert.False(t, hasReclaimed)

	reclaimCallID := sub.resolveActiveDMVoiceCallID(context.Background(), convID, uuid.NewString())
	require.NotEqual(t, uuid.Nil, reclaimCallID)
	reclaimData := buildDMVoiceStateUpdateData(convID.String(), senderID.String(), "joined", reclaimCallID, meta, true, eventAt.Add(time.Second))
	assert.Equal(t, "joined", reclaimData["action"])
	assert.Equal(t, reclaimCallID.String(), reclaimData["call_id"])
	assert.Equal(t, true, reclaimData["reclaimed"])

	// Exercise broadcastPrivateVoiceJoined directly (ensuring non-nil callID is forwarded into
	// buildDMVoiceStateUpdateData rather than hardcoded uuid.Nil).
	sub.broadcastPrivateVoiceJoined(
		context.Background(),
		voiceJoinedEvent{
			ChannelID: convID.String(),
			CallID:    callID.String(),
			UserID:    senderID.String(),
			Username:  "alice",
		},
		convID,
		senderID,
		callID,
		true,
		eventAt,
	)
	assert.Equal(t, int32(1), joinedHookCalls.Load())
	assert.Equal(t, "joined", stateHookAction)

	source, err := os.ReadFile("nats.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)
	start := strings.Index(text, "func (s *NATSSubscriber) broadcastPrivateVoiceJoined(")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(text[start+1:], "\nfunc ")
	require.Greater(t, end, 0)
	body := text[start : start+1+end]
	assert.NotContains(t, body, `buildDMVoiceStateUpdateData(event.ChannelID, event.UserID, "joined", uuid.Nil`,
		"broadcastPrivateVoiceJoined must pass resolved active callID rather than hardcoded uuid.Nil")
	assert.Contains(t, body, `buildDMVoiceStateUpdateData(event.ChannelID, event.UserID, "joined", callID`,
		"broadcastPrivateVoiceJoined must forward active callID into dm_voice_state_update")
}

// TestExpiredSoftDisconnectPreJoinReapAndReclaimGuard_SH3 proves SH-3:
//  1. reapExpiredSoftDisconnectedServerVoiceForUser discovers expired rows for the
//     user and runs canonical lock-order terminal cleanup (including outbox + activepresence).
//  2. AuthorizeJoin invokes reapExpiredSoftDisconnectedServerVoiceForUser before RBAC
//     evaluation, and moveServerVoiceParticipant / refreshOnlyJoined refuse to reclaim
//     soft-disconnected rows past disconnect_expires_at.
func TestExpiredSoftDisconnectPreJoinReapAndReclaimGuard_SH3(t *testing.T) {
	serverID := uuid.New()
	channelID := uuid.New()
	userID := uuid.New()
	probe := &lockOrderProbeConnector{
		userExists: true,
		userID:     userID,
		rowExists:  true,
		expiredServerChannels: []staleServerVoiceParticipant{
			{channelID: channelID, serverID: serverID, userID: userID},
		},
	}
	db := openLockOrderProbeDB(t, probe)
	sub := &NATSSubscriber{db: db, tempGrant: &tempGrantManager{db: db}, log: logger.New("test")}

	removed, err := sub.reapExpiredSoftDisconnectedServerVoiceForUser(context.Background(), userID)
	require.NoError(t, err)
	assert.Equal(t, 1, removed)

	events := probe.snapshotEvents()
	discoverIdx := -1
	advisoryIndexes := []int{}
	keyShareIdx := -1
	deleteIdx := -1
	planIdx := -1
	outboxIdx := -1
	commitIdx := -1
	for i, ev := range events {
		switch ev {
		case "DISCOVER_USER_EXPIRED_SERVER_VOICE":
			discoverIdx = i
		case "ADVISORY_LOCK":
			advisoryIndexes = append(advisoryIndexes, i)
		case "USERS_FOR_KEY_SHARE":
			keyShareIdx = i
		case "DELETE_SERVER_VOICE_PARTICIPANT":
			deleteIdx = i
		case "INSERT_ACTIVE_PRESENCE_PLAN":
			planIdx = i
		case "INSERT_SERVER_VOICE_OUTBOX":
			outboxIdx = i
		case "COMMIT":
			commitIdx = i
		}
	}
	require.GreaterOrEqual(t, discoverIdx, 0, "must discover expired rows for user: %v", events)
	require.Len(t, advisoryIndexes, 2, "must acquire visibility + lifecycle advisory locks: %v", events)
	require.Greater(t, keyShareIdx, advisoryIndexes[1])
	require.Greater(t, deleteIdx, keyShareIdx)
	require.Greater(t, planIdx, deleteIdx)
	require.Greater(t, outboxIdx, planIdx)
	require.Greater(t, commitIdx, outboxIdx)

	// Verify SQL reclaim guards in nats.go and pre-join reap in handlers.go.
	natsSrc, err := os.ReadFile("nats.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	natsText := string(natsSrc)
	for _, fnName := range []string{
		"func moveServerVoiceParticipant(",
		"func (s *NATSSubscriber) refreshOnlyJoined(",
	} {
		start := strings.Index(natsText, fnName)
		require.GreaterOrEqual(t, start, 0, "missing %s", fnName)
		end := strings.Index(natsText[start+len(fnName):], "\nfunc ")
		require.Greater(t, end, 0)
		body := natsText[start : start+len(fnName)+end]
		assert.Contains(t, body, "disconnect_expires_at > clock_timestamp()",
			"%s must refuse post-deadline reclaim of expired soft-disconnect rows", fnName)
	}

	handlersSrc, err := os.ReadFile("handlers.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	handlersText := string(handlersSrc)
	authStart := strings.Index(handlersText, "func (h *Handler) AuthorizeJoin(")
	require.GreaterOrEqual(t, authStart, 0)
	authEnd := strings.Index(handlersText[authStart+1:], "\nfunc ")
	require.Greater(t, authEnd, 0)
	authBody := handlersText[authStart : authStart+1+authEnd]
	reapIdx := strings.Index(authBody, "reapExpiredSoftPresenceBeforeJoin(")
	beginTxIdx := strings.Index(authBody, "BeginTx(")
	require.Greater(t, reapIdx, 0, "AuthorizeJoin must reap expired soft-disconnected rows")
	require.Greater(t, beginTxIdx, reapIdx, "pre-join reap must run BEFORE opening the AuthorizeJoin auth transaction")

	helperStart := strings.Index(handlersText, "func (h *Handler) reapExpiredSoftPresenceBeforeJoin(")
	require.GreaterOrEqual(t, helperStart, 0)
	helperEnd := strings.Index(handlersText[helperStart+1:], "\nfunc ")
	require.Greater(t, helperEnd, 0)
	helperBody := handlersText[helperStart : helperStart+1+helperEnd]
	assert.Contains(t, helperBody, "reapExpiredSoftDisconnectedServerVoiceForUser(",
		"reapExpiredSoftPresenceBeforeJoin must invoke reapExpiredSoftDisconnectedServerVoiceForUser")
}

// TestDMVoiceLeftUsesCapturedEventAtAndFencesSoftCleanup_SH6 proves SH-6:
//  1. buildDMVoiceLeftUpdateData emits captured eventAt.UTC().UnixMicro() (never time.Now())
//     and tags active call_id when present.
//  2. finalizePrivateVoiceSoftDisconnectGuarded broadcasts left when no newer DM participant
//     row exists, and suppresses the stale left broadcast when a concurrent successor join exists.
func TestDMVoiceLeftUsesCapturedEventAtAndFencesSoftCleanup_SH6(t *testing.T) {
	convID := uuid.New()
	userID := uuid.New()
	callID := uuid.New()
	historical := time.Date(2026, 5, 1, 12, 30, 45, 123456000, time.UTC)

	leftData := buildDMVoiceLeftUpdateData(convID, userID, callID, historical)
	assert.Equal(t, convID.String(), leftData["conversation_id"])
	assert.Equal(t, userID.String(), leftData["user_id"])
	assert.Equal(t, "left", leftData["action"])
	assert.Equal(t, callID.String(), leftData["call_id"])
	assert.Equal(t, historical.UTC().UnixMicro(), leftData["event_ts_us"])

	beforeFallback := time.Now().UTC().UnixMicro()
	fallbackData := buildDMVoiceLeftUpdateData(convID, userID, uuid.Nil, time.Time{})
	fallbackTs, ok := fallbackData["event_ts_us"].(int64)
	require.True(t, ok)
	assert.GreaterOrEqual(t, fallbackTs, beforeFallback)
	_, hasCallID := fallbackData["call_id"]
	assert.False(t, hasCallID)

	// Case 1: no concurrent successor join -> terminal left broadcasts after commit.
	probeNoSuccessor := &lockOrderProbeConnector{
		userExists:              true,
		userID:                  userID,
		rowExists:               true,
		newerDMRowExists:        false,
		deletedLifecycleEventAt: historical,
	}
	dbNoSuccessor := openLockOrderProbeDB(t, probeNoSuccessor)
	var leftBroadcasts atomic.Int32
	subNoSuccessor := &NATSSubscriber{
		db:  dbNoSuccessor,
		log: logger.New("test"),
		privateVoiceStateBroadcastHook: func(gotConv, gotUser uuid.UUID, action string) {
			if gotConv == convID && gotUser == userID && action == "left" {
				leftBroadcasts.Add(1)
			}
		},
	}
	removed, err := subNoSuccessor.finalizePrivateVoiceSoftDisconnectGuarded(
		context.Background(), convID, userID, false, nil,
	)
	require.NoError(t, err)
	assert.True(t, removed)
	assert.Equal(t, int32(1), leftBroadcasts.Load(), "terminal cleanup without successor join must broadcast left")
	assert.Contains(t, probeNoSuccessor.snapshotEvents(), "CHECK_NEWER_DM_VOICE_ROW")

	// Case 2: concurrent successor join exists -> stale terminal left MUST be suppressed.
	probeWithSuccessor := &lockOrderProbeConnector{
		userExists:              true,
		userID:                  userID,
		rowExists:               true,
		newerDMRowExists:        true,
		deletedLifecycleEventAt: historical,
	}
	dbWithSuccessor := openLockOrderProbeDB(t, probeWithSuccessor)
	var suppressedBroadcasts atomic.Int32
	subWithSuccessor := &NATSSubscriber{
		db:  dbWithSuccessor,
		log: logger.New("test"),
		privateVoiceStateBroadcastHook: func(_, _ uuid.UUID, action string) {
			if action == "left" {
				suppressedBroadcasts.Add(1)
			}
		},
	}
	removed, err = subWithSuccessor.finalizePrivateVoiceSoftDisconnectGuarded(
		context.Background(), convID, userID, false, nil,
	)
	require.NoError(t, err)
	assert.True(t, removed)
	assert.Equal(t, int32(0), suppressedBroadcasts.Load(),
		"stale soft-disconnect terminal cleanup must suppress left broadcast when a newer successor join exists")
}

// TestDMHeartbeatReclaimBroadcastsJoinedWithReclaimedTrue_SH9 proves SH-9:
//   - broadcastDMHeartbeatChanges emits dm_voice_state_update(joined) for a participant
//     present in beforeParticipants when marked in reclaimedParticipants, while skipping
//     already-active non-reclaimed participants.
//   - bulkRefreshPrivateVoiceParticipants captures prior_soft rows and returns was_reclaimed.
func TestDMHeartbeatReclaimBroadcastsJoinedWithReclaimedTrue_SH9(t *testing.T) {
	convID := uuid.New()
	callID := uuid.New()
	activePeer := uuid.New()
	reclaimedPeer := uuid.New()
	freshPeer := uuid.New()
	removedPeer := uuid.New()
	eventAt := time.Now().UTC().Truncate(time.Microsecond)

	var (
		mu      sync.Mutex
		emitted []string
	)
	sub := &NATSSubscriber{
		log: logger.New("test"),
		privateVoiceStateBroadcastHook: func(gotConv, gotUser uuid.UUID, action string) {
			if gotConv != convID {
				return
			}
			mu.Lock()
			emitted = append(emitted, action+":"+gotUser.String())
			mu.Unlock()
		},
	}

	removed := sub.broadcastDMHeartbeatChanges(
		context.Background(),
		convID,
		callID,
		eventAt,
		dmHeartbeatRefreshPreparation{
			beforeParticipants: map[uuid.UUID]bool{
				activePeer:    true,
				reclaimedPeer: true,
			},
		},
		dmHeartbeatRefreshResult{
			appliedParticipants: map[uuid.UUID]bool{
				activePeer:    true,
				reclaimedPeer: true,
				freshPeer:     true,
			},
			reclaimedParticipants: map[uuid.UUID]bool{
				reclaimedPeer: true,
			},
			removedParticipantIDs: []uuid.UUID{removedPeer},
		},
	)
	assert.True(t, removed[removedPeer])

	mu.Lock()
	got := append([]string(nil), emitted...)
	mu.Unlock()
	assert.NotContains(t, got, "joined:"+activePeer.String(), "already-active peer must not re-broadcast joined")
	assert.Contains(t, got, "joined:"+reclaimedPeer.String(), "soft-disconnected peer reclaimed by heartbeat must broadcast joined")
	assert.Contains(t, got, "joined:"+freshPeer.String(), "newly discovered peer must broadcast joined")
	assert.Contains(t, got, "left:"+removedPeer.String(), "removed peer must broadcast left")

	source, err := os.ReadFile("nats.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)
	start := strings.Index(text, "func bulkRefreshPrivateVoiceParticipants(")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(text[start+1:], "\nfunc ")
	require.Greater(t, end, 0)
	body := text[start : start+1+end]
	assert.Contains(t, body, "prior_soft AS MATERIALIZED", "bulkRefreshPrivateVoiceParticipants must snapshot soft-disconnected rows before upsert")
	assert.Contains(t, body, "AS was_reclaimed", "bulkRefreshPrivateVoiceParticipants must return was_reclaimed")
}

// TestDMHeartbeatRestorationOmitsEventMetadata_SH10 proves SH-10:
// non-reclaimed heartbeat recovery emits authoritative joined state without
// populating username/display_name, while reclaimed peers retain reclaimed=true.
func TestDMHeartbeatRestorationOmitsEventMetadata_SH10(t *testing.T) {
	convID := uuid.New()
	userID := uuid.New()
	callID := uuid.New()
	eventAt := time.Now().UTC().Truncate(time.Microsecond)

	restored := buildDMVoiceStateUpdateData(convID.String(), userID.String(), "joined", callID, nil, false, eventAt)
	assert.Equal(t, convID.String(), restored["conversation_id"])
	assert.Equal(t, userID.String(), restored["user_id"])
	assert.Equal(t, "joined", restored["action"])
	assert.Equal(t, callID.String(), restored["call_id"])
	assert.Equal(t, "connected", restored["connection_state"])
	assert.Equal(t, eventAt.UTC().UnixMicro(), restored["event_ts_us"])
	_, hasUsername := restored["username"]
	_, hasDisplayName := restored["display_name"]
	_, hasReclaimed := restored["reclaimed"]
	assert.False(t, hasUsername, "non-reclaimed heartbeat recovery must not set username")
	assert.False(t, hasDisplayName, "non-reclaimed heartbeat recovery must not set display_name")
	assert.False(t, hasReclaimed, "non-reclaimed heartbeat recovery must not set reclaimed")

	source, err := os.ReadFile("nats.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)
	start := strings.Index(text, "func (s *NATSSubscriber) broadcastDMHeartbeatChanges(")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(text[start+1:], "\nfunc ")
	require.Greater(t, end, 0)
	body := text[start : start+1+end]
	assert.Contains(t, body, "if reclaimed {\n\t\t\t\tmeta = s.resolvePrivateVoiceParticipantMeta(",
		"broadcastDMHeartbeatChanges must only load profile metadata for reclaimed soft-disconnected peers")
}

// TestDMVoiceJoinedReplacesExpiredSoftDisconnectAsFreshJoin_SH13 proves SH-13:
// upsertPrivateVoiceParticipantRow allows a fresh DM voice.joined to replace an
// expired soft-disconnect row before the reaper runs, resetting joined_at and
// returning reclaimed=false (while unexpired soft-disconnects still return reclaimed=true).
func TestDMVoiceJoinedReplacesExpiredSoftDisconnectAsFreshJoin_SH13(t *testing.T) {
	source, err := os.ReadFile("nats.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)
	start := strings.Index(text, "func upsertPrivateVoiceParticipantRow(")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(text[start+1:], "\nfunc ")
	require.Greater(t, end, 0)
	body := text[start : start+1+end]

	assert.Contains(t, body, "(disconnected_at IS NOT NULL AND disconnect_expires_at > clock_timestamp()) AS was_soft_disconnected",
		"reclaimed must only be true for unexpired soft-disconnect rows")
	assert.NotContains(t, body, "AND (participant.disconnected_at IS NULL OR participant.disconnect_expires_at > clock_timestamp())",
		"fresh DM voice.joined must be allowed to replace an expired soft-disconnect row before the reaper runs")
	assert.Contains(t, body, "WHEN participant.disconnected_at IS NOT NULL\n\t\t\t\t\t AND participant.disconnect_expires_at <= clock_timestamp()\n\t\t\t\t\tTHEN EXCLUDED.joined_at",
		"replacing an expired DM soft-disconnect row must reset joined_at")
}

// TestServerHeartbeatReclaimBroadcastsJoinedWithReclaimedTrue_SH16 proves SH-16:
//   - broadcastServerHeartbeatPresence routes reclaimed server heartbeat rows to
//     broadcastServerVoiceReclaimedHeartbeatContext, emitting joined + reclaimed=true
//     + connection_state="connected" while preserving non-reclaimed heartbeat recovery.
func TestServerHeartbeatReclaimBroadcastsJoinedWithReclaimedTrue_SH16(t *testing.T) {
	serverID := uuid.New()
	channelID := uuid.New()
	userID := uuid.New()
	eventAt := time.Now().UTC().Truncate(time.Microsecond)

	meta := &voiceParticipantBroadcastMeta{
		username:         "reclaimed_user",
		displayName:      "Reclaimed User",
		lifecycleEventAt: eventAt,
	}
	reclaimData := buildServerVoiceStateUpdateData(
		channelID.String(), serverID.String(), userID.String(), "joined", meta, true, eventAt,
	)
	assert.Equal(t, "joined", reclaimData["action"])
	assert.Equal(t, true, reclaimData["reclaimed"])
	assert.Equal(t, "connected", reclaimData["connection_state"])
	assert.Equal(t, eventAt.UTC().UnixMicro(), reclaimData["event_ts_us"])

	source, err := os.ReadFile("nats.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)
	start := strings.Index(text, "func (s *NATSSubscriber) broadcastServerHeartbeatPresence(")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(text[start+1:], "\nfunc ")
	require.Greater(t, end, 0)
	body := text[start : start+1+end]
	assert.Contains(t, body, "if mutationResult.reclaimed",
		"broadcastServerHeartbeatPresence must handle reclaimed soft-disconnected server participants")
	assert.Contains(t, body, "broadcastServerVoiceReclaimedHeartbeatContext(",
		"reclaimed server heartbeat participant must broadcast joined with reclaimed=true")
}

// TestMultiReplicaSoftDisconnectReplayMatch_SH17 proves SH-17:
//   - When a losing control-plane replica's UPDATE affects 0 rows on an unclean
//     voice.left, markServerVoiceSoftDisconnected and markPrivateVoiceSoftDisconnected
//     check for an already-applied matching unexpired soft-disconnect row and return
//     replayLocal=true (with applied=false) so local Hub v2 WS clients receive
//     soft_disconnected without re-mutating DB or triggering Rich Presence disconnects.
func TestMultiReplicaSoftDisconnectReplayMatch_SH17(t *testing.T) {
	source, err := os.ReadFile("nats.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)

	for _, pair := range []struct {
		loader string
		table  string
	}{
		{"func loadMatchingServerVoiceSoftDisconnectTx(", "FROM voice_participants"},
		{"func loadMatchingPrivateVoiceSoftDisconnectTx(", "FROM dm_voice_participants"},
	} {
		start := strings.Index(text, pair.loader)
		require.GreaterOrEqual(t, start, 0, "missing %s", pair.loader)
		end := strings.Index(text[start+1:], "\nfunc ")
		require.Greater(t, end, 0)
		body := text[start : start+1+end]
		assert.Contains(t, body, pair.table)
		assert.Contains(t, body, "disconnected_at IS NOT NULL")
		assert.Contains(t, body, "disconnect_expires_at > clock_timestamp()")
		assert.Contains(t, body, "lifecycle_event_at >= $3")
		assert.Contains(t, body, "lifecycle_event_at <= $3 + INTERVAL '1 microsecond'")
	}

	for _, handler := range []string{
		"func (s *NATSSubscriber) handleServerVoiceUncleanLeft(",
		"func (s *NATSSubscriber) handlePrivateVoiceUncleanLeftExact(",
		"func (s *NATSSubscriber) handlePrivateVoiceUncleanLeftLegacy(",
	} {
		start := strings.Index(text, handler)
		require.GreaterOrEqual(t, start, 0, "missing %s", handler)
		end := strings.Index(text[start+1:], "\nfunc ")
		require.Greater(t, end, 0)
		body := text[start : start+1+end]
		assert.Contains(t, body, "markResult.replayLocal",
			"%s must replay matching soft_disconnected broadcast on losing replica", handler)
	}
}
