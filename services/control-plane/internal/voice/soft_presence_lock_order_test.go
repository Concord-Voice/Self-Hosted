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
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type lockOrderProbeConnector struct {
	mu          sync.Mutex
	events      []string
	userExists  bool
	userID      uuid.UUID
	rowExists   bool
	commitCount int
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
	case strings.Contains(query, "DELETE FROM dm_voice_participants"):
		if !c.probe.rowExists {
			return &lockOrderProbeRows{columns: []string{"disconnected_at"}, done: true}, nil
		}
		return &lockOrderProbeRows{
			columns: []string{"disconnected_at"},
			values:  []driver.Value{time.Now().UTC()},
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
	done    bool
}

func (r *lockOrderProbeRows) Columns() []string { return r.columns }
func (*lockOrderProbeRows) Close() error        { return nil }
func (r *lockOrderProbeRows) Next(dest []driver.Value) error {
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
