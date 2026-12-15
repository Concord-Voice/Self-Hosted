package rbac_test

// #452 §7.1 cleanup runner tests (plan Task 1.13 and the B4b review
// carry-overs). Every test drives the runner through its exported surface,
// StartAdministratorOverrideCleanupAfter, and reads what it did from durable
// state (override rows, key_revocations, channel_keys, audit_log), the
// permission cache, the WebSocket and the runner's own JSON log. Each pass
// ends in exactly one outcome log line, which is how a test knows which
// channels a pass cleaned, found empty or failed.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const (
	cleanupBit62    = int64(rbac.PermAdministrator)
	cleanupViewText = int64(rbac.PermViewTextChannels)

	msgCleanupComplete     = "admin_override_cleanup_complete"
	msgCleanupPassFinished = "Administrator override cleanup pass finished"
	msgCleanupOtherRunner  = "Administrator override cleanup is running on another instance; retrying on the next pass"
	msgCleanupUnlockFailed = "Administrator override cleanup unlock failed; discarding its connection"
	msgCleanupCloseFailed  = "Administrator override cleanup lock connection close failed"
	msgCleanupAuditFailed  = "Administrator override cleanup audit failed"

	auditActionAdminRevoked = "channel_override_administrator_revoked"

	// cleanupDiscoveryFragment is unique to the runner's discovery query.
	cleanupDiscoveryFragment = "SELECT DISTINCT c.server_id::text, o.channel_id::text"

	// cleanupPassTimeout bounds one pass. The longest pass under test waits
	// out the 30 s transaction budget.
	cleanupPassTimeout = 90 * time.Second
	cleanupFrameWait   = 5 * time.Second
	cleanupFrameQuiet  = 600 * time.Millisecond
)

// cleanupPassOutcomes are the log lines a pass ends with, one per pass.
var cleanupPassOutcomes = map[string]bool{
	msgCleanupComplete:                                true,
	msgCleanupPassFinished:                            true,
	msgCleanupOtherRunner:                             true,
	"Administrator override cleanup discovery failed": true,
	"Administrator override cleanup lock failed":      true,
	"Administrator override cleanup could not reserve its lock connection": true,
}

// cleanupRunner is one RBAC handler with its own JSON log, as one control
// plane instance would hold it.
type cleanupRunner struct {
	h        *rbac.Handler
	logs     *testhelpers.SyncBuffer
	cache    *rbac.PermissionCache
	resolver *rbac.Resolver
}

func newCleanupRunner(t *testing.T, ts *testhelpers.TestServer, db *sql.DB) *cleanupRunner {
	t.Helper()
	logs := &testhelpers.SyncBuffer{}
	log := logger.NewJSON(logs)
	cache := rbac.NewPermissionCache(ts.Redis)
	resolver := rbac.NewResolver(db, cache, log)
	h := rbac.NewHandler(db, log, ts.Redis, ts.Hub, resolver, cache, rbac.NewAuditWriter(db, log))
	return &cleanupRunner{h: h, logs: logs, cache: cache, resolver: resolver}
}

func (r *cleanupRunner) entries(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(r.logs.String(), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry), "log line %q", line)
		out = append(out, entry)
	}
	return out
}

func (r *cleanupRunner) withMsg(t *testing.T, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, e := range r.entries(t) {
		if e["msg"] == msg {
			out = append(out, e)
		}
	}
	return out
}

func (r *cleanupRunner) outcomes(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, e := range r.entries(t) {
		if msg, _ := e["msg"].(string); cleanupPassOutcomes[msg] {
			out = append(out, e)
		}
	}
	return out
}

func (r *cleanupRunner) failureClasses(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, e := range r.entries(t) {
		if fc, ok := e["failure_class"].(string); ok {
			out = append(out, fc)
		}
	}
	return out
}

// awaitOutcome waits for outcome number n (0-based) of this runner's log.
func (r *cleanupRunner) awaitOutcome(t *testing.T, n int, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		// Count by substring first: a pass that never ends (a mutant) can
		// grow the log without bound, and parsing it on every poll would not.
		if r.outcomeCount() > n {
			return r.outcomes(t)[n]
		}
		if time.Now().After(deadline) {
			require.FailNow(t, "no pass outcome", "outcome %d did not arrive within %s", n, timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *cleanupRunner) outcomeCount() int {
	raw := r.logs.String()
	n := 0
	for msg := range cleanupPassOutcomes {
		n += strings.Count(raw, `"msg":"`+msg+`"`)
	}
	return n
}

// runPass runs exactly one pass: it starts the runner with no first delay and
// an hour's interval, waits for the pass's outcome line, then stops it.
func (r *cleanupRunner) runPass(t *testing.T) map[string]any {
	t.Helper()
	before := len(r.outcomes(t))
	ctx, cancel := context.WithCancel(context.Background())
	wait := rbac.StartAdministratorOverrideCleanupAfter(ctx, r.h, 0, time.Hour)
	defer func() {
		cancel()
		wait()
	}()
	return r.awaitOutcome(t, before, cleanupPassTimeout)
}

// requirePassCounts asserts a "pass finished" outcome and its three counts.
func requirePassCounts(t *testing.T, outcome map[string]any, found, cleaned, failed int) {
	t.Helper()
	require.Equal(t, msgCleanupPassFinished, outcome["msg"], "outcome %v", outcome)
	assert.EqualValues(t, found, outcome["channels_found"], "channels_found")
	assert.EqualValues(t, cleaned, outcome["channels_cleaned"], "channels_cleaned")
	assert.EqualValues(t, failed, outcome["channels_failed"], "channels_failed")
}

// cleanupFixture is a server whose owner and member both hold a durable key
// on a text channel.
type cleanupFixture struct {
	ts        *testhelpers.TestServer
	owner     testhelpers.TestUser
	member    testhelpers.TestUser
	serverID  string
	channelID string
}

func newCleanupFixture(t *testing.T) *cleanupFixture {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	// The shared database is truncated only on cleanup, so a run killed
	// mid-test leaves its rows (and this file's fault trigger) for the next
	// one. Every pass here is global, so start each test from empty.
	require.NoError(t, testhelpers.TruncateAllTables(testhelpers.AdminDB(t)))
	dropCleanupFaultTrigger(testhelpers.AdminDB(t))
	owner := ts.CreateTestUser(t, "cleanupowner")
	member := ts.CreateTestUser(t, "cleanupmember")
	serverID := ts.CreateTestServer(t, owner.ID, "Cleanup Server")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	f := &cleanupFixture{ts: ts, owner: owner, member: member, serverID: serverID}
	f.channelID = f.textChannel(t, "cleanup-text")
	return f
}

// dropCleanupFaultTrigger removes the key_revocations fault trigger that
// TestCleanup_CancelMidTxCommitsNothing installs. TRUNCATE leaves DDL behind.
func dropCleanupFaultTrigger(db *sql.DB) {
	_, _ = db.Exec(`DROP TRIGGER IF EXISTS concord_test_452_refuse_key_revocation ON key_revocations`)
	_, _ = db.Exec(`DROP FUNCTION IF EXISTS concord_test_452_refuse_key_revocation()`)
}

func (f *cleanupFixture) textChannel(t *testing.T, name string) string {
	t.Helper()
	channelID := f.ts.CreateTestChannel(t, f.serverID, name)
	f.holdKey(t, channelID, f.owner.ID)
	f.holdKey(t, channelID, f.member.ID)
	return channelID
}

func (f *cleanupFixture) holdKey(t *testing.T, channelID, userID string) {
	t.Helper()
	_, err := f.ts.DB.Exec(
		`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'a2V5', 1)`,
		channelID, userID)
	require.NoError(t, err)
}

// legacyRow seeds a bit-62 row through testhelpers.CreateLegacyChannelOverride
// and returns its id.
func (f *cleanupFixture) legacyRow(t *testing.T, channelID, targetType, targetID string, allow, deny int64) string {
	t.Helper()
	f.ts.CreateLegacyChannelOverride(t, channelID, targetType, targetID, allow, deny)
	var id string
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`,
		channelID, targetType, targetID).Scan(&id))
	return id
}

// legacyMoveGrantRow seeds a move_granted temporary user row carrying bit 62.
// CreateLegacyChannelOverride cannot set the temporary columns, so this
// inserts the row itself through testhelpers' WithNoAdminChecksDropped.
func (f *cleanupFixture) legacyMoveGrantRow(t *testing.T, channelID, userID string, allow int64) string {
	t.Helper()
	id := uuid.NewString()
	f.ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO channel_permission_overrides
				(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
			VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`,
			id, channelID, userID, allow)
		if err != nil {
			return fmt.Errorf("failed to create legacy move-grant row: %w", err)
		}
		return nil
	})
	return id
}

type queryRower interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}

func overrideBits(t *testing.T, q queryRower, id string) (allow, deny int64) {
	t.Helper()
	allow, deny, _ = overrideRowState(t, q, id)
	return allow, deny
}

type revocationRecord struct {
	revokedEpoch, successorEpoch int
	reason                       string
	revokedBy                    sql.NullString
}

func revocations(t *testing.T, q queryRower, channelID string) []revocationRecord {
	t.Helper()
	rows, err := q.Query(`
		SELECT revoked_epoch, successor_epoch, reason, revoked_by::text
		FROM key_revocations WHERE channel_id = $1 ORDER BY revoked_epoch`, channelID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []revocationRecord
	for rows.Next() {
		var r revocationRecord
		require.NoError(t, rows.Scan(&r.revokedEpoch, &r.successorEpoch, &r.reason, &r.revokedBy))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

func keyHolders(t *testing.T, q queryRower, channelID string) []string {
	t.Helper()
	rows, err := q.Query(`SELECT user_id::text FROM channel_keys WHERE channel_id = $1 ORDER BY user_id`, channelID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	out := []string{}
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		out = append(out, id)
	}
	require.NoError(t, rows.Err())
	return out
}

type adminAuditRow struct {
	actorID  sql.NullString
	target   string
	targetID string
	metadata map[string]any
}

func adminAuditRows(t *testing.T, db *sql.DB, serverID string) []adminAuditRow {
	t.Helper()
	rows, err := db.Query(`
		SELECT actor_id::text, target_type, target_id::text, metadata
		FROM audit_log WHERE server_id = $1 AND action = $2
		ORDER BY metadata->>'override_id'`, serverID, auditActionAdminRevoked)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []adminAuditRow
	for rows.Next() {
		var (
			r   adminAuditRow
			raw []byte
		)
		require.NoError(t, rows.Scan(&r.actorID, &r.target, &r.targetID, &raw))
		require.NoError(t, json.Unmarshal(raw, &r.metadata))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

// requireAdminAudit asserts one cleanup-runner audit row's every field: a NULL
// actor and cause cleanup_runner (D-P11). Bitfields are decimal strings
// (auditMetadataForStorage).
func requireAdminAudit(t *testing.T, row adminAuditRow, overrideID, channelID, targetType, targetID string,
	allowBefore, denyBefore, allow, deny int64, channelDeleted bool,
) {
	t.Helper()
	requireAdminAuditBy(t, row, nil, string(rbac.StripCauseCleanupRunner), overrideID, channelID, targetType, targetID,
		allowBefore, denyBefore, allow, deny, channelDeleted)
}

// requireAdminAuditBy is requireAdminAudit with the expected actor and cause:
// nil and cleanup_runner for the runner (D-P11), the acting user and the
// writer's own cause for every interactive writer (Phase 4 M5), role writers
// included. The row is a rewrite, not a delete: override_deleted is false.
func requireAdminAuditBy(t *testing.T, row adminAuditRow, actorID *string, cause string,
	overrideID, channelID, targetType, targetID string,
	allowBefore, denyBefore, allow, deny int64, channelDeleted bool,
) {
	t.Helper()
	requireAdminAuditRow(t, row, actorID, channelID, map[string]any{
		"override_id":      overrideID,
		"target_type":      targetType,
		"target_id":        targetID,
		"allow_before":     itoa(allowBefore),
		"deny_before":      itoa(denyBefore),
		"allow":            itoa(allow),
		"deny":             itoa(deny),
		"channel_deleted":  channelDeleted,
		"override_deleted": false,
		"cause":            cause,
	})
}

// requireAdminAuditDeletedBy is requireAdminAuditBy for a row the writer
// stripped and then deleted: it reads override_deleted true and zero final bits.
func requireAdminAuditDeletedBy(t *testing.T, row adminAuditRow, actorID *string, cause string,
	overrideID, channelID, targetType, targetID string, allowBefore, denyBefore int64,
) {
	t.Helper()
	requireAdminAuditRow(t, row, actorID, channelID, map[string]any{
		"override_id":      overrideID,
		"target_type":      targetType,
		"target_id":        targetID,
		"allow_before":     itoa(allowBefore),
		"deny_before":      itoa(denyBefore),
		"allow":            "0",
		"deny":             "0",
		"channel_deleted":  false,
		"override_deleted": true,
		"cause":            cause,
	})
}

// requireAdminAuditRow asserts the actor, the channel target and the whole
// metadata of one audit row.
func requireAdminAuditRow(t *testing.T, row adminAuditRow, actorID *string, channelID string, metadata map[string]any) {
	t.Helper()
	if actorID == nil {
		assert.False(t, row.actorID.Valid, "audited with a NULL actor (D-P11), got %q", row.actorID.String)
	} else {
		assert.Equal(t, sql.NullString{String: *actorID, Valid: true}, row.actorID, "audited with the acting user")
	}
	assert.Equal(t, "channel", row.target)
	assert.Equal(t, channelID, row.targetID)
	assert.Equal(t, metadata, row.metadata)
}

func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}

// cleanupFrames reads one user's control WebSocket on a goroutine.
type cleanupFrames struct {
	frames chan string
}

// dialCleanupFrames connects as u and returns once the socket is registered:
// the hub answers a malformed subscribe only after it has the client, and
// handles one client's frames in order.
func dialCleanupFrames(t *testing.T, ts *testhelpers.TestServer, u testhelpers.TestUser) *cleanupFrames {
	t.Helper()
	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+u.AccessToken)
	client, resp, err := websocket.DefaultDialer.Dial("ws"+wsServer.URL[len("http"):]+"/api/v1/ws", headers)
	require.NoError(t, err)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.SetReadDeadline(time.Now().Add(cleanupFrameWait)))
	require.NoError(t, client.WriteJSON(map[string]any{
		"type": "subscribe_server", "data": map[string]any{"server_id": "not-a-uuid"},
	}))
	for {
		var frame map[string]any
		require.NoError(t, client.ReadJSON(&frame), "the registration barrier must answer")
		if frame["type"] == "error" {
			break
		}
	}
	require.NoError(t, client.SetReadDeadline(time.Time{}))
	cf := &cleanupFrames{frames: make(chan string, 256)}
	go func() {
		for {
			_, raw, err := client.ReadMessage()
			if err != nil {
				close(cf.frames)
				return
			}
			select {
			case cf.frames <- string(raw):
			default:
			}
		}
	}()
	return cf
}

func cleanupFrameType(raw string) string {
	var f struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal([]byte(raw), &f)
	return f.Type
}

// next waits for one frame of typ and returns its data object.
func (c *cleanupFrames) next(t *testing.T, typ string) map[string]any {
	t.Helper()
	deadline := time.After(cleanupFrameWait)
	for {
		select {
		case raw, ok := <-c.frames:
			require.True(t, ok, "the connection closed before a %s frame arrived", typ)
			if cleanupFrameType(raw) != typ {
				continue
			}
			var f struct {
				Data map[string]any `json:"data"`
			}
			require.NoError(t, json.Unmarshal([]byte(raw), &f))
			return f.Data
		case <-deadline:
			require.FailNow(t, "no frame arrived", "type %s", typ)
		}
	}
}

// none asserts that no frame of typ arrives while the connection stays open
// for the whole quiet window. A closed connection fails: it observed nothing.
func (c *cleanupFrames) none(t *testing.T, typ string) {
	t.Helper()
	window := time.After(cleanupFrameQuiet)
	for {
		select {
		case raw, ok := <-c.frames:
			require.True(t, ok, "the observer closed inside the quiet window, so it proves nothing")
			require.NotEqual(t, typ, cleanupFrameType(raw), "unexpected %s frame: %s", typ, raw)
		case <-window:
			return
		}
	}
}

// waitForLockWaiter waits until a backend is blocked on a lock while running
// a statement containing fragment.
func waitForLockWaiter(t *testing.T, db *sql.DB, fragment string) {
	t.Helper()
	require.Eventually(t, func() bool {
		var n int
		err := db.QueryRow(`
			SELECT COUNT(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND position($1 in query) > 0`, fragment).Scan(&n)
		return err == nil && n > 0
	}, 60*time.Second, 20*time.Millisecond, "no backend waited on a lock in %q", fragment)
}

// cleanupAdvisoryKey derives the runner's single-flight key from the domain
// string the spec names, independently of the production derivation.
func cleanupAdvisoryKey() int64 {
	digest := sha256.Sum256([]byte("rbac_admin_override_cleanup\x00"))
	return int64(binary.BigEndian.Uint64(digest[:8])) //nolint:gosec // bit-preserving conversion, as production does
}

// cleanupLockHeldWhere matches a granted cleanup advisory lock, given the
// key's high and low 32 bits as $1 and $2. An advisory lock is scoped to its
// database, so the predicate names this one: another database on the same
// server can hold the same key.
const cleanupLockHeldWhere = `
	WHERE locktype = 'advisory' AND granted AND objsubid = 1
	  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
	  AND classid::bigint = $1 AND objid::bigint = $2`

func cleanupAdvisoryLockHolders(t *testing.T, db *sql.DB) int {
	t.Helper()
	key := uint64(cleanupAdvisoryKey()) //nolint:gosec // bit-preserving
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM pg_locks`+cleanupLockHeldWhere,
		int64(key>>32), int64(key&0xffffffff)).Scan(&n)) //nolint:gosec // 32-bit halves fit
	return n
}

// fakePlan and fakePresence are a PresenceRecheck seam (rbac.SetPresenceRecheck).
type fakePlan struct{ work bool }

func (p fakePlan) HasWork() bool { return p.work }

type fakePresence struct {
	executeDelay time.Duration
	failChannels map[string]bool
	// onExecute, when set, runs at the start of Execute, which the
	// post-commit completion calls.
	onExecute func()
	executed  atomic.Int32
	abandoned atomic.Int32
}

func (p *fakePresence) PrepareCapture(_ context.Context, _ string, channelIDs []string, _ *string) (rbac.PresenceRecheckPlan, error) {
	for _, id := range channelIDs {
		if p.failChannels[id] {
			return nil, errors.New("injected capture failure")
		}
	}
	return fakePlan{work: p.executeDelay > 0}, nil
}

func (*fakePresence) CaptureVisibility(context.Context, *sql.Tx, rbac.PresenceRecheckPlan) error {
	return nil
}

func (p *fakePresence) Execute(rbac.PresenceRecheckPlan) {
	if p.onExecute != nil {
		p.onExecute()
	}
	time.Sleep(p.executeDelay)
	p.executed.Add(1)
}

func (p *fakePresence) Abandon(rbac.PresenceRecheckPlan, string) { p.abandoned.Add(1) }

// --- Task 1.13 tests -------------------------------------------------------

// A member whose only grant on the channel was a legacy bit-62 allow (the Go
// engine read it as Administrator; SQL visibility never did, I8) loses VIEW
// when the strip removes it. The strip, the key revocation and the purge commit
// in ONE transaction with a NULL revoked_by; after it, the audit row, the cache
// invalidation and the channel_access_revoked frame follow.
func TestCleanup_MemberLosesViewRevokedInSameTx(t *testing.T) {
	f := newCleanupFixture(t)
	ctx := context.Background()
	overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	before, err := r.resolver.ResolveEffectivePermissionsFresh(ctx, f.serverID, f.member.ID, f.channelID)
	require.NoError(t, err)
	require.True(t, before.Has(rbac.PermViewTextChannels),
		"precondition: the Go engine reads the legacy bit-62 allow as VIEW")
	testhelpers.PublishPermissionCache(t, f.ts.Redis, f.serverID, f.member.ID, f.channelID, before)
	_, cached, _ := r.cache.Get(ctx, f.serverID, f.member.ID, f.channelID)
	require.True(t, cached, "precondition: the member's channel permissions are cached")
	frames := dialCleanupFrames(t, f.ts, f.member)

	var (
		mu                sync.Mutex
		committed         bool
		poolSeen, txSeen  cleanupSnapshot
		poolErr, txErr    error
		commitInvocations int
	)
	rbac.SetAuthorityCommitForTest(r.h, func(tx *sql.Tx) error {
		mu.Lock()
		defer mu.Unlock()
		commitInvocations++
		// Just before COMMIT: the transaction sees its own strip, revocation
		// and purge; every other connection still sees none of them.
		txSeen, txErr = takeSnapshot(tx, overrideID, f.channelID, f.member.ID)
		poolSeen, poolErr = takeSnapshot(f.ts.DB, overrideID, f.channelID, f.member.ID)
		err := tx.Commit()
		committed = err == nil
		return err
	})

	requirePassCounts(t, r.runPass(t), 1, 1, 0)

	mu.Lock()
	require.Equal(t, 1, commitInvocations)
	require.True(t, committed)
	require.NoError(t, txErr)
	require.NoError(t, poolErr)
	assert.Equal(t, cleanupSnapshot{allow: 0, deny: cleanupViewText, revocations: 1, memberKeys: 0}, txSeen,
		"strip, revocation and purge are all inside the one transaction")
	assert.Equal(t, cleanupSnapshot{allow: cleanupBit62, deny: cleanupViewText, revocations: 0, memberKeys: 1}, poolSeen,
		"none of them is visible outside it before COMMIT")
	mu.Unlock()

	allow, deny := overrideBits(t, f.ts.DB, overrideID)
	assert.Equal(t, int64(0), allow, "bit 62 left the allow")
	assert.Equal(t, cleanupViewText, deny, "the non-62 deny is kept")
	assert.Equal(t, []revocationRecord{{revokedEpoch: 1, successorEpoch: 2, reason: "permission_revocation"}},
		revocations(t, f.ts.DB, f.channelID), "one rotation, system actor: revoked_by IS NULL")
	assert.Equal(t, []string{f.owner.ID}, keyHolders(t, f.ts.DB, f.channelID),
		"the member's durable key is purged and the owner's kept")

	audit := adminAuditRows(t, f.ts.DB, f.serverID)
	require.Len(t, audit, 1)
	requireAdminAudit(t, audit[0], overrideID, f.channelID, "user", f.member.ID,
		cleanupBit62, cleanupViewText, 0, cleanupViewText, false)

	_, cached, _ = r.cache.Get(ctx, f.serverID, f.member.ID, f.channelID)
	assert.False(t, cached, "the channel's permission cache is invalidated")

	assert.Equal(t, map[string]any{
		"channel_id": f.channelID,
		"server_id":  f.serverID,
		"reason":     "permission_revocation",
	}, frames.next(t, "channel_access_revoked"))

	after, err := r.resolver.ResolveEffectivePermissionsFresh(ctx, f.serverID, f.member.ID, f.channelID)
	require.NoError(t, err)
	assert.False(t, after.Has(rbac.PermViewTextChannels), "the member lost VIEW")
	assert.Empty(t, r.failureClasses(t))
}

// cleanupSnapshot is what one connection sees of a member-loses-VIEW channel.
type cleanupSnapshot struct {
	allow, deny             int64
	revocations, memberKeys int
}

// takeSnapshot reads without testing.T so it can run on the runner's goroutine.
func takeSnapshot(q queryRower, overrideID, channelID, memberID string) (cleanupSnapshot, error) {
	var s cleanupSnapshot
	if err := q.QueryRow(`SELECT allow, deny FROM channel_permission_overrides WHERE id = $1`, overrideID).
		Scan(&s.allow, &s.deny); err != nil {
		return s, err
	}
	if err := q.QueryRow(`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, channelID).
		Scan(&s.revocations); err != nil {
		return s, err
	}
	err := q.QueryRow(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, channelID, memberID).
		Scan(&s.memberKeys)
	return s, err
}

// A strip that removes no VIEW still rotates the channel exactly once, purges
// no key and sends no access-revoked frame. It also masks the row to its
// channel's type set (D-M11): a voice-only bit on a text channel goes too.
func TestCleanup_NoViewLossRotatesOnce(t *testing.T) {
	f := newCleanupFixture(t)
	ctx := context.Background()
	send := int64(rbac.PermSendMessages)
	join := int64(rbac.PermJoinVoice)
	overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62|join|send, 0)
	r := newCleanupRunner(t, f.ts, f.ts.DB)
	frames := dialCleanupFrames(t, f.ts, f.member)

	requirePassCounts(t, r.runPass(t), 1, 1, 0)

	allow, deny := overrideBits(t, f.ts.DB, overrideID)
	assert.Equal(t, send, allow, "bit 62 and the voice-only Join Voice leave a text channel's row")
	assert.Equal(t, int64(0), deny)
	assert.Equal(t, []revocationRecord{{revokedEpoch: 1, successorEpoch: 2, reason: "permission_revocation"}},
		revocations(t, f.ts.DB, f.channelID), "exactly one successor epoch")
	holders := []string{f.owner.ID, f.member.ID}
	sort.Strings(holders)
	assert.Equal(t, holders, keyHolders(t, f.ts.DB, f.channelID), "no viewer lost a key")
	frames.none(t, "channel_access_revoked")

	audit := adminAuditRows(t, f.ts.DB, f.serverID)
	require.Len(t, audit, 1)
	requireAdminAudit(t, audit[0], overrideID, f.channelID, "user", f.member.ID,
		cleanupBit62|join|send, 0, send, 0, false)

	perms, err := r.resolver.ResolveEffectivePermissionsFresh(ctx, f.serverID, f.member.ID, f.channelID)
	require.NoError(t, err)
	assert.True(t, perms.Has(rbac.PermViewTextChannels), "the member keeps VIEW through @all")
}

// The pass after a cleaning pass finds nothing: it rotates nothing, audits
// nothing, and ends the runner with one admin_override_cleanup_complete.
func TestCleanup_SecondPassNoRotation(t *testing.T) {
	f := newCleanupFixture(t)
	overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, 0)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	requirePassCounts(t, r.runPass(t), 1, 1, 0)
	require.Len(t, revocations(t, f.ts.DB, f.channelID), 1, "CONTROL: the first pass rotates once")
	require.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 1)

	second := r.runPass(t)
	assert.Equal(t, msgCleanupComplete, second["msg"], "the second pass finds no channel")
	assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1, "the second pass does no rotation")
	assert.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 1, "and writes no audit row")
	allow, deny := overrideBits(t, f.ts.DB, overrideID)
	assert.Equal(t, [2]int64{0, 0}, [2]int64{allow, deny})
	assert.Len(t, r.withMsg(t, msgCleanupComplete), 1)
}

// A role's bit-62 allow masked by a user's bit-62 deny (I7) is cleaned
// together: allow and deny leave in the same UPDATE, so no committed state and
// no in-transaction state ever has the allow without the deny.
func TestCleanup_RoleAllow62UserDeny62_NoSuperuserWindow(t *testing.T) {
	f := newCleanupFixture(t)
	ctx := context.Background()
	roleID := f.ts.CreateTestRole(t, f.serverID, "legacy-admin-channel", 1, 0)
	f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, roleID)
	roleRow := f.legacyRow(t, f.channelID, "role", roleID, cleanupBit62, 0)
	userRow := f.legacyRow(t, f.channelID, "user", f.member.ID, 0, cleanupBit62)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	before, err := r.resolver.ResolveEffectivePermissionsFresh(ctx, f.serverID, f.member.ID, f.channelID)
	require.NoError(t, err)
	require.Zero(t, before&rbac.PermAdministrator, "precondition: the user deny masks the role allow")

	// A poller resolves the member's permissions for the whole pass.
	poller := startAdminPoller(t, r.resolver, f.serverID, f.member.ID, f.channelID)

	type rowPair struct{ roleAllow, roleDeny, userAllow, userDeny int64 }
	read := func(q queryRower) (rowPair, error) {
		var p rowPair
		if err := q.QueryRow(`SELECT allow, deny FROM channel_permission_overrides WHERE id = $1`, roleRow).
			Scan(&p.roleAllow, &p.roleDeny); err != nil {
			return p, err
		}
		err := q.QueryRow(`SELECT allow, deny FROM channel_permission_overrides WHERE id = $1`, userRow).
			Scan(&p.userAllow, &p.userDeny)
		return p, err
	}
	var (
		mu             sync.Mutex
		inTx, outside  rowPair
		inErr, outErr  error
		commitObserved bool
	)
	rbac.SetAuthorityCommitForTest(r.h, func(tx *sql.Tx) error {
		mu.Lock()
		inTx, inErr = read(tx)
		outside, outErr = read(f.ts.DB)
		commitObserved = true
		mu.Unlock()
		return tx.Commit()
	})

	requirePassCounts(t, r.runPass(t), 1, 1, 0)
	poller.finish(t)

	mu.Lock()
	require.True(t, commitObserved)
	require.NoError(t, inErr)
	require.NoError(t, outErr)
	assert.Equal(t, rowPair{}, inTx, "inside the transaction both rows lose bit 62 together")
	assert.Equal(t, rowPair{roleAllow: cleanupBit62, userDeny: cleanupBit62}, outside,
		"outside it, both keep it until COMMIT")
	mu.Unlock()

	after, err := r.resolver.ResolveEffectivePermissionsFresh(ctx, f.serverID, f.member.ID, f.channelID)
	require.NoError(t, err)
	assert.Zero(t, after&rbac.PermAdministrator, "no superuser after the commit")
	assert.Equal(t, before, after, "the member's effective set is unchanged")

	audit := adminAuditByOverride(t, f.ts.DB, f.serverID)
	require.Len(t, audit, 2)
	requireAdminAudit(t, audit[roleRow], roleRow, f.channelID, "role", roleID, cleanupBit62, 0, 0, 0, false)
	requireAdminAudit(t, audit[userRow], userRow, f.channelID, "user", f.member.ID, 0, cleanupBit62, 0, 0, false)
}

// Two runners clean a channel once. The single-flight lock keeps a second
// runner out; and when two transactions still race on one channel (the lock is
// not what correctness rests on), the second re-reads under the visibility
// lock, finds nothing and rotates nothing.
func TestCleanup_TwoRunnersOneRotation(t *testing.T) {
	t.Run("a runner holding the single-flight lock keeps the other out", func(t *testing.T) {
		f := newCleanupFixture(t)
		overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, 0)
		r := newCleanupRunner(t, f.ts, f.ts.DB)

		// The lock is held on a pool of its own, closed on cleanup, so a
		// failure before the unlock below cannot leave a connection holding
		// the session lock in ts.DB's pool for the next test.
		lockDB, err := sql.Open("postgres", testdb.DatabaseURL())
		require.NoError(t, err)
		t.Cleanup(func() { _ = lockDB.Close() })
		conn, err := lockDB.Conn(context.Background())
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		// The key is derived here from the spec's domain string, so this also
		// pins "rbac_admin_override_cleanup\x00" and the derivation.
		_, err = conn.ExecContext(context.Background(), `SELECT pg_advisory_lock($1)`, cleanupAdvisoryKey())
		require.NoError(t, err)

		assert.Equal(t, msgCleanupOtherRunner, r.runPass(t)["msg"])
		allow, _ := overrideBits(t, f.ts.DB, overrideID)
		assert.Equal(t, cleanupBit62, allow, "the locked-out runner changes nothing")
		assert.Empty(t, revocations(t, f.ts.DB, f.channelID))

		var released bool
		require.NoError(t, conn.QueryRowContext(context.Background(),
			`SELECT pg_advisory_unlock($1)`, cleanupAdvisoryKey()).Scan(&released))
		require.True(t, released)
		requirePassCounts(t, r.runPass(t), 1, 1, 0)
		assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1, "CONTROL: the lock released, it cleans")
	})

	t.Run("two transactions racing on one channel rotate once", func(t *testing.T) {
		f := newCleanupFixture(t)
		overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, 0)
		a := newCleanupRunner(t, f.ts, f.ts.DB)
		hook, hookDB := stmthook.Open(t)
		b := newCleanupRunner(t, f.ts, hookDB)
		// B believes it holds the single-flight lock while A holds it.
		hook.ArmRowValue("pg_try_advisory_lock", 0, true)

		inCommit, release := make(chan struct{}), make(chan struct{})
		rbac.SetAuthorityCommitForTest(a.h, func(tx *sql.Tx) error {
			close(inCommit)
			select {
			case <-release:
			case <-time.After(cleanupPassTimeout):
			}
			return tx.Commit()
		})
		ctxA, cancelA := context.WithCancel(context.Background())
		waitA := rbac.StartAdministratorOverrideCleanupAfter(ctxA, a.h, 0, time.Hour)
		defer func() { cancelA(); waitA() }()
		select {
		case <-inCommit:
		case <-time.After(cleanupPassTimeout):
			require.FailNow(t, "runner A never reached COMMIT")
		}

		// A holds the visibility lock with its strip uncommitted. B's
		// discovery (pool, no lock) still sees the bit-62 row, and B's
		// transaction waits behind A's.
		ctxB, cancelB := context.WithCancel(context.Background())
		waitB := rbac.StartAdministratorOverrideCleanupAfter(ctxB, b.h, 0, time.Hour)
		defer func() { cancelB(); waitB() }()
		waitForLockWaiter(t, f.ts.DB, "pg_advisory_xact_lock")
		close(release)

		requirePassCounts(t, a.awaitOutcome(t, 0, cleanupPassTimeout), 1, 1, 0)
		requirePassCounts(t, b.awaitOutcome(t, 0, cleanupPassTimeout), 1, 0, 0)
		assert.Equal(t, 1, hook.RowValueHits(), "B's lock acquisition was forced")
		assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1, "one rotation for two transactions")
		assert.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 1, "and one audit row")
		allow, deny := overrideBits(t, f.ts.DB, overrideID)
		assert.Equal(t, [2]int64{0, 0}, [2]int64{allow, deny})
		assert.Empty(t, b.failureClasses(t), "B's empty transaction is not a failure")
	})
}

// A lost COMMIT acknowledgement fails closed: the channel counts as failed
// with failure_class admin_override_cleanup_commit_ambiguous, no success
// effect runs (no audit row, no access-revoked frame), and the idempotent
// fail-closed effect (cache invalidation) does. The next pass retries.
func TestCleanup_AmbiguousCommitFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		commits bool
	}{
		{name: "committed, acknowledgement lost", commits: true},
		{name: "rolled back, acknowledgement lost", commits: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCleanupFixture(t)
			ctx := context.Background()
			overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
			r := newCleanupRunner(t, f.ts, f.ts.DB)
			testhelpers.PublishPermissionCache(t, f.ts.Redis, f.serverID, f.member.ID, f.channelID, rbac.PermViewTextChannels)
			_, cached, _ := r.cache.Get(ctx, f.serverID, f.member.ID, f.channelID)
			require.True(t, cached, "precondition: the member's channel permissions are cached")
			frames := dialCleanupFrames(t, f.ts, f.member)
			rbac.SetAuthorityCommitForTest(r.h, func(tx *sql.Tx) error {
				if tc.commits {
					if err := tx.Commit(); err != nil {
						return err
					}
				} else if err := tx.Rollback(); err != nil {
					return err
				}
				return errors.New("authority commit acknowledgement lost")
			})

			requirePassCounts(t, r.runPass(t), 1, 0, 1)
			assert.Equal(t, []string{"admin_override_cleanup_commit_ambiguous"}, r.failureClasses(t))
			assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID), "no audit row for an unconfirmed commit")
			_, cached, _ = r.cache.Get(ctx, f.serverID, f.member.ID, f.channelID)
			assert.False(t, cached, "the fail-closed path invalidates the channel's cache")
			frames.none(t, "channel_access_revoked")

			allow, deny := overrideBits(t, f.ts.DB, overrideID)
			if tc.commits {
				assert.Equal(t, [2]int64{0, cleanupViewText}, [2]int64{allow, deny})
				assert.Equal(t, []revocationRecord{{revokedEpoch: 1, successorEpoch: 2, reason: "permission_revocation"}},
					revocations(t, f.ts.DB, f.channelID))
				assert.Equal(t, []string{f.owner.ID}, keyHolders(t, f.ts.DB, f.channelID))
			} else {
				assert.Equal(t, [2]int64{cleanupBit62, cleanupViewText}, [2]int64{allow, deny})
				assert.Empty(t, revocations(t, f.ts.DB, f.channelID))
				assert.Len(t, keyHolders(t, f.ts.DB, f.channelID), 2)
			}

			rbac.SetAuthorityCommitForTest(r.h, nil)
			next := r.runPass(t)
			if tc.commits {
				assert.Equal(t, msgCleanupComplete, next["msg"], "the committed strip leaves nothing to retry")
				assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1)
				return
			}
			requirePassCounts(t, next, 1, 1, 0)
			assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1, "the retry rotates once")
			assert.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 1, "and audits the strip")
		})
	}
}

// A move_granted temporary user row belongs to its lifecycle: the strip skips
// it and discovery ignores it, so a channel whose only bit-62 row is a move
// grant is never found and the runner can complete.
func TestCleanup_SkipsMoveGrantRow(t *testing.T) {
	f := newCleanupFixture(t)
	grantBits := cleanupBit62 | cleanupViewText
	onlyGrant := f.legacyMoveGrantRow(t, f.channelID, f.member.ID, grantBits)
	mixedChannel := f.textChannel(t, "cleanup-mixed")
	mixedGrant := f.legacyMoveGrantRow(t, mixedChannel, f.member.ID, grantBits)
	ownerRow := f.legacyRow(t, mixedChannel, "user", f.owner.ID, cleanupBit62, 0)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	requirePassCounts(t, r.runPass(t), 1, 1, 0)
	allow, _ := overrideBits(t, f.ts.DB, ownerRow)
	assert.Equal(t, int64(0), allow, "CONTROL: the ordinary row beside the grant is stripped")
	for name, id := range map[string]string{"grant-only channel": onlyGrant, "mixed channel": mixedGrant} {
		allow, deny := overrideBits(t, f.ts.DB, id)
		assert.Equal(t, [2]int64{grantBits, 0}, [2]int64{allow, deny}, "%s: the move grant is untouched", name)
	}
	assert.Empty(t, revocations(t, f.ts.DB, f.channelID), "the grant-only channel is never rotated")
	assert.Len(t, revocations(t, f.ts.DB, mixedChannel), 1)
	audit := adminAuditRows(t, f.ts.DB, f.serverID)
	require.Len(t, audit, 1)
	requireAdminAudit(t, audit[0], ownerRow, mixedChannel, "user", f.owner.ID, cleanupBit62, 0, 0, 0, false)

	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"],
		"the runner completes although two move grants still carry bit 62")
}

// Nothing a channel's transaction did survives its failure: an error after
// the strip, or the transaction budget running out mid-transaction, leaves the
// row, the keys and key_revocations as they were. A cancelled pass rolls back
// the channel it started (D-P23), atomically, and starts no other.
func TestCleanup_CancelMidTxCommitsNothing(t *testing.T) {
	requireUntouched := func(t *testing.T, f *cleanupFixture, channelID, overrideID string) {
		t.Helper()
		allow, deny := overrideBits(t, f.ts.DB, overrideID)
		assert.Equal(t, [2]int64{cleanupBit62, cleanupViewText}, [2]int64{allow, deny}, "the strip rolled back")
		assert.Empty(t, revocations(t, f.ts.DB, channelID), "no revocation committed")
		assert.Len(t, keyHolders(t, f.ts.DB, channelID), 2, "no key purged")
	}

	t.Run("an error after the strip rolls the strip back", func(t *testing.T) {
		f := newCleanupFixture(t)
		overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		// The fence inserts key_revocations after the strip's UPDATE.
		_, err := testhelpers.AdminDB(t).Exec(`
			CREATE FUNCTION concord_test_452_refuse_key_revocation() RETURNS trigger
			LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected key revocation failure'; END $$`)
		require.NoError(t, err)
		dropTrigger := func() { dropCleanupFaultTrigger(testhelpers.AdminDB(t)) }
		t.Cleanup(dropTrigger)
		_, err = testhelpers.AdminDB(t).Exec(`
			CREATE TRIGGER concord_test_452_refuse_key_revocation BEFORE INSERT ON key_revocations
			FOR EACH ROW EXECUTE FUNCTION concord_test_452_refuse_key_revocation()`)
		require.NoError(t, err)

		requirePassCounts(t, r.runPass(t), 1, 0, 1)
		assert.Equal(t, []string{"admin_override_cleanup_write"}, r.failureClasses(t))
		requireUntouched(t, f, f.channelID, overrideID)
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))

		dropTrigger()
		requirePassCounts(t, r.runPass(t), 1, 1, 0)
		assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1, "CONTROL: the retry commits")
	})

	t.Run("the transaction budget expiring mid-transaction commits nothing", func(t *testing.T) {
		f := newCleanupFixture(t)
		overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		blocker, err := f.ts.DB.Begin()
		require.NoError(t, err)
		defer func() { _ = blocker.Rollback() }()
		var one int
		require.NoError(t, blocker.QueryRow(
			`SELECT 1 FROM channel_keys WHERE channel_id = $1 AND user_id = $2 FOR UPDATE`,
			f.channelID, f.member.ID).Scan(&one))

		start := time.Now()
		ctx, cancel := context.WithCancel(context.Background())
		wait := rbac.StartAdministratorOverrideCleanupAfter(ctx, r.h, 0, time.Hour)
		defer func() { cancel(); wait() }()
		// The purge is the fence's last statement, after the strip.
		waitForLockWaiter(t, f.ts.DB, "DELETE FROM channel_keys")
		outcome := r.awaitOutcome(t, 0, cleanupPassTimeout)
		elapsed := time.Since(start)
		require.NoError(t, blocker.Rollback())

		requirePassCounts(t, outcome, 1, 0, 1)
		assert.Equal(t, []string{"admin_override_cleanup_write"}, r.failureClasses(t))
		assert.GreaterOrEqual(t, elapsed, 29*time.Second, "the channel ran until its 30 s budget")
		// A 40 s or longer budget fails here. The slack above 30 s is the
		// pass's own work around the transaction.
		assert.Less(t, elapsed, 40*time.Second, "and no longer")
		requireUntouched(t, f, f.channelID, overrideID)
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))
	})

	t.Run("a cancelled pass rolls back the started channel and starts no other", func(t *testing.T) {
		f := newCleanupFixture(t)
		second := f.textChannel(t, "cleanup-second")
		channels := []string{f.channelID, second}
		sort.Strings(channels) // discovery order
		rows := map[string]string{}
		for _, ch := range channels {
			rows[ch] = f.legacyRow(t, ch, "user", f.member.ID, cleanupBit62, cleanupViewText)
		}
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		blocker, err := f.ts.DB.Begin()
		require.NoError(t, err)
		defer func() { _ = blocker.Rollback() }()
		var one int
		require.NoError(t, blocker.QueryRow(
			`SELECT 1 FROM channel_keys WHERE channel_id = $1 AND user_id = $2 FOR UPDATE`,
			channels[0], f.member.ID).Scan(&one))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		wait := rbac.StartAdministratorOverrideCleanupAfter(ctx, r.h, 0, time.Hour)
		waitForLockWaiter(t, f.ts.DB, "DELETE FROM channel_keys")
		cancel()
		// The blocker stays held until the runner has stopped: the started
		// channel must give up its row-lock wait on the cancellation alone
		// (D-P23), not on the blocker letting the purge through.
		done := make(chan struct{})
		go func() { wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(rbac.AdministratorOverrideCleanupStopWait):
			require.FailNow(t, "the cancelled runner did not stop while its channel waited on a row lock")
		}
		require.NoError(t, blocker.Rollback())

		requireUntouched(t, f, channels[0], rows[channels[0]])
		requireUntouched(t, f, channels[1], rows[channels[1]])
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID), "a rolled-back channel writes no audit row")
		assert.Empty(t, r.outcomes(t), "a cancelled pass logs no outcome")
		assert.Empty(t, r.failureClasses(t), "a shutdown stop is not a failure")

		requirePassCounts(t, r.runPass(t), 2, 2, 0)
		assert.Len(t, revocations(t, f.ts.DB, channels[0]), 1, "CONTROL: the next pass cleans the stopped channel")
	})
}

// D-P23: shutdown stops a channel that has not committed. Another session
// holds the server visibility advisory lock, so the runner's channel waits on
// it inside its transaction. Cancelling the runner returns within 2 s, writes
// nothing (rows, revocations, keys and audit are unchanged), logs no
// failure_class and no completion line, and a later pass cleans the channel.
func TestAdministratorOverrideCleanup_ShutdownRollsBackBlockedChannel(t *testing.T) {
	f := newCleanupFixture(t)
	overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
	r := newCleanupRunner(t, f.ts, f.ts.DB)
	key, err := rbac.ServerVisibilityCaptureAdvisoryKey(f.serverID)
	require.NoError(t, err)
	blocker, err := f.ts.DB.Begin()
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback() }()
	_, err = blocker.Exec(`SELECT pg_advisory_xact_lock($1)`, key)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := rbac.StartAdministratorOverrideCleanupAfter(ctx, r.h, 0, time.Hour)
	waitForLockWaiter(t, f.ts.DB, "pg_advisory_xact_lock")
	cancel()
	start := time.Now()
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "the runner did not stop within 2 s while waiting on the visibility lock")
	}
	assert.Less(t, time.Since(start), 2*time.Second)
	require.NoError(t, blocker.Rollback())

	allow, deny := overrideBits(t, f.ts.DB, overrideID)
	assert.Equal(t, [2]int64{cleanupBit62, cleanupViewText}, [2]int64{allow, deny}, "the row is unchanged")
	assert.Empty(t, revocations(t, f.ts.DB, f.channelID), "no revocation committed")
	assert.Len(t, keyHolders(t, f.ts.DB, f.channelID), 2, "no key purged")
	assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID), "no audit row")
	assert.Empty(t, r.failureClasses(t), "a shutdown stop logs no failure_class")
	assert.Empty(t, r.withMsg(t, msgCleanupComplete), "a cancelled pass is never a zero-row pass")
	assert.Empty(t, r.outcomes(t), "and logs no outcome")

	requirePassCounts(t, r.runPass(t), 1, 1, 0)
	allow, _ = overrideBits(t, f.ts.DB, overrideID)
	assert.Zero(t, allow, "CONTROL: a later pass cleans the channel")
	assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1)
	require.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 1)
}

// D-P23: everything after a commit runs detached from shutdown. The runner's
// context is cancelled from inside the post-commit completion (the presence
// plan's Execute), after the channel has committed. The completion finishes,
// the audit row is still written, and the pass logs nothing: it was cancelled.
func TestAdministratorOverrideCleanup_CommitBeforeCancelStillAudits(t *testing.T) {
	f := newCleanupFixture(t)
	overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
	r := newCleanupRunner(t, f.ts, f.ts.DB)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	presence := &fakePresence{executeDelay: time.Millisecond, onExecute: cancel}
	r.h.SetPresenceRecheck(presence)

	wait := rbac.StartAdministratorOverrideCleanupAfter(ctx, r.h, 0, time.Hour)
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(cleanupPassTimeout):
		require.FailNow(t, "the runner did not stop")
	}

	require.EqualValues(t, 1, presence.executed.Load(), "the completion ran, and cancelled the runner")
	require.Error(t, ctx.Err())
	allow, deny := overrideBits(t, f.ts.DB, overrideID)
	assert.Equal(t, [2]int64{0, cleanupViewText}, [2]int64{allow, deny}, "the strip committed")
	assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1, "with its rotation")
	audit := adminAuditRows(t, f.ts.DB, f.serverID)
	require.Len(t, audit, 1, "the audit row is written after the cancellation")
	requireAdminAudit(t, audit[0], overrideID, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText, 0, cleanupViewText, false)
	assert.Empty(t, r.failureClasses(t))
	assert.Empty(t, r.outcomes(t), "a cancelled pass logs no outcome")
}

// The shutdown closer waits for the runner at most its stop wait (D-P23):
// AwaitAdministratorOverrideCleanupStop returns as soon as the runner stops,
// and otherwise after the stop wait, logging admin_override_cleanup_stop_overran,
// so the closer goes on to close the presence workers. The last case drives a
// real runner whose committed channel is stuck in its detached post-commit
// completion, and composes the closer as NewRouter does: stop, bounded wait,
// then the presence closer.
func TestCloseWaitsForCleanupAtMostStopWait(t *testing.T) {
	t.Run("a committed channel stuck after commit does not hold the presence closer", func(t *testing.T) {
		f := newCleanupFixture(t)
		f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		inCompletion := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		presence := &fakePresence{executeDelay: time.Millisecond, onExecute: func() {
			once.Do(func() { close(inCompletion) })
			<-release
		}}
		r.h.SetPresenceRecheck(presence)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		wait := rbac.StartAdministratorOverrideCleanupAfter(ctx, r.h, 0, time.Hour)
		t.Cleanup(func() { close(release); wait() })
		select {
		case <-inCompletion:
		case <-time.After(cleanupPassTimeout):
			require.FailNow(t, "the runner never reached its post-commit completion")
		}

		presenceClosed := make(chan time.Duration, 1)
		start := time.Now()
		closer := func() {
			stop()
			stopped := rbac.AwaitAdministratorOverrideCleanupStop(wait, rbac.AdministratorOverrideCleanupStopWait, logger.NewJSON(r.logs))
			assert.False(t, stopped, "the runner is still in its detached completion")
			presenceClosed <- time.Since(start) // presenceCloser()
		}
		go closer()
		var elapsed time.Duration
		select {
		case elapsed = <-presenceClosed:
		case <-time.After(rbac.AdministratorOverrideCleanupStopWait + 5*time.Second):
			require.FailNow(t, "the presence closer never ran while the runner was stuck")
		}

		assert.GreaterOrEqual(t, elapsed, rbac.AdministratorOverrideCleanupStopWait, "the closer waited the whole stop wait")
		assert.Less(t, elapsed, rbac.AdministratorOverrideCleanupStopWait+2*time.Second, "and no longer")
		assert.Equal(t, []string{"admin_override_cleanup_stop_overran"}, r.failureClasses(t))
		assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1, "the committed revocation stands")
	})
	t.Run("returns when the runner stops", func(t *testing.T) {
		logs := &testhelpers.SyncBuffer{}
		start := time.Now()
		assert.True(t, rbac.AwaitAdministratorOverrideCleanupStop(func() {}, time.Minute, logger.NewJSON(logs)))
		assert.Less(t, time.Since(start), time.Second)
		assert.NotContains(t, logs.String(), "admin_override_cleanup_stop_overran")
	})
	t.Run("gives up after the stop wait on a runner that never returns", func(t *testing.T) {
		logs := &testhelpers.SyncBuffer{}
		never := make(chan struct{})
		t.Cleanup(func() { close(never) })
		start := time.Now()
		assert.False(t, rbac.AwaitAdministratorOverrideCleanupStop(func() { <-never }, 100*time.Millisecond, logger.NewJSON(logs)))
		elapsed := time.Since(start)
		assert.GreaterOrEqual(t, elapsed, 100*time.Millisecond)
		assert.Less(t, elapsed, 2*time.Second)
		assert.Contains(t, logs.String(), `"failure_class":"admin_override_cleanup_stop_overran"`)
	})
}

// When the rotator's fail-closed rule deletes a channel whose initial key
// distribution cannot complete (its creator lost VIEW), the strip is still
// audited, with channel_deleted true (D-P10).
func TestCleanup_IncompleteInitialDistributionDeletesChannelAudited(t *testing.T) {
	f := newCleanupFixture(t)
	incomplete := f.channelID
	control := f.textChannel(t, "cleanup-control")
	incompleteRow := f.legacyRow(t, incomplete, "user", f.member.ID, cleanupBit62, cleanupViewText)
	controlRow := f.legacyRow(t, control, "user", f.member.ID, cleanupBit62, cleanupViewText)
	for ch, creator := range map[string]string{incomplete: f.member.ID, control: f.owner.ID} {
		_, err := f.ts.DB.Exec(
			`INSERT INTO channel_initial_key_distributions (channel_id, creator_id, key_version) VALUES ($1, $2, 1)`,
			ch, creator)
		require.NoError(t, err)
	}
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	requirePassCounts(t, r.runPass(t), 2, 2, 0)

	var exists bool
	require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM channels WHERE id = $1)`, incomplete).Scan(&exists))
	assert.False(t, exists, "the incomplete channel whose creator lost VIEW is deleted")
	require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM channels WHERE id = $1)`, control).Scan(&exists))
	require.True(t, exists, "CONTROL: a creator who keeps VIEW keeps the channel")
	var markerEpoch int
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT key_version FROM channel_initial_key_distributions WHERE channel_id = $1`, control).Scan(&markerEpoch))
	assert.Equal(t, 2, markerEpoch, "the control's marker advances with its rotation")

	audit := adminAuditRows(t, f.ts.DB, f.serverID)
	require.Len(t, audit, 2)
	byChannel := map[string]adminAuditRow{audit[0].targetID: audit[0], audit[1].targetID: audit[1]}
	requireAdminAudit(t, byChannel[incomplete], incompleteRow, incomplete, "user", f.member.ID,
		cleanupBit62, cleanupViewText, 0, cleanupViewText, true)
	requireAdminAudit(t, byChannel[control], controlRow, control, "user", f.member.ID,
		cleanupBit62, cleanupViewText, 0, cleanupViewText, false)
}

// The runner stops for the life of the process after the first pass that
// finds nothing: wait returns with no cancel, which means the runner's
// goroutine has exited, and admin_override_cleanup_complete is logged once.
func TestCleanup_StopsAfterZeroPass(t *testing.T) {
	f := newCleanupFixture(t)
	voice := f.ts.CreateVoiceChannel(t, f.serverID, "cleanup-voice")
	join := int64(rbac.PermJoinVoice)
	voiceRow := f.legacyRow(t, voice, "user", f.member.ID, cleanupBit62|join, 0)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := rbac.StartAdministratorOverrideCleanupAfter(ctx, r.h, 0, 50*time.Millisecond)
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		cancel()
		<-done
		require.FailNow(t, "the runner did not stop after a zero pass")
	}

	outcomes := r.outcomes(t)
	require.Len(t, outcomes, 2, "one cleaning pass, then the zero pass, then nothing")
	requirePassCounts(t, outcomes[0], 1, 1, 0)
	assert.Equal(t, msgCleanupComplete, outcomes[1]["msg"])
	assert.Len(t, r.withMsg(t, msgCleanupComplete), 1)
	allow, _ := overrideBits(t, f.ts.DB, voiceRow)
	assert.Equal(t, join, allow, "a voice row keeps its voice bits (D-M11)")
}

// The production starter waits 30 s before its first pass and then every
// 10 minutes; the After variant takes the first delay as a parameter.
func TestStartAdministratorOverrideCleanupAfter_UsesFirstDelay(t *testing.T) {
	assert.Equal(t, 30*time.Second, rbac.AdministratorOverrideCleanupFirstDelay)
	assert.Equal(t, 10*time.Minute, rbac.AdministratorOverrideCleanupInterval)

	f := newCleanupFixture(t)
	overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, 0)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	ctx, cancel := context.WithCancel(context.Background())
	wait := rbac.StartAdministratorOverrideCleanup(ctx, r.h, time.Hour)
	time.Sleep(time.Second)
	allow, _ := overrideBits(t, f.ts.DB, overrideID)
	assert.Equal(t, cleanupBit62, allow, "the production starter has not run its first pass after 1 s")
	assert.Empty(t, r.outcomes(t))
	cancel()
	stopped := time.Now()
	wait()
	assert.Less(t, time.Since(stopped), 2*time.Second, "cancelling during the first delay stops it at once")

	start := time.Now()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	wait2 := rbac.StartAdministratorOverrideCleanupAfter(ctx2, r.h, 25*time.Millisecond, time.Hour)
	defer func() { cancel2(); wait2() }()
	requirePassCounts(t, r.awaitOutcome(t, 0, 10*time.Second), 1, 1, 0)
	assert.Less(t, time.Since(start), 5*time.Second, "a short first delay runs the first pass promptly")
	allow, _ = overrideBits(t, f.ts.DB, overrideID)
	assert.Equal(t, int64(0), allow)
}

// When the session unlock fails, the lock connection is discarded rather than
// returned to the pool still holding the session lock, so a later pass on any
// connection can take the lock. The sql.ErrConnDone from the following Close
// is the expected result of the discard and is not logged.
func TestCleanup_UnlockFailureDiscardsLockConnection(t *testing.T) {
	t.Run("the unlock statement fails", func(t *testing.T) {
		f := newCleanupFixture(t)
		hook, hookDB := stmthook.Open(t)
		r := newCleanupRunner(t, f.ts, hookDB)
		// Fail the unlock before it is sent: the session keeps the lock.
		lockPID := armLockHolderCapture(hook, f.ts.DB, errors.New("injected unlock failure"))

		assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"])
		seen, _ := hook.Report()
		require.Equal(t, 1, seen, "the unlock was refused")
		require.Len(t, r.withMsg(t, msgCleanupUnlockFailed), 1)
		assert.Empty(t, r.withMsg(t, msgCleanupCloseFailed), "the discard's ErrConnDone is not logged")
		requireLockConnDiscarded(t, f.ts.DB, hookDB, lockPID)

		other := newCleanupRunner(t, f.ts, f.ts.DB)
		assert.Equal(t, msgCleanupComplete, other.runPass(t)["msg"],
			"a pass on another connection takes the lock")
	})

	t.Run("the unlock reports the lock was not held", func(t *testing.T) {
		f := newCleanupFixture(t)
		hook, hookDB := stmthook.Open(t)
		r := newCleanupRunner(t, f.ts, hookDB)
		// The unlock runs for real; only its result is rewritten to false.
		hook.ArmRowValue("pg_advisory_unlock", 0, false)
		lockPID := armLockHolderCapture(hook, f.ts.DB, nil)

		assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"])
		require.Equal(t, 1, hook.RowValueHits())
		failed := r.withMsg(t, msgCleanupUnlockFailed)
		require.Len(t, failed, 1)
		assert.Equal(t, false, failed[0]["released"])
		assert.Empty(t, r.withMsg(t, msgCleanupCloseFailed))
		// No session holds the lock here whether or not the connection was
		// discarded, so only the lock session's backend exiting shows it.
		requireLockConnDiscarded(t, f.ts.DB, hookDB, lockPID)
	})
}

// armLockHolderCapture arms hook at the runner's unlock statement, before it
// is sent, to record the backend pid of the session then holding the cleanup
// lock: the runner's lock connection. fault, when non-nil, then fails the
// unlock. The returned func reads the pid after the pass.
func armLockHolderCapture(hook *stmthook.Hook, observer *sql.DB, fault error) func(t *testing.T) int {
	var pid int
	key := uint64(cleanupAdvisoryKey()) //nolint:gosec // bit-preserving
	hook.Arm([]string{"pg_advisory_unlock"}, func() error {
		return observer.QueryRow(`SELECT pid FROM pg_locks`+cleanupLockHeldWhere,
			int64(key>>32), int64(key&0xffffffff)).Scan(&pid) //nolint:gosec // 32-bit halves fit
	}, fault)
	return func(t *testing.T) int {
		t.Helper()
		seen, err := hook.Report()
		require.Equal(t, 1, seen, "the unlock statement was reached")
		require.NoError(t, err, "the lock holder was read while the lock was held")
		require.NotZero(t, pid)
		return pid
	}
}

// requireLockConnDiscarded proves the pass closed its lock connection rather
// than returning it to the pool: the backend that held the lock exits, the
// pass holds no connection, and a session on another pool can take the lock.
func requireLockConnDiscarded(t *testing.T, observer, db *sql.DB, lockPID func(t *testing.T) int) {
	t.Helper()
	pid := lockPID(t)
	assert.Eventually(t, func() bool {
		var alive bool
		err := observer.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid = $1)`, pid).Scan(&alive)
		return err == nil && !alive
	}, 5*time.Second, 20*time.Millisecond, "the lock connection (backend %d) was closed, not pooled", pid)
	assert.Equal(t, 0, db.Stats().InUse, "the pass returned every connection it used")

	conn, err := observer.Conn(context.Background())
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()
	var acquired, released bool
	require.NoError(t, conn.QueryRowContext(context.Background(),
		`SELECT pg_try_advisory_lock($1)`, cleanupAdvisoryKey()).Scan(&acquired))
	assert.True(t, acquired, "a session on another pool takes the lock")
	if acquired {
		require.NoError(t, conn.QueryRowContext(context.Background(),
			`SELECT pg_advisory_unlock($1)`, cleanupAdvisoryKey()).Scan(&released))
		require.True(t, released)
	}
}

// The audit rows have their own budget: a post-commit completion that runs
// past the audit budget does not cost the committed strip its audit row.
// The delay is injected through the PresenceRecheck seam, whose Execute the
// completion calls.
func TestCleanup_AuditSurvivesSlowCompletion(t *testing.T) {
	f := newCleanupFixture(t)
	overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, 0)
	r := newCleanupRunner(t, f.ts, f.ts.DB)
	presence := &fakePresence{executeDelay: 10*time.Second + 500*time.Millisecond}
	r.h.SetPresenceRecheck(presence)

	start := time.Now()
	requirePassCounts(t, r.runPass(t), 1, 1, 0)
	assert.GreaterOrEqual(t, time.Since(start), presence.executeDelay, "the completion ran past the audit budget")
	assert.EqualValues(t, 1, presence.executed.Load(), "the completion executed the presence plan")
	assert.Zero(t, presence.abandoned.Load())

	assert.Empty(t, r.withMsg(t, msgCleanupAuditFailed))
	audit := adminAuditRows(t, f.ts.DB, f.serverID)
	require.Len(t, audit, 1, "the audit row survives the slow completion")
	requireAdminAudit(t, audit[0], overrideID, f.channelID, "user", f.member.ID, cleanupBit62, 0, 0, 0, false)
}

// The keyset cursor pages past a full batch of 100 channels that keep failing,
// so the channel after them is still cleaned and the pass ends.
func TestCleanup_KeysetCursorPagesPastFailingBatch(t *testing.T) {
	f := newCleanupFixture(t)
	ids := make([]string, 101)
	for i := range ids {
		ids[i] = uuid.NewString()
	}
	sort.Strings(ids)
	for i, id := range ids {
		_, err := f.ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, $3, 'text')`,
			id, f.serverID, "cleanup-page-"+uuid.NewString()[:8]+"-"+itoa(int64(i)))
		require.NoError(t, err)
	}
	f.ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.Exec(`
				INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
				VALUES ($1, $2, 'user', $3, $4, 0)`, uuid.NewString(), id, f.member.ID, cleanupBit62); err != nil {
				return fmt.Errorf("failed to create keyset test override for channel %s: %w", id, err)
			}
		}
		return nil
	})
	failing := map[string]bool{}
	for _, id := range ids[:100] {
		failing[id] = true
	}
	hook, hookDB := stmthook.Open(t)
	r := newCleanupRunner(t, f.ts, hookDB)
	r.h.SetPresenceRecheck(&fakePresence{failChannels: failing})
	// Count the pass's discovery queries: the hook sees each one and, armed
	// with no fault, changes none of them.
	hook.Arm([]string{cleanupDiscoveryFragment, cleanupDiscoveryFragment, cleanupDiscoveryFragment}, nil, nil)

	requirePassCounts(t, r.runPass(t), 101, 1, 100)
	// A full batch is followed by one more query, so 101 channels take two
	// queries for a batch of 51 to 101.
	seen, _ := hook.Report()
	assert.Equal(t, 2, seen, "discovery pages 101 channels in two batches")
	classes := r.failureClasses(t)
	require.Len(t, classes, 100)
	for _, c := range classes {
		require.Equal(t, "admin_override_cleanup_capture", c)
	}
	var still int
	require.NoError(t, f.ts.DB.QueryRow(`
		SELECT COUNT(*) FROM channel_permission_overrides
		WHERE channel_id = ANY($1::uuid[]) AND (allow & $2) <> 0`, pq.Array(ids[:100]), cleanupBit62).Scan(&still))
	assert.Equal(t, 100, still, "the failed channels keep their rows for the next pass")
	var lastAllow int64
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT allow FROM channel_permission_overrides WHERE channel_id = $1`, ids[100]).Scan(&lastAllow))
	assert.Equal(t, int64(0), lastAllow, "the channel after the failing batch is cleaned")

	// The next pass finds the 100 failing channels: two queries for a batch of
	// 51 to 100 (a batch of 50 takes three: 50, 50, then an empty page; a
	// batch above 100 takes one). This pass alone bounds the batch to 51..100.
	hook.Arm([]string{cleanupDiscoveryFragment, cleanupDiscoveryFragment, cleanupDiscoveryFragment}, nil, nil)
	requirePassCounts(t, r.runPass(t), 100, 0, 100)
	seen, _ = hook.Report()
	assert.Equal(t, 2, seen, "discovery pages 100 channels in a full batch and an empty one")
}

// The pass-level failures carry their own failure_class: a failed discovery
// query carries admin_override_cleanup_discovery, and a failed single-flight
// lock query carries admin_override_cleanup_lock (final review Minor 6). A
// failed audit write carries admin_override_cleanup_audit, without costing the
// committed strip. Faults come from stmthook, which fails the statement
// before it is sent. The "could not reserve its lock connection" branch, which
// also logs admin_override_cleanup_lock, has no seam: stmthook hooks queries,
// not the pool's Conn, so it is not covered.
func TestCleanup_PassAndAuditFailureClasses(t *testing.T) {
	for _, tc := range []struct {
		name, fragment, outcome, class string
	}{
		{name: "discovery query fails", fragment: cleanupDiscoveryFragment,
			outcome: "Administrator override cleanup discovery failed", class: "admin_override_cleanup_discovery"},
		{name: "single-flight lock query fails", fragment: "pg_try_advisory_lock",
			outcome: "Administrator override cleanup lock failed", class: "admin_override_cleanup_lock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCleanupFixture(t)
			overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, 0)
			hook, hookDB := stmthook.Open(t)
			r := newCleanupRunner(t, f.ts, hookDB)
			hook.Arm([]string{tc.fragment}, nil, errors.New("injected "+tc.name))

			assert.Equal(t, tc.outcome, r.runPass(t)["msg"])
			seen, _ := hook.Report()
			require.Equal(t, 1, seen, "the fault fired")
			assert.Equal(t, []string{tc.class}, r.failureClasses(t))
			allow, _ := overrideBits(t, f.ts.DB, overrideID)
			assert.Equal(t, cleanupBit62, allow, "the failed pass changed nothing")
			assert.Empty(t, revocations(t, f.ts.DB, f.channelID))
			assert.Equal(t, 0, cleanupAdvisoryLockHolders(t, f.ts.DB), "the failed pass holds no lock")

			requirePassCounts(t, r.runPass(t), 1, 1, 0)
			assert.Len(t, revocations(t, f.ts.DB, f.channelID), 1, "CONTROL: the next pass cleans")
		})
	}

	t.Run("audit write fails", func(t *testing.T) {
		f := newCleanupFixture(t)
		overrideID := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
		hook, hookDB := stmthook.Open(t)
		r := newCleanupRunner(t, f.ts, hookDB)
		// The audit writer shares the runner's pool; the action argument
		// picks out the strip's audit INSERT.
		hook.ArmArg([]string{"INSERT INTO audit_log"}, auditActionAdminRevoked, nil, errors.New("injected audit failure"))

		requirePassCounts(t, r.runPass(t), 1, 1, 0)
		seen, _ := hook.Report()
		require.Equal(t, 1, seen, "the fault fired")
		assert.Equal(t, []string{"admin_override_cleanup_audit"}, r.failureClasses(t))
		require.Len(t, r.withMsg(t, msgCleanupAuditFailed), 1)
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID), "the audit row was refused")
		allow, deny := overrideBits(t, f.ts.DB, overrideID)
		assert.Equal(t, [2]int64{0, cleanupViewText}, [2]int64{allow, deny}, "the committed strip stands")
		assert.Equal(t, []revocationRecord{{revokedEpoch: 1, successorEpoch: 2, reason: "permission_revocation"}},
			revocations(t, f.ts.DB, f.channelID), "and so does its rotation")
	})
}

// The runner masks each stripped row to its own channel's type set (D-M11,
// D-M12): a row holding #452's whole union C, without S, keeps C_text on a
// text or bulletin channel and #452's C_voice on a voice channel, so a voice
// row loses bit 10 and a non-voice row loses every voice-only bit. T4a's
// tests cover one voice-only allow on a text row and a voice row that keeps
// Join Voice; none covers bulletin, the deny column, or bit 10 on a voice row.
func TestCleanup_MasksRowToChannelType(t *testing.T) {
	f := newCleanupFixture(t)
	bulletin := f.ts.CreateTestChannel(t, f.serverID, "cleanup-bulletin")
	_, err := f.ts.DB.Exec(`UPDATE channels SET type = 'bulletin' WHERE id = $1`, bulletin)
	require.NoError(t, err)
	voice := f.ts.CreateVoiceChannel(t, f.serverID, "cleanup-voice-mask")
	unheld := f.ts.CreateTestRole(t, f.serverID, "cleanup-unheld", 1, 0)
	want := map[string]int64{f.channelID: catalogCText, bulletin: catalogCText, voice: catalogCVoice}
	rows := map[string]string{}
	for channelID := range want {
		rows[channelID] = f.legacyRow(t, channelID, "role", unheld, cleanupBit62|catalogC, catalogC)
	}
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	requirePassCounts(t, r.runPass(t), 3, 3, 0)

	byOverride := adminAuditByOverride(t, f.ts.DB, f.serverID)
	require.Len(t, byOverride, 3)
	for channelID, set := range want {
		allow, deny := overrideBits(t, f.ts.DB, rows[channelID])
		assert.Equal(t, [2]int64{set, set}, [2]int64{allow, deny}, "channel %s", channelID)
		requireAdminAudit(t, byOverride[rows[channelID]], rows[channelID], channelID, "role", unheld,
			cleanupBit62|catalogC, catalogC, set, set, false)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Inline strip in the admin writers (#452 §7.1 "Inline strip in admin
// writers", "Role writers"). A request cannot carry bit 62, so a writer that
// rewrites or removes a row holding a bit-62 deny, or that changes which
// roles a member holds, would otherwise unmask or confer a legacy bit-62
// allow. Each writer strips first, inside its fenced write.
// ─────────────────────────────────────────────────────────────────────────────

// adminPoller resolves one member's channel permissions (Go engine, no cache)
// in a loop and counts every sample that carries bit 62.
type adminPoller struct {
	stop               chan struct{}
	done               chan struct{}
	samples, superuser atomic.Int32
}

func startAdminPoller(t *testing.T, resolver *rbac.Resolver, serverID, userID, channelID string) *adminPoller {
	t.Helper()
	p := &adminPoller{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(p.done)
		for {
			select {
			case <-p.stop:
				return
			default:
			}
			perms, err := resolver.ResolveEffectivePermissionsFresh(context.Background(), serverID, userID, channelID)
			if err == nil {
				p.samples.Add(1)
				if perms&rbac.PermAdministrator != 0 {
					p.superuser.Add(1)
				}
			}
			// Yield so the poller does not starve the write under test. Each
			// write holds its transaction open far longer than this pause, so
			// the window during the write is still sampled.
			time.Sleep(time.Millisecond)
		}
	}()
	require.Eventually(t, func() bool { return p.samples.Load() > 0 }, 5*time.Second, time.Millisecond,
		"the poller resolves before the write")
	return p
}

// finish takes one more sample after the write, stops the poller and asserts
// that no sample, before, during or after the write, carried bit 62.
func (p *adminPoller) finish(t *testing.T) {
	t.Helper()
	after := p.samples.Load()
	require.Eventually(t, func() bool { return p.samples.Load() > after }, 5*time.Second, time.Millisecond,
		"the poller resolves after the write")
	close(p.stop)
	<-p.done
	assert.Zero(t, p.superuser.Load(), "no resolve at any point saw Administrator")
}

func adminAuditByOverride(t *testing.T, db *sql.DB, serverID string) map[string]adminAuditRow {
	t.Helper()
	out := map[string]adminAuditRow{}
	for _, row := range adminAuditRows(t, db, serverID) {
		id, ok := row.metadata["override_id"].(string)
		require.True(t, ok, "override_id is a string: %v", row.metadata)
		require.NotContains(t, out, id, "one audit row per stripped override")
		out[id] = row
	}
	return out
}

func resolvesAdministrator(t *testing.T, r *rbac.Resolver, serverID, userID, channelID string) bool {
	t.Helper()
	perms, err := r.ResolveEffectivePermissionsFresh(context.Background(), serverID, userID, channelID)
	require.NoError(t, err)
	return perms&rbac.PermAdministrator != 0
}

func overrideRowState(t *testing.T, q queryRower, id string) (allow, deny int64, updatedAt time.Time) {
	t.Helper()
	require.NoError(t, q.QueryRow(
		`SELECT allow, deny, updated_at FROM channel_permission_overrides WHERE id = $1`, id,
	).Scan(&allow, &deny, &updatedAt))
	return allow, deny, updatedAt
}

func overrideExists(t *testing.T, db *sql.DB, id string) bool {
	t.Helper()
	var exists bool
	require.NoError(t, db.QueryRow(`SELECT EXISTS(SELECT 1 FROM channel_permission_overrides WHERE id = $1)`, id).Scan(&exists))
	return exists
}

// ordinaryRow inserts a row through the constraints and returns its id.
func (f *cleanupFixture) ordinaryRow(t *testing.T, channelID, targetType, targetID string, allow, deny int64) string {
	t.Helper()
	f.ts.CreateChannelOverride(t, channelID, targetType, targetID, allow, deny)
	var id string
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`,
		channelID, targetType, targetID).Scan(&id))
	return id
}

// requireUntouched asserts a row kept its values and was not rewritten.
func requireUntouched(t *testing.T, db *sql.DB, id string, allow, deny int64, before time.Time) {
	t.Helper()
	gotAllow, gotDeny, after := overrideRowState(t, db, id)
	assert.Equal(t, [2]int64{allow, deny}, [2]int64{gotAllow, gotDeny}, "the row keeps its bits")
	assert.True(t, after.Equal(before), "the row is not rewritten")
}

// legacyPair seeds the I7 shape on the fixture's text channel: a role the
// member holds carries a bit-62 allow, and the member's own row carries a
// bit-62 deny (plus Send Messages) that masks it.
func (f *cleanupFixture) legacyPair(t *testing.T) (roleID, roleRow, userRow string) {
	t.Helper()
	roleID = f.ts.CreateTestRole(t, f.serverID, "legacy-admin-pair", 1, 0)
	f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, roleID)
	roleRow = f.legacyRow(t, f.channelID, "role", roleID, cleanupBit62, 0)
	userRow = f.legacyRow(t, f.channelID, "user", f.member.ID, 0, cleanupBit62|int64(rbac.PermSendMessages))
	return roleID, roleRow, userRow
}

// Rewriting a user row whose bit-62 deny masks a role's bit-62 allow: the
// request cannot carry bit 62, so without the inline strip the rewrite would
// drop the deny and unmask the allow. The strip clears both first.
func TestUpsert_RemovingBit62DenyNeverUnmasksRoleAllow62(t *testing.T) {
	send := int64(rbac.PermSendMessages)
	attach := int64(rbac.PermAttachFiles)

	t.Run("the pair is stripped inside the rewrite", func(t *testing.T) {
		f := newCleanupFixture(t)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		roleID, roleRow, userRow := f.legacyPair(t)
		require.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID),
			"precondition: the user deny masks the role allow")

		poller := startAdminPoller(t, r.resolver, f.serverID, f.member.ID, f.channelID)
		w := putOverride(f.ts, channelOverridesPath(f.channelID), f.owner.AccessToken, f.member.ID, "0", bitsJSON(attach))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		poller.finish(t)

		allow, deny := overrideBits(t, f.ts.DB, roleRow)
		assert.Equal(t, [2]int64{0, 0}, [2]int64{allow, deny}, "the role's bit-62 allow is gone")
		allow, deny = overrideBits(t, f.ts.DB, userRow)
		assert.Equal(t, [2]int64{0, attach}, [2]int64{allow, deny}, "the user row holds the request's values")
		assert.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID))

		audit := adminAuditByOverride(t, f.ts.DB, f.serverID)
		require.Len(t, audit, 2)
		requireAdminAuditBy(t, audit[roleRow], &f.owner.ID, "override_upsert", roleRow, f.channelID, "role", roleID,
			cleanupBit62, 0, 0, 0, false)
		// B3: the upserted row is audited with the values it now holds.
		requireAdminAuditBy(t, audit[userRow], &f.owner.ID, "override_upsert", userRow, f.channelID, "user", f.member.ID,
			0, cleanupBit62|send, 0, attach, false)
	})

	t.Run("control: with no bit-62 row the other rows are untouched", func(t *testing.T) {
		f := newCleanupFixture(t)
		roleID := f.ts.CreateTestRole(t, f.serverID, "ordinary-role", 1, 0)
		f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, roleID)
		roleRow := f.ordinaryRow(t, f.channelID, "role", roleID, send, 0)
		f.ordinaryRow(t, f.channelID, "user", f.member.ID, 0, send)
		_, _, before := overrideRowState(t, f.ts.DB, roleRow)

		w := putOverride(f.ts, channelOverridesPath(f.channelID), f.owner.AccessToken, f.member.ID, "0", bitsJSON(attach))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		requireUntouched(t, f.ts.DB, roleRow, send, 0, before)
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))
	})
}

// Deleting a user row whose bit-62 deny masks a role's bit-62 allow strips
// the pair inside the delete's fenced write.
func TestDeleteChannelOverride_Bit62DenyStripsPairInline(t *testing.T) {
	send := int64(rbac.PermSendMessages)

	t.Run("the pair is stripped before the delete", func(t *testing.T) {
		f := newCleanupFixture(t)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		roleID, roleRow, userRow := f.legacyPair(t)

		poller := startAdminPoller(t, r.resolver, f.serverID, f.member.ID, f.channelID)
		w := f.ts.DoRequest("DELETE", channelOverridePath(f.channelID, userRow), nil, testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		poller.finish(t)

		assert.False(t, overrideExists(t, f.ts.DB, userRow), "the user row is deleted")
		allow, deny := overrideBits(t, f.ts.DB, roleRow)
		assert.Equal(t, [2]int64{0, 0}, [2]int64{allow, deny}, "the role's bit-62 allow is gone")
		assert.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID))

		audit := adminAuditByOverride(t, f.ts.DB, f.serverID)
		require.Len(t, audit, 2)
		requireAdminAuditBy(t, audit[roleRow], &f.owner.ID, "override_delete", roleRow, f.channelID, "role", roleID,
			cleanupBit62, 0, 0, 0, false)
		// B3: the deleted row is audited as deleted, not as a rewrite.
		requireAdminAuditDeletedBy(t, audit[userRow], &f.owner.ID, "override_delete", userRow, f.channelID, "user", f.member.ID,
			0, cleanupBit62|send)
	})

	t.Run("control: with no bit-62 row the other rows are untouched", func(t *testing.T) {
		f := newCleanupFixture(t)
		roleID := f.ts.CreateTestRole(t, f.serverID, "ordinary-role", 1, 0)
		roleRow := f.ordinaryRow(t, f.channelID, "role", roleID, send, 0)
		userRow := f.ordinaryRow(t, f.channelID, "user", f.member.ID, 0, send)
		_, _, before := overrideRowState(t, f.ts.DB, roleRow)

		w := f.ts.DoRequest("DELETE", channelOverridePath(f.channelID, userRow), nil, testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		assert.False(t, overrideExists(t, f.ts.DB, userRow))
		requireUntouched(t, f.ts.DB, roleRow, send, 0, before)
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))
	})
}

// Deleting a category override cascades to its synced children's copies. A
// child copy carrying a bit-62 deny that masks a role's bit-62 allow is
// stripped with it before the cascade deletes the copy.
func TestCategoryDeleteCascade_Bit62DenyStripsPairInline(t *testing.T) {
	send := int64(rbac.PermSendMessages)

	// syncedCategory puts the fixture's channel in a synced category whose
	// member row (deny Send Messages) is copied onto it, and returns the
	// category, its override id and the child's copy.
	syncedCategory := func(t *testing.T, f *cleanupFixture) (catID, catOverride, childRow string) {
		t.Helper()
		catID = createTestCategory(t, f.ts, f.serverID, "cascade-strip")
		assignChannelToCategory(t, f.ts, f.channelID, catID, true)
		w := putOverride(f.ts, categoryOverridesPath(catID), f.owner.AccessToken, f.member.ID, "0", bitsJSON(send))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.NoError(t, f.ts.DB.QueryRow(
			`SELECT id FROM category_permission_overrides WHERE category_id = $1`, catID).Scan(&catOverride))
		require.NoError(t, f.ts.DB.QueryRow(
			`SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`,
			f.channelID, f.member.ID).Scan(&childRow))
		return catID, catOverride, childRow
	}

	t.Run("the child's pair is stripped before the cascade", func(t *testing.T) {
		f := newCleanupFixture(t)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		catID, catOverride, childRow := syncedCategory(t, f)
		// Legacy state on the child: its copy also carries a bit-62 deny, and
		// a role the member holds carries a bit-62 allow.
		f.ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
			if _, err := tx.Exec(`UPDATE channel_permission_overrides SET deny = deny | $2 WHERE id = $1`, childRow, cleanupBit62); err != nil {
				return fmt.Errorf("failed to add a legacy bit-62 deny to the child override: %w", err)
			}
			return nil
		})
		roleID := f.ts.CreateTestRole(t, f.serverID, "legacy-admin-cascade", 1, 0)
		f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, roleID)
		roleRow := f.legacyRow(t, f.channelID, "role", roleID, cleanupBit62, 0)
		require.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID),
			"precondition: the child's deny masks the role allow")

		poller := startAdminPoller(t, r.resolver, f.serverID, f.member.ID, f.channelID)
		w := f.ts.DoRequest("DELETE", categoryOverridePath(catID, catOverride), nil, testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		poller.finish(t)

		assert.False(t, overrideExists(t, f.ts.DB, childRow), "the cascade deletes the child's copy")
		allow, deny := overrideBits(t, f.ts.DB, roleRow)
		assert.Equal(t, [2]int64{0, 0}, [2]int64{allow, deny}, "the role's bit-62 allow is gone")
		assert.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID))

		audit := adminAuditByOverride(t, f.ts.DB, f.serverID)
		require.Len(t, audit, 2)
		requireAdminAuditBy(t, audit[roleRow], &f.owner.ID, "category_override_delete", roleRow, f.channelID, "role", roleID,
			cleanupBit62, 0, 0, 0, false)
		// B3: the cascade-deleted child copy is audited as deleted.
		requireAdminAuditDeletedBy(t, audit[childRow], &f.owner.ID, "category_override_delete", childRow, f.channelID, "user", f.member.ID,
			0, cleanupBit62|send)
	})

	t.Run("control: with no bit-62 row the other rows are untouched", func(t *testing.T) {
		f := newCleanupFixture(t)
		catID, catOverride, childRow := syncedCategory(t, f)
		roleID := f.ts.CreateTestRole(t, f.serverID, "ordinary-role", 1, 0)
		roleRow := f.ordinaryRow(t, f.channelID, "role", roleID, send, 0)
		_, _, before := overrideRowState(t, f.ts.DB, roleRow)

		w := f.ts.DoRequest("DELETE", categoryOverridePath(catID, catOverride), nil, testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		assert.False(t, overrideExists(t, f.ts.DB, childRow))
		requireUntouched(t, f.ts.DB, roleRow, send, 0, before)
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))
	})
}

// roleWriterPair seeds a member holding role D, whose bit-62 deny on the
// fixture's channel masks the bit-62 allow of role A, which the member also
// holds. Removing D from the member, by unassignment or deletion, would unmask
// A's allow without the role-writer strip.
func (f *cleanupFixture) roleWriterPair(t *testing.T) (denyRole, allowRole, denyRow, allowRow string) {
	t.Helper()
	denyRole = f.ts.CreateTestRole(t, f.serverID, "legacy-deny-62", 1, 0)
	allowRole = f.ts.CreateTestRole(t, f.serverID, "legacy-allow-62", 2, 0)
	f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, denyRole)
	f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, allowRole)
	denyRow = f.legacyRow(t, f.channelID, "role", denyRole, 0, cleanupBit62)
	allowRow = f.legacyRow(t, f.channelID, "role", allowRole, cleanupBit62, 0)
	return denyRole, allowRole, denyRow, allowRow
}

// roleWriterControl seeds a role E the member holds with an ordinary row, and
// beside it on the same channel a bit-62 deny of a role F nobody holds. A
// writer acting on E strips only channels where E has a bit-62 row, so F's
// row must stay as it is.
func (f *cleanupFixture) roleWriterControl(t *testing.T, assignE bool) (roleE, foreignRow string, before time.Time) {
	t.Helper()
	roleE = f.ts.CreateTestRole(t, f.serverID, "ordinary-e", 1, 0)
	if assignE {
		f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, roleE)
	}
	f.ordinaryRow(t, f.channelID, "role", roleE, int64(rbac.PermSendMessages), 0)
	roleF := f.ts.CreateTestRole(t, f.serverID, "legacy-f", 2, 0)
	foreignRow = f.legacyRow(t, f.channelID, "role", roleF, 0, cleanupBit62)
	_, _, before = overrideRowState(t, f.ts.DB, foreignRow)
	return roleE, foreignRow, before
}

func memberHoldsRole(t *testing.T, f *cleanupFixture, roleID string) bool {
	t.Helper()
	var held bool
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM member_roles WHERE server_id = $1 AND user_id = $2 AND role_id = $3)`,
		f.serverID, f.member.ID, roleID).Scan(&held))
	return held
}

// requireRolePairStripped asserts both role rows lost bit 62 and the two
// audit rows name the acting user (the owner) and the role writer's cause
// (Phase 4 M5, which replaced the NULL actor of §7.1 "Role writers").
func requireRolePairStripped(t *testing.T, f *cleanupFixture, cause string, denyRole, allowRole, denyRow, allowRow string) {
	t.Helper()
	allow, deny := overrideBits(t, f.ts.DB, allowRow)
	assert.Equal(t, [2]int64{0, 0}, [2]int64{allow, deny}, "A's bit-62 allow is gone")
	audit := adminAuditByOverride(t, f.ts.DB, f.serverID)
	require.Len(t, audit, 2)
	requireAdminAuditBy(t, audit[allowRow], &f.owner.ID, cause, allowRow, f.channelID, "role", allowRole, cleanupBit62, 0, 0, 0, false)
	requireAdminAuditBy(t, audit[denyRow], &f.owner.ID, cause, denyRow, f.channelID, "role", denyRole, 0, cleanupBit62, 0, 0, false)
}

func TestUnassignRole_Bit62DenyRole_NoSuperuser(t *testing.T) {
	t.Run("unassigning the deny role strips the channel first", func(t *testing.T) {
		f := newCleanupFixture(t)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		denyRole, allowRole, denyRow, allowRow := f.roleWriterPair(t)
		require.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID),
			"precondition: D's deny masks A's allow")

		poller := startAdminPoller(t, r.resolver, f.serverID, f.member.ID, f.channelID)
		w := f.ts.DoRequest("DELETE", unassignRolePath(f.serverID, f.member.ID, denyRole), nil, testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		poller.finish(t)

		assert.False(t, memberHoldsRole(t, f, denyRole), "D is unassigned")
		allow, deny := overrideBits(t, f.ts.DB, denyRow)
		assert.Equal(t, [2]int64{0, 0}, [2]int64{allow, deny}, "D's bit-62 deny is gone")
		requireRolePairStripped(t, f, "role_unassign", denyRole, allowRole, denyRow, allowRow)
		assert.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID))
	})

	t.Run("control: a role with no bit-62 row strips nothing", func(t *testing.T) {
		f := newCleanupFixture(t)
		roleE, foreignRow, before := f.roleWriterControl(t, true)

		w := f.ts.DoRequest("DELETE", unassignRolePath(f.serverID, f.member.ID, roleE), nil, testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		assert.False(t, memberHoldsRole(t, f, roleE))
		requireUntouched(t, f.ts.DB, foreignRow, 0, cleanupBit62, before)
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))
	})
}

func TestDeleteRole_Bit62DenyRole_NoSuperuser(t *testing.T) {
	t.Run("deleting the deny role strips the channel first", func(t *testing.T) {
		f := newCleanupFixture(t)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		denyRole, allowRole, denyRow, allowRow := f.roleWriterPair(t)

		poller := startAdminPoller(t, r.resolver, f.serverID, f.member.ID, f.channelID)
		w := f.ts.DoRequest("DELETE", rolePath(f.serverID, denyRole), nil, testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		poller.finish(t)

		var roleLeft bool
		require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM roles WHERE id = $1)`, denyRole).Scan(&roleLeft))
		assert.False(t, roleLeft, "D is deleted")
		allow, deny := overrideBits(t, f.ts.DB, denyRow)
		assert.Equal(t, [2]int64{0, 0}, [2]int64{allow, deny}, "D's row stays, without its bit-62 deny")
		requireRolePairStripped(t, f, "role_delete", denyRole, allowRole, denyRow, allowRow)
		assert.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID))
	})

	t.Run("control: a role with no bit-62 row strips nothing", func(t *testing.T) {
		f := newCleanupFixture(t)
		roleE, foreignRow, before := f.roleWriterControl(t, true)

		w := f.ts.DoRequest("DELETE", rolePath(f.serverID, roleE), nil, testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		requireUntouched(t, f.ts.DB, foreignRow, 0, cleanupBit62, before)
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))
	})
}

// A DeleteRole or UnassignRole that its LAST in-transaction verdict refuses
// never runs the strip. DeleteRole's last verdict is the MFA gate, after the
// guard and the flag check; UnassignRole's is the default-role flag check,
// after the guard. A refused transaction rolls back, so committed state cannot
// tell "refused before the strip" from "stripped, then refused": the hook
// counts the strip's own query instead. Refusing at the last verdict catches a
// strip placed above any verdict. Each control drives the same hooked handler
// to a 200 and sees the query once, so the probe matches the live strip.
func TestRoleWriters_RefusedRequestNeverStrips(t *testing.T) {
	const (
		stripQuery = "SELECT DISTINCT channel_id FROM channel_permission_overrides"
		goodCode   = "246810"
	)
	type probe struct {
		f       *cleanupFixture
		hook    *stmthook.Hook
		h       *rbac.Handler
		denyRow string
		role    string
		before  time.Time
	}
	setup := func(t *testing.T) probe {
		t.Helper()
		f := newCleanupFixture(t)
		hook, hookDB := stmthook.Open(t)
		r := newCleanupRunner(t, f.ts, hookDB)
		r.h.SetMFAVerifier(&testhelpers.FakeMFAVerifier{AcceptCode: goodCode})
		denyRole, _, denyRow, _ := f.roleWriterPair(t)
		_, _, before := overrideRowState(t, f.ts.DB, denyRow)
		hook.Arm([]string{stripQuery}, nil, nil)
		return probe{f: f, hook: hook, h: r.h, denyRow: denyRow, role: denyRole, before: before}
	}
	serve := func(t *testing.T, p probe, handler func(*gin.Context), params gin.Params, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Params = params
		c.Set("user_id", p.f.owner.ID)
		c.Request = httptest.NewRequest(http.MethodDelete, "/", strings.NewReader(body))
		p.f.ts.AttachActorIdentity(t, c, p.f.owner.ID)
		handler(c)
		return w
	}
	stripRuns := func(t *testing.T, p probe) int {
		t.Helper()
		seen, betweenErr := p.hook.Report()
		require.NoError(t, betweenErr)
		return seen
	}
	roleExists := func(t *testing.T, p probe) bool {
		t.Helper()
		var exists bool
		require.NoError(t, p.f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM roles WHERE id = $1)`, p.role).Scan(&exists))
		return exists
	}
	deleteRole := func(t *testing.T, p probe, code string) *httptest.ResponseRecorder {
		t.Helper()
		testhelpers.EnrollInlineTOTP(t, p.f.ts.DB, p.f.owner.ID)
		testhelpers.SetServerMFAEnforcement(t, p.f.ts.DB, p.f.serverID, true)
		return serve(t, p, p.h.DeleteRole,
			gin.Params{{Key: "id", Value: p.f.serverID}, {Key: "role_id", Value: p.role}},
			fmt.Sprintf(`{"mfa_code":%q}`, code))
	}

	t.Run("DeleteRole refused by the MFA gate never strips", func(t *testing.T) {
		p := setup(t)
		w := deleteRole(t, p, "135791")
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.JSONEq(t, fmt.Sprintf(`{"error":%q}`, stepup.ErrMsgInvalidMFACode), w.Body.String())
		assert.Zero(t, stripRuns(t, p), "the strip query never ran")
		assert.True(t, roleExists(t, p))
		requireUntouched(t, p.f.ts.DB, p.denyRow, 0, cleanupBit62, p.before)
		assert.Empty(t, adminAuditRows(t, p.f.ts.DB, p.f.serverID))
	})

	t.Run("control: DeleteRole with the right code strips once", func(t *testing.T) {
		p := setup(t)
		w := deleteRole(t, p, goodCode)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, 1, stripRuns(t, p))
		assert.False(t, roleExists(t, p))
	})

	t.Run("UnassignRole refused by the default-role flag never strips", func(t *testing.T) {
		p := setup(t)
		var everyone string
		require.NoError(t, p.f.ts.DB.QueryRow(
			`SELECT id FROM roles WHERE server_id = $1 AND is_default`, p.f.serverID).Scan(&everyone))
		// The pool pre-check refuses a default role first; it reads the role
		// as not default here, so only the in-transaction flag check refuses.
		p.hook.ArmRowValue("SELECT is_default, position FROM roles", 0, false)
		w := serve(t, p, p.h.UnassignRole, gin.Params{
			{Key: "id", Value: p.f.serverID}, {Key: "user_id", Value: p.f.member.ID}, {Key: "role_id", Value: everyone},
		}, "")
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.JSONEq(t, `{"error":"Cannot unassign default roles"}`, w.Body.String())
		assert.Equal(t, 1, p.hook.RowValueHits(), "the pre-check passed")
		assert.Zero(t, stripRuns(t, p), "the strip query never ran")
		assert.True(t, memberHoldsRole(t, p.f, p.role))
		requireUntouched(t, p.f.ts.DB, p.denyRow, 0, cleanupBit62, p.before)
		assert.Empty(t, adminAuditRows(t, p.f.ts.DB, p.f.serverID))
	})

	t.Run("control: UnassignRole of an ordinary role strips once", func(t *testing.T) {
		p := setup(t)
		w := serve(t, p, p.h.UnassignRole, gin.Params{
			{Key: "id", Value: p.f.serverID}, {Key: "user_id", Value: p.f.member.ID}, {Key: "role_id", Value: p.role},
		}, "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, 1, stripRuns(t, p))
		assert.False(t, memberHoldsRole(t, p.f, p.role))
	})
}

func TestAssignRole_Bit62AllowRole_NoConferral(t *testing.T) {
	send := int64(rbac.PermSendMessages)

	t.Run("assignment strips the role's bit-62 allow first", func(t *testing.T) {
		f := newCleanupFixture(t)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		allowRole := f.ts.CreateTestRole(t, f.serverID, "legacy-allow-assign", 1, 0)
		allowRow := f.legacyRow(t, f.channelID, "role", allowRole, cleanupBit62|send, 0)

		poller := startAdminPoller(t, r.resolver, f.serverID, f.member.ID, f.channelID)
		w := f.ts.DoRequest("POST", assignRolePath(f.serverID, f.member.ID), map[string]interface{}{"role_id": allowRole},
			testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		poller.finish(t)

		assert.True(t, memberHoldsRole(t, f, allowRole), "the role is assigned")
		allow, deny := overrideBits(t, f.ts.DB, allowRow)
		assert.Equal(t, [2]int64{send, 0}, [2]int64{allow, deny}, "bit 62 leaves, Send Messages stays")
		assert.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID))
		audit := adminAuditByOverride(t, f.ts.DB, f.serverID)
		require.Len(t, audit, 1)
		requireAdminAuditBy(t, audit[allowRow], &f.owner.ID, "role_assign", allowRow, f.channelID, "role", allowRole, cleanupBit62|send, 0, send, 0, false)
	})

	t.Run("a no-op assignment still strips", func(t *testing.T) {
		f := newCleanupFixture(t)
		r := newCleanupRunner(t, f.ts, f.ts.DB)
		allowRole := f.ts.CreateTestRole(t, f.serverID, "legacy-allow-held", 1, 0)
		f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, allowRole)
		allowRow := f.legacyRow(t, f.channelID, "role", allowRole, cleanupBit62, 0)
		require.True(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID),
			"precondition: the legacy allow confers bit 62 on the holder")

		w := f.ts.DoRequest("POST", assignRolePath(f.serverID, f.member.ID), map[string]interface{}{"role_id": allowRole},
			testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		allow, deny := overrideBits(t, f.ts.DB, allowRow)
		assert.Equal(t, [2]int64{0, 0}, [2]int64{allow, deny})
		assert.False(t, resolvesAdministrator(t, r.resolver, f.serverID, f.member.ID, f.channelID))
		audit := adminAuditByOverride(t, f.ts.DB, f.serverID)
		require.Len(t, audit, 1)
		requireAdminAuditBy(t, audit[allowRow], &f.owner.ID, "role_assign", allowRow, f.channelID, "role", allowRole, cleanupBit62, 0, 0, 0, false)
	})

	t.Run("control: a role with no bit-62 row strips nothing", func(t *testing.T) {
		f := newCleanupFixture(t)
		roleE, foreignRow, before := f.roleWriterControl(t, false)

		w := f.ts.DoRequest("POST", assignRolePath(f.serverID, f.member.ID), map[string]interface{}{"role_id": roleE},
			testhelpers.AuthHeaders(f.owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		assert.True(t, memberHoldsRole(t, f, roleE))
		requireUntouched(t, f.ts.DB, foreignRow, 0, cleanupBit62, before)
		assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))
	})

	// The actor holds Manage Roles and Manage Roles Assign above the role, so
	// the route middleware and the pool pre-check pass; the request then parks
	// on the guard's row lock while the role is raised above the actor, and
	// the in-transaction verdict refuses it. The strip comes after that
	// verdict, so nothing is written: no assignment, no strip, no audit row.
	// A refused transaction rolls back, so committed state alone cannot tell
	// "stripped, then refused" from "refused before the strip". The probe
	// while the request is parked at the guard can: the override row must not
	// be locked yet, because the strip takes it FOR UPDATE.
	t.Run("a refused assignment writes nothing", func(t *testing.T) {
		race := setupRoleRace(t)
		channelID := race.ts.CreateTestChannel(t, race.serverID, "refused-assign")
		race.ts.CreateLegacyChannelOverride(t, channelID, "role", race.roleID, cleanupBit62, 0)
		var allowRow string
		require.NoError(t, race.ts.DB.QueryRow(
			`SELECT id FROM channel_permission_overrides WHERE channel_id = $1`, channelID).Scan(&allowRow))
		_, _, before := overrideRowState(t, race.ts.DB, allowRow)

		barrier := holdRoleRowBarrier(t, race.probe, race.roleID)
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			done <- race.ts.DoRequest("POST", assignRolePath(race.serverID, race.target.ID),
				map[string]interface{}{"role_id": race.roleID}, testhelpers.AuthHeaders(race.actor.AccessToken))
		}()
		testdb.WaitForRowLockWaiter(t, race.probe, barrier.txID)
		probeTx, err := race.probe.Begin()
		require.NoError(t, err)
		var lockedID string
		lockErr := probeTx.QueryRow(
			`SELECT id FROM channel_permission_overrides WHERE id = $1 FOR UPDATE NOWAIT`, allowRow).Scan(&lockedID)
		require.NoError(t, probeTx.Rollback())
		barrier.commitPositionRaise(t, race.roleID, raceRoleRaisedPos)
		rec := <-done
		require.NoError(t, lockErr, "parked at the guard, the request has not yet locked the override row to strip it")

		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.False(t, race.assignmentExists(t), "no assignment")
		requireUntouched(t, race.ts.DB, allowRow, cleanupBit62, 0, before)
		assert.Empty(t, adminAuditRows(t, race.ts.DB, race.serverID), "no strip audit")
		assert.Zero(t, rowCountOf(t, race.ts.DB, `SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, channelID),
			"no rotation")
	})
}

func rowCountOf(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(query, args...).Scan(&n))
	return n
}

// --- Phase 4 M4 and M5: delete-all writers audit the bit-62 rows they
// delete, and an ambiguous commit leaves a log line instead of an audit row.

// deleteWriterRows plants on channelID one bit-62 row (a role nobody holds,
// allow 62|Send) and one ordinary row (the member, deny Send). A delete-all
// writer must audit the first and not the second.
func (f *cleanupFixture) deleteWriterRows(t *testing.T, channelID string) (roleID, legacyRow, ordinaryRow string) {
	t.Helper()
	send := int64(rbac.PermSendMessages)
	roleID = f.ts.CreateTestRole(t, f.serverID, "legacy-delete-writer", 1, 0)
	legacyRow = f.legacyRow(t, channelID, "role", roleID, cleanupBit62|send, 0)
	ordinaryRow = f.ordinaryRow(t, channelID, "user", f.member.ID, 0, send)
	return roleID, legacyRow, ordinaryRow
}

// requireOneDeletedAdminAudit asserts exactly one audit row, for the planted
// bit-62 row: the acting user, the writer's cause, override_deleted true, the
// planted values as decimal strings before, and zero after.
func requireOneDeletedAdminAudit(t *testing.T, f *cleanupFixture, cause, channelID, roleID, legacyRow string) {
	t.Helper()
	audit := adminAuditRows(t, f.ts.DB, f.serverID)
	require.Len(t, audit, 1, "one audit row, for the bit-62 override only")
	requireAdminAuditRow(t, audit[0], &f.owner.ID, channelID, map[string]any{
		"override_id":      legacyRow,
		"target_type":      "role",
		"target_id":        roleID,
		"allow_before":     itoa(cleanupBit62 | int64(rbac.PermSendMessages)),
		"deny_before":      "0",
		"allow":            "0",
		"deny":             "0",
		"channel_deleted":  false,
		"override_deleted": true,
		"cause":            cause,
	})
}

func TestEnablePermissionSync_AuditsDeletedAdministratorRows(t *testing.T) {
	f := newCleanupFixture(t)
	catID := createTestCategory(t, f.ts, f.serverID, "sync-enable-audit")
	assignChannelToCategory(t, f.ts, f.channelID, catID, false)
	roleID, legacyRow, ordinaryRow := f.deleteWriterRows(t, f.channelID)

	w := f.ts.DoRequest(http.MethodPut, channelPermSyncPath(f.channelID), map[string]bool{"sync_permissions": true},
		testhelpers.AuthHeaders(f.owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.False(t, overrideExists(t, f.ts.DB, legacyRow), "the sync enable deleted the bit-62 row")
	assert.False(t, overrideExists(t, f.ts.DB, ordinaryRow), "and the ordinary row")
	requireOneDeletedAdminAudit(t, f, "permission_sync_enable", f.channelID, roleID, legacyRow)
}

// A refused delete-all writer writes no audit row: the sync enable's 409 for
// a protected move_granted row comes before the collector.
func TestEnablePermissionSync_RefusedWritesNoAdministratorAudit(t *testing.T) {
	f := newCleanupFixture(t)
	catID := createTestCategory(t, f.ts, f.serverID, "sync-enable-refused")
	assignChannelToCategory(t, f.ts, f.channelID, catID, false)
	_, legacyRow, _ := f.deleteWriterRows(t, f.channelID)
	f.legacyMoveGrantRow(t, f.channelID, f.owner.ID, cleanupViewText)

	w := f.ts.DoRequest(http.MethodPut, channelPermSyncPath(f.channelID), map[string]bool{"sync_permissions": true},
		testhelpers.AuthHeaders(f.owner.AccessToken))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())

	assert.True(t, overrideExists(t, f.ts.DB, legacyRow), "nothing was deleted")
	assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID), "a refused writer writes no audit row")
}

func TestCategoryOverrideUpsert_AuditsDeletedAdministratorRows(t *testing.T) {
	f := newCleanupFixture(t)
	catID := createTestCategory(t, f.ts, f.serverID, "category-upsert-audit")
	assignChannelToCategory(t, f.ts, f.channelID, catID, true)
	roleID, legacyRow, ordinaryRow := f.deleteWriterRows(t, f.channelID)

	w := putOverride(f.ts, categoryOverridesPath(catID), f.owner.AccessToken, f.member.ID, "0", bitsJSON(int64(rbac.PermAttachFiles)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.False(t, overrideExists(t, f.ts.DB, legacyRow), "the copy deleted the bit-62 row")
	assert.False(t, overrideExists(t, f.ts.DB, ordinaryRow), "and the ordinary row")
	requireOneDeletedAdminAudit(t, f, "category_override_upsert", f.channelID, roleID, legacyRow)
}

// An ambiguous commit of an override writer that stripped bit 62 writes no
// audit row; one administrator_override_strip_unconfirmed line names the
// server, the cause and the channel and override ids, and no bitfield.
func TestUpsertChannelOverride_AmbiguousCommitLogsUnconfirmedStrip(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newCleanupFixture(t)
	r := newCleanupRunner(t, f.ts, f.ts.DB)
	_, roleRow, userRow := f.legacyPair(t)
	rbac.SetAuthorityCommitForTest(r.h, func(tx *sql.Tx) error {
		require.NoError(t, tx.Commit())
		return errors.New("authority commit acknowledgement lost")
	})

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = gin.Params{{Key: "id", Value: f.channelID}}
	c.Set("user_id", f.owner.ID)
	c.Request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(fmt.Sprintf(
		`{"target_type":"user","target_id":%q,"allow":"0","deny":%q}`, f.member.ID, bitsJSON(int64(rbac.PermAttachFiles)))))
	c.Request.Header.Set("Content-Type", "application/json")
	f.ts.AttachActorIdentity(t, c, f.owner.ID)
	r.h.UpsertChannelOverride(c)

	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID), "no audit row for an unconfirmed commit")
	var lines []map[string]any
	for _, e := range r.entries(t) {
		if e["failure_class"] == "administrator_override_strip_unconfirmed" {
			lines = append(lines, e)
		}
	}
	require.Len(t, lines, 1, "one unconfirmed-strip line")
	assert.Equal(t, f.serverID, lines[0]["server_id"])
	assert.Equal(t, "override_upsert", lines[0]["cause"])
	assert.Equal(t, []any{f.channelID}, lines[0]["channel_ids"])
	assert.ElementsMatch(t, []any{roleRow, userRow}, lines[0]["override_ids"])
	for _, key := range []string{"allow", "deny", "allow_before", "deny_before"} {
		assert.NotContains(t, lines[0], key, "no bitfield in the line")
	}
}

// Each pass logs the channels whose rows deny only the other type's view bit
// (Phase 4 M8): one ERROR line with the class, the count and the channel ids,
// before discovery. A text row with deny 9|10 and a voice row with deny 9 are
// the negative controls, and drift never stops the pass from completing.
func TestAdministratorOverrideCleanup_LogsViewBitDrift(t *testing.T) {
	f := newCleanupFixture(t)
	r := newCleanupRunner(t, f.ts, f.ts.DB)
	viewVoice := int64(rbac.PermViewVoiceChannels)
	drifted := f.textChannel(t, "drift-text")
	bothViews := f.textChannel(t, "drift-control-text")
	voice := f.ts.CreateVoiceChannel(t, f.serverID, "drift-control-voice")
	for _, row := range []struct {
		channelID string
		deny      int64
	}{{drifted, viewVoice}, {bothViews, viewVoice | cleanupViewText}, {voice, viewVoice}} {
		_, err := f.ts.DB.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			VALUES (gen_random_uuid(), $1, 'user', $2, 0, $3)`, row.channelID, f.member.ID, row.deny)
		require.NoError(t, err, "the CHECK admits a deny of bit 9 on any channel")
	}

	outcome := r.runPass(t)

	assert.Equal(t, msgCleanupComplete, outcome["msg"], "drift never blocks completion")
	var drift []map[string]any
	for _, e := range r.entries(t) {
		if e["failure_class"] == "admin_override_cleanup_view_bit_drift" {
			drift = append(drift, e)
		}
	}
	require.Len(t, drift, 1, "one drift line per pass")
	assert.Equal(t, "ERROR", strings.ToUpper(fmt.Sprint(drift[0]["level"])))
	assert.EqualValues(t, 1, drift[0]["count"])
	assert.Equal(t, []any{drifted}, drift[0]["channel_ids"], "only the text row that denies bit 9 without bit 10")
}

// --- Phase 8 B2: a role writer that strips bit 62 fences key candidates for ALL
// users on the stripped channels, not only the target's.

// roleKeyFenceFixture seeds channel X where @everyone denies View Text and role
// R carries a legacy bit-62 allow, so a member's only view of X is R's bit 62.
// Member A (not the writer's target) holds R, a wrapped key and a pending key
// request on X. Channel Y has no bit-62 row; A holds the same key state there.
type roleKeyFenceFixture struct {
	*cleanupFixture
	a, d, c testhelpers.TestUser
	role    string
	chanY   string
}

func newRoleKeyFenceFixture(t *testing.T) roleKeyFenceFixture {
	t.Helper()
	f := newCleanupFixture(t)
	a := f.ts.CreateTestUser(t, "fencea")
	c := f.ts.CreateTestUser(t, "fencec")
	d := f.ts.CreateTestUser(t, "fenced")
	f.ts.AddMemberToServer(t, f.serverID, a.ID, "member")
	f.ts.AddMemberToServer(t, f.serverID, d.ID, "member")
	f.ts.AddMemberToServer(t, f.serverID, c.ID, "member")
	var everyone string
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default`, f.serverID).Scan(&everyone))
	f.ordinaryRow(t, f.channelID, "role", everyone, 0, cleanupViewText)
	role := f.ts.CreateTestRole(t, f.serverID, "legacy-key-fence", 1, 0)
	f.legacyRow(t, f.channelID, "role", role, cleanupBit62, 0)
	f.ts.AssignRoleToUser(t, f.serverID, a.ID, role)
	f.ts.AssignRoleToUser(t, f.serverID, d.ID, role)
	chanY := f.textChannel(t, "fence-control")
	for _, ch := range []string{f.channelID, chanY} {
		for _, u := range []testhelpers.TestUser{a, d} {
			f.holdKey(t, ch, u.ID)
			_, err := f.ts.DB.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, ch, u.ID)
			require.NoError(t, err)
		}
	}
	return roleKeyFenceFixture{cleanupFixture: f, a: a, d: d, c: c, role: role, chanY: chanY}
}

func (r roleKeyFenceFixture) keyState(t *testing.T, channelID, userID string) (keys, pending int) {
	t.Helper()
	keys = rowCountOf(t, r.ts.DB, `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, channelID, userID)
	pending = rowCountOf(t, r.ts.DB, `SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`, channelID, userID)
	return keys, pending
}

func TestRoleWriters_StripFencesKeysOfEveryHolder(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(r roleKeyFenceFixture) *httptest.ResponseRecorder
	}{
		{"AssignRole to another member", func(r roleKeyFenceFixture) *httptest.ResponseRecorder {
			return r.ts.DoRequest("POST", assignRolePath(r.serverID, r.c.ID), map[string]interface{}{"role_id": r.role},
				testhelpers.AuthHeaders(r.owner.AccessToken))
		}},
		{"AssignRole no-op to a member who already holds the role", func(r roleKeyFenceFixture) *httptest.ResponseRecorder {
			return r.ts.DoRequest("POST", assignRolePath(r.serverID, r.a.ID), map[string]interface{}{"role_id": r.role},
				testhelpers.AuthHeaders(r.owner.AccessToken))
		}},
		{"UnassignRole from another holder", func(r roleKeyFenceFixture) *httptest.ResponseRecorder {
			r.ts.AssignRoleToUser(t, r.serverID, r.c.ID, r.role)
			return r.ts.DoRequest("DELETE", unassignRolePath(r.serverID, r.c.ID, r.role), nil,
				testhelpers.AuthHeaders(r.owner.AccessToken))
		}},
		{"DeleteRole", func(r roleKeyFenceFixture) *httptest.ResponseRecorder {
			return r.ts.DoRequest("DELETE", rolePath(r.serverID, r.role), nil, testhelpers.AuthHeaders(r.owner.AccessToken))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRoleKeyFenceFixture(t)
			// A and D hold R and key state on X. The writer's target is C, or
			// A on the no-op path, so D is never the target and only the fence
			// can purge it there.
			for _, u := range []testhelpers.TestUser{r.a, r.d} {
				keys, pending := r.keyState(t, r.channelID, u.ID)
				require.Equal(t, [2]int{1, 1}, [2]int{keys, pending}, "precondition: a holder has key state on X")
			}

			w := tc.call(r)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			for _, u := range []testhelpers.TestUser{r.a, r.d} {
				keys, pending := r.keyState(t, r.channelID, u.ID)
				assert.Equal(t, [2]int{0, 0}, [2]int{keys, pending}, "a holder loses key and pending row on the stripped channel")
			}
			assert.Len(t, revocations(t, r.ts.DB, r.channelID), 1, "the stripped channel rotates exactly once")
			for _, u := range []testhelpers.TestUser{r.a, r.d} {
				keys, pending := r.keyState(t, r.chanY, u.ID)
				assert.Equal(t, [2]int{1, 1}, [2]int{keys, pending}, "control: a channel the strip did not touch keeps its rows")
			}
			assert.Len(t, keyHolders(t, r.ts.DB, r.chanY), 4, "control: nobody loses a key on the untouched channel")
		})
	}
}

// TestRoleWriters_NoopStripFencesLinkedChat: an AssignRole of a role the
// member already holds still strips the role's bit-62 allow on a voice
// channel. A holder whose only View Voice was that allow loses the voice
// channel and, with it, its linked chat (#467), so the no-op path fences the
// chat for every holder too.
func TestRoleWriters_NoopStripFencesLinkedChat(t *testing.T) {
	f := newCleanupFixture(t)
	a := f.ts.CreateTestUser(t, "chatfencea")
	d := f.ts.CreateTestUser(t, "chatfenced")
	f.ts.AddMemberToServer(t, f.serverID, a.ID, "member")
	f.ts.AddMemberToServer(t, f.serverID, d.ID, "member")
	var everyone string
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default`, f.serverID).Scan(&everyone))
	voiceID := f.ts.CreateVoiceChannel(t, f.serverID, "chat-fence-voice")
	chatID := createLinkedTextChannel(t, f.ts, f.serverID, voiceID, "chat-fence-chat")
	f.ordinaryRow(t, voiceID, "role", everyone, 0, int64(rbac.PermViewVoiceChannels))
	role := f.ts.CreateTestRole(t, f.serverID, "legacy-chat-fence", 1, 0)
	f.legacyRow(t, voiceID, "role", role, cleanupBit62, 0)
	f.ts.AssignRoleToUser(t, f.serverID, a.ID, role)
	f.ts.AssignRoleToUser(t, f.serverID, d.ID, role)
	for _, u := range []testhelpers.TestUser{a, d} {
		f.holdKey(t, chatID, u.ID)
	}
	f.holdKey(t, chatID, f.owner.ID)

	w := f.ts.DoRequest("POST", assignRolePath(f.serverID, a.ID), map[string]interface{}{"role_id": role},
		testhelpers.AuthHeaders(f.owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Equal(t, []string{f.owner.ID}, keyHolders(t, f.ts.DB, chatID),
		"both holders lose the chat key; the owner keeps it")
	assert.Len(t, revocations(t, f.ts.DB, chatID), 1, "the chat rotates exactly once")
}
