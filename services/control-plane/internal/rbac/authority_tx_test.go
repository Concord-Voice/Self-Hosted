package rbac

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerVisibilityCaptureAdvisoryKey_IsStableAndDomainSeparated(t *testing.T) {
	serverID := "11111111-2222-4333-8444-555555555555"

	first, err := ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)
	second, err := ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)

	assert.Equal(t, first, second, "the key must be stable across calls")

	other, err := ServerVisibilityCaptureAdvisoryKey("99999999-2222-4333-8444-555555555555")
	require.NoError(t, err)
	assert.NotEqual(t, first, other, "distinct servers take distinct locks")
}

func TestServerVisibilityCaptureAdvisoryKey_DiffersFromOtherDomains(t *testing.T) {
	serverID := "11111111-2222-4333-8444-555555555555"

	key, err := ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)

	// The same UUID under any other domain string must land elsewhere in the
	// advisory key space. Recompute the internal/users domain locally rather
	// than importing it (that package must not become an rbac dependency).
	otherDomain := advisoryKeyForTest("activity_settings_cleanup\x00" + serverID)
	voiceDomain := advisoryKeyForTest("voice_lifecycle\x00" + serverID)

	assert.NotEqual(t, otherDomain, key)
	assert.NotEqual(t, voiceDomain, key)
}

func TestServerVisibilityCaptureAdvisoryKey_InvalidServer_Errors(t *testing.T) {
	t.Run("empty server id", func(t *testing.T) {
		_, err := ServerVisibilityCaptureAdvisoryKey("")
		require.Error(t, err)
	})

	t.Run("nil uuid", func(t *testing.T) {
		_, err := ServerVisibilityCaptureAdvisoryKey(uuid.Nil.String())
		require.Error(t, err)
	})

	t.Run("malformed uuid", func(t *testing.T) {
		_, err := ServerVisibilityCaptureAdvisoryKey("not-a-uuid")
		require.Error(t, err)
	})
}

func TestLockServerVisibilityCapture_InvalidInput_ErrorsBeforeAnyStatement(t *testing.T) {
	t.Run("nil transaction", func(t *testing.T) {
		err := LockServerVisibilityCapture(context.Background(), nil, uuid.New().String())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "transaction unavailable")
	})

	t.Run("invalid server id", func(t *testing.T) {
		// tx is nil, so reaching ExecContext would panic. The server-id
		// validation must run first and return, which it does because the nil
		// check precedes it and the key derivation precedes the statement.
		var tx *sql.Tx
		require.NotPanics(t, func() {
			err := LockServerVisibilityCapture(context.Background(), tx, "not-a-uuid")
			require.Error(t, err)
		})
	})
}

func TestWithAuthorityCapture_LocksUserForeignKeysBeforeServerParent(t *testing.T) {
	source, err := os.ReadFile("authority_tx.go")
	require.NoError(t, err)
	body := string(source)
	start := strings.Index(body, "func (h *Handler) withAuthorityCapture(")
	require.GreaterOrEqual(t, start, 0)
	end := strings.Index(body[start:], "// LockAuthorityPrincipalsTx locks")
	require.Greater(t, end, 0)
	body = body[start : start+end]
	principalLock := strings.Index(body, "LockAuthorityPrincipalsTx(ctx, tx, principalIDs)")
	serverLock := strings.Index(body, "SELECT id FROM servers WHERE id = $1 FOR UPDATE")
	require.GreaterOrEqual(t, principalLock, 0)
	require.GreaterOrEqual(t, serverLock, 0)
	assert.Less(t, principalLock, serverLock,
		"user FKs must be locked before the server parent to prevent hidden-FK deadlocks")
	lifecycleLock := strings.Index(body, "lockAuthorityLifecyclePrincipalsTx(ctx, tx, lifecyclePrincipalIDs)")
	visibilityLock := strings.Index(body, "LockServerVisibilityCapture(ctx, tx, serverID)")
	require.GreaterOrEqual(t, lifecycleLock, 0)
	assert.Less(t, visibilityLock, lifecycleLock,
		"visibility advisory lock must precede lifecycle advisory locks")
	assert.Less(t, lifecycleLock, principalLock,
		"lifecycle advisory locks must precede ordinary user locks")
}

func TestCaptureChannelKeyCandidatesTx_OversizedLegacyHistoryIsBounded(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	owner := dbtest.CreateUser(t, db)
	serverID, channelID := uuid.NewString(), uuid.NewString()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'candidate-cap-server', $2)`, serverID, owner)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM servers WHERE id = $1`, serverID) })
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'candidate-cap-channel', 'text')`, channelID, serverID)
	require.NoError(t, err)
	for i := 0; i < 501; i++ {
		candidate := dbtest.CreateUser(t, db)
		_, err = db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'a2V5', 1)`, channelID, candidate)
		require.NoError(t, err)
	}
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	candidates, err := CaptureChannelKeyCandidatesTx(ctx, tx, []string{channelID}, 500)
	require.NoError(t, err, "legacy oversized history must not abort the authority mutation")
	assert.Len(t, candidates[channelID], 500, "cleanup candidates remain bounded")
}

func TestCaptureAuthorityCandidates_TargetedUserIsLimitedToDurableChannels(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	owner := dbtest.CreateUser(t, db)
	target := dbtest.CreateUser(t, db)
	serverID := uuid.NewString()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'targeted-candidate-server', $2)`, serverID, owner)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM servers WHERE id = $1`, serverID) })

	keyChannelID, pendingChannelID, hiddenChannelID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, channelID := range []string{keyChannelID, pendingChannelID, hiddenChannelID} {
		_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, $3, 'text')`, channelID, serverID, channelID)
		require.NoError(t, err)
	}
	_, err = db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'a2V5', 1)`, keyChannelID, target)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, pendingChannelID, target)
	require.NoError(t, err)

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	targetID := target.String()
	candidates, err := captureAuthorityCandidates(ctx, tx, []string{keyChannelID, pendingChannelID, hiddenChannelID}, &targetID)
	require.NoError(t, err)
	assert.Equal(t, []string{targetID}, candidates[keyChannelID])
	assert.Equal(t, []string{targetID}, candidates[pendingChannelID])
	assert.Empty(t, candidates[hiddenChannelID], "a user with no durable key state must not receive a channel revocation")
}

func TestRecordDeniedChannelKeyCandidates_OmitsEmptyCandidateSets(t *testing.T) {
	deniedByChannel := make(map[string][]string)
	recordDeniedChannelKeyCandidates(deniedByChannel, "visible-channel", nil)
	assert.NotContains(t, deniedByChannel, "visible-channel")

	deniedUserIDs := []string{"denied-user"}
	recordDeniedChannelKeyCandidates(deniedByChannel, "denied-channel", deniedUserIDs)
	assert.Equal(t, deniedUserIDs, deniedByChannel["denied-channel"])
}

func TestLockAuthorityPrincipalsTx_ValidatesAndRequiresEveryUser(t *testing.T) {
	ctx := context.Background()
	t.Run("invalid id is rejected before the transaction is used", func(t *testing.T) {
		assert.Error(t, LockAuthorityPrincipalsTx(ctx, nil, []string{"not-a-uuid"}))
	})

	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	userID := dbtest.CreateUser(t, db).String()

	t.Run("existing user is locked", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback() })
		require.NoError(t, LockAuthorityPrincipalsTx(ctx, tx, []string{userID}))

		probe, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = probe.Rollback() })
		var lockedID string
		err = probe.QueryRowContext(ctx,
			`SELECT id FROM users WHERE id = $1 FOR UPDATE NOWAIT`, userID,
		).Scan(&lockedID)
		require.Error(t, err, "a second transaction must not acquire the principal row lock")
	})
	t.Run("missing user fails closed", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback() })
		err = LockAuthorityPrincipalsTx(ctx, tx, []string{uuid.NewString()})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no longer exists")
	})
}

func TestWithAuthorityCapture_WriteError_RollsBack(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	owner := dbtest.CreateUser(t, db)
	serverID := uuid.NewString()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'rollback-server', $2)`, serverID, owner)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM servers WHERE id = $1`, serverID) })

	h := &Handler{db: db}
	writeErr := errors.New("authority write failed")
	_, err = h.withAuthorityCapture(ctx, serverID, nil, nil,
		func(context.Context, *sql.Tx) error { return writeErr }, owner.String())
	require.Error(t, err)
	assert.ErrorIs(t, err, writeErr)

	var name string
	require.NoError(t, db.QueryRow(`SELECT name FROM servers WHERE id = $1`, serverID).Scan(&name))
	assert.Equal(t, "rollback-server", name)
}

func TestWithAuthorityCapture_CommitError_AbandonsPlanAfterCommit(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	owner := dbtest.CreateUser(t, db)
	serverID := uuid.NewString()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'before-commit', $2)`, serverID, owner)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM servers WHERE id = $1`, serverID) })

	stub := &presenceRecheckStub{plan: &presenceRecheckPlanStub{work: true}}
	h := &Handler{db: db}
	h.SetPresenceRecheck(stub)
	commitErr := errors.New("commit acknowledgement lost")
	h.authorityCommit = func(tx *sql.Tx) error {
		require.NoError(t, tx.Commit())
		return commitErr
	}

	plan, err := h.withAuthorityCapture(ctx, serverID, nil, nil,
		func(ctx context.Context, tx *sql.Tx) error {
			_, updateErr := tx.ExecContext(ctx, `UPDATE servers SET name = 'committed' WHERE id = $1`, serverID)
			return updateErr
		}, owner.String())
	require.Error(t, err)
	assert.True(t, IsAmbiguousAuthorityCommit(err))
	assert.Nil(t, plan)
	assert.Equal(t, []string{"PrepareCapture", "CaptureVisibility", "Abandon"}, stub.sequence)
	assert.Equal(t, []string{"ambiguous_commit"}, stub.abandons)

	var name string
	require.NoError(t, db.QueryRow(`SELECT name FROM servers WHERE id = $1`, serverID).Scan(&name))
	assert.Equal(t, "committed", name)
}

// ORDERING REGRESSION LOCK. Phase 1 must run BEFORE BeginTx, outside the
// advisory lock. Collapsing the two phases back into one tx-bound call would
// make advisory-lock hold time O(#senders) instead of O(#affected channels) —
// on a 1000-participant channel that is ~1000 sequential round trips holding a
// lock that serializes every RBAC mutation on the server. h.db is deliberately
// nil: if BeginTx were reached before PrepareCapture returned its error, this
// would panic on a nil *sql.DB.
func TestWithAuthorityCapture_PrepareCaptureError_NeverOpensTheTransaction(t *testing.T) {
	stub := &presenceRecheckStub{prepareErr: errors.New("candidate read failed")}
	h := &Handler{}
	h.SetPresenceRecheck(stub)
	wrote := false

	var (
		plan PresenceRecheckPlan
		err  error
	)
	require.NotPanics(t, func() {
		plan, err = h.withAuthorityCapture(
			context.Background(), uuid.New().String(), []string{"channel"}, nil,
			func(context.Context, *sql.Tx) error { wrote = true; return nil },
		)
	}, "BeginTx must never be reached when PrepareCapture fails")

	require.Error(t, err)
	assert.Nil(t, plan)
	assert.False(t, wrote, "the permission write never happens (spec section 8, class 1)")
	assert.Equal(t, []string{"PrepareCapture"}, stub.sequence,
		"no CaptureVisibility, no Execute, no Abandon")
}

// A nil recheck is the pre-#2445 default. Phase 1 must still be a no-op that
// returns a nil plan, so the handler falls through to the transaction with no
// capture at all rather than failing the write.
func TestWithAuthorityCapture_NilRecheck_SkipsCaptureEntirely(t *testing.T) {
	h := &Handler{}

	plan, err := h.preparePresenceCapture(
		context.Background(), uuid.New().String(), nil, nil,
	)

	require.NoError(t, err)
	assert.Nil(t, plan, "a nil recheck produces no plan and therefore no dispatch")
}

// regression: a visible member's UUID spelling cannot turn
// them into a denied key recipient and purge their durable key.
func TestSecurity166_UppercaseVisibleCandidateKeepsChannelKey(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()

	owner := dbtest.CreateUser(t, db)
	actor := dbtest.CreateUser(t, db)
	member := dbtest.CreateUser(t, db)
	serverID, channelID, roleID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'uuid-case-keys', $2)`, serverID, owner)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, serverID, member)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed) VALUES ($1, $2, '@all', 0, $3, TRUE, TRUE)`, roleID, serverID, int64(BasePermissions))
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, serverID, member, roleID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'keys', 'text')`, channelID, serverID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'a2V5', 1)`, channelID, member)
	require.NoError(t, err)

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	h := &Handler{db: db, resolver: NewResolver(db, nil, nil)}
	_, denied, err := h.RevokeDeniedChannelKeyCandidatesTx(ctx, tx, serverID, actor.String(), []string{channelID}, ChannelKeyCandidates{
		channelID: {strings.ToUpper(member.String())},
	})
	require.NoError(t, err)
	assert.Empty(t, denied, "a visible member must not be marked denied because their UUID is uppercase")
	var retained int
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, channelID, member).Scan(&retained))
	assert.Equal(t, 1, retained, "a visible member's durable key must remain")
}

func TestSecurity166_CanonicalChannelKeyCandidatesMergeUUIDAliases(t *testing.T) {
	channelID := uuid.NewString()
	userID := uuid.NewString()

	channels, candidates, err := canonicalChannelKeyCandidates(
		[]string{strings.ToUpper(channelID), "{" + channelID + "}", channelID},
		ChannelKeyCandidates{
			strings.ToUpper(channelID): {strings.ToUpper(userID), userID},
			"{" + channelID + "}":      {userID},
		},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{channelID}, channels, "one channel rotation per UUID regardless of spelling")
	assert.Equal(t, ChannelKeyCandidates{channelID: {userID}}, candidates,
		"candidate aliases must merge into one canonical, deduplicated recipient set")
}

func TestSecurity166_CanonicalChannelKeyCandidatesRejectMalformedIDs(t *testing.T) {
	channelID := uuid.NewString()
	userID := uuid.NewString()
	for name, tc := range map[string]struct {
		channelIDs []string
		candidates ChannelKeyCandidates
	}{
		"candidate channel": {nil, ChannelKeyCandidates{"bad-channel": {userID}}},
		"candidate user":    {nil, ChannelKeyCandidates{channelID: {"bad-user"}}},
		"requested channel": {[]string{"bad-channel"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := canonicalChannelKeyCandidates(tc.channelIDs, tc.candidates)
			require.Error(t, err)
		})
	}
}

func TestSecurity166_DeniedChannelKeyCandidatesComparesUUIDValues(t *testing.T) {
	visibleID := uuid.NewString()
	deniedID := uuid.NewString()

	denied, err := deniedChannelKeyCandidates(
		[]string{strings.ToUpper(visibleID), deniedID},
		[]string{visibleID},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{deniedID}, denied,
		"a visible UUID alias must be retained while a distinct candidate is denied")
}

func TestSecurity166_DeniedChannelKeyCandidatesRejectMalformedIDs(t *testing.T) {
	validID := uuid.NewString()
	for name, tc := range map[string]struct {
		candidates []string
		visible    []string
	}{
		"visible":   {[]string{validID}, []string{"bad-visible"}},
		"candidate": {[]string{"bad-candidate"}, []string{validID}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := deniedChannelKeyCandidates(tc.candidates, tc.visible)
			require.Error(t, err)
		})
	}
}

func advisoryKeyForTest(domain string) int64 {
	digest := sha256.Sum256([]byte(domain))
	return int64(binary.BigEndian.Uint64(digest[:8])) //nolint:gosec // test-local mirror of the production derivation
}

// departedFenceFixture is a server whose departed user is no longer a member,
// with a complete text channel, a voice channel whose initial distribution is
// incomplete but still distributable, its complete chat, and a voice channel
// whose creator is the departed user (deleted with its chat).
func departedFenceFixture(t *testing.T, db *sql.DB) (serverID, departed string, channelIDs []string) {
	t.Helper()
	owner := dbtest.CreateUser(t, db).String()
	departed = dbtest.CreateUser(t, db).String()
	serverID = uuid.NewString()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'departed-fence', $2)`, serverID, owner)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM servers WHERE id = $1`, serverID) })
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`, serverID, owner)
	require.NoError(t, err)
	channel := func(kind, linked string) string {
		id := uuid.NewString()
		_, err := db.Exec(`INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id)
			VALUES ($1, $2, $3, $4, NULLIF($5, '')::uuid)`, id, serverID, "df-"+id[:8], kind, linked)
		require.NoError(t, err)
		return id
	}
	key := func(channelID, userID string) {
		_, err := db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'a2V5', 1)`, channelID, userID)
		require.NoError(t, err)
	}
	marker := func(channelID, creatorID string) {
		_, err := db.Exec(`INSERT INTO channel_initial_key_distributions (channel_id, creator_id) VALUES ($1, $2)`, channelID, creatorID)
		require.NoError(t, err)
	}
	text := channel("text", "")
	key(text, owner)
	key(text, departed)
	_, err = db.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, text, departed)
	require.NoError(t, err)
	voice := channel("voice", "")
	key(voice, departed)
	marker(voice, owner)
	chat := channel("text", voice)
	key(chat, departed)
	orphanVoice := channel("voice", "")
	marker(orphanVoice, departed)
	orphanChat := channel("text", orphanVoice)
	key(orphanChat, departed)

	tx, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	h := &Handler{db: db, resolver: NewResolver(db, nil, nil)}
	channelIDs, err = h.LockServerAuthorityChannelsTx(context.Background(), tx, serverID)
	require.NoError(t, err)
	return serverID, departed, channelIDs
}

func fenceStateForTest(t *testing.T, tx *sql.Tx, serverID string) string {
	t.Helper()
	var state string
	require.NoError(t, tx.QueryRow(`
		SELECT concat_ws(E'\n',
			(SELECT string_agg(r.channel_id || ':' || r.revoked_epoch || '->' || r.successor_epoch || ':' || r.reason || ':' || COALESCE(r.revoked_by::text, ''), ',' ORDER BY r.channel_id, r.revoked_epoch)
			   FROM key_revocations r),
			(SELECT string_agg(k.channel_id || ':' || k.user_id || ':' || k.key_version, ',' ORDER BY k.channel_id, k.user_id) FROM channel_keys k),
			(SELECT string_agg(p.channel_id || ':' || p.user_id, ',' ORDER BY p.channel_id, p.user_id) FROM pending_key_requests p),
			(SELECT string_agg(c.id::text, ',' ORDER BY c.id) FROM channels c WHERE c.server_id = $1),
			(SELECT string_agg(d.channel_id || ':' || d.key_version, ',' ORDER BY d.channel_id) FROM channel_initial_key_distributions d))`,
		serverID).Scan(&state))
	return state
}

// TestFenceKnownLossTx_DepartedNonMemberMatchesPerChannelPath: for a departed
// user who is no longer a member, FenceKnownLossTx (set-based) writes the same
// ledger rows, epochs, purges and channel deletions, and returns the same
// rotations and denied users, as the per-channel visibility walk.
func TestFenceKnownLossTx_DepartedNonMemberMatchesPerChannelPath(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	serverID, departed, channelIDs := departedFenceFixture(t, db)
	require.Len(t, channelIDs, 5)
	h := &Handler{db: db, resolver: NewResolver(db, nil, nil)}

	run := func(fence func(*sql.Tx) ([]keyrotation.Rotation, map[string][]string, error)) (string, []keyrotation.Rotation, map[string][]string) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		rotations, denied, err := fence(tx)
		require.NoError(t, err)
		return fenceStateForTest(t, tx, serverID), rotations, denied
	}
	candidates := make(ChannelKeyCandidates, len(channelIDs))
	for _, channelID := range channelIDs {
		candidates[channelID] = []string{departed}
	}
	wantState, wantRotations, wantDenied := run(func(tx *sql.Tx) ([]keyrotation.Rotation, map[string][]string, error) {
		return h.revokeDeniedChannelKeyCandidatesTx(ctx, tx, serverID, revocationActor{id: departed}, channelIDs, candidates)
	})
	gotState, gotRotations, gotDenied := run(func(tx *sql.Tx) ([]keyrotation.Rotation, map[string][]string, error) {
		return h.FenceKnownLossTx(ctx, tx, serverID, departed, departed, channelIDs)
	})
	assert.Equal(t, wantState, gotState)
	assert.Equal(t, wantRotations, gotRotations)
	assert.Equal(t, wantDenied, gotDenied)
	assert.Len(t, wantRotations, 4, "the deleted orphan chat is skipped")
}

// TestFenceKnownLossTx_DepartedNonMemberRefusesAChannelOfAnotherServer: the
// set-based path skips the per-channel visibility filter, so a channel of
// another server in the set refuses the whole fence with
// keyrotation.ErrChannelServerMismatch and writes nothing on either server.
func TestFenceKnownLossTx_DepartedNonMemberRefusesAChannelOfAnotherServer(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	serverID, departed, channelIDs := departedFenceFixture(t, db)
	otherServerID, _, otherChannelIDs := departedFenceFixture(t, db)
	h := &Handler{db: db, resolver: NewResolver(db, nil, nil)}
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	before := fenceStateForTest(t, tx, serverID)
	otherBefore := fenceStateForTest(t, tx, otherServerID)

	mixed := append(append([]string(nil), channelIDs...), otherChannelIDs[0])
	rotations, denied, err := h.FenceKnownLossTx(ctx, tx, serverID, departed, departed, mixed)
	require.ErrorIs(t, err, keyrotation.ErrChannelServerMismatch)
	assert.Nil(t, rotations)
	assert.Nil(t, denied)
	assert.Equal(t, before, fenceStateForTest(t, tx, serverID), "the fenced server is unchanged")
	assert.Equal(t, otherBefore, fenceStateForTest(t, tx, otherServerID), "the other server is unchanged")
}

// TestFenceKnownLossTx_RemainingMemberKeepsVisibilityWalk: a user who still
// holds a membership row keeps the per-channel visibility filter, so a channel
// they still see is rotated without purging their key.
func TestFenceKnownLossTx_RemainingMemberKeepsVisibilityWalk(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	serverID, departed, channelIDs := departedFenceFixture(t, db)
	_, err := db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`, serverID, departed)
	require.NoError(t, err)
	roleID := uuid.NewString()
	_, err = db.Exec(`INSERT INTO roles (id, server_id, name, permissions, position) VALUES ($1, $2, 'viewer', $3, 1)`,
		roleID, serverID, int64(PermViewTextChannels|PermViewVoiceChannels))
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, serverID, departed, roleID)
	require.NoError(t, err)
	h := &Handler{db: db, resolver: NewResolver(db, nil, nil)}
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	rotations, denied, err := h.FenceKnownLossTx(ctx, tx, serverID, departed, departed, channelIDs)
	require.NoError(t, err)
	assert.NotEmpty(t, rotations)
	for channelID, users := range denied {
		assert.NotContains(t, users, departed, "a member who still sees %s keeps it", channelID)
	}
}

// TestFenceKnownLossTx_RefusesNonCanonicalInputBeforeAnyStatement: a malformed
// server, actor, channel or denied-user ID is refused with no transaction
// statement (the tx is nil, so any statement would panic).
func TestFenceKnownLossTx_RefusesNonCanonicalInputBeforeAnyStatement(t *testing.T) {
	h := &Handler{}
	valid := uuid.NewString()
	cases := []struct {
		name                     string
		serverID, actorID, users string
		channelIDs               []string
		want                     string
	}{
		{"server", "not-a-uuid", valid, valid, []string{valid}, "server"},
		{"actor", valid, "not-a-uuid", valid, []string{valid}, "invalid user ID"},
		{"channel", valid, valid, valid, []string{"not-a-uuid"}, "channel ID"},
		{"denied user", valid, valid, "not-a-uuid", []string{valid}, "candidate user ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rotations, denied, err := h.FenceKnownLossTx(context.Background(), nil, tc.serverID, tc.actorID, tc.users, tc.channelIDs)
			require.Error(t, err)
			assert.Contains(t, strings.ToLower(err.Error()), strings.ToLower(tc.want))
			assert.Nil(t, rotations)
			assert.Nil(t, denied)
		})
	}
}

// TestFenceKnownLossTx_NoChannelsIsNoop: an empty channel set issues no
// statement and returns empty, non-nil results.
func TestFenceKnownLossTx_NoChannelsIsNoop(t *testing.T) {
	h := &Handler{}
	rotations, denied, err := h.FenceKnownLossTx(context.Background(), nil, uuid.NewString(), uuid.NewString(), uuid.NewString(), nil)
	require.NoError(t, err)
	assert.NotNil(t, rotations)
	assert.Empty(t, rotations)
	assert.NotNil(t, denied)
	assert.Empty(t, denied)
}

// TestFenceKnownLossTx_ReportsStatementFailures: a failed membership read and
// a failed set-based rotation each return their error and no partial result.
func TestFenceKnownLossTx_ReportsStatementFailures(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	serverID, departed, channelIDs := departedFenceFixture(t, db)
	h := &Handler{db: db, resolver: NewResolver(db, nil, nil)}
	cases := []struct {
		name, rename, want string
	}{
		{"membership read", "server_members", "check departed user membership"},
		{"set-based rotation", "channel_initial_key_distributions", "revoke topology channel key candidates"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			// The rename is DDL, which only the owner may run. It commits on
			// the owner pool and is reverted before the next case; the code
			// under test stays on the runtime-role handle.
			admin := dbtest.AdminDB(t)
			_, err := admin.Exec(`ALTER TABLE ` + tc.rename + ` RENAME TO authority_tx_gone`)
			require.NoError(t, err)
			defer func() {
				_, revertErr := admin.Exec(`ALTER TABLE authority_tx_gone RENAME TO ` + tc.rename)
				require.NoError(t, revertErr)
			}()
			tx, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			rotations, denied, err := h.FenceKnownLossTx(ctx, tx, serverID, departed, departed, channelIDs)
			require.ErrorContains(t, err, tc.want)
			assert.Nil(t, rotations)
			assert.Nil(t, denied)
		})
	}
}
