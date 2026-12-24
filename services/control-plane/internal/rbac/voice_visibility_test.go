package rbac_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"sort"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type voiceVisibilityScriptedConnector struct {
	conn *voiceVisibilityScriptedConn
}

func (c *voiceVisibilityScriptedConnector) Connect(context.Context) (driver.Conn, error) {
	return c.conn, nil
}

func (c *voiceVisibilityScriptedConnector) Driver() driver.Driver {
	return voiceVisibilityScriptedDriver{}
}

type voiceVisibilityScriptedDriver struct{}

func (voiceVisibilityScriptedDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("voice visibility scripted driver requires Connector")
}

type voiceVisibilityScriptedConn struct {
	queryCount int
	query      string
	args       []driver.NamedValue
	queryErr   error
	columns    []string
	rows       [][]driver.Value
	iterErr    error
	closeErr   error
}

func (*voiceVisibilityScriptedConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}

func (*voiceVisibilityScriptedConn) Close() error { return nil }

func (*voiceVisibilityScriptedConn) Begin() (driver.Tx, error) {
	return nil, errors.New("unexpected transaction")
}

func (c *voiceVisibilityScriptedConn) QueryContext(
	_ context.Context,
	query string,
	args []driver.NamedValue,
) (driver.Rows, error) {
	c.queryCount++
	c.query = query
	c.args = append([]driver.NamedValue(nil), args...)
	if c.queryErr != nil {
		return nil, c.queryErr
	}
	return &voiceVisibilityScriptedRows{
		columns:  append([]string(nil), c.columns...),
		rows:     c.rows,
		iterErr:  c.iterErr,
		closeErr: c.closeErr,
	}, nil
}

type voiceVisibilityScriptedRows struct {
	columns  []string
	rows     [][]driver.Value
	index    int
	iterErr  error
	closeErr error
}

func (r *voiceVisibilityScriptedRows) Columns() []string { return r.columns }

func (r *voiceVisibilityScriptedRows) Close() error { return r.closeErr }

func (r *voiceVisibilityScriptedRows) Next(dest []driver.Value) error {
	if r.index >= len(r.rows) {
		if r.iterErr != nil {
			return r.iterErr
		}
		return io.EOF
	}
	copy(dest, r.rows[r.index])
	r.index++
	return nil
}

func openVoiceVisibilityScriptedResolver(t *testing.T, conn *voiceVisibilityScriptedConn) *rbac.Resolver {
	t.Helper()
	db := sql.OpenDB(&voiceVisibilityScriptedConnector{conn: conn})
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return rbac.NewResolver(db, nil, nil)
}

func TestFilterVisibleChannelIDsForUserVoiceUnit(t *testing.T) {
	ctx := context.Background()
	userID := uuid.NewString()
	chA := "00000000-0000-4000-8000-000000000001"
	chB := "00000000-0000-4000-8000-000000000002"

	t.Run("nil receiver and nil db fail closed", func(t *testing.T) {
		var nilResolver *rbac.Resolver
		got, err := nilResolver.FilterVisibleChannelIDsForUser(ctx, userID, []string{chA})
		require.Error(t, err)
		assert.Nil(t, got)

		noDB := rbac.NewResolver(nil, nil, nil)
		got, err = noDB.FilterVisibleChannelIDsForUser(ctx, userID, []string{chA})
		require.Error(t, err)
		assert.Nil(t, got)
	})

	t.Run("empty input returns nil without querying db", func(t *testing.T) {
		conn := &voiceVisibilityScriptedConn{columns: []string{"id"}}
		resolver := openVoiceVisibilityScriptedResolver(t, conn)

		got, err := resolver.FilterVisibleChannelIDsForUser(ctx, userID, nil)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, 0, conn.queryCount)

		got, err = resolver.FilterVisibleChannelIDsForUser(ctx, userID, []string{})
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, 0, conn.queryCount)
	})

	t.Run("invalid UUIDs fail closed without querying db", func(t *testing.T) {
		conn := &voiceVisibilityScriptedConn{columns: []string{"id"}}
		resolver := openVoiceVisibilityScriptedResolver(t, conn)

		got, err := resolver.FilterVisibleChannelIDsForUser(ctx, "not-a-uuid", nil)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Equal(t, 0, conn.queryCount)

		got, err = resolver.FilterVisibleChannelIDsForUser(ctx, userID, []string{chA, "bad-channel"})
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Equal(t, 0, conn.queryCount)
	})

	t.Run("deduplicates canonical channel IDs and returns sorted visible channels in one query", func(t *testing.T) {
		conn := &voiceVisibilityScriptedConn{
			columns: []string{"id"},
			rows: [][]driver.Value{
				{chB},
				{chA},
			},
		}
		resolver := openVoiceVisibilityScriptedResolver(t, conn)

		got, err := resolver.FilterVisibleChannelIDsForUser(
			ctx,
			strings.ToUpper(userID),
			[]string{strings.ToUpper(chB), chA, chB, chA},
		)
		require.NoError(t, err)
		assert.Equal(t, []string{chA, chB}, got)
		assert.Equal(t, 1, conn.queryCount)
		assert.Contains(t, conn.query, "c.id = ANY($2::uuid[])")
		assert.Contains(t, conn.query, "c.type = 'voice'")
		require.Len(t, conn.args, 4)
		assert.Equal(t, userID, conn.args[0].Value)
		assert.Equal(t, `{"`+chA+`","`+chB+`"}`, conn.args[1].Value, "SQL array argument must carry deduplicated canonical channel IDs")
		assert.Equal(t, int64(rbac.PermAdministrator), conn.args[2].Value)
		assert.Equal(t, int64(rbac.PermViewVoiceChannels), conn.args[3].Value)
	})

	t.Run("query, scan, iteration, and close errors fail closed", func(t *testing.T) {
		queryErrConn := &voiceVisibilityScriptedConn{
			columns:  []string{"id"},
			queryErr: errors.New("db down"),
		}
		got, err := openVoiceVisibilityScriptedResolver(t, queryErrConn).FilterVisibleChannelIDsForUser(ctx, userID, []string{chA})
		require.Error(t, err)
		assert.Nil(t, got)

		scanErrConn := &voiceVisibilityScriptedConn{
			columns: []string{"id"},
			rows:    [][]driver.Value{{nil}},
		}
		got, err = openVoiceVisibilityScriptedResolver(t, scanErrConn).FilterVisibleChannelIDsForUser(ctx, userID, []string{chA})
		require.Error(t, err)
		assert.Nil(t, got)

		iterErrConn := &voiceVisibilityScriptedConn{
			columns: []string{"id"},
			rows:    [][]driver.Value{{chA}},
			iterErr: errors.New("stream broken"),
		}
		got, err = openVoiceVisibilityScriptedResolver(t, iterErrConn).FilterVisibleChannelIDsForUser(ctx, userID, []string{chA})
		require.Error(t, err)
		assert.Nil(t, got)

		closeErrConn := &voiceVisibilityScriptedConn{
			columns:  []string{"id"},
			rows:     [][]driver.Value{{chA}},
			closeErr: errors.New("close failed"),
		}
		got, err = openVoiceVisibilityScriptedResolver(t, closeErrConn).FilterVisibleChannelIDsForUser(ctx, userID, []string{chA})
		require.Error(t, err)
		assert.Nil(t, got)
	})
}

func TestFilterVisibleUsersForChannelsFreshVoiceUnit(t *testing.T) {
	ctx := context.Background()
	serverID := uuid.NewString()
	chA := "00000000-0000-4000-8000-000000000011"
	chB := "00000000-0000-4000-8000-000000000012"
	userA := "00000000-0000-4000-8000-000000000101"
	userB := "00000000-0000-4000-8000-000000000102"

	t.Run("nil receiver and nil db fail closed", func(t *testing.T) {
		var nilResolver *rbac.Resolver
		got, err := nilResolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{chA}, []string{userA})
		require.Error(t, err)
		assert.Nil(t, got)

		noDB := rbac.NewResolver(nil, nil, nil)
		got, err = noDB.FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{chA}, []string{userA})
		require.Error(t, err)
		assert.Nil(t, got)
	})

	t.Run("empty channel or candidate slices return empty map without querying db", func(t *testing.T) {
		conn := &voiceVisibilityScriptedConn{columns: []string{"channel_id", "user_id"}}
		resolver := openVoiceVisibilityScriptedResolver(t, conn)

		got, err := resolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, nil, []string{userA})
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{}, got)
		assert.Equal(t, 0, conn.queryCount)

		got, err = resolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{chA}, nil)
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{}, got)
		assert.Equal(t, 0, conn.queryCount)
	})

	t.Run("invalid UUIDs fail closed without querying db", func(t *testing.T) {
		conn := &voiceVisibilityScriptedConn{columns: []string{"channel_id", "user_id"}}
		resolver := openVoiceVisibilityScriptedResolver(t, conn)

		got, err := resolver.FilterVisibleUsersForChannelsFresh(ctx, "not-a-uuid", nil, nil)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Equal(t, 0, conn.queryCount)

		got, err = resolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{"bad-channel"}, nil)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Equal(t, 0, conn.queryCount)

		got, err = resolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, nil, []string{"bad-user"})
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Equal(t, 0, conn.queryCount)
	})

	t.Run("deduplicates inputs and returns sorted user slices per channel in one query", func(t *testing.T) {
		conn := &voiceVisibilityScriptedConn{
			columns: []string{"channel_id", "user_id"},
			rows: [][]driver.Value{
				{chA, userB},
				{chA, userA},
				{chB, userB},
			},
		}
		resolver := openVoiceVisibilityScriptedResolver(t, conn)

		got, err := resolver.FilterVisibleUsersForChannelsFresh(
			ctx,
			strings.ToUpper(serverID),
			[]string{strings.ToUpper(chB), chA, chB},
			[]string{strings.ToUpper(userB), userA, userB},
		)
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{
			chA: {userA, userB},
			chB: {userB},
		}, got)
		assert.Equal(t, 1, conn.queryCount)
		assert.Contains(t, conn.query, "c.id = ANY($2::uuid[])")
		assert.Contains(t, conn.query, "c.type = 'voice'")
		assert.Contains(t, conn.query, "unnest($3::uuid[])")
		require.Len(t, conn.args, 5)
		assert.Equal(t, serverID, conn.args[0].Value)
		assert.Equal(t, `{"`+chA+`","`+chB+`"}`, conn.args[1].Value, "SQL array argument must carry deduplicated canonical channel IDs")
		assert.Equal(t, `{"`+userA+`","`+userB+`"}`, conn.args[2].Value, "SQL array argument must carry deduplicated canonical candidate IDs")
		assert.Equal(t, int64(rbac.PermAdministrator), conn.args[3].Value)
		assert.Equal(t, int64(rbac.PermViewVoiceChannels), conn.args[4].Value)
	})

	t.Run("query, scan, iteration, and close errors fail closed", func(t *testing.T) {
		queryErrConn := &voiceVisibilityScriptedConn{
			columns:  []string{"channel_id", "user_id"},
			queryErr: errors.New("db down"),
		}
		got, err := openVoiceVisibilityScriptedResolver(t, queryErrConn).FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{chA}, []string{userA})
		require.Error(t, err)
		assert.Nil(t, got)

		scanErrConn := &voiceVisibilityScriptedConn{
			columns: []string{"channel_id", "user_id"},
			rows:    [][]driver.Value{{nil, userA}},
		}
		got, err = openVoiceVisibilityScriptedResolver(t, scanErrConn).FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{chA}, []string{userA})
		require.Error(t, err)
		assert.Nil(t, got)

		iterErrConn := &voiceVisibilityScriptedConn{
			columns: []string{"channel_id", "user_id"},
			rows:    [][]driver.Value{{chA, userA}},
			iterErr: errors.New("stream broken"),
		}
		got, err = openVoiceVisibilityScriptedResolver(t, iterErrConn).FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{chA}, []string{userA})
		require.Error(t, err)
		assert.Nil(t, got)

		closeErrConn := &voiceVisibilityScriptedConn{
			columns:  []string{"channel_id", "user_id"},
			rows:     [][]driver.Value{{chA, userA}},
			closeErr: errors.New("close failed"),
		}
		got, err = openVoiceVisibilityScriptedResolver(t, closeErrConn).FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{chA}, []string{userA})
		require.Error(t, err)
		assert.Nil(t, got)
	})
}

func TestFilterVisibleChannelIDsForUserVoiceIntegration(t *testing.T) {
	resolver, ts := setupResolver(t)
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "voicevisowner1")
	member := ts.CreateTestUser(t, "voicevismember1")
	admin := ts.CreateTestUser(t, "voicevisadmin1")
	otherOwner := ts.CreateTestUser(t, "voicevisother1")

	serverA := ts.CreateTestServer(t, owner.ID, "Voice Vis Server A")
	ts.AddMemberToServer(t, serverA, member.ID, "member")
	ts.AddMemberToServer(t, serverA, admin.ID, "member")
	adminRole := ts.CreateTestRole(t, serverA, "VoiceVisAdmin", 10, int64(rbac.PermAdministrator))
	ts.AssignRoleToUser(t, serverA, admin.ID, adminRole)

	var allRoleA string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverA,
	).Scan(&allRoleA))

	publicVC := ts.CreateVoiceChannel(t, serverA, "public-vc")
	roleDeniedVC := ts.CreateVoiceChannel(t, serverA, "role-denied-vc")
	userDeniedVC := ts.CreateVoiceChannel(t, serverA, "user-denied-vc")
	tempGrantVC := ts.CreateVoiceChannel(t, serverA, "temp-grant-vc")
	textCh := ts.CreateTestChannel(t, serverA, "text-only")

	viewVoice := int64(rbac.PermViewVoiceChannels)
	ts.CreateChannelOverride(t, roleDeniedVC, "role", allRoleA, 0, viewVoice)
	ts.CreateChannelOverride(t, userDeniedVC, "user", member.ID, 0, viewVoice)
	ts.CreateChannelOverride(t, tempGrantVC, "role", allRoleA, 0, viewVoice)
	ts.CreateChannelOverride(t, tempGrantVC, "user", member.ID, viewVoice, 0)
	_, err := ts.DB.Exec(`
		UPDATE channel_permission_overrides
		SET is_temporary = TRUE, temporary_reason = 'move_granted', granted_at = NOW()
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2
	`, tempGrantVC, member.ID)
	require.NoError(t, err)

	// Server B: member is NOT a member (adversarial cross-server exclusion).
	serverB := ts.CreateTestServer(t, otherOwner.ID, "Voice Vis Server B")
	foreignPublicVC := ts.CreateVoiceChannel(t, serverB, "foreign-public-vc")
	// Even a stale user-allow override on a non-member server must grant nothing.
	ts.CreateChannelOverride(t, foreignPublicVC, "user", member.ID, viewVoice, 0)

	// Server C: member is owner, and holds a Server C role whose ID is placed
	// on Server A's public VC as a cross-server role deny (must be ignored).
	serverC := ts.CreateTestServer(t, member.ID, "Voice Vis Server C")
	ownedPrivateVC := ts.CreateVoiceChannel(t, serverC, "owned-private-vc")
	var allRoleC string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverC,
	).Scan(&allRoleC))
	ts.CreateChannelOverride(t, ownedPrivateVC, "role", allRoleC, 0, viewVoice)
	ts.CreateChannelOverride(t, publicVC, "role", allRoleC, 0, viewVoice)

	allCandidates := []string{
		publicVC,
		strings.ToUpper(publicVC),
		roleDeniedVC,
		userDeniedVC,
		tempGrantVC,
		textCh,
		foreignPublicVC,
		ownedPrivateVC,
	}

	gotMember, err := resolver.FilterVisibleChannelIDsForUser(ctx, member.ID, allCandidates)
	require.NoError(t, err)
	wantMember := []string{publicVC, tempGrantVC, ownedPrivateVC}
	sort.Strings(wantMember)
	assert.Equal(t, wantMember, gotMember)
	assert.NotContains(t, gotMember, roleDeniedVC, "role-denied private VC must be excluded")
	assert.NotContains(t, gotMember, userDeniedVC, "user-denied private VC must be excluded")
	assert.NotContains(t, gotMember, textCh, "non-voice channel must be excluded")
	assert.NotContains(t, gotMember, foreignPublicVC, "non-member server VC must be excluded even with stale override")

	// Administrator sees all Server A voice channels despite role/user denies,
	// but still never sees non-voice channels or non-member server channels.
	ts.CreateChannelOverride(t, roleDeniedVC, "user", admin.ID, 0, viewVoice)
	gotAdmin, err := resolver.FilterVisibleChannelIDsForUser(ctx, admin.ID, allCandidates)
	require.NoError(t, err)
	wantAdmin := []string{publicVC, roleDeniedVC, userDeniedVC, tempGrantVC}
	sort.Strings(wantAdmin)
	assert.Equal(t, wantAdmin, gotAdmin)

	// Stale owner without membership row sees nothing in that server.
	_, err = ts.DB.Exec(`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, serverC, member.ID)
	require.NoError(t, err)
	gotAfterLeave, err := resolver.FilterVisibleChannelIDsForUser(ctx, member.ID, []string{ownedPrivateVC})
	require.NoError(t, err)
	assert.Empty(t, gotAfterLeave, "owner bypass still requires active server membership")

	// Empty input returns nil cleanly.
	empty, err := resolver.FilterVisibleChannelIDsForUser(ctx, member.ID, nil)
	require.NoError(t, err)
	assert.Nil(t, empty)
}

func TestFilterVisibleUsersForChannelsFreshVoiceIntegration(t *testing.T) {
	resolver, ts := setupResolver(t)
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "voicebatchowner1")
	admin := ts.CreateTestUser(t, "voicebatchadmin1")
	member := ts.CreateTestUser(t, "voicebatchmember1")
	tempMember := ts.CreateTestUser(t, "voicebatchtemp1")
	outsider := ts.CreateTestUser(t, "voicebatchoutsider1")

	serverID := ts.CreateTestServer(t, owner.ID, "Voice Batch Server")
	ts.AddMemberToServer(t, serverID, admin.ID, "member")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	ts.AddMemberToServer(t, serverID, tempMember.ID, "member")
	// outsider is intentionally NOT added to server_members.

	adminRole := ts.CreateTestRole(t, serverID, "BatchAdmin", 10, int64(rbac.PermAdministrator))
	ts.AssignRoleToUser(t, serverID, admin.ID, adminRole)

	var allRoleID string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID,
	).Scan(&allRoleID))

	publicVC := ts.CreateVoiceChannel(t, serverID, "batch-public-vc")
	roleDeniedVC := ts.CreateVoiceChannel(t, serverID, "batch-role-denied-vc")
	userDeniedVC := ts.CreateVoiceChannel(t, serverID, "batch-user-denied-vc")
	tempGrantVC := ts.CreateVoiceChannel(t, serverID, "batch-temp-grant-vc")
	textCh := ts.CreateTestChannel(t, serverID, "batch-text")

	otherOwner := ts.CreateTestUser(t, "voicebatchother1")
	otherServerID := ts.CreateTestServer(t, otherOwner.ID, "Voice Batch Other Server")
	otherServerVC := ts.CreateVoiceChannel(t, otherServerID, "other-server-vc")

	viewVoice := int64(rbac.PermViewVoiceChannels)
	ts.CreateChannelOverride(t, roleDeniedVC, "role", allRoleID, 0, viewVoice)
	ts.CreateChannelOverride(t, userDeniedVC, "user", member.ID, 0, viewVoice)
	ts.CreateChannelOverride(t, tempGrantVC, "role", allRoleID, 0, viewVoice)
	ts.CreateChannelOverride(t, tempGrantVC, "user", tempMember.ID, viewVoice, 0)
	_, err := ts.DB.Exec(`
		UPDATE channel_permission_overrides
		SET is_temporary = TRUE, temporary_reason = 'move_granted', granted_at = NOW()
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2
	`, tempGrantVC, tempMember.ID)
	require.NoError(t, err)

	// Adversarial: give non-member outsider direct user-allow overrides on both
	// public and private channels; membership guard must STILL exclude outsider.
	ts.CreateChannelOverride(t, publicVC, "user", outsider.ID, viewVoice, 0)
	ts.CreateChannelOverride(t, tempGrantVC, "user", outsider.ID, viewVoice, 0)

	channels := []string{publicVC, roleDeniedVC, userDeniedVC, tempGrantVC, textCh, otherServerVC, strings.ToUpper(publicVC)}
	candidates := []string{owner.ID, admin.ID, member.ID, tempMember.ID, outsider.ID, strings.ToUpper(member.ID)}

	got, err := resolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, channels, candidates)
	require.NoError(t, err)

	wantPublic := []string{owner.ID, admin.ID, member.ID, tempMember.ID}
	wantRoleDenied := []string{owner.ID, admin.ID}
	wantUserDenied := []string{owner.ID, admin.ID, tempMember.ID}
	wantTempGrant := []string{owner.ID, admin.ID, tempMember.ID}
	sort.Strings(wantPublic)
	sort.Strings(wantRoleDenied)
	sort.Strings(wantUserDenied)
	sort.Strings(wantTempGrant)

	assert.Equal(t, wantPublic, got[publicVC], "public VC must return all members and never outsider")
	assert.Equal(t, wantRoleDenied, got[roleDeniedVC], "role-denied private VC must return only owner and admin")
	assert.Equal(t, wantUserDenied, got[userDeniedVC], "user-denied private VC must exclude denied member")
	assert.Equal(t, wantTempGrant, got[tempGrantVC], "temp move_granted override must grant visibility")
	assert.NotContains(t, got, textCh, "non-voice channels must be excluded")
	assert.NotContains(t, got, otherServerVC, "channels from another server must be excluded")
	for chID, users := range got {
		assert.NotContains(t, users, outsider.ID, "non-member candidate must never appear for channel %s", chID)
	}

	// Freshness check: seed a stale permission cache entry granting visibility,
	// revoke the override directly in Postgres WITHOUT cache invalidation, and
	// confirm FilterVisibleUsersForChannelsFresh immediately reflects the revocation.
	testhelpers.PublishPermissionCache(t, ts.Redis, serverID, tempMember.ID, tempGrantVC, rbac.PermViewVoiceChannels)
	_, err = ts.DB.Exec(
		`DELETE FROM channel_permission_overrides
		 WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2 AND is_temporary = TRUE`,
		tempGrantVC, tempMember.ID,
	)
	require.NoError(t, err)

	gotAfterRevoke, err := resolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{publicVC, tempGrantVC}, candidates)
	require.NoError(t, err)
	assert.Equal(t, wantPublic, gotAfterRevoke[publicVC])
	assert.Equal(t, wantRoleDenied, gotAfterRevoke[tempGrantVC], "revoked temp override must immediately drop viewer without cache invalidation")

	// MFA enforcement I-2 check: enabling MFA enforcement with unenrolled admin
	// must not change voice visibility (raw administrator bypass stays intact).
	enforceMFA(t, ts, serverID)
	gotWithMFA, err := resolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{publicVC, roleDeniedVC}, candidates)
	require.NoError(t, err)
	assert.Equal(t, wantPublic, gotWithMFA[publicVC])
	assert.Equal(t, wantRoleDenied, gotWithMFA[roleDeniedVC])

	// Stale owner without server_members row must be excluded immediately.
	_, err = ts.DB.Exec(`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, owner.ID)
	require.NoError(t, err)
	gotWithoutOwner, err := resolver.FilterVisibleUsersForChannelsFresh(ctx, serverID, []string{roleDeniedVC}, []string{owner.ID, admin.ID})
	require.NoError(t, err)
	assert.Equal(t, []string{admin.ID}, gotWithoutOwner[roleDeniedVC], "owner bypass still requires current membership")
}
