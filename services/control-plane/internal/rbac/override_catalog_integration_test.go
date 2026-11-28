package rbac_test

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

const (
	bit62Allow     = "4611686018427387904"
	bit30Allow     = "1073741824"
	joinVoiceAllow = "65536" // PermJoinVoice, bit 16: voice-only
	viewTextAllow  = "1024"  // PermViewTextChannels, bit 10: text-only
)

// catalog400 decodes the 400 body. It is compared field by field: gin.H is a
// map, so the key order on the wire is alphabetical, not the spec's.
type catalog400 struct {
	Error               string `json:"error"`
	InvalidOverrideBits bool   `json:"invalid_override_bits"`
	InvalidBits         string `json:"invalid_bits"`
}

func requireCatalog400(t *testing.T, w *httptest.ResponseRecorder, wantBits string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	var body catalog400
	testhelpers.ParseJSON(t, w, &body)
	assert.Equal(t, "Override contains permissions that cannot be set on a channel", body.Error)
	assert.True(t, body.InvalidOverrideBits)
	assert.Equal(t, wantBits, body.InvalidBits, "invalid_bits is the decimal string of the refused bits")
}

func putOverride(ts *testhelpers.TestServer, path, token, targetID, allow, deny string) *httptest.ResponseRecorder {
	return ts.DoRequest("PUT", path, map[string]interface{}{
		"target_type": "user", "target_id": targetID, "allow": allow, "deny": deny,
	}, testhelpers.AuthHeaders(token))
}

func storedOverrideCount(t *testing.T, ts *testhelpers.TestServer, table, idColumn, id string) int {
	t.Helper()
	var n int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE `+idColumn+` = $1`, id).Scan(&n))
	return n
}

// The brief's curl evidence, pinned: bit 62 is a 400 on both routes, a voice-only
// bit is a 400 on a text channel and a 200 on a voice channel, and a refused
// write stores nothing.
func TestChannelUpsert400Matrix(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	textID := ts.CreateTestChannel(t, serverID, "matrix-text")
	voiceID := ts.CreateVoiceChannel(t, serverID, "matrix-voice")

	t.Run("bit 62 is refused on a text channel", func(t *testing.T) {
		requireCatalog400(t, putOverride(ts, channelOverridesPath(textID), owner.AccessToken, member.ID, bit62Allow, "0"), bit62Allow)
	})
	t.Run("bit 62 in deny is refused on a voice channel", func(t *testing.T) {
		requireCatalog400(t, putOverride(ts, channelOverridesPath(voiceID), owner.AccessToken, member.ID, "0", bit62Allow), bit62Allow)
	})
	t.Run("server-only bit is refused", func(t *testing.T) {
		requireCatalog400(t, putOverride(ts, channelOverridesPath(textID), owner.AccessToken, member.ID, bitsJSON(int64(rbac.PermKick)), "0"), "128")
	})
	t.Run("bit 30 alone is refused in PR 1", func(t *testing.T) {
		requireCatalog400(t, putOverride(ts, channelOverridesPath(voiceID), owner.AccessToken, member.ID, bit30Allow, "0"), bit30Allow)
	})
	t.Run("bit 30 plus a voice-only bit reports bit 30 only (Stage A first)", func(t *testing.T) {
		combined := bitsJSON(1<<30 | int64(rbac.PermJoinVoice))
		requireCatalog400(t, putOverride(ts, channelOverridesPath(textID), owner.AccessToken, member.ID, combined, "0"), bit30Allow)
	})
	t.Run("voice-only bit on a text channel", func(t *testing.T) {
		requireCatalog400(t, putOverride(ts, channelOverridesPath(textID), owner.AccessToken, member.ID, joinVoiceAllow, "0"), joinVoiceAllow)
		requireCatalog400(t, putOverride(ts, channelOverridesPath(textID), owner.AccessToken, member.ID, "0", joinVoiceAllow), joinVoiceAllow)
	})
	assert.Zero(t, storedOverrideCount(t, ts, "channel_permission_overrides", "channel_id", textID), "every refusal stored nothing")
	assert.Zero(t, storedOverrideCount(t, ts, "channel_permission_overrides", "channel_id", voiceID), "every refusal stored nothing")

	t.Run("the same voice-only bit succeeds on a voice channel", func(t *testing.T) {
		w := putOverride(ts, channelOverridesPath(voiceID), owner.AccessToken, member.ID, joinVoiceAllow, "0")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var stored int64
		require.NoError(t, ts.DB.QueryRow(
			`SELECT allow FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`, voiceID, member.ID).Scan(&stored))
		assert.Equal(t, int64(rbac.PermJoinVoice), stored)
	})
	t.Run("catalog-only control succeeds on a text channel", func(t *testing.T) {
		w := putOverride(ts, channelOverridesPath(textID), owner.AccessToken, member.ID, bitsJSON(int64(rbac.PermSendMessages)), "0")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})
}

// Bit 10 (View Text Channels) is in the text catalog and not the voice one: a
// voice channel refuses it in allow and in deny and stores nothing, while the
// same write on a text channel succeeds. Its own test: the matrix above already
// spends most of the per-user write budget.
func TestChannelUpsert400_ViewTextBitOnVoiceChannel(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	textID := ts.CreateTestChannel(t, serverID, "viewtext-text")
	voiceID := ts.CreateVoiceChannel(t, serverID, "viewtext-voice")

	requireCatalog400(t, putOverride(ts, channelOverridesPath(voiceID), owner.AccessToken, member.ID, viewTextAllow, "0"), viewTextAllow)
	requireCatalog400(t, putOverride(ts, channelOverridesPath(voiceID), owner.AccessToken, member.ID, "0", viewTextAllow), viewTextAllow)
	assert.Zero(t, storedOverrideCount(t, ts, "channel_permission_overrides", "channel_id", voiceID), "the refusals stored nothing")

	w := putOverride(ts, channelOverridesPath(textID), owner.AccessToken, member.ID, viewTextAllow, viewTextAllow)
	require.Equal(t, http.StatusOK, w.Code, "CONTROL: bit 10 is accepted on a text channel: "+w.Body.String())
	var a, d int64
	require.NoError(t, ts.DB.QueryRow(
		`SELECT allow, deny FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`, textID, member.ID).Scan(&a, &d))
	assert.Equal(t, int64(rbac.PermViewTextChannels), a)
	assert.Equal(t, int64(rbac.PermViewTextChannels), d)
}

func TestCategoryUpsert400Matrix(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	catID := createTestCategory(t, ts, serverID, "matrix-cat")

	requireCatalog400(t, putOverride(ts, categoryOverridesPath(catID), owner.AccessToken, member.ID, bit62Allow, "0"), bit62Allow)
	requireCatalog400(t, putOverride(ts, categoryOverridesPath(catID), owner.AccessToken, member.ID, "0", bit62Allow), bit62Allow)
	requireCatalog400(t, putOverride(ts, categoryOverridesPath(catID), owner.AccessToken, member.ID, bit30Allow, "0"), bit30Allow)
	requireCatalog400(t, putOverride(ts, categoryOverridesPath(catID), owner.AccessToken, member.ID, bitsJSON(int64(rbac.PermBan)), "0"), "256")
	assert.Zero(t, storedOverrideCount(t, ts, "category_permission_overrides", "category_id", catID), "refusals stored nothing")

	// The category accepts the union, voice-only bits included (no Stage B).
	w := putOverride(ts, categoryOverridesPath(catID), owner.AccessToken, member.ID, joinVoiceAllow, bitsJSON(int64(rbac.PermSendMessages)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// Stage A runs before any database read: a channel that does not exist answers
// 400, not 404, when the body carries a non-catalog bit. A well-formed body for
// the same missing channel is the 404 control.
func TestUpsert400BeforeAnyDBRead(t *testing.T) {
	ts, owner, member, _ := setupOwnerAndMember(t)
	missing := uuid.NewString()

	requireCatalog400(t, putOverride(ts, channelOverridesPath(missing), owner.AccessToken, member.ID, bit62Allow, "0"), bit62Allow)
	requireCatalog400(t, putOverride(ts, categoryOverridesPath(missing), owner.AccessToken, member.ID, bit62Allow, "0"), bit62Allow)

	w := putOverride(ts, channelOverridesPath(missing), owner.AccessToken, member.ID, bitsJSON(int64(rbac.PermSendMessages)), "0")
	assert.Equal(t, http.StatusNotFound, w.Code, "CONTROL: a catalog body for the same missing channel is a 404")
}

// A caller without ManageChannels gets the 403 whatever the channel type: the
// pool Stage B runs after the authorization verdict, so the 400 cannot be used
// to learn a channel's type. The two 403 bodies must be the same document.
func TestTypeBits400_UnauthorizedGets403NotTypeLeak(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	textID := ts.CreateTestChannel(t, serverID, "leak-text")
	voiceID := ts.CreateVoiceChannel(t, serverID, "leak-voice")

	// CONTROL: an authorized caller sending the same body gets the type 400 on the
	// text channel and a 200 on the voice channel, so an always-403 handler fails.
	requireCatalog400(t, putOverride(ts, channelOverridesPath(textID), owner.AccessToken, member.ID, joinVoiceAllow, "0"), joinVoiceAllow)
	require.Equal(t, http.StatusOK, putOverride(ts, channelOverridesPath(voiceID), owner.AccessToken, member.ID, joinVoiceAllow, "0").Code)
	bodies := make([]map[string]interface{}, 0, 2)
	for _, id := range []string{textID, voiceID} {
		w := putOverride(ts, channelOverridesPath(id), member.AccessToken, member.ID, joinVoiceAllow, "0")
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		var body map[string]interface{}
		testhelpers.ParseJSON(t, w, &body)
		assert.NotContains(t, body, "invalid_bits", "no type information in a 403")
		assert.NotContains(t, body, "invalid_override_bits")
		bodies = append(bodies, body)
	}
	assert.Equal(t, bodies[0], bodies[1], "the 403 is identical for a text and a voice channel")
}

// The authoritative per-type check runs inside the write transaction under the
// channel row lock. A voice-to-text change that commits while an upsert waits on
// that lock must make the upsert refuse its voice-only bit, even though the
// pool check (made while the channel was still voice) passed.
func TestTypeBits400_DecidedUnderChannelLock(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	channelID := ts.CreateVoiceChannel(t, serverID, "lock-race")

	tx, err := ts.DB.Begin()
	require.NoError(t, err)
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	var lockedType string
	require.NoError(t, tx.QueryRow(`SELECT type FROM channels WHERE id = $1 FOR UPDATE`, channelID).Scan(&lockedType))
	require.Equal(t, "voice", lockedType)
	var holderPID int
	require.NoError(t, tx.QueryRow(`SELECT pg_backend_pid()`).Scan(&holderPID))

	var w *httptest.ResponseRecorder
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		w = putOverride(ts, channelOverridesPath(channelID), owner.AccessToken, member.ID, joinVoiceAllow, "0")
	}()

	// Wait until a backend is blocked specifically by OUR transaction's lock, so
	// the request has passed the pool check and reached the in-tx channel lock.
	require.Eventually(t, func() bool {
		var n int
		err := ts.DB.QueryRow(`SELECT COUNT(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, holderPID).Scan(&n)
		return err == nil && n > 0
	}, 10*time.Second, 25*time.Millisecond, "the upsert never blocked on the channel lock")

	_, err = tx.Exec(`UPDATE channels SET type = 'text' WHERE id = $1`, channelID)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	committed = true
	wg.Wait()

	requireCatalog400(t, w, joinVoiceAllow)
	assert.Zero(t, storedOverrideCount(t, ts, "channel_permission_overrides", "channel_id", channelID), "the loser wrote nothing")

	// CONTROL: the same request on a channel that stays voice is accepted.
	stays := ts.CreateVoiceChannel(t, serverID, "lock-stays-voice")
	require.Equal(t, http.StatusOK, putOverride(ts, channelOverridesPath(stays), owner.AccessToken, member.ID, joinVoiceAllow, "0").Code)
}
