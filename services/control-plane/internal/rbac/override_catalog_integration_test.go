package rbac_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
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

// ─────────────────────────────────────────────────────────────────────────────
// Category-sync copy mask (#452 §7.1 "Category-sync copy mask", D-M11, D-M12).
// Both copy statements mask each category row to the child's type set:
// replaceCategoryOverridesForChannelsTx (reached by the category upsert) and
// replaceChannelOverridesForSyncTx (reached by enabling sync).
// ─────────────────────────────────────────────────────────────────────────────

// Catalog literals from the #452 spec, by value, so no expectation in this
// package is derived from the code under test. The cleanup tests share them.
const (
	catalogCText  = int64(0x4D40FC08) // C_text
	catalogCVoice = int64(0x5D7FFA08) // C_voice
	catalogC      = int64(0x5D7FFE08) // C
)

// syncFixture is a server whose @everyone role lacks View Text Channels, so a
// member's VIEW of a text or bulletin child comes only from bit 10 of an
// override: a copy that dropped bit 10 there would remove VIEW and purge the
// member's key. unheld is a role nobody holds; its category row carries the
// whole union C in both columns.
type syncFixture struct {
	ts               *testhelpers.TestServer
	owner, member    testhelpers.TestUser
	serverID, catID  string
	unheld           string
	resolver         *rbac.Resolver
	viewText, viewVc int64
}

func newSyncFixture(t *testing.T) *syncFixture {
	t.Helper()
	ts, owner, member, serverID := setupOwnerAndMember(t)
	_, err := ts.DB.Exec(`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE server_id = $1 AND is_default`,
		serverID, int64(rbac.PermViewTextChannels))
	require.NoError(t, err)
	f := &syncFixture{
		ts: ts, owner: owner, member: member, serverID: serverID,
		catID:    createTestCategory(t, ts, serverID, "sync-mask"),
		unheld:   ts.CreateTestRole(t, serverID, "sync-mask-unheld", 1, 0),
		resolver: rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test")),
		viewText: int64(rbac.PermViewTextChannels), viewVc: int64(rbac.PermViewVoiceChannels),
	}
	_, err = ts.DB.Exec(`INSERT INTO category_permission_overrides (category_id, target_type, target_id, allow, deny)
		VALUES ($1, 'role', $2, $3, $3)`, f.catID, f.unheld, catalogC)
	require.NoError(t, err)
	return f
}

// child creates a channel of the given type in the category and gives the
// owner and the member a durable key on it.
func (f *syncFixture) child(t *testing.T, channelType string, synced bool) string {
	t.Helper()
	var id string
	if channelType == "voice" {
		id = f.ts.CreateVoiceChannel(t, f.serverID, "sync-"+channelType)
	} else {
		id = f.ts.CreateTestChannel(t, f.serverID, "sync-"+channelType)
		_, err := f.ts.DB.Exec(`UPDATE channels SET type = $1 WHERE id = $2`, channelType, id)
		require.NoError(t, err)
	}
	assignChannelToCategory(t, f.ts, id, f.catID, synced)
	for _, userID := range []string{f.owner.ID, f.member.ID} {
		_, err := f.ts.DB.Exec(
			`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'a2V5', 1)`, id, userID)
		require.NoError(t, err)
	}
	return id
}

// seedCategoryUserRow writes the member's category row directly.
func (f *syncFixture) seedCategoryUserRow(t *testing.T, allow, deny int64) {
	t.Helper()
	_, err := f.ts.DB.Exec(`INSERT INTO category_permission_overrides (category_id, target_type, target_id, allow, deny)
		VALUES ($1, 'user', $2, $3, $4)`, f.catID, f.member.ID, allow, deny)
	require.NoError(t, err)
}

func (f *syncFixture) putCategoryUserRow(t *testing.T, allow, deny int64) {
	t.Helper()
	w := putOverride(f.ts, categoryOverridesPath(f.catID), f.owner.AccessToken, f.member.ID, bitsJSON(allow), bitsJSON(deny))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func (f *syncFixture) enableSync(t *testing.T, channelID string) {
	t.Helper()
	w := f.ts.DoRequest("PUT", channelPermSyncPath(channelID), map[string]interface{}{"sync_permissions": true},
		testhelpers.AuthHeaders(f.owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// rowOn reads one target's override row on a channel as {allow, deny}.
func (f *syncFixture) rowOn(t *testing.T, channelID, targetType, targetID string) [2]int64 {
	t.Helper()
	var r [2]int64
	require.NoError(t, f.ts.DB.QueryRow(`
		SELECT allow, deny FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`, channelID, targetType, targetID).Scan(&r[0], &r[1]))
	return r
}

func (f *syncFixture) memberSees(t *testing.T, channelID string, viewBit int64) bool {
	t.Helper()
	p, err := f.resolver.ResolveEffectivePermissionsFresh(context.Background(), f.serverID, f.member.ID, channelID)
	require.NoError(t, err)
	return int64(p)&viewBit != 0
}

func (f *syncFixture) keyHolders(t *testing.T, channelID string) []string {
	t.Helper()
	holders := keyHolders(t, f.ts.DB, channelID)
	sort.Strings(holders)
	return holders
}

func (f *syncFixture) bothHolders() []string {
	holders := []string{f.owner.ID, f.member.ID}
	sort.Strings(holders)
	return holders
}

// A text or bulletin child of a category receives the category rows masked to
// C_text: the voice-only bits go, bit 10 stays. Because every dropped bit is
// inert on a non-voice channel (I9), the mask never changes VIEW: the member,
// whose only VIEW on these children is the bit-10 allow, keeps it and keeps
// the durable key. Both copy helpers are covered.
func TestCategorySync_MasksVoiceOnlyForTextChildren_NoViewChange(t *testing.T) {
	send := int64(rbac.PermSendMessages)
	attach := int64(rbac.PermAttachFiles)
	voiceOnlyAllow := int64(rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermSpeak)
	voiceOnlyDeny := int64(rbac.PermMuteMembers | rbac.PermDeafenMembers)

	assertMasked := func(t *testing.T, f *syncFixture, channelID string) {
		t.Helper()
		assert.Equal(t, [2]int64{f.viewText | send, attach}, f.rowOn(t, channelID, "user", f.member.ID),
			"the voice-only bits leave the copy, bit 10 and the other C_text bits stay")
		assert.Equal(t, [2]int64{catalogCText, catalogCText}, f.rowOn(t, channelID, "role", f.unheld),
			"a category row holding C copies as C_text")
		assert.True(t, f.memberSees(t, channelID, f.viewText), "the member keeps VIEW")
		assert.Equal(t, f.bothHolders(), f.keyHolders(t, channelID), "no key is purged")
	}

	t.Run("category upsert copy (replaceCategoryOverridesForChannelsTx)", func(t *testing.T) {
		f := newSyncFixture(t)
		text := f.child(t, "text", true)
		bulletin := f.child(t, "bulletin", true)
		// An earlier copy, written directly so the precondition does not
		// depend on the code under test: bit 10 alone gives the member VIEW.
		for _, id := range []string{text, bulletin} {
			f.ts.CreateChannelOverride(t, id, "user", f.member.ID, f.viewText, 0)
			require.True(t, f.memberSees(t, id, f.viewText), "precondition: VIEW comes from bit 10")
		}

		f.putCategoryUserRow(t, f.viewText|voiceOnlyAllow|send, voiceOnlyDeny|attach)

		assertMasked(t, f, text)
		assertMasked(t, f, bulletin)
	})

	t.Run("enabling sync (replaceChannelOverridesForSyncTx)", func(t *testing.T) {
		f := newSyncFixture(t)
		f.seedCategoryUserRow(t, f.viewText|voiceOnlyAllow|send, voiceOnlyDeny|attach)
		text := f.child(t, "text", false)
		bulletin := f.child(t, "bulletin", false)
		for _, id := range []string{text, bulletin} {
			f.ts.CreateChannelOverride(t, id, "user", f.member.ID, f.viewText, 0)
			require.True(t, f.memberSees(t, id, f.viewText), "precondition: VIEW comes from the channel's bit 10")
		}

		f.enableSync(t, text)
		f.enableSync(t, bulletin)

		assertMasked(t, f, text)
		assertMasked(t, f, bulletin)
	})
}

// A voice child keeps every voice-only bit of the category rows and loses
// bit 10, which is outside C_voice since D-M12: a category row holding C
// copies as C_voice. Both copy helpers are covered.
func TestCategorySync_VoiceChildKeepsVoiceBits(t *testing.T) {
	send := int64(rbac.PermSendMessages)
	voiceOnlyAllow := int64(rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermSpeak | rbac.PermVideo)
	voiceOnlyDeny := int64(rbac.PermMuteMembers | rbac.PermDeafenMembers | rbac.PermMoveMembers | rbac.PermScreenShare)

	assertVoiceCopy := func(t *testing.T, f *syncFixture, channelID string) {
		t.Helper()
		assert.Equal(t, [2]int64{voiceOnlyAllow | send, voiceOnlyDeny}, f.rowOn(t, channelID, "user", f.member.ID),
			"every voice-only bit stays, bit 10 leaves the allow and the deny")
		assert.Equal(t, [2]int64{catalogCVoice, catalogCVoice}, f.rowOn(t, channelID, "role", f.unheld),
			"a category row holding C copies as C_voice")
		assert.True(t, f.memberSees(t, channelID, f.viewVc), "the member keeps View Voice")
		assert.Equal(t, f.bothHolders(), f.keyHolders(t, channelID), "no key is purged")
	}

	t.Run("category upsert copy (replaceCategoryOverridesForChannelsTx)", func(t *testing.T) {
		f := newSyncFixture(t)
		voice := f.child(t, "voice", true)

		f.putCategoryUserRow(t, f.viewText|voiceOnlyAllow|send, f.viewText|voiceOnlyDeny)

		assertVoiceCopy(t, f, voice)
	})

	t.Run("enabling sync (replaceChannelOverridesForSyncTx)", func(t *testing.T) {
		f := newSyncFixture(t)
		f.seedCategoryUserRow(t, f.viewText|voiceOnlyAllow|send, f.viewText|voiceOnlyDeny)
		voice := f.child(t, "voice", false)

		f.enableSync(t, voice)

		assertVoiceCopy(t, f, voice)
	})
}

// A bit-3 (Manage Channel) allow is in the PR 1 validator sets on purpose: it
// is inert until PR 2 and is then a live channel-scope grant (D-M1, Phase 4
// M7). Stage B accepts it on a text and on a voice channel, as an allow and as
// a deny, and stores it unchanged.
func TestChannelOverrideUpsert_AcceptsBit3Allow(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	bit3 := int64(rbac.PermManageChannels)
	require.Equal(t, int64(8), bit3, "setup: Manage Channel is bit 3")
	for _, channelID := range []string{ts.CreateTestChannel(t, serverID, "bit3-text"), ts.CreateVoiceChannel(t, serverID, "bit3-voice")} {
		for _, bits := range [][2]int64{{bit3, 0}, {0, bit3}} {
			w := putOverride(ts, channelOverridesPath(channelID), owner.AccessToken, member.ID, bitsJSON(bits[0]), bitsJSON(bits[1]))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var allow, deny int64
			require.NoError(t, ts.DB.QueryRow(
				`SELECT allow, deny FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`, channelID, member.ID).Scan(&allow, &deny))
			assert.Equal(t, bits, [2]int64{allow, deny}, "the bit-3 row is stored as written")
		}
	}
}

// The exported category copy refuses to delete a bit-62 row its caller did not
// collect, and refuses before any DML: the row is still there inside the
// transaction and after its rollback (Phase 4 M4, re-review M-1).
func TestReplaceCategoryOverridesForChannelsTx_RefusesUncollectedAdministratorRow(t *testing.T) {
	ts, _, member, serverID := setupOwnerAndMember(t)
	catID := createTestCategory(t, ts, serverID, "uncollected-category")
	channelID := ts.CreateTestChannel(t, serverID, "uncollected-text")
	admin := int64(rbac.PermAdministrator)
	ts.CreateLegacyChannelOverride(t, channelID, "user", member.ID, admin, 0)
	var rowID string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`, channelID, member.ID).Scan(&rowID))

	tx, err := ts.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	// A failed assertion must not leave the transaction holding row locks
	// that the fixture's TRUNCATE cleanup would then wait on forever.
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback: %v", rbErr)
		}
	}()
	err = rbac.ReplaceCategoryOverridesForChannelsTx(context.Background(), tx, catID, []string{channelID})
	require.ErrorIs(t, err, rbac.ErrUnauditedAdministratorOverrideDelete)
	allow, deny := overrideBits(t, tx, rowID)
	assert.Equal(t, [2]int64{admin, 0}, [2]int64{allow, deny}, "no DML ran before the refusal")
	require.NoError(t, tx.Rollback())

	allow, deny = overrideBits(t, ts.DB, rowID)
	assert.Equal(t, [2]int64{admin, 0}, [2]int64{allow, deny}, "the bit-62 row survives the rollback")
}

// A category's bit-3 allow survives the copy onto a synced text child and a
// synced voice child: bit 3 is in both type sets (Phase 4 M7).
func TestCategoryCopy_KeepsBit3Allow(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	bit3 := int64(rbac.PermManageChannels)
	catID := createTestCategory(t, ts, serverID, "bit3-category")
	textID := ts.CreateTestChannel(t, serverID, "bit3-synced-text")
	voiceID := ts.CreateVoiceChannel(t, serverID, "bit3-synced-voice")
	assignChannelToCategory(t, ts, textID, catID, true)
	assignChannelToCategory(t, ts, voiceID, catID, true)

	w := putOverride(ts, categoryOverridesPath(catID), owner.AccessToken, member.ID, bitsJSON(bit3), bitsJSON(0))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	for _, channelID := range []string{textID, voiceID} {
		var allow int64
		require.NoError(t, ts.DB.QueryRow(
			`SELECT allow FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`, channelID, member.ID).Scan(&allow))
		assert.Equal(t, bit3, allow, "the copy keeps the bit-3 allow")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// RewriteChannelOverridesToTypeTx called directly (#452 §7.1 "Type change").
// ─────────────────────────────────────────────────────────────────────────────

type rewriteRow struct{ allow, deny int64 }

func rewriteStored(t *testing.T, ts *testhelpers.TestServer, id string) rewriteRow {
	t.Helper()
	var r rewriteRow
	require.NoError(t, ts.DB.QueryRow(`SELECT allow, deny FROM channel_permission_overrides WHERE id = $1`, id).Scan(&r.allow, &r.deny))
	return r
}

func rewriteInsert(t *testing.T, ts *testhelpers.TestServer, channelID, roleID string, allow, deny int64) string {
	t.Helper()
	id := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'role', $3, $4, $5)`, id, channelID, roleID, allow, deny)
	require.NoError(t, err)
	return id
}

// rewriteTo runs the type UPDATE and the rewrite in one transaction, as the
// caller does, and commits.
func rewriteTo(t *testing.T, ts *testhelpers.TestServer, channelID, newType string, synced *string) rbac.AdministratorOverrideStrips {
	t.Helper()
	tx, err := ts.DB.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`UPDATE channels SET type = $1 WHERE id = $2`, newType, channelID)
	require.NoError(t, err)
	strips, err := rbac.RewriteChannelOverridesToTypeTx(context.Background(), tx, channelID, newType, synced)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	return strips
}

func TestRewriteChannelOverridesToTypeTx(t *testing.T) {
	viewText, viewVoice := int64(rbac.PermViewTextChannels), int64(rbac.PermViewVoiceChannels)
	send, join, speak := int64(rbac.PermSendMessages), int64(rbac.PermJoinVoice), int64(rbac.PermSpeak)

	t.Run("unsynced text to voice moves the view bit", func(t *testing.T) {
		ts, _, _, serverID := setupOwnerAndMember(t)
		chID := ts.CreateTestChannel(t, serverID, "rw-t2v")
		role := ts.CreateTestRole(t, serverID, "rw-t2v-role", 1, 0)
		changedRow := rewriteInsert(t, ts, chID, role, viewText|send, viewText)
		role2 := ts.CreateTestRole(t, serverID, "rw-t2v-role2", 2, 0)
		noop := rewriteInsert(t, ts, chID, role2, 0, 0)

		strips := rewriteTo(t, ts, chID, "voice", nil)

		assert.Equal(t, int64(1), strips.Changed, "only the row that differs is counted")
		assert.Zero(t, strips.AdministratorRows())
		assert.Equal(t, rewriteRow{allow: viewVoice | send, deny: viewVoice}, rewriteStored(t, ts, changedRow), "view moves from bit 10 to bit 9")
		assert.Equal(t, rewriteRow{}, rewriteStored(t, ts, noop))
	})

	t.Run("rows that already match the new type are not counted", func(t *testing.T) {
		ts, _, _, serverID := setupOwnerAndMember(t)
		chID := ts.CreateVoiceChannel(t, serverID, "rw-match")
		role := ts.CreateTestRole(t, serverID, "rw-match-role", 1, 0)
		row := rewriteInsert(t, ts, chID, role, join|speak, viewVoice)

		strips := rewriteTo(t, ts, chID, "voice", nil)

		assert.Zero(t, strips.Changed)
		assert.Zero(t, strips.AdministratorRows())
		assert.Equal(t, rewriteRow{allow: join | speak, deny: viewVoice}, rewriteStored(t, ts, row))
	})

	t.Run("a channel with no rows returns empty strips", func(t *testing.T) {
		ts, _, _, serverID := setupOwnerAndMember(t)
		chID := ts.CreateTestChannel(t, serverID, "rw-empty")
		strips := rewriteTo(t, ts, chID, "voice", nil)
		assert.Zero(t, strips.Changed)
		assert.Zero(t, strips.AdministratorRows())
	})

	t.Run("a bit-62 row is stripped and audited", func(t *testing.T) {
		ts, _, _, serverID := setupOwnerAndMember(t)
		chID := ts.CreateVoiceChannel(t, serverID, "rw-admin")
		role := ts.CreateTestRole(t, serverID, "rw-admin-role", 1, 0)
		const admin = int64(1) << 62
		ts.CreateLegacyChannelOverride(t, chID, "role", role, admin|join, admin)
		var id string
		require.NoError(t, ts.DB.QueryRow(`SELECT id FROM channel_permission_overrides WHERE channel_id = $1`, chID).Scan(&id))

		strips := rewriteTo(t, ts, chID, "text", nil)

		assert.Equal(t, int64(1), strips.Changed)
		assert.Equal(t, 1, strips.AdministratorRows())
		assert.Equal(t, rewriteRow{}, rewriteStored(t, ts, id), "bit 62 and the voice-only bit leave both columns")
	})

	t.Run("a synced channel merges the category row for the new type", func(t *testing.T) {
		ts, _, _, serverID := setupOwnerAndMember(t)
		chID := ts.CreateTestChannel(t, serverID, "rw-synced")
		role := ts.CreateTestRole(t, serverID, "rw-synced-role", 1, 0)
		groupID := uuid.NewString()
		_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'rw-cat', 0)`, groupID, serverID)
		require.NoError(t, err)
		_, err = ts.DB.Exec(`UPDATE channels SET group_id = $1, sync_permissions = TRUE WHERE id = $2`, groupID, chID)
		require.NoError(t, err)
		_, err = ts.DB.Exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
			VALUES (gen_random_uuid(), $1, 'role', $2, $3, $4)`, groupID, role, send|speak, viewVoice|viewText)
		require.NoError(t, err)
		// An unedited copy of the category row, masked to text.
		row := rewriteInsert(t, ts, chID, role, send, viewText)

		strips := rewriteTo(t, ts, chID, "voice", &groupID)

		assert.Equal(t, int64(1), strips.Changed)
		assert.Equal(t, rewriteRow{allow: send | speak, deny: viewVoice}, rewriteStored(t, ts, row), "the copy follows the category masked to voice")
	})

	t.Run("the move_granted row is left untouched", func(t *testing.T) {
		ts, _, member, serverID := setupOwnerAndMember(t)
		chID := ts.CreateVoiceChannel(t, serverID, "rw-grant")
		grantID := uuid.NewString()
		_, err := ts.DB.Exec(`INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
			VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`, grantID, chID, member.ID, join|speak)
		require.NoError(t, err)
		role := ts.CreateTestRole(t, serverID, "rw-grant-role", 1, 0)
		ordinary := rewriteInsert(t, ts, chID, role, join|send, 0)

		strips := rewriteTo(t, ts, chID, "text", nil)

		assert.Equal(t, int64(1), strips.Changed)
		assert.Equal(t, rewriteRow{allow: join | speak}, rewriteStored(t, ts, grantID))
		assert.Equal(t, rewriteRow{allow: send}, rewriteStored(t, ts, ordinary))
	})

	t.Run("a closed transaction surfaces the lock error", func(t *testing.T) {
		ts, _, _, serverID := setupOwnerAndMember(t)
		chID := ts.CreateTestChannel(t, serverID, "rw-closed")
		tx, err := ts.DB.Begin()
		require.NoError(t, err)
		require.NoError(t, tx.Rollback())
		_, err = rbac.RewriteChannelOverridesToTypeTx(context.Background(), tx, chID, "voice", nil)
		require.Error(t, err)
		assert.ErrorContains(t, err, "lock channel overrides for type change")
	})
}
