package channels_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/channels"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nsfwChannelPayload struct {
	ID                   string  `json:"id"`
	ServerID             string  `json:"server_id"`
	Name                 string  `json:"name"`
	Type                 string  `json:"type"`
	IsNSFW               bool    `json:"is_nsfw"`
	GroupID              *string `json:"group_id"`
	LinkedVoiceChannelID *string `json:"linked_voice_channel_id"`
}

type nsfwCreateChannelResponse struct {
	Channel           nsfwChannelPayload  `json:"channel"`
	LinkedTextChannel *nsfwChannelPayload `json:"linked_text_channel"`
}

type nsfwUpdateChannelResponse struct {
	Channel nsfwChannelPayload `json:"channel"`
}

type nsfwAuditMetadata struct {
	ChangedFields []string `json:"changed_fields"`
}

func queryNSFWChannelFlag(t *testing.T, ts *testhelpers.TestServer, channelID string) bool {
	t.Helper()
	var isNSFW bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT is_nsfw FROM channels WHERE id = $1`, channelID,
	).Scan(&isNSFW))
	return isNSFW
}

func latestChannelUpdatedChangedFields(t *testing.T, ts *testhelpers.TestServer, serverID, channelID string) []string {
	t.Helper()
	var raw string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT metadata::text
		 FROM audit_log
		 WHERE server_id = $1 AND target_id = $2 AND action = 'channel_updated'
		 ORDER BY created_at DESC
		 LIMIT 1`,
		serverID, channelID,
	).Scan(&raw))

	var meta nsfwAuditMetadata
	require.NoError(t, json.Unmarshal([]byte(raw), &meta))
	return meta.ChangedFields
}

func doNSFWLocalRequest(t *testing.T, router *gin.Engine, method, path string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()
	var reqBody []byte
	if body != nil {
		var err error
		reqBody, err = json.Marshal(body)
		require.NoError(t, err)
	}
	req, err := http.NewRequest(method, path, bytes.NewReader(reqBody))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestShouldAutoTagNSFW(t *testing.T) {
	cases := []struct {
		name  string
		nsfw  int
		total int
		want  bool
	}{
		{name: "(0,0) -> false", nsfw: 0, total: 0, want: false},
		{name: "(0,3) -> false", nsfw: 0, total: 3, want: false},
		{name: "(1,4) -> false", nsfw: 1, total: 4, want: false},
		{name: "(1,3) -> true", nsfw: 1, total: 3, want: true},
		{name: "(2,6) -> true", nsfw: 2, total: 6, want: true},
		{name: "(2,5) -> true", nsfw: 2, total: 5, want: true},
		{name: "(3,3) -> true", nsfw: 3, total: 3, want: true},
		{name: "(1,0) -> false guard", nsfw: 1, total: 0, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, channels.ShouldAutoTagNSFW(tc.nsfw, tc.total))
		})
	}
}

func TestCreateChannel_NSFWPersistedAndLinkedTextInherits(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "chan_nsfw_creator")
	serverID := ts.CreateTestServer(t, owner.ID, "NSFW Create Server")

	t.Run("text channel defaults is_nsfw false when omitted", func(t *testing.T) {
		w := ts.DoRequest(http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
			keyServerID: serverID,
			"name":      "general-sfw",
			"type":      "text",
			keyWrappedKeys: map[string]string{
				owner.ID: testhelpers.ValidCiphertext(),
			},
		}), testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusCreated, w.Code)

		var resp nsfwCreateChannelResponse
		testhelpers.ParseJSON(t, w, &resp)
		assert.False(t, resp.Channel.IsNSFW)
		assert.False(t, queryNSFWChannelFlag(t, ts, resp.Channel.ID))
	})

	t.Run("text channel persists is_nsfw true", func(t *testing.T) {
		w := ts.DoRequest(http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
			keyServerID: serverID,
			"name":      "after-dark-text",
			"type":      "text",
			"is_nsfw":   true,
			keyWrappedKeys: map[string]string{
				owner.ID: testhelpers.ValidCiphertext(),
			},
		}), testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusCreated, w.Code)

		var resp nsfwCreateChannelResponse
		testhelpers.ParseJSON(t, w, &resp)
		assert.True(t, resp.Channel.IsNSFW)
		assert.True(t, queryNSFWChannelFlag(t, ts, resp.Channel.ID))
	})

	t.Run("voice channel persists is_nsfw true and linked text inherits it", func(t *testing.T) {
		w := ts.DoRequest(http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
			keyServerID: serverID,
			"name":      "after-dark-voice",
			"type":      "voice",
			"is_nsfw":   true,
			keyWrappedKeys: map[string]string{
				owner.ID: testhelpers.ValidCiphertext(),
			},
		}), testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusCreated, w.Code)

		var resp nsfwCreateChannelResponse
		testhelpers.ParseJSON(t, w, &resp)
		assert.True(t, resp.Channel.IsNSFW)
		require.NotNil(t, resp.LinkedTextChannel)
		assert.True(t, resp.LinkedTextChannel.IsNSFW)
		assert.True(t, queryNSFWChannelFlag(t, ts, resp.Channel.ID))
		assert.True(t, queryNSFWChannelFlag(t, ts, resp.LinkedTextChannel.ID))
	})
}

func TestUpdateChannel_NSFWSyncsLinkedTextAndAuditsChangedFields(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "chan_nsfw_updater")
	serverID := ts.CreateTestServer(t, owner.ID, "NSFW Update Server")

	t.Run("ordinary update toggles is_nsfw, syncs linked text, and logs changed_fields", func(t *testing.T) {
		createW := ts.DoRequest(http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
			keyServerID: serverID,
			"name":      "lounge-voice",
			"type":      "voice",
			"is_nsfw":   false,
			keyWrappedKeys: map[string]string{
				owner.ID: testhelpers.ValidCiphertext(),
			},
		}), testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusCreated, createW.Code)

		var created nsfwCreateChannelResponse
		testhelpers.ParseJSON(t, createW, &created)
		require.NotNil(t, created.LinkedTextChannel)
		linkedID := created.LinkedTextChannel.ID

		// Enable is_nsfw on the voice channel; linked text must sync and audit must include is_nsfw.
		updateW := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+created.Channel.ID, map[string]any{
			"name":    "lounge-voice",
			"type":    "voice",
			"is_nsfw": true,
		}, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, updateW.Code)

		var updated nsfwUpdateChannelResponse
		testhelpers.ParseJSON(t, updateW, &updated)
		assert.True(t, updated.Channel.IsNSFW)
		assert.True(t, queryNSFWChannelFlag(t, ts, linkedID), "linked text channel must inherit updated is_nsfw=true")

		changed := latestChannelUpdatedChangedFields(t, ts, serverID, created.Channel.ID)
		assert.Contains(t, changed, "is_nsfw")

		// Updating only the name while keeping is_nsfw=true must omit is_nsfw from changed_fields.
		renameW := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+created.Channel.ID, map[string]any{
			"name":    "lounge-voice-renamed",
			"type":    "voice",
			"is_nsfw": true,
		}, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, renameW.Code)

		renameChanged := latestChannelUpdatedChangedFields(t, ts, serverID, created.Channel.ID)
		assert.Contains(t, renameChanged, "name")
		assert.NotContains(t, renameChanged, "is_nsfw")
	})

	t.Run("category move updates is_nsfw, syncs linked text, and records changed_fields", func(t *testing.T) {
		groupID := createGroup(t, ts, serverID, "Adult Category", owner.AccessToken)

		createW := ts.DoRequest(http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
			keyServerID:        serverID,
			"name":             "move-voice",
			"type":             "voice",
			"is_nsfw":          false,
			"sync_permissions": true,
			keyWrappedKeys: map[string]string{
				owner.ID: testhelpers.ValidCiphertext(),
			},
		}), testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusCreated, createW.Code)

		var created nsfwCreateChannelResponse
		testhelpers.ParseJSON(t, createW, &created)
		require.NotNil(t, created.LinkedTextChannel)
		linkedID := created.LinkedTextChannel.ID

		_, err := ts.DB.Exec(`UPDATE channels SET sync_permissions = TRUE WHERE id = $1`, created.Channel.ID)
		require.NoError(t, err)

		moveW := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+created.Channel.ID, map[string]any{
			"name":     "move-voice",
			"type":     "voice",
			"group_id": groupID,
			"is_nsfw":  true,
		}, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, moveW.Code)

		var moved nsfwUpdateChannelResponse
		testhelpers.ParseJSON(t, moveW, &moved)
		assert.True(t, moved.Channel.IsNSFW)
		require.NotNil(t, moved.Channel.GroupID)
		assert.Equal(t, groupID, *moved.Channel.GroupID)
		assert.True(t, queryNSFWChannelFlag(t, ts, linkedID), "linked text channel must sync is_nsfw across category move")

		changed := latestChannelUpdatedChangedFields(t, ts, serverID, created.Channel.ID)
		assert.Contains(t, changed, "is_nsfw")
		assert.Contains(t, changed, "group_id")
	})
}

func TestSetNSFWRatioHook_ExcludesLinkedTextAndFiresAcrossLifecycle(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "chan_nsfw_hook_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "NSFW Hook Server")

	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	resolver := rbac.NewResolver(ts.DB, permCache, log)
	auditWriter := rbac.NewAuditWriter(ts.DB, log)
	rbacHandler := rbac.NewHandler(ts.DB, log, ts.Redis, ts.Hub, resolver, permCache, auditWriter)
	mfaHandler := mfa.NewHandler(ts.DB, ts.Redis, log, nil, ts.Config.JWTSecret, nil, ts.Config.Environment)
	serverEntCache := entitlements.NewServerCacheForInstance(ts.Redis, ts.DB, ts.Config.InstanceType)

	h := channels.NewHandler(ts.DB, log, ts.Hub, resolver, ts.Redis, serverEntCache)
	h.SetAuthorityHandler(rbacHandler)
	h.SetMFAVerifier(mfaHandler)

	type hookEvent struct {
		serverID string
		ratio    channels.ServerNSFWRatio
	}
	var events []hookEvent
	h.SetNSFWRatioHook(func(_ context.Context, _ *sql.Tx, sid string, ratio channels.ServerNSFWRatio) error {
		events = append(events, hookEvent{serverID: sid, ratio: ratio})
		return nil
	})

	router := gin.New()
	authMW := middleware.AuthRequired(ts.Config.JWTSecret, ts.Redis, ts.DB, nil)
	router.POST(pathChannels, authMW, h.CreateChannel)
	router.PATCH(pathChannelsPrefix+":id", authMW, h.UpdateChannel)
	router.DELETE(pathChannelsPrefix+":id", authMW, h.DeleteChannel)

	// 1. Create an NSFW voice channel: creates 1 top-level voice channel + 1 linked text channel.
	//    The linked text channel (linked_voice_channel_id IS NOT NULL) must be excluded from ratio.
	vCreate := doNSFWLocalRequest(t, router, http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
		keyServerID: serverID,
		"name":      "voice-nsfw",
		"type":      "voice",
		"is_nsfw":   true,
		keyWrappedKeys: map[string]string{
			owner.ID: testhelpers.ValidCiphertext(),
		},
	}), owner.AccessToken)
	require.Equal(t, http.StatusCreated, vCreate.Code)
	var voiceResp nsfwCreateChannelResponse
	testhelpers.ParseJSON(t, vCreate, &voiceResp)
	require.Len(t, events, 1)
	assert.Equal(t, serverID, events[0].serverID)
	assert.Equal(t, channels.ServerNSFWRatio{NSFWCount: 1, TotalCount: 1, AutoNSFW: true}, events[0].ratio)

	// 2. Add 2 non-NSFW text channels -> 1/3 NSFW (AutoNSFW stays true).
	for _, name := range []string{"sfw-1", "sfw-2"} {
		w := doNSFWLocalRequest(t, router, http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
			keyServerID: serverID,
			"name":      name,
			"type":      "text",
			"is_nsfw":   false,
			keyWrappedKeys: map[string]string{
				owner.ID: testhelpers.ValidCiphertext(),
			},
		}), owner.AccessToken)
		require.Equal(t, http.StatusCreated, w.Code)
	}
	require.Len(t, events, 3)
	assert.Equal(t, channels.ServerNSFWRatio{NSFWCount: 1, TotalCount: 2, AutoNSFW: true}, events[1].ratio)
	assert.Equal(t, channels.ServerNSFWRatio{NSFWCount: 1, TotalCount: 3, AutoNSFW: true}, events[2].ratio)

	// 3. Add a 3rd non-NSFW text channel -> 1/4 NSFW (AutoNSFW flips to false).
	w4 := doNSFWLocalRequest(t, router, http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
		keyServerID: serverID,
		"name":      "sfw-3",
		"type":      "text",
		"is_nsfw":   false,
		keyWrappedKeys: map[string]string{
			owner.ID: testhelpers.ValidCiphertext(),
		},
	}), owner.AccessToken)
	require.Equal(t, http.StatusCreated, w4.Code)
	var resp4 nsfwCreateChannelResponse
	testhelpers.ParseJSON(t, w4, &resp4)
	require.Len(t, events, 4)
	assert.Equal(t, channels.ServerNSFWRatio{NSFWCount: 1, TotalCount: 4, AutoNSFW: false}, events[3].ratio)

	// 4. Update voice channel is_nsfw -> false: ratio drops to 0/4 (AutoNSFW false).
	updVoice := doNSFWLocalRequest(t, router, http.MethodPatch, pathChannelsPrefix+voiceResp.Channel.ID, map[string]any{
		"name":    "voice-nsfw",
		"type":    "voice",
		"is_nsfw": false,
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, updVoice.Code)
	require.Len(t, events, 5)
	assert.Equal(t, channels.ServerNSFWRatio{NSFWCount: 0, TotalCount: 4, AutoNSFW: false}, events[4].ratio)

	// 5. Update voice channel back to is_nsfw=true, then delete two SFW text channels and check delete hook.
	updVoiceBack := doNSFWLocalRequest(t, router, http.MethodPatch, pathChannelsPrefix+voiceResp.Channel.ID, map[string]any{
		"name":    "voice-nsfw",
		"type":    "voice",
		"is_nsfw": true,
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, updVoiceBack.Code)
	require.Len(t, events, 6)
	assert.Equal(t, channels.ServerNSFWRatio{NSFWCount: 1, TotalCount: 4, AutoNSFW: false}, events[5].ratio)

	delW := doNSFWLocalRequest(t, router, http.MethodDelete, pathChannelsPrefix+resp4.Channel.ID, nil, owner.AccessToken)
	require.Equal(t, http.StatusOK, delW.Code)
	require.Len(t, events, 7)
	assert.Equal(t, channels.ServerNSFWRatio{NSFWCount: 1, TotalCount: 3, AutoNSFW: true}, events[6].ratio)

	// 6. Delete the NSFW voice channel (and its cascaded linked text channel) -> 0/2.
	delVoiceW := doNSFWLocalRequest(t, router, http.MethodDelete, pathChannelsPrefix+voiceResp.Channel.ID, nil, owner.AccessToken)
	require.Equal(t, http.StatusOK, delVoiceW.Code)
	require.Len(t, events, 8)
	assert.Equal(t, channels.ServerNSFWRatio{NSFWCount: 0, TotalCount: 2, AutoNSFW: false}, events[7].ratio)
}

func TestUpdateChannel_LinkedTextRejectsDirectNSFWChange(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "chan_linked_nsfw_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "Linked Text NSFW Guard Server")

	createW := ts.DoRequest(http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
		keyServerID: serverID,
		"name":      "voice-guard",
		"type":      "voice",
		"is_nsfw":   false,
		keyWrappedKeys: map[string]string{
			owner.ID: testhelpers.ValidCiphertext(),
		},
	}), testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, createW.Code)

	var created nsfwCreateChannelResponse
	testhelpers.ParseJSON(t, createW, &created)
	require.NotNil(t, created.LinkedTextChannel)
	linkedID := created.LinkedTextChannel.ID

	// Attempting to mutate is_nsfw directly on a linked voice text channel must return 400.
	rejectW := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+linkedID, map[string]any{
		"name":    "voice-guard-chat",
		"type":    "text",
		"is_nsfw": true,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusBadRequest, rejectW.Code)
	assert.False(t, queryNSFWChannelFlag(t, ts, linkedID), "linked text channel is_nsfw must remain unchanged after rejected PATCH")

	// Omitting is_nsfw or sending the inherited value (false) must still succeed.
	sameValW := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+linkedID, map[string]any{
		"name":    "voice-guard-chat-renamed",
		"type":    "text",
		"is_nsfw": false,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, sameValW.Code)
	assert.False(t, queryNSFWChannelFlag(t, ts, linkedID))
}

func TestChannelKeys_NSFWAccessGate(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "ck_nsfw_owner")
	_, err := ts.DB.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, TRUE, TRUE, 1, 'sig', '0.2.0', 1, 1, NOW())`,
		owner.ID,
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, TRUE)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = TRUE`,
		owner.ID,
	)
	require.NoError(t, err)

	serverID := ts.CreateTestServer(t, owner.ID, "NSFW Keys Server")

	eligible := ts.CreateTestUser(t, "ck_nsfw_elig")
	ts.AddMemberToServer(t, serverID, eligible.ID, "admin")
	_, err = ts.DB.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, TRUE, TRUE, 1, 'sig', '0.2.0', 1, 1, NOW())`,
		eligible.ID,
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, TRUE)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = TRUE`,
		eligible.ID,
	)
	require.NoError(t, err)

	ineligible := ts.CreateTestUser(t, "ck_nsfw_inelig")
	ts.AddMemberToServer(t, serverID, ineligible.ID, "admin")

	createW := ts.DoRequest(http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
		keyServerID: serverID,
		"name":      "nsfw-keys-room",
		"type":      "text",
		"is_nsfw":   true,
		keyWrappedKeys: map[string]string{
			owner.ID:      testhelpers.ValidCiphertext(),
			eligible.ID:   testhelpers.ValidCiphertext(),
			ineligible.ID: testhelpers.ValidCiphertext(),
		},
	}), testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, createW.Code, createW.Body.String())

	var created nsfwCreateChannelResponse
	testhelpers.ParseJSON(t, createW, &created)
	chID := created.Channel.ID

	// Initial key distribution must NOT store a wrapped key for an ineligible user.
	var ineligKeyCount int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`,
		chID, ineligible.ID,
	).Scan(&ineligKeyCount))
	assert.Equal(t, 0, ineligKeyCount, "ineligible member must not receive initial wrapped key for NSFW channel")

	// Even if a key row exists (e.g. channel was tagged NSFW later), GetChannelKeys and GetUnifiedKeys must refuse ineligible user.
	_, err = ts.DB.Exec(
		`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, $3, 1)`,
		chID, ineligible.ID, testhelpers.ValidCiphertext(),
	)
	require.NoError(t, err)

	wGetInelig := ts.DoRequest(http.MethodGet, pathChannelsPrefix+chID+"/keys", nil, testhelpers.AuthHeaders(ineligible.AccessToken))
	assert.Equal(t, http.StatusForbidden, wGetInelig.Code)

	wUnifiedInelig := ts.DoRequest(http.MethodGet, "/api/v1/e2ee/keys/"+chID, nil, testhelpers.AuthHeaders(ineligible.AccessToken))
	assert.Equal(t, http.StatusNotFound, wUnifiedInelig.Code)

	// Eligible 18+ opted-in user can fetch keys on both endpoints.
	wGetElig := ts.DoRequest(http.MethodGet, pathChannelsPrefix+chID+"/keys", nil, testhelpers.AuthHeaders(eligible.AccessToken))
	assert.Equal(t, http.StatusOK, wGetElig.Code)

	wUnifiedElig := ts.DoRequest(http.MethodGet, "/api/v1/e2ee/keys/"+chID, nil, testhelpers.AuthHeaders(eligible.AccessToken))
	assert.Equal(t, http.StatusOK, wUnifiedElig.Code)
}

type recordingChannelsVoiceEnforcer struct {
	recheckedChannels [][2]string
}

func (r *recordingChannelsVoiceEnforcer) RecheckUser(string, string) {}
func (r *recordingChannelsVoiceEnforcer) RecheckChannel(serverID, channelID string) {
	r.recheckedChannels = append(r.recheckedChannels, [2]string{serverID, channelID})
}
func (r *recordingChannelsVoiceEnforcer) RecheckServer(string)          {}
func (r *recordingChannelsVoiceEnforcer) DisconnectUser(string, string) {}

type recordingChannelsPresenceRecheck struct {
	preparedChannels [][]string
	captured         int
	executed         int
}

type dummyPresenceRecheckPlan struct{}

func (dummyPresenceRecheckPlan) HasWork() bool { return true }

func (r *recordingChannelsPresenceRecheck) PrepareCapture(_ context.Context, _ string, channelIDs []string, _ *string) (rbac.PresenceRecheckPlan, error) {
	r.preparedChannels = append(r.preparedChannels, channelIDs)
	return dummyPresenceRecheckPlan{}, nil
}
func (r *recordingChannelsPresenceRecheck) CaptureVisibility(context.Context, *sql.Tx, rbac.PresenceRecheckPlan) error {
	r.captured++
	return nil
}
func (r *recordingChannelsPresenceRecheck) Execute(rbac.PresenceRecheckPlan)         { r.executed++ }
func (r *recordingChannelsPresenceRecheck) Abandon(rbac.PresenceRecheckPlan, string) {}

func TestUpdateChannel_SFWToNSFWVoiceTriggersVoiceEnforcer(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "chan_voice_enforcer_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "NSFW Voice Enforcer")

	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	resolver := rbac.NewResolver(ts.DB, permCache, log)
	auditWriter := rbac.NewAuditWriter(ts.DB, log)
	rbacHandler := rbac.NewHandler(ts.DB, log, ts.Redis, ts.Hub, resolver, permCache, auditWriter)
	presenceRec := &recordingChannelsPresenceRecheck{}
	rbacHandler.SetPresenceRecheck(presenceRec)
	mfaHandler := mfa.NewHandler(ts.DB, ts.Redis, log, nil, ts.Config.JWTSecret, nil, ts.Config.Environment)
	serverEntCache := entitlements.NewServerCacheForInstance(ts.Redis, ts.DB, ts.Config.InstanceType)

	h := channels.NewHandler(ts.DB, log, ts.Hub, resolver, ts.Redis, serverEntCache)
	h.SetAuthorityHandler(rbacHandler)
	h.SetMFAVerifier(mfaHandler)
	rec := &recordingChannelsVoiceEnforcer{}
	h.SetVoiceEnforcer(rec)

	router := gin.New()
	authMW := middleware.AuthRequired(ts.Config.JWTSecret, ts.Redis, ts.DB, nil)
	router.PATCH(pathChannelsPrefix+":id", authMW, h.UpdateChannel)

	voiceID := ts.CreateVoiceChannel(t, serverID, "sfw-voice")
	textID := ts.CreateTestChannel(t, serverID, "sfw-text")

	// Text SFW -> NSFW does NOT trigger voice enforcer.
	wText := doNSFWLocalRequest(t, router, http.MethodPatch, pathChannelsPrefix+textID, map[string]any{
		"name":    "sfw-text",
		"type":    "text",
		"is_nsfw": true,
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, wText.Code, wText.Body.String())
	assert.Empty(t, rec.recheckedChannels)
	assert.Empty(t, presenceRec.preparedChannels)

	// Voice SFW -> NSFW triggers RecheckChannel once and runs scoped PresenceRecheck on voiceID.
	_, err := ts.DB.Exec(`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2)`, voiceID, owner.ID)
	require.NoError(t, err)
	wVoice := doNSFWLocalRequest(t, router, http.MethodPatch, pathChannelsPrefix+voiceID, map[string]any{
		"name":    "sfw-voice",
		"type":    "voice",
		"is_nsfw": true,
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, wVoice.Code, wVoice.Body.String())
	assert.Equal(t, [][2]string{{serverID, voiceID}}, rec.recheckedChannels)
	assert.Equal(t, [][]string{{voiceID}}, presenceRec.preparedChannels)
	assert.Equal(t, 1, presenceRec.captured)
	assert.Equal(t, 1, presenceRec.executed)

	// Already-NSFW voice name rename does NOT re-trigger.
	wRename := doNSFWLocalRequest(t, router, http.MethodPatch, pathChannelsPrefix+voiceID, map[string]any{
		"name": "still-nsfw-voice",
		"type": "voice",
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, wRename.Code, wRename.Body.String())
	assert.Len(t, rec.recheckedChannels, 1)
}

func TestUpdateChannel_SFWToNSFWVoiceWithGroupUpdateCapturesPresence(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "chan_voice_group_nsfw_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "NSFW Voice Group Capture")

	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	resolver := rbac.NewResolver(ts.DB, permCache, log)
	auditWriter := rbac.NewAuditWriter(ts.DB, log)
	rbacHandler := rbac.NewHandler(ts.DB, log, ts.Redis, ts.Hub, resolver, permCache, auditWriter)
	presenceRec := &recordingChannelsPresenceRecheck{}
	rbacHandler.SetPresenceRecheck(presenceRec)
	mfaHandler := mfa.NewHandler(ts.DB, ts.Redis, log, nil, ts.Config.JWTSecret, nil, ts.Config.Environment)
	serverEntCache := entitlements.NewServerCacheForInstance(ts.Redis, ts.DB, ts.Config.InstanceType)

	h := channels.NewHandler(ts.DB, log, ts.Hub, resolver, ts.Redis, serverEntCache)
	h.SetAuthorityHandler(rbacHandler)
	h.SetMFAVerifier(mfaHandler)
	rec := &recordingChannelsVoiceEnforcer{}
	h.SetVoiceEnforcer(rec)

	router := gin.New()
	authMW := middleware.AuthRequired(ts.Config.JWTSecret, ts.Redis, ts.DB, nil)
	router.PATCH(pathChannelsPrefix+":id", authMW, h.UpdateChannel)

	groupID := createGroup(t, ts, serverID, "NSFW Capture Group", owner.AccessToken)
	destinationGroupID := createGroup(t, ts, serverID, "NSFW Capture Destination", owner.AccessToken)
	tests := []struct {
		name        string
		synced      bool
		targetGroup string
	}{
		{name: "same synchronized group", synced: true, targetGroup: groupID},
		{name: "unsynchronized group move", synced: false, targetGroup: destinationGroupID},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			voiceID := ts.CreateVoiceChannel(t, serverID, "sfw-group-voice")
			assignChannelToCategory(t, ts, voiceID, groupID, tc.synced)

			w := doNSFWLocalRequest(t, router, http.MethodPatch, pathChannelsPrefix+voiceID, map[string]any{
				"name": "sfw-group-voice", "type": "voice", "group_id": tc.targetGroup, "is_nsfw": true,
			}, owner.AccessToken)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.True(t, queryNSFWChannelFlag(t, ts, voiceID))
			assert.Equal(t, [][]string{{voiceID}}, presenceRec.preparedChannels)
			assert.Equal(t, 1, presenceRec.captured)
			assert.Equal(t, 1, presenceRec.executed)
			assert.Equal(t, [][2]string{{serverID, voiceID}}, rec.recheckedChannels)

			presenceRec.preparedChannels = nil
			presenceRec.captured = 0
			presenceRec.executed = 0
			rec.recheckedChannels = nil
		})
	}
}

func TestUnreadMetadata_NSFWAccessGate(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "unread_nsfw_owner")
	ineligible := ts.CreateTestUser(t, "unread_nsfw_inelig")
	eligible := ts.CreateTestUser(t, "unread_nsfw_elig")

	_, err := ts.DB.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, TRUE, TRUE, 1, 'test-sig', '0.2.0', 1, 1, NOW())`,
		eligible.ID,
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, TRUE)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = TRUE`,
		eligible.ID,
	)
	require.NoError(t, err)

	server1 := ts.CreateTestServer(t, owner.ID, "Mixed NSFW Server")
	ts.AddMemberToServer(t, server1, ineligible.ID, roleMember)
	ts.AddMemberToServer(t, server1, eligible.ID, roleMember)

	sfw1 := ts.CreateTestChannel(t, server1, "mixed-sfw")
	nsfw1 := ts.CreateTestChannel(t, server1, "mixed-nsfw")
	_, err = ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, nsfw1)
	require.NoError(t, err)

	server2 := ts.CreateTestServer(t, owner.ID, "All NSFW Server")
	ts.AddMemberToServer(t, server2, ineligible.ID, roleMember)
	ts.AddMemberToServer(t, server2, eligible.ID, roleMember)

	nsfw2 := ts.CreateTestChannel(t, server2, "only-nsfw")
	_, err = ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, nsfw2)
	require.NoError(t, err)

	insertUnreadMessage(t, ts, sfw1, owner.ID)
	insertUnreadMessage(t, ts, nsfw1, owner.ID)
	insertUnreadMessage(t, ts, nsfw2, owner.ID)

	getServerUnreadIDs := func(u testhelpers.TestUser, sid string) []string {
		w := ts.DoRequest(http.MethodGet, pathServersPrefix+sid+"/unread", nil, testhelpers.AuthHeaders(u.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			Unreads []struct {
				ChannelID string `json:"channel_id"`
			} `json:"unreads"`
		}
		testhelpers.ParseJSON(t, w, &body)
		ids := make([]string, 0, len(body.Unreads))
		for _, entry := range body.Unreads {
			ids = append(ids, entry.ChannelID)
		}
		return ids
	}

	t.Run("ineligible member excludes NSFW channels from both unread endpoints", func(t *testing.T) {
		s1Unreads := getServerUnreadIDs(ineligible, server1)
		assert.Contains(t, s1Unreads, sfw1)
		assert.NotContains(t, s1Unreads, nsfw1)

		s2Unreads := getServerUnreadIDs(ineligible, server2)
		assert.NotContains(t, s2Unreads, nsfw2)

		statusChannels, statusServers := serverUnreadStatus(t, ts, ineligible)
		assert.Contains(t, statusChannels, sfw1)
		assert.NotContains(t, statusChannels, nsfw1)
		assert.NotContains(t, statusChannels, nsfw2)
		assert.Contains(t, statusServers, server1)
		assert.NotContains(t, statusServers, server2)
	})

	t.Run("eligible 18+ opted-in member includes NSFW channels in both unread endpoints", func(t *testing.T) {
		s1Unreads := getServerUnreadIDs(eligible, server1)
		assert.Contains(t, s1Unreads, sfw1)
		assert.Contains(t, s1Unreads, nsfw1)

		s2Unreads := getServerUnreadIDs(eligible, server2)
		assert.Contains(t, s2Unreads, nsfw2)

		statusChannels, statusServers := serverUnreadStatus(t, ts, eligible)
		assert.Contains(t, statusChannels, sfw1)
		assert.Contains(t, statusChannels, nsfw1)
		assert.Contains(t, statusChannels, nsfw2)
		assert.Contains(t, statusServers, server1)
		assert.Contains(t, statusServers, server2)
	})
}

func TestPendingKeys_NSFWAccessGate(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "pending_nsfw_owner")
	ineligible := ts.CreateTestUser(t, "pending_nsfw_inelig")
	eligible := ts.CreateTestUser(t, "pending_nsfw_elig")

	_, err := ts.DB.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, TRUE, TRUE, 1, 'test-sig', '0.2.0', 1, 1, NOW())`,
		eligible.ID,
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, TRUE)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = TRUE`,
		eligible.ID,
	)
	require.NoError(t, err)

	serverID := ts.CreateTestServer(t, owner.ID, "Pending Keys NSFW")
	ts.AddMemberToServer(t, serverID, ineligible.ID, roleMember)
	ts.AddMemberToServer(t, serverID, eligible.ID, roleMember)

	nsfwChID := ts.CreateTestChannel(t, serverID, "pending-nsfw-ch")
	_, err = ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, nsfwChID)
	require.NoError(t, err)

	// Seed a channel key for both members (so only NSFW gate differentiates them)
	// and a pending key request for a third member on the NSFW channel.
	for _, uid := range []string{ineligible.ID, eligible.ID} {
		_, err = ts.DB.Exec(
			`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, $3, 1)`,
			nsfwChID, uid, testhelpers.ValidCiphertext(),
		)
		require.NoError(t, err)
	}
	requester := ts.CreateTestUser(t, "pending_nsfw_req")
	ts.AddMemberToServer(t, serverID, requester.ID, roleMember)
	_, err = ts.DB.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, TRUE, TRUE, 1, 'test-sig', '0.2.0', 1, 1, NOW())`,
		requester.ID,
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, TRUE)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = TRUE`,
		requester.ID,
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`,
		nsfwChID, requester.ID,
	)
	require.NoError(t, err)

	getPendingTargets := func(u testhelpers.TestUser) []string {
		w := ts.DoRequest(http.MethodGet, "/api/v1/e2ee/pending-keys", nil, testhelpers.AuthHeaders(u.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			PendingRequests []struct {
				ChannelID string `json:"channel_id"`
			} `json:"pending_requests"`
		}
		testhelpers.ParseJSON(t, w, &body)
		targets := make([]string, 0, len(body.PendingRequests))
		for _, r := range body.PendingRequests {
			targets = append(targets, r.ChannelID)
		}
		return targets
	}

	assert.NotContains(t, getPendingTargets(ineligible), nsfwChID)
	assert.Contains(t, getPendingTargets(eligible), nsfwChID)
}
