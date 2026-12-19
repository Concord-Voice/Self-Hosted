package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/api"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/mediaproof"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testHubRecorder struct {
	mu           sync.Mutex
	disconnected []uuid.UUID
	broadcasts   []websocket.OutgoingMessage
}

func (r *testHubRecorder) DisconnectUserContext(_ context.Context, userID uuid.UUID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.disconnected = append(r.disconnected, userID)
	return true
}

func (r *testHubRecorder) BroadcastToUserContext(_ context.Context, _ uuid.UUID, msg websocket.OutgoingMessage) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.broadcasts = append(r.broadcasts, msg)
	return true
}

func (r *testHubRecorder) BroadcastToServerContext(_ context.Context, _ uuid.UUID, _ websocket.OutgoingMessage) bool {
	return true
}

func (r *testHubRecorder) snapshot() ([]uuid.UUID, []websocket.OutgoingMessage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]uuid.UUID(nil), r.disconnected...), append([]websocket.OutgoingMessage(nil), r.broadcasts...)
}

func signResolveReq(t *testing.T, secret, bootID string, body []byte, now time.Time) *http.Request {
	t.Helper()
	const path = "/api/v1/internal/voice/entitlements/resolve"
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	digest := sha256.Sum256(body)
	key := mediaproof.DeriveKey(secret, "concord/voice-entitlements-resolve/v1")
	proof := mediaproof.Sign(key, "v1", ts, http.MethodPost, path, bootID, fmt.Sprintf("%x", digest))
	req.Header.Set("X-Concord-Voice-Entitlements-Timestamp", ts)
	req.Header.Set("X-Concord-Voice-Entitlements-Proof", proof)
	req.Header.Set("X-Concord-Voice-Enforcement-Node-Boot-ID", bootID)
	return req
}

func TestVoiceEntitlementsResolve_EndToEnd(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	bootID := uuid.New().String()

	uid := uuid.New()
	_, err := ts.DB.Exec(`INSERT INTO users (id, username, email, password_hash, entitlement_version) VALUES ($1, $2, $3, 'hash', 7)`,
		uid, "res_"+uid.String()[:8], "res_"+uid.String()[:8]+"@example.com")
	require.NoError(t, err)

	srvID := uuid.New()
	_, err = ts.DB.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Mach1Srv', $2)`, srvID, uid)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO server_subscriptions (server_id, tier, status, source) VALUES ($1, 'mach1', 'active', 'code')`, srvID)
	require.NoError(t, err)

	chStudio := uuid.New()
	chDefault := uuid.New()
	_, err = ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type, audio_quality_tier) VALUES ($1, $2, 'Studio', 'voice', 'studio')`, chStudio, srvID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type, audio_quality_tier) VALUES ($1, $2, 'General', 'voice', NULL)`, chDefault, srvID)
	require.NoError(t, err)

	// 401 on wrong proof or non-canonical boot ID
	validBody := []byte(fmt.Sprintf(`{"user_id":"%s"}`, uid.String()))
	w := httptest.NewRecorder()
	ts.Router.ServeHTTP(w, signResolveReq(t, "wrong-secret", bootID, validBody, time.Now()))
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	w = httptest.NewRecorder()
	ts.Router.ServeHTTP(w, signResolveReq(t, ts.Config.JWTSecret, "not-a-uuid", validBody, time.Now()))
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// 413 on oversized
	w = httptest.NewRecorder()
	ts.Router.ServeHTTP(w, signResolveReq(t, ts.Config.JWTSecret, bootID, bytes.Repeat([]byte("a"), 4097), time.Now()))
	assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)

	// 400 on unknown field or > 16 channel_ids
	w = httptest.NewRecorder()
	ts.Router.ServeHTTP(w, signResolveReq(t, ts.Config.JWTSecret, bootID, []byte(fmt.Sprintf(`{"user_id":"%s","tier":"premium"}`, uid.String())), time.Now()))
	assert.Equal(t, http.StatusBadRequest, w.Code)

	tooMany := make([]string, 17)
	for i := range tooMany {
		tooMany[i] = uuid.New().String()
	}
	tooManyBody, err := json.Marshal(map[string]any{"user_id": uid.String(), "channel_ids": tooMany})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	ts.Router.ServeHTTP(w, signResolveReq(t, ts.Config.JWTSecret, bootID, tooManyBody, time.Now()))
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// 404 on unknown user
	w = httptest.NewRecorder()
	ts.Router.ServeHTTP(w, signResolveReq(t, ts.Config.JWTSecret, bootID, []byte(fmt.Sprintf(`{"user_id":"%s"}`, uuid.New().String())), time.Now()))
	assert.Equal(t, http.StatusNotFound, w.Code)

	// 200 with fresh DB + channel uplifts
	reqBody, err := json.Marshal(map[string]any{
		"user_id":     uid.String(),
		"channel_ids": []string{chStudio.String(), chDefault.String()},
	})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	ts.Router.ServeHTTP(w, signResolveReq(t, ts.Config.JWTSecret, bootID, reqBody, time.Now()))
	require.Equal(t, http.StatusOK, w.Code)

	var resp struct {
		UserTier            string                                    `json:"user_tier"`
		EntitlementVersion  string                                    `json:"entitlement_version"`
		BaseEntitlements    entitlements.MediaEntitlements            `json:"base_entitlements"`
		ChannelEntitlements map[string]entitlements.MediaEntitlements `json:"channel_entitlements"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, entitlements.TierFree, resp.UserTier)
	assert.Equal(t, "7", resp.EntitlementVersion)
	assert.Equal(t, entitlements.MediaFor(entitlements.TierFree), resp.BaseEntitlements)
	assert.True(t, resp.ChannelEntitlements[chStudio.String()].ChannelAudioUplift)
	assert.Equal(t, entitlements.MediaForChannel(entitlements.TierFree, entitlements.TierMach1, ""), resp.ChannelEntitlements[chDefault.String()])
}

func TestVoiceEntitlementsResolve_OmitsMissingChannelAndKeepsUnboostedServerBase(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	bootID := uuid.New().String()

	uid := uuid.New()
	_, err := ts.DB.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'hash')`,
		uid, "resolve_base_"+uid.String()[:8], "resolve_base_"+uid.String()[:8]+"@example.com")
	require.NoError(t, err)

	serverID := uuid.New()
	_, err = ts.DB.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'GroundspeedSrv', $2)`, serverID, uid)
	require.NoError(t, err)

	channelID := uuid.New()
	_, err = ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type, audio_quality_tier) VALUES ($1, $2, 'General', 'voice', NULL)`, channelID, serverID)
	require.NoError(t, err)

	missingChannelID := uuid.New()
	body, err := json.Marshal(map[string]any{
		"user_id":     uid.String(),
		"channel_ids": []string{channelID.String(), missingChannelID.String()},
	})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	ts.Router.ServeHTTP(w, signResolveReq(t, ts.Config.JWTSecret, bootID, body, time.Now()))
	require.Equal(t, http.StatusOK, w.Code)

	var resp struct {
		BaseEntitlements    entitlements.MediaEntitlements            `json:"base_entitlements"`
		ChannelEntitlements map[string]entitlements.MediaEntitlements `json:"channel_entitlements"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, entitlements.MediaFor(entitlements.TierFree), resp.BaseEntitlements)
	assert.Equal(t,
		entitlements.MediaForChannel(entitlements.TierFree, entitlements.TierGroundspeed, ""),
		resp.ChannelEntitlements[channelID.String()],
		"an existing unboosted channel resolves to the base entitlement")
	assert.NotContains(t, resp.ChannelEntitlements, missingChannelID.String(),
		"a stale channel ID is intentionally omitted so media can use its base fallback")
}

func TestEntitlementFanout_TwoReplicasOverNATS(t *testing.T) {
	natsURL := os.Getenv("NATS_URL")
	if natsURL == "" {
		natsURL = "nats://localhost:4222"
	}
	nc := natstest.Connect(t, natsURL)
	ts := testhelpers.SetupTestServer(t)

	uid := uuid.New()
	_, err := ts.DB.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'hash')`,
		uid, "fanout_"+uid.String()[:8], "fanout_"+uid.String()[:8]+"@example.com")
	require.NoError(t, err)

	originHub := &testHubRecorder{}
	peerHub := &testHubRecorder{}

	originWM := api.NewEntitlementWatermark()
	peerWM := api.NewEntitlementWatermark()

	originSub := api.NewEntitlementNATSSubscriber(ts.DB, originHub, nc, ts.Config.JWTSecret, "", originWM, logger.New("test"))
	require.NoError(t, originSub.Subscribe())
	defer originSub.Close()

	peerSub := api.NewEntitlementNATSSubscriber(ts.DB, peerHub, nc, ts.Config.JWTSecret, "", peerWM, logger.New("test"))
	require.NoError(t, peerSub.Subscribe())
	defer peerSub.Close()
	require.NoError(t, nc.Flush())

	notifier := api.NewEntitlementNotifierWithNATS(originHub, nc, ts.Config.JWTSecret, originWM, logger.New("test"))
	cache := entitlements.NewCache(ts.Redis, ts.DB)
	require.NoError(t, cache.SetTier(context.Background(), uid.String(), entitlements.TierPremium))

	ver, err := entitlements.BumpUserEntitlementVersionDB(context.Background(), ts.DB, uid)
	require.NoError(t, err)

	err = entitlements.OnTierChangeVersioned(context.Background(), cache, notifier, uid, entitlements.TierPremium, entitlements.TierFree, ver)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		od, ob := originHub.snapshot()
		pd, pb := peerHub.snapshot()
		return len(od) == 1 && len(ob) == 1 && len(pd) == 1 && len(pb) == 1
	}, 3*time.Second, 20*time.Millisecond)
}
