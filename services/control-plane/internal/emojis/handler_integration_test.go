package emojis_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/emojis"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/storage"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	gorillaWS "github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testServersRoutePrefix  = "/api/v1/servers/"
	testEmojisRouteSuffix   = "/emojis"
	testMyEmojisRoute       = "/api/v1/users/me/emojis"
	testEmojiNameTakenCode  = "emoji_name_taken"
	testEmojiMIMEImagePNG   = "image/png"
	testEmojiSampleFileName = "a.png"
)

type emojiMockStore struct {
	mu      sync.Mutex
	objects map[string][]byte
	putErr  error
	delErr  error
	deleted []string
}

func newEmojiMockStore() *emojiMockStore {
	return &emojiMockStore{objects: make(map[string][]byte)}
}

func (s *emojiMockStore) PutObject(_ context.Context, key string, r io.Reader, _ int64, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.putErr != nil {
		return s.putErr
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.objects[key] = b
	return nil
}

func (s *emojiMockStore) GetObject(_ context.Context, key string) (io.ReadCloser, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.objects[key]
	if !ok {
		return nil, "", storage.ErrObjectNotFound
	}
	return io.NopCloser(bytes.NewReader(b)), "application/octet-stream", nil
}

func (s *emojiMockStore) PresignedGetURL(context.Context, string, time.Duration) (string, error) {
	return "", nil
}

func (s *emojiMockStore) DeleteObject(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.delErr != nil {
		return s.delErr
	}
	delete(s.objects, key)
	s.deleted = append(s.deleted, key)
	return nil
}

func (s *emojiMockStore) NewMultipartUpload(context.Context, string, string) (string, error) {
	return "", nil
}
func (s *emojiMockStore) PutObjectPart(context.Context, string, string, int, io.Reader, int64) (storage.ObjectPartInfo, error) {
	return storage.ObjectPartInfo{}, nil
}
func (s *emojiMockStore) ListObjectParts(context.Context, string, string) ([]storage.ObjectPartInfo, error) {
	return nil, nil
}
func (s *emojiMockStore) CompleteMultipartUpload(context.Context, string, string, []storage.ObjectPartInfo) error {
	return nil
}
func (s *emojiMockStore) AbortMultipartUpload(context.Context, string, string) error { return nil }
func (s *emojiMockStore) ListIncompleteUploads(context.Context, time.Time) ([]storage.IncompleteUpload, error) {
	return nil, nil
}

func (s *emojiMockStore) hasObject(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.objects[key]
	return ok
}

func (s *emojiMockStore) deletedKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.deleted...)
}

type stubEmojiTierResolver struct {
	mu    sync.RWMutex
	tiers map[string]string
}

func newStubEmojiTierResolver() *stubEmojiTierResolver {
	return &stubEmojiTierResolver{tiers: make(map[string]string)}
}

func (s *stubEmojiTierResolver) setTier(serverID, tier string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tiers[serverID] = tier
}

func (s *stubEmojiTierResolver) GetServerTier(_ context.Context, serverID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if t, ok := s.tiers[serverID]; ok {
		return t
	}
	return entitlements.TierGroundspeed
}

func (s *stubEmojiTierResolver) GetServerTiers(_ context.Context, serverIDs []string) map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(serverIDs))
	for _, id := range serverIDs {
		if t, ok := s.tiers[id]; ok {
			out[id] = t
		} else {
			out[id] = entitlements.TierGroundspeed
		}
	}
	return out
}

type stubEmojiMFAVerifier struct {
	accept map[stepup.Purpose]string
}

func (s *stubEmojiMFAVerifier) GetEnabledMethods(context.Context, string) ([]string, error) {
	return []string{"totp"}, nil
}

func (s *stubEmojiMFAVerifier) VerifyCodeTx(_ context.Context, _ *sql.Tx, _ string, purpose stepup.Purpose, code string) (bool, error) {
	return s.accept != nil && s.accept[purpose] == code && code != "", nil
}

type emojiStoreResolverStub struct {
	store media.ObjectStore
}

func (r emojiStoreResolverStub) ResolveStore(*string) (media.ObjectStore, error) {
	return r.store, nil
}

type emojiTestEnv struct {
	ts       *testhelpers.TestServer
	handler  *emojis.Handler
	router   *gin.Engine
	store    *emojiMockStore
	tiers    *stubEmojiTierResolver
	verifier *stubEmojiMFAVerifier
}

func newEmojiTestEnv(t *testing.T) *emojiTestEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	store := newEmojiMockStore()
	tiers := newStubEmojiTierResolver()
	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), log)
	verifier := &stubEmojiMFAVerifier{
		accept: map[stepup.Purpose]string{
			stepup.PurposeServerEmojiCreate: "111111",
			stepup.PurposeServerEmojiUpdate: "222222",
			stepup.PurposeServerEmojiDelete: "333333",
		},
	}

	h := emojis.NewHandler(ts.DB, store, log, ts.Hub, resolver, tiers)
	h.SetMFAVerifier(verifier)
	h.SetRedis(ts.Redis)
	h.SetInstanceType(config.InstanceTypeSaaS)

	r := gin.New()
	authMW := middleware.AuthRequired(ts.Config.JWTSecret, ts.Redis, ts.DB, nil)
	r.GET("/api/v1/users/me/emojis", authMW, h.ListMyEmojis)
	r.GET("/api/v1/servers/:id/emojis", authMW, h.ListEmojis)
	r.POST("/api/v1/servers/:id/emojis", authMW, h.CreateEmoji)
	r.PATCH("/api/v1/servers/:id/emojis/:emoji_id", authMW, h.UpdateEmoji)
	r.DELETE("/api/v1/servers/:id/emojis/:emoji_id", authMW, h.DeleteEmoji)

	return &emojiTestEnv{
		ts:       ts,
		handler:  h,
		router:   r,
		store:    store,
		tiers:    tiers,
		verifier: verifier,
	}
}

func (e *emojiTestEnv) doJSON(method, path, token string, body any) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, req)
	return w
}

func (e *emojiTestEnv) doUpload(t *testing.T, serverID, token, name, mfaCode, fileName string, fileData []byte) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	require.NoError(t, writer.WriteField("name", name))
	if mfaCode != "" {
		require.NoError(t, writer.WriteField("mfa_code", mfaCode))
	}
	part, err := writer.CreateFormFile("file", fileName)
	require.NoError(t, err)
	_, err = part.Write(fileData)
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/emojis", &buf)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, req)
	return w
}

func makeEmojiPNGBytes(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	var buf bytes.Buffer
	require.NoError(t, png.Encode(&buf, img))
	return buf.Bytes()
}

func makeEmojiAnimatedGIFBytes(t *testing.T) []byte {
	t.Helper()
	pal := color.Palette{color.RGBA{A: 255}, color.RGBA{R: 255, A: 255}, color.RGBA{B: 255, A: 255}}
	f1 := image.NewPaletted(image.Rect(0, 0, 16, 16), pal)
	f2 := image.NewPaletted(image.Rect(0, 0, 16, 16), pal)
	for i := range f1.Pix {
		f1.Pix[i] = 1
		f2.Pix[i] = 2
	}
	var buf bytes.Buffer
	require.NoError(t, gif.EncodeAll(&buf, &gif.GIF{
		Image:     []*image.Paletted{f1, f2},
		Delay:     []int{10, 10},
		Disposal:  []byte{gif.DisposalNone, gif.DisposalNone},
		LoopCount: 0,
		Config:    image.Config{Width: 16, Height: 16},
	}))
	return buf.Bytes()
}

func seedEmojiDirect(t *testing.T, db *sql.DB, serverID, uploaderID, name string, createdAt time.Time, backend *string) string {
	t.Helper()
	emojiID := uuid.NewString()
	key := models.EmojiStorageKey(serverID, emojiID)
	_, err := db.Exec(`
		INSERT INTO server_emojis (
			id, server_id, name, storage_key, storage_backend,
			mime_type, file_size, width, height, is_animated,
			uploader_id, created_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, 'image/png', 100, 64, 64, FALSE, $6, $7, $7)
	`, emojiID, serverID, name, key, backend, uploaderID, createdAt)
	require.NoError(t, err)
	return emojiID
}

type emojiWSObserver struct {
	frames chan string
}

func dialEmojiWS(t *testing.T, ts *testhelpers.TestServer, u testhelpers.TestUser, serverID string) *emojiWSObserver {
	t.Helper()
	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+u.AccessToken)
	conn, _, err := gorillaWS.DefaultDialer.Dial("ws"+wsServer.URL[len("http"):]+"/api/v1/ws", headers)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, conn.WriteJSON(map[string]any{
		"type": "subscribe_server",
		"data": map[string]any{"server_id": serverID},
	}))
	require.NoError(t, conn.WriteJSON(map[string]any{
		"type": "subscribe_server",
		"data": map[string]any{"server_id": "not-a-uuid"},
	}))
	for {
		var frame map[string]any
		require.NoError(t, conn.ReadJSON(&frame))
		if frame["type"] == "error" {
			break
		}
	}
	require.NoError(t, conn.SetReadDeadline(time.Time{}))

	obs := &emojiWSObserver{frames: make(chan string, 64)}
	go func() {
		for {
			_, raw, readErr := conn.ReadMessage()
			if readErr != nil {
				close(obs.frames)
				return
			}
			select {
			case obs.frames <- string(raw):
			default:
			}
		}
	}()
	return obs
}

func (o *emojiWSObserver) nextOfType(t *testing.T, wantType string) map[string]any {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case raw, ok := <-o.frames:
			require.True(t, ok, "ws closed before receiving %s", wantType)
			var frame map[string]any
			if err := json.Unmarshal([]byte(raw), &frame); err != nil {
				continue
			}
			if frame["type"] == wantType {
				return frame
			}
		case <-deadline:
			require.FailNow(t, "timed out waiting for WS event", wantType)
			return nil
		}
	}
}

func TestListEmojis_OrderingAndAvailabilityFlipOnDowngradeAndReupgrade(t *testing.T) {
	env := newEmojiTestEnv(t)
	owner := env.ts.CreateTestUser(t, "listemoji_own")
	member := env.ts.CreateTestUser(t, "listemoji_mem")
	outsider := env.ts.CreateTestUser(t, "listemoji_out")
	serverID := env.ts.CreateTestServer(t, owner.ID, "List Emoji Server")
	env.ts.AddMemberToServer(t, serverID, member.ID, "member")

	// Non-member gets 403.
	wOut := env.doJSON(http.MethodGet, testServersRoutePrefix+serverID+testEmojisRouteSuffix, outsider.AccessToken, nil)
	assert.Equal(t, http.StatusForbidden, wOut.Code)

	// Seed 103 emojis with deterministic ascending created_at and tie-broken IDs.
	env.tiers.setTier(serverID, entitlements.TierMach1)
	base := time.Now().UTC().Add(-200 * time.Minute)
	seededIDs := make([]string, 103)
	for i := 0; i < 103; i++ {
		seededIDs[i] = seedEmojiDirect(t, env.ts.DB, serverID, owner.ID, fmt.Sprintf("e_%03d", i), base.Add(time.Duration(i)*time.Minute), nil)
	}

	// Mach 1 (limit 250): all 103 available in created_at ASC order.
	w := env.doJSON(http.MethodGet, testServersRoutePrefix+serverID+testEmojisRouteSuffix, member.AccessToken, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var listResp struct {
		Emojis []models.ServerEmoji `json:"emojis"`
		Count  int                  `json:"count"`
		Limit  int                  `json:"limit"`
	}
	testhelpers.ParseJSON(t, w, &listResp)
	assert.Equal(t, 103, listResp.Count)
	assert.Equal(t, 250, listResp.Limit)
	require.Len(t, listResp.Emojis, 103)
	for i, e := range listResp.Emojis {
		assert.Equal(t, seededIDs[i], e.ID)
		assert.True(t, e.Available)
	}

	// Downgrade to Groundspeed (limit 100): first 100 available, last 3 locked.
	env.tiers.setTier(serverID, entitlements.TierGroundspeed)
	wDown := env.doJSON(http.MethodGet, testServersRoutePrefix+serverID+testEmojisRouteSuffix, member.AccessToken, nil)
	require.Equal(t, http.StatusOK, wDown.Code)
	testhelpers.ParseJSON(t, wDown, &listResp)
	assert.Equal(t, 103, listResp.Count)
	assert.Equal(t, 100, listResp.Limit)
	for i, e := range listResp.Emojis {
		if i < 100 {
			assert.True(t, e.Available, "index %d should remain available", i)
		} else {
			assert.False(t, e.Available, "index %d should be locked after downgrade", i)
		}
	}

	// Re-upgrade back to Mach 1: all 103 flip back to available.
	env.tiers.setTier(serverID, entitlements.TierMach1)
	wUp := env.doJSON(http.MethodGet, testServersRoutePrefix+serverID+testEmojisRouteSuffix, member.AccessToken, nil)
	require.Equal(t, http.StatusOK, wUp.Code)
	testhelpers.ParseJSON(t, wUp, &listResp)
	assert.Equal(t, 250, listResp.Limit)
	for i, e := range listResp.Emojis {
		assert.True(t, e.Available, "index %d should be unlocked on re-upgrade", i)
	}
}

func TestListMyEmojis_BatchedAcrossMultipleServers(t *testing.T) {
	env := newEmojiTestEnv(t)
	user := env.ts.CreateTestUser(t, "myemojis_u")
	other := env.ts.CreateTestUser(t, "myemojis_o")

	s1 := env.ts.CreateTestServer(t, user.ID, "Server 1")
	s2 := env.ts.CreateTestServer(t, other.ID, "Server 2")
	env.ts.AddMemberToServer(t, s2, user.ID, "member")
	s3 := env.ts.CreateTestServer(t, other.ID, "Unjoined Server")

	env.tiers.setTier(s1, entitlements.TierGroundspeed)
	env.tiers.setTier(s2, entitlements.TierMach2)

	t0 := time.Now().UTC().Add(-10 * time.Minute)
	e1 := seedEmojiDirect(t, env.ts.DB, s1, user.ID, "s1_a", t0, nil)
	e2 := seedEmojiDirect(t, env.ts.DB, s2, other.ID, "s2_a", t0.Add(time.Minute), nil)
	_ = seedEmojiDirect(t, env.ts.DB, s3, other.ID, "s3_secret", t0, nil)

	w := env.doJSON(http.MethodGet, testMyEmojisRoute, user.AccessToken, nil)
	require.Equal(t, http.StatusOK, w.Code)

	var resp struct {
		Servers []struct {
			ServerID string               `json:"server_id"`
			Limit    int                  `json:"limit"`
			Count    int                  `json:"count"`
			Emojis   []models.ServerEmoji `json:"emojis"`
		} `json:"servers"`
	}
	testhelpers.ParseJSON(t, w, &resp)
	require.Len(t, resp.Servers, 2)

	byID := map[string]struct {
		limit  int
		count  int
		emojis []models.ServerEmoji
	}{}
	for _, s := range resp.Servers {
		byID[s.ServerID] = struct {
			limit  int
			count  int
			emojis []models.ServerEmoji
		}{limit: s.Limit, count: s.Count, emojis: s.Emojis}
	}
	require.Contains(t, byID, s1)
	require.Contains(t, byID, s2)
	assert.NotContains(t, byID, s3)
	assert.Equal(t, 100, byID[s1].limit)
	assert.Equal(t, e1, byID[s1].emojis[0].ID)
	assert.Equal(t, 350, byID[s2].limit)
	assert.Equal(t, e2, byID[s2].emojis[0].ID)
}

func TestCreateEmoji_CapAnimatedGIFDuplicateNameAndStorageCleanup(t *testing.T) {
	env := newEmojiTestEnv(t)
	owner := env.ts.CreateTestUser(t, "createemoji_own")
	serverID := env.ts.CreateTestServer(t, owner.ID, "Create Emoji Server")
	wsObs := dialEmojiWS(t, env.ts, owner, serverID)

	// Animated GIF is allowed on Groundspeed.
	wAnim := env.doUpload(t, serverID, owner.AccessToken, "  Party_GIF  ", "", "party.gif", makeEmojiAnimatedGIFBytes(t))
	require.Equal(t, http.StatusCreated, wAnim.Code, wAnim.Body.String())
	var createResp struct {
		Emoji models.ServerEmoji `json:"emoji"`
	}
	testhelpers.ParseJSON(t, wAnim, &createResp)
	assert.Equal(t, "party_gif", createResp.Emoji.Name)
	assert.True(t, createResp.Emoji.IsAnimated)
	assert.Equal(t, "image/gif", createResp.Emoji.MimeType)
	assert.True(t, createResp.Emoji.Available)
	assert.True(t, env.store.hasObject(models.EmojiStorageKey(serverID, createResp.Emoji.ID)))

	// WS server_emoji_created broadcast observed.
	wsFrame := wsObs.nextOfType(t, "server_emoji_created")
	wsData := testhelpers.JSONField[map[string]any](t, wsFrame, "data")
	assert.Equal(t, serverID, wsData["server_id"])

	// Duplicate name (case-insensitive after normalization) -> 409 emoji_name_taken.
	wDup := env.doUpload(t, serverID, owner.AccessToken, "PARTY_GIF", "", "dup.png", makeEmojiPNGBytes(t, 32, 32))
	require.Equal(t, http.StatusConflict, wDup.Code)
	assert.Contains(t, wDup.Body.String(), testEmojiNameTakenCode)

	// Seed 99 more emojis to reach Groundspeed cap of 100.
	base := time.Now().UTC().Add(-150 * time.Minute)
	for i := 0; i < 99; i++ {
		seedEmojiDirect(t, env.ts.DB, serverID, owner.ID, fmt.Sprintf("fill_%02d", i), base.Add(time.Duration(i)*time.Minute), nil)
	}

	// 101st upload on Groundspeed -> 403 cosmetic_cap_reached.
	wCap := env.doUpload(t, serverID, owner.AccessToken, "over_cap", "", "over.png", makeEmojiPNGBytes(t, 32, 32))
	require.Equal(t, http.StatusForbidden, wCap.Code)
	var capBody map[string]any
	testhelpers.ParseJSON(t, wCap, &capBody)
	assert.Equal(t, "cosmetic_cap_reached", capBody["code"])
	assert.Equal(t, "emoji", capBody["kind"])
	assert.Equal(t, float64(100), capBody["limit"])

	// Self-hosted instance is uncapped (allows 101st upload).
	env.handler.SetInstanceType(config.InstanceTypeSelfHosted)
	wSH := env.doUpload(t, serverID, owner.AccessToken, "selfhost_101", "", "sh.png", makeEmojiPNGBytes(t, 32, 32))
	require.Equal(t, http.StatusCreated, wSH.Code, wSH.Body.String())

	// PutObject failure returns 500 without inserting DB row.
	env.store.putErr = errors.New("put failed")
	wPutErr := env.doUpload(t, serverID, owner.AccessToken, "put_fail", "", "fail.png", makeEmojiPNGBytes(t, 32, 32))
	require.Equal(t, http.StatusInternalServerError, wPutErr.Code)
	env.store.putErr = nil
	var failCount int
	require.NoError(t, env.ts.DB.QueryRow(`SELECT COUNT(*) FROM server_emojis WHERE server_id = $1 AND name = 'put_fail'`, serverID).Scan(&failCount))
	assert.Zero(t, failCount)
}

func TestCreateEmoji_MFAEnforcementGraceAndI7(t *testing.T) {
	env := newEmojiTestEnv(t)
	owner := env.ts.CreateTestUser(t, "emojimfa_own")
	member := env.ts.CreateTestUser(t, "emojimfa_mem")
	serverID := env.ts.CreateTestServer(t, owner.ID, "MFA Emoji Server")
	env.ts.AddMemberToServer(t, serverID, member.ID, "member")

	// Enable MFA dangerous-action enforcement and enroll owner's TOTP factor.
	_, err := testdb.AdminDB(t).Exec(`UPDATE servers SET enforce_mfa_dangerous_actions = TRUE WHERE id = $1`, serverID)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`UPDATE users SET mfa_enabled = TRUE, mfa_methods = ARRAY['totp'] WHERE id = $1`, owner.ID)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`
		INSERT INTO user_mfa_totp (user_id, totp_secret_enc, totp_secret_nonce, key_version, enabled, confirmed, backup_codes_hash, backup_codes_used)
		VALUES ($1, '\x00', '\x00', 1, TRUE, TRUE, ARRAY['stub']::text[], ARRAY[false]::boolean[])
	`, owner.ID)
	require.NoError(t, err)

	// Invariant I7: non-manager gets 403 insufficient permissions without leaking enforcement.
	wMember := env.doUpload(t, serverID, member.AccessToken, "non_mgr", "", "a.png", makeEmojiPNGBytes(t, 16, 16))
	require.Equal(t, http.StatusForbidden, wMember.Code)
	assert.Contains(t, wMember.Body.String(), "Insufficient permissions")
	assert.NotContains(t, wMember.Body.String(), "mfa_required")

	// Owner without mfa_code -> 403 mfa_required.
	wNoCode := env.doUpload(t, serverID, owner.AccessToken, "mfa_one", "", "a.png", makeEmojiPNGBytes(t, 16, 16))
	require.Equal(t, http.StatusForbidden, wNoCode.Code)
	assert.Contains(t, wNoCode.Body.String(), "mfa_required")

	// Owner with wrong mfa_code -> 403.
	wBadCode := env.doUpload(t, serverID, owner.AccessToken, "mfa_one", "000000", "a.png", makeEmojiPNGBytes(t, 16, 16))
	require.Equal(t, http.StatusForbidden, wBadCode.Code)

	// Owner with valid mfa_code -> 201 and earns grace.
	wGoodCode := env.doUpload(t, serverID, owner.AccessToken, "mfa_one", "111111", "a.png", makeEmojiPNGBytes(t, 16, 16))
	require.Equal(t, http.StatusCreated, wGoodCode.Code, wGoodCode.Body.String())

	// Subsequent upload within grace window succeeds without mfa_code.
	wGrace := env.doUpload(t, serverID, owner.AccessToken, "mfa_two", "", "b.png", makeEmojiPNGBytes(t, 16, 16))
	require.Equal(t, http.StatusCreated, wGrace.Code, wGrace.Body.String())
}

func TestCreateEmoji_ConcurrentCapAndNameSerialization(t *testing.T) {
	env := newEmojiTestEnv(t)
	owner := env.ts.CreateTestUser(t, "concemoji_own")
	mgr := env.ts.CreateTestUser(t, "concemoji_mgr")
	serverID := env.ts.CreateTestServer(t, owner.ID, "Concurrent Emoji Server")
	env.ts.AddMemberToServer(t, serverID, mgr.ID, "member")
	mgrRole := env.ts.CreateTestRole(t, serverID, "emoji_mgr", 5, int64(rbac.PermManageServer))
	env.ts.AssignRoleToUser(t, serverID, mgr.ID, mgrRole)

	// Pre-fill 99 emojis so only 1 slot remains under Groundspeed cap (100).
	base := time.Now().UTC().Add(-150 * time.Minute)
	for i := 0; i < 99; i++ {
		seedEmojiDirect(t, env.ts.DB, serverID, owner.ID, fmt.Sprintf("pre_%02d", i), base.Add(time.Duration(i)*time.Minute), nil)
	}

	pngBytes := makeEmojiPNGBytes(t, 24, 24)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	start := make(chan struct{})
	for i, actor := range []testhelpers.TestUser{owner, mgr} {
		wg.Add(1)
		go func(idx int, u testhelpers.TestUser) {
			defer wg.Done()
			<-start
			w := env.doUpload(t, serverID, u.AccessToken, fmt.Sprintf("race_%d", idx), "", "race.png", pngBytes)
			codes[idx] = w.Code
		}(i, actor)
	}
	close(start)
	wg.Wait()

	assert.ElementsMatch(t, []int{http.StatusCreated, http.StatusForbidden}, codes)
	var total int
	require.NoError(t, env.ts.DB.QueryRow(`SELECT COUNT(*) FROM server_emojis WHERE server_id = $1`, serverID).Scan(&total))
	assert.Equal(t, 100, total, "concurrent uploads must never exceed the cap")

	// Also race duplicate names with capacity available.
	env.tiers.setTier(serverID, entitlements.TierMach1)
	_, err := env.ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, tier, status, source, current_period_end)
		VALUES ($1, 'mach1', 'active', 'code', NOW() + INTERVAL '30 days')
	`, serverID)
	require.NoError(t, err)
	dupCodes := make([]int, 2)
	startDup := make(chan struct{})
	for i, actor := range []testhelpers.TestUser{owner, mgr} {
		wg.Add(1)
		go func(idx int, u testhelpers.TestUser) {
			defer wg.Done()
			<-startDup
			w := env.doUpload(t, serverID, u.AccessToken, "same_name", "", "same.png", pngBytes)
			dupCodes[idx] = w.Code
		}(i, actor)
	}
	close(startDup)
	wg.Wait()
	assert.ElementsMatch(t, []int{http.StatusCreated, http.StatusConflict}, dupCodes)
}

func TestUpdateAndDeleteEmoji_LockedPromotionAuditAndWS(t *testing.T) {
	env := newEmojiTestEnv(t)
	owner := env.ts.CreateTestUser(t, "upddel_own")
	serverID := env.ts.CreateTestServer(t, owner.ID, "Update Delete Emoji Server")
	wsObs := dialEmojiWS(t, env.ts, owner, serverID)

	// Seed 101 emojis on Groundspeed so index 99 is active and index 100 is locked.
	base := time.Now().UTC().Add(-150 * time.Minute)
	var activeID, lockedID string
	for i := 0; i < 101; i++ {
		id := seedEmojiDirect(t, env.ts.DB, serverID, owner.ID, fmt.Sprintf("em_%03d", i), base.Add(time.Duration(i)*time.Minute), nil)
		require.NoError(t, env.store.PutObject(context.Background(), models.EmojiStorageKey(serverID, id), bytes.NewReader([]byte("img")), 3, "image/png"))
		if i == 0 {
			activeID = id
		}
		if i == 100 {
			lockedID = id
		}
	}

	// UpdateEmoji on locked emoji succeeds without changing availability or rank.
	wUpd := env.doJSON(http.MethodPatch, "/api/v1/servers/"+serverID+"/emojis/"+lockedID, owner.AccessToken, map[string]any{
		"name": "renamed_locked",
	})
	require.Equal(t, http.StatusOK, wUpd.Code, wUpd.Body.String())
	var updResp struct {
		Emoji models.ServerEmoji `json:"emoji"`
	}
	testhelpers.ParseJSON(t, wUpd, &updResp)
	assert.Equal(t, lockedID, updResp.Emoji.ID)
	assert.Equal(t, "renamed_locked", updResp.Emoji.Name)
	assert.False(t, updResp.Emoji.Available, "updating a locked emoji must keep it locked")

	// WS server_emoji_updated emitted.
	updWS := wsObs.nextOfType(t, "server_emoji_updated")
	updData := testhelpers.JSONField[map[string]any](t, updWS, "data")
	assert.Equal(t, serverID, updData["server_id"])

	// Audit log row written for emoji_updated.
	var updAuditCount int
	require.NoError(t, env.ts.DB.QueryRow(`
		SELECT COUNT(*) FROM audit_log
		WHERE server_id = $1 AND action = 'emoji_updated' AND target_type = 'emoji' AND target_id = $2
	`, serverID, lockedID).Scan(&updAuditCount))
	assert.Equal(t, 1, updAuditCount)

	// Rename collision returns 409 emoji_name_taken.
	wCol := env.doJSON(http.MethodPatch, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+lockedID, owner.AccessToken, map[string]any{
		"name": "em_000",
	})
	require.Equal(t, http.StatusConflict, wCol.Code)
	assert.Contains(t, wCol.Body.String(), testEmojiNameTakenCode)

	// Update nonexistent emoji -> 404.
	wNF := env.doJSON(http.MethodPatch, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+uuid.NewString(), owner.AccessToken, map[string]any{
		"name": "no_such",
	})
	require.Equal(t, http.StatusNotFound, wNF.Code)

	// Delete the active emoji (index 0); this promotes the 101st (lockedID) into the top 100.
	wDel := env.doJSON(http.MethodDelete, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+activeID, owner.AccessToken, nil)
	require.Equal(t, http.StatusOK, wDel.Code, wDel.Body.String())
	assert.False(t, env.store.hasObject(models.EmojiStorageKey(serverID, activeID)), "post-commit blob must be deleted")
	assert.Contains(t, env.store.deletedKeys(), models.EmojiStorageKey(serverID, activeID))

	// WS server_emoji_deleted emitted.
	delWS := wsObs.nextOfType(t, "server_emoji_deleted")
	delData := testhelpers.JSONField[map[string]any](t, delWS, "data")
	assert.Equal(t, serverID, delData["server_id"])
	assert.Equal(t, activeID, delData["emoji_id"])

	// Audit log row written for emoji_deleted.
	var delAuditCount int
	require.NoError(t, env.ts.DB.QueryRow(`
		SELECT COUNT(*) FROM audit_log
		WHERE server_id = $1 AND action = 'emoji_deleted' AND target_type = 'emoji' AND target_id = $2
	`, serverID, activeID).Scan(&delAuditCount))
	assert.Equal(t, 1, delAuditCount)

	// Listing now shows 100 emojis and the previously locked emoji is now available: true.
	wList := env.doJSON(http.MethodGet, "/api/v1/servers/"+serverID+"/emojis", owner.AccessToken, nil)
	require.Equal(t, http.StatusOK, wList.Code)
	var listResp struct {
		Emojis []models.ServerEmoji `json:"emojis"`
	}
	testhelpers.ParseJSON(t, wList, &listResp)
	require.Len(t, listResp.Emojis, 100)
	promoted := listResp.Emojis[99]
	assert.Equal(t, lockedID, promoted.ID)
	assert.True(t, promoted.Available, "deleting an active emoji must promote the oldest locked emoji")

	// Also verify deleting a locked emoji on a custom backend uses StoreResolver.
	r2Store := newEmojiMockStore()
	env.handler.SetStoreResolver(emojiStoreResolverStub{store: r2Store})
	r2Backend := "r2-emojis"
	r2EmojiID := seedEmojiDirect(t, env.ts.DB, serverID, owner.ID, "r2_locked", time.Now().UTC(), &r2Backend)
	r2Key := models.EmojiStorageKey(serverID, r2EmojiID)
	require.NoError(t, r2Store.PutObject(context.Background(), r2Key, bytes.NewReader([]byte("r2")), 2, "image/png"))

	wBeforeDel := env.doJSON(http.MethodGet, "/api/v1/servers/"+serverID+"/emojis", owner.AccessToken, nil)
	require.Equal(t, http.StatusOK, wBeforeDel.Code)
	testhelpers.ParseJSON(t, wBeforeDel, &listResp)
	require.Len(t, listResp.Emojis, 101)
	assert.Equal(t, r2EmojiID, listResp.Emojis[100].ID)
	assert.False(t, listResp.Emojis[100].Available, "101st emoji must be locked before delete")

	wDelLocked := env.doJSON(http.MethodDelete, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+r2EmojiID, owner.AccessToken, nil)
	require.Equal(t, http.StatusOK, wDelLocked.Code)
	assert.False(t, r2Store.hasObject(r2Key))
}

func TestEmojiCRUD_CoveragePathsPermissionsSelfHostedAndMFA(t *testing.T) {
	env := newEmojiTestEnv(t)
	owner := env.ts.CreateTestUser(t, "cov_own")
	member := env.ts.CreateTestUser(t, "cov_mem")
	loner := env.ts.CreateTestUser(t, "cov_loner")
	serverID := env.ts.CreateTestServer(t, owner.ID, "Coverage Emoji Server")
	env.ts.AddMemberToServer(t, serverID, member.ID, "member")

	// ListMyEmojis with 0 servers returns empty servers slice.
	wEmpty := env.doJSON(http.MethodGet, testMyEmojisRoute, loner.AccessToken, nil)
	require.Equal(t, http.StatusOK, wEmpty.Code)
	assert.Contains(t, wEmpty.Body.String(), `"servers":[]`)

	// ListEmojis on self-hosted tier returns limit -1 and available: true.
	emojiID := seedEmojiDirect(t, env.ts.DB, serverID, owner.ID, "cov_one", time.Now().UTC(), nil)
	env.tiers.setTier(serverID, entitlements.TierSelfHost)
	wSHList := env.doJSON(http.MethodGet, testServersRoutePrefix+serverID+testEmojisRouteSuffix, member.AccessToken, nil)
	require.Equal(t, http.StatusOK, wSHList.Code)
	var shList struct {
		Limit  int                  `json:"limit"`
		Emojis []models.ServerEmoji `json:"emojis"`
	}
	testhelpers.ParseJSON(t, wSHList, &shList)
	assert.Equal(t, -1, shList.Limit)
	require.Len(t, shList.Emojis, 1)
	assert.True(t, shList.Emojis[0].Available)

	// Non-manager cannot CreateEmoji, UpdateEmoji, or DeleteEmoji.
	wMemCreate := env.doUpload(t, serverID, member.AccessToken, "mem_try", "", testEmojiSampleFileName, makeEmojiPNGBytes(t, 16, 16))
	assert.Equal(t, http.StatusForbidden, wMemCreate.Code)
	wMemUpd := env.doJSON(http.MethodPatch, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+emojiID, member.AccessToken, map[string]any{"name": "mem_upd"})
	assert.Equal(t, http.StatusForbidden, wMemUpd.Code)
	wMemDel := env.doJSON(http.MethodDelete, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+emojiID, member.AccessToken, nil)
	assert.Equal(t, http.StatusForbidden, wMemDel.Code)

	// UpdateEmoji no-op same-name rename + self-hosted availability branch.
	env.handler.SetInstanceType(config.InstanceTypeSelfHosted)
	wSameName := env.doJSON(http.MethodPatch, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+emojiID, owner.AccessToken, map[string]any{"name": "cov_one"})
	require.Equal(t, http.StatusOK, wSameName.Code, wSameName.Body.String())
	env.handler.SetInstanceType(config.InstanceTypeSaaS)

	// DeleteEmoji nonexistent returns 404.
	wDelNF := env.doJSON(http.MethodDelete, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+uuid.NewString(), owner.AccessToken, nil)
	assert.Equal(t, http.StatusNotFound, wDelNF.Code)

	// MFA-enforced UpdateEmoji and DeleteEmoji with grace reuse.
	_, err := testdb.AdminDB(t).Exec(`UPDATE servers SET enforce_mfa_dangerous_actions = TRUE WHERE id = $1`, serverID)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`UPDATE users SET mfa_enabled = TRUE, mfa_methods = ARRAY['totp'] WHERE id = $1`, owner.ID)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`
		INSERT INTO user_mfa_totp (user_id, totp_secret_enc, totp_secret_nonce, key_version, enabled, confirmed, backup_codes_hash, backup_codes_used)
		VALUES ($1, '\x00', '\x00', 1, TRUE, TRUE, ARRAY['stub']::text[], ARRAY[false]::boolean[])
	`, owner.ID)
	require.NoError(t, err)

	wUpdNoMFA := env.doJSON(http.MethodPatch, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+emojiID, owner.AccessToken, map[string]any{"name": "cov_two"})
	assert.Equal(t, http.StatusForbidden, wUpdNoMFA.Code)
	assert.Contains(t, wUpdNoMFA.Body.String(), "mfa_required")

	wUpdMFA := env.doJSON(http.MethodPatch, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+emojiID, owner.AccessToken, map[string]any{
		"name":     "cov_two",
		"mfa_code": "222222",
	})
	require.Equal(t, http.StatusOK, wUpdMFA.Code, wUpdMFA.Body.String())

	// DeleteEmoji succeeds within grace window without mfa_code.
	wDelGrace := env.doJSON(http.MethodDelete, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+emojiID, owner.AccessToken, nil)
	require.Equal(t, http.StatusOK, wDelGrace.Code, wDelGrace.Body.String())

	// Seed another emoji and test DeleteEmoji after clearing Redis grace.
	require.NoError(t, redistest.Reset(t.Context(), env.ts.Redis))
	emojiID2 := seedEmojiDirect(t, env.ts.DB, serverID, owner.ID, "cov_three", time.Now().UTC(), nil)
	wDelNoMFA := env.doJSON(http.MethodDelete, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+emojiID2, owner.AccessToken, nil)
	assert.Equal(t, http.StatusForbidden, wDelNoMFA.Code)
	wDelMFA := env.doJSON(http.MethodDelete, testServersRoutePrefix+serverID+testEmojisRouteSuffix+"/"+emojiID2, owner.AccessToken, map[string]any{"mfa_code": "333333"})
	require.Equal(t, http.StatusOK, wDelMFA.Code, wDelMFA.Body.String())
}
