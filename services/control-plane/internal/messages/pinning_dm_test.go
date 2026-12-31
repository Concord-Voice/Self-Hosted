package messages_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/messages"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const bodyFmtPlaceholder = "body=%s"

// insertDMMessageDirect writes a DM message row directly and returns its id.
// Tests avoid the DM send API because this package does not own those routes.
func insertDMMessageDirect(t *testing.T, ts *testhelpers.TestServer, convID, userID, content string) string {
	t.Helper()
	msgID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO dm_messages (id, conversation_id, user_id, content, type, key_version)
		 VALUES ($1, $2, $3, $4, 'user', 1)`,
		msgID, convID, userID, content,
	)
	require.NoError(t, err, "failed to insert DM message")
	return msgID
}

// --- Pin DM Message Tests ---

func TestPinMessage_DM_HappyPath(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmpin_a")
	u2 := ts.CreateTestUser(t, "dmpin_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "please pin me")

	w := ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(u1.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, bodyFmtPlaceholder, w.Body.String())

	var resp map[string]interface{}
	testhelpers.ParseJSON(t, w, &resp)
	assert.Equal(t, msgID, resp["message_id"])
	assert.NotNil(t, resp["pinned_at"])
	assert.NotNil(t, resp["pinned_by"])
	assert.Equal(t, convID, resp["conversation_id"])

	// Verify row state in the database.
	var pinnedAt *time.Time
	var pinnedBy *string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT pinned_at, pinned_by FROM dm_messages WHERE id = $1`, msgID,
	).Scan(&pinnedAt, &pinnedBy))
	assert.NotNil(t, pinnedAt)
	require.NotNil(t, pinnedBy)
	assert.Equal(t, u1.ID, *pinnedBy)
}

func TestPinMessage_DM_NonParticipant_404(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmpin_np_a")
	u2 := ts.CreateTestUser(t, "dmpin_np_b")
	outsider := ts.CreateTestUser(t, "dmpin_np_c")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "private")

	w := ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(outsider.AccessToken))
	// lookupMessageContext returns 404 for non-participants to avoid leaking
	// that the message/conversation exists (privacy-preserving, same as reactions.go).
	assert.Equal(t, http.StatusNotFound, w.Code, bodyFmtPlaceholder, w.Body.String())

	// Ensure the row is still unpinned.
	var pinnedAt *time.Time
	require.NoError(t, ts.DB.QueryRow(
		`SELECT pinned_at FROM dm_messages WHERE id = $1`, msgID,
	).Scan(&pinnedAt))
	assert.Nil(t, pinnedAt)
}

// The lookup is deliberately outside the mutation transaction. Hold the
// users-before-parent fence so the request passes that lookup, remove the
// participant while it waits, then release the fence. The guarded mutation
// must observe the removal and leave both the message and pin state intact.
func TestPinMessage_DMRemovedParticipantRejectedAtMutationFence(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "dmpin_fence_user")
	peer := ts.CreateTestUser(t, "dmpin_fence_peer")
	convID := ts.CreateDMConversation(t, user.ID, peer.ID)
	msgID := insertDMMessageDirect(t, ts, convID, user.ID, "fenced membership")

	barrier, err := ts.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() {
		if rollbackErr := barrier.Rollback(); rollbackErr != nil && rollbackErr != sql.ErrTxDone {
			t.Errorf("rollback users fence: %v", rollbackErr)
		}
	}()
	var barrierXID int64
	require.NoError(t, barrier.QueryRow(`SELECT txid_current()`).Scan(&barrierXID))
	var lockedID string
	require.NoError(t, barrier.QueryRow(
		`SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE`, user.ID).Scan(&lockedID))

	result := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		result <- ts.DoRequest(http.MethodPost, pinAPIMsg+msgID+pinPath, nil,
			testhelpers.AuthHeaders(user.AccessToken))
	}()
	dbtest.WaitForRowLockWaiter(t, ts.DB, barrierXID)
	_, err = ts.DB.Exec(`DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, convID, user.ID)
	require.NoError(t, err)
	require.NoError(t, barrier.Commit())

	select {
	case response := <-result:
		require.Equal(t, http.StatusNotFound, response.Code, response.Body.String())
	case <-time.After(time.Second):
		t.Fatal("fenced DM pin did not resume after participant removal")
	}

	var exists bool
	require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS (SELECT 1 FROM dm_messages WHERE id = $1)`, msgID).Scan(&exists))
	assert.True(t, exists, "membership loss must not delete the DM message")
	var pinnedAt *time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT pinned_at FROM dm_messages WHERE id = $1`, msgID).Scan(&pinnedAt))
	assert.Nil(t, pinnedAt, "membership loss at the mutation fence must not pin the message")
}

// A blocked pair may still be present while durable reconciliation removes the
// shared topology. Interactive mutations must fail closed during that window.
func TestPinMessage_DMBlockedTopologyDeniedWithoutMutation(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmpin_block_a")
	u2 := ts.CreateTestUser(t, "dmpin_block_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "blocked")
	ts.CreateFriendship(t, u1.ID, u2.ID, "blocked")

	w := ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil, testhelpers.AuthHeaders(u1.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code, bodyFmtPlaceholder, w.Body.String())
	var response map[string]string
	testhelpers.ParseJSON(t, w, &response)
	assert.Equal(t, "dm_unavailable", response["error"])
	var pinnedAt *time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT pinned_at FROM dm_messages WHERE id = $1`, msgID).Scan(&pinnedAt))
	assert.Nil(t, pinnedAt)
}

func TestUnpinMessage_DMBlockedTopologyDeniedWithoutMutation(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmunpin_block_a")
	u2 := ts.CreateTestUser(t, "dmunpin_block_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "blocked unpin")
	_, err := ts.DB.Exec(`UPDATE dm_messages SET pinned_at = NOW(), pinned_by = $2 WHERE id = $1`, msgID, u1.ID)
	require.NoError(t, err)
	ts.CreateFriendship(t, u1.ID, u2.ID, "blocked")

	w := ts.DoRequest("DELETE", pinAPIMsg+msgID+pinPath, nil, testhelpers.AuthHeaders(u1.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code, bodyFmtPlaceholder, w.Body.String())
	var response map[string]string
	testhelpers.ParseJSON(t, w, &response)
	assert.Equal(t, "dm_unavailable", response["error"])
	var pinnedAt *time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT pinned_at FROM dm_messages WHERE id = $1`, msgID).Scan(&pinnedAt))
	assert.NotNil(t, pinnedAt)
}

func TestPinMessage_DM_AlreadyPinned_Idempotent(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmpin_idem_a")
	u2 := ts.CreateTestUser(t, "dmpin_idem_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "twice")

	// First pin
	w1 := ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(u1.AccessToken))
	require.Equal(t, http.StatusOK, w1.Code)

	// Pin again — idempotent
	w2 := ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(u1.AccessToken))
	assert.Equal(t, http.StatusOK, w2.Code)
	var resp map[string]interface{}
	testhelpers.ParseJSON(t, w2, &resp)
	assert.Equal(t, true, resp["already_pinned"])
}

func TestUnpinMessage_DM_HappyPath(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmunpin_a")
	u2 := ts.CreateTestUser(t, "dmunpin_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "pin then unpin")

	// Pin
	wp := ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(u1.AccessToken))
	require.Equal(t, http.StatusOK, wp.Code)

	// Unpin
	wu := ts.DoRequest("DELETE", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(u2.AccessToken))
	assert.Equal(t, http.StatusOK, wu.Code, bodyFmtPlaceholder, wu.Body.String())

	var resp map[string]interface{}
	testhelpers.ParseJSON(t, wu, &resp)
	assert.Equal(t, msgID, resp["message_id"])
	assert.Nil(t, resp["already_unpinned"])

	// Row should be fully unpinned.
	var pinnedAt *time.Time
	var pinnedBy *string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT pinned_at, pinned_by FROM dm_messages WHERE id = $1`, msgID,
	).Scan(&pinnedAt, &pinnedBy))
	assert.Nil(t, pinnedAt)
	assert.Nil(t, pinnedBy)
}

func TestUnpinMessage_DM_AlreadyUnpinned(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmunpin_idem_a")
	u2 := ts.CreateTestUser(t, "dmunpin_idem_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "never pinned")

	w := ts.DoRequest("DELETE", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(u1.AccessToken))
	assert.Equal(t, http.StatusOK, w.Code)

	var resp map[string]interface{}
	testhelpers.ParseJSON(t, w, &resp)
	assert.Equal(t, true, resp["already_unpinned"])
}

func TestUnpinMessage_DM_NonParticipant_404(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmunpin_np_a")
	u2 := ts.CreateTestUser(t, "dmunpin_np_b")
	outsider := ts.CreateTestUser(t, "dmunpin_np_c")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "x")

	// Pin as participant.
	require.Equal(t, http.StatusOK,
		ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil,
			testhelpers.AuthHeaders(u1.AccessToken)).Code)

	// Outsider attempts to unpin — lookupMessageContext returns 404 (not 403)
	// to avoid leaking message/conversation existence.
	w := ts.DoRequest("DELETE", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(outsider.AccessToken))
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestGetChannelPins_DM_ReturnsPins(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmgetpins_a")
	u2 := ts.CreateTestUser(t, "dmgetpins_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)

	// Create three messages, pin two of them.
	msg1 := insertDMMessageDirect(t, ts, convID, u1.ID, "pinned one")
	_ = insertDMMessageDirect(t, ts, convID, u2.ID, "not pinned")
	msg3 := insertDMMessageDirect(t, ts, convID, u1.ID, "pinned three")

	require.Equal(t, http.StatusOK,
		ts.DoRequest("POST", pinAPIMsg+msg1+pinPath, nil,
			testhelpers.AuthHeaders(u1.AccessToken)).Code)
	require.Equal(t, http.StatusOK,
		ts.DoRequest("POST", pinAPIMsg+msg3+pinPath, nil,
			testhelpers.AuthHeaders(u2.AccessToken)).Code)

	w := ts.DoRequest("GET", pinAPICh+convID+pinsPath, nil,
		testhelpers.AuthHeaders(u1.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, bodyFmtPlaceholder, w.Body.String())

	var resp struct {
		PinnedMessages []map[string]interface{} `json:"pinned_messages"`
		Count          int                      `json:"count"`
		ConversationID string                   `json:"conversation_id"`
	}
	testhelpers.ParseJSON(t, w, &resp)
	assert.Equal(t, 2, resp.Count)
	assert.Len(t, resp.PinnedMessages, 2)
	assert.Equal(t, convID, resp.ConversationID)

	// Verify every returned message has pinned_at populated and belongs to this conversation.
	for _, m := range resp.PinnedMessages {
		assert.NotNil(t, m["pinned_at"])
		assert.Equal(t, convID, m["conversation_id"])
	}
}

// A pinned DM row must carry its key epoch: after a group member leaves, the
// current key is epoch 2 and a pre-leave pin opens only with the epoch-1 key
// (#2822).
func TestGetChannelPins_DM_CarriesKeyVersion(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmpinkv_a")
	u2 := ts.CreateTestUser(t, "dmpinkv_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)

	want := map[string]float64{}
	for label, kv := range map[string]int{"epoch two": 2, "epoch one": 1} {
		id := uuid.NewString()
		_, err := ts.DB.Exec(
			`INSERT INTO dm_messages (id, conversation_id, user_id, content, type, key_version)
			 VALUES ($1, $2, $3, $4, 'user', $5)`,
			id, convID, u1.ID, label, kv,
		)
		require.NoError(t, err)
		_, err = ts.DB.Exec(
			`UPDATE dm_messages SET pinned_at = NOW(), pinned_by = $2 WHERE id = $1`,
			id, u1.ID,
		)
		require.NoError(t, err)
		want[id] = float64(kv)
	}

	w := ts.DoRequest("GET", pinAPICh+convID+pinsPath, nil,
		testhelpers.AuthHeaders(u1.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, bodyFmtPlaceholder, w.Body.String())
	var resp struct {
		PinnedMessages []map[string]interface{} `json:"pinned_messages"`
	}
	testhelpers.ParseJSON(t, w, &resp)
	require.Len(t, resp.PinnedMessages, len(want))
	for _, m := range resp.PinnedMessages {
		id, ok := m["id"].(string)
		require.True(t, ok)
		assert.Equal(t, want[id], m["key_version"], "pin %s", id)
	}
}

// A pinned DM message must carry its attachments, as a pinned channel message
// does. The DM branch used to return the message rows alone, so the desktop
// pin panel showed a pinned picture, attached GIF or video as nothing at all
// (Concord-Voice/Desktop#14).
func TestGetChannelPins_DM_CarriesAttachments(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmpinatt_a")
	u2 := ts.CreateTestUser(t, "dmpinatt_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)

	withFiles := insertDMMessageDirect(t, ts, convID, u1.ID, "two files")
	oneFile := insertDMMessageDirect(t, ts, convID, u2.ID, "one file")
	bare := insertDMMessageDirect(t, ts, convID, u2.ID, "no files")
	deletedOnly := insertDMMessageDirect(t, ts, convID, u1.ID, "its file was deleted")

	// Inserted out of position order, so the response order proves the sort.
	video := insertDMAttachmentDirect(t, ts, withFiles, convID, u1.ID, "video", "video/mp4", 2048, 1, false)
	photo := insertDMAttachmentDirect(t, ts, withFiles, convID, u1.ID, "photo", "image/png", 1024, 0, false)
	// A soft-deleted file is gone for every reader, the pin list included.
	_ = insertDMAttachmentDirect(t, ts, withFiles, convID, u1.ID, "file", "text/plain", 12, 2, true)
	// A second pin with a file of its own: each pin carries its files and no other's.
	audio := insertDMAttachmentDirect(t, ts, oneFile, convID, u2.ID, "audio", "audio/ogg", 512, 0, false)
	// A pin whose only file is soft-deleted reads as a pin with no files.
	_ = insertDMAttachmentDirect(t, ts, deletedOnly, convID, u1.ID, "photo", "image/png", 99, 0, true)

	for _, id := range []string{withFiles, oneFile, bare, deletedOnly} {
		require.Equal(t, http.StatusOK,
			ts.DoRequest("POST", pinAPIMsg+id+pinPath, nil,
				testhelpers.AuthHeaders(u1.AccessToken)).Code)
	}

	// The other participant reads the same attachments as the uploader.
	w := ts.DoRequest("GET", pinAPICh+convID+pinsPath, nil,
		testhelpers.AuthHeaders(u2.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, bodyFmtPlaceholder, w.Body.String())

	type attachment struct {
		ID       string `json:"id"`
		FileType string `json:"file_type"`
		MimeType string `json:"mime_type"`
		FileSize int64  `json:"file_size"`
		// The scope and key epoch a client needs to open the file.
		UploaderID     string `json:"uploader_id"`
		KeyVersion     int    `json:"key_version"`
		ConversationID string `json:"conversation_id"`
	}
	var resp struct {
		PinnedMessages []struct {
			ID string `json:"id"`
			// A pointer, so a missing field (nil) differs from an empty list.
			Attachments *[]attachment `json:"attachments"`
		} `json:"pinned_messages"`
		Count int `json:"count"`
	}
	testhelpers.ParseJSON(t, w, &resp)
	require.Equal(t, 4, resp.Count)
	require.Len(t, resp.PinnedMessages, 4)

	got := map[string]*[]attachment{}
	for _, m := range resp.PinnedMessages {
		got[m.ID] = m.Attachments
	}
	require.NotNil(t, got[withFiles])
	assert.Equal(t, []attachment{
		{ID: photo, FileType: "photo", MimeType: "image/png", FileSize: 1024, UploaderID: u1.ID, KeyVersion: 1, ConversationID: convID},
		{ID: video, FileType: "video", MimeType: "video/mp4", FileSize: 2048, UploaderID: u1.ID, KeyVersion: 1, ConversationID: convID},
	}, *got[withFiles], "attachments in position order, the deleted one left out")
	require.NotNil(t, got[oneFile])
	assert.Equal(t, []attachment{
		{ID: audio, FileType: "audio", MimeType: "audio/ogg", FileSize: 512, UploaderID: u2.ID, KeyVersion: 1, ConversationID: convID},
	}, *got[oneFile], "each pin carries its own files")
	assert.Nil(t, got[bare], "a pin with no files omits the field, as a DM message does")
	assert.Nil(t, got[deletedOnly], "a pin whose only file is deleted omits the field too")
	assert.NotContains(t, w.Body.String(), `"attachments":[]`)
	assert.NotContains(t, w.Body.String(), `"attachments":null`)
}

// A failed attachment read must not take the pin list down with it. The pins
// come back without files, the same degrade as a channel's pin list.
func TestGetChannelPins_DM_AttachmentReadFailureKeepsPins(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmpinattf_a")
	u2 := ts.CreateTestUser(t, "dmpinattf_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "has a file")
	_ = insertDMAttachmentDirect(t, ts, msgID, convID, u1.ID, "photo", "image/png", 1024, 0, false)
	_, err := ts.DB.Exec(
		`UPDATE dm_messages SET pinned_at = NOW(), pinned_by = $2 WHERE id = $1`, msgID, u1.ID)
	require.NoError(t, err)

	hook, wrapped := stmthook.Open(t)
	hook.Arm([]string{"FROM dm_message_attachments"}, nil, stmthook.ErrInjected)
	handler := messages.NewHandler(wrapped, logger.New("test"), nil, nil, nil)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, pinAPICh+convID+pinsPath, nil)
	c.Params = gin.Params{{Key: "id", Value: convID}}
	c.Set("user_id", u1.ID)
	handler.GetChannelPins(c)

	seen, betweenErr := hook.Report()
	require.NoError(t, betweenErr)
	require.Equal(t, 1, seen, "the attachment read must have run, and been failed")
	require.Equal(t, http.StatusOK, w.Code, bodyFmtPlaceholder, w.Body.String())
	var resp struct {
		PinnedMessages []map[string]interface{} `json:"pinned_messages"`
		Count          int                      `json:"count"`
	}
	testhelpers.ParseJSON(t, w, &resp)
	require.Equal(t, 1, resp.Count)
	require.Len(t, resp.PinnedMessages, 1)
	assert.Equal(t, msgID, resp.PinnedMessages[0]["id"])
	assert.NotContains(t, resp.PinnedMessages[0], "attachments")
}

// With no message IDs there is nothing to read. A nil pool proves the loader
// returns before it touches one.
func TestLoadDMAttachmentsForMessages_NoIDsReadsNothing(t *testing.T) {
	got, err := messages.LoadDMAttachmentsForMessages(nil, nil)
	require.NoError(t, err)
	assert.Nil(t, got)
}

// insertDMAttachmentDirect links one file to a DM message and returns the file
// id. deleted marks the file soft-deleted.
func insertDMAttachmentDirect(
	t *testing.T, ts *testhelpers.TestServer,
	messageID, convID, uploaderID, fileType, mimeType string,
	size int64, position int, deleted bool,
) string {
	t.Helper()
	fileID := uuid.NewString()
	_, err := ts.DB.Exec(`
		INSERT INTO media_files
			(id, uploader_id, file_type, media_tier, mime_type, file_size, storage_key,
			 key_version, conversation_id)
		VALUES ($1, $2, $3, 2, $4, $5, $6, 1, $7)`,
		fileID, uploaderID, fileType, mimeType, size, "attachments/"+fileID, convID)
	require.NoError(t, err, "failed to insert media file")
	if deleted {
		_, err = ts.DB.Exec(`UPDATE media_files SET deleted_at = NOW() WHERE id = $1`, fileID)
		require.NoError(t, err, "failed to soft-delete media file")
	}
	_, err = ts.DB.Exec(
		`INSERT INTO dm_message_attachments (message_id, file_id, position) VALUES ($1, $2, $3)`,
		messageID, fileID, position)
	require.NoError(t, err, "failed to link DM attachment")
	return fileID
}

func TestGetChannelPins_DM_NonParticipant_404(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmgetpins_np_a")
	u2 := ts.CreateTestUser(t, "dmgetpins_np_b")
	outsider := ts.CreateTestUser(t, "dmgetpins_np_c")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)

	w := ts.DoRequest("GET", pinAPICh+convID+pinsPath, nil,
		testhelpers.AuthHeaders(outsider.AccessToken))
	// Returns 404 to prevent non-participants from probing conversation IDs.
	assert.Equal(t, http.StatusNotFound, w.Code)
}

// The participant pre-check only shapes the 404: the pin query itself must
// refuse a viewer removed after it, or that viewer reads the pins anyway
// (#3552 security P3-1). dm_messages is held so the pin query waits AFTER the
// pre-check has passed, and the viewer is removed while it waits.
func TestGetChannelPins_DMParticipantRemovedAfterPreCheckReadsNothing(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmpinrace_a")
	u2 := ts.CreateTestUser(t, "dmpinrace_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	msgID := insertDMMessageDirect(t, ts, convID, u1.ID, "pinned")
	require.Equal(t, http.StatusOK,
		ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil, testhelpers.AuthHeaders(u1.AccessToken)).Code)

	blocker, err := ts.DB.Begin()
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback() }()
	_, err = blocker.Exec(`LOCK TABLE dm_messages IN ACCESS EXCLUSIVE MODE`)
	require.NoError(t, err)

	result := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		result <- ts.DoRequest("GET", pinAPICh+convID+pinsPath, nil, testhelpers.AuthHeaders(u2.AccessToken))
	}()
	require.Eventually(t, func() bool {
		var waiting bool
		// Observe the read blocked by this transaction, independent of how
		// the pin query joins the optional author profile.
		queryErr := blocker.QueryRow(`SELECT EXISTS (
			SELECT 1 FROM pg_locks
			WHERE locktype = 'relation' AND relation = 'dm_messages'::regclass
			  AND mode = 'AccessShareLock' AND NOT granted
			  AND pg_backend_pid() = ANY(pg_blocking_pids(pid))
		)`).Scan(&waiting)
		return queryErr == nil && waiting
	}, 5*time.Second, 10*time.Millisecond, "the pin query should be waiting, past the participant pre-check")

	_, err = blocker.Exec(`DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, convID, u2.ID)
	require.NoError(t, err)
	require.NoError(t, blocker.Commit())
	var w *httptest.ResponseRecorder
	select {
	case w = <-result:
	case <-time.After(5 * time.Second):
		t.Fatal("pin read did not resume after the removal committed")
	}

	require.Equal(t, http.StatusOK, w.Code, bodyFmtPlaceholder, w.Body.String())
	var resp struct {
		PinnedMessages []map[string]interface{} `json:"pinned_messages"`
		Count          int                      `json:"count"`
	}
	testhelpers.ParseJSON(t, w, &resp)
	assert.Zero(t, resp.Count, "a viewer removed after the pre-check must read no pins")
	assert.Empty(t, resp.PinnedMessages)
}

func TestGetChannelPins_DM_Empty(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmgetpins_empty_a")
	u2 := ts.CreateTestUser(t, "dmgetpins_empty_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)
	_ = insertDMMessageDirect(t, ts, convID, u1.ID, "hi")

	w := ts.DoRequest("GET", pinAPICh+convID+pinsPath, nil,
		testhelpers.AuthHeaders(u2.AccessToken))
	require.Equal(t, http.StatusOK, w.Code)

	var resp struct {
		Count int `json:"count"`
	}
	testhelpers.ParseJSON(t, w, &resp)
	assert.Equal(t, 0, resp.Count)
}

// --- lookupMessageContext regression coverage ---

func TestLookupMessageContext_ServerStillWorks(t *testing.T) {
	// Regression: the existing server-channel path must still pin correctly
	// after the DM fallback was added.
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "lookup_server_ok")
	serverID := ts.CreateTestServer(t, user.ID, "Regression Server")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	msgID := ts.CreateTestMessage(t, channelID, user, "still works")

	w := ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(user.AccessToken))
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestPinMessage_DM_LimitReached(t *testing.T) {
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "dmpin_limit_a")
	u2 := ts.CreateTestUser(t, "dmpin_limit_b")
	convID := ts.CreateDMConversation(t, u1.ID, u2.ID)

	// Seed 50 already-pinned DM messages directly.
	for i := 0; i < 50; i++ {
		_, err := ts.DB.Exec(
			`INSERT INTO dm_messages (id, conversation_id, user_id, content, type, key_version, pinned_at, pinned_by)
			 VALUES (gen_random_uuid(), $1, $2, 'seeded', 'user', 1, NOW(), $2)`,
			convID, u1.ID,
		)
		require.NoError(t, err)
	}

	extra := insertDMMessageDirect(t, ts, convID, u1.ID, "the 51st pin")
	w := ts.DoRequest("POST", pinAPIMsg+extra+pinPath, nil,
		testhelpers.AuthHeaders(u1.AccessToken))
	assert.Equal(t, http.StatusConflict, w.Code)
}

// TestDMPinCapCountsPinsInClearedHistory proves the pin cap counts every pin,
// including pins inside history the pinner cleared. A pinned message is never
// hidden (#3458 §18), so Clear no longer lets a pinner shed the cap (F1).
func TestDMPinCapCountsPinsInClearedHistory(t *testing.T) {
	ts := setupTS(t)
	actor := ts.CreateTestUser(t, "dmpin_capclear_actor")
	peer := ts.CreateTestUser(t, "dmpin_capclear_peer")
	convID := ts.CreateDMConversation(t, actor.ID, peer.ID)

	for i := 0; i < 50; i++ {
		insertDMMessageDirect(t, ts, convID, peer.ID, "peer message before clear")
	}
	_, err := ts.DB.Exec(
		`UPDATE dm_messages SET pinned_at = NOW(), pinned_by = $2
		 WHERE conversation_id = $1`, convID, peer.ID)
	require.NoError(t, err)

	markDMHistoryCleared(t, ts, actor.ID, convID)
	extra := insertDMMessageDirect(t, ts, convID, peer.ID, "message after clear")

	w := ts.DoRequest("POST", pinAPIMsg+extra+pinPath, nil,
		testhelpers.AuthHeaders(actor.AccessToken))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "Maximum of 50 pinned messages per channel")
}

func TestGetChannelPins_UnknownID_404(t *testing.T) {
	// A UUID that is neither a channel nor a DM conversation must 404
	// through the getDMConversationPins fallback.
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "getpins_unknown")
	fakeID := uuid.New().String()
	w := ts.DoRequest("GET", pinAPICh+fakeID+pinsPath, nil,
		testhelpers.AuthHeaders(user.AccessToken))
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestGetChannelPins_InvalidUUID_400(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "getpins_bad")
	w := ts.DoRequest("GET", pinAPICh+"not-a-uuid"+pinsPath, nil,
		testhelpers.AuthHeaders(user.AccessToken))
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestUnpinMessage_InvalidUUID_400(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "unpininvalid")
	_ = ts.CreateTestServer(t, user.ID, "UnpinInvalid")

	w := ts.DoRequest("DELETE", pinAPIMsg+"not-a-uuid"+pinPath, nil,
		testhelpers.AuthHeaders(user.AccessToken))
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestUnpinMessage_NotMember_403(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "unpinowner")
	outsider := ts.CreateTestUser(t, "unpinoutsider")
	serverID := ts.CreateTestServer(t, owner.ID, "UnpinPriv")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	msgID := ts.CreateTestMessage(t, channelID, owner, "hi")

	// Pin as owner.
	require.Equal(t, http.StatusOK,
		ts.DoRequest("POST", pinAPIMsg+msgID+pinPath, nil,
			testhelpers.AuthHeaders(owner.AccessToken)).Code)

	w := ts.DoRequest("DELETE", pinAPIMsg+msgID+pinPath, nil,
		testhelpers.AuthHeaders(outsider.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestGetChannelPins_DM_InvalidUUID_400_Covered(t *testing.T) {
	// Equivalent to TestGetChannelPins_InvalidUUID_400 but kept under the DM
	// test file to document that DM routing shares the same 400 path.
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "getpins_bad_dm")
	w := ts.DoRequest("GET", pinAPICh+"xyz"+pinsPath, nil,
		testhelpers.AuthHeaders(user.AccessToken))
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestLookupMessageContext_NotFound(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "lookup_nf")
	_ = ts.CreateTestServer(t, user.ID, "NF Server")

	fakeID := uuid.New().String()
	w := ts.DoRequest("POST", pinAPIMsg+fakeID+pinPath, nil,
		testhelpers.AuthHeaders(user.AccessToken))
	assert.Equal(t, http.StatusNotFound, w.Code)
}
