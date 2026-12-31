package media

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// attachmentCommitOutcomes are the ways recording an attachment can fail. The
// object may go only when no row can refer to it.
var attachmentCommitOutcomes = []struct {
	name, query string
	err         error
	rows        int
	kept        bool
}{
	{"commit reply lost", testdb.CommitStatement, testdb.ErrCommitLost, 1, true},
	{"commit failed", testdb.CommitStatement, errors.New("injected"), 0, true},
	{"row already recorded", "INSERT INTO media_files", &pq.Error{Code: "23505"}, 0, true},
	{"insert failed", "INSERT INTO media_files", errors.New("injected"), 0, false},
}

func TestUploadAttachmentKeepsObjectWhenRowMayExist(t *testing.T) {
	for _, tc := range attachmentCommitOutcomes {
		t.Run(tc.name, func(t *testing.T) {
			ts := setupMediaTest(t)
			owner := ts.createTestUser(t, "commitunknown")
			channelID := ts.createTestChannel(t, ts.createTestServer(t, owner, "Commit"), "uploads")
			failAttachmentRecord(t, ts.handler, tc.query, tc.err)
			body, ct := multipartBody(t, "file", fileEncryptedBin, []byte("ciphertext"), map[string]string{
				"channel_id": channelID, "file_type": "file", "mime_type": mimeOctetStream, "key_version": "1",
			})

			w := ts.doMultipart(ts.handler.UploadAttachment, http.MethodPost, pathUploadAttachment, owner, body, ct)

			require.Equal(t, http.StatusInternalServerError, w.Code)
			var rows int
			require.NoError(t, ts.db.QueryRow(`SELECT COUNT(*) FROM media_files WHERE uploader_id = $1`, owner).Scan(&rows))
			require.Equal(t, tc.rows, rows)
			require.Equal(t, tc.kept, len(ts.store.objects) == 1)
		})
	}
}

func TestUploadSessionKeepsObjectWhenRowMayExist(t *testing.T) {
	for _, tc := range attachmentCommitOutcomes {
		t.Run(tc.name, func(t *testing.T) {
			ss := setupSessionTest(t)
			userID, _, channelID := ss.channelContext(t, "sessioncommit")
			const size = 4096
			sessionID, _ := ss.initOK(t, userID, channelID, size)
			ss.uploadAllParts(t, userID, sessionID, sliceParts(t, fakeCiphertext(size), size))
			failAttachmentRecord(t, ss.handler, tc.query, tc.err)

			require.Equal(t, http.StatusInternalServerError, ss.doCommit(userID, sessionID).Code)

			var rows int
			require.NoError(t, ss.db.QueryRow(`SELECT COUNT(*) FROM media_files WHERE uploader_id = $1`, userID).Scan(&rows))
			require.Equal(t, tc.rows, rows)
			require.Equal(t, tc.kept, len(ss.store.objects) == 1)
			slots, err := ss.rdb.SCard(t.Context(), attachUserSessionsKey(userID)).Result()
			require.NoError(t, err)
			require.Zero(t, slots, "the upload slot is released either way")
		})
	}
}

// failAttachmentRecord fails query once the transaction that records an
// attachment has started its INSERT.
func failAttachmentRecord(t *testing.T, h *Handler, query string, fault error) {
	t.Helper()
	recording := false
	h.db = testdb.OpenFaulty(t, func(q string) error {
		recording = recording || strings.Contains(q, "INSERT INTO media_files")
		if recording && strings.Contains(q, query) {
			return fault
		}
		return nil
	})
}
