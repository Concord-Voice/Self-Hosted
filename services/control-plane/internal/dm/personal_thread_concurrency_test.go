package dm_test

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestGetOrCreatePersonalThread_Concurrent(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "personalconc")

	const workers = 8
	start := make(chan struct{})
	recorders := make([]*httptest.ResponseRecorder, workers)
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			<-start
			recorders[idx] = ts.DoRequest(http.MethodPost, pathDMConversations+pathPersonal, nil, testhelpers.AuthHeaders(user.AccessToken))
		}(i)
	}

	close(start)
	wg.Wait()

	codes := make([]int, workers)
	ids := make([]string, workers)
	for i, w := range recorders {
		codes[i] = w.Code
		if w.Code == http.StatusCreated || w.Code == http.StatusOK {
			var body map[string]interface{}
			testhelpers.ParseJSON(t, w, &body)
			conv := testhelpers.JSONField[map[string]interface{}](t, body, "conversation")
			ids[i] = testhelpers.JSONField[string](t, conv, "id")
		}
	}

	created, okCount := 0, 0
	var canonicalID string
	for i := range workers {
		switch codes[i] {
		case http.StatusCreated:
			created++
		case http.StatusOK:
			okCount++
		default:
			t.Fatalf("unexpected status code %d at worker %d (codes=%v)", codes[i], i, codes)
		}
		require.NotEmpty(t, ids[i])
		if canonicalID == "" {
			canonicalID = ids[i]
		} else {
			assert.Equal(t, canonicalID, ids[i], "every concurrent caller must receive the same personal thread ID")
		}
	}

	assert.Equal(t, 1, created, "exactly one concurrent request must return 201 Created: %v", codes)
	assert.Equal(t, workers-1, okCount, "remaining concurrent requests must return 200 OK: %v", codes)

	var convCount, participantCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM dm_conversations WHERE created_by = $1 AND is_personal = TRUE`, user.ID).Scan(&convCount))
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM dm_participants WHERE conversation_id = $1`, canonicalID).Scan(&participantCount))
	assert.Equal(t, 1, convCount)
	assert.Equal(t, 1, participantCount)
}
