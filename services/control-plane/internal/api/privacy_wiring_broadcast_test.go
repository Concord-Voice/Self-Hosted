//nolint:revive // "api" is the established package name shared with router.go.
package api

import (
	"bytes"
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// runningHub starts a hub for the test and stops it when the test ends. A hub
// whose Run never started cannot be shut down.
func runningHub(t *testing.T, db *sql.DB) *websocket.Hub {
	t.Helper()
	hub := websocket.NewHub(db, nil)
	go hub.Run()
	t.Cleanup(hub.Shutdown)
	return hub
}

// erasureLogger returns a logger writing to the returned buffer, or a nil
// logger when withLogger is false.
func erasureLogger(withLogger bool) (*logger.Logger, *bytes.Buffer) {
	var out bytes.Buffer
	if !withLogger {
		return nil, &out
	}
	return logger.NewWithWriter(&out), &out
}

// With a hub, buildPrivacyHandler hands the erasure its broadcast closures, so
// building the handler over a hub must not panic and must still return the
// service the boot guard interrogates.
func TestBuildPrivacyHandler_WithAHubReturnsTheService(t *testing.T) {
	hub := runningHub(t, nil)

	handler, account := buildPrivacyHandler(nil, nil, logger.New("test"), nil, hub, erasureStepUpWiring{}, erasureClearWiring{secret: "test-secret"})

	require.NotNil(t, handler)
	require.NotNil(t, account)
}

func TestErasureDMKeyRevocationBroadcaster(t *testing.T) {
	t.Run("a malformed conversation id is dropped without a delivery attempt", func(t *testing.T) {
		log, out := erasureLogger(true)

		erasureDMKeyRevocationBroadcaster(runningHub(t, nil), log)(context.Background(), "not-a-uuid", 3, "participant_removed")

		assert.NotContains(t, out.String(), "key_revocation_delivery")
	})

	t.Run("a failed delivery is logged with its failure class", func(t *testing.T) {
		// A hub with no database cannot resolve the participants, so the
		// broadcast reports failure and the closure must say so.
		log, out := erasureLogger(true)

		erasureDMKeyRevocationBroadcaster(runningHub(t, nil), log)(context.Background(), uuid.NewString(), 3, "participant_removed")

		assert.Contains(t, out.String(), "key_revocation_delivery")
	})

	t.Run("a failed delivery with no logger does not panic", func(t *testing.T) {
		broadcast := erasureDMKeyRevocationBroadcaster(runningHub(t, nil), nil)

		assert.NotPanics(t, func() { broadcast(context.Background(), uuid.NewString(), 3, "participant_removed") })
	})

	t.Run("a delivered cue to a real conversation logs no failure", func(t *testing.T) {
		db, cleanup := testdb.SetupTestDB(t)
		t.Cleanup(cleanup)
		creator, peer := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
		conversation := uuid.New()
		_, err := db.Exec(`INSERT INTO dm_conversations (id, is_group, created_by) VALUES ($1, FALSE, $2)`, conversation, creator)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`, conversation, creator, peer)
		require.NoError(t, err)
		log, out := erasureLogger(true)

		erasureDMKeyRevocationBroadcaster(runningHub(t, db), log)(context.Background(), conversation.String(), 3, "participant_removed")

		assert.NotContains(t, out.String(), "key_revocation_delivery")
	})
}

func TestErasureChannelDeletedBroadcaster(t *testing.T) {
	t.Run("a malformed server id is logged and dropped", func(t *testing.T) {
		log, out := erasureLogger(true)

		erasureChannelDeletedBroadcaster(runningHub(t, nil), log)("not-a-uuid", uuid.NewString(), nil)

		assert.Contains(t, out.String(), "invalid deleted channel server")
	})

	t.Run("a malformed server id with no logger does not panic", func(t *testing.T) {
		broadcast := erasureChannelDeletedBroadcaster(runningHub(t, nil), nil)

		assert.NotPanics(t, func() { broadcast("not-a-uuid", uuid.NewString(), nil) })
	})

	t.Run("a malformed channel id is logged and dropped", func(t *testing.T) {
		log, out := erasureLogger(true)

		erasureChannelDeletedBroadcaster(runningHub(t, nil), log)(uuid.NewString(), "not-a-uuid", nil)

		assert.Contains(t, out.String(), "invalid deleted channel id")
	})

	t.Run("empty or invalid viewer ids are dropped without delivery", func(t *testing.T) {
		log, out := erasureLogger(true)

		erasureChannelDeletedBroadcaster(runningHub(t, nil), log)(uuid.NewString(), uuid.NewString(), []string{"bad", uuid.Nil.String()})

		assert.Empty(t, out.String())
	})

	t.Run("a valid server id is queued for snapshot viewers", func(t *testing.T) {
		log, out := erasureLogger(true)
		broadcast := erasureChannelDeletedBroadcaster(runningHub(t, nil), log)

		assert.NotPanics(t, func() { broadcast(uuid.NewString(), uuid.NewString(), []string{uuid.NewString()}) })
		assert.Empty(t, out.String(), "a well-formed event logs nothing")
	})
}
