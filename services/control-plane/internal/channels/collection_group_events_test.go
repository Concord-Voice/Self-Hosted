package channels_test

import (
	"net/http"
	"sort"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type groupOrderEvent struct {
	typeName string
	id       string
	position int
}

func seedGroupOrder(t *testing.T, ts *testhelpers.TestServer, serverID string, positions ...int) []string {
	t.Helper()
	ids := make([]string, len(positions))
	for i, position := range positions {
		ids[i] = uuid.NewString()
		_, err := ts.DB.Exec(`
			INSERT INTO channel_groups (id, server_id, name, position, created_at, updated_at)
			VALUES ($1, $2, $3, $4, NOW(), NOW())`, ids[i], serverID, "order-event-group", position)
		require.NoError(t, err)
	}
	return ids
}

func groupOrderEvents(t *testing.T, tap *channelFrameTap) []groupOrderEvent {
	t.Helper()
	tap.mu.Lock()
	defer tap.mu.Unlock()

	events := make([]groupOrderEvent, 0)
	for _, frame := range tap.frames {
		typeName, _ := frame["type"].(string)
		if typeName != "channel_group_created" && typeName != "channel_group_updated" {
			continue
		}
		data, ok := frame["data"].(map[string]any)
		if !ok {
			continue
		}
		group, ok := data["channel_group"].(map[string]any)
		if !ok {
			continue
		}
		id, idOK := group["id"].(string)
		position, positionOK := group["position"].(float64)
		if idOK && positionOK {
			events = append(events, groupOrderEvent{typeName: typeName, id: id, position: int(position)})
		}
	}
	return events
}

func assertGroupOrderEvents(t *testing.T, tap *channelFrameTap, want []groupOrderEvent) {
	t.Helper()
	require.Eventually(t, func() bool {
		events := groupOrderEvents(t, tap)
		return len(events) >= len(want) && (want[len(want)-1].typeName != "channel_group_created" || events[len(events)-1].typeName == "channel_group_created")
	}, 2*time.Second, 10*time.Millisecond, "expected all committed group order events")
	assert.ElementsMatch(t, want, groupOrderEvents(t, tap))
}

func assertGroupPositions(t *testing.T, ts *testhelpers.TestServer, want map[string]int) {
	t.Helper()
	ids := make([]string, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rows, err := ts.DB.Query(`SELECT id, position FROM channel_groups WHERE id = ANY($1::uuid[])`, pq.Array(ids))
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()

	got := make(map[string]int, len(want))
	for rows.Next() {
		var id string
		var position int
		require.NoError(t, rows.Scan(&id, &position))
		got[id] = position
	}
	require.NoError(t, rows.Err())
	assert.Equal(t, want, got)
}

func TestChannelGroupEventsPublishSparseRankNormalization(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	ids := seedGroupOrder(t, ts, serverID, 0, 10)
	tap := dialChannelFrameTap(t, ts, owner, serverID)

	createdID := collectionReviewCreateGroup(t, ts, serverID, "new-after-sparse", owner.AccessToken)

	assertGroupOrderEvents(t, tap, []groupOrderEvent{
		{typeName: "channel_group_updated", id: ids[1], position: 1},
		{typeName: "channel_group_created", id: createdID, position: 2},
	})
	assertGroupPositions(t, ts, map[string]int{ids[0]: 0, ids[1]: 1, createdID: 2})
}

func TestChannelGroupEventsPublishNegotiatedMoveRanks(t *testing.T) {
	for _, tc := range []struct {
		name        string
		movedIndex  int
		destination int
		positions   []int
	}{
		{name: "first to last", movedIndex: 0, destination: 2, positions: []int{2, 0, 1}},
		{name: "last to first", movedIndex: 2, destination: 0, positions: []int{1, 2, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, owner, serverID := setupWithServer(t)
			ids := seedGroupOrder(t, ts, serverID, 0, 1, 2)
			tap := dialChannelFrameTap(t, ts, owner, serverID)
			revision := collectionReviewGroupRevision(t, ts, serverID, owner.AccessToken)

			w := ts.DoRequest(http.MethodPatch, groupPath(serverID, ids[tc.movedIndex]), map[string]any{
				"destination_rank": tc.destination,
				"order_revision":   revision,
			}, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			want := make([]groupOrderEvent, len(ids))
			wantPositions := make(map[string]int, len(ids))
			for i, id := range ids {
				want[i] = groupOrderEvent{typeName: "channel_group_updated", id: id, position: tc.positions[i]}
				wantPositions[id] = tc.positions[i]
			}
			assertGroupOrderEvents(t, tap, want)
			assertGroupPositions(t, ts, wantPositions)
		})
	}
}

func TestChannelGroupEventsDoNotPublishRolledBackRanks(t *testing.T) {
	hook, db := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, db)
	owner := ts.CreateTestUser(t, "group-events-rollback")
	serverID := ts.CreateTestServer(t, owner.ID, "Group event rollback")
	ids := seedGroupOrder(t, ts, serverID, 0, 1)
	revision := collectionReviewGroupRevision(t, ts, serverID, owner.AccessToken)
	tap := dialChannelFrameTap(t, ts, owner, serverID)

	// Abort the target update after both ranks have been normalized in the transaction.
	hook.ArmArg([]string{"SET name = COALESCE($1, name)"}, serverID, nil, stmthook.ErrInjected)
	w := collectionReviewMoveRequest(t, ts, owner.AccessToken, groupPath(serverID, ids[0]), map[string]any{
		"destination_rank": 1, "order_revision": revision,
	})
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	seen, hookErr := hook.Report()
	require.NoError(t, hookErr)
	require.Equal(t, 1, seen)
	assertGroupPositions(t, ts, map[string]int{ids[0]: 0, ids[1]: 1})

	// The next committed event provides an observation barrier for the socket.
	createdID := collectionReviewCreateGroup(t, ts, serverID, "after-rollback", owner.AccessToken)
	assertGroupOrderEvents(t, tap, []groupOrderEvent{{typeName: "channel_group_created", id: createdID, position: 2}})
}

func TestChannelGroupEventsPublishDeleteNormalizationBeforeNextCreate(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	ids := seedGroupOrder(t, ts, serverID, 0, 1, 2)
	tap := dialChannelFrameTap(t, ts, owner, serverID)

	deleted := ts.DoRequest(http.MethodDelete, groupPath(serverID, ids[0]), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, deleted.Code, deleted.Body.String())
	createdID := collectionReviewCreateGroup(t, ts, serverID, "after-delete", owner.AccessToken)

	assertGroupOrderEvents(t, tap, []groupOrderEvent{
		{typeName: "channel_group_updated", id: ids[1], position: 0},
		{typeName: "channel_group_updated", id: ids[2], position: 1},
		{typeName: "channel_group_created", id: createdID, position: 2},
	})
	assertGroupPositions(t, ts, map[string]int{ids[1]: 0, ids[2]: 1, createdID: 2})
}
