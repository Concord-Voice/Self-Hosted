package friends_test

import (
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestSendRequest_ConcurrentMirroredPairs(t *testing.T) {
	ts := setupTS(t)
	userA := ts.CreateTestUser(t, "mirrora")
	userB := ts.CreateTestUser(t, "mirrorb")
	joinSameServer(t, ts, userA.ID, userB.ID)

	start := make(chan struct{})
	codes := make([]int, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		<-start
		w := ts.DoRequest(http.MethodPost, pathFriendRequest, map[string]interface{}{"user_id": userB.ID}, testhelpers.AuthHeaders(userA.AccessToken))
		codes[0] = w.Code
	}()
	go func() {
		defer wg.Done()
		<-start
		w := ts.DoRequest(http.MethodPost, pathFriendRequest, map[string]interface{}{"user_id": userA.ID}, testhelpers.AuthHeaders(userB.AccessToken))
		codes[1] = w.Code
	}()

	close(start)
	wg.Wait()

	created, conflict := 0, 0
	for _, code := range codes {
		switch code {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflict++
		default:
			t.Fatalf("unexpected status code %d (codes=%v)", code, codes)
		}
	}
	assert.Equal(t, 1, created, "exactly one mirrored request must succeed: %v", codes)
	assert.Equal(t, 1, conflict, "the losing mirrored request must return 409: %v", codes)
	assert.Equal(t, 1, friendshipRowCount(t, ts, userA.ID, userB.ID))
}

func TestSendRequest_ConcurrentDuplicateSameDirection(t *testing.T) {
	ts := setupTS(t)
	userA := ts.CreateTestUser(t, "dupa")
	userB := ts.CreateTestUser(t, "dupb")
	joinSameServer(t, ts, userA.ID, userB.ID)

	start := make(chan struct{})
	codes := make([]int, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	for i := range 2 {
		go func(idx int) {
			defer wg.Done()
			<-start
			w := ts.DoRequest(http.MethodPost, pathFriendRequest, map[string]interface{}{"user_id": userB.ID}, testhelpers.AuthHeaders(userA.AccessToken))
			codes[idx] = w.Code
		}(i)
	}

	close(start)
	wg.Wait()

	created, conflict := 0, 0
	for _, code := range codes {
		switch code {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflict++
		default:
			t.Fatalf("unexpected status code %d (codes=%v)", code, codes)
		}
	}
	assert.Equal(t, 1, created)
	assert.Equal(t, 1, conflict)
	assert.Equal(t, 1, friendshipRowCount(t, ts, userA.ID, userB.ID))
}

func TestRespondRequest_DeclineGuardsAgainstNonPendingAndWrongAddressee(t *testing.T) {
	ts := setupTS(t)
	userA := ts.CreateTestUser(t, "decla")
	userB := ts.CreateTestUser(t, "declb")
	userC := ts.CreateTestUser(t, "declc")
	reqID := createPendingRequest(t, ts, userA.ID, userB.ID)

	// Requester and unrelated user cannot decline.
	w := ts.DoRequest(http.MethodPatch, pathFriendRequestSlash+reqID, map[string]string{"action": "decline"}, testhelpers.AuthHeaders(userA.AccessToken))
	assert.Equal(t, http.StatusNotFound, w.Code)
	w = ts.DoRequest(http.MethodPatch, pathFriendRequestSlash+reqID, map[string]string{"action": "decline"}, testhelpers.AuthHeaders(userC.AccessToken))
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, 1, friendshipRowCount(t, ts, userA.ID, userB.ID))

	// Flip row to blocked via BlockUser; decline must return 404 and keep the block row intact.
	w = ts.DoRequest(http.MethodPost, pathFriendsPrefix+userB.ID+pathBlock, nil, testhelpers.AuthHeaders(userA.AccessToken))
	require.Equal(t, http.StatusOK, w.Code)

	w = ts.DoRequest(http.MethodPatch, pathFriendRequestSlash+reqID, map[string]string{"action": "decline"}, testhelpers.AuthHeaders(userB.AccessToken))
	assert.Equal(t, http.StatusNotFound, w.Code)

	var status string
	require.NoError(t, ts.DB.QueryRow(`SELECT status FROM friendships WHERE id = $1`, reqID).Scan(&status))
	assert.Equal(t, statusBlocked, status, "decline must never delete a blocked friendship")
}

func TestBlockUser_ConcurrentMutualBlock(t *testing.T) {
	ts := setupTS(t)
	userA := ts.CreateTestUser(t, "mutblka")
	userB := ts.CreateTestUser(t, "mutblkb")

	start := make(chan struct{})
	codes := make([]int, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		<-start
		w := ts.DoRequest(http.MethodPost, pathFriendsPrefix+userB.ID+pathBlock, nil, testhelpers.AuthHeaders(userA.AccessToken))
		codes[0] = w.Code
	}()
	go func() {
		defer wg.Done()
		<-start
		w := ts.DoRequest(http.MethodPost, pathFriendsPrefix+userA.ID+pathBlock, nil, testhelpers.AuthHeaders(userB.AccessToken))
		codes[1] = w.Code
	}()

	close(start)
	wg.Wait()

	assert.Equal(t, http.StatusOK, codes[0], "first mutual block must succeed")
	assert.Equal(t, http.StatusOK, codes[1], "second mutual block must succeed")
	assert.Equal(t, 1, friendshipRowCount(t, ts, userA.ID, userB.ID))

	var status string
	require.NoError(t, ts.DB.QueryRow(`
		SELECT status FROM friendships
		WHERE (requester_id = $1 AND addressee_id = $2)
		   OR (requester_id = $2 AND addressee_id = $1)
	`, userA.ID, userB.ID).Scan(&status))
	assert.Equal(t, statusBlocked, status)
}

func TestClaimFriendCode_RacingSendRequest(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "raceown")
	claimer := ts.CreateTestUser(t, "raceclm")
	joinSameServer(t, ts, owner.ID, claimer.ID)
	code := "RC123456"
	createFriendCode(t, ts, owner.ID, code, nil, nil, false)

	start := make(chan struct{})
	var sendCode, claimCode int
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		<-start
		w := ts.DoRequest(http.MethodPost, pathFriendRequest, map[string]interface{}{"user_id": owner.ID}, testhelpers.AuthHeaders(claimer.AccessToken))
		sendCode = w.Code
	}()
	go func() {
		defer wg.Done()
		<-start
		w := ts.DoRequest(http.MethodPost, pathFriendCodes+"/"+code+pathClaim, nil, testhelpers.AuthHeaders(claimer.AccessToken))
		claimCode = w.Code
	}()

	close(start)
	wg.Wait()

	assert.Equal(t, 1, friendshipRowCount(t, ts, owner.ID, claimer.ID))
	var useCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT use_count FROM friend_codes WHERE code = $1`, code).Scan(&useCount))

	switch {
	case sendCode == http.StatusCreated && claimCode == http.StatusConflict:
		assert.Equal(t, 0, useCount, "losing friend-code claim must not increment use_count")
	case sendCode == http.StatusConflict && claimCode == http.StatusOK:
		assert.Equal(t, 1, useCount, "winning friend-code claim must increment use_count")
	default:
		t.Fatalf("unexpected race outcome: sendCode=%d claimCode=%d useCount=%d", sendCode, claimCode, useCount)
	}
}

func TestBlockUser_RacingSendRequest(t *testing.T) {
	ts := setupTS(t)
	userA := ts.CreateTestUser(t, "blkracea")
	userB := ts.CreateTestUser(t, "blkraceb")
	joinSameServer(t, ts, userA.ID, userB.ID)

	start := make(chan struct{})
	var blockCode, sendCode int
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		<-start
		w := ts.DoRequest(http.MethodPost, pathFriendsPrefix+userB.ID+pathBlock, nil, testhelpers.AuthHeaders(userA.AccessToken))
		blockCode = w.Code
	}()
	go func() {
		defer wg.Done()
		<-start
		w := ts.DoRequest(http.MethodPost, pathFriendRequest, map[string]interface{}{"user_id": userA.ID}, testhelpers.AuthHeaders(userB.AccessToken))
		sendCode = w.Code
	}()

	close(start)
	wg.Wait()

	assert.Equal(t, http.StatusOK, blockCode, "block must succeed")
	assert.Contains(t, []int{http.StatusCreated, http.StatusForbidden, http.StatusConflict}, sendCode,
		"racing send request must never 500; got %d", sendCode)
	assert.Equal(t, 1, friendshipRowCount(t, ts, userA.ID, userB.ID))

	var status string
	require.NoError(t, ts.DB.QueryRow(`
		SELECT status FROM friendships
		WHERE (requester_id = $1 AND addressee_id = $2)
		   OR (requester_id = $2 AND addressee_id = $1)
	`, userA.ID, userB.ID).Scan(&status))
	assert.Equal(t, statusBlocked, status, "final friendship status after block race must be blocked")
}
