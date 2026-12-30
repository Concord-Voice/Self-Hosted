package members_test

import (
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKickRacingTimeoutDoesNotDeadlock(t *testing.T) {
	ts := setupTS(t)

	const iterations = 50
	for i := 0; i < iterations; i++ {
		owner := ts.CreateTestUser(t, fmt.Sprintf("raceowner%d", i))
		serverID := ts.CreateTestServer(t, owner.ID, fmt.Sprintf("Race Server %d", i))
		member := ts.CreateTestUser(t, fmt.Sprintf("racemem%d", i))
		ts.AddMemberToServer(t, serverID, member.ID, "member")

		var wg sync.WaitGroup
		wg.Add(2)
		var kickCode, timeoutCode int

		go func() {
			defer wg.Done()
			kickCode = ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(owner.AccessToken)).Code
		}()
		go func() {
			defer wg.Done()
			timeoutCode = ts.DoRequest(http.MethodPost, timeoutPath(serverID, member.ID), map[string]any{
				"duration_seconds": 300,
				"reason":           "race test",
			}, testhelpers.AuthHeaders(owner.AccessToken)).Code
		}()
		wg.Wait()

		require.NotEqual(t, http.StatusInternalServerError, kickCode, "iter %d kick returned 500", i)
		require.NotEqual(t, http.StatusInternalServerError, timeoutCode, "iter %d timeout returned 500", i)
		assert.Contains(t, []int{http.StatusOK, http.StatusNotFound, http.StatusConflict}, kickCode, "iter %d unexpected kick status", i)
		assert.Contains(t, []int{http.StatusOK, http.StatusNotFound, http.StatusConflict}, timeoutCode, "iter %d unexpected timeout status", i)
	}
}
