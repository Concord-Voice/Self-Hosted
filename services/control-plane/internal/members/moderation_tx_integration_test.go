package members_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestModerationAuditFailureRollsBack(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		ts := setupTS(t)
		owner := ts.CreateTestUser(t, "modtxtoowner")
		target := ts.CreateTestUser(t, "modtxtotarget")
		serverID := ts.CreateTestServer(t, owner.ID, "ModTx Timeout")
		ts.AddMemberToServer(t, serverID, target.ID, "member")
		testhelpers.FailAuditInserts(t, ownerPool(t), "member_timed_out")

		w := ts.DoRequest(http.MethodPost, timeoutPath(serverID, target.ID), map[string]any{"duration_seconds": 600, "reason": "rule"}, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

		var until *time.Time
		require.NoError(t, ts.DB.QueryRow(`SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, target.ID).Scan(&until))
		assert.Nil(t, until)
	})

	t.Run("remove_timeout", func(t *testing.T) {
		ts := setupTS(t)
		owner := ts.CreateTestUser(t, "modtxrtowner")
		target := ts.CreateTestUser(t, "modtxrttarget")
		serverID := ts.CreateTestServer(t, owner.ID, "ModTx RemoveTimeout")
		ts.AddMemberToServer(t, serverID, target.ID, "member")
		future := time.Now().UTC().Add(time.Hour)
		_, err := ts.DB.Exec(`UPDATE server_members SET timed_out_until = $1 WHERE server_id = $2 AND user_id = $3`, future, serverID, target.ID)
		require.NoError(t, err)
		testhelpers.FailAuditInserts(t, ownerPool(t), "member_timeout_removed")

		w := ts.DoRequest(http.MethodDelete, timeoutPath(serverID, target.ID), nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

		var until *time.Time
		require.NoError(t, ts.DB.QueryRow(`SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, target.ID).Scan(&until))
		require.NotNil(t, until)
	})

	t.Run("update_member", func(t *testing.T) {
		ts := setupTS(t)
		owner := ts.CreateTestUser(t, "modtxupowner")
		target := ts.CreateTestUser(t, "modtxuptarget")
		serverID := ts.CreateTestServer(t, owner.ID, "ModTx Update")
		ts.AddMemberToServer(t, serverID, target.ID, "member")
		testhelpers.FailAuditInserts(t, ownerPool(t), "member_updated")

		w := ts.DoRequest(http.MethodPatch, memberPath(serverID, target.ID), map[string]string{"role": "admin"}, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

		var role string
		require.NoError(t, ts.DB.QueryRow(`SELECT role FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, target.ID).Scan(&role))
		assert.Equal(t, "member", role)
	})

	t.Run("unban", func(t *testing.T) {
		ts := setupTS(t)
		owner := ts.CreateTestUser(t, "modtxubowner")
		target := ts.CreateTestUser(t, "modtxubtarget")
		serverID := ts.CreateTestServer(t, owner.ID, "ModTx Unban")
		_, err := ts.DB.Exec(`INSERT INTO server_bans (server_id, user_id, banned_by, reason) VALUES ($1, $2, $3, 'test')`, serverID, target.ID, owner.ID)
		require.NoError(t, err)
		testhelpers.FailAuditInserts(t, ownerPool(t), "member_unbanned")

		w := ts.DoRequest(http.MethodDelete, banPath(serverID, target.ID), nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

		var bans int
		require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_bans WHERE server_id = $1 AND user_id = $2`, serverID, target.ID).Scan(&bans))
		assert.Equal(t, 1, bans)
	})
}

func TestModerationZeroRowWriteWritesNoAudit(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "modtxzeroowner")
	stranger := ts.CreateTestUser(t, "modtxzerostranger")
	serverID := ts.CreateTestServer(t, owner.ID, "ModTx ZeroRow")

	w1 := ts.DoRequest(http.MethodDelete, banPath(serverID, stranger.ID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusNotFound, w1.Code)
	w2 := ts.DoRequest(http.MethodDelete, timeoutPath(serverID, stranger.ID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusNotFound, w2.Code)

	var auditCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE server_id = $1`, serverID).Scan(&auditCount))
	assert.Zero(t, auditCount)
}

func TestTimeoutDurationBoundaries(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "todurboundowner")
	target := ts.CreateTestUser(t, "todurboundtarget")
	serverID := ts.CreateTestServer(t, owner.ID, "Duration Bounds")
	ts.AddMemberToServer(t, serverID, target.ID, "member")

	for _, bad := range []int64{59, 604801, 9223372036854775807} {
		t.Run(fmt.Sprintf("reject_%d", bad), func(t *testing.T) {
			w := ts.DoRequest(http.MethodPost, timeoutPath(serverID, target.ID), map[string]any{"duration_seconds": bad}, testhelpers.AuthHeaders(owner.AccessToken))
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Contains(t, w.Body.String(), "duration_seconds must be between 60 and 604800")
		})
	}

	for _, good := range []int64{60, 604800} {
		t.Run(fmt.Sprintf("accept_%d", good), func(t *testing.T) {
			w := ts.DoRequest(http.MethodPost, timeoutPath(serverID, target.ID), map[string]any{"duration_seconds": good}, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			var dur int64
			require.NoError(t, ts.DB.QueryRow(
				`SELECT (metadata->>'duration_seconds')::bigint FROM audit_log WHERE server_id = $1 AND action = 'member_timed_out' ORDER BY created_at DESC LIMIT 1`,
				serverID,
			).Scan(&dur))
			assert.Equal(t, good, dur)
		})
	}
}

func TestTimeoutReasonRejected(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "toreasonowner")
	target := ts.CreateTestUser(t, "toreasontarget")
	serverID := ts.CreateTestServer(t, owner.ID, "Timeout Reason")
	ts.AddMemberToServer(t, serverID, target.ID, "member")

	for name, reason := range map[string]string{
		"nul":      "a\x00b",
		"too_long": strings.Repeat("x", 513),
	} {
		t.Run(name, func(t *testing.T) {
			w := ts.DoRequest(http.MethodPost, timeoutPath(serverID, target.ID), map[string]any{"duration_seconds": 600, "reason": reason}, testhelpers.AuthHeaders(owner.AccessToken))
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		})
	}

	var until *time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, target.ID).Scan(&until))
	assert.Nil(t, until)
	var auditCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE server_id = $1`, serverID).Scan(&auditCount))
	assert.Zero(t, auditCount)
}

func TestTimeoutRacingServerDeletion(t *testing.T) {
	for i := range 20 {
		ts := setupTS(t)
		owner := ts.CreateTestUser(t, fmt.Sprintf("toraceowner%d", i))
		target := ts.CreateTestUser(t, fmt.Sprintf("toracetarget%d", i))
		serverID := ts.CreateTestServer(t, owner.ID, "Timeout Race")
		ts.AddMemberToServer(t, serverID, target.ID, "member")

		var wg sync.WaitGroup
		var code int
		wg.Add(2)
		go func() {
			defer wg.Done()
			w := ts.DoRequest(http.MethodPost, timeoutPath(serverID, target.ID), map[string]any{"duration_seconds": 600}, testhelpers.AuthHeaders(owner.AccessToken))
			code = w.Code
		}()
		go func() {
			defer wg.Done()
			_, _ = ts.DB.Exec(`DELETE FROM servers WHERE id = $1`, serverID)
		}()
		wg.Wait()
		assert.Contains(t, []int{http.StatusOK, http.StatusNotFound}, code, "iteration %d returned %d", i, code)
	}
}

func TestModerationCancelledContextLeavesBothOrNeither(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "cancelctxowner")
	target := ts.CreateTestUser(t, "cancelctxtarget")
	serverID := ts.CreateTestServer(t, owner.ID, "Cancel Ctx")
	ts.AddMemberToServer(t, serverID, target.ID, "member")

	// Pre-cancelled context must leave neither timeout nor audit row.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	body, _ := json.Marshal(map[string]any{"duration_seconds": 600, "reason": "cancel-test"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, timeoutPath(serverID, target.ID), bytes.NewReader(body))
	require.NoError(t, err)
	for k, vals := range testhelpers.AuthHeaders(owner.AccessToken) {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ts.Router.ServeHTTP(rec, req)

	var until *time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, target.ID).Scan(&until))
	var audits int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE server_id = $1 AND action = 'member_timed_out'`, serverID).Scan(&audits))
	// Atomicity: either both landed or neither did.
	assert.Equal(t, until != nil, audits == 1, "timeout present=%v audits=%d", until != nil, audits)
}

func TestBanMemberAuditFailureRollsBack(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "banfailowner")
	target := ts.CreateTestUser(t, "banfailtarget")
	serverID := ts.CreateTestServer(t, owner.ID, "Ban Audit Fail")
	ts.AddMemberToServer(t, serverID, target.ID, "member")

	testhelpers.FailAuditInserts(t, testdb.AdminDB(t), "member_banned")

	w := ts.DoRequest(http.MethodPost, banPath(serverID, target.ID), map[string]any{"reason": "rule"}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

	var banCount, memberCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_bans WHERE server_id = $1 AND user_id = $2`, serverID, target.ID).Scan(&banCount))
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, target.ID).Scan(&memberCount))
	assert.Zero(t, banCount, "failed audit must roll back ban")
	assert.Equal(t, 1, memberCount, "failed audit must keep member row")
}

func TestModerationTargetGoneAndUnbanNotFound(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "notfoundowner")
	stranger := ts.CreateTestUser(t, "notfoundstranger")
	serverID := ts.CreateTestServer(t, owner.ID, "Mod Not Found")
	auth := testhelpers.AuthHeaders(owner.AccessToken)

	wUpdate := ts.DoRequest(http.MethodPatch, memberPath(serverID, stranger.ID), map[string]any{"role": "admin"}, auth)
	assert.Equal(t, http.StatusNotFound, wUpdate.Code, wUpdate.Body.String())

	wTimeout := ts.DoRequest(http.MethodPost, timeoutPath(serverID, stranger.ID), map[string]any{"duration_seconds": 600}, auth)
	assert.Equal(t, http.StatusNotFound, wTimeout.Code, wTimeout.Body.String())

	wUnban := ts.DoRequest(http.MethodDelete, banPath(serverID, stranger.ID), nil, auth)
	assert.Equal(t, http.StatusNotFound, wUnban.Code, wUnban.Body.String())
}
