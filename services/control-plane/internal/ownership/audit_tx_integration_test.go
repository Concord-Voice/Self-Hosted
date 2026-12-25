package ownership_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOwnershipAuditFailureRollsBack(t *testing.T) {
	t.Run("initiate", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		owner := ts.CreateTestUser(t, "ownaudinit")
		target := ts.CreateTestUser(t, "ownaudinitt")
		serverID := ts.CreateTestServer(t, owner.ID, "Own Audit Init")
		ts.AddMemberToServer(t, serverID, target.ID, "member")
		testhelpers.FailAuditInserts(t, testdb.AdminDB(t), "ownership_transfer_initiated")

		w := ts.DoRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/transfer-ownership", map[string]string{
			"target_user_id": target.ID,
			"password":       owner.Password,
		}, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

		var pending int
		require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM ownership_transfers WHERE server_id = $1 AND status = 'pending'`, serverID).Scan(&pending))
		assert.Zero(t, pending)
	})

	t.Run("cancel", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		owner := ts.CreateTestUser(t, "ownaudcxl")
		target := ts.CreateTestUser(t, "ownaudcxlt")
		serverID := ts.CreateTestServer(t, owner.ID, "Own Audit Cancel")
		ts.AddMemberToServer(t, serverID, target.ID, "member")
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		_, err := ts.DB.Exec(
			`INSERT INTO ownership_transfers (id, server_id, from_user_id, to_user_id, status, reversal_token, requested_at, expires_at)
			 VALUES ($1, $2, $3, $4, 'pending', $5, NOW(), NOW() + INTERVAL '1 day')`,
			uuid.NewString(), serverID, owner.ID, target.ID, hex.EncodeToString(tok),
		)
		require.NoError(t, err)
		testhelpers.FailAuditInserts(t, testdb.AdminDB(t), "ownership_transfer_cancelled")

		w := ts.DoRequest(http.MethodDelete, "/api/v1/servers/"+serverID+"/transfer-ownership", nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

		var status string
		require.NoError(t, ts.DB.QueryRow(`SELECT status FROM ownership_transfers WHERE server_id = $1`, serverID).Scan(&status))
		assert.Equal(t, "pending", status)
	})

	t.Run("reverse", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		orig := ts.CreateTestUser(t, "ownaudrev")
		next := ts.CreateTestUser(t, "ownaudrevt")
		serverID := ts.CreateTestServer(t, orig.ID, "Own Audit Reverse")
		ts.AddMemberToServer(t, serverID, next.ID, "member")
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		revToken := hex.EncodeToString(tok)
		_, err := ts.DB.Exec(`UPDATE servers SET owner_id = $1 WHERE id = $2`, next.ID, serverID)
		require.NoError(t, err)
		_, err = ts.DB.Exec(`UPDATE server_members SET role = 'owner' WHERE server_id = $1 AND user_id = $2`, serverID, next.ID)
		require.NoError(t, err)
		_, err = ts.DB.Exec(`UPDATE server_members SET role = 'member' WHERE server_id = $1 AND user_id = $2`, serverID, orig.ID)
		require.NoError(t, err)
		_, err = ts.DB.Exec(
			`INSERT INTO ownership_transfers (id, server_id, from_user_id, to_user_id, status, reversal_token, requested_at, expires_at, completed_at)
			 VALUES ($1, $2, $3, $4, 'completed', $5, NOW() - INTERVAL '2 days', NOW() - INTERVAL '1 day', NOW())`,
			uuid.NewString(), serverID, orig.ID, next.ID, revToken,
		)
		require.NoError(t, err)
		testhelpers.FailAuditInserts(t, testdb.AdminDB(t), "ownership_transfer_reversed")

		w := ts.DoRequest(http.MethodPost, "/api/v1/ownership/reverse/"+revToken, map[string]string{
			"password": orig.Password,
		}, testhelpers.AuthHeaders(orig.AccessToken))
		require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())

		var currentOwner string
		require.NoError(t, ts.DB.QueryRow(`SELECT owner_id FROM servers WHERE id = $1`, serverID).Scan(&currentOwner))
		assert.Equal(t, next.ID, currentOwner)
	})

	t.Run("execute_confirm_and_retry", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		owner := ts.CreateTestUser(t, "ownaudexec")
		target := ts.CreateTestUser(t, "ownaudexect")
		serverID := ts.CreateTestServer(t, owner.ID, "Own Audit Execute")
		ts.AddMemberToServer(t, serverID, target.ID, "member")
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		_, err := ts.DB.Exec(
			`INSERT INTO ownership_transfers (id, server_id, from_user_id, to_user_id, status, reversal_token, requested_at, expires_at)
			 VALUES ($1, $2, $3, $4, 'pending', $5, NOW(), NOW() + INTERVAL '1 day')`,
			uuid.NewString(), serverID, owner.ID, target.ID, hex.EncodeToString(tok),
		)
		require.NoError(t, err)

		// First attempt with audit failure leaves transfer pending.
		_, err = testdb.AdminDB(t).Exec(`
			CREATE OR REPLACE FUNCTION concord_test_fail_own_exec() RETURNS TRIGGER AS $$
			BEGIN
				IF NEW.action = 'ownership_transferred' THEN
					RAISE EXCEPTION 'forced ownership_transferred audit failure';
				END IF;
				RETURN NEW;
			END;
			$$ LANGUAGE plpgsql;
			DROP TRIGGER IF EXISTS concord_test_fail_own_exec_trg ON audit_log;
			CREATE TRIGGER concord_test_fail_own_exec_trg
			BEFORE INSERT ON audit_log
			FOR EACH ROW EXECUTE FUNCTION concord_test_fail_own_exec();
		`)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, _ = testdb.AdminDB(t).Exec(`DROP TRIGGER IF EXISTS concord_test_fail_own_exec_trg ON audit_log; DROP FUNCTION IF EXISTS concord_test_fail_own_exec();`)
		})

		w1 := ts.DoRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/transfer-ownership/confirm", map[string]string{
			"password": owner.Password,
		}, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusInternalServerError, w1.Code, w1.Body.String())

		var status string
		require.NoError(t, ts.DB.QueryRow(`SELECT status FROM ownership_transfers WHERE server_id = $1`, serverID).Scan(&status))
		assert.Equal(t, "pending", status)

		// Remove fault and retry: transfer succeeds with exactly one audit row.
		_, err = testdb.AdminDB(t).Exec(`DROP TRIGGER IF EXISTS concord_test_fail_own_exec_trg ON audit_log; DROP FUNCTION IF EXISTS concord_test_fail_own_exec();`)
		require.NoError(t, err)
		w2 := ts.DoRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/transfer-ownership/confirm", map[string]string{
			"password": owner.Password,
		}, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, w2.Code, w2.Body.String())

		var audits int
		require.NoError(t, ts.DB.QueryRowContext(context.Background(),
			`SELECT COUNT(*) FROM audit_log WHERE server_id = $1 AND action = 'ownership_transferred'`, serverID,
		).Scan(&audits))
		assert.Equal(t, 1, audits)
		_ = time.Second
	})
}
