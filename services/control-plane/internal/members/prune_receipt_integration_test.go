package members_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Run the real removal in a transaction. The hook changes state after the
// selection is claimed, or reports a delivery error only after a real commit.
type pruneCapture struct {
	db             *sql.DB
	beforeRemoval  func()
	captureErr     error
	afterCommitErr error
}

func (p *pruneCapture) WithGatedTx(ctx context.Context, _ presencecapture.Subject, work func(*sql.Tx) error) error {
	if p.beforeRemoval != nil {
		p.beforeRemoval()
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return work(tx)
}

func (p *pruneCapture) CaptureInTx(context.Context, *sql.Tx, presencecapture.Subject) (presencecapture.Plan, error) {
	return nil, p.captureErr
}

func (p *pruneCapture) Complete(_ context.Context, tx *sql.Tx, _ presencecapture.Plan) error {
	if err := tx.Commit(); err != nil {
		return err
	}
	return p.afterCommitErr
}

func (*pruneCapture) Abandon(presencecapture.Plan, presencecapture.Cause) {}

func TestMemberPrunePostCommitDeliveryErrorKeepsDurableReceipt(t *testing.T) {
	f := newEligibleServerActivityPreview(t)
	f.h.SetGraphPresenceCapture(&pruneCapture{db: f.ts.DB, afterCommitErr: presencecapture.ErrPostCommitDelivery})
	path := "/servers/" + f.serverID + "/member-prune/"
	body := `{"preview_id":"` + f.preview + `","user_ids":["` + f.targetID + `"]}`
	w := f.do(http.MethodPost, path+"confirm", body)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var remains bool
	require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id=$1 AND user_id=$2)`, f.serverID, f.targetID).Scan(&remains))
	assert.False(t, remains)
	status := f.do(http.MethodGet, path+f.preview, "")
	require.Equal(t, http.StatusOK, status.Code, status.Body.String())
	assert.JSONEq(t, w.Body.String(), status.Body.String())
	assert.JSONEq(t, `{"preview_id":"`+f.preview+`","status":"completed","counts":{"delivery_pending":1},
		"results":[{"user_id":"`+f.targetID+`","outcome":"delivery_pending"}]}`, status.Body.String())
}

func TestMemberPruneInterruptedBatchIsNotRetried(t *testing.T) {
	for _, tc := range []struct {
		name, firstOutcome         string
		captureErr, afterCommitErr error
		firstRemains               bool
	}{
		{"capture failed", "failed", errors.New("capture unavailable"), nil, true},
		{"lost commit acknowledgement", "delivery_pending", nil, presencecapture.ErrCommitUnresolved, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEligibleServerActivityPreview(t)
			other := addInactivePruneMember(t, f.ts, f.serverID, time.Now().UTC().Add(-60*24*time.Hour).Truncate(time.Microsecond))
			ids := []string{f.targetID, other}
			slices.Sort(ids)
			path := "/servers/" + f.serverID + "/member-prune/"
			w := f.do(http.MethodPost, path+"preview", `{"basis":"server_activity","period":"30d"}`)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var preview struct {
				ID string `json:"preview_id"`
			}
			testhelpers.ParseJSON(t, w, &preview)
			f.h.SetGraphPresenceCapture(&pruneCapture{db: f.ts.DB, captureErr: tc.captureErr, afterCommitErr: tc.afterCommitErr})
			body := `{"preview_id":"` + preview.ID + `","user_ids":["` + ids[1] + `","` + ids[0] + `"]}`
			confirmed := f.do(http.MethodPost, path+"confirm", body)
			require.Equal(t, http.StatusOK, confirmed.Code, confirmed.Body.String())
			assert.JSONEq(t, `{"preview_id":"`+preview.ID+`","status":"processing",
				"counts":{"`+tc.firstOutcome+`":1,"unconfirmed":1},
				"results":[{"user_id":"`+ids[0]+`","outcome":"`+tc.firstOutcome+`"},{"user_id":"`+ids[1]+`","outcome":"unconfirmed"}]}`, confirmed.Body.String())

			// Even with the failure cleared, replay must only read the receipt.
			f.h.SetGraphPresenceCapture(nil)
			replay := f.do(http.MethodPost, path+"confirm", body)
			require.Equal(t, http.StatusOK, replay.Code, replay.Body.String())
			assert.JSONEq(t, confirmed.Body.String(), replay.Body.String())
			for i, id := range ids {
				var remains bool
				require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id=$1 AND user_id=$2)`, f.serverID, id).Scan(&remains))
				assert.Equal(t, i == 1 || tc.firstRemains, remains, "membership for %s", id)
			}
		})
	}
}

func TestMemberPruneRechecksModeratorPermissionsAtClaimFenceAndReceipt(t *testing.T) {
	f := newEligibleServerActivityPreview(t)
	moderator := f.ts.CreateTestUser(t, "prunemod"+uuid.NewString()[:6])
	f.ts.AddMemberToServer(t, f.serverID, moderator.ID, "member")
	const both = rbac.PermKick | rbac.PermViewMemberActivity
	role := f.ts.CreateTestRole(t, f.serverID, "moderator", 2, int64(both))
	f.ts.AssignRoleToUser(t, f.serverID, moderator.ID, role)
	setPermissions := func(perms rbac.Permission) {
		t.Helper()
		_, err := f.ts.DB.Exec(`UPDATE roles SET permissions=$2 WHERE id=$1`, role, int64(perms))
		require.NoError(t, err)
	}
	_, do := managementRouter(t, f.ts, f.h, moderator.ID)
	path := "/servers/" + f.serverID + "/member-prune/"
	w := do(http.MethodPost, path+"preview", `{"basis":"server_activity","period":"30d"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var preview struct {
		ID string `json:"preview_id"`
	}
	testhelpers.ParseJSON(t, w, &preview)
	body := `{"preview_id":"` + preview.ID + `","user_ids":["` + f.targetID + `"]}`
	setPermissions(rbac.PermKick)
	require.Equal(t, http.StatusForbidden, do(http.MethodPost, path+"confirm", body).Code)
	require.Equal(t, http.StatusForbidden, do(http.MethodGet, path+preview.ID, "").Code)

	setPermissions(both)
	f.h.SetGraphPresenceCapture(&pruneCapture{db: f.ts.DB, beforeRemoval: func() { setPermissions(rbac.PermKick) }})
	require.Equal(t, http.StatusForbidden, do(http.MethodPost, path+"confirm", body).Code, "receipt must be withheld after a mid-batch permission change")
	setPermissions(both)
	status := do(http.MethodGet, path+preview.ID, "")
	require.Equal(t, http.StatusOK, status.Code, status.Body.String())
	assert.Contains(t, status.Body.String(), `"outcome":"skipped"`)
	var remains bool
	require.NoError(t, f.ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id=$1 AND user_id=$2)`, f.serverID, f.targetID).Scan(&remains))
	assert.True(t, remains)
}
