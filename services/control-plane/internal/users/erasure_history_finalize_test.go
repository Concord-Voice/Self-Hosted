package users_test

import (
	"context"
	"testing"

	eh "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Exercise the actual handoff, terminal account transaction and receipt
// lookup. Consumer assertions must survive the loss of the login family.
func TestFinalizeHistoryRequiresCommittedContentAndScrubsSubject(t *testing.T) {
	for _, hold := range []bool{false, true} {
		name := "retired"
		if hold {
			name = "scoped hold"
		}
		t.Run(name, func(t *testing.T) {
			db, _ := testdb.SetupTestDB(t)
			require.NoError(t, insertHistoryTrackingRow(context.Background(), db))
			subject := testdb.CreateUser(t, db)
			_, err := db.Exec(`INSERT INTO presence_history
    (id,sender_id,category,payload_version,payload,started_at,recorded_at,expires_at)
    VALUES($1,$2,'custom_text',1,'{}',now(),now(),now()+interval '1 hour')`, uuid.New(), subject)
			require.NoError(t, err)
			// A replaced avatar whose object the reclaimer has already deleted
			// leaves a retired record and no exclusion.
			_, err = db.Exec(`INSERT INTO media_files (uploader_id, file_type, media_tier, mime_type, file_size, storage_key, profile_slot, deleted_at)
    VALUES($1::uuid,'photo',1,'image/png',1,'avatars/'||$1::uuid::text||'/'||gen_random_uuid(),'avatar',now())`, subject)
			require.NoError(t, err)
			service := workerAdapterService(t, db)
			ctx, r, lease := reviewedWorkerAdapterOperation(t, db, subject, service)
			account := users.NewAccountService(db, nil)
			done, err := service.Advance(ctx, lease, nil)
			require.NoError(t, err)
			require.True(t, done)
			require.ErrorIs(t, account.FinalizeHistory(ctx, service, r.OperationID), eh.ErrConflict)
			require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM users WHERE id=$1 AND disabled`, subject))
			work, err := service.ClaimContent(ctx, uuid.New())
			require.NoError(t, err)
			for i := 0; i < 8; i++ {
				done, err = service.AdvanceContent(ctx, work)
				require.NoError(t, err)
				if done {
					break
				}
			}
			require.True(t, done)
			if hold {
				_, err = db.Exec(`INSERT INTO erasure_history_holds(hold_id,operation_id,kind,item_id,basis,custodian,review_at)
      VALUES($1,$2,'account',$3,'fixture','test operator',now()+interval '1 day')`, uuid.New(), r.OperationID, subject)
				require.NoError(t, err)
				require.ErrorIs(t, account.FinalizeHistory(ctx, service, r.OperationID), eh.ErrConflict)
				require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM users WHERE id=$1 AND disabled`, subject))
				require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_operations WHERE operation_id=$1 AND NOT active_done AND subject_id IS NOT NULL`, r.OperationID))
				return
			}
			require.NoError(t, account.FinalizeHistory(ctx, service, r.OperationID))
			require.NoError(t, account.FinalizeHistory(ctx, service, r.OperationID))
			require.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM users WHERE id=$1`, subject))
			require.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM presence_history WHERE sender_id=$1`, subject))
			require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_operations WHERE operation_id=$1
    AND subject_id IS NULL AND binding IS NULL AND family_id IS NULL AND manifest IS NULL`, r.OperationID))
			require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_outbox
    WHERE operation_id=$1 AND event='replay' AND event_key='active_complete'`, r.OperationID))
			outcome, err := service.Status(context.Background(), eh.StatusRequest{OperationID: r.OperationID, StatusSecret: r.StatusSecret})
			require.NoError(t, err)
			require.Equal(t, eh.Completed, outcome.State)
			require.True(t, outcome.ActiveDone)
			require.False(t, outcome.DeliveryDone)
			require.False(t, outcome.StorageDone)
		})
	}
}
