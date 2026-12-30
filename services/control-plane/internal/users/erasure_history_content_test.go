package users_test

import (
	"context"
	eh "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestHistoryContentThroughAccountRemoval(t *testing.T) {
	for _, action := range []eh.Action{eh.KeepEligible, eh.PurgeAuthored} {
		t.Run(string(action), func(t *testing.T) {
			db, _ := testdb.SetupTestDB(t)
			require.NoError(t, insertHistoryTrackingRow(context.Background(), db))
			subject, peer := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
			_, channel := workerAdapterServer(t, db, peer, subject)
			post, quote := uuid.New(), uuid.New()
			_, err := db.Exec(`INSERT INTO messages(id,channel_id,user_id,content,key_version,pinned_at,pinned_by,expires_at)
 VALUES($1,$2,$3,'channel ciphertext',1,now(),$4,NULL)`, post, channel, subject, peer)
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO messages(id,channel_id,user_id,content,key_version,reply_to_id)
 VALUES($1,$2,$3,'independent quotation',1,$4)`, quote, channel, peer, post)
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO media_files(uploader_id,file_type,media_tier,key_version,channel_id,mime_type,file_size,storage_key,deleted_at)
 VALUES($1,'file',2,1,$2,'application/octet-stream',1,'deleted-attachment',now())`, subject, channel)
			require.NoError(t, err)
			room := historyDMFixture(t, db, subject, subject, peer)
			msg, reply := uuid.New(), uuid.New()
			_, err = db.Exec(`INSERT INTO dm_messages(id,conversation_id,user_id,content,key_version,pinned_at,pinned_by,held_expires_at)
 VALUES($1,$3,$4,'original ciphertext',1,now(),$5,now()+interval '3 days'),
       ($2,$3,$5,'peer ciphertext',1,now(),$4,now()+interval '3 days')`, msg, reply, room, subject, peer)
			require.NoError(t, err)
			history := workerAdapterService(t, db)
			ctx, review, lease := reviewedWorkerAdapterChoice(t, db, subject, history, action)
			account, resolver := workerAdapterAccount(t, db)
			for _, want := range []bool{false, false, false, true} {
				done, err := account.AdvanceHistory(ctx, history, lease, resolver)
				require.NoError(t, err)
				require.Equal(t, want, done)
			}
			// A second hold must continue to isolate this specific item.
			for i := 0; i < 2; i++ {
				_, err = db.Exec(`INSERT INTO erasure_history_holds(operation_id,kind,item_id,basis,custodian,review_at)
 VALUES($1,'dm',$2,'test','fixture',now()+interval '1 day')`, review.OperationID, msg)
				require.NoError(t, err)
			}
			work, err := history.ClaimContent(ctx, uuid.New())
			require.NoError(t, err)
			done, err := history.AdvanceContent(ctx, work)
			require.NoError(t, err)
			require.False(t, done)
			// The channel batch must progress while the DM is held.
			require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_content_progress WHERE operation_id=$1 AND item_id=$2`, review.OperationID, post))
			done, err = history.AdvanceContent(ctx, work)
			require.NoError(t, err)
			require.False(t, done)
			require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_operations WHERE operation_id=$1 AND state='restricted'`, review.OperationID))
			for i := 0; i < 2; i++ {
				require.Zero(t, countHistoryRows(t, db, `SELECT count(*) WHERE erasure_history_can_read('dm',$1,$2)`, msg, peer))
				_, err = db.Exec(`UPDATE erasure_history_holds SET released_at=clock_timestamp()
 WHERE hold_id=(SELECT hold_id FROM erasure_history_holds WHERE item_id=$1 AND released_at IS NULL LIMIT 1)`, msg)
				require.NoError(t, err)
			}
			work, err = history.ClaimContent(ctx, uuid.New())
			require.NoError(t, err)
			for i := 0; i < 6 && !done; i++ {
				done, err = history.AdvanceContent(ctx, work)
				require.NoError(t, err)
			}
			require.True(t, done)
			// A deleted attachment blocks only until its object is gone.
			require.ErrorIs(t, account.FinalizeHistory(ctx, history, review.OperationID), eh.ErrConflict)
			_, err = db.Exec(`UPDATE media_files SET blob_reaped_at=now() WHERE uploader_id=$1`, subject)
			require.NoError(t, err)
			require.NoError(t, account.FinalizeHistory(ctx, history, review.OperationID))
			require.NoError(t, history.PreserveLimits(ctx, review.OperationID))
			require.NoError(t, history.PreserveLimits(ctx, review.OperationID))
			require.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM users WHERE id=$1`, subject))
			require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_conversations WHERE id=$1 AND history_read_only AND creator_departed AND created_by IS NULL`, room))
			require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_messages WHERE id=$1 AND user_id=$2 AND content='peer ciphertext' AND pinned_at IS NOT NULL AND pinned_by IS NULL AND held_expires_at IS NOT NULL`, reply, peer))
			require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM messages WHERE id=$1 AND user_id=$2 AND content='independent quotation'`, quote, peer))
			if action == eh.KeepEligible {
				require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM messages WHERE id=$1 AND user_id IS NULL AND author_deleted AND content='channel ciphertext' AND pinned_at IS NOT NULL AND erasure_history_can_read('channel',id,$2)`, post, peer))
				require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM messages WHERE id=$1 AND reply_to_id=$2`, quote, post))
			} else {
				require.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM messages WHERE id=$1`, post))
				require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM messages WHERE id=$1 AND reply_to_id IS NULL`, quote))
			}
			if action == eh.PurgeAuthored {
				require.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_messages WHERE id=$1`, msg))
				require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_item_audience_limits WHERE kind='dm' AND item_id=$1 AND deny_all`, msg))
			} else {
				require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_messages WHERE id=$1 AND author_deleted AND user_id IS NULL AND content='original ciphertext' AND pinned_by=$2 AND held_expires_at IS NOT NULL AND erasure_history_can_read('dm',id,$2)`, msg, peer))
				require.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_item_audience_limits a JOIN erasure_history_item_audience_viewers v USING(audience_id) WHERE a.kind='dm' AND a.item_id=$1 AND v.viewer_id=$2`, msg, peer))
				_, err = db.Exec(`UPDATE dm_participants SET joined_at=clock_timestamp() WHERE conversation_id=$1 AND user_id=$2`, room, peer)
				require.NoError(t, err)
				require.Zero(t, countHistoryRows(t, db, `SELECT count(*) WHERE erasure_history_can_read('dm',$1,$2)`, msg, peer))
				require.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_item_audience_viewers JOIN erasure_history_item_audience_limits USING(audience_id) WHERE viewer_id=$1 AND kind='dm'`, peer))
			}
		})
	}
}
