package erasurehistory

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestHistoryPreviewWithUnresolvedInventoryOffersNoAction(t *testing.T) {
	f := newOperationFixture(t)
	user := f.actor.UserID
	peer := testdb.CreateUser(t, f.db)
	for _, item := range []struct {
		personal bool
		members  []uuid.UUID
	}{
		{false, nil}, // The creator remains associated with an empty conversation.
		{false, []uuid.UUID{user}},
		{true, []uuid.UUID{user, peer}},
		{false, []uuid.UUID{peer}},
	} {
		id := uuid.New()
		_, err := f.db.Exec(`INSERT INTO dm_conversations(id,created_by,is_personal) VALUES ($1,$2,$3)`, id, user, item.personal)
		require.NoError(t, err)
		for _, member := range item.members {
			_, err = f.db.Exec(`INSERT INTO dm_participants(conversation_id,user_id) VALUES ($1,$2)`, id, member)
			require.NoError(t, err)
		}
	}
	server, channel := uuid.New(), uuid.New()
	_, err := f.db.Exec(`INSERT INTO servers(id,name,owner_id) VALUES($1,'inventory',$2)`, server, user)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO server_members(server_id,user_id) VALUES($1,$2)`, server, user)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO channels(id,server_id,name,type) VALUES($1,$2,'pending','text')`, channel, server)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO channel_initial_key_distributions(channel_id,creator_id) VALUES($1,$2)`, channel, user)
	require.NoError(t, err)
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	require.Empty(t, preview.AllowedActions)
	require.ElementsMatch(t, []string{"empty-context", "last-participant", "private-unproven", "former-creator", "history-unproven", "incomplete-initial-key-distribution"}, preview.Blockers)
	require.Len(t, preview.ContextEffects, 1)
	require.Equal(t, server, preview.ContextEffects[0].ContextID)
	require.Equal(t, effectTransfer, preview.ContextEffects[0].Effect)
}

func TestHistoryInventoryRefusesPartialResults(t *testing.T) {
	t.Run("context limit", func(t *testing.T) {
		f := newOperationFixture(t)
		_, err := f.db.Exec(`INSERT INTO dm_conversations(created_by) SELECT $1 FROM generate_series(1,$2::int)`, f.actor.UserID, MaxContexts+1)
		require.NoError(t, err)
		preview, err := f.service.Preview(f.ctx, f.actor)
		require.ErrorIs(t, err, ErrUnavailable)
		require.Empty(t, preview.PreviewID)
	})
	t.Run("identity-bound message", func(t *testing.T) {
		f := newDMAudienceFixture(t)
		_, err := f.db.Exec(`UPDATE dm_messages SET type='user',e2ee_format='message-v1',request_fingerprint=$2 WHERE id=$1`, f.message, make([]byte, 32))
		require.NoError(t, err)
		_, err = f.service.Preview(f.ctx, f.actor)
		require.ErrorIs(t, err, ErrUnavailable)
	})
	t.Run("oversized audience staging", func(t *testing.T) {
		f := newDMAudienceFixture(t)
		_, err := f.db.Exec(`INSERT INTO dm_messages(conversation_id,user_id,content,key_version)
			SELECT $1,$2,'item',1 FROM generate_series(1,$3::int)`, f.conversation, f.actor.UserID, maxItems)
		require.NoError(t, err)
		preview, err := f.service.Preview(f.ctx, f.actor)
		require.NoError(t, err)
		_, err = f.service.Prepare(f.ctx, f.actor, PrepareRequest{
			PreviewID: preview.PreviewID, Revision: preview.Revision, CapabilityVersion: preview.CapabilityVersion,
			DisclosureVersion: preview.DisclosureVersion, Action: KeepEligible, OperationNonce: uuid.New(), ContextDecisions: []Decision{},
		})
		require.ErrorIs(t, err, ErrUnavailable)
		var persisted bool
		require.NoError(t, f.db.QueryRow(`SELECT EXISTS(SELECT FROM erasure_history_items) OR EXISTS(SELECT FROM erasure_history_operations)`).Scan(&persisted))
		require.False(t, persisted, "staging must roll back the whole snapshot")
	})
}

// An account that final removal would refuse must be refused before admission.
func TestHistoryRefusesOutstandingAccountObligations(t *testing.T) {
	f := newOperationFixture(t)
	// A key row that was never enrolled is no obligation.
	_, err := f.db.Exec(`INSERT INTO account_key_bindings(user_id,status) VALUES($1,'unenrolled')`, f.actor.UserID)
	require.NoError(t, err)
	r := prepare(t, f)
	_, err = f.db.Exec(`INSERT INTO feedback_screenshot_uploads(object_key,user_id,size_bytes,state,put_completed,published,expires_at)
 VALUES(gen_random_uuid(),$1,1,'pinned',TRUE,TRUE,now())`, f.actor.UserID)
	require.NoError(t, err)
	_, err = f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
		OperationID: r.OperationID, OperationNonce: r.OperationNonce, Action: r.Action,
		ReviewRevision: r.ReviewRevision, ContextDecisions: []Decision{}, Password: "proof",
	})
	require.ErrorIs(t, err, ErrConflict)
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	require.Empty(t, preview.AllowedActions)
	require.Equal(t, []string{"account-obligation"}, preview.Blockers)
}

func TestNoEmailAccountNeedsNoMailer(t *testing.T) {
	f := newOperationFixture(t)
	_, err := f.db.Exec(`UPDATE users SET email=NULL, email_verified=false WHERE id=$1`, f.actor.UserID)
	require.NoError(t, err)
	f.service.Mailer = nil
	prepare(t, f)
}

func TestHistoryReadinessMustSurviveReview(t *testing.T) {
	f := newOperationFixture(t)
	_, err := f.db.Exec(`UPDATE users SET email_verified=false WHERE id=$1`, f.actor.UserID)
	require.NoError(t, err)
	r := prepare(t, f)
	f.service.Mailer = nil
	_, err = f.service.Preview(f.ctx, f.actor)
	require.ErrorIs(t, err, ErrUnavailable)
	_, err = f.service.Review(f.ctx, f.actor)
	require.ErrorIs(t, err, ErrUnavailable)
	f.service.Mailer = testMailer{}
	f.service.Qualify = func(context.Context, *sql.Tx, uuid.UUID, Snapshot) error { return ErrUnavailable }
	_, err = f.service.Preview(f.ctx, f.actor)
	require.ErrorIs(t, err, ErrUnavailable)
	_, err = f.service.Review(f.ctx, f.actor)
	require.ErrorIs(t, err, ErrUnavailable)
	require.NoError(t, f.service.Cancel(f.ctx, f.actor, CancelRequest{OperationID: r.OperationID}))
}
