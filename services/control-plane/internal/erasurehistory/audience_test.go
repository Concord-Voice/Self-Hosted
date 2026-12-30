package erasurehistory

import (
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type dmAudienceFixture struct {
	operationFixture
	conversation uuid.UUID
	message      uuid.UUID
	peer         uuid.UUID
	hidden       uuid.UUID
}

func newDMAudienceFixture(t *testing.T) dmAudienceFixture {
	t.Helper()
	f := newOperationFixture(t)
	peer := testdb.CreateUser(t, f.db)
	hidden := testdb.CreateUser(t, f.db)
	conversation := uuid.New()
	_, err := f.db.Exec(`INSERT INTO dm_conversations(id,is_group,created_by) VALUES ($1,true,$2)`, conversation, f.actor.UserID)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO dm_participants(conversation_id,user_id) VALUES($1,$2),($1,$3),($1,$4)`, conversation, f.actor.UserID, peer, hidden)
	require.NoError(t, err)
	for _, viewer := range []uuid.UUID{f.actor.UserID, peer, hidden} {
		_, err = f.db.Exec(`INSERT INTO dm_channel_keys(conversation_id,user_id,wrapped_key,key_version) VALUES($1,$2,'fixture-key',1)`, conversation, viewer)
		require.NoError(t, err)
	}
	message := uuid.New()
	_, err = f.db.Exec(`INSERT INTO dm_messages(id,conversation_id,user_id,content,key_version,e2ee_format) VALUES($1,$2,$3,'fixture',1,NULL)`, message, conversation, f.actor.UserID)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO dm_message_hidden_ranges(user_id,conversation_id,hidden_from,hidden_to) VALUES($1,$2,$3,$4)`, hidden, conversation, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	require.NoError(t, err)
	return dmAudienceFixture{f, conversation, message, peer, hidden}
}

func canReadDM(t *testing.T, f dmAudienceFixture, viewer uuid.UUID) bool {
	t.Helper()
	var allowed bool
	require.NoError(t, f.db.QueryRow(`SELECT erasure_history_can_read('dm',$1,$2)`, f.message, viewer).Scan(&allowed))
	return allowed
}

func departedDM(t *testing.T, f dmAudienceFixture) bool {
	t.Helper()
	var departed bool
	require.NoError(t, f.db.QueryRow(`SELECT erasure_history_departed('dm',$1)`, f.message).Scan(&departed))
	return departed
}

func TestDMAudienceAdmissionPreservesOnlyEligiblePeerForKeep(t *testing.T) {
	f := newDMAudienceFixture(t)
	assert.True(t, canReadDM(t, f, f.peer), "no candidate effect may narrow ordinary reads")
	assert.False(t, departedDM(t, f))

	review := prepareForAction(t, f.operationFixture, KeepEligible)
	confirmReady(t, f.operationFixture, review)

	assert.True(t, canReadDM(t, f, f.peer))
	assert.False(t, canReadDM(t, f, f.hidden), "a hidden-range viewer cannot gain a historical grant")
	assert.False(t, canReadDM(t, f, uuid.New()), "a later viewer cannot gain history")
	assert.True(t, departedDM(t, f))
}

func TestDMAudiencePurgeDeniesAuthoredHistoryToEveryViewer(t *testing.T) {
	f := newDMAudienceFixture(t)
	review := prepareForAction(t, f.operationFixture, PurgeAuthored)
	confirmReady(t, f.operationFixture, review)

	assert.False(t, canReadDM(t, f, f.peer))
	assert.False(t, canReadDM(t, f, f.hidden))
	assert.False(t, canReadDM(t, f, uuid.New()))
	assert.True(t, departedDM(t, f))
}

func TestDMDepartureRevokesGrantPermanentlyAcrossRejoin(t *testing.T) {
	f := newDMAudienceFixture(t)
	review := prepareForAction(t, f.operationFixture, KeepEligible)
	confirmReady(t, f.operationFixture, review)
	require.True(t, canReadDM(t, f, f.peer))

	_, err := f.db.Exec(`DELETE FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, f.conversation, f.peer)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO dm_participants(conversation_id,user_id) VALUES($1,$2)`, f.conversation, f.peer)
	require.NoError(t, err)
	assert.False(t, canReadDM(t, f, f.peer), "later membership/key material must not restore history")
}

func TestDMMembershipWriterInvalidatesPreparedReview(t *testing.T) {
	f := newDMAudienceFixture(t)
	review := prepareForAction(t, f.operationFixture, KeepEligible)
	_, err := f.db.Exec(`DELETE FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, f.conversation, f.peer)
	require.NoError(t, err)

	_, err = f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	})
	require.ErrorIs(t, err, ErrConflict)
}

func TestAdmittedKeepDMAudienceStillHonorsMessageExpiry(t *testing.T) {
	f := newDMAudienceFixture(t)
	_, err := f.db.Exec(`UPDATE dm_messages SET expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1`, f.message)
	require.NoError(t, err)
	review := prepareForAction(t, f.operationFixture, KeepEligible)
	confirmReady(t, f.operationFixture, review)
	require.True(t, canReadDM(t, f, f.peer))
	require.Eventually(t, func() bool { return !canReadDM(t, f, f.peer) }, 5*time.Second, 25*time.Millisecond, "a retained historical grant cannot outlive the message expiry")
}
