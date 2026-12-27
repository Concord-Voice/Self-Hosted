package erasurehistory

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManifestValidForDrainRejectsChangedFrozenInventory(t *testing.T) {
	user := uuid.New()

	tests := []struct {
		name   string
		mutate func(*manifest)
	}{
		{
			name: "requires a reviewed preview",
			mutate: func(m *manifest) {
				m.PreviewID = ""
			},
		},
		{
			name: "binds the disclosed snapshot revision",
			mutate: func(m *manifest) {
				m.Snapshot.Revision = "changed"
			},
		},
		{
			name: "requires every revision-vector domain",
			mutate: func(m *manifest) {
				delete(m.Revisions, uuid.Nil)
			},
		},
		{
			name: "rejects negative writer revisions",
			mutate: func(m *manifest) {
				m.Revisions[user] = -1
			},
		},
		{
			name: "requires the exact retirement decision",
			mutate: func(m *manifest) {
				m.Decisions[0].Revision = "different"
			},
		},
		{
			name: "does not retire a group direct message",
			mutate: func(m *manifest) {
				m.Snapshot.Contexts[0].Group = true
				refreshDrainManifest(m)
			},
		},
		{
			name: "does not accept a noncanonical context revision",
			mutate: func(m *manifest) {
				m.Snapshot.Contexts[0].Revision = "changed"
				m.Snapshot.Revision = snapshotFingerprint(m.Snapshot)
			},
		},
		{
			name: "rejects a duplicate context even with a matching fingerprint",
			mutate: func(m *manifest) {
				m.Snapshot.Contexts = append(m.Snapshot.Contexts, m.Snapshot.Contexts[0])
				refreshDrainManifest(m)
			},
		},
		{
			name: "rejects an unknown context effect",
			mutate: func(m *manifest) {
				m.Snapshot.Contexts[0].Effect = "unknown"
				refreshDrainManifest(m)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := validDrainManifest(user)
			tt.mutate(&m)
			assert.False(t, m.validForDrain(user))
		})
	}
}

func TestManifestValidForDrainAcceptsExactReviewedRetirement(t *testing.T) {
	user := uuid.New()
	assert.True(t, validDrainManifest(user).validForDrain(user))
}

func validDrainManifest(user uuid.UUID) manifest {
	item := Context{
		Kind:          contextKindDM,
		ID:            uuid.New(),
		Effect:        effectRetire,
		CreatorID:     user,
		Personal:      true,
		SubjectMember: true,
		Members:       []uuid.UUID{user},
	}
	item.Revision = contextFingerprint(item)
	snap := Snapshot{Contexts: []Context{item}}
	snap.Revision = snapshotFingerprint(snap)
	m := manifest{
		Snapshot:   snap,
		Generation: uuid.New(),
		Decisions:  []Decision{{ContextID: item.ID, Revision: item.Revision, ApproveRetirement: true}},
		PreviewID:  "reviewed-preview",
		Revisions:  make(map[uuid.UUID]int64),
	}
	for _, id := range domains(user, snap) {
		m.Revisions[uuid.MustParse(id)] = 0
	}
	return m
}

func refreshDrainManifest(m *manifest) {
	for i := range m.Snapshot.Contexts {
		m.Snapshot.Contexts[i].Revision = contextFingerprint(m.Snapshot.Contexts[i])
	}
	m.Snapshot.Revision = snapshotFingerprint(m.Snapshot)
	m.Decisions[0].Revision = m.Snapshot.Contexts[0].Revision
}

func TestHistoryWorkerUnavailableCannotReportProgress(t *testing.T) {
	s := &Service{}
	_, err := s.Claim(t.Context(), uuid.Nil)
	require.ErrorIs(t, err, ErrInvalid)
	_, err = s.Claim(t.Context(), uuid.New())
	require.ErrorIs(t, err, ErrUnavailable)
	done, err := s.Advance(t.Context(), Lease{}, nil)
	require.ErrorIs(t, err, ErrUnavailable)
	require.False(t, done)
	expired, err := s.ExpirePending(t.Context())
	require.ErrorIs(t, err, ErrUnavailable)
	require.False(t, expired)
}

func TestHistoryAdvanceRequiresRevocationAndRecordedContext(t *testing.T) {
	f := newDMAudienceFixture(t)
	r := prepare(t, f.operationFixture)
	// The fixture authority records the request without disabling the
	// subject, simulating an incomplete handoff from admission.
	_, err := f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
		OperationID: r.OperationID, OperationNonce: r.OperationNonce, Action: r.Action,
		ReviewRevision: r.ReviewRevision, ContextDecisions: r.ContextDecisions, Password: "proof",
	})
	require.NoError(t, err)
	lease, err := f.service.Claim(f.ctx, uuid.New())
	require.NoError(t, err)
	_, err = f.service.Advance(f.ctx, lease, nil)
	require.ErrorIs(t, err, ErrConflict)

	_, err = f.db.Exec(`UPDATE users SET disabled=true,disabled_reason='account_erasure',disabled_at=NOW() WHERE id=$1`, f.actor.UserID)
	require.NoError(t, err)
	_, err = f.service.Advance(f.ctx, lease, nil)
	require.ErrorIs(t, err, ErrUnavailable, "pending work requires a transition")
	_, err = f.service.Advance(f.ctx, lease, func(context.Context, *sql.Tx, uuid.UUID, uuid.UUID, Context) error { return ErrLimited })
	require.ErrorIs(t, err, ErrLimited)

	_, err = f.db.Exec(`UPDATE erasure_history_contexts SET epoch=epoch+1 WHERE operation_id=$1 AND context_id=$2`, r.OperationID, f.conversation)
	require.NoError(t, err)
	_, err = f.service.Advance(f.ctx, lease, nil)
	require.ErrorIs(t, err, ErrConflict, "a drifted epoch invalidates the recorded context")
	var progressed bool
	require.NoError(t, f.db.QueryRow(`SELECT EXISTS(SELECT FROM erasure_history_contexts WHERE operation_id=$1 AND completed_at IS NOT NULL)
	    OR EXISTS(SELECT FROM erasure_history_outbox WHERE operation_id=$1 AND event='content_handoff')`, r.OperationID).Scan(&progressed))
	require.False(t, progressed)
}
