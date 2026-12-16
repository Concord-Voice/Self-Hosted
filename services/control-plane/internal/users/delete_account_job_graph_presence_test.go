package users

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// subjectRecordingCapture records the Subject the final step hands the
// graph-presence capture and commits like the real Complete.
type subjectRecordingCapture struct{ subjects []presencecapture.Subject }

func (c *subjectRecordingCapture) WithGatedTx(context.Context, presencecapture.Subject, func(*sql.Tx) error) error {
	panic("erasure must not call WithGatedTx; it is already gated")
}

func (c *subjectRecordingCapture) CaptureInTx(_ context.Context, _ *sql.Tx, subject presencecapture.Subject) (presencecapture.Plan, error) {
	c.subjects = append(c.subjects, subject)
	return nil, nil
}

func (c *subjectRecordingCapture) Complete(_ context.Context, tx *sql.Tx, _ presencecapture.Plan) error {
	return tx.Commit()
}

func (c *subjectRecordingCapture) Abandon(presencecapture.Plan, presencecapture.Cause) {}

// TestErasureJobGraphPresenceReachesServersLeftInEarlierBatches: the request
// stores the graph-presence audience, and the final step hands it to the
// capture, so the co-members of a server the job left in an earlier batch are
// reconciled. An account that shows no Custom Status stores none.
func TestErasureJobGraphPresenceReachesServersLeftInEarlierBatches(t *testing.T) {
	for _, tc := range []struct {
		name       string
		customText sql.NullString
		wantPrior  bool
	}{
		{"custom status shown", sql.NullString{String: "busy", Valid: true}, true},
		{"no custom status", sql.NullString{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, cleanup := testdb.SetupTestDB(t)
			t.Cleanup(cleanup)
			owner, erased, peer := testdb.CreateUser(t, db), testdb.CreateUser(t, db), testdb.CreateUser(t, db)
			testdb.CreateUser(t, db) // an unrelated account stays out of the audience
			seedKeyedServer(t, db, owner, []uuid.UUID{erased, peer}, 3)
			_, err := db.Exec(`INSERT INTO user_presence_settings (user_id, custom_text_tier, custom_text) VALUES ($1, 2, $2)`,
				erased, tc.customText)
			require.NoError(t, err)

			service := newFencedAccountService(t, db)
			capture := &subjectRecordingCapture{}
			service.SetGraphPresenceCapture(capture)
			ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
			require.NoError(t, service.enqueueAccountErasure(ctx,
				AccountErasureRequest{Actor: loginfamilyIdentityForTest(ctx, erased), testBypassProof: true}, nil))
			_, err = service.runErasureEnumeration(context.Background(), erased, nil)
			require.NoError(t, err)
			stat, err := service.runErasureFenceBatch(context.Background(), erased)
			require.NoError(t, err)
			require.Equal(t, 3, stat.Channels)
			var members int
			require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM server_members WHERE user_id = $1`, erased).Scan(&members))
			require.Zero(t, members, "the batch left the server before the final capture")

			require.NoError(t, service.RunAccountErasureJob(context.Background(), erased))
			require.Equal(t, 0, countUsers(t, db, erased))
			require.Len(t, capture.subjects, 1)
			subject := capture.subjects[0]
			assert.Equal(t, erased, subject.Principal)
			if tc.wantPrior {
				assert.ElementsMatch(t, []uuid.UUID{owner, peer}, subject.PriorAudience,
					"the capture receives the co-members of the server left in the earlier batch")
			} else {
				assert.Empty(t, subject.PriorAudience)
			}
		})
	}
}
