package users_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/erasureproof"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHistoryAuthority_AdmissionUsesRealProofAndDoesNotQueueLegacyErasure
// crosses the scoped operation through the production step-up, login-family,
// disablement, and presence-fence adapter. The Qualify fixture is intentionally
// synthetic: it isolates #859 admission mechanics from the #860 inventory
// qualification work that has its own integration matrix.
func TestHistoryAuthority_AdmissionUsesRealProofAndDoesNotQueueLegacyErasure(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	require.NoError(t, insertHistoryTrackingRow(t.Context(), db))

	actorID := testdb.CreateUser(t, db)
	const password = "HistoryAuthorityProof123!"
	hash, err := auth.HashPasswordWithParams(password, &auth.Argon2Params{
		Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32,
	})
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE users SET password_hash=$1 WHERE id=$2`, hash, actorID)
	require.NoError(t, err)

	ctx := testdb.ActorContext(context.Background(), t, db, actorID.String())
	actor, ok := loginfamily.AccessIdentityFromContext(ctx)
	require.True(t, ok)

	hub := websocket.NewHub(nil, nil)
	go hub.Run()
	t.Cleanup(hub.Shutdown)
	account := users.NewAccountService(db, logger.New("test"))
	account.SetRedis(redistest.Client(t))
	account.SetAudienceFence(hub)
	require.True(t, account.AudienceFenceWired(), "HistoryAuthority must refuse an unwired admission")

	service := &erasurehistory.Service{
		DB:      db,
		Journal: erasureproof.FencedJournal(t, db),
		Contract: erasurehistory.Contract{
			Realm: "authority-integration", Operator: "test operator", PolicyURL: "https://policy.example.test",
			CapabilityVersion: "2", DisclosureVersion: "2026-12-26", Key: make([]byte, 32),
		},
		Authority: users.HistoryAuthority{Account: account},
		Qualify: func(context.Context, *sql.Tx, uuid.UUID, erasurehistory.Snapshot) error {
			return nil
		},
	}

	preview, err := service.Preview(ctx, actor)
	require.NoError(t, err)
	review, err := service.Prepare(ctx, actor, erasurehistory.PrepareRequest{
		PreviewID: preview.PreviewID, Revision: preview.Revision,
		CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
		Action: erasurehistory.KeepEligible, OperationNonce: uuid.New(), ContextDecisions: []erasurehistory.Decision{},
	})
	require.NoError(t, err)
	require.NotEmpty(t, review.StatusSecret)

	request := erasurehistory.ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions,
	}
	request.Password = "wrong-password"
	_, err = service.Confirm(ctx, actor, request)
	require.ErrorIs(t, err, erasurehistory.ErrUnauthorized)
	assertHistoryAdmissionState(t, db, actorID, actor, review.OperationID, false)

	request.Password = password
	result, err := service.Confirm(ctx, actor, request)
	require.NoError(t, err)
	assert.Equal(t, string(erasurehistory.InProgress), result.State)
	assert.Equal(t, erasurehistory.KeepEligible, result.Action)
	assertHistoryAdmissionState(t, db, actorID, actor, review.OperationID, true)

	// Status is receipt-authorized only: it remains available after the actor
	// has been disabled and its family terminated, without a login context.
	status, err := service.Status(context.Background(), erasurehistory.StatusRequest{
		OperationID: review.OperationID, StatusSecret: review.StatusSecret,
	})
	require.NoError(t, err)
	assert.Equal(t, string(erasurehistory.InProgress), status.State)
	assert.Equal(t, erasurehistory.KeepEligible, status.Action)
}

func insertHistoryTrackingRow(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `INSERT INTO erasure_history_tracking(id) VALUES(true)`)
	return err
}

func assertHistoryAdmissionState(
	t *testing.T, db *sql.DB, actorID uuid.UUID, actor loginfamily.AccessIdentity, operationID uuid.UUID, admitted bool,
) {
	t.Helper()
	var disabled bool
	require.NoError(t, db.QueryRow(`SELECT disabled FROM users WHERE id=$1`, actorID).Scan(&disabled))
	assert.Equal(t, admitted, disabled)

	var terminal bool
	require.NoError(t, db.QueryRow(`SELECT terminal_at IS NOT NULL FROM login_families f
		JOIN login_family_sids s ON s.family_id=f.family_id AND s.user_id=f.user_id
		WHERE s.user_id=$1 AND s.sid=$2`, actorID, actor.SID).Scan(&terminal))
	assert.Equal(t, admitted, terminal)

	var legacyJobs, scopedJobs int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM account_erasure_jobs WHERE user_id=$1`, actorID).Scan(&legacyJobs))
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM erasure_history_jobs WHERE operation_id=$1`, operationID).Scan(&scopedJobs))
	assert.Zero(t, legacyJobs, "scoped admission must never enqueue the legacy user-deletion job")
	if admitted {
		assert.Equal(t, 1, scopedJobs)
	} else {
		assert.Zero(t, scopedJobs)
	}
}
