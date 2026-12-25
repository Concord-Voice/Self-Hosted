package privacy_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/privacy"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// A queued erasure has committed its job and disabled the account, so its
// email confirmation is consumed (Commit) exactly as for a finished erasure.
// Releasing it would return a used link to pending for another erasure.
func TestEraseAccount_QueuedErasureCommitsEmailConfirmation(t *testing.T) {
	rdb := redistest.Client(t)
	const recipient = "unverified@example.test"
	familyID := uuid.NewString()
	stub := &stubAccountDeleter{
		emailUnverified: true,
		err:             errors.Join(users.ErrErasureQueued, errors.New("batch failed")),
		emailPrepared: users.EmailErasureConfirmation{
			Recipient: recipient, FamilyID: familyID, CredentialEpoch: "test", OwnedServerIDs: []string{},
		},
	}
	h := privacy.NewHandler(stub, rdb, logger.New("test"))
	userID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("queued-email-user")).String()
	binding := privacy.EmailConfirmationBinding{Recipient: recipient, UserID: userID, FamilyID: familyID, CredentialEpoch: "test", OwnedServerIDs: []string{}}
	store := privacy.NewEmailConfirmationStore(rdb)
	intent, err := store.Issue(context.Background(), binding)
	require.NoError(t, err)

	c, w := newTestContext(t, fmt.Sprintf(`{"password":"p","confirmed_owned_server_ids":[],"email_confirmation":{"request_id":"%s","token":"%s"}}`, intent.RequestID, intent.Token), "queued-email-user")
	h.EraseAccount(c)

	require.True(t, stub.called)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	_, err = store.Claim(context.Background(), intent.RequestID, intent.Token, binding)
	require.ErrorIs(t, err, privacy.ErrEmailConfirmationStale, "a queued erasure must consume its email confirmation")
	exists, err := rdb.Exists(context.Background(), "account_erase_email:"+intent.RequestID).Result()
	require.NoError(t, err)
	assert.Zero(t, exists, "Commit deletes the intent; a claim left held would keep it")
}
