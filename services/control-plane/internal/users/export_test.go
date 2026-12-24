package users

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
)

// KeyResetSessionDisconnectorForTest is the test-only destructive-reset
// session termination seam.
type KeyResetSessionDisconnectorForTest interface {
	DisconnectUser(uuid.UUID)
	loginfamily.FamilyCloser
}

// SetKeyResetSessionDisconnectorForTest installs a deterministic session
// termination test double.
func SetKeyResetSessionDisconnectorForTest(h *Handler, disconnector KeyResetSessionDisconnectorForTest) {
	h.sessionDisconnector = disconnector
}

// SetErasureFamilyCloserForTest replaces the post-commit erasure family fence.
func SetErasureFamilyCloserForTest(s *AccountService, closer loginfamily.FamilyCloser) {
	s.familyCloser = closer
}

// ReclaimErasedMediaForTest exposes the post-commit object-storage reclamation
// so a test can drive it with an already-cancelled parent context.
//
// Exercised directly rather than through DeleteAccount because the window this
// guards is unreachable from outside: cancelling BEFORE the call fails
// BeginTx (no erasure, nothing to reclaim), and cancelling DURING it means
// racing a commit. The unit is what carries the detachment, so the unit is what
// the test drives.
func ReclaimErasedMediaForTest(
	ctx context.Context, s *AccountService, tier1, tier2 []media.BlobRef,
) {
	s.reclaimErasedMedia(ctx, "", false, erasedMedia{tier1: tier1, tier2: tier2})
}

// SkipBindingPreCheckForTest replaces ReplaceMyKeys' pool pre-check with a
// no-op until the test ends, so only the transaction's check can refuse.
func SkipBindingPreCheckForTest(t testing.TB) {
	saved := preCheckBinding
	preCheckBinding = func(context.Context, *sql.DB, string) error { return nil }
	t.Cleanup(func() { preCheckBinding = saved })
}

// MaxInlineResendLen exposes the inline re-send length bound to the boundary test.
var MaxInlineResendLen = maxInlineResendLen
