package users

import (
	"context"
	"database/sql"

	eh "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/google/uuid"
)

// FinalizeHistory is a scoped worker boundary. The legacy user deletion
// transaction also retires conversations and uploads and cannot run here.
func (s *AccountService) FinalizeHistory(ctx context.Context, history *eh.Service, op uuid.UUID) error {
	if s == nil || history == nil || s.db == nil || history.DB != s.db {
		return eh.ErrUnavailable
	}
	return history.FinalizeActive(ctx, op, lockHistoryAccount, removeHistoryAccount)
}

func lockHistoryAccount(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
	_, authority, err := lockErasureSubjects(ctx, tx, id.String(), nil)
	if err != nil {
		return err
	}
	// Check for outstanding obligations whose handling requires the original
	// audience or a provider-specific transfer. Never clean them by cascade.
	var pending bool
	err = tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT FROM presence_active_pending_plans WHERE user_id=$1)
 OR EXISTS(SELECT FROM voice_participants WHERE user_id=$1)
 OR EXISTS(SELECT FROM dm_voice_participants WHERE user_id=$1)
 OR EXISTS(SELECT FROM subscription_seats WHERE payer_user_id=$1 OR holder_user_id=$1)
 OR EXISTS(SELECT FROM bundle_boost_slots WHERE owner_user_id=$1)
 OR EXISTS(SELECT FROM account_key_bindings WHERE user_id=$1)
 OR EXISTS(SELECT FROM feedback_screenshot_uploads WHERE user_id=$1 AND put_completed)`, id).Scan(&pending)
	if err != nil {
		return eh.ErrUnavailable
	}
	if pending {
		return eh.ErrConflict
	}
	targets, err := lf.CaptureUserTargetsTx(ctx, tx, authority, nil)
	if err != nil {
		return err
	}
	_, err = lf.RevokeFamiliesTx(ctx, tx, targets, lf.AuthCause{Scope: lf.ScopeUser, Reason: lf.ReasonErasure})
	return err
}

func removeHistoryAccount(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
	user := id.String()
	if err := retireErasureProfileTx(ctx, tx, user); err != nil {
		return err
	}
	// Every surviving shared object must already have independent attribution.
	// Only a profile object covered by the account profile reclaimer may remain.
	var residual bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM media_files f WHERE f.uploader_id=$1 AND (
 f.media_tier<>1 OR f.deleted_at IS NULL OR
 NOT EXISTS(SELECT FROM tier1_erasure_delete_obligations ob WHERE ob.storage_key=f.storage_key)
 OR EXISTS(SELECT FROM message_attachments a WHERE a.file_id=f.id)
 OR EXISTS(SELECT FROM dm_message_attachments a WHERE a.file_id=f.id)))`, id).Scan(&residual); err != nil {
		return eh.ErrUnavailable
	}
	if residual {
		return eh.ErrConflict
	}
	if err := clearErasureFeedbackTx(ctx, tx, user); err != nil {
		return err
	}
	if err := recordErasureObligationsTx(ctx, tx, user); err != nil {
		return err
	}
	if err := cleanupErasedUserAfterburnerTx(ctx, tx, user, nil); err != nil {
		return err
	}
	return removeErasureSubjectTx(ctx, tx, user)
}
