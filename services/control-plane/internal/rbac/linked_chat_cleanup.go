package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/lib/pq"
)

// The linked-chat cleanup step of the administrator override cleanup runner
// (#467 §6.10, D11, D12). After #467 a linked chat has no authority of its
// own, so its override rows are dead state and its audience is its voice
// channel's. Migration 000210 deleted every chat row without bit 62; this step
// deletes the rest, and purges the chat keys the upgrade took away from
// members who cannot see the voice channel. It runs after the bit-62 step of
// each pass, under the same single-flight lock, budgets and shutdown rules.

// linkedChatCleanupStep is the step field of every log line this step writes.
// The failure_class literals are the runner's own.
const linkedChatCleanupStep = "linked_chat"

// discoverLinkedChatsQuery pages through every linked chat in server order. It
// reads the pool with no lock. The keyset cursor ($1, $2) pages past a full
// batch, as discoverAdministratorOverrideChannelsQuery does.
const discoverLinkedChatsQuery = `
	SELECT COALESCE(array_agg(s ORDER BY s, c), ARRAY[]::text[]),
	       COALESCE(array_agg(c ORDER BY s, c), ARRAY[]::text[])
	FROM (
		SELECT server_id::text AS s, id::text AS c
		FROM channels
		WHERE linked_voice_channel_id IS NOT NULL
		  AND (server_id::text, id::text) > ($1::text, $2::text)
		ORDER BY 1, 2
		LIMIT $3
	) batch`

// linkedChatHasOverridesQuery is the first half of the pre-check.
const linkedChatHasOverridesQuery = `
	SELECT EXISTS (SELECT 1 FROM channel_permission_overrides WHERE channel_id = $1)`

// linkedChatKeyHoldersQuery lists every distinct user holding a wrapped key or
// a pending key request for the chat, with no LIMIT: a chat's rows are bounded
// by its server's membership. The pre-check reads it on the pool, and the
// chat's transaction reads it again under the chat lock.
const linkedChatKeyHoldersQuery = `
	SELECT COALESCE(array_agg(user_id), ARRAY[]::text[]) FROM (
		SELECT user_id::text FROM channel_keys WHERE channel_id = $1
		UNION
		SELECT user_id::text FROM pending_key_requests WHERE channel_id = $1
	) holders`

// lockLinkedChatAndParentQuery locks the chat and its voice channel in one
// statement, in the D16 order: the voice channel first, then the chat (#467
// §6.12). It is the §6.12 lock shape for one chat. The parent is locked only
// when it is in the chat's server. It returns, per locked row, whether it is
// the chat and whether it is linked.
const lockLinkedChatAndParentQuery = `
	SELECT id = $1, linked_voice_channel_id IS NOT NULL
	FROM channels
	WHERE server_id = $2
	  AND (id = $1 OR id IN (SELECT linked_voice_channel_id FROM channels WHERE id = $1))
	ORDER BY (linked_voice_channel_id IS NOT NULL), id
	FOR UPDATE`

// lockLinkedChatOverridesQuery locks every override row of one chat. It takes
// every row, move_granted included: none of them is read by any resolver
// (#467 I1), and 000210 deleted the ones without bit 62 the same way.
const lockLinkedChatOverridesQuery = `
	SELECT id, target_type, target_id, allow, deny
	FROM channel_permission_overrides
	WHERE channel_id = $1
	ORDER BY id
	FOR UPDATE`

// deleteLinkedChatOverridesQuery deletes the locked rows and writes each into
// linked_chat_override_receipts with bit 62 ($3) cleared from allow and deny,
// in one statement, so the receipt holds exactly what the DELETE removed (D11).
// The columns are those of 000210's LIKE copy.
const deleteLinkedChatOverridesQuery = `
	WITH deleted AS (
		DELETE FROM channel_permission_overrides
		WHERE channel_id = $1 AND id = ANY($2::uuid[])
		RETURNING id, channel_id, target_type, target_id, allow, deny,
		          created_at, updated_at, is_temporary, temporary_reason, granted_at
	)
	INSERT INTO linked_chat_override_receipts
		(id, channel_id, target_type, target_id, allow, deny,
		 created_at, updated_at, is_temporary, temporary_reason, granted_at)
	SELECT id, channel_id, target_type, target_id, allow & ~$3::bigint, deny & ~$3::bigint,
	       created_at, updated_at, is_temporary, temporary_reason, granted_at
	FROM deleted`

// cleanLinkedChats pages through every linked chat in batches of
// administratorOverrideCleanupBatch, and cleans each chat the pool pre-check
// says needs it. It returns how many chats needed cleaning (found), how many
// were cleaned and how many failed. A chat whose pre-check fails counts as
// found and failed, so the pass is not taken for empty. errNothingToClean is a
// success that cleaned nothing: the transaction found no work under the lock.
//
// Shutdown cancels ctx (D-P23), with the same contract as
// cleanAdministratorOverrideChannels: a chat that has not committed rolls
// back, and the step returns ctx's error.
func (h *Handler) cleanLinkedChats(ctx context.Context) (found, cleaned, failed int, err error) {
	var cursor administratorOverrideChannel
	for {
		batch, err := h.discoverLinkedChats(ctx, cursor)
		if err != nil {
			return found, cleaned, failed, err
		}
		for _, chat := range batch {
			if err := ctx.Err(); err != nil {
				// Shutdown: the caller logs nothing for a cancelled pass.
				return found, cleaned, failed, err
			}
			needed, err := h.linkedChatNeedsCleaning(ctx, chat.serverID, chat.channelID)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return found, cleaned, failed, ctxErr
				}
				h.log.Error("Linked chat cleanup pre-check failed",
					"failure_class", failureClassAdminOverrideCleanupDiscovery, "step", linkedChatCleanupStep,
					"server_id", chat.serverID, "channel_id", chat.channelID, "error", err)
				found++
				failed++
				continue
			}
			if !needed {
				continue
			}
			found++
			switch err := h.cleanLinkedChat(ctx, chat.serverID, chat.channelID); {
			case err == nil:
				cleaned++
			case errors.Is(err, errNothingToClean):
			case errors.Is(err, errAdministratorOverrideCleanupStopped):
				// Shutdown: neither cleaned nor failed, and nothing logged.
				return found, cleaned, failed, ctx.Err()
			default:
				// cleanLinkedChat logged it with its failure_class. The next
				// pass retries the chat.
				failed++
			}
		}
		if err := ctx.Err(); err != nil {
			// Shutdown after the batch's last chat: still a cancelled pass.
			return found, cleaned, failed, err
		}
		if len(batch) < administratorOverrideCleanupBatch {
			if err := h.scrubErasedUserReceipts(ctx); err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return found, cleaned, failed, ctxErr
				}
				// Counted as found and failed, so the runner passes again.
				h.log.Error("Linked chat cleanup receipt scrub failed",
					"failure_class", failureClassAdminOverrideCleanupWrite, "step", linkedChatCleanupStep, "error", err)
				found++
				failed++
			}
			return found, cleaned, failed, nil
		}
		cursor = batch[len(batch)-1]
	}
}

// scrubErasedUserReceiptsQuery deletes every receipt of a user target whose
// user no longer exists. Account erasure deletes its own user's receipts, but
// this step can copy an erased user's override row (erasure leaves it) after
// that, or while the erasure is still in flight. A receipt written during an
// erasure belongs to a pass that found a chat, so the next pass scrubs it.
// It also deletes every receipt whose channel no longer exists: the 000210
// down cannot restore one, and channel IDs are never reused.
const scrubErasedUserReceiptsQuery = `
	DELETE FROM linked_chat_override_receipts r
	WHERE (r.target_type = 'user'
	       AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = r.target_id))
	   OR NOT EXISTS (SELECT 1 FROM channels c WHERE c.id = r.channel_id)`

// scrubErasedUserReceipts runs scrubErasedUserReceiptsQuery on the pool.
func (h *Handler) scrubErasedUserReceipts(ctx context.Context) error {
	if _, err := h.db.ExecContext(ctx, scrubErasedUserReceiptsQuery); err != nil {
		return fmt.Errorf("scrub erased user receipts: %w", err)
	}
	return nil
}

// discoverLinkedChats reads one discovery batch after cursor.
func (h *Handler) discoverLinkedChats(ctx context.Context, cursor administratorOverrideChannel) ([]administratorOverrideChannel, error) {
	var serverIDs, channelIDs pq.StringArray
	if err := h.db.QueryRowContext(ctx, discoverLinkedChatsQuery,
		cursor.serverID, cursor.channelID, administratorOverrideCleanupBatch,
	).Scan(&serverIDs, &channelIDs); err != nil {
		return nil, fmt.Errorf("discover linked chats: %w", err)
	}
	batch := make([]administratorOverrideChannel, len(channelIDs))
	for i := range channelIDs {
		batch[i] = administratorOverrideChannel{serverID: serverIDs[i], channelID: channelIDs[i]}
	}
	return batch, nil
}

// linkedChatNeedsCleaning is the pool pre-check (#467 §6.10). It is not
// authoritative: the chat's transaction decides again under its locks. It
// reports true when the chat has any override row, or when any user holding
// the chat's wrapped key or a pending key request cannot see the chat, which
// is when they cannot see its voice channel.
func (h *Handler) linkedChatNeedsCleaning(ctx context.Context, serverID, chatID string) (bool, error) {
	var hasOverrides bool
	if err := h.db.QueryRowContext(ctx, linkedChatHasOverridesQuery, chatID).Scan(&hasOverrides); err != nil {
		return false, fmt.Errorf("check linked chat overrides: %w", err)
	}
	if hasOverrides {
		return true, nil
	}
	denied, err := deniedLinkedChatKeyHolders(ctx, h.db, serverID, chatID)
	if err != nil {
		return false, err
	}
	return len(denied) > 0, nil
}

// deniedLinkedChatKeyHolders returns every user holding the chat's wrapped key
// or a pending key request who cannot see the chat, read through q: the pool
// for the pre-check, the chat's transaction for the authoritative read. The
// visibility filter is the body of FilterVisibleUserIDsForChannelFresh and
// FilterVisibleUserIDsForChannelTx, run on q.
//
// It reads every holder, never a bounded sample. The fenced writers' capture
// (CaptureChannelKeyCandidatesTx) stops at maxChannelAuthorityChannels rows,
// which is safe for them because they rotate unconditionally. This step rolls
// back when it finds no denied holder, so a bounded read would leave a holder
// past the bound with a key to the current epoch, and the runner would never
// complete.
func deniedLinkedChatKeyHolders(ctx context.Context, q linkedChatQueryer, serverID, chatID string) ([]string, error) {
	holders, err := queryLinkedChatKeyHolders(ctx, q, chatID)
	if err != nil || len(holders) == 0 {
		return nil, err
	}
	viewers, err := filterVisibleUserIDsForChannel(ctx, q, serverID, chatID, holders)
	if err != nil {
		return nil, fmt.Errorf("check linked chat key holders: %w", err)
	}
	return deniedChannelKeyCandidates(holders, viewers)
}

// linkedChatQueryer is the pool or the chat's transaction.
type linkedChatQueryer interface {
	channelViewerQueryer
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// queryLinkedChatKeyHolders reads linkedChatKeyHoldersQuery through q.
func queryLinkedChatKeyHolders(ctx context.Context, q linkedChatQueryer, chatID string) ([]string, error) {
	var holders pq.StringArray
	if err := q.QueryRowContext(ctx, linkedChatKeyHoldersQuery, chatID).Scan(&holders); err != nil {
		return nil, fmt.Errorf("list linked chat key holders: %w", err)
	}
	return holders, nil
}

// cleanLinkedChat deletes one chat's override rows and purges the keys of its
// holders who cannot see its voice channel, in one transaction (#467 §6.10):
// withAuthorityCapture with no channels and no principals, the voice channel
// and chat locks, the delete, then one revocation of the chat attributed to
// the system actor (D-P11), all in that transaction (I3). After commit it runs
// the shared completion and audits each deleted bit-62 row with cause
// linked_chat_cleanup.
//
// The revocation names every denied holder (deniedLinkedChatKeyHolders), not
// the bounded sample FencePostStateLossAsSystemTx would capture, so this step
// does not use the fence. For a chat the fence adds nothing else: a chat has
// no linked chat for LockLinkedChatsTx to lock, and deleting a chat's rows
// changes no one's view of it (I1), so the holders read after the delete are
// the holders the fence would read before it.
//
// It returns errNothingToClean when, under the locks, the chat has no override
// row and every key holder sees it, including when the chat or its server is
// gone; the transaction then rolls back with no rotation. Otherwise it records
// exactly one rotation, as the fence would. Every other outcome is
// cleanChannelAdministratorOverrides's: the same classifier, the same
// failure_class literals with a step field of linked_chat, the same shutdown
// rule (D-P23), and the same detached completion and audit after a commit.
func (h *Handler) cleanLinkedChat(ctx context.Context, serverID, chatID string) error {
	postCtx := context.WithoutCancel(ctx)
	txCtx, cancelTx := context.WithTimeout(ctx, administratorOverrideCleanupTransactionBudget)
	defer cancelTx()
	channelIDs := []string{chatID}
	var (
		strips          []administratorOverrideStrip
		rotations       []keyrotation.Rotation
		deniedByChannel map[string][]string
		writeStarted    bool
	)
	plan, err := h.withAuthorityCapture(txCtx, serverID, nil, nil,
		func(ctx context.Context, tx *sql.Tx) error {
			writeStarted = true
			linked, err := lockLinkedChatAndParentTx(ctx, tx, serverID, chatID)
			if err != nil {
				return err
			}
			if !linked {
				return errNothingToClean
			}
			var deleted int
			deleted, strips, err = deleteLinkedChatOverridesTx(ctx, tx, chatID)
			if err != nil {
				return err
			}
			denied, err := deniedLinkedChatKeyHolders(ctx, tx, serverID, chatID)
			if err != nil {
				return err
			}
			if deleted == 0 && len(denied) == 0 {
				return errNothingToClean
			}
			rotations, deniedByChannel, err = h.revokeDeniedChannelKeyCandidatesTx(ctx, tx, serverID,
				revocationActor{system: true}, channelIDs, ChannelKeyCandidates{chatID: denied})
			return err
		},
	)
	switch outcome, failureClass := classifyAdministratorOverrideCleanupErr(err, writeStarted, ctx.Err() != nil); outcome {
	case cleanupOutcomeCleaned:
	case cleanupOutcomeAmbiguous:
		h.log.Error("Administrator override cleanup commit is ambiguous",
			"failure_class", failureClass, "step", linkedChatCleanupStep,
			"server_id", serverID, "channel_id", chatID, "error", err)
		h.completeAmbiguousCategoryOverrideCommit(postCtx, serverID, channelIDs)
		return err
	case cleanupOutcomeStopped:
		return errAdministratorOverrideCleanupStopped
	case cleanupOutcomeNothingToClean:
		return errNothingToClean
	default:
		msg := "Administrator override cleanup write failed"
		if failureClass == failureClassAdminOverrideCleanupCapture {
			msg = "Administrator override cleanup capture failed"
		}
		h.log.Error(msg, "failure_class", failureClass, "step", linkedChatCleanupStep,
			"server_id", serverID, "channel_id", chatID, "error", err)
		return err
	}

	// As in cleanChannelAdministratorOverrides: the completion bounds itself,
	// and the audit takes its own budget, both detached from shutdown.
	h.CompleteChannelAuthorityMutationWithRotations(postCtx, serverID, channelIDs, plan, rotations, deniedByChannel)
	auditCtx, cancelAudit := context.WithTimeout(postCtx, administratorOverrideCleanupAuditBudget)
	defer cancelAudit()
	if err := h.auditAdministratorStrips(auditCtx, serverID, nil, StripCauseLinkedChatCleanup, strips, rotations); err != nil {
		h.log.Error("Administrator override cleanup audit failed",
			"failure_class", failureClassAdminOverrideCleanupAudit, "step", linkedChatCleanupStep,
			"server_id", serverID, "channel_id", chatID, "error", err)
	}
	return nil
}

// lockLinkedChatAndParentTx runs lockLinkedChatAndParentQuery. It reports
// whether the chat was locked and is a linked chat. A chat that is gone, or a
// channel that is not a linked chat, reports false: there is nothing for this
// step to clean, and it never deletes the overrides of a channel that has
// authority of its own.
//
// Rule (b) of §6.12 holds after it: every later lock is on the chat's
// override and key rows, or on the chat row it already holds (the rotation).
func lockLinkedChatAndParentTx(ctx context.Context, tx *sql.Tx, serverID, chatID string) (bool, error) {
	rows, err := tx.QueryContext(ctx, lockLinkedChatAndParentQuery, chatID, serverID)
	if err != nil {
		return false, fmt.Errorf("lock linked chat and voice channel: %w", err)
	}
	linked := false
	for rows.Next() {
		var isChat, isLinked bool
		if err := rows.Scan(&isChat, &isLinked); err != nil {
			return false, fmt.Errorf("scan linked chat lock: %w", errors.Join(err, rows.Close()))
		}
		if isChat {
			linked = isLinked
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("iterate linked chat lock: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("close linked chat lock: %w", err)
	}
	return linked, nil
}

// deleteLinkedChatOverridesTx locks every override row of chatID, deletes them
// into linked_chat_override_receipts with bit 62 cleared (D11), and returns how
// many it deleted and, for the audit, the deleted rows that carried bit 62.
// Allow and deny go together, so a bit-62 deny never goes while a bit-62 allow
// on the chat survives (#452 D-P1). Rows without bit 62 are deleted with no
// audit row, as 000210 deleted their kind.
func deleteLinkedChatOverridesTx(ctx context.Context, tx *sql.Tx, chatID string) (int, []administratorOverrideStrip, error) {
	rows, err := tx.QueryContext(ctx, lockLinkedChatOverridesQuery, chatID)
	if err != nil {
		return 0, nil, fmt.Errorf("lock linked chat overrides: %w", err)
	}
	var (
		ids    []string
		strips []administratorOverrideStrip
	)
	for rows.Next() {
		var (
			s           administratorOverrideStrip
			allow, deny int64
		)
		if err := rows.Scan(&s.overrideID, &s.targetType, &s.targetID, &allow, &deny); err != nil {
			return 0, nil, fmt.Errorf("scan linked chat override: %w", errors.Join(err, rows.Close()))
		}
		ids = append(ids, s.overrideID)
		if (Permission(allow)|Permission(deny))&PermAdministrator != 0 {
			s.channelID, s.allowBefore, s.denyBefore, s.deleted = chatID, Permission(allow), Permission(deny), true
			strips = append(strips, s)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("iterate linked chat overrides: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return 0, nil, fmt.Errorf("close linked chat overrides: %w", err)
	}
	if len(ids) == 0 {
		return 0, nil, nil
	}
	result, err := tx.ExecContext(ctx, deleteLinkedChatOverridesQuery, chatID, pq.Array(ids), int64(PermAdministrator))
	if err != nil {
		return 0, nil, fmt.Errorf("delete linked chat overrides: %w", err)
	}
	receipted, err := result.RowsAffected()
	if err != nil {
		return 0, nil, fmt.Errorf("count deleted linked chat overrides: %w", err)
	}
	if receipted != int64(len(ids)) {
		return 0, nil, fmt.Errorf("delete linked chat overrides: receipted %d of %d locked rows", receipted, len(ids))
	}
	return len(ids), strips, nil
}
