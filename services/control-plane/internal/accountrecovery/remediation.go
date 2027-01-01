package accountrecovery

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"
)

// RemediationAction identifies the closed vocabulary for
// account_recovery_remediations.action.
type RemediationAction string

// Supported account remediation audit actions.
const (
	RemediationRestorePrimaryEmail  RemediationAction = "restore_primary_email"
	RemediationRestoreBackupEmail   RemediationAction = "restore_backup_email"
	RemediationRestorePhone         RemediationAction = "restore_phone"
	RemediationChangePassword       RemediationAction = "change_password"
	RemediationRewrapE2EEKey        RemediationAction = "rewrap_e2ee_key"
	RemediationResetE2EEKey         RemediationAction = "reset_e2ee_key"
	RemediationAddMFAFactor         RemediationAction = "add_mfa_factor"
	RemediationUpdateMFAFactor      RemediationAction = "update_mfa_factor"
	RemediationRemoveMFAFactor      RemediationAction = "remove_mfa_factor"
	RemediationRevokeSessions       RemediationAction = "revoke_sessions"
	RemediationRevokeSSOIdentities  RemediationAction = "revoke_sso_identities"
	RemediationEnterPostRecovery    RemediationAction = "enter_post_recovery"
)

// ErrAffirmationRequired is returned when Step 6 completion prerequisites are not met.
var ErrAffirmationRequired = errors.New("recovery affirmation prerequisites not met")

// ValidRemediationAction reports whether a is in the closed RemediationAction set.
func ValidRemediationAction(a RemediationAction) bool {
	switch a {
	case RemediationRestorePrimaryEmail,
		RemediationRestoreBackupEmail,
		RemediationRestorePhone,
		RemediationChangePassword,
		RemediationRewrapE2EEKey,
		RemediationResetE2EEKey,
		RemediationAddMFAFactor,
		RemediationUpdateMFAFactor,
		RemediationRemoveMFAFactor,
		RemediationRevokeSessions,
		RemediationRevokeSSOIdentities,
		RemediationEnterPostRecovery:
		return true
	default:
		return false
	}
}

// RecordRemediationActionTx appends a remediation audit entry.
func RecordRemediationActionTx(ctx context.Context, tx *sql.Tx, userID, snapshotID, portalSessionID string, action RemediationAction) error {
	if tx == nil ||
		strings.TrimSpace(userID) == "" ||
		strings.TrimSpace(snapshotID) == "" ||
		!ValidRemediationAction(action) {
		return ErrInvalidInput
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO account_recovery_remediations (
			user_id, snapshot_id, portal_session_id, action, completed_at
		) VALUES ($1, $2, $3, $4, clock_timestamp())`,
		userID, snapshotID, nullableTrimmed(portalSessionID), string(action),
	); err != nil {
		return fmt.Errorf("accountrecovery: record remediation action: %w", err)
	}
	return nil
}

// RemediationDiffSummary presents the pre-change baseline, changes across the
// active snapshot chain, post-change MFA additions, key metadata, and 48h
// session anomalies for Step 4b review.
type RemediationDiffSummary struct {
	SnapshotID           string           `json:"snapshot_id"`
	OriginalPrimaryEmail string           `json:"original_primary_email"`
	ChangedPrimaryEmails []string         `json:"changed_primary_emails"`
	OriginalBackupEmails []string         `json:"original_backup_emails"`
	HasOriginalPhone     bool             `json:"has_original_phone"`
	PostChangeMFAMethods []string         `json:"post_change_mfa_methods"`
	HasOldWrappedKey     bool             `json:"has_old_wrapped_key"`
	OldKeySalt           string           `json:"old_key_salt,omitempty"`
	OldKeyAlg            string           `json:"old_key_alg,omitempty"`
	OldPublicKey         string           `json:"old_public_key,omitempty"`
	Anomalies            []SessionAnomaly `json:"anomalies"`
}

type summaryChainRow struct {
	id                 string
	oldPrimaryEmail    string
	newPrimaryEmail    string
	backupEmailsJSON   []byte
	mfaMethods         []string
	hasPhone           bool
	hasOldWrappedKey   bool
	oldKeySalt         []byte
	oldKeyAlg          sql.NullString
	oldPublicKey       []byte
}

// BuildRemediationDiffSummary reads the snapshot chain for userID ordered by
// created_at ASC, compares current MFA methods against the baseline snapshot,
// and loads captured 48h session anomalies.
func BuildRemediationDiffSummary(ctx context.Context, db *sql.DB, userID, snapshotID string) (RemediationDiffSummary, error) {
	if db == nil || strings.TrimSpace(userID) == "" {
		return RemediationDiffSummary{}, ErrInvalidInput
	}

	chain, err := loadSnapshotSummaryChain(ctx, db, userID)
	if err != nil {
		return RemediationDiffSummary{}, err
	}
	if len(chain) == 0 {
		return RemediationDiffSummary{}, ErrSnapshotNotFound
	}

	base := pickBaselineSummary(chain, snapshotID)
	summary := RemediationDiffSummary{
		SnapshotID:           base.id,
		OriginalPrimaryEmail: base.oldPrimaryEmail,
		ChangedPrimaryEmails: collectChangedEmails(chain, base.oldPrimaryEmail),
		OriginalBackupEmails: decodeBackupEmailStrings(base.backupEmailsJSON),
		HasOriginalPhone:     base.hasPhone,
		HasOldWrappedKey:     base.hasOldWrappedKey,
		Anomalies:            []SessionAnomaly{},
	}
	if base.hasOldWrappedKey {
		summary.OldKeySalt = base64.StdEncoding.EncodeToString(base.oldKeySalt)
		summary.OldKeyAlg = base.oldKeyAlg.String
		summary.OldPublicKey = base64.StdEncoding.EncodeToString(base.oldPublicKey)
	}

	postMFA, err := computePostChangeMFAMethods(ctx, db, userID, base.mfaMethods)
	if err != nil {
		return RemediationDiffSummary{}, err
	}
	summary.PostChangeMFAMethods = postMFA

	anomalies, err := ListSessionAnomalies(ctx, db, base.id)
	if err != nil {
		return RemediationDiffSummary{}, fmt.Errorf("accountrecovery: list session anomalies: %w", err)
	}
	if anomalies != nil {
		summary.Anomalies = anomalies
	}
	return summary, nil
}

func loadSnapshotSummaryChain(ctx context.Context, db *sql.DB, userID string) ([]summaryChainRow, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id,
		       old_primary_email,
		       new_primary_email,
		       backup_emails_snapshot,
		       COALESCE(mfa_methods_snapshot, '{}'),
		       (phone_factor_id IS NOT NULL) AS has_phone,
		       (old_wrapped_private_key IS NOT NULL) AS has_old_key,
		       old_key_derivation_salt,
		       old_key_derivation_alg,
		       old_public_key
		FROM account_recovery_snapshots
		WHERE user_id = $1 AND consumed_at IS NULL
		ORDER BY created_at ASC, id ASC`, userID)
	if err != nil {
		return nil, fmt.Errorf("accountrecovery: query snapshot summary chain: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []summaryChainRow
	for rows.Next() {
		var r summaryChainRow
		if err := rows.Scan(
			&r.id, &r.oldPrimaryEmail, &r.newPrimaryEmail,
			&r.backupEmailsJSON, pq.Array(&r.mfaMethods),
			&r.hasPhone, &r.hasOldWrappedKey,
			&r.oldKeySalt, &r.oldKeyAlg, &r.oldPublicKey,
		); err != nil {
			return nil, fmt.Errorf("accountrecovery: scan snapshot summary row: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("accountrecovery: iterate snapshot summary chain: %w", err)
	}
	return out, nil
}

func pickBaselineSummary(chain []summaryChainRow, snapshotID string) summaryChainRow {
	if id := strings.TrimSpace(snapshotID); id != "" {
		for _, r := range chain {
			if r.id == id {
				return r
			}
		}
	}
	return chain[0]
}

func collectChangedEmails(chain []summaryChainRow, origEmail string) []string {
	origNorm := strings.ToLower(strings.TrimSpace(origEmail))
	seen := make(map[string]struct{}, len(chain))
	changed := make([]string, 0, len(chain))
	for _, r := range chain {
		norm := strings.ToLower(strings.TrimSpace(r.newPrimaryEmail))
		if norm == "" || norm == origNorm {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		changed = append(changed, r.newPrimaryEmail)
	}
	return changed
}

func decodeBackupEmailStrings(raw []byte) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var snaps []BackupEmailSnap
	if err := json.Unmarshal(raw, &snaps); err != nil {
		return []string{}
	}
	out := make([]string, 0, len(snaps))
	for _, s := range snaps {
		if e := strings.TrimSpace(s.Email); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func computePostChangeMFAMethods(ctx context.Context, db *sql.DB, userID string, baseline []string) ([]string, error) {
	var current []string
	err := db.QueryRowContext(ctx, `
		SELECT COALESCE(mfa_methods, '{}') FROM users WHERE id = $1`, userID,
	).Scan(pq.Array(&current))
	if err != nil {
		return nil, fmt.Errorf("accountrecovery: read current mfa methods: %w", err)
	}
	added := make([]string, 0, len(current))
	for _, m := range current {
		if !slices.Contains(baseline, m) {
			added = append(added, m)
		}
	}
	return added, nil
}

// CompleteAffirmationInput defines the prerequisites for Step 6 completion.
type CompleteAffirmationInput struct {
	UserID                 string
	SnapshotID             string
	PortalSessionID        string
	CrucibleVerifiedAt     *time.Time
	PasswordRemediatedAt   *time.Time
	AffirmReviewedItems    bool
	AffirmSessionsReviewed bool
}

// CompleteRecoveryAffirmationTx validates Step 6 prerequisites, flips
// account_recovery_states to StatePostRecovery (72h TTL), marks active chain
// snapshots consumed, records enter_post_recovery, and revokes all portal
// sessions for userID.
func CompleteRecoveryAffirmationTx(ctx context.Context, tx *sql.Tx, in CompleteAffirmationInput) (time.Time, error) {
	if tx == nil || strings.TrimSpace(in.UserID) == "" || strings.TrimSpace(in.SnapshotID) == "" {
		return time.Time{}, ErrInvalidInput
	}
	if in.CrucibleVerifiedAt == nil ||
		in.PasswordRemediatedAt == nil ||
		!in.AffirmReviewedItems ||
		!in.AffirmSessionsReviewed {
		return time.Time{}, ErrAffirmationRequired
	}

	var postRecoveryUntil time.Time
	err := tx.QueryRowContext(ctx, `
		UPDATE account_recovery_states
		SET state = 'post_recovery',
		    crucible_stage = 'completed',
		    crucible_passed_at = COALESCE(crucible_passed_at, clock_timestamp()),
		    remediation_completed_at = clock_timestamp(),
		    recovery_completed_at = clock_timestamp(),
		    post_recovery_until = clock_timestamp() + ($2 * interval '1 second'),
		    updated_at = clock_timestamp()
		WHERE user_id = $1 AND state = 'in_recovery'
		RETURNING post_recovery_until`,
		in.UserID, int64(PostRecoveryCooldownDuration/time.Second),
	).Scan(&postRecoveryUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrAffirmationRequired
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("accountrecovery: transition to post_recovery: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE account_recovery_snapshots
		SET consumed_at = clock_timestamp()
		WHERE user_id = $1
		  AND consumed_at IS NULL
		  AND expires_at > clock_timestamp()`, in.UserID,
	); err != nil {
		return time.Time{}, fmt.Errorf("accountrecovery: consume active snapshots: %w", err)
	}

	if err := RecordRemediationActionTx(ctx, tx, in.UserID, in.SnapshotID, in.PortalSessionID, RemediationEnterPostRecovery); err != nil {
		return time.Time{}, err
	}

	if _, err := RevokeAllPortalSessionsTx(ctx, tx, in.UserID); err != nil {
		return time.Time{}, fmt.Errorf("accountrecovery: revoke portal sessions on completion: %w", err)
	}

	return postRecoveryUntil.UTC(), nil
}
