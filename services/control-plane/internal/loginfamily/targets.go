package loginfamily

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

const targetPageSize = 100

type captureFilter struct {
	kind     string
	sids     []string
	preserve uuid.UUID
	epoch    string
	staged   []string
}

// ResolveTargetSIDTx captures the owned family for a SID, including an already-terminal family.
func ResolveTargetSIDTx(ctx context.Context, tx *sql.Tx, user UserAuthority, sid uuid.UUID) (Targets, error) {
	return ResolveMatchedSIDsTx(ctx, tx, user, []uuid.UUID{sid})
}

// ResolveMatchedSIDsTx validates every SID before capturing the deduplicated family frontier.
func ResolveMatchedSIDsTx(ctx context.Context, tx *sql.Tx, user UserAuthority, sids []uuid.UUID) (Targets, error) {
	if err := checkUser(ctx, tx, user, true); err != nil {
		return Targets{}, err
	}
	// Complete validation precedes any capture or family lock, including for
	// mixed own/foreign input. Missing and foreign membership are identical.
	ids, err := sortedIDs(sids)
	if err != nil {
		return Targets{}, NewError(ReasonTargetUnknown, nil)
	}
	values := make([]string, 0, len(ids))
	for _, sid := range ids {
		if _, _, err = sidBinding(ctx, tx, user.userID, sid); err != nil {
			if errors.Is(err, ErrDenied) {
				return Targets{}, NewError(ReasonTargetUnknown, nil)
			}
			return Targets{}, err
		}
		values = append(values, sid.String())
	}
	return captureTargets(ctx, tx, user, captureFilter{kind: "sids", sids: values})
}

// The displacement match validates all matched SIDs and returns their
// deduplicated families from one statement snapshot. Refresh cleanup may remove
// expired rows without the user lock, so later family pages read only this
// frozen frontier, held in memory (the runtime role has no TEMPORARY privilege).
// LEFT JOIN preserves missing/foreign membership as a uniform refusal. Both
// variants are compile-time constants; every value is a bound parameter.
const (
	displacementMatchHead = `WITH matched AS MATERIALIZED (
 SELECT f.family_id FROM refresh_tokens r
 LEFT JOIN login_family_sids s ON s.sid=r.id AND s.user_id=r.user_id
 LEFT JOIN login_families f ON f.family_id=s.family_id AND f.user_id=r.user_id
 WHERE r.user_id=$1 AND r.revoked_at IS NULL`
	displacementMatchTail = `
)
SELECT NOT EXISTS (SELECT 1 FROM matched WHERE family_id IS NULL),
 COALESCE((SELECT array_agg(DISTINCT family_id ORDER BY family_id) FROM matched
  WHERE family_id IS NOT NULL), '{}')`
	displacementByMachineSQL  = displacementMatchHead + ` AND r.machine_id=$2` + displacementMatchTail
	displacementByFallbackSQL = displacementMatchHead + ` AND r.ip_address=$2 AND r.user_agent=$3` + displacementMatchTail
)

// CaptureDisplacementTargetsTx captures the exact password-login refresh match,
// including expired but unrevoked rows, before the caller creates a fresh family.
func CaptureDisplacementTargetsTx(ctx context.Context, tx *sql.Tx, user UserAuthority, machineID, ipAddress, userAgent string) (Targets, error) {
	if err := checkUser(ctx, tx, user, true); err != nil {
		return Targets{}, err
	}
	// Keep unused fallback metadata out of the machine query entirely: binding
	// an IP parameter would parse it as inet even in an unselected CASE arm.
	query, args := displacementByMachineSQL, []any{user.userID, machineID}
	if machineID == "" {
		query, args = displacementByFallbackSQL, []any{user.userID, ipAddress, userAgent}
	}
	var valid bool
	var staged pq.StringArray
	err := tx.QueryRowContext(ctx, query, args...).Scan(&valid, &staged)
	if err != nil {
		return Targets{}, sqlFailure(err)
	}
	if !valid {
		return Targets{}, NewError(ReasonTargetUnknown, nil)
	}
	return captureTargets(ctx, tx, user, captureFilter{kind: "displacement", staged: staged})
}

// CaptureUserTargetsTx captures all owned families except the complete verified preserved family.
func CaptureUserTargetsTx(ctx context.Context, tx *sql.Tx, user UserAuthority, preserve *AccessIdentity) (Targets, error) {
	if err := checkUser(ctx, tx, user, true); err != nil {
		return Targets{}, err
	}
	filter := captureFilter{kind: "user"}
	if preserve != nil {
		if preserve.UserID != user.userID {
			return Targets{}, NewError(ReasonPreserveUnknown, nil)
		}
		// The user mutation lock stabilizes the family. Do not lock the preserved
		// family first: its UUID may sort after a target family.
		f, err := resolveAccess(ctx, tx, *preserve, 0)
		if err != nil {
			if errors.Is(err, ErrDenied) {
				return Targets{}, NewError(ReasonPreserveUnknown, nil)
			}
			return Targets{}, err
		}
		filter.preserve = f.binding.FamilyID
	}
	return captureTargets(ctx, tx, user, filter)
}

// CaptureEpochTargetsTx captures the fixed frontier belonging to the specified superseded epoch.
func CaptureEpochTargetsTx(ctx context.Context, tx *sql.Tx, user UserAuthority, epoch string) (Targets, error) {
	if err := checkUser(ctx, tx, user, true); err != nil {
		return Targets{}, err
	}
	if !validEpoch(epoch) {
		return Targets{}, NewError(ReasonArgumentInvalid, nil)
	}
	return captureTargets(ctx, tx, user, captureFilter{kind: "epoch", epoch: epoch})
}

// captureTargets locks the frontier page by page in ascending family_id order
// and keeps it in memory, so it needs no temporary relation.
func captureTargets(ctx context.Context, tx *sql.Tx, user UserAuthority, filter captureFilter) (Targets, error) {
	token, err := newToken()
	if err != nil {
		return Targets{}, err
	}
	var families []uuid.UUID
	after := uuid.Nil
	for {
		page, err := capturePage(ctx, tx, user.userID, filter, after)
		if err != nil {
			return Targets{}, err
		}
		families = append(families, page...)
		if len(page) < targetPageSize {
			break
		}
		after = page[len(page)-1]
	}
	targets := Targets{user: user, token: token, families: families}
	if filter.kind == "epoch" {
		epoch := filter.epoch
		targets.epoch = &epoch
	}
	return targets, nil
}
func capturePage(ctx context.Context, tx *sql.Tx, user uuid.UUID, filter captureFilter, after uuid.UUID) (page []uuid.UUID, retErr error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.family_id FROM login_families f
 WHERE f.user_id=$1 AND f.family_id>$2
 AND (($3='user' AND f.family_id<>$4)
   OR ($3='epoch' AND f.credential_epoch=$5)
   OR ($3='sids' AND EXISTS (SELECT 1 FROM login_family_sids s
       WHERE s.family_id=f.family_id AND s.user_id=$1 AND s.sid=ANY($6::uuid[])))
   OR ($3='displacement' AND f.family_id=ANY($7::uuid[])))
 ORDER BY f.family_id LIMIT 100 FOR NO KEY UPDATE OF f`, user, after, filter.kind, filter.preserve, filter.epoch, pq.Array(filter.sids), pq.Array(filter.staged))
	if err != nil {
		return nil, sqlFailure(err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			page = nil
			retErr = sqlFailure(errors.Join(retErr, closeErr))
		}
	}()
	page = make([]uuid.UUID, 0, targetPageSize)
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			return nil, sqlFailure(err)
		}
		page = append(page, id)
	}
	if err = rows.Err(); err != nil {
		return nil, sqlFailure(err)
	}
	return page, nil
}
func checkTargets(ctx context.Context, tx *sql.Tx, targets Targets) error {
	if err := checkUser(ctx, tx, targets.user, true); err != nil {
		return err
	}
	return checkToken(targets.token)
}

// CapturedFamilySubsetTx intersects a caller's bounded local candidates with
// the exact transaction-captured frontier. The frontier is sorted, so each
// candidate is a binary search.
func CapturedFamilySubsetTx(ctx context.Context, tx *sql.Tx, targets Targets, candidates []uuid.UUID) ([]uuid.UUID, error) {
	if err := checkTargets(ctx, tx, targets); err != nil {
		return nil, err
	}
	ids, err := sortedIDs(candidates)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	var selected []uuid.UUID
	for _, id := range ids {
		if _, found := slices.BinarySearchFunc(targets.families, id, compareID); found {
			selected = append(selected, id)
		}
	}
	return selected, nil
}

// compareID orders UUIDs bytewise, as PostgreSQL orders uuid values.
func compareID(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) }

// familyArray renders ids as a uuid[] parameter.
func familyArray(ids []uuid.UUID) any {
	values := make([]string, 0, len(ids))
	for _, id := range ids {
		values = append(values, id.String())
	}
	return pq.Array(values)
}

// capturedPage reads one chunk (at most a page) of the captured frontier.
func capturedPage(ctx context.Context, tx *sql.Tx, targets Targets, chunk []uuid.UUID) (page []familyRecord, retErr error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.user_id,f.family_id,f.credential_epoch,f.terminal_at,f.auth_operation_id,f.epoch_generation
 FROM login_families f
 WHERE f.family_id=ANY($1::uuid[]) AND f.user_id=$2 ORDER BY f.family_id`, familyArray(chunk), targets.user.userID)
	if err != nil {
		return nil, sqlFailure(err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			page = nil
			retErr = sqlFailure(errors.Join(retErr, closeErr))
		}
	}()
	page = make([]familyRecord, 0, targetPageSize)
	for rows.Next() {
		var f familyRecord
		if err = rows.Scan(&f.binding.UserID, &f.binding.FamilyID, &f.binding.CredentialEpoch, &f.terminal, &f.auth, &f.epoch); err != nil {
			return nil, sqlFailure(err)
		}
		page = append(page, f)
	}
	if err = rows.Err(); err != nil {
		return nil, sqlFailure(err)
	}
	return page, nil
}
