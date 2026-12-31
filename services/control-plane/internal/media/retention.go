package media

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const (
	// keyExclusionLimit is how long a retired profile key stays blocked after
	// the account or a newer image gave it up. A delete that succeeds this much
	// later has outlived any upload to the key: an upload has 10 seconds, and
	// without its intent it can never be published.
	keyExclusionLimit = 24 * time.Hour
	// keyExclusionGrace allows for the reclaimer's daily retry before a key
	// counts as overdue.
	keyExclusionGrace = 24 * time.Hour

	retentionBatchSize = 1000
)

// spentKeyExclusion matches a profile key that nothing can write or serve
// again. A generation key (avatars/<user>/<uuid>) is used for one upload. A
// fixed key (avatars/<user>) stays blocked while its account exists.
const spentKeyExclusion = `
	NOT EXISTS (SELECT 1 FROM media_files m WHERE m.storage_key = o.storage_key AND m.deleted_at IS NULL)
	AND NOT EXISTS (SELECT 1 FROM tier1_profile_upload_intents i WHERE i.storage_key = o.storage_key)
	AND (o.storage_key LIKE 'avatars/%/%' OR o.storage_key LIKE 'banners/%/%'
		OR NOT EXISTS (SELECT 1 FROM users u WHERE u.id = CASE
			WHEN o.storage_key ~ '^(avatars|banners)/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
			THEN split_part(o.storage_key, '/', 2)::uuid END))`

// retiredImageRow matches the record of a replaced or cleared profile, server
// or group image whose object is gone: whoever retires one deletes the object
// first, or leaves a key exclusion until the delete is proven. Feedback
// screenshots have their own cleanup.
const retiredImageRow = `
	m.media_tier = 1 AND m.deleted_at IS NOT NULL AND m.storage_key NOT LIKE 'feedback-screenshots/%'
	AND NOT EXISTS (SELECT 1 FROM tier1_erasure_delete_obligations o WHERE o.storage_key = m.storage_key)`

const (
	releaseKeyExclusionsSQL = `
		DELETE FROM tier1_erasure_delete_obligations WHERE storage_key IN (
			SELECT o.storage_key FROM tier1_erasure_delete_obligations o
			WHERE o.last_delete_at >= o.created_at + make_interval(secs => $2) AND ` + spentKeyExclusion + `
			LIMIT $1 FOR UPDATE OF o SKIP LOCKED)`

	deleteRetiredImagesSQL = `
		DELETE FROM media_files WHERE id IN (
			SELECT m.id FROM media_files m WHERE ` + retiredImageRow + `
			LIMIT $1 FOR UPDATE OF m SKIP LOCKED)`

	// Written out in full, so that it is one constant text. A test holds the two
	// conditions equal to the ones above.
	overdueRetiredImagesSQL = `
		SELECT count(*), COALESCE(extract(epoch FROM now() - min(due)), 0) FROM (
			SELECT o.created_at + make_interval(secs => $1) AS due FROM tier1_erasure_delete_obligations o
			WHERE o.created_at <= now() - make_interval(secs => $1) AND
	NOT EXISTS (SELECT 1 FROM media_files m WHERE m.storage_key = o.storage_key AND m.deleted_at IS NULL)
	AND NOT EXISTS (SELECT 1 FROM tier1_profile_upload_intents i WHERE i.storage_key = o.storage_key)
	AND (o.storage_key LIKE 'avatars/%/%' OR o.storage_key LIKE 'banners/%/%'
		OR NOT EXISTS (SELECT 1 FROM users u WHERE u.id = CASE
			WHEN o.storage_key ~ '^(avatars|banners)/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
			THEN split_part(o.storage_key, '/', 2)::uuid END))
			UNION ALL
			SELECT m.deleted_at FROM media_files m WHERE
	m.media_tier = 1 AND m.deleted_at IS NOT NULL AND m.storage_key NOT LIKE 'feedback-screenshots/%'
	AND NOT EXISTS (SELECT 1 FROM tier1_erasure_delete_obligations o WHERE o.storage_key = m.storage_key)
		) retired`
)

// SweepRetiredImages removes what is left of a replaced image once its object
// is proven gone: the block on its key, then its record. It reports how many
// rows it deleted, on an error too. It never touches storage. The reclaimer
// deletes the objects and records each success.
func SweepRetiredImages(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for _, step := range []struct {
		name, query string
		args        []any
	}{
		{"release key exclusions", releaseKeyExclusionsSQL, []any{retentionBatchSize, keyExclusionLimit.Seconds()}},
		{"delete retired image records", deleteRetiredImagesSQL, []any{retentionBatchSize}},
	} {
		for n := int64(retentionBatchSize); n == retentionBatchSize; {
			res, err := db.ExecContext(ctx, step.query, step.args...)
			if err != nil {
				return changed, fmt.Errorf("%s: %w", step.name, err)
			}
			if n, err = res.RowsAffected(); err != nil {
				return changed, fmt.Errorf("%s: rows affected: %w", step.name, err)
			}
			changed += n
		}
	}
	return changed, nil
}

// OverdueRetiredImages counts blocked keys and image records past their limit,
// and how late the oldest is. A key that stays usually means that storage
// refuses the delete.
func OverdueRetiredImages(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	err = db.QueryRowContext(ctx, overdueRetiredImagesSQL, (keyExclusionLimit+keyExclusionGrace).Seconds()).Scan(&count, &seconds)
	if err != nil {
		return 0, 0, fmt.Errorf("count overdue retired images: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
