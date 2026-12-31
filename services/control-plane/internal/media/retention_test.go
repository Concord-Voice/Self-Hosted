package media

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func sweepRetired(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	n, err := SweepRetiredImages(t.Context(), db)
	require.NoError(t, err)
	return n
}

// blockKey records a retired key. lastDelete is how long ago storage last
// confirmed the delete, or nil when it never has.
func blockKey(t *testing.T, db *sql.DB, key, age string, lastDelete any) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO tier1_erasure_delete_obligations (storage_key, created_at, last_delete_at)
		VALUES ($1, now() - $2::interval, now() - $3::interval)`, key, age, lastDelete)
	require.NoError(t, err)
}

func blockedKeys(t *testing.T, db *sql.DB) (keys []string) {
	t.Helper()
	rows, err := db.Query(`SELECT storage_key FROM tier1_erasure_delete_obligations ORDER BY 1`)
	require.NoError(t, err)
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var key string
		require.NoError(t, rows.Scan(&key))
		keys = append(keys, key)
	}
	require.NoError(t, rows.Err())
	return keys
}

func TestKeyExclusionEndsOnlyAfterALateDelete(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	user := testdb.CreateUser(t, db).String()
	generation := func(slot string) string { return slot + "/" + user + "/" + uuid.NewString() }

	early, never, held := generation("avatars"), generation("avatars"), generation("banners")
	blockKey(t, db, early, "30 hours", "7 hours") // 23 hours after the key was retired
	blockKey(t, db, never, "400 days", nil)       // storage never confirmed a delete
	blockKey(t, db, held, "30 hours", "1 hour")   // an upload to it is still open
	_, err := db.Exec(`INSERT INTO tier1_profile_upload_intents (storage_key, user_id, profile_slot) VALUES ($1, $2, 'banner')`, held, user)
	require.NoError(t, err)
	fixed := "avatars/" + user
	blockKey(t, db, fixed, "400 days", "1 hour") // the account exists
	blockKey(t, db, generation("avatars"), "26 hours", "1 hour")
	blockKey(t, db, "banners/"+uuid.NewString(), "26 hours", "1 hour") // the account is gone

	assert.EqualValues(t, 2, sweepRetired(t, db))
	assert.ElementsMatch(t, []string{early, never, held, fixed}, blockedKeys(t, db))

	count, oldest, err := OverdueRetiredImages(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 1, count, "only the key whose delete never succeeds is late")
	assert.InDelta(t, 398*24, oldest.Hours(), 1)
}

func TestReleasedKeyCannotBePublishedAndStorageFailureKeepsIt(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	user := testdb.CreateUser(t, db).String()
	key := "avatars/" + user + "/" + uuid.NewString()
	insertDueObligation(t, db, key)
	_, err := db.Exec(`UPDATE tier1_erasure_delete_obligations SET created_at = now() - interval '25 hours'`)
	require.NoError(t, err)

	store := &reclaimDeleteStore{err: errors.New("storage refused")}
	reclaimer := NewTier1ErasureReclaimer(db, store, logger.New("test"))
	_, err = reclaimer.reclaimDue(t.Context(), 10)
	require.NoError(t, err)
	assert.Zero(t, sweepRetired(t, db), "an unconfirmed delete releases nothing")

	store.err = nil
	_, err = db.Exec(`UPDATE tier1_erasure_delete_obligations SET reconcile_after = now()`)
	require.NoError(t, err)
	_, err = reclaimer.reclaimDue(t.Context(), 10)
	require.NoError(t, err)
	assert.EqualValues(t, 1, sweepRetired(t, db))
	assert.Empty(t, blockedKeys(t, db))

	var admitted bool
	require.NoError(t, db.QueryRow(profileTier1MediaAdmittedQuery, key, user).Scan(&admitted))
	assert.False(t, admitted, "a late write to a released key has no record to be served from")
}

func TestRetiredImageRecordsGoAndLiveOnesStay(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	user := testdb.CreateUser(t, db).String()
	add := func(key string, slot any, deleted bool) {
		_, err := db.Exec(`INSERT INTO media_files (uploader_id, file_type, media_tier, mime_type, file_size, storage_key, profile_slot, deleted_at)
			VALUES ($1, 'photo', 1, 'image/png', 1, $2, $3, CASE WHEN $4 THEN now() - interval '2 hours' END)`, user, key, slot, deleted)
		require.NoError(t, err)
	}
	live, blocked := "avatars/"+user+"/"+uuid.NewString(), "avatars/"+user+"/"+uuid.NewString()
	icon, screenshot := "server-icons/"+uuid.NewString(), "feedback-screenshots/"+uuid.NewString()
	add(live, "avatar", false)
	add(blocked, "avatar", true)
	insertDueObligation(t, db, blocked)
	add("avatars/"+user+"/"+uuid.NewString(), "avatar", true)
	add(icon, nil, false)
	add(icon, nil, true)
	add(screenshot, nil, true)

	count, oldest, err := OverdueRetiredImages(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 2, count)
	assert.InDelta(t, 2, oldest.Hours(), 0.1)
	assert.EqualValues(t, 2, sweepRetired(t, db))
	var left int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM media_files WHERE storage_key = ANY(ARRAY[$1, $2, $3, $4])`,
		live, blocked, icon, screenshot).Scan(&left))
	assert.Equal(t, 4, left)
}

func TestRetiredImagesSweepReportsFailure(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ended, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	<-ended.Done()
	_, err := SweepRetiredImages(ended, db)
	require.Error(t, err)
	_, _, err = OverdueRetiredImages(ended, db)
	require.Error(t, err)
}

// The count must use the same conditions as the sweeps, or a row could stay
// without a report.
func TestOverdueRetiredImagesUsesTheSweepConditions(t *testing.T) {
	require.Contains(t, overdueRetiredImagesSQL, spentKeyExclusion)
	require.Contains(t, overdueRetiredImagesSQL, retiredImageRow)
}
