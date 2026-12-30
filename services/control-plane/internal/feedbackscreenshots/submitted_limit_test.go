package feedbackscreenshots

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// submittedAtSQL is the submission time as every query in service.go writes it.
const submittedAtSQL = `COALESCE(fs.retained_at-INTERVAL '72 hours',LEAST(fs.created_at,(SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key='feedback-screenshots/'||fs.object_key::text)))`

// limited returns the service as a self-hosted instance runs it, with removed
// recording each object deletion as backend and key.
func limited(db *sql.DB, removed *[]string, removeErr *error) *Service {
	svc := New(db)
	svc.SubmittedLimit = SelfHostedLimit
	svc.Remove = func(_ context.Context, backend *string, key string) error {
		name := "legacy"
		if backend != nil {
			name = *backend
		}
		*removed = append(*removed, name+":"+key)
		return *removeErr
	}
	return svc
}

func submitForTest(t *testing.T, svc *Service, userID string) string {
	t.Helper()
	id := uuid.NewString()
	stageForTest(t, svc, userID, id, []byte("submitted"))
	paths := []string{publicPathForTest(id)}
	require.NoError(t, svc.ConfirmPublished(context.Background(), pinForTest(t, svc, userID, paths), paths))
	return id
}

// ageForTest moves the submission, and the upload an hour before it, back.
func ageForTest(t *testing.T, db *sql.DB, id string, age time.Duration) {
	t.Helper()
	_, err := db.Exec(`UPDATE feedback_screenshot_uploads
		SET retained_at=NOW()-make_interval(secs=>$2)+INTERVAL '72 hours',
			created_at=NOW()-make_interval(secs=>$2)-INTERVAL '1 hour' WHERE object_key=$1`, id, age.Seconds())
	require.NoError(t, err)
}

func readable(t *testing.T, svc *Service, id string) bool {
	t.Helper()
	_, _, _, allowed, err := svc.Read(context.Background(), storageKeyForTest(id))
	require.NoError(t, err)
	return allowed
}

func stateForTest(t *testing.T, db *sql.DB, id string) string {
	t.Helper()
	var state string
	require.NoError(t, db.QueryRow(`SELECT state FROM feedback_screenshot_uploads WHERE object_key=$1`, id).Scan(&state))
	return state
}

func TestSubmittedLimitEndsReadsAtDay45WithoutTheWorker(t *testing.T) {
	db, userID := setup(t)
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	id := submitForTest(t, svc, userID)

	ageForTest(t, db, id, SelfHostedLimit-time.Minute)
	require.True(t, readable(t, svc, id), "the upload is already older than 45 days, the submission is not")

	ageForTest(t, db, id, SelfHostedLimit)
	require.False(t, readable(t, svc, id))
	pinForTest(t, svc, userID, []string{publicPathForTest(id)})
	require.False(t, readable(t, svc, id), "a second report must not extend the first")
	require.True(t, readable(t, New(db), id), "without a limit nothing changes")

	legacy := submitForTest(t, svc, userID)
	_, err := db.Exec(`UPDATE feedback_screenshot_uploads SET retained_at=NULL WHERE object_key=$1`, legacy)
	require.NoError(t, err)
	require.True(t, readable(t, svc, legacy))
	_, err = db.Exec(`UPDATE media_files SET created_at=NOW()-INTERVAL '45 days' WHERE storage_key=$1`, storageKeyForTest(legacy))
	require.NoError(t, err)
	require.False(t, readable(t, svc, legacy), "migration 000177's row must not start a fresh term")

	unknown := uuid.NewString()
	require.False(t, readable(t, svc, unknown))
	require.True(t, readable(t, New(db), unknown))
}

func TestSubmissionJustBeforeTheStagingDeadlineCountsFromSubmission(t *testing.T) {
	db, userID := setup(t)
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	id := uuid.NewString()
	stageForTest(t, svc, userID, id, []byte("late"))
	_, err := db.Exec(`UPDATE feedback_screenshot_uploads SET created_at=NOW()-INTERVAL '71 hours 59 minutes',expires_at=NOW()+INTERVAL '1 minute' WHERE object_key=$1`, id)
	require.NoError(t, err)
	paths := []string{publicPathForTest(id)}
	require.NoError(t, svc.ConfirmPublished(context.Background(), pinForTest(t, svc, userID, paths), paths))
	var age float64
	require.NoError(t, db.QueryRow(`SELECT EXTRACT(EPOCH FROM NOW()-`+submittedAtSQL+`) FROM feedback_screenshot_uploads fs WHERE object_key=$1`, id).Scan(&age))
	require.InDelta(t, 0, age, 60)
}

func TestSweepRemovesObjectsPastTheSubmittedLimit(t *testing.T) {
	db, userID := setup(t)
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	recent := submitForTest(t, svc, userID)
	staged := submitForTest(t, svc, userID)
	offloaded := submitForTest(t, svc, userID)
	markOffloadedForTest(t, db, offloaded)
	uncertain := submitForTest(t, svc, userID)
	_, err := db.Exec(`UPDATE feedback_screenshot_uploads SET put_attempts=1,storage_backend='vendor' WHERE object_key=$1`, uncertain)
	require.NoError(t, err)
	unrecorded := submitForTest(t, svc, userID) // Only the media record names the store that reads use.
	markOffloadedForTest(t, db, unrecorded)
	_, err = db.Exec(`UPDATE media_files SET storage_backend='vendor' WHERE storage_key=$1`, storageKeyForTest(unrecorded))
	require.NoError(t, err)
	expired := []string{staged, offloaded, uncertain, unrecorded}
	for _, id := range expired {
		ageForTest(t, db, id, SelfHostedLimit)
	}

	count, err := svc.Sweep(context.Background())
	require.NoError(t, err)
	require.Equal(t, len(expired), count)
	require.ElementsMatch(t, []string{
		"legacy:" + storageKeyForTest(offloaded),
		"vendor:" + storageKeyForTest(uncertain),
		"vendor:" + storageKeyForTest(unrecorded),
	}, removed)
	require.Equal(t, "pinned", stateForTest(t, db, recent))
	for _, id := range expired {
		require.Equal(t, "deleted", stateForTest(t, db, id))
	}
	var bytesLeft int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM feedback_screenshot_uploads WHERE state='deleted' AND staged_data IS NOT NULL`).Scan(&bytesLeft))
	require.Zero(t, bytesLeft)
}

func TestFailedRemovalStaysVisibleUntilARetrySucceeds(t *testing.T) {
	db, userID := setup(t)
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	id := submitForTest(t, svc, userID)
	markOffloadedForTest(t, db, id)
	ageForTest(t, db, id, SelfHostedLimit+50*time.Hour)
	removeErr = fmt.Errorf("failed to delete object %q: unavailable", storageKeyForTest(id))

	var logs bytes.Buffer
	log := logger.NewWithWriter(&logs)
	svc.runPass(context.Background(), nil, nil, log)
	svc.reportEndedAccess(context.Background(), log)
	require.Equal(t, "pinned", stateForTest(t, db, id), "the row records the unfinished work")
	require.False(t, readable(t, svc, id))
	require.Contains(t, logs.String(), "unavailable")
	require.Contains(t, logs.String(), "overdue_count=1 ")
	require.Contains(t, logs.String(), "removal_failed_count=1 ")
	require.Contains(t, logs.String(), "oldest_overdue_hours=50 ")
	require.Contains(t, logs.String(), "none since start")
	require.NotContains(t, logs.String(), id)

	// The next pass finds nothing due, because the row waits for its retry.
	logs.Reset()
	svc.runPass(context.Background(), nil, nil, log)
	svc.reportEndedAccess(context.Background(), log)
	require.Contains(t, logs.String(), "level=WARN")
	require.Contains(t, logs.String(), "removal_failed_count=1 ")
	require.Contains(t, logs.String(), "last_pass_without_new_failure=")

	// A restart keeps the deadline and the retry.
	removeErr = nil
	restarted := limited(db, &removed, &removeErr)
	_, err := db.Exec(`UPDATE feedback_screenshot_uploads SET retry_at=NOW() WHERE object_key=$1`, id)
	require.NoError(t, err)
	logs.Reset()
	restarted.runPass(context.Background(), nil, nil, log)
	restarted.reportEndedAccess(context.Background(), log)
	require.Equal(t, "deleted", stateForTest(t, db, id))
	require.Len(t, removed, 2)
	require.Contains(t, logs.String(), "overdue_count=0 ")
	require.NotContains(t, logs.String(), "none since start")

	restarted.Remove = nil
	unwired := submitForTest(t, svc, userID)
	markOffloadedForTest(t, db, unwired)
	ageForTest(t, db, unwired, SelfHostedLimit)
	_, err = restarted.Sweep(context.Background())
	require.ErrorIs(t, err, ErrInvalid)
	require.Equal(t, "pinned", stateForTest(t, db, unwired))
}

func TestWithdrawEndsAccessAndSkipsTheRetryLease(t *testing.T) {
	db, userID := setup(t)
	ctx := context.Background()
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	id := submitForTest(t, svc, userID)
	markOffloadedForTest(t, db, id)
	_, err := db.Exec(`UPDATE feedback_screenshot_uploads SET retry_at=NOW()+INTERVAL '1 hour' WHERE object_key=$1`, id)
	require.NoError(t, err)

	require.ErrorIs(t, svc.Withdraw(ctx, uuid.NewString(), id), ErrInvalid)
	require.ErrorIs(t, svc.Withdraw(ctx, "nobody", id), ErrInvalid)
	require.ErrorIs(t, svc.Withdraw(ctx, userID, "not-an-id"), ErrInvalid)
	require.True(t, readable(t, svc, id))

	require.NoError(t, svc.Withdraw(ctx, userID, id))
	require.False(t, readable(t, svc, id))
	require.ErrorIs(t, svc.Withdraw(ctx, userID, id), ErrInvalid)
	var metadata int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM media_files WHERE storage_key=$1`, storageKeyForTest(id)).Scan(&metadata))
	require.Zero(t, metadata)

	cancelled := uuid.NewString()
	stageForTest(t, svc, userID, cancelled, []byte("never submitted"))
	require.NoError(t, svc.Withdraw(ctx, userID, cancelled))
	require.False(t, readable(t, svc, cancelled))

	count, err := svc.Sweep(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, count)
	require.Equal(t, []string{"legacy:" + storageKeyForTest(id)}, removed)
	require.Equal(t, "deleted", stateForTest(t, db, cancelled))
}

func TestWithdrawDuringAnUploadRemovesTheUploadedObject(t *testing.T) {
	db, userID := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	id := submitForTest(t, svc, userID)
	withdrawn := make(chan error, 1)
	putter := &fakePutter{onPut: func() {
		go func() { withdrawn <- svc.Withdraw(ctx, userID, id) }()
		require.Eventually(t, func() bool {
			var waiting int
			err := db.QueryRow(`SELECT COUNT(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%expires_at=NOW()%'`).Scan(&waiting)
			return err == nil && waiting == 1
		}, 4*time.Second, 10*time.Millisecond, "the withdrawal must wait for the upload")
	}}
	count, err := svc.Offload(ctx, resolveFakePutter(putter), &allowChecker{})
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.NoError(t, <-withdrawn)
	_, err = svc.Sweep(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"legacy:" + storageKeyForTest(id)}, removed)
}

func TestReportEndedAccess(t *testing.T) {
	db, userID := setup(t)
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	legacy := submitForTest(t, svc, userID)
	_, err := db.Exec(`UPDATE feedback_screenshot_uploads SET retained_at=NULL WHERE object_key=$1`, legacy)
	require.NoError(t, err)
	var logs bytes.Buffer
	log := logger.NewWithWriter(&logs)
	New(db).reportEndedAccess(context.Background(), log)
	require.Empty(t, logs.String(), "the hosted service has its own report")
	svc.reportEndedAccess(context.Background(), log)
	require.Contains(t, logs.String(), "legacy_dates_count=1 ")
	require.Contains(t, logs.String(), "overdue_count=0 ")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	svc.reportEndedAccess(ctx, log)
	require.Contains(t, logs.String(), "feedback screenshot removal report failed")
}

func TestReportCountsAWithdrawnUploadThatIsNotReclaimed(t *testing.T) {
	db, userID := setup(t)
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	id := uuid.NewString()
	stageForTest(t, svc, userID, id, []byte("never submitted"))
	require.NoError(t, svc.Withdraw(context.Background(), userID, id))
	var logs bytes.Buffer
	log := logger.NewWithWriter(&logs)
	svc.reportEndedAccess(context.Background(), log)
	require.Contains(t, logs.String(), "overdue_count=1 ")
	require.Contains(t, logs.String(), "legacy_dates_count=0 ")
	require.Contains(t, logs.String(), "level=INFO")
	_, err := db.Exec(`UPDATE feedback_screenshot_uploads SET expires_at=NOW()-INTERVAL '3 hours' WHERE object_key=$1`, id)
	require.NoError(t, err)
	logs.Reset()
	svc.reportEndedAccess(context.Background(), log)
	require.Contains(t, logs.String(), "level=WARN", "old unfinished work warns even without a recorded failure")
}

// This test takes the real removal budget of a pass, 10 seconds.
func TestAHungStoreDoesNotFailTheRowsThatThePassNeverTried(t *testing.T) {
	db, userID := setup(t)
	ctx := context.Background()
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	const images = 4
	for range images {
		id := submitForTest(t, svc, userID)
		markOffloadedForTest(t, db, id)
		ageForTest(t, db, id, SelfHostedLimit)
	}
	staged := submitForTest(t, svc, userID)
	ageForTest(t, db, staged, SelfHostedLimit)
	tried := 0
	svc.Remove = func(ctx context.Context, _ *string, _ string) error {
		tried++
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.LessOrEqual(t, time.Until(deadline), removeTimeout)
		<-ctx.Done()
		return ctx.Err()
	}
	count, err := svc.Sweep(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotErrorIs(t, err, errRemovalDeferred)
	require.Equal(t, 1, count, "an image without an object needs no store")
	require.Equal(t, "deleted", stateForTest(t, db, staged))
	require.Less(t, tried, images)
	var waiting int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM feedback_screenshot_uploads WHERE state='pinned' AND retry_at IS NOT NULL`).Scan(&waiting))
	require.Equal(t, tried, waiting, "only the images that were tried wait an hour")

	svc.Remove = func(context.Context, *string, string) error { return nil }
	count, err = svc.Sweep(ctx)
	require.NoError(t, err)
	require.Equal(t, images-tried, count, "the others go in the next pass")
}

func TestOffloadRefusesAnImagePastTheLimit(t *testing.T) {
	db, userID := setup(t)
	ctx := context.Background()
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	id := submitForTest(t, svc, userID)
	ageForTest(t, db, id, SelfHostedLimit)
	puts := 0
	putter := &fakePutter{onPut: func() { puts++ }}
	count, err := svc.Offload(ctx, func(*string) (ObjectPutter, error) {
		t.Fatal("an image past the limit must not be claimed")
		return nil, nil
	}, &allowChecker{})
	require.NoError(t, err)
	require.Zero(t, count)

	// It passes the limit after the claim: the check under the lock refuses it.
	ageForTest(t, db, id, 0)
	resolve := func(*string) (ObjectPutter, error) {
		ageForTest(t, db, id, SelfHostedLimit)
		return putter, nil
	}
	count, err = svc.Offload(ctx, resolve, &allowChecker{})
	require.NoError(t, err)
	require.Zero(t, count)
	require.Zero(t, puts)
	var attempts int
	require.NoError(t, db.QueryRow(`SELECT put_attempts FROM feedback_screenshot_uploads WHERE object_key=$1`, id).Scan(&attempts))
	require.Zero(t, attempts)
}

func TestSweepPurgesOldDeletedRecords(t *testing.T) {
	db, userID := setup(t)
	ctx := context.Background()
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	old, recent := submitForTest(t, svc, userID), submitForTest(t, svc, userID)
	require.NoError(t, svc.Withdraw(ctx, userID, old))
	require.NoError(t, svc.Withdraw(ctx, userID, recent))
	_, err := svc.Sweep(ctx)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE feedback_screenshot_uploads SET updated_at=NOW()-INTERVAL '45 days' WHERE object_key=$1`, old)
	require.NoError(t, err)
	_, err = New(db).Sweep(ctx)
	require.NoError(t, err)
	require.Equal(t, "deleted", stateForTest(t, db, old), "the hosted service keeps its records")
	_, err = svc.Sweep(ctx)
	require.NoError(t, err)
	var left int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM feedback_screenshot_uploads WHERE object_key=$1`, old).Scan(&left))
	require.Zero(t, left)
	require.Equal(t, "deleted", stateForTest(t, db, recent))
	require.False(t, readable(t, svc, old))
}

func TestStartReportsBeforeAndAfterTheFirstPass(t *testing.T) {
	db, userID := setup(t)
	var removed []string
	var removeErr error
	svc := limited(db, &removed, &removeErr)
	id := submitForTest(t, svc, userID)
	ageForTest(t, db, id, SelfHostedLimit)
	reports := make(chan string, 16)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	wait := svc.Start(ctx, nil, nil, logger.NewWithWriter(writerFunc(func(line []byte) (int, error) {
		if bytes.Contains(line, []byte("overdue_count=")) {
			reports <- string(line)
		}
		return len(line), nil
	})))
	require.Contains(t, <-reports, "overdue_count=1 ")
	require.Contains(t, <-reports, "overdue_count=0 ")
	cancel()
	wait()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(line []byte) (int, error) { return f(line) }

// Each query spells out the submission time, so one that drifts would read, keep
// or delete an image on a different clock from the others.
func TestSubmissionTimeIsWrittenTheSameEverywhere(t *testing.T) {
	source, err := os.ReadFile("service.go")
	require.NoError(t, err)
	copies := strings.Count(string(source), submittedAtSQL)
	require.NotZero(t, copies)
	require.Equal(t, copies, strings.Count(string(source), "retained_at-INTERVAL"))
	require.Equal(t, 72*time.Hour, reservationTTL)
}
