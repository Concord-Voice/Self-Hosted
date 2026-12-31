package mfa

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type recordingFamilyCloser struct {
	closed []uuid.UUID
	err    error
}

func (r *recordingFamilyCloser) DisconnectFamilyContext(_ context.Context, _, family uuid.UUID) error {
	r.closed = append(r.closed, family)
	return r.err
}

// emailChangeRig is a confirm endpoint with an injectable database and a fence
// that has no post-commit evictor, so only the handler itself can close sockets.
type emailChangeRig struct {
	h        *Handler
	hook     *stmthook.Hook
	closer   *recordingFamilyCloser
	userID   string
	oldEmail string
	newEmail string
	confirm  func() *httptest.ResponseRecorder
}

func newEmailChangeRig(t *testing.T) *emailChangeRig {
	t.Helper()
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	hook, hooked := stmthook.Open(t)
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	log := logger.New("error")

	rig := &emailChangeRig{
		hook:     hook,
		closer:   &recordingFamilyCloser{},
		userID:   dbtest.CreateUser(t, db).String(),
		newEmail: "moved-" + uuid.NewString()[:8] + "@example.test",
	}
	mintLiveFamily(t, db, rig.userID)
	require.NoError(t, db.QueryRow(`SELECT email FROM users WHERE id = $1`, rig.userID).Scan(&rig.oldEmail))
	// A refresh row that no login family holds.
	_, err := db.Exec(`INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, NOW() + interval '1 day')`, rig.userID, uuid.NewString())
	require.NoError(t, err)

	rig.h = &Handler{db: hooked, redis: rdb, log: log, credFence: credepoch.New(hooked, rdb, log)}
	rig.h.SetFamilyCloser(rig.closer)
	router := newBackupEmailInternalRouter(rig.h, rig.userID, "")
	changeID := uuid.NewString()
	rig.confirm = func() *httptest.ResponseRecorder {
		// A new code gets its own attempts.
		require.NoError(t, rdb.Del(t.Context(), redisKeyOTPAttemptsPfx+redisKeyPrimaryEmailChangePfx+changeID).Err())
		require.NoError(t, rdb.Set(t.Context(), redisKeyPrimaryEmailChangePfx+changeID,
			rig.userID+":"+rig.newEmail+":"+hashCodeSHA256("123456"), time.Minute).Err())
		return doInternalReq(router, http.MethodPost, "/email/confirm", `{"change_id":"`+changeID+`","code":"123456"}`)
	}
	return rig
}

func (rig *emailChangeRig) state(t *testing.T) (email string, live int) {
	t.Helper()
	require.NoError(t, rig.h.db.QueryRow(`SELECT email, (SELECT count(*) FROM refresh_tokens WHERE user_id = users.id AND revoked_at IS NULL)
		FROM users WHERE id = $1`, rig.userID).Scan(&email, &live))
	return email, live
}

// The sockets are closed before the response, and a failed close never fails
// the committed change.
func TestEmailChangeClosesFamiliesBeforeTheResponse(t *testing.T) {
	for name, closeErr := range map[string]error{"closed": nil, "close fails": errors.New("hub stopped")} {
		t.Run(name, func(t *testing.T) {
			rig := newEmailChangeRig(t)
			rig.closer.err = closeErr
			w := rig.confirm()
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Len(t, rig.closer.closed, 1)
			email, live := rig.state(t)
			require.Equal(t, rig.newEmail, email)
			require.Zero(t, live, "every refresh row is revoked, with or without a family")
		})
	}
}

// When the COMMIT reply is lost, the change may be durable: the response is an
// error, but the sessions that ended are still closed.
func TestEmailChangeAmbiguousCommit(t *testing.T) {
	for name, durable := range map[string]bool{"durable": true, "rolled back": false} {
		t.Run(name, func(t *testing.T) {
			rig := newEmailChangeRig(t)
			rig.hook.ArmCommit(durable, stmthook.ErrInjected)
			require.Equal(t, http.StatusInternalServerError, rig.confirm().Code)
			email, live := rig.state(t)
			if durable {
				require.Equal(t, rig.newEmail, email)
				require.Zero(t, live)
				require.Len(t, rig.closer.closed, 1)
				return
			}
			require.Equal(t, rig.oldEmail, email)
			require.Equal(t, 1, live)
			require.Empty(t, rig.closer.closed)
		})
	}
}

// A storage failure is not a refused session, and it changes nothing.
func TestEmailChangeStorageFailureChangesNothing(t *testing.T) {
	rig := newEmailChangeRig(t)
	for _, tc := range []struct {
		name, statement string
		want            int
	}{
		{"writer barrier", "FROM login_family_rollout", http.StatusServiceUnavailable},
		{"users row", "FROM users WHERE id = $1 FOR NO KEY UPDATE", http.StatusServiceUnavailable},
		{"displaced address", "INSERT INTO user_email_reservations", http.StatusInternalServerError},
		{"new address", "UPDATE users SET email = $1", http.StatusInternalServerError},
		{"family capture", "SELECT f.family_id FROM login_families f", http.StatusInternalServerError},
		{"refresh rows", "UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1", http.StatusInternalServerError},
		{"MFA stamp", "SELECT mfa_enabled_at FROM users", http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig.hook.Arm([]string{tc.statement}, nil, stmthook.ErrInjected)
			w := rig.confirm()
			seen, _ := rig.hook.Report()
			require.Equal(t, 1, seen, "the statement never ran")
			require.Equal(t, tc.want, w.Code, w.Body.String())
			email, live := rig.state(t)
			require.Equal(t, rig.oldEmail, email)
			require.Equal(t, 1, live)
			require.Empty(t, rig.closer.closed)
		})
	}
	require.Equal(t, http.StatusOK, rig.confirm().Code, "the same change still succeeds afterwards")
}

func TestEmailChangeRefusesWithoutTheFence(t *testing.T) {
	rig := newEmailChangeRig(t)
	rig.h.credFence = nil
	require.Equal(t, http.StatusServiceUnavailable, rig.confirm().Code)
	email, live := rig.state(t)
	require.Equal(t, rig.oldEmail, email)
	require.Equal(t, 1, live)
}

func TestEmailChangeRefusesAnUnknownUser(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	for _, id := range []string{"not-a-uuid", uuid.NewString()} {
		tx, err := db.Begin()
		require.NoError(t, err)
		_, status, _ := (&Handler{}).applyPrimaryEmailChangeTx(t.Context(), tx, id, "nobody@example.test", "", "", nil)
		require.Equal(t, http.StatusUnauthorized, status, id)
		require.NoError(t, tx.Rollback())
	}
}

// A database fault must not read as an ended session: the apps sign out on a 401.
func TestVerifyBackupEmailStorageFailureIsNot401(t *testing.T) {
	rig := newEmailChangeRig(t)
	backupID := uuid.NewString()
	require.NoError(t, rig.h.redis.Set(t.Context(), fmt.Sprintf(redisKeyBackupEmailVerifyCode, backupID),
		rig.userID+":"+rig.newEmail+":"+hashCodeSHA256("123456"), time.Minute).Err())
	rig.hook.Arm([]string{"FROM users WHERE id = $1 FOR SHARE"}, nil, stmthook.ErrInjected)
	w := doInternalReq(newBackupEmailInternalRouter(rig.h, rig.userID, ""), http.MethodPost,
		"/backup-emails/"+backupID+"/verify", `{"code":"123456"}`)
	seen, _ := rig.hook.Report()
	require.Equal(t, 1, seen, "the statement never ran")
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
}
