package dm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/mediaproof"
)

func waitForGoroutineInLifecycleLock(t *testing.T, callerFn string) {
	t.Helper()
	stack := make([]byte, 1<<20)
	require.Eventually(t, func() bool {
		n := runtime.Stack(stack, true)
		for _, goroutine := range strings.Split(string(stack[:n]), "\n\n") {
			if strings.Contains(goroutine, ".LockDMCallLifecycle(") && strings.Contains(goroutine, callerFn) {
				return true
			}
		}
		return false
	}, 3*time.Second, 10*time.Millisecond, "%s must block in LockDMCallLifecycle", callerFn)
}

func assertUserAndConversationRowLocksAvailable(t *testing.T, f familyDMFixture) {
	t.Helper()
	probeTx, err := f.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = probeTx.Rollback() }()

	var lockedUser, lockedConv uuid.UUID
	require.NoError(t, probeTx.QueryRow(`SELECT id FROM users WHERE id = $1 FOR UPDATE NOWAIT`, f.actor).Scan(&lockedUser),
		"caller must not hold users row lock while waiting for LockDMCallLifecycle")
	require.NoError(t, probeTx.QueryRow(`SELECT id FROM dm_conversations WHERE id = $1 FOR UPDATE NOWAIT`, f.conversation).Scan(&lockedConv),
		"caller must not hold dm_conversations row lock while waiting for LockDMCallLifecycle")
	require.NoError(t, probeTx.Rollback())
}

func newAbortMediaAuthRequest(f familyDMFixture, callID uuid.UUID) *http.Request {
	body := `{"call_id":"` + callID.String() + `"}`
	req := httptest.NewRequest(http.MethodDelete, "/dm/conversations/"+f.conversation.String()+"/voice/authorize", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.token)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := mediaproof.Sign(
		mediaproof.DeriveKey(f.secret, dmVoiceMediaProofKeyContext),
		dmVoiceMediaProofVersion,
		ts,
		http.MethodDelete,
		f.conversation.String(),
		callID.String(),
		mediaproof.TokenDigest(f.token),
	)
	req.Header.Set(dmVoiceMediaTimestampHeader, ts)
	req.Header.Set(dmVoiceMediaProofHeader, sig)
	return req
}

func newLockOrderRouter(f familyDMFixture) *gin.Engine {
	r := gin.New()
	r.Use(middleware.AuthRequired(f.secret, f.redis, f.db, credepoch.New(f.db, f.redis, logger.New("test"))))
	r.POST("/join", func(c *gin.Context) {
		_, call, ok := f.handler.authorizeVoiceJoinTx(c, f.conversation.String(), f.actor.String(), f.conversation, f.actor, uuid.Nil)
		if ok {
			c.JSON(http.StatusOK, gin.H{"call": call})
		}
	})
	r.DELETE("/dm/conversations/:id/voice/authorize", f.handler.AbortDMVoiceMediaAuthorization)
	return r
}

func TestDMVoiceJoin_AcquiresLifecycleLockBeforeDBRowLocks(t *testing.T) {
	f := newFamilyDMFixture(t)
	r := newLockOrderRouter(f)

	unlock := LockDMCallLifecycle(f.conversation)
	unlocked := false
	defer func() {
		if !unlocked {
			unlock()
		}
	}()

	w := httptest.NewRecorder()
	done := make(chan struct{})
	defer func() {
		if !unlocked {
			unlock()
			unlocked = true
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}()
	go func() {
		defer close(done)
		r.ServeHTTP(w, f.request())
	}()

	waitForGoroutineInLifecycleLock(t, ".authorizeVoiceJoinTx(")
	assertUserAndConversationRowLocksAvailable(t, f)

	unlock()
	unlocked = true
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("authorizeVoiceJoinTx did not finish after lifecycle unlock")
	}
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestAbortDMVoiceMediaAuthorization_AcquiresLifecycleLockBeforeDBRowLocks(t *testing.T) {
	f := newFamilyDMFixture(t)
	callID := uuid.New()
	lease := VoiceCallLease{
		ConversationID:  f.conversation,
		CallID:          callID,
		CallerUserID:    f.actor,
		MediaAuthorized: true,
	}
	require.NoError(t, RefreshDMVoiceCallLease(context.Background(), f.redis, lease, DMVoiceCallReservationTTL, true))
	require.NoError(t, MarkDMVoiceCallMediaAuthorized(context.Background(), f.redis, f.conversation, callID))

	r := newLockOrderRouter(f)
	unlock := LockDMCallLifecycle(f.conversation)
	unlocked := false
	defer func() {
		if !unlocked {
			unlock()
		}
	}()

	w := httptest.NewRecorder()
	done := make(chan struct{})
	defer func() {
		if !unlocked {
			unlock()
			unlocked = true
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}()
	go func() {
		defer close(done)
		r.ServeHTTP(w, newAbortMediaAuthRequest(f, callID))
	}()

	waitForGoroutineInLifecycleLock(t, ".AbortDMVoiceMediaAuthorization(")
	assertUserAndConversationRowLocksAvailable(t, f)

	unlock()
	unlocked = true
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("AbortDMVoiceMediaAuthorization did not finish after lifecycle unlock")
	}
	assert.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
}

func TestDMVoiceLockOrder_ConcurrentJoinAbortAndLifecycleHolder(t *testing.T) {
	f := newFamilyDMFixture(t)
	r := newLockOrderRouter(f)

	const iterations = 12
	var wg sync.WaitGroup
	errs := make(chan string, iterations*3)
	wg.Add(3)

	go func() {
		defer wg.Done()
		for range iterations {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, f.request())
			if w.Code != http.StatusOK {
				errs <- "join returned unexpected status " + strconv.Itoa(w.Code) + ": " + w.Body.String()
			}
		}
	}()

	go func() {
		defer wg.Done()
		for range iterations {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, newAbortMediaAuthRequest(f, uuid.New()))
			if w.Code != http.StatusConflict && w.Code != http.StatusNoContent {
				errs <- "abort returned unexpected status " + strconv.Itoa(w.Code) + ": " + w.Body.String()
			}
		}
	}()

	go func() {
		defer wg.Done()
		for range iterations {
			unlock := LockDMCallLifecycle(f.conversation)
			tx, err := f.db.BeginTx(context.Background(), nil)
			if err != nil {
				unlock()
				errs <- "begin tx: " + err.Error()
				return
			}
			var conv uuid.UUID
			if err := tx.QueryRow(`SELECT id FROM dm_conversations WHERE id = $1 FOR UPDATE`, f.conversation).Scan(&conv); err != nil {
				_ = tx.Rollback()
				unlock()
				errs <- "lock conv: " + err.Error()
				return
			}
			_ = tx.Rollback()
			unlock()
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("deadlock or timeout during concurrent DM voice lock-order stress test")
	}
	close(errs)
	for msg := range errs {
		t.Errorf("%s", msg)
	}
}
