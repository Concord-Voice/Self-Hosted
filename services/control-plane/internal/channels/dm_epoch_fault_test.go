package channels

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

var errInjected = errors.New("injected database fault")

// failOn returns a fault function that fails the first statement containing
// marker, so the test drives exactly one database-error branch.
func failOn(marker string) func(string) error {
	return func(query string) error {
		if strings.Contains(query, marker) {
			return errInjected
		}
		return nil
	}
}

// faultyHandler is a handler over the fixture's database whose connections
// fail the statements fail selects.
func (f budgetFixture) faultyHandler(t *testing.T, fail func(string) error) *Handler {
	t.Helper()
	return &Handler{db: dbtest.OpenFaulty(t, fail), log: logger.New("test")}
}

func (f budgetFixture) committedVersions(t *testing.T) int {
	t.Helper()
	var n int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM dm_channel_keys WHERE conversation_id = $1 AND key_version > 1`, f.conv).Scan(&n))
	return n
}

// Each database failure of a DM distribution surfaces to the caller and leaves
// no successor epoch behind.
func TestDistributeDMKeys_DatabaseFaultsLeaveNoSuccessor(t *testing.T) {
	two := 2
	reserved := dmRotationBudgetReservation{status: dmRotationBudgetReserved}
	for _, tc := range []struct {
		name   string
		marker string
		want   string
	}{
		{"timeouts cannot be set", "lock_timeout", "set distribution timeouts"},
		{"unfenced claim cannot be classified", "SELECT 1 FROM dm_key_revocations", "classify dm successor claim"},
		{"rotation authority unreadable", "dc.created_by = $2", ""},
		{"commit fails", dbtest.CommitStatement, "commit dm distribution tx"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBudgetFixture(t)
			h := f.faultyHandler(t, failOn(tc.marker))

			_, err := h.distributeDMKeys(context.Background(), f.owner, "", f.conv,
				f.wraps(f.owner, f.member), versionsAt(1, f.owner, f.member), dmRotationRequest{explicitVersion: &two, budget: reserved})

			require.ErrorIs(t, err, errInjected)
			if tc.want != "" {
				assert.ErrorContains(t, err, tc.want)
			}
			assert.Zero(t, f.committedVersions(t), "a failed distribution commits no successor wrap")
		})
	}
}

// A pool that cannot open a transaction fails the distribution before any
// statement runs.
func TestDistributeDMKeys_BeginFailure(t *testing.T) {
	f := newBudgetFixture(t)
	closed := dbtest.OpenFaulty(t, func(string) error { return nil })
	require.NoError(t, closed.Close())
	h := &Handler{db: closed, log: logger.New("test")}
	two := 2

	_, err := h.distributeDMKeys(context.Background(), f.owner, "", f.conv, f.wraps(f.owner, f.member), versionsAt(1, f.owner, f.member),
		dmRotationRequest{explicitVersion: &two, budget: dmRotationBudgetReservation{status: dmRotationBudgetReserved}})

	require.ErrorContains(t, err, "begin dm distribution tx")
	assert.Zero(t, f.committedVersions(t))
}

// The successor-admit seam runs inside the distribution transaction, after the
// claim is admitted and before any successor wrap exists.
func TestDistributeDMKeys_SuccessorAdmitHookRunsInsideTheTransactionBeforeTheWraps(t *testing.T) {
	f := newBudgetFixture(t)
	calls, wrapsAtHook := 0, -1
	f.h.afterDMSuccessorAdmitHook = func(tx *sql.Tx) {
		calls++
		require.NoError(t, tx.QueryRow(`SELECT COUNT(*) FROM dm_channel_keys WHERE conversation_id = $1 AND key_version = 2`, f.conv).Scan(&wrapsAtHook))
	}
	two := 2

	outcome, err := f.h.distributeDMKeys(context.Background(), f.owner, "", f.conv, f.wraps(f.owner, f.member), versionsAt(1, f.owner, f.member),
		dmRotationRequest{explicitVersion: &two, budget: dmRotationBudgetReservation{status: dmRotationBudgetReserved}})

	require.NoError(t, err)
	assert.Equal(t, 1, calls)
	assert.Zero(t, wrapsAtHook, "the hook sees the transaction before the successor wraps are written")
	assert.True(t, outcome.unfencedRotation)
	assert.Equal(t, 2, f.committedVersions(t), "both participants hold the successor epoch")
}

func TestDMRotationBudgetExhaustedError_Message(t *testing.T) {
	err := &dmRotationBudgetExhaustedError{retryAfter: time.Minute}
	assert.Equal(t, errDMRotationBudgetExhausted.Error(), err.Error())
	assert.ErrorIs(t, err, errDMRotationBudgetExhausted)
}

// A reservation that cannot be returned is logged and does not fail the
// request; the counter stays one high, which errs toward refusing.
func TestReleaseDMRotateBudget_RedisFailureIsLogged(t *testing.T) {
	var out bytes.Buffer
	dead := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 50 * time.Millisecond})
	t.Cleanup(func() { assert.NoError(t, dead.Close()) })
	h := &Handler{redis: dead, log: logger.NewWithWriter(&out)}

	assert.NotPanics(t, func() {
		h.releaseDMRotateBudget(dmRotationBudgetReservation{status: dmRotationBudgetReserved, key: "ratelimit:dm_rotate:" + uuid.NewString()})
	})

	assert.Contains(t, out.String(), "dm rotation budget release failed")
}

// appendDMEpochRevocation reports each database failure instead of reading it
// as "not a participant" or "no revocation", which would hide a missed fence.
func TestAppendDMEpochRevocation_DatabaseFaults(t *testing.T) {
	for _, tc := range []struct{ name, marker string }{
		{"participant lookup", "SELECT EXISTS(SELECT 1 FROM dm_participants"},
		{"revocation lookup", "SELECT revoked_epoch, successor_epoch, reason"},
		{"issued epoch", "SELECT GREATEST("},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBudgetFixture(t)
			_, err := f.db.Exec(`INSERT INTO dm_key_revocations (conversation_id, revoked_epoch, successor_epoch, reason)
				VALUES ($1, 1, 2, 'member_removed')`, f.conv)
			require.NoError(t, err)
			h := f.faultyHandler(t, failOn(tc.marker))
			var revocations []epochRevocationInfo

			err = h.appendDMEpochRevocation(context.Background(), &revocations, f.conv, f.owner, 1)

			require.ErrorIs(t, err, errInjected)
			assert.Empty(t, revocations, "a failed check reports nothing")
		})
	}
}

// ValidateEpochs answers 500 when a DM epoch cannot be checked, rather than an
// empty revocation list that tells the client its cached epoch is current.
func TestValidateEpochs_DMEpochCheckFailureIs500(t *testing.T) {
	f := newBudgetFixture(t)
	_, err := f.db.Exec(`INSERT INTO dm_key_revocations (conversation_id, revoked_epoch, successor_epoch, reason)
		VALUES ($1, 1, 2, 'member_removed')`, f.conv)
	require.NoError(t, err)
	h := f.faultyHandler(t, failOn("SELECT EXISTS(SELECT 1 FROM dm_participants"))
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/validate-epochs",
		strings.NewReader(`{"dm_epochs":{"`+f.conv+`":1}}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("user_id", f.owner)

	h.ValidateEpochs(c)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Contains(t, w.Body.String(), errMsgValidateEpochsFailed)
	assert.NotContains(t, w.Body.String(), "dm_revocations", "no partial result is returned")
}
