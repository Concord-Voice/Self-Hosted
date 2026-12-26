package friends

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSendFriendRequestTx_ErrorAndConflictBranches(t *testing.T) {
	boom := errors.New("boom")

	t.Run("eligibility query error", func(t *testing.T) {
		h, _, _ := rtHandler(func(q string, _ []driver.NamedValue) (*recRows, error) {
			if strings.Contains(q, "allow_friend_requests_from") {
				return nil, boom
			}
			return nil, nil
		})
		res := h.sendFriendRequestTx(context.Background(), rtAttacker, rtVictim)
		assert.Equal(t, http.StatusInternalServerError, res.statusCode)
		assert.Equal(t, errMsgFailedSendFriendRequest, res.errMsg)
	})

	t.Run("existing friendship check error", func(t *testing.T) {
		h, _, _ := rtHandler(func(q string, _ []driver.NamedValue) (*recRows, error) {
			if strings.Contains(q, "allow_friend_requests_from") {
				return row([]string{"eligible"}, true), nil
			}
			if strings.Contains(q, "SELECT status FROM friendships") {
				return nil, boom
			}
			return nil, nil
		})
		res := h.sendFriendRequestTx(context.Background(), rtAttacker, rtVictim)
		assert.Equal(t, http.StatusInternalServerError, res.statusCode)
	})

	t.Run("insert error", func(t *testing.T) {
		h, _, _ := rtHandler(func(q string, _ []driver.NamedValue) (*recRows, error) {
			switch {
			case strings.Contains(q, "allow_friend_requests_from"):
				return row([]string{"eligible"}, true), nil
			case strings.Contains(q, "INSERT INTO friendships"):
				return nil, boom
			}
			return nil, nil
		})
		res := h.sendFriendRequestTx(context.Background(), rtAttacker, rtVictim)
		assert.Equal(t, http.StatusInternalServerError, res.statusCode)
	})

	t.Run("insert conflict resolves to blocked", func(t *testing.T) {
		calls := 0
		h, _, _ := rtHandler(func(q string, _ []driver.NamedValue) (*recRows, error) {
			switch {
			case strings.Contains(q, "allow_friend_requests_from"):
				return row([]string{"eligible"}, true), nil
			case strings.Contains(q, "SELECT status FROM friendships"):
				calls++
				if calls == 1 {
					return nil, nil
				}
				return row([]string{"status"}, "blocked"), nil
			case strings.Contains(q, "INSERT INTO friendships"):
				return nil, nil
			}
			return nil, nil
		})
		res := h.sendFriendRequestTx(context.Background(), rtAttacker, rtVictim)
		assert.Equal(t, http.StatusForbidden, res.statusCode)
	})

	t.Run("insert conflict resolves to unknown status", func(t *testing.T) {
		calls := 0
		h, _, _ := rtHandler(func(q string, _ []driver.NamedValue) (*recRows, error) {
			switch {
			case strings.Contains(q, "allow_friend_requests_from"):
				return row([]string{"eligible"}, true), nil
			case strings.Contains(q, "SELECT status FROM friendships"):
				calls++
				if calls == 1 {
					return nil, nil
				}
				return row([]string{"status"}, "unexpected"), nil
			case strings.Contains(q, "INSERT INTO friendships"):
				return nil, nil
			}
			return nil, nil
		})
		res := h.sendFriendRequestTx(context.Background(), rtAttacker, rtVictim)
		assert.Equal(t, http.StatusConflict, res.statusCode)
		assert.Equal(t, errMsgFriendRequestAlreadyPending, res.errMsg)
	})

	t.Run("insert conflict re-check no rows", func(t *testing.T) {
		h, _, _ := rtHandler(func(q string, _ []driver.NamedValue) (*recRows, error) {
			if strings.Contains(q, "allow_friend_requests_from") {
				return row([]string{"eligible"}, true), nil
			}
			return nil, nil
		})
		res := h.sendFriendRequestTx(context.Background(), rtAttacker, rtVictim)
		assert.Equal(t, http.StatusConflict, res.statusCode)
		assert.Equal(t, errMsgFriendRequestAlreadyPending, res.errMsg)
	})

	t.Run("insert conflict re-check error", func(t *testing.T) {
		calls := 0
		h, _, _ := rtHandler(func(q string, _ []driver.NamedValue) (*recRows, error) {
			switch {
			case strings.Contains(q, "allow_friend_requests_from"):
				return row([]string{"eligible"}, true), nil
			case strings.Contains(q, "SELECT status FROM friendships"):
				calls++
				if calls == 1 {
					return nil, nil
				}
				return nil, boom
			case strings.Contains(q, "INSERT INTO friendships"):
				return nil, nil
			}
			return nil, nil
		})
		res := h.sendFriendRequestTx(context.Background(), rtAttacker, rtVictim)
		assert.Equal(t, http.StatusInternalServerError, res.statusCode)
	})
}

func TestResolveClaimFriendshipConflict_Branches(t *testing.T) {
	boom := errors.New("boom")

	cases := []struct {
		name      string
		respond   recResponder
		wantCode  int
		wantMsg   string
		wantError bool
	}{
		{
			name: "blocked",
			respond: func(_ string, _ []driver.NamedValue) (*recRows, error) {
				return row([]string{"status"}, "blocked"), nil
			},
			wantCode: http.StatusForbidden,
			wantMsg:  "Cannot add this user as a friend",
		},
		{
			name: "unknown status",
			respond: func(_ string, _ []driver.NamedValue) (*recRows, error) {
				return row([]string{"status"}, "unexpected"), nil
			},
			wantCode: http.StatusConflict,
			wantMsg:  errMsgFriendRequestPendingUser,
		},
		{
			name: "no rows",
			respond: func(_ string, _ []driver.NamedValue) (*recRows, error) {
				return nil, nil
			},
			wantCode: http.StatusConflict,
			wantMsg:  errMsgFriendRequestPendingUser,
		},
		{
			name: "query error",
			respond: func(_ string, _ []driver.NamedValue) (*recRows, error) {
				return nil, boom
			},
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := newRecordingDB(tc.respond)
			tx, err := db.BeginTx(context.Background(), nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()

			got := resolveClaimFriendshipConflict(context.Background(), tx, rtAttacker, rtVictim)
			require.Error(t, got)
			if tc.wantError {
				var rej *claimRejection
				assert.False(t, errors.As(got, &rej))
				assert.ErrorIs(t, got, boom)
				return
			}
			var rej *claimRejection
			require.True(t, errors.As(got, &rej))
			assert.Equal(t, tc.wantCode, rej.status)
			assert.Equal(t, tc.wantMsg, rej.message)
		})
	}
}

func TestExecuteFriendCodeClaim_ConflictReturnsRejection(t *testing.T) {
	h, _, _ := rtHandler(func(q string, _ []driver.NamedValue) (*recRows, error) {
		if strings.Contains(q, "SELECT status FROM friendships") {
			return row([]string{"status"}, "accepted"), nil
		}
		return nil, nil
	})
	tx, err := h.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	_, err = h.executeFriendCodeClaim(context.Background(), nil, tx, rtAttacker, rtVictim, "33333333-3333-4333-8333-333333333333", false)
	var rej *claimRejection
	require.True(t, errors.As(err, &rej))
	assert.Equal(t, http.StatusConflict, rej.status)
}

func TestRespondRequest_DeclineDeleteError(t *testing.T) {
	h, _, _ := rtHandler(func(q string, _ []driver.NamedValue) (*recRows, error) {
		if strings.Contains(q, "SELECT requester_id FROM friendships") {
			return row([]string{"requester_id"}, rtVictim), nil
		}
		if strings.Contains(q, "DELETE FROM friendships") {
			return nil, sql.ErrConnDone
		}
		return nil, nil
	})
	r := rtRouter(h, rtAttacker)
	r.PATCH("/api/v1/friends/request/:id", func(c *gin.Context) { c.Set("user_id", rtAttacker) }, h.RespondRequest)
	w := rtDo(r, http.MethodPatch, "/api/v1/friends/request/44444444-4444-4444-8444-444444444444", `{"action":"decline"}`)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}
