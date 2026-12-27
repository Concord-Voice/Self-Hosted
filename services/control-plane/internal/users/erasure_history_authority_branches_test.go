package users

import (
	"errors"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHistoryProofErrorClassifiesStepUpResults(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want error
	}{
		{name: "rate limited", err: &stepup.Error{Status: http.StatusTooManyRequests}, want: erasurehistory.ErrLimited},
		{name: "bad request", err: &stepup.Error{Status: http.StatusBadRequest}, want: erasurehistory.ErrUnauthorized},
		{name: "unauthorized", err: &stepup.Error{Status: http.StatusUnauthorized}, want: erasurehistory.ErrUnauthorized},
		{name: "forbidden", err: &stepup.Error{Status: http.StatusForbidden}, want: erasurehistory.ErrUnauthorized},
		{name: "unexpected status", err: &stepup.Error{Status: http.StatusInternalServerError}, want: erasurehistory.ErrUnavailable},
		{name: "ordinary error", err: errors.New("step-up failed"), want: erasurehistory.ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, historyProofError(tc.err), tc.want)
		})
	}
}

func TestHistoryAuthorityStartRefusesAbsentOrUnwiredAccount(t *testing.T) {
	_, err := (HistoryAuthority{}).Start(t.Context(), loginfamily.AccessIdentity{}, erasurehistory.ConfirmRequest{})
	require.ErrorIs(t, err, erasurehistory.ErrUnavailable)

	account := NewAccountService(nil, nil)
	_, err = (HistoryAuthority{Account: account}).Start(t.Context(), loginfamily.AccessIdentity{}, erasurehistory.ConfirmRequest{})
	assert.ErrorIs(t, err, erasurehistory.ErrUnavailable)
}
