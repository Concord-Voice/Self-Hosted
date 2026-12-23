package enroll

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/txsign"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
)

func TestEnrollErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"signing fenced", authorityclient.ErrSigningFenced, http.StatusServiceUnavailable, codeUnavailable},
		{"CAK unreadable", fmt.Errorf("%w: %w", txsign.ErrCAK, errors.New("not issued")), http.StatusServiceUnavailable, codeUnavailable},
		{"lock timeout", &pq.Error{Code: sqlstateLockTimeout}, http.StatusServiceUnavailable, codeBusy},
		{"another SQLSTATE", &pq.Error{Code: "40P01"}, http.StatusInternalServerError, ""},
		{"stale epoch", credepoch.ErrEpochMismatch, http.StatusUnauthorized, ""},
		{"credential op in flight", credepoch.ErrBlocked, http.StatusUnauthorized, ""},
		{"not eligible", txsign.ErrEnrollNotEligible, http.StatusForbidden, codeNotEligible},
		{"pending", txsign.ErrEnrollPending, http.StatusConflict, codePending},
		{"already enrolled", txsign.ErrAlreadyEnrolled, http.StatusConflict, codeAlreadyEnrolled},
		{"request conflict", txsign.ErrRequestConflict, http.StatusConflict, codeRequestConflict},
		{"key mismatch", txsign.ErrEnrollKeyMismatch, http.StatusUnprocessableEntity, codeKeyMismatch},
		{"challenge not answered", txsign.ErrEnrollChallenge, http.StatusForbidden, codeChallengeFailed},
		{"body", txsign.ErrBody, http.StatusBadRequest, ""},
		{"realm", txsign.ErrRealm, http.StatusBadRequest, ""},
		{"account", txsign.ErrAccount, http.StatusBadRequest, ""},
		{"shape", txsign.ErrEnrollShape, http.StatusBadRequest, ""},
		{"signed body over the route's cap", txsign.ErrTooLarge, http.StatusRequestEntityTooLarge, ""},
		{"anything else", errors.New("boom"), http.StatusInternalServerError, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, err := range []error{tc.err, fmt.Errorf("txsign: enroll_new: %w", tc.err)} {
				status, body := answerFor(err)
				assert.Equal(t, tc.status, status, "%v", err)
				assert.NotEmpty(t, body["error"])
				code, has := body["code"]
				assert.Equal(t, tc.code != "", has, "a code only where the table names one")
				assert.Equal(t, tc.code, code)
			}
		})
	}
	_, body := answerFor(credepoch.ErrEpochMismatch)
	assert.Equal(t, map[string]string{"error": "Unauthorized"}, body, "the users package's unauthorized answer")
	_, body = answerFor(fmt.Errorf("txsign: %w", txsign.ErrTooLarge))
	assert.Equal(t, map[string]string{"error": "Request body too large"}, body, "the users package's body-cap answer")
}

// A body that is not exactly one request with an enroll_new intent is a
// 400 before anything runs; the answer never echoes the input.
func TestEnrollRefusesUndecodableBodies(t *testing.T) {
	e := &Enroller{} // a decode failure touches nothing
	for _, tc := range []struct{ name, body string }{
		{"not JSON", `intent=1`},
		{"empty", ``},
		{"null", `null`},
		{"not base64", `{"intent":"%%%not-base64%%%"}`},
		{"unknown field", `{"intent":"AA==","account_id":"x"}`},
		{"trailing data", `{"intent":"AA=="} {}`},
		{"an intent that does not decode", `{"intent":"AA=="}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := e.Enroll(t.Context(), "00000000-0000-4000-8000-000000000001", "", []byte(tc.body))
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, map[string]string{"error": msgInvalid}, body)
		})
	}
}
