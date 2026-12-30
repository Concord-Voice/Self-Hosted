package auth_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegisterLegalConsentRequired(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	pub, priv, salt := testhelpers.E2EETestKeys()

	cases := []struct {
		name            string
		termsAccepted   bool
		privacyAccepted bool
		wantStatus      int
	}{
		{"missing both terms and privacy", false, false, http.StatusBadRequest},
		{"terms accepted but privacy rejected", true, false, http.StatusBadRequest},
		{"privacy accepted but terms rejected", false, true, http.StatusBadRequest},
		{"both terms and privacy accepted", true, true, http.StatusCreated},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			email := fmt.Sprintf("legalconsent%d@test.concord.chat", i)
			username := fmt.Sprintf("legalconsent%d", i)

			payload := map[string]interface{}{
				"email":               email,
				"username":            username,
				"password":            testhelpers.TestAuthPlaintext,
				"age_confirmation":    true,
				"terms_accepted":      tc.termsAccepted,
				"privacy_accepted":    tc.privacyAccepted,
				"public_key":          pub,
				"wrapped_private_key": priv,
				"key_derivation_salt": salt,
			}
			body, err := json.Marshal(payload)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodPost, pathAuthRegister, strings.NewReader(string(body)))
			req.Header.Set(ctHeader, ctJSON)
			w := httptest.NewRecorder()
			ts.Router.ServeHTTP(w, req)

			assert.Equal(t, tc.wantStatus, w.Code, w.Body.String())
		})
	}
}
