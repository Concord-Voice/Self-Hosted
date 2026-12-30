package auth

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
)

func TestWriteCredentialError(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{splitcredential.ErrInvalid, http.StatusBadRequest, "invalid_credential"},
		{splitcredential.ErrStale, http.StatusConflict, "credential_changed"},
		{splitcredential.ErrUpgradeRequired, http.StatusConflict, "credential_upgrade_required"},
		{splitcredential.ErrClientUpdate, http.StatusConflict, "client_update_required"},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		require.True(t, WriteCredentialError(c, fmt.Errorf("wrapped: %w", tc.err)))
		require.Equal(t, tc.status, w.Code)
		require.Contains(t, w.Body.String(), `"`+tc.code+`"`)
	}
	for _, err := range []error{nil, errors.New("database is down")} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		require.False(t, WriteCredentialError(c, err))
		require.Empty(t, w.Body.String())
	}
}

// Beside a descriptor only the auth text passes, however strong a password is.
func TestCheckNewPassword(t *testing.T) {
	password := "Str0ng-" + strings.Repeat("x", 12) + "!" // pragma: allowlist secret
	auth := strings.Repeat("A", 43)
	require.NoError(t, CheckNewPassword("", password))
	require.Error(t, CheckNewPassword("", "short"))
	require.NoError(t, CheckNewPassword("descriptor", auth))
	require.ErrorIs(t, CheckNewPassword("descriptor", password), splitcredential.ErrInvalid)
}
