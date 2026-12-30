package auth

import (
	"bytes"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDependencyFailureLogsRetainFixedDiagnosticsWithoutRequestData(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const (
		unsafeUserID     = "user-privacy-fixture"
		unsafeTokenHash  = "refresh-token-privacy-fixture"
		unsafeDependency = "dependency-error-privacy-fixture"
	)

	newContext := func() (*gin.Context, *httptest.ResponseRecorder) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
		return c, recorder
	}
	assertPrivateDiagnostic := func(t *testing.T, output *bytes.Buffer, diagnostic string) {
		t.Helper()
		assert.Contains(t, output.String(), diagnostic)
		assert.NotContains(t, output.String(), unsafeUserID)
		assert.NotContains(t, output.String(), unsafeTokenHash)
		assert.NotContains(t, output.String(), unsafeDependency)
	}

	t.Run("refresh lookup failure", func(t *testing.T) {
		var output bytes.Buffer
		h := &Handler{log: logger.NewWithWriter(&output)}
		c, recorder := newContext()

		h.handleRefreshTokenNotFound(c, errors.New(unsafeDependency), unsafeTokenHash)

		require.Equal(t, http.StatusInternalServerError, recorder.Code)
		assertPrivateDiagnostic(t, &output, "Refresh token lookup failed")
	})

	t.Run("token theft block unavailable", func(t *testing.T) {
		var output bytes.Buffer
		h := &Handler{log: logger.NewWithWriter(&output)}
		c, recorder := newContext()

		require.True(t, h.rejectTheftBlockedRefresh(c, unsafeUserID))

		require.Equal(t, http.StatusInternalServerError, recorder.Code)
		assertPrivateDiagnostic(t, &output, "Refresh token-theft block unavailable")
	})

	t.Run("suspicious refresh without MFA", func(t *testing.T) {
		var output bytes.Buffer
		h := &Handler{log: logger.NewWithWriter(&output)}
		c, _ := newContext()

		require.False(t, h.handleSuspiciousMachineID(c, models.RefreshToken{
			UserID:     unsafeUserID,
			TokenHash:  unsafeTokenHash,
			MachineID:  "machine-privacy-fixture",
			IPAddress:  "203.0.113.9",
			DeviceName: "device-privacy-fixture",
			UserAgent:  "agent-privacy-fixture",
		}))

		assertPrivateDiagnostic(t, &output, "Suspicious refresh allowed without available MFA")
		assert.NotContains(t, output.String(), "machine-privacy-fixture")
		assert.NotContains(t, output.String(), "203.0.113.9")
		assert.NotContains(t, output.String(), "device-privacy-fixture")
		assert.NotContains(t, output.String(), "agent-privacy-fixture")
	})

	t.Run("suspicious refresh credential epoch unavailable", func(t *testing.T) {
		var output bytes.Buffer
		db := sql.OpenDB(noRowsConnector{})
		require.NoError(t, db.Close())
		h := &Handler{
			db:         db,
			mfaChecker: &mfaMethodsStub{loginMethods: []string{"totp"}, enabledMethods: []string{"totp"}},
			log:        logger.NewWithWriter(&output),
		}
		c, recorder := newContext()

		require.True(t, h.handleSuspiciousMachineID(c, models.RefreshToken{UserID: unsafeUserID}))

		require.Equal(t, http.StatusInternalServerError, recorder.Code)
		assertPrivateDiagnostic(t, &output, "Suspicious refresh credential-epoch lookup failed")
		assert.NotContains(t, output.String(), "database is closed")
	})

	t.Run("key revocation channel lookup failure", func(t *testing.T) {
		var output bytes.Buffer
		db := sql.OpenDB(noRowsConnector{})
		require.NoError(t, db.Close())
		h := &Handler{db: db, log: logger.NewWithWriter(&output)}

		h.triggerTheftKeyRevocations(unsafeUserID)

		assertPrivateDiagnostic(t, &output, "Token theft key-revocation channel lookup failed")
		assert.NotContains(t, output.String(), "database is closed")
	})
}
