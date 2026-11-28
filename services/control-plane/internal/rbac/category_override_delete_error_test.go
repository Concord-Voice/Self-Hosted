package rbac

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestRespondCategoryOverrideDeleteError(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantMsg    string
	}{
		{"epoch mismatch", credepoch.ErrEpochMismatch, http.StatusUnauthorized, errMsgAuthenticationRequired},
		{"blocked wrapped", fmt.Errorf("wrap: %w", credepoch.ErrBlocked), http.StatusUnauthorized, errMsgAuthenticationRequired},
		{"manage channels denied wrapped", fmt.Errorf("wrap: %w", errManageChannelsDenied), http.StatusForbidden, errMsgInsufficientPermissions},
		{"not member", ErrNotMember, http.StatusForbidden, errMsgInsufficientPermissions},
		{"no rows wrapped", fmt.Errorf("wrap: %w", sql.ErrNoRows), http.StatusNotFound, errMsgOverrideNotFound},
		{"temporary override managed", errTemporaryChannelOverrideManaged, http.StatusConflict, errMsgTemporaryOverrideManaged},
		{"category sync set changed wrapped", fmt.Errorf("wrap: %w", errCategorySyncSetChanged), http.StatusConflict, errMsgCategorySyncRetry},
		{"channel limit wrapped", fmt.Errorf("wrap: %w", ErrChannelAuthorityChannelLimit), http.StatusConflict, errMsgChannelKeyCleanupLimit},
		{"generic error", errors.New("boom"), http.StatusInternalServerError, errMsgFailedDeleteOverride},
		// Precedence: the first matching case wins, as in the if-chain it replaced.
		{"epoch beats not member", errors.Join(ErrNotMember, credepoch.ErrEpochMismatch), http.StatusUnauthorized, errMsgAuthenticationRequired},
		{"not member beats no rows", errors.Join(sql.ErrNoRows, ErrNotMember), http.StatusForbidden, errMsgInsufficientPermissions},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodDelete, "/", nil)
			h := &Handler{log: logger.New("test")}

			h.respondCategoryOverrideDeleteError(c, tt.err, "server-1", []string{"chan-1"})

			assert.Equal(t, tt.wantStatus, w.Code)
			var body map[string]string
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.Equal(t, map[string]string{"error": tt.wantMsg}, body)
		})
	}
}

type channelRecheckRecorder struct{ channels []string }

func (r *channelRecheckRecorder) RecheckUser(string, string)    {}
func (r *channelRecheckRecorder) RecheckServer(string)          {}
func (r *channelRecheckRecorder) DisconnectUser(string, string) {}
func (r *channelRecheckRecorder) RecheckChannel(_ string, channelID string) {
	r.channels = append(r.channels, channelID)
}

// An ambiguous commit must still run fail-closed recovery for every returned
// channel before the generic 500; a missing recovery leaves stale caches.
func TestRespondCategoryOverrideDeleteError_AmbiguousCommitRecovers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := &channelRecheckRecorder{}
	h := &Handler{
		log:           logger.New("test"),
		resolver:      NewResolver(nil, NewPermissionCache(redistest.Client(t)), nil),
		voiceEnforcer: recorder,
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodDelete, "/", nil)

	err := fmt.Errorf("commit: %w", errAmbiguousAuthorityCommit)
	h.respondCategoryOverrideDeleteError(c, err, "server-1", []string{"chan-1", "", "chan-2"})

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	var body map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.Equal(t, map[string]string{"error": errMsgFailedDeleteOverride}, body)
	assert.Equal(t, []string{"chan-1", "chan-2"}, recorder.channels)
}

// A generic failure is not an ambiguous commit and must not trigger recovery.
func TestRespondCategoryOverrideDeleteError_GenericErrorSkipsRecovery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := &channelRecheckRecorder{}
	h := &Handler{log: logger.New("test"), voiceEnforcer: recorder}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodDelete, "/", nil)

	h.respondCategoryOverrideDeleteError(c, errors.New("boom"), "server-1", []string{"chan-1"})

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Empty(t, recorder.channels)
}
