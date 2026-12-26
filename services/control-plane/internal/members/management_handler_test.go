package members

import (
	"bytes"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These handlers must reject malformed input before opening a transaction. It
// makes the validation boundary independently testable without a shared DB.
func TestMemberManagementHandlersRejectInvalidRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	validServer := uuid.NewString()
	validUser := uuid.NewString()
	cases := []struct {
		name       string
		pathID     string
		body       string
		setSession bool
		handler    gin.HandlerFunc
		want       int
	}{
		{"management invalid server", "not-a-uuid", "", false, (&Handler{}).MemberManagement, http.StatusBadRequest},
		{"confirm missing session", validServer, "", false, (&Handler{}).ConfirmMemberPrune, http.StatusUnauthorized},
		{"receipt missing session", validServer, "", false, (&Handler{}).MemberPruneStatus, http.StatusUnauthorized},
		{"preview malformed input", validServer, "[]", true, (&Handler{}).PreviewMemberPrune, http.StatusBadRequest},
		{"preview missing session", validServer, `{"basis":"server_activity","period":"30d"}`, false, (&Handler{}).PreviewMemberPrune, http.StatusUnauthorized},
		{"preview invalid strict body", validServer, `{"basis":"server_activity","period":"30d","extra":true}`, true, (&Handler{}).PreviewMemberPrune, http.StatusBadRequest},
		{"confirm invalid strict body", validServer, `{"preview_id":"` + uuid.NewString() + `","user_ids":[],"extra":true}`, true, (&Handler{}).ConfirmMemberPrune, http.StatusBadRequest},
		{"status invalid preview", validServer, "", true, (&Handler{}).MemberPruneStatus, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(tc.body))
			c.Params = gin.Params{{Key: "id", Value: tc.pathID}, {Key: "preview_id", Value: "not-a-uuid"}}
			c.Set("user_id", validUser)
			if tc.setSession {
				c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"sid": "test-session"})
			}
			tc.handler(c)
			assert.Equal(t, tc.want, w.Code)
			assert.Equal(t, "private, no-store", w.Header().Get("Cache-Control"))
		})
	}
}

// A database outage must never look like an empty roster, an empty preview,
// or a completed removal. Close the pool before use to avoid network I/O.
func TestMemberManagementDatabaseUnavailable(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://unused@127.0.0.1:1/unused?sslmode=disable")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	h := &Handler{db: db}
	previewID := uuid.NewString()
	for _, tc := range []struct {
		name, method, body string
		handler            gin.HandlerFunc
	}{
		{"roster", http.MethodGet, "", h.MemberManagement},
		{"preview", http.MethodPost, `{"basis":"server_activity","period":"30d"}`, h.PreviewMemberPrune},
		{"confirmation", http.MethodPost, `{"preview_id":"` + previewID + `","user_ids":["` + uuid.NewString() + `"]}`, h.ConfirmMemberPrune},
		{"receipt", http.MethodGet, "", h.MemberPruneStatus},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(tc.method, "/", bytes.NewBufferString(tc.body))
			c.Params = gin.Params{{Key: "id", Value: uuid.NewString()}, {Key: "preview_id", Value: previewID}}
			c.Set("user_id", uuid.NewString())
			c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"sid": uuid.NewString()})
			tc.handler(c)
			assert.Equal(t, http.StatusServiceUnavailable, w.Code)
			assert.Equal(t, "private, no-store", w.Header().Get("Cache-Control"))
			assert.JSONEq(t, `{"error":"Member management unavailable"}`, w.Body.String())
		})
	}
}
