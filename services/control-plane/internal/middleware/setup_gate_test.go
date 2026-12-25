package middleware_test

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequireSetupCompleted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()

	t.Run("rejects unauthenticated request without user_id", func(t *testing.T) {
		r := gin.New()
		r.Use(middleware.RequireSetupCompleted(db))
		r.GET("/protected", func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("rejects unknown user_id with 401", func(t *testing.T) {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", uuid.NewString())
			c.Next()
		})
		r.Use(middleware.RequireSetupCompleted(db))
		r.GET("/protected", func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("blocks pending signup user with 403 mfa_setup_required", func(t *testing.T) {
		userID := testdb.CreateUser(t, db)
		_, err := db.Exec(`UPDATE users SET setup_completed_at = NULL WHERE id = $1`, userID)
		require.NoError(t, err)

		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", userID.String())
			c.Next()
		})
		r.Use(middleware.RequireSetupCompleted(db))
		r.GET("/protected", func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)
		var body map[string]string
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Equal(t, "mfa_setup_required", body["error_code"])
	})

	t.Run("allows user whose setup_completed_at is populated", func(t *testing.T) {
		userID := testdb.CreateUser(t, db)
		_, err := db.Exec(`UPDATE users SET setup_completed_at = NOW() WHERE id = $1`, userID)
		require.NoError(t, err)

		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", userID.String())
			c.Next()
		})
		r.Use(middleware.RequireSetupCompleted(db))
		r.GET("/protected", func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("returns 503 when db is nil", func(t *testing.T) {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", uuid.NewString())
			c.Next()
		})
		r.Use(middleware.RequireSetupCompleted(nil))
		r.GET("/protected", func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	})

	t.Run("returns 503 when db query fails", func(t *testing.T) {
		closedDB, err := sql.Open("postgres", "postgres://invalid:invalid@127.0.0.1:1/none?sslmode=disable")
		require.NoError(t, err)
		require.NoError(t, closedDB.Close())

		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", uuid.NewString())
			c.Next()
		})
		r.Use(middleware.RequireSetupCompleted(closedDB))
		r.GET("/protected", func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	})
}
