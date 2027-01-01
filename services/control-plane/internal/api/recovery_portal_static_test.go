//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope.
package api

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

func recoveryPortalTestEngine(ui *RecoveryPortalUI) *gin.Engine {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.GET("/recovery", ui.RedirectRoot)
	engine.GET("/recovery/", ui.Index)
	engine.GET("/recovery/assets/*filepath", ui.Asset)
	return engine
}

func recoveryPortalTestFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":          {Data: []byte("<!doctype html><div id=\"root\"></div>")},
		"assets/app-123.js":   {Data: []byte("console.log('ok')")},
		"assets/style-123.css": {Data: []byte("body{}")},
		"assets/nested":       {Mode: fs.ModeDir},
	}
}

func assertRecoveryPortalSecurityHeaders(t *testing.T, headers http.Header) {
	t.Helper()
	assert.Equal(t,
		"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
		headers.Get("Content-Security-Policy"),
	)
	assert.Equal(t, "no-referrer", headers.Get("Referrer-Policy"))
	assert.Equal(t, "no-store", headers.Get("Cache-Control"))
	assert.Equal(t, "nosniff", headers.Get("X-Content-Type-Options"))
	assert.Equal(t, "same-origin", headers.Get("Cross-Origin-Resource-Policy"))
	assert.Equal(t, "DENY", headers.Get("X-Frame-Options"))
	assert.Equal(t,
		"camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()",
		headers.Get("Permissions-Policy"),
	)
}

func TestRecoveryPortalRedirectRoot(t *testing.T) {
	engine := recoveryPortalTestEngine(NewRecoveryPortalUI(recoveryPortalTestFS()))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/recovery", nil)
	engine.ServeHTTP(rec, req)

	require.Equal(t, http.StatusPermanentRedirect, rec.Code)
	assert.Equal(t, "/recovery/", rec.Header().Get("Location"))
	assertRecoveryPortalSecurityHeaders(t, rec.Header())
}

func TestRecoveryPortalRejectsQueryStrings(t *testing.T) {
	engine := recoveryPortalTestEngine(NewRecoveryPortalUI(recoveryPortalTestFS()))

	for _, target := range []string{
		"/recovery?token=abc",
		"/recovery/?token=abc",
		"/recovery/?",
	} {
		t.Run(target, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, target, nil)
			engine.ServeHTTP(rec, req)

			require.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Contains(t, rec.Header().Get("Content-Type"), "text/plain")
			assertRecoveryPortalSecurityHeaders(t, rec.Header())
			assert.Equal(t, "bad request\n", rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "abc")
		})
	}
}

func TestRecoveryPortalAssetRejectsQueryStrings(t *testing.T) {
	engine := recoveryPortalTestEngine(NewRecoveryPortalUI(recoveryPortalTestFS()))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/recovery/assets/app-123.js?token=abc", nil)
	engine.ServeHTTP(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "same-origin", rec.Header().Get("Cross-Origin-Resource-Policy"))
	assert.Equal(t, "bad request\n", rec.Body.String())
}

func TestRecoveryPortalIndexServesPortalShell(t *testing.T) {
	engine := recoveryPortalTestEngine(NewRecoveryPortalUI(recoveryPortalTestFS()))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/recovery/", nil)
	engine.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "text/html; charset=utf-8", rec.Header().Get("Content-Type"))
	assertRecoveryPortalSecurityHeaders(t, rec.Header())
	assert.Equal(t, "<!doctype html><div id=\"root\"></div>", rec.Body.String())
}

func TestRecoveryPortalAssetServesHashedAssetWithImmutableCache(t *testing.T) {
	engine := recoveryPortalTestEngine(NewRecoveryPortalUI(recoveryPortalTestFS()))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/recovery/assets/app-123.js", nil)
	engine.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "text/javascript; charset=utf-8", rec.Header().Get("Content-Type"))
	assert.Equal(t, "private, max-age=31536000, immutable", rec.Header().Get("Cache-Control"))
	assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "same-origin", rec.Header().Get("Cross-Origin-Resource-Policy"))
	assert.Equal(t, "console.log('ok')", rec.Body.String())
}

func TestRecoveryPortalIndexMissingBuildReturns503(t *testing.T) {
	for name, dist := range map[string]fs.FS{
		"nil":           nil,
		"empty":         fstest.MapFS{},
		"missing-index": fstest.MapFS{"assets/app-123.js": {Data: []byte("x")}},
	} {
		t.Run(name, func(t *testing.T) {
			engine := recoveryPortalTestEngine(NewRecoveryPortalUI(dist))
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/recovery/", nil)
			engine.ServeHTTP(rec, req)

			require.Equal(t, http.StatusServiceUnavailable, rec.Code)
			assertRecoveryPortalSecurityHeaders(t, rec.Header())
			assert.Equal(t, "recovery portal unavailable\n", rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "index.html")
		})
	}
}

func TestRecoveryPortalRejectsSymlinks(t *testing.T) {
	t.Run("symlinked index returns 503", func(t *testing.T) {
		root := t.TempDir()
		outside := t.TempDir()
		sentinel := []byte("external sentinel")
		require.NoError(t, os.WriteFile(filepath.Join(outside, "index.html"), sentinel, 0o600))
		require.NoError(t, os.Symlink(filepath.Join(outside, "index.html"), filepath.Join(root, "index.html")))

		engine := recoveryPortalTestEngine(NewRecoveryPortalUI(os.DirFS(root)))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/recovery/", nil)
		engine.ServeHTTP(rec, req)

		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "recovery portal unavailable\n", rec.Body.String())
		assert.NotContains(t, rec.Body.String(), string(sentinel))
	})

	t.Run("symlinked asset returns 404", func(t *testing.T) {
		root := t.TempDir()
		outside := t.TempDir()
		sentinel := []byte("external sentinel")
		require.NoError(t, os.MkdirAll(filepath.Join(root, "assets"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(root, "index.html"), []byte("ok"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.js"), sentinel, 0o600))
		require.NoError(t, os.Symlink(filepath.Join(outside, "secret.js"), filepath.Join(root, "assets", "app.js")))

		engine := recoveryPortalTestEngine(NewRecoveryPortalUI(os.DirFS(root)))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/recovery/assets/app.js", nil)
		engine.ServeHTTP(rec, req)

		require.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
		assert.Equal(t, "same-origin", rec.Header().Get("Cross-Origin-Resource-Policy"))
		assert.Equal(t, "not found\n", rec.Body.String())
		assert.NotContains(t, rec.Body.String(), string(sentinel))
	})

	t.Run("symlinked parent directory returns 404", func(t *testing.T) {
		root := t.TempDir()
		outside := t.TempDir()
		sentinel := []byte("external sentinel")
		require.NoError(t, os.MkdirAll(filepath.Join(root, "assets"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(root, "index.html"), []byte("ok"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(outside, "app.js"), sentinel, 0o600))
		require.NoError(t, os.Symlink(outside, filepath.Join(root, "assets", "linked")))

		engine := recoveryPortalTestEngine(NewRecoveryPortalUI(os.DirFS(root)))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/recovery/assets/linked/app.js", nil)
		engine.ServeHTTP(rec, req)

		require.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		assert.Equal(t, "not found\n", rec.Body.String())
		assert.NotContains(t, rec.Body.String(), string(sentinel))
	})
}

func TestRecoveryPortalAssetRejectsBadPathsWith404(t *testing.T) {
	ui := NewRecoveryPortalUI(recoveryPortalTestFS())
	for _, param := range []string{
		"",
		"/",
		"/missing.js",
		"/nested",
		"/..%2fsecret.txt",
		"/..%5csecret.txt",
		"/..\\secret.txt",
		"/../secret.txt",
		"/nested/../../secret.txt",
		"/./app-123.js",
	} {
		t.Run(strings.ReplaceAll(param, "/", "_"), func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Params = gin.Params{{Key: "filepath", Value: param}}

			ui.Asset(c)

			require.Equal(t, http.StatusNotFound, rec.Code)
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
			assert.Equal(t, "same-origin", rec.Header().Get("Cross-Origin-Resource-Policy"))
			assert.Equal(t, "not found\n", rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "secret")
			assert.NotContains(t, rec.Body.String(), "..")
		})
	}
}

func TestRecoveryPortalRouterGating(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("ACCOUNT_RECOVERY_WINDOW false omits routes and returns 404", func(t *testing.T) {
		router := gin.New()
		registerRecoveryPortalStaticRoutes(router, &config.Config{AccountRecoveryWindow: false})

		for _, target := range []string{"/recovery", "/recovery/", "/recovery/assets/app-123.js"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, target, nil)
			router.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusNotFound, rec.Code, "target %s", target)
		}
	})

	t.Run("ACCOUNT_RECOVERY_WINDOW true mounts routes", func(t *testing.T) {
		router := gin.New()
		registerRecoveryPortalStaticRoutes(router, &config.Config{AccountRecoveryWindow: true})

		routes := make(map[string]bool)
		for _, r := range router.Routes() {
			routes[r.Method+" "+r.Path] = true
		}
		assert.True(t, routes["GET /recovery"])
		assert.True(t, routes["GET /recovery/"])
		assert.True(t, routes["GET /recovery/assets/*filepath"])
	})
}
