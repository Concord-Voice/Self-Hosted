package api // revive:disable-line:var-naming

import (
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	defaultRecoveryPortalUIDir = "/home/appuser/recovery-ui"

	recoveryPortalCSP               = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	recoveryPortalPermissionsPolicy = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()"
	recoveryPortalUnavailable       = "recovery portal unavailable\n"
	recoveryPortalNotFound          = "not found\n"
	recoveryPortalBadRequest        = "bad request\n"
	recoveryPortalNoStore           = "no-store"
	recoveryPortalAssetCache        = "private, max-age=31536000, immutable"
)

var recoveryAssetContentTypes = map[string]string{
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".woff2": "font/woff2",
	".otf":   "font/otf",
	".svg":   "image/svg+xml",
	".png":   "image/png",
}

// RecoveryPortalUI serves the built account-recovery portal SPA from an injected filesystem.
type RecoveryPortalUI struct {
	dist fs.FS
}

// NewRecoveryPortalUI returns a recovery portal SPA handler rooted at dist.
// Pass os.DirFS(defaultRecoveryPortalUIDir) in production; a nil dist fails
// closed with 503 Service Unavailable.
func NewRecoveryPortalUI(dist fs.FS) *RecoveryPortalUI {
	return &RecoveryPortalUI{dist: dist}
}

// RedirectRoot handles GET /recovery with a 308 permanent redirect to /recovery/,
// refusing any URL query string so recovery credentials are never admitted via
// query parameters.
func (ui *RecoveryPortalUI) RedirectRoot(c *gin.Context) {
	ui.setHTMLSecurityHeaders(c)
	if c.Request != nil && c.Request.URL != nil && (c.Request.URL.RawQuery != "" || c.Request.URL.ForceQuery) {
		c.String(http.StatusBadRequest, recoveryPortalBadRequest)
		return
	}
	c.Redirect(http.StatusPermanentRedirect, "/recovery/")
}

// Index serves the recovery portal SPA shell for GET /recovery/, refusing any
// URL query string so recovery credentials are never admitted via query parameters.
func (ui *RecoveryPortalUI) Index(c *gin.Context) {
	ui.setHTMLSecurityHeaders(c)

	if c.Request != nil && c.Request.URL != nil && (c.Request.URL.RawQuery != "" || c.Request.URL.ForceQuery) {
		c.String(http.StatusBadRequest, recoveryPortalBadRequest)
		return
	}
	c.Header("Content-Type", "text/html; charset=utf-8")
	if ui == nil || ui.dist == nil {
		c.String(http.StatusServiceUnavailable, recoveryPortalUnavailable)
		return
	}
	body, ok := ui.readRegularFile("index.html")
	if !ok {
		c.String(http.StatusServiceUnavailable, recoveryPortalUnavailable)
		return
	}
	c.Data(http.StatusOK, "text/html; charset=utf-8", body)
}

// Asset serves a validated regular file below the recovery portal SPA assets directory.
func (ui *RecoveryPortalUI) Asset(c *gin.Context) {
	ui.setAssetSecurityHeaders(c)
	c.Header(headerCacheControl, recoveryPortalNoStore)
	if c.Request != nil && c.Request.URL != nil && (c.Request.URL.RawQuery != "" || c.Request.URL.ForceQuery) {
		c.String(http.StatusBadRequest, recoveryPortalBadRequest)
		return
	}

	name, ok := recoveryAssetName(c.Param("filepath"))
	if !ok || ui == nil || ui.dist == nil {
		c.String(http.StatusNotFound, recoveryPortalNotFound)
		return
	}
	body, ok := ui.readRegularFile(name)
	if !ok {
		c.String(http.StatusNotFound, recoveryPortalNotFound)
		return
	}
	c.Header(headerCacheControl, recoveryPortalAssetCache)
	c.Data(http.StatusOK, recoveryAssetContentType(name), body)
}

func (ui *RecoveryPortalUI) setAssetSecurityHeaders(c *gin.Context) {
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cross-Origin-Resource-Policy", "same-origin")
}

func (ui *RecoveryPortalUI) setHTMLSecurityHeaders(c *gin.Context) {
	ui.setAssetSecurityHeaders(c)
	c.Header("Content-Security-Policy", recoveryPortalCSP)
	c.Header("Referrer-Policy", "no-referrer")
	c.Header(headerCacheControl, recoveryPortalNoStore)
	c.Header("X-Frame-Options", "DENY")
	c.Header("Permissions-Policy", recoveryPortalPermissionsPolicy)
}

func (ui *RecoveryPortalUI) readRegularFile(name string) ([]byte, bool) {
	if !ui.hasRegularPath(name) {
		return nil, false
	}
	body, err := fs.ReadFile(ui.dist, name)
	if err != nil {
		return nil, false
	}
	return body, true
}

func (ui *RecoveryPortalUI) hasRegularPath(name string) bool {
	if !fs.ValidPath(name) {
		return false
	}
	dir := "."
	parts := strings.Split(name, "/")
	for i, part := range parts {
		entry, ok := ui.readDirEntry(dir, part)
		if !ok || entry.Type()&fs.ModeSymlink != 0 {
			return false
		}
		if i == len(parts)-1 {
			return entry.Type().IsRegular()
		}
		if !entry.IsDir() {
			return false
		}
		dir = path.Join(dir, part)
	}
	return false
}

func (ui *RecoveryPortalUI) readDirEntry(dir, name string) (fs.DirEntry, bool) {
	entries, err := fs.ReadDir(ui.dist, dir)
	if err != nil {
		return nil, false
	}
	for _, entry := range entries {
		if entry.Name() == name {
			return entry, true
		}
	}
	return nil, false
}

func recoveryAssetName(param string) (string, bool) {
	if param == "" || param == "/" {
		return "", false
	}
	lower := strings.ToLower(param)
	if strings.Contains(param, `\`) || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "", false
	}
	name := "assets/" + strings.TrimPrefix(param, "/")
	if !fs.ValidPath(name) || name == "assets" {
		return "", false
	}
	return name, true
}

func recoveryAssetContentType(name string) string {
	ext := path.Ext(name)
	if contentType, ok := recoveryAssetContentTypes[ext]; ok {
		return contentType
	}
	if contentType := mime.TypeByExtension(ext); contentType != "" {
		return contentType
	}
	return "application/octet-stream"
}
