package middleware

import (
	"crypto/subtle"
	"net/http"

	"github.com/gin-gonic/gin"
)

// RequireSessionHeaderMatchesToken refuses a request whose access token lacks a
// session id or whose X-Session-ID header does not match the token's sid.
func RequireSessionHeaderMatchesToken() gin.HandlerFunc {
	return func(c *gin.Context) {
		sid := TokenSessionID(c)
		if sid == "" || subtle.ConstantTimeCompare([]byte(sid), []byte(c.GetHeader("X-Session-ID"))) != 1 {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "X-Session-ID does not match the access token"})
			return
		}
		c.Next()
	}
}
