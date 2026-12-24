// Package requestid normalizes request UUIDs before authorization and writes.
package requestid

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Canonical returns the lowercase, hyphenated spelling of a UUID.
func Canonical(raw string) (string, error) {
	id, err := uuid.Parse(raw)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

// Param canonicalizes a Gin route parameter without writing a response.
func Param(c *gin.Context, name string) (string, error) {
	return Canonical(c.Param(name))
}

// CanonicalServerParams rewrites every UUID in a server route to its canonical spelling,
// so handlers compare, store and broadcast one spelling of an id. It refuses
// the two spellings uuid.Parse accepts and PostgreSQL cannot read,
// `urn:uuid:<id>` and an id between any two characters other than braces. A
// value that is no UUID at all is left for the handler to refuse.
func CanonicalServerParams() gin.HandlerFunc {
	return func(c *gin.Context) {
		for i, p := range c.Params {
			id, err := Canonical(p.Value)
			if err != nil {
				continue
			}
			braced := strings.HasPrefix(p.Value, "{") && strings.HasSuffix(p.Value, "}")
			if len(p.Value) > len(id) && !braced {
				message := "Invalid ID"
				if p.Key == "id" {
					message = "Invalid server ID"
				}
				c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": message})
				return
			}
			c.Params[i].Value = id
		}
		c.Next()
	}
}
