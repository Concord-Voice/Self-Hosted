package auth

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsValidRegistrationEmail(t *testing.T) {
	for addr, want := range map[string]bool{
		"alice@example.com":          true,
		"alice+tag@mail.example.com": true,
		`"john"@example.com`:         true,
		"":                           false,
		"alice":                      false,
		"alice@localhost":            false,
		"root@[127.0.0.1]":           false,
		"x@[169.254.169.254]":        false,
		"a@10.0.0.5":                 false,
		"Alice <alice@example.com>":  false,
		"alice@example.com\r\nBcc: b@example.com":                         false,
		strings.Repeat("a", 60) + "@" + strings.Repeat("b.", 100) + "com": false,
	} {
		assert.Equal(t, want, isValidRegistrationEmail(addr), "%q", addr)
	}
}
