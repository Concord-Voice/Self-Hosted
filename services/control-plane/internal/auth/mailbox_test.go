package auth

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNormalizeEmail(t *testing.T) {
	assert.Equal(t, "alice@example.com", NormalizeEmail("  Alice@Example.COM "))
}

func TestMailboxKey(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"Alice.Smith+work@googlemail.com", "alicesmith@gmail.com"},
		{"a.l.i.c.e@gmail.com", "alice@gmail.com"},
		{"bob+tag@me.com", "bob@icloud.com"},
		{"bob+tag@mac.com", "bob@icloud.com"},
		{"alice.smith+work@example.com", "alice.smith@example.com"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, MailboxKey(tc.in), "input=%q", tc.in)
	}
}
