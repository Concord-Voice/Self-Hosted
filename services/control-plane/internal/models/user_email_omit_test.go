package models

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestPublicUser_OmitsEmptyEmail(t *testing.T) {
	now := time.Now().UTC()
	noEmail := &User{
		ID:        "00000000-0000-0000-0000-000000000001",
		Username:  "localuser",
		CreatedAt: now,
	}
	pub := noEmail.PublicUser(1)
	_, hasEmail := pub["email"]
	assert.False(t, hasEmail, "empty email must be omitted from PublicUser")

	withEmail := &User{
		ID:        "00000000-0000-0000-0000-000000000002",
		Email:     "alice@example.com",
		Username:  "alice",
		CreatedAt: now,
	}
	pub2 := withEmail.PublicUser(1)
	assert.Equal(t, "alice@example.com", pub2["email"])
}
