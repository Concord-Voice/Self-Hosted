package users

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
)

// publicKeyWithStatusSQL writes keystatus.Select out so the query is one
// literal; this pins the copy to the fragment, so the two cannot drift.
func TestPublicKeyWithStatusSQLSelectsTheKeyStatusFragment(t *testing.T) {
	assert.True(t, strings.Contains(publicKeyWithStatusSQL, keystatus.Select),
		"publicKeyWithStatusSQL must select keystatus.Select %q", keystatus.Select)
}
