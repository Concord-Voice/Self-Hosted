package members

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
)

// memberPublicKeysSQL writes keystatus.Select out so the query is one
// literal; this pins the copy to the fragment, so the two cannot drift.
func TestMemberPublicKeysSQLSelectsTheKeyStatusFragment(t *testing.T) {
	assert.True(t, strings.Contains(memberPublicKeysSQL, keystatus.Select),
		"memberPublicKeysSQL must select keystatus.Select %q", keystatus.Select)
}
