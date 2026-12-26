package dmvisibility

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHiddenRangeFilterForViewerExpr_UsesCallerAndViewer(t *testing.T) {
	fragment := HiddenRangeFilterForViewerExpr("message", "participant.user_id")

	assert.True(t, strings.HasPrefix(fragment, " AND NOT EXISTS"))
	assert.Contains(t, fragment, "hr.user_id = participant.user_id")
	assert.Contains(t, fragment, "hr.conversation_id = message.conversation_id")
	assert.Contains(t, fragment, "message.created_at >= hr.hidden_from")
	assert.Contains(t, fragment, "message.created_at < hr.hidden_to")
	assert.Contains(t, fragment, "message.pinned_at IS NULL", "a pinned message is never hidden (#3458)")
	assert.Contains(t, fragment, "hr.includes_own OR message.user_id IS DISTINCT FROM participant.user_id",
		"a detached author is a non-author for every surviving viewer")
	assert.NotContains(t, fragment, "message.user_id <>",
		"SQL inequality becomes NULL for a detached author and could expose cleared history")
}
