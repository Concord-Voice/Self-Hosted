package dm

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCollectionReviewConversationHiddenRangeConstantMatchesSharedFilter(t *testing.T) {
	normalize := func(value string) string {
		return strings.Join(strings.Fields(value), " ")
	}

	require.Equal(t, normalize(hiddenRangeFilter(1)), normalize(dmConversationHiddenRangeForViewerSQL))
	require.Equal(t, 2, strings.Count(queryConversationsSQL, dmConversationHiddenRangeForViewerSQL))
	require.Equal(t, 2, strings.Count(hydrateConversationPageSQL, dmConversationHiddenRangeForViewerSQL))
}
