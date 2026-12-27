package dm

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConversationQueriesMatchHiddenRangeFilter(t *testing.T) {
	normalize := func(value string) string {
		return strings.Join(strings.Fields(value), " ")
	}

	// Only the preview tie-breaker and the final page restriction differ.
	expectedPage := strings.Replace(queryConversationsSQL, "ORDER BY m.created_at DESC LIMIT 1", "ORDER BY m.created_at DESC, m.id DESC LIMIT 1", 1)
	expectedPage = strings.Replace(expectedPage, "ORDER BY COALESCE(dm.created_at, dc.created_at) DESC", "WHERE dc.id = ANY($2::uuid[])", 1)
	require.Equal(t, normalize(expectedPage), normalize(hydrateConversationPageSQL))

	predicate := normalize(hiddenRangeFilter(1))
	require.Equal(t, 2, strings.Count(normalize(queryConversationsSQL), predicate), "legacy preview and unread count")
	require.Equal(t, 2, strings.Count(normalize(hydrateConversationPageSQL), predicate), "paged preview and unread count")
}
