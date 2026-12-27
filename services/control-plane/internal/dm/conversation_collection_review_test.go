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

	predicate := normalize(hiddenRangeFilter(1))
	require.Equal(t, 2, strings.Count(normalize(queryConversationsSQL), predicate), "legacy preview and unread count")
	require.Equal(t, 2, strings.Count(normalize(hydrateConversationPageSQL), predicate), "paged preview and unread count")
}
