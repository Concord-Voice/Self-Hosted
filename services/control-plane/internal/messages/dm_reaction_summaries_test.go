package messages

import (
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/purge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func normalizeReactionSummarySQL(sql string) string {
	return strings.Join(strings.Fields(sql), " ")
}

func TestNegotiatedDMReactionSummaryUsesFullSharedVisibilityPredicate(t *testing.T) {
	const (
		query = dmNegotiatedReactionsForMessagesSQL
		start = "WHERE mr.message_id = ANY($1::uuid[])"
		end   = "GROUP BY mr.message_id, mr.emoji"
	)

	_, afterScope, found := strings.Cut(query, start)
	require.True(t, found, "summary statement must scope rows to requested message IDs")
	predicate, _, found := strings.Cut(afterScope, end)
	require.True(t, found, "summary statement must group after its visibility predicate")

	actual := normalizeReactionSummarySQL(predicate)
	want := normalizeReactionSummarySQL("AND erasure_history_can_read('dm', dm.id, $2::uuid)" + purge.HiddenRangeFilter("dm", 2))
	assert.Equal(t, want, actual, "the negotiated static summary query must retain the full shared DM visibility predicate")
}
