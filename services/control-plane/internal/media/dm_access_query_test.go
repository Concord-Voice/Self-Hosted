package media

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmvisibility"
)

func TestDMAttachmentAccessQueryMatchesHiddenRangeFilter(t *testing.T) {
	normalize := func(value string) string { return strings.Join(strings.Fields(value), " ") }

	predicate := normalize(dmvisibility.HiddenRangeFilterForViewerExpr("dm", "$2"))
	require.Equal(t, 1, strings.Count(normalize(dmAttachmentDownloadAccessQuery), predicate))
}
