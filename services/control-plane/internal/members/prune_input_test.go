package members

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPruneCutoff(t *testing.T) {
	now := time.Date(2026, time.August, 31, 15, 4, 5, 123, time.FixedZone("caller", -5*60*60))
	cases := []struct {
		period string
		want   time.Time
		ok     bool
	}{
		{"7d", time.Date(2026, time.August, 24, 20, 4, 5, 123, time.UTC), true},
		{"90d", time.Date(2026, time.June, 2, 20, 4, 5, 123, time.UTC), true},
		{"6mo", time.Date(2026, time.February, 28, 20, 4, 5, 123, time.UTC), true},
		{"1y", time.Date(2025, time.August, 31, 20, 4, 5, 123, time.UTC), true},
		{"31d", time.Time{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.period, func(t *testing.T) {
			got, ok := pruneCutoff(now, tc.period)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, got, "cutoff must use UTC and preserve calendar month-end")
		})
	}
}

func TestPruneCutoffLeapYear(t *testing.T) {
	got, ok := pruneCutoff(time.Date(2028, time.February, 29, 12, 0, 0, 0, time.UTC), "1y")
	require.True(t, ok)
	assert.Equal(t, time.Date(2027, time.February, 28, 12, 0, 0, 0, time.UTC), got, "one year must clamp leap day")
}

func TestBindPruneRejectsAmbiguousOrUnexpectedJSON(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name, body string
		ok         bool
	}{
		{"valid exact object", `{"basis":"server_activity","period":"30d"}`, true},
		{"duplicate basis", `{"basis":"server_activity","basis":"visible_online","period":"30d"}`, false},
		{"extra field", `{"basis":"server_activity","period":"30d","user_ids":[]}`, false},
		{"missing period", `{"basis":"server_activity"}`, false},
		{"trailing document", `{"basis":"server_activity","period":"30d"}{}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(tc.body))
			var req pruneCriteria
			ok := bindPrune(c, map[string]any{"basis": &req.Basis, "period": &req.Period})
			assert.Equal(t, tc.ok, ok, "strict prune decoder must reject ambiguous request bodies")
		})
	}
}

func TestPruneSelectionValid(t *testing.T) {
	first := "00000000-0000-4000-8000-000000000002"
	second := "00000000-0000-4000-8000-000000000001"
	preview := "00000000-0000-4000-8000-000000000010"
	cases := []struct {
		name      string
		selection pruneSelection
		valid     bool
	}{
		{"canonicalizes and sorts valid selection", pruneSelection{preview: preview, users: []string{first, second}}, true},
		{"empty selection", pruneSelection{preview: preview}, false},
		{"invalid preview", pruneSelection{preview: "not-a-uuid", users: []string{first}}, false},
		{"invalid user", pruneSelection{preview: preview, users: []string{"not-a-uuid"}}, false},
		{"duplicate users", pruneSelection{preview: preview, users: []string{first, first}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.selection.valid()
			assert.Equal(t, tc.valid, got)
			if tc.valid {
				assert.Equal(t, []string{second, first}, tc.selection.users, "selection must have deterministic request ordering")
			}
		})
	}
}
