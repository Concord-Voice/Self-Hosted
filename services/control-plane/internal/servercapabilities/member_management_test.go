package servercapabilities_test

import (
	"encoding/json"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servercapabilities"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The client treats the numeric version as an API compatibility floor. An
// unwired server must omit it so a newer Desktop keeps ordinary role controls.
func TestGetCapabilities_MemberManagementVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		present bool
	}{
		{name: "unwired omits member management"},
		{name: "v1 advertises exact numeric version", version: 1, present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := servercapabilities.NewHandler(&config.Config{InstanceType: "self-hosted"})
			if tc.version != 0 {
				h.SetMemberManagement(tc.version)
			}
			w, c := newTestContext()
			h.GetCapabilities(c)

			var body struct {
				Features map[string]json.RawMessage `json:"features"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			raw, present := body.Features["memberManagement"]
			assert.Equal(t, tc.present, present)
			if tc.present {
				var version int
				require.NoError(t, json.Unmarshal(raw, &version))
				assert.Equal(t, tc.version, version)
			}
		})
	}
}
