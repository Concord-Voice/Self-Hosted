package entitlements

import (
	"encoding/json"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Under managed Redis credentials a key or command the control-plane ACL does
// not grant fails with NOPERM. A denied generation key would abort the
// Invalidate MULTI, so the cached tier would outlive a downgrade.
func TestUserTierCacheIsCoveredByTheManagedRedisACL(t *testing.T) {
	raw, err := os.ReadFile("../managedredis/acl-manifest.json")
	require.NoError(t, err)
	var m struct {
		Services map[string]struct {
			Commands    []string `json:"commands"`
			KeyPatterns []string `json:"keyPatterns"`
		} `json:"services"`
	}
	require.NoError(t, json.Unmarshal(raw, &m))
	cp := m.Services["control-plane"]
	granted := map[string]bool{}
	for _, cmd := range cp.Commands {
		granted[cmd] = true
	}

	const userID = "3f6c0b8e-0000-4000-8000-000000000001"
	c := &Cache{}
	for _, key := range []string{c.key(userID), c.genKey(userID)} {
		listed := false
		for _, p := range cp.KeyPatterns {
			if ok, _ := path.Match(p, key); ok {
				listed = true
				break
			}
		}
		assert.True(t, listed, "%q is not covered by a control-plane key pattern in acl-manifest.json", key)
	}

	call := regexp.MustCompile(`redis\.call\(["']([A-Za-z]+)["']`)
	src, err := os.ReadFile("cache.go")
	require.NoError(t, err)
	scriptCalls := call.FindAllStringSubmatch(string(src), -1)
	direct := []string{"GET", "SET", "UNLINK", "MULTI", "EXEC", "EVAL", "EVALSHA"}
	cmds := make([]string, 0, len(direct)+len(scriptCalls))
	cmds = append(cmds, direct...)
	for _, sub := range scriptCalls {
		cmds = append(cmds, strings.ToUpper(sub[1]))
	}
	for _, cmd := range cmds {
		assert.True(t, granted[cmd], "%s is not granted to the control-plane in acl-manifest.json", cmd)
	}
}
