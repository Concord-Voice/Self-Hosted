package channels

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// managedControlPlaneACLRule renders the control-plane grants from the real
// managed ACL manifest the same way the managedredis package does. The
// renderer there is unexported, so this test reads the file it embeds.
func managedControlPlaneACLRule(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("../managedredis/acl-manifest.json")
	require.NoError(t, err)
	type selector struct {
		Commands            []string `json:"commands"`
		KeyPatterns         []string `json:"keyPatterns"`
		ReadOnlyKeyPatterns []string `json:"readOnlyKeyPatterns"`
		EvalKeyPatterns     []string `json:"evalKeyPatterns"`
	}
	var manifest struct {
		ConnectionCommands         []string            `json:"connectionCommands"`
		OptionalConnectionCommands []string            `json:"optionalConnectionCommands"`
		Services                   map[string]selector `json:"services"`
	}
	require.NoError(t, json.Unmarshal(raw, &manifest))
	cp, ok := manifest.Services["control-plane"]
	require.True(t, ok, "manifest has no control-plane selector")
	require.NotEmpty(t, cp.Commands)

	var rule []string
	for _, group := range [][]string{manifest.ConnectionCommands, manifest.OptionalConnectionCommands} {
		for _, command := range group {
			rule = append(rule, "+"+strings.ToLower(command))
		}
	}
	for _, command := range cp.Commands {
		// A separate selector grants EVAL when eval key patterns are set.
		if command == "EVAL" && len(cp.EvalKeyPatterns) != 0 {
			continue
		}
		rule = append(rule, "+"+strings.ToLower(command))
	}
	readOnly := make(map[string]bool, len(cp.ReadOnlyKeyPatterns))
	for _, key := range cp.ReadOnlyKeyPatterns {
		readOnly[key] = true
	}
	for _, key := range cp.KeyPatterns {
		if !readOnly[key] {
			rule = append(rule, "~"+key)
		}
	}
	for _, key := range cp.ReadOnlyKeyPatterns {
		rule = append(rule, "%R~"+key)
	}
	if len(cp.EvalKeyPatterns) != 0 {
		eval := make([]string, 0, 1+len(cp.EvalKeyPatterns))
		eval = append(eval, "+eval")
		for _, key := range cp.EvalKeyPatterns {
			eval = append(eval, "~"+key)
		}
		rule = append(rule, "("+strings.Join(eval, " ")+")")
	}
	return rule
}

// TestDMRotateBudgetScriptsRunUnderManagedACL runs the rotation budget's
// reserve and release scripts as a user holding exactly the managed
// control-plane grants. Redis checks each command a script calls against the
// caller's ACL, so a command the manifest leaves out fails only here, as
// NOPERM inside the script. The default test user holds every command and
// would hide it.
func TestDMRotateBudgetScriptsRunUnderManagedACL(t *testing.T) {
	ctx := context.Background()
	admin := redistest.Client(t)
	user := "cv_cp_dm_rotate_acl_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := rand.Text()
	rule := managedControlPlaneACLRule(t)
	args := make([]any, 0, 8+len(rule))
	args = append(args, "ACL", "SETUSER", user, "reset", "on", ">"+password, "-@all")
	for _, token := range rule {
		args = append(args, token)
	}
	// SELECT only lets the fixture reach redistest's private database index;
	// production connects to database 0 and never needs it.
	args = append(args, "+select")
	require.NoError(t, admin.Do(ctx, args...).Err())
	t.Cleanup(func() { _ = admin.Do(context.Background(), "ACL", "DELUSER", user).Err() })

	opts := redistest.Options(t)
	opts.Username, opts.Password = user, password
	cp := redis.NewClient(opts)
	t.Cleanup(func() { _ = cp.Close() })
	h := &Handler{redis: cp, log: logger.New("test")}

	newKey := func(t *testing.T) string {
		key := dmRotateBudgetKey(uuid.NewString())
		t.Cleanup(func() { _ = admin.Del(context.Background(), key, dmRotateBudgetWindowKey(key)).Err() })
		return key
	}

	t.Run("reserve takes a slot", func(t *testing.T) {
		key := newKey(t)
		r := h.reserveDMRotateBudget(ctx, key)
		require.Equal(t, dmRotationBudgetReserved, r.status, "reserve script under the managed ACL")
		assert.Equal(t, 1, budgetCount(t, admin, key))
	})

	t.Run("exhausted reserve gives the slot back", func(t *testing.T) {
		key := newKey(t)
		require.NoError(t, admin.Set(ctx, key, dmRotateLimit, dmRotateWindow).Err())
		r := h.reserveDMRotateBudget(ctx, key)
		// A script error here reports unavailable (503) and leaves the
		// counter one over the limit.
		require.Equal(t, dmRotationBudgetExhausted, r.status, "exhausted reserve under the managed ACL")
		assert.Equal(t, dmRotateLimit, budgetCount(t, admin, key), "the exhausted reserve undid its INCR")
	})

	t.Run("release refunds the current window", func(t *testing.T) {
		key := newKey(t)
		r := h.reserveDMRotateBudget(ctx, key)
		require.Equal(t, dmRotationBudgetReserved, r.status)
		require.Equal(t, 1, budgetCount(t, admin, key))
		h.releaseDMRotateBudget(r)
		assert.Equal(t, 0, budgetCount(t, admin, key), "release script under the managed ACL")
	})

	t.Run("release of a stale window refunds nothing", func(t *testing.T) {
		key := newKey(t)
		stale := h.reserveDMRotateBudget(ctx, key)
		require.Equal(t, dmRotationBudgetReserved, stale.status)
		// The window ends and a new request opens the next one.
		require.NoError(t, admin.Del(ctx, key).Err())
		current := h.reserveDMRotateBudget(ctx, key)
		require.Equal(t, dmRotationBudgetReserved, current.status)
		h.releaseDMRotateBudget(stale)
		assert.Equal(t, 1, budgetCount(t, admin, key), "a stale reservation must not refund the next window")
		h.releaseDMRotateBudget(current)
		assert.Equal(t, 0, budgetCount(t, admin, key), "the current window's reservation still refunds")
	})
}
