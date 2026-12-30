package api

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/members"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/ownership"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func wiredMembersForAuditGuard(withAudit bool) *members.Handler {
	log := logger.New("test")
	var audit *rbac.AuditWriter
	if withAudit {
		audit = rbac.NewAuditWriter(nil, log)
	}
	return members.NewHandler(nil, log, nil, nil, nil, audit)
}

func wiredVoiceForAuditGuard(withAudit bool) *voice.Handler {
	log := logger.New("test")
	var audit *rbac.AuditWriter
	if withAudit {
		audit = rbac.NewAuditWriter(nil, log)
	}
	return voice.NewHandler(voice.HandlerDeps{Log: log, Audit: audit})
}

func wiredOwnershipForAuditGuard(withAudit bool) *ownership.Handler {
	log := logger.New("test")
	var audit *rbac.AuditWriter
	if withAudit {
		audit = rbac.NewAuditWriter(nil, log)
	}
	return ownership.NewHandler(ownership.HandlerDeps{Log: log, Audit: audit})
}

func TestAuditWriterWiringPredicate_ReflectsWiring(t *testing.T) {
	assert.False(t, wiredMembersForAuditGuard(false).HasAuditWriter())
	assert.True(t, wiredMembersForAuditGuard(true).HasAuditWriter())

	assert.False(t, wiredVoiceForAuditGuard(false).HasAuditWriter())
	assert.True(t, wiredVoiceForAuditGuard(true).HasAuditWriter())

	assert.False(t, wiredOwnershipForAuditGuard(false).HasAuditWriter())
	assert.True(t, wiredOwnershipForAuditGuard(true).HasAuditWriter())

	source, err := os.ReadFile("router.go") // #nosec G304 -- fixed test-only source path
	require.NoError(t, err)
	contents := string(source)
	guard := "requireAuditWriterWired(log, membersHandler, voiceHandler, ownershipHandler)"
	require.Equal(t, 1, strings.Count(contents, guard), "the router must call the guard exactly once")
	for _, ctor := range []string{
		"membersHandler := members.NewHandler(",
		"voiceHandler := voice.NewHandler(",
		"ownershipHandler := ownership.NewHandler(",
	} {
		idx := strings.Index(contents, ctor)
		require.NotEqual(t, -1, idx, "missing %s", ctor)
		assert.Less(t, idx, strings.Index(contents, guard), "%s must precede the startup guard", ctor)
	}
}

func TestRouterRefusesNilAuditWriter(t *testing.T) {
	const childEnv = "CONCORD_AUDIT_WRITER_GUARD_CHILD"

	switch os.Getenv(childEnv) {
	case "no-members-audit":
		requireAuditWriterWired(logger.New("test"), wiredMembersForAuditGuard(false), wiredVoiceForAuditGuard(true), wiredOwnershipForAuditGuard(true))
		return
	case "nil-members-handler":
		requireAuditWriterWired(logger.New("test"), nil, wiredVoiceForAuditGuard(true), wiredOwnershipForAuditGuard(true))
		return
	case "no-voice-audit":
		requireAuditWriterWired(logger.New("test"), wiredMembersForAuditGuard(true), wiredVoiceForAuditGuard(false), wiredOwnershipForAuditGuard(true))
		return
	case "nil-voice-handler":
		requireAuditWriterWired(logger.New("test"), wiredMembersForAuditGuard(true), nil, wiredOwnershipForAuditGuard(true))
		return
	case "no-ownership-audit":
		requireAuditWriterWired(logger.New("test"), wiredMembersForAuditGuard(true), wiredVoiceForAuditGuard(true), wiredOwnershipForAuditGuard(false))
		return
	case "nil-ownership-handler":
		requireAuditWriterWired(logger.New("test"), wiredMembersForAuditGuard(true), wiredVoiceForAuditGuard(true), nil)
		return
	case "wired":
		requireAuditWriterWired(logger.New("test"), wiredMembersForAuditGuard(true), wiredVoiceForAuditGuard(true), wiredOwnershipForAuditGuard(true))
		return
	}

	testBin, err := os.Executable()
	require.NoError(t, err)
	run := func(t *testing.T, arm string) (string, int) {
		t.Helper()
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command — testBin is os.Executable() (the running test binary), not user-controlled input; self-invocation pattern for testing log.Fatal
		cmd := exec.Command(testBin, "-test.run=^TestRouterRefusesNilAuditWriter$")
		cmd.Env = append(os.Environ(), childEnv+"="+arm)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return string(out), 0
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			return string(out), exitErr.ExitCode()
		}
		require.NoError(t, err)
		return "", -1
	}

	for _, tc := range []struct {
		arm  string
		want string
	}{
		{arm: "no-members-audit", want: "members handler has no audit writer"},
		{arm: "nil-members-handler", want: "members handler has no audit writer"},
		{arm: "no-voice-audit", want: "voice handler has no audit writer"},
		{arm: "nil-voice-handler", want: "voice handler has no audit writer"},
		{arm: "no-ownership-audit", want: "ownership handler has no audit writer"},
		{arm: "nil-ownership-handler", want: "ownership handler has no audit writer"},
	} {
		t.Run(tc.arm, func(t *testing.T) {
			out, code := run(t, tc.arm)
			assert.NotEqual(t, 0, code, "expected fatal exit for %s", tc.arm)
			assert.Contains(t, out, tc.want)
		})
	}

	t.Run("wired", func(t *testing.T) {
		out, code := run(t, "wired")
		assert.Equal(t, 0, code, "expected clean return when all handlers have audit writers; output: %s", out)
	})
}
