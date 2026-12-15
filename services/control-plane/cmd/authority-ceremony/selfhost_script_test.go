package main

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/policy"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// The scope above is the control: the authority's admission refuses an op
// outside its delegation's scope before it reads the head or the bundle.
func TestSelfhostAuthorityScopeRefusesEnrollExisting(t *testing.T) {
	scope := strings.Fields(scriptValue(t, "AUTHORITY_SCOPE"))
	admit := func(op string) policy.Decision {
		return policy.Admit(policy.Input{Head: policy.Head{Pub: ac.GenesisPublishedHead()},
			Intent: ac.Intent{Op: op}, Actor: ac.ActorUser, Scope: scope})
	}
	require.Equal(t, ac.RefusalPolicyDisabled, admit(ac.OpEnrollExisting).Refusal)
	// Not vacuous: an op the script grants passes the scope step.
	require.NotEqual(t, ac.RefusalPolicyDisabled, admit(ac.OpEnrollNew).Refusal)
}

// scriptValue reads one assignment out of selfhost-authority.sh. A quoted
// value may hold spaces; an unquoted one ends at whitespace.
func scriptValue(t *testing.T, name string) string {
	t.Helper()
	src, err := os.ReadFile("../../../../infrastructure/deploy/selfhost-authority.sh")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("selfhost-authority.sh is not in this tree")
	}
	require.NoError(t, err)
	m := regexp.MustCompile(`(?m)\b` + name + `=(?:'([^']*)'|(\S+))`).FindSubmatch(src)
	require.NotNil(t, m, name)
	return string(m[1]) + string(m[2])
}

// selfhost-authority.sh writes the first delegation with values of its own:
// the empty population's digest for seal-legacy, the scope it grants (every
// value but enroll_existing), and the lifetime. This keeps them equal to the contract.
func TestSelfhostAuthorityScriptMatchesTheContract(t *testing.T) {
	value := func(name string) string { return scriptValue(t, name) }
	ms := func(name string) uint64 {
		v, err := strconv.ParseUint(value(name), 10, 64)
		require.NoError(t, err, name)
		return v
	}

	empty, err := ac.PopulationDigest(nil)
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(empty), value("AUTHORITY_EMPTY_POPULATION_DIGEST"))

	// enroll_existing is withheld until legacy-key retention and the own-pin
	// check ship (DoR D-102, D-168, D-183); the contract keeps the op.
	granted := []string{ac.OpAddDevice, ac.OpBindRecovery, ac.OpCancelPending, ac.OpCancelRecoveryBind,
		ac.OpEnrollNew, ac.OpErase, ac.OpRecover, ac.OpReplaceRoot, ac.OpRevokeRoot,
		ac.OpRotateEK, ac.OpRotateRoot, ac.ScopeStatus, ac.OpSuspend, ac.OpUnsuspend}
	slices.Sort(granted)
	scope := strings.Fields(value("AUTHORITY_SCOPE"))
	require.Equal(t, granted, scope)
	require.NotContains(t, scope, ac.OpEnrollExisting)

	// §2.5's bounds, as delegationBoundsOK checks them.
	require.LessOrEqual(t, ms("AUTHORITY_LIFETIME_MS"), ac.DelegationLifetimeMaxMs)
	tau, delta, g := ms("AUTHORITY_TAU_MS"), ms("AUTHORITY_DELTA_MS"), ms("AUTHORITY_G_MS")
	require.True(t, tau >= 1 && tau <= ac.VMaxMs, "tau")
	require.True(t, delta > ac.IntentWindowMs+ac.EpsilonMs && delta <= ac.DeltaMaxMs, "delta")
	require.True(t, g >= 1 && g <= delta, "g")
}
