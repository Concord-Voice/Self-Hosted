package stepup

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/permgen"
)

func TestGrace_MFAOnlyGenerations(t *testing.T) {
	ctx := context.Background()
	f := newGraceFixture(t)

	// Seed legacy permgen:u/s keys and verify grace survives routine permission bumps.
	require.NoError(t, f.mr.Set(permgen.UserKey(f.actor.UserID.String()), "perm-u-1"))
	require.NoError(t, f.mr.Set(permgen.ServerKey(f.server.String()), "perm-s-1"))

	read := f.store.Read(ctx, f.actor, f.scope)
	require.NoError(t, f.store.Grant(ctx, read, GraceStrengthMFA))

	require.NoError(t, f.mr.Set(permgen.UserKey(f.actor.UserID.String()), "perm-u-2"))
	require.NoError(t, f.mr.Set(permgen.ServerKey(f.server.String()), "perm-s-2"))
	afterPermBump := f.store.Read(ctx, f.actor, f.scope)
	assert.True(t, afterPermBump.Covers(PurposeRoleDelete, GraceServerRule, enrolled))

	// Grant refreshes TTL of the MFA generation keys.
	f.mr.SetTTL(permgen.MFAUserKey(f.actor.UserID.String()), 5*time.Minute)
	f.mr.SetTTL(permgen.MFAServerKey(f.server.String()), 5*time.Minute)
	require.NoError(t, f.store.Grant(ctx, afterPermBump, GraceStrengthMFA))
	assert.Equal(t, permgen.TTL, f.mr.TTL(permgen.MFAUserKey(f.actor.UserID.String())))
	assert.Equal(t, permgen.TTL, f.mr.TTL(permgen.MFAServerKey(f.server.String())))

	// Changing permgen:ms expires the grace.
	require.NoError(t, f.mr.Set(permgen.MFAServerKey(f.server.String()), "mfa-s-2"))
	assert.False(t, f.store.Read(ctx, f.actor, f.scope).Covers(PurposeRoleDelete, GraceServerRule, enrolled))
}
