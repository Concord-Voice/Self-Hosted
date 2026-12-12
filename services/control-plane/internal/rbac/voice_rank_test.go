package rbac_test

// voice any-rank Task 2.1: VoiceRankTx is the voice-local rank (D-P8). It answers
// "may this actor act on that target in voice" with equal-or-lower reach, where
// checkHierarchy answers the stricter "strictly outranks" question that kick,
// ban, timeout and role routes keep.

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type voiceRankFixture struct {
	ts       *testhelpers.TestServer
	res      *rbac.Resolver
	serverID string
	ids      map[string]string
	names    []string
}

func newVoiceRankFixture(t *testing.T) voiceRankFixture {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	f := voiceRankFixture{
		ts:  ts,
		res: rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test")),
		ids: map[string]string{},
	}
	owner := ts.CreateTestUser(t, "vrowner")
	f.serverID = ts.CreateTestServer(t, owner.ID, "Voice rank")
	f.ids["owner"] = owner.ID
	f.names = append(f.names, "owner")

	add := func(name string, position int, perms rbac.Permission) {
		u := ts.CreateTestUser(t, "vr"+name)
		ts.AddMemberToServer(t, f.serverID, u.ID, "member")
		if position > 0 {
			ts.AssignRoleToUser(t, f.serverID, u.ID, ts.CreateTestRole(t, f.serverID, "vr-"+name, position, int64(perms)))
		}
		f.ids[name] = u.ID
		f.names = append(f.names, name)
	}
	add("admin", 50, rbac.PermAdministrator)
	add("modA", 5, rbac.PermKick)
	add("modB", 5, rbac.PermKick)
	add("senior", 10, rbac.PermKick)
	add("base", 0, 0)
	add("base2", 0, 0)
	return f
}

func (f voiceRankFixture) maxPosition(t *testing.T, userID string) int {
	t.Helper()
	var pos int
	require.NoError(t, f.ts.DB.QueryRowContext(context.Background(), `
		SELECT COALESCE(MAX(r.position), 0)
		FROM member_roles mr JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
		WHERE mr.server_id = $1 AND mr.user_id = $2`, f.serverID, userID).Scan(&pos))
	return pos
}

func (f voiceRankFixture) inTx(t *testing.T, fn func(tx *sql.Tx)) {
	t.Helper()
	tx, err := f.ts.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	fn(tx)
}

func TestVoiceRankTx_Table(t *testing.T) {
	f := newVoiceRankFixture(t)
	ctx := context.Background()

	rows := []struct {
		name          string
		actor, target string
		upperTarget   bool
		want          rbac.VoiceRank
	}{
		{"owner to owner", "owner", "owner", false, rbac.RankAtOrAbove},
		{"owner to admin", "owner", "admin", false, rbac.RankAtOrAbove},
		{"admin to owner", "admin", "owner", false, rbac.RankBelow},
		{"admin to admin", "admin", "admin", false, rbac.RankAtOrAbove},
		{"admin to senior", "admin", "senior", false, rbac.RankAtOrAbove},
		{"equal positions", "modA", "modB", false, rbac.RankAtOrAbove},
		{"self", "modA", "modA", false, rbac.RankSelf},
		{"mod to base", "modA", "base", false, rbac.RankAtOrAbove},
		{"mod to higher role", "modA", "senior", false, rbac.RankBelow},
		{"mod to owner", "modA", "owner", false, rbac.RankBelow},
		{"base to base2", "base", "base2", false, rbac.RankAtOrAbove},
		{"base self", "base", "base", false, rbac.RankSelf},
		{"upper-case owner id", "modA", "owner", true, rbac.RankBelow},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			target := f.ids[row.target]
			if row.upperTarget {
				target = strings.ToUpper(target)
			}
			f.inTx(t, func(tx *sql.Tx) {
				got, err := f.res.VoiceRankTx(ctx, tx, f.serverID, f.ids[row.actor], target)
				require.NoError(t, err)
				assert.Equal(t, row.want, got)
			})
		})
	}

	t.Run("malformed id errors", func(t *testing.T) {
		f.inTx(t, func(tx *sql.Tx) {
			got, err := f.res.VoiceRankTx(ctx, tx, f.serverID, "not-a-uuid", f.ids["base"])
			assert.Error(t, err)
			assert.Equal(t, rbac.VoiceRank(0), got, "the zero value accompanies every error")
		})
	})
}

func TestVoiceRank_CheckHierarchyParity(t *testing.T) {
	f := newVoiceRankFixture(t)
	ctx := context.Background()

	f.inTx(t, func(tx *sql.Tx) {
		for _, a := range f.names {
			for _, b := range f.names {
				actor, target := f.ids[a], f.ids[b]
				rank, err := f.res.VoiceRankTx(ctx, tx, f.serverID, actor, target)
				require.NoError(t, err, "%s -> %s", a, b)
				hErr := f.res.CheckHierarchyTx(ctx, tx, f.serverID, actor, target)

				if hErr == nil {
					assert.Equal(t, rbac.RankAtOrAbove, rank, "%s -> %s: a passing hierarchy check must be AtOrAbove", a, b)
				}
				if rank == rbac.RankAtOrAbove && f.maxPosition(t, actor) != f.maxPosition(t, target) {
					assert.NoError(t, hErr, "%s -> %s: AtOrAbove with unequal positions must pass the hierarchy check", a, b)
				}
				if a == b {
					assert.Equal(t, rank == rbac.RankSelf, hErr != nil, "%s self: RankSelf iff the hierarchy check refuses", a)
				}
			}
		}
	})
}

// An empty target is refused by both rank checks. canonicalPermissionIDs lets
// an empty third ID through, so without its own guard checkHierarchy's owner
// and Administrator shortcuts returned nil for it.
func TestCheckHierarchy_EmptyTargetRefused(t *testing.T) {
	f := newVoiceRankFixture(t)
	ctx := context.Background()

	for _, actor := range []string{"owner", "admin", "modA"} {
		t.Run(actor, func(t *testing.T) {
			assert.Error(t, f.res.CheckHierarchy(ctx, f.serverID, f.ids[actor], ""))
			f.inTx(t, func(tx *sql.Tx) {
				assert.Error(t, f.res.CheckHierarchyTx(ctx, tx, f.serverID, f.ids[actor], ""))
				got, err := f.res.VoiceRankTx(ctx, tx, f.serverID, f.ids[actor], "")
				assert.Error(t, err)
				assert.Equal(t, rbac.VoiceRank(0), got)
			})
		})
	}
}

func TestVoiceRank_PoolEqualsTx(t *testing.T) {
	f := newVoiceRankFixture(t)
	ctx := context.Background()

	f.inTx(t, func(tx *sql.Tx) {
		for _, a := range f.names {
			for _, b := range f.names {
				want, err := f.res.VoiceRankTx(ctx, tx, f.serverID, f.ids[a], f.ids[b])
				require.NoError(t, err, "%s -> %s", a, b)
				got, err := f.res.VoiceRank(ctx, f.serverID, f.ids[a], f.ids[b])
				require.NoError(t, err, "%s -> %s", a, b)
				assert.Equal(t, want, got, "%s -> %s", a, b)
			}
		}
	})
}
