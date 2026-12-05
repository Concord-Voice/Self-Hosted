package rbac_test

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"testing"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// #452 I8: the Go and SQL engines disagree only on override bit 62, so on
// catalog-only rows they must agree on VIEW for every member of every channel.
// TestEnginesAgreeOnCatalogOnlyRows draws random role, membership and override
// states and asks four entry points the same question:
//   - FilterVisibleUserIDsForChannelFresh, the SQL audience
//     (filterVisibleUserIDsForChannel) the key-revocation fence uses;
//   - ResolveEffectivePermissionsFresh, the Go resolver (applyChannelOverrides);
//   - ResolveEffectivePermissionsForChannelsFresh, the batched Go resolver;
//   - GetVisibleChannelIDs, the per-server SQL channel list.
//
// Override rows come from #452's catalog literals, which predate the any-rank
// bits 33-35 (S, Security#71): each channel's type set (C_text on text and
// bulletin, C_voice on voice) and, on text and bulletin, also the union C. The
// voice-only bits there are the inert residual I9 describes. Every state that
// carries them is re-applied with them masked off and must give the same
// verdict for every pair, so the residual is proven inert in all four
// engines, not only equally handled by them. No drawn value carries S or
// bit 62: every draw is masked to one of those three literals (role bits to
// 0-30). The seed is fixed and every failure prints it.
const (
	enginesAgreeSeed          uint64 = 452_2026_11_28
	enginesAgreeIterations           = 160 // about 30 s under -race locally (two passes per state)
	enginesAgreeMembers              = 4
	enginesAgreeCustomRoles          = 3
	enginesAgreeConcreteBits         = int64(0x7FFFFFFF) // bits 0-30
	enginesAgreeBit62                = int64(1) << 62
	enginesAgreeVoiceOnlyBits        = catalogCVoice &^ catalogCText // #452's voice-only bits, without S
)

type enginesAgreeChannel struct {
	id, kind string
}

type enginesAgreeRow struct {
	channelID, targetType, targetID string
	allow, deny                     int64
}

// enginesAgreeState is one drawn configuration, kept so a failure can print it.
type enginesAgreeState struct {
	rolePerms   map[string]int64
	memberRoles map[string][]string
	rows        []enginesAgreeRow
}

type enginesAgreeFixture struct {
	ts         *testhelpers.TestServer
	resolver   *rbac.Resolver
	serverID   string
	everyone   string
	roles      []string // custom roles, in label order
	members    []string // m0..m3, all server members
	candidates []string // owner, members, and one non-member
	label      map[string]string
	channels   []enginesAgreeChannel
}

func newEnginesAgreeFixture(t *testing.T) *enginesAgreeFixture {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "agreeowner")
	serverID := ts.CreateTestServer(t, owner.ID, "Engines Agree")
	f := &enginesAgreeFixture{
		ts:       ts,
		resolver: rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test")),
		serverID: serverID,
		label:    map[string]string{owner.ID: "owner"},
	}
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default`, serverID).Scan(&f.everyone))
	f.label[f.everyone] = "@all"
	for i := 0; i < enginesAgreeCustomRoles; i++ {
		id := ts.CreateTestRole(t, serverID, fmt.Sprintf("agree-r%d", i), i+1, 0)
		f.roles = append(f.roles, id)
		f.label[id] = fmt.Sprintf("r%d", i)
	}
	f.candidates = append(f.candidates, owner.ID)
	for i := 0; i < enginesAgreeMembers; i++ {
		u := ts.CreateTestUser(t, fmt.Sprintf("agreem%d", i))
		ts.AddMemberToServer(t, serverID, u.ID, "member")
		f.members = append(f.members, u.ID)
		f.candidates = append(f.candidates, u.ID)
		f.label[u.ID] = fmt.Sprintf("m%d", i)
	}
	// A non-member with override rows of its own: no engine may count it.
	outsider := ts.CreateTestUser(t, "agreeoutsider")
	f.candidates = append(f.candidates, outsider.ID)
	f.label[outsider.ID] = "outsider"

	text := ts.CreateTestChannel(t, serverID, "agree-text")
	bulletin := ts.CreateTestChannel(t, serverID, "agree-bulletin")
	_, err := ts.DB.Exec(`UPDATE channels SET type = 'bulletin' WHERE id = $1`, bulletin)
	require.NoError(t, err)
	voice := ts.CreateVoiceChannel(t, serverID, "agree-voice")
	f.channels = []enginesAgreeChannel{{text, "text"}, {bulletin, "bulletin"}, {voice, "voice"}}
	for _, c := range f.channels {
		f.label[c.id] = c.kind
	}
	return f
}

// sparse draws each bit of mask with probability 1/4, so no layer saturates
// the view bits and both VIEW outcomes stay common.
func sparse(rng *rand.Rand, mask int64) int64 {
	return rng.Int64() & rng.Int64() & mask
}

// draw builds one random state. Each override row's set is #452's C_voice on
// voice. On text and bulletin it is C_text or, half the time, #452's union C.
// These are #452's literals, without S, so no draw carries S or bit 62.
func (f *enginesAgreeFixture) draw(rng *rand.Rand) enginesAgreeState {
	s := enginesAgreeState{rolePerms: map[string]int64{}, memberRoles: map[string][]string{}}
	for _, roleID := range append([]string{f.everyone}, f.roles...) {
		s.rolePerms[roleID] = sparse(rng, enginesAgreeConcreteBits)
	}
	for _, memberID := range f.members {
		for _, roleID := range f.roles {
			if rng.IntN(2) == 0 {
				s.memberRoles[memberID] = append(s.memberRoles[memberID], roleID)
			}
		}
	}
	userTargets := append(append([]string(nil), f.members...), f.candidates[len(f.candidates)-1])
	for _, c := range f.channels {
		add := func(targetType, targetID string) {
			if rng.IntN(5) < 2 { // 40% of targets have no row
				return
			}
			set := catalogCVoice
			if c.kind != "voice" {
				set = catalogCText
				if rng.IntN(2) == 0 {
					set = catalogC
				}
			}
			s.rows = append(s.rows, enginesAgreeRow{c.id, targetType, targetID, sparse(rng, set), sparse(rng, set)})
		}
		for _, roleID := range append([]string{f.everyone}, f.roles...) {
			add("role", roleID)
		}
		for _, userID := range userTargets {
			add("user", userID)
		}
	}
	return s
}

// apply replaces the server's role bits, custom-role assignments and every
// override row on the three channels in one transaction.
func (f *enginesAgreeFixture) apply(t *testing.T, s enginesAgreeState) {
	t.Helper()
	tx, err := f.ts.DB.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	for roleID, perms := range s.rolePerms {
		_, err := tx.Exec(`UPDATE roles SET permissions = $2 WHERE id = $1`, roleID, perms)
		require.NoError(t, err)
	}
	_, err = tx.Exec(`DELETE FROM member_roles WHERE server_id = $1 AND role_id = ANY($2::uuid[])`,
		f.serverID, pq.Array(f.roles))
	require.NoError(t, err)
	var users, roles []string
	for memberID, held := range s.memberRoles {
		for _, roleID := range held {
			users, roles = append(users, memberID), append(roles, roleID)
		}
	}
	_, err = tx.Exec(`INSERT INTO member_roles (server_id, user_id, role_id)
		SELECT $1, u, r FROM unnest($2::uuid[], $3::uuid[]) AS a(u, r)`, f.serverID, pq.Array(users), pq.Array(roles))
	require.NoError(t, err)
	channelIDs := make([]string, 0, len(f.channels))
	for _, c := range f.channels {
		channelIDs = append(channelIDs, c.id)
	}
	_, err = tx.Exec(`DELETE FROM channel_permission_overrides WHERE channel_id = ANY($1::uuid[])`, pq.Array(channelIDs))
	require.NoError(t, err)
	n := len(s.rows)
	ch, tt, tid := make([]string, 0, n), make([]string, 0, n), make([]string, 0, n)
	allow, deny := make([]int64, 0, n), make([]int64, 0, n)
	for _, r := range s.rows {
		require.Zero(t, (r.allow|r.deny)&enginesAgreeBit62, "bit 62 is never drawn")
		ch, tt, tid = append(ch, r.channelID), append(tt, r.targetType), append(tid, r.targetID)
		allow, deny = append(allow, r.allow), append(deny, r.deny)
	}
	_, err = tx.Exec(`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
		SELECT c, t, i, a, d FROM unnest($1::uuid[], $2::text[], $3::uuid[], $4::bigint[], $5::bigint[]) AS x(c, t, i, a, d)`,
		pq.Array(ch), pq.Array(tt), pq.Array(tid), pq.Array(allow), pq.Array(deny))
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}

func (f *enginesAgreeFixture) dump(s enginesAgreeState) string {
	var b strings.Builder
	roleIDs := make([]string, 0, len(s.rolePerms))
	for id := range s.rolePerms {
		roleIDs = append(roleIDs, id)
	}
	sort.Slice(roleIDs, func(i, j int) bool { return f.label[roleIDs[i]] < f.label[roleIDs[j]] })
	for _, id := range roleIDs {
		fmt.Fprintf(&b, "  role %s perms=%#x\n", f.label[id], s.rolePerms[id])
	}
	for _, m := range f.members {
		held := make([]string, 0, 1+len(s.memberRoles[m]))
		held = append(held, "@all")
		for _, r := range s.memberRoles[m] {
			held = append(held, f.label[r])
		}
		fmt.Fprintf(&b, "  member %s holds %v\n", f.label[m], held)
	}
	for _, r := range s.rows {
		fmt.Fprintf(&b, "  row %s %s %s allow=%#x deny=%#x\n",
			f.label[r.channelID], r.targetType, f.label[r.targetID], r.allow, r.deny)
	}
	return b.String()
}

// verdicts asks the four entry points whether each candidate sees each channel.
// Keys are "<channel kind>/<user label>"; each value lists the engines in order.
func (f *enginesAgreeFixture) verdicts(t *testing.T) map[string][4]bool {
	t.Helper()
	ctx := t.Context()
	out := make(map[string][4]bool, len(f.channels)*len(f.candidates))
	set := func(channelID, userID string, engine int, v bool) {
		key := f.label[channelID] + "/" + f.label[userID]
		cur := out[key]
		cur[engine] = v
		out[key] = cur
	}
	channelIDs := make([]string, 0, len(f.channels))
	for _, c := range f.channels {
		channelIDs = append(channelIDs, c.id)
		audience, err := f.resolver.FilterVisibleUserIDsForChannelFresh(ctx, f.serverID, c.id, f.candidates)
		require.NoError(t, err)
		inAudience := make(map[string]bool, len(audience))
		for _, id := range audience {
			inAudience[id] = true
		}
		for _, u := range f.candidates {
			set(c.id, u, 0, inAudience[u])
		}
	}
	for _, u := range f.candidates {
		batch, batchErr := f.resolver.ResolveEffectivePermissionsForChannelsFresh(ctx, f.serverID, u, channelIDs)
		if batchErr != nil {
			require.ErrorIs(t, batchErr, rbac.ErrNotMember)
		}
		listed, err := f.resolver.GetVisibleChannelIDs(ctx, f.serverID, u)
		require.NoError(t, err)
		inList := make(map[string]bool, len(listed))
		for _, id := range listed {
			inList[id] = true
		}
		for _, c := range f.channels {
			view := rbac.PermViewTextChannels
			if c.kind == "voice" {
				view = rbac.PermViewVoiceChannels
			}
			perms, err := f.resolver.ResolveEffectivePermissionsFresh(ctx, f.serverID, u, c.id)
			if err != nil {
				require.ErrorIs(t, err, rbac.ErrNotMember)
			}
			set(c.id, u, 1, err == nil && perms.Has(view))
			set(c.id, u, 2, batchErr == nil && batch[c.id].Has(view))
			set(c.id, u, 3, inList[c.id])
		}
	}
	return out
}

func TestEnginesAgreeOnCatalogOnlyRows(t *testing.T) {
	f := newEnginesAgreeFixture(t)
	//nolint:gosec // G404: a fixed seed makes the property test reproducible; this is not security randomness.
	rng := rand.New(rand.NewPCG(enginesAgreeSeed, enginesAgreeSeed))
	t.Logf("seed %d, %d iterations", enginesAgreeSeed, enginesAgreeIterations)

	seen := map[string]int{}
	for i := 0; i < enginesAgreeIterations; i++ {
		s := f.draw(rng)
		f.apply(t, s)
		got := f.agreedVerdicts(t, i, "drawn", s)
		for _, key := range sortedVerdictKeys(got) {
			kind, user, _ := strings.Cut(key, "/")
			if user != "owner" && user != "outsider" {
				seen[fmt.Sprintf("%s visible=%v", kind, got[key])]++
			}
		}

		// I9: voice-only bits on a text or bulletin row are inert. The same
		// state with those bits masked off must give every verdict unchanged.
		masked, residualRows := f.withoutResidual(s)
		if residualRows == 0 {
			continue
		}
		seen["states with a residual"]++
		seen["residual voice-only bits on a non-voice row"] += residualRows
		f.apply(t, masked)
		want := f.agreedVerdicts(t, i, "residual masked off", masked)
		for _, key := range sortedVerdictKeys(got) {
			if got[key] != want[key] {
				t.Fatalf("seed %d iteration %d: residual voice-only bits changed %s: "+
					"with them visible=%v, masked off visible=%v\nstate:\n%s",
					enginesAgreeSeed, i, key, got[key], want[key], f.dump(s))
			}
		}
	}
	t.Logf("seed %d coverage: %v", enginesAgreeSeed, seen)
	// Non-vacuity: every channel type produced both verdicts for members, and
	// the inertness comparison ran.
	for _, kind := range []string{"text", "bulletin", "voice"} {
		for _, visible := range []bool{true, false} {
			require.Positive(t, seen[fmt.Sprintf("%s visible=%v", kind, visible)],
				"seed %d: no member was %s visible=%v", enginesAgreeSeed, kind, visible)
		}
	}
	require.Positive(t, seen["states with a residual"], "seed %d", enginesAgreeSeed)
}

// agreedVerdicts requires the four engines to agree on every (channel,
// candidate) pair, checking the keys in sorted order so a failure always names
// the same first key, and returns the agreed verdicts.
func (f *enginesAgreeFixture) agreedVerdicts(t *testing.T, iteration int, phase string, s enginesAgreeState) map[string]bool {
	t.Helper()
	all := f.verdicts(t)
	agreed := make(map[string]bool, len(all))
	for _, key := range sortedVerdictKeys(all) {
		v := all[key]
		if v[0] != v[1] || v[0] != v[2] || v[0] != v[3] {
			t.Fatalf("seed %d iteration %d (%s state): engines disagree on %s: "+
				"SQL audience=%v, Go resolver=%v, Go batched=%v, SQL channel list=%v\nstate:\n%s",
				enginesAgreeSeed, iteration, phase, key, v[0], v[1], v[2], v[3], f.dump(s))
		}
		agreed[key] = v[0]
	}
	return agreed
}

// withoutResidual returns s with the voice-only bits cleared from every text
// and bulletin row, and how many rows carried any.
func (f *enginesAgreeFixture) withoutResidual(s enginesAgreeState) (enginesAgreeState, int) {
	masked := enginesAgreeState{rolePerms: s.rolePerms, memberRoles: s.memberRoles,
		rows: make([]enginesAgreeRow, len(s.rows))}
	n := 0
	for i, r := range s.rows {
		if f.label[r.channelID] != "voice" && (r.allow|r.deny)&enginesAgreeVoiceOnlyBits != 0 {
			n++
			r.allow &^= enginesAgreeVoiceOnlyBits
			r.deny &^= enginesAgreeVoiceOnlyBits
		}
		masked.rows[i] = r
	}
	return masked, n
}

func sortedVerdictKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
