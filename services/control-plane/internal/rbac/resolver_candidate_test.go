//go:build integration

package rbac

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const candidatePropertySeed = 0x452C0DE

// candidateFixture is one server with an actor, a role the actor holds, a role
// they do not hold, a role of ANOTHER server, and an unrelated member.
type candidateFixture struct {
	db        *sql.DB
	resolver  *Resolver
	serverID  string
	ownerID   string
	actorID   string
	otherUser string
	heldRole  string
	freeRole  string
	foreign   string
	channels  []string
}

func newCandidateFixture(t *testing.T, actorBase Permission, actorIsOwner, enforcing bool) *candidateFixture {
	t.Helper()
	db, cleanupDB := dbtest.SetupTestDB(t)
	t.Cleanup(cleanupDB)
	rdb := redistest.Client(t)
	t.Cleanup(func() { _ = rdb.Close() })

	f := &candidateFixture{db: db, resolver: NewResolver(db, NewPermissionCache(rdb), logger.New("test"))}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.Exec(query, args...)
		require.NoError(t, err, "fixture statement failed: %s", query)
	}
	var userIDs, serverIDs []string
	newUser := func(prefix string) string {
		id := uuid.NewString()
		exec(`INSERT INTO users (id, email, username, password_hash, email_verified) VALUES ($1, $2, $3, 'x', TRUE)`,
			id, prefix+"-"+id+"@example.test", prefix+strings.ReplaceAll(id[:12], "-", ""))
		userIDs = append(userIDs, id)
		return id
	}
	newServer := func(ownerID string) string {
		id := uuid.NewString()
		exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, $2, $3)`, id, "cand-"+id[:8], ownerID)
		serverIDs = append(serverIDs, id)
		return id
	}
	newRole := func(serverID string, perms Permission) string {
		id := uuid.NewString()
		exec(`INSERT INTO roles (id, server_id, name, position, permissions) VALUES ($1, $2, $3, 1, $4)`,
			id, serverID, "r-"+id[:8], int64(perms))
		return id
	}
	t.Cleanup(func() {
		for _, id := range serverIDs {
			_, _ = db.Exec(`DELETE FROM servers WHERE id = $1`, id)
		}
		for _, id := range userIDs {
			_, _ = db.Exec(`DELETE FROM users WHERE id = $1`, id)
		}
	})

	f.ownerID = newUser("candowner")
	f.otherUser = newUser("candother")
	f.serverID = newServer(f.ownerID)
	f.actorID = newUser("candactor")
	if actorIsOwner {
		f.serverID = newServer(f.actorID)
		f.ownerID = f.actorID
	}
	exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner')`, f.serverID, f.ownerID)
	if !actorIsOwner {
		exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, f.serverID, f.actorID)
	}
	exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, f.serverID, f.otherUser)
	if enforcing {
		exec(`UPDATE servers SET enforce_mfa_dangerous_actions = TRUE WHERE id = $1`, f.serverID)
	}

	f.heldRole = newRole(f.serverID, actorBase)
	f.freeRole = newRole(f.serverID, PermSendMessages)
	if !actorIsOwner {
		exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, f.serverID, f.actorID, f.heldRole)
	}
	foreignServer := newServer(f.ownerID)
	f.foreign = newRole(foreignServer, PermSendMessages)

	for _, channelType := range []string{"text", "voice"} {
		id := uuid.NewString()
		exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, $3, $4)`, id, f.serverID, "c-"+id[:8], channelType)
		f.channels = append(f.channels, id)
	}
	return f
}

// snapshot is every override row on channelID, as ordered text.
func (f *candidateFixture) snapshot(t *testing.T, channelID string) string {
	t.Helper()
	rows, err := f.db.Query(`SELECT target_type, target_id, allow, deny FROM channel_permission_overrides
		WHERE channel_id = $1 ORDER BY target_type, target_id`, channelID)
	require.NoError(t, err)
	defer rows.Close() //nolint:errcheck
	var b strings.Builder
	for rows.Next() {
		var tt, id string
		var allow, deny int64
		require.NoError(t, rows.Scan(&tt, &id, &allow, &deny))
		fmt.Fprintf(&b, "%s/%s/%d/%d;", tt, id, allow, deny)
	}
	require.NoError(t, rows.Err())
	return b.String()
}

// resolveTx is ResolveChannelPermissionsTx on a fresh transaction.
func (f *candidateFixture) resolveTx(t *testing.T, channelID string) Permission {
	t.Helper()
	tx, err := f.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	got, err := f.resolver.ResolveChannelPermissionsTx(context.Background(), tx, f.serverID, f.actorID, channelID)
	require.NoError(t, err)
	return got
}

func (f *candidateFixture) simulate(t *testing.T, q rowsQuerier, channelID string, c *candidateOverride) (before, after, masked Permission) {
	t.Helper()
	before, after, masked, err := f.resolver.ChannelPermissionsWithCandidate(
		context.Background(), q, f.serverID, f.actorID, channelID, c)
	require.NoError(t, err)
	return before, after, masked
}

// realWrite performs the write the candidate describes, as the upsert and the
// delete do.
func (f *candidateFixture) realWrite(t *testing.T, channelID string, c candidateOverride) {
	t.Helper()
	if c.next == nil {
		_, err := f.db.Exec(`DELETE FROM channel_permission_overrides
			WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`, channelID, c.targetType, c.targetID)
		require.NoError(t, err)
		return
	}
	_, err := f.db.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (channel_id, target_type, target_id) DO UPDATE SET allow = EXCLUDED.allow, deny = EXCLUDED.deny`,
		uuid.NewString(), channelID, c.targetType, c.targetID, int64(c.next.allow), int64(c.next.deny))
	require.NoError(t, err)
}

// randomCatalogBits draws a sparse subset of the catalog, bit 30 included.
func randomCatalogBits(rng *rand.Rand) Permission {
	var p Permission
	for i := 0; i < 31; i++ {
		bit := Permission(1) << i
		if ChannelOverridablePermissions&bit != 0 && rng.IntN(4) == 0 {
			p |= bit
		}
	}
	return p
}

type candidateTarget struct {
	name, targetType, id string
	applies              bool
}

// Property: for random catalog-only stored rows and a random candidate (upsert
// or delete), the simulation equals the real post-write resolve, on both the
// transaction resolver and the uncached resolver, and it writes nothing.
// Kills: withCandidateOverride ignoring the candidate (after == before), or
// treating a role the actor does not hold, or another server's role, as
// applying; the owner/Administrator early return removed from
// ChannelPermissionsWithCandidate; the MFA mask not applied at the exit.
func TestChannelPermissionsWithCandidate_MatchesPostWriteResolve(t *testing.T) {
	scenarios := []struct {
		name         string
		base         func(rng *rand.Rand) Permission
		owner        bool
		enforcing    bool
		wantBypass   bool
		wantMaskDiff bool
		enrolled     bool // the actor has an inline MFA factor, so the mask is a no-op
	}{
		{name: "member", base: func(rng *rand.Rand) Permission { return randomCatalogBits(rng) | PermSendMessages }},
		{name: "member on an enforcing server, unenrolled", enforcing: true, wantMaskDiff: true,
			base: func(rng *rand.Rand) Permission { return randomCatalogBits(rng) | PermSendMessages }},
		{name: "member on an enforcing server, MFA-enrolled", enforcing: true, enrolled: true,
			base: func(rng *rand.Rand) Permission { return randomCatalogBits(rng) | PermSendMessages }},
		{name: "administrator", wantBypass: true, base: func(*rand.Rand) Permission { return PermAdministrator | PermSendMessages }},
		{name: "owner", owner: true, wantBypass: true, base: func(*rand.Rand) Permission { return PermSendMessages }},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			//nolint:gosec // G404: a fixed seed makes the property test reproducible; this is not security randomness.
			rng := rand.New(rand.NewPCG(candidatePropertySeed, candidatePropertySeed))
			f := newCandidateFixture(t, sc.base(rng), sc.owner, sc.enforcing)
			ctx := context.Background()
			if sc.enrolled {
				_, err := f.db.Exec(`INSERT INTO user_mfa_webauthn (user_id, credential_id, public_key) VALUES ($1, $2, $3)`,
					f.actorID, []byte("cred-"+uuid.NewString()), []byte("test-public-key"))
				require.NoError(t, err)
			}
			targets := []candidateTarget{
				{"actor user", "user", f.actorID, true},
				{"held role", "role", f.heldRole, true},
				{"free role", "role", f.freeRole, false},
				{"foreign-server role", "role", f.foreign, false},
				{"other user", "user", f.otherUser, false},
			}

			var changed, unchanged, noEffectChecked, gained30, maskDiffers int
			// cells[upsert][applies]: every (write kind x applying) cell is drawn.
			var cells [2][2]int
			b2i := func(b bool) int {
				if b {
					return 1
				}
				return 0
			}
			for i := 0; i < 80; i++ {
				channelID := f.channels[rng.IntN(len(f.channels))]
				_, err := f.db.Exec(`DELETE FROM channel_permission_overrides WHERE channel_id = $1`, channelID)
				require.NoError(t, err)
				for _, tg := range targets {
					if rng.IntN(2) == 0 {
						f.realWrite(t, channelID, candidateOverride{targetType: tg.targetType, targetID: tg.id,
							next: &overrideBits{allow: randomCatalogBits(rng), deny: randomCatalogBits(rng)}})
					}
				}
				tg := targets[rng.IntN(len(targets))]
				cand := candidateOverride{targetType: tg.targetType, targetID: tg.id}
				if rng.IntN(3) != 0 { // two thirds upserts, one third deletes
					cand.next = &overrideBits{allow: randomCatalogBits(rng), deny: randomCatalogBits(rng)}
				}
				label := fmt.Sprintf("iteration %d, %s, upsert=%t", i, tg.name, cand.next != nil)
				preSnapshot := f.snapshot(t, channelID)
				// A delete counts only when the target's row existed before the write.
				if cand.next != nil || strings.Contains(preSnapshot, tg.targetType+"/"+tg.id+"/") {
					cells[b2i(cand.next != nil)][b2i(tg.applies)]++
				}
				preTx := f.resolveTx(t, channelID)
				preUncached, err := f.resolver.ResolveEffectivePermissionsUncached(ctx, f.serverID, f.actorID, channelID)
				require.NoError(t, err)

				// Simulate on the pool and on a transaction: same answer.
				beforeRaw, afterRaw, afterMasked := f.simulate(t, f.db, channelID, &cand)
				tx, err := f.db.BeginTx(ctx, nil)
				require.NoError(t, err)
				txBefore, txAfter, txMasked := f.simulate(t, tx, channelID, &cand)
				require.NoError(t, tx.Rollback())
				assert.Equal(t, []Permission{beforeRaw, afterRaw, afterMasked}, []Permission{txBefore, txAfter, txMasked}, label)

				assert.Equal(t, preSnapshot, f.snapshot(t, channelID), "%s: the simulation wrote nothing", label)
				// beforeRaw is the pre-write resolve (unmasked here; the MFA
				// mask is applied to the pre-write value below).
				assert.Equal(t, preTx, maskOf(t, f, beforeRaw), "%s: beforeRaw matches the pre-write tx resolve", label)
				assert.Equal(t, preUncached, maskOf(t, f, beforeRaw), "%s: beforeRaw matches the pre-write uncached resolve", label)

				f.realWrite(t, channelID, cand)
				postTx := f.resolveTx(t, channelID)
				postUncached, err := f.resolver.ResolveEffectivePermissionsUncached(ctx, f.serverID, f.actorID, channelID)
				require.NoError(t, err)
				assert.Equal(t, postTx, afterMasked, "%s: afterMasked equals the post-write tx resolve", label)
				assert.Equal(t, postUncached, afterMasked, "%s: afterMasked equals the post-write uncached resolve", label)
				assert.Equal(t, postTx, maskOf(t, f, afterRaw), "%s: afterRaw masked equals the post-write tx resolve", label)

				if sc.wantBypass {
					assert.Equal(t, beforeRaw, afterRaw, "%s: owner and Administrator ignore overrides", label)
				}
				if !tg.applies && !sc.wantBypass {
					noEffectChecked++
					assert.Equal(t, beforeRaw, afterRaw, "%s: a target that does not apply to the actor has no effect", label)
				}
				if afterRaw != beforeRaw {
					changed++
					if afterRaw.Has(PermManageChannelPermissions) && !beforeRaw.Has(PermManageChannelPermissions) {
						gained30++
					}
				} else {
					unchanged++
				}
				if afterMasked != afterRaw {
					maskDiffers++
				}
			}

			// Non-vacuity: the draw exercised the paths the property is about.
			if sc.wantBypass {
				assert.Zero(t, changed, "bypass actors never change")
				return
			}
			assert.Positive(t, cells[1][1], "upsert on an applying target was drawn")
			assert.Positive(t, cells[1][0], "upsert on a non-applying target was drawn")
			assert.Positive(t, cells[0][1], "delete on an applying target was drawn")
			assert.Positive(t, cells[0][0], "delete on a non-applying target was drawn")
			assert.Positive(t, changed, "some candidates changed the actor's permissions")
			assert.Positive(t, unchanged, "some candidates did not")
			assert.Positive(t, noEffectChecked, "non-applying targets were exercised")
			assert.Positive(t, gained30, "bit 30 was gained through a candidate")
			if sc.wantMaskDiff {
				assert.Positive(t, maskDiffers, "the MFA mask changed an after value")
			} else {
				assert.Zero(t, maskDiffers, "an unenforced server masks nothing")
			}
		})
	}
}

// maskOf applies the actor's MFA mask to a raw value, the way every resolver
// exit does.
func maskOf(t *testing.T, f *candidateFixture, raw Permission) Permission {
	t.Helper()
	var enforcing bool
	require.NoError(t, f.db.QueryRow(`SELECT enforce_mfa_dangerous_actions FROM servers WHERE id = $1`, f.serverID).Scan(&enforcing))
	mask, err := MaskFor(context.Background(), f.db, f.actorID, enforcing)
	require.NoError(t, err)
	return mask.Apply(raw)
}

// nthFaultQuerier fails the nth statement containing fragment, by running it
// on a cancelled context, and passes every other statement to q.
type nthFaultQuerier struct {
	q        rowsQuerier
	fragment string
	n, seen  int
}

func (f *nthFaultQuerier) ctxFor(ctx context.Context, query string) context.Context {
	if !strings.Contains(query, f.fragment) {
		return ctx
	}
	f.seen++
	if f.seen != f.n {
		return ctx
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	return cancelled
}

func (f *nthFaultQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return f.q.QueryRowContext(f.ctxFor(ctx, query), query, args...)
}

func (f *nthFaultQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return f.q.QueryContext(f.ctxFor(ctx, query), query, args...)
}

// delegatedEntryDenial passes both of its EnrollmentDenial reads through
// delegatedRS5 (#477 Phase 8 row 10, round 3 T3): a failed server-scope read
// and a failed channel-scope read each become a fall-through failure with its
// own class, never the *stepup.Error 500 that the pool would write. The actor
// is unenrolled on an enforcing server and holds bit 30 on the channel through
// a role override, so the server-scope check passes, the probe lifts, and the
// channel-scope check is reached (the control's RS5 refusal proves it). The
// enrollment read is the one statement both checks issue and the probe does
// not. Kills: either delegatedRS5 call removed.
func TestDelegatedEntryDenial_ReadFailureAtEitherRS5SiteIsAFallThroughClass(t *testing.T) {
	f := newCandidateFixture(t, BasePermissions, false, true)
	channelID := f.channels[0]
	_, err := f.db.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'role', $3, $4, 0)`, uuid.NewString(), channelID, f.heldRole, int64(PermManageChannelPermissions))
	require.NoError(t, err)
	h := &Handler{db: f.db, resolver: f.resolver, log: logger.New("test")}
	ctx := context.Background()
	const enrollmentRead = "FROM user_mfa_webauthn WHERE user_id = $1"

	var stepErr *stepup.Error
	require.ErrorAs(t, h.delegatedEntryDenial(ctx, f.db, f.serverID, channelID, f.actorID), &stepErr)
	require.Equal(t, http.StatusForbidden, stepErr.Status, "control: the channel-scope RS5 refusal is reached")

	for n, class := range map[int]string{1: "delegated_rs5_server_read", 2: "delegated_rs5_channel_read"} {
		q := &nthFaultQuerier{q: f.db, fragment: enrollmentRead, n: n}
		err := h.delegatedEntryDenial(ctx, q, f.serverID, channelID, f.actorID)
		require.GreaterOrEqual(t, q.seen, n, "%s: the fault fired", class)
		var failure delegationCheckFailure
		require.ErrorAs(t, err, &failure, class)
		assert.Equal(t, class, failure.class)
	}
}
