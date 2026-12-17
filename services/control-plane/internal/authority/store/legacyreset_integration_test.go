package store

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/authoritydb"
)

// installRev1 installs d as 0.4.x did: its revision-1 bytes, signed by the
// realm's primaries. It returns the row's msg digest, the form --drop takes.
func installRev1(t *testing.T, f *authoritydb.Fixture, r *authoritytest.Realm, d authoritytest.SignedDelegation) []byte {
	t.Helper()
	msg := rev1(t, d.Msg, 20)
	mustExec(t, f.App, `INSERT INTO authority.delegations (product_root_gen, serial, bytes, sig_a, sig_b, digest)
		VALUES ($1, $2, $3, $4, $5, $6)`, d.D.ProductRootGen, d.D.Serial, msg,
		authoritytest.SignRaw(t, r.PrimaryA, msg), authoritytest.SignRaw(t, r.PrimaryB, msg), ac.Digest(msg))
	return ac.Digest(msg)
}

// resetEnv is a 0.4.x realm in the database: meta, and delegations 1 and 2
// installed in revision 1, with r's anchors in rev 2 as the converter writes
// them. It returns the two rows' digests.
func resetEnv(t *testing.T) (*authoritydb.Fixture, *authoritytest.Realm, *Owner, [][]byte) {
	t.Helper()
	f := authoritydb.Setup(t)
	r := authoritytest.NewRealm(t)
	o := newTestOwner(t, f, r, OwnerConfig{})
	d1 := installRev1(t, f, r, r.Current)
	d2 := installRev1(t, f, r, r.NextDelegation(t))
	return f, r, o, [][]byte{d1, d2}
}

// LoadTrust refuses an installed revision-1 row with the installed-row
// variant of ErrLegacyLayout, which names the upgrade.
func TestLoadTrustRefusesARevision1RowAsALegacyLayout(t *testing.T) {
	f := authoritydb.Setup(t)
	r := authoritytest.NewRealm(t)
	s := bareStore(t, f, r, r.ID)
	installRev1(t, f, r, r.Current)
	_, err := s.LoadTrust(liveCtx(t), trustFile(t, r.Current), true)
	const prefix = "authority store: an installed delegation does not decode as contract v1 rev 2: "
	if !errors.Is(err, ErrLegacyLayout) || !errors.Is(err, ErrTrustUnusable) ||
		!strings.HasPrefix(err.Error(), prefix) || !strings.HasSuffix(err.Error(), ". "+legacyRemedy) {
		t.Fatalf("LoadTrust = %v, want the installed-row ErrLegacyLayout", err)
	}
}

// The reset deletes exactly the listed revision-1 rows, leaves a rev-2 row,
// re-enables the guard in the same transaction, and a re-run is a no-op.
func TestLegacyTrustResetDeletesOnlyTheListedRows(t *testing.T) {
	f, r, o, drop := resetEnv(t)
	r.Install(t, f.App, r.NextDelegation(t)) // serial 3, rev 2: not listed, stays
	n, err := o.LegacyTrustReset(liveCtx(t), r.ID, drop)
	if err != nil || n != 2 {
		t.Fatalf("LegacyTrustReset = %d, %v; want 2 rows", n, err)
	}
	if got := installedSerials(t, f); !slices.Equal(got, []int64{3}) {
		t.Fatalf("installed serials %v, want [3]", got)
	}
	var enabled string
	if err := f.Super.QueryRow(`SELECT tgenabled FROM pg_trigger WHERE tgname = 'delegations_guard'`).Scan(&enabled); err != nil || enabled != "O" {
		t.Fatalf("delegations_guard tgenabled = %q, %v; want O", enabled, err)
	}
	_, err = f.Owner.Exec(`DELETE FROM authority.delegations`)
	if err == nil || !strings.Contains(err.Error(), "never deleted") {
		t.Fatalf("DELETE after the reset: %v, want the guard's refusal", err)
	}
	n, err = o.LegacyTrustReset(liveCtx(t), r.ID, drop)
	if err != nil || n != 0 {
		t.Fatalf("re-run = %d, %v; want a no-op", n, err)
	}
	if got := installedSerials(t, f); !slices.Equal(got, []int64{3}) {
		t.Fatalf("installed serials after the re-run %v, want [3]", got)
	}
}

// A re-run after the rows are gone is a no-op even once serve has written:
// with nothing to delete the reset does not read the tables, so the upgrade
// that re-runs it can still finish.
func TestLegacyTrustResetReRunAfterServeIsANoOp(t *testing.T) {
	f, r, o, drop := resetEnv(t)
	if n, err := o.LegacyTrustReset(liveCtx(t), r.ID, drop); err != nil || n != 2 {
		t.Fatalf("LegacyTrustReset = %d, %v; want 2 rows", n, err)
	}
	r.Install(t, f.App, r.NextDelegation(t)) // serial 3, rev 2, as serve installs it
	insertAbsentHead(t, f.Owner, uuid.NewString())
	n, err := o.LegacyTrustReset(liveCtx(t), r.ID, drop)
	if err != nil || n != 0 {
		t.Fatalf("re-run after serve = %d, %v; want 0, nil", n, err)
	}
	if got := installedSerials(t, f); !slices.Equal(got, []int64{3}) {
		t.Fatalf("installed serials %v, want [3]", got)
	}
	var heads int
	if err := f.Owner.QueryRow(`SELECT count(*) FROM authority.account_heads`).Scan(&heads); err != nil || heads != 1 {
		t.Fatalf("account_heads = %d, %v; want the row kept", heads, err)
	}
}

// The reset locks the tables before it tests them: an insert that has not
// committed holds ROW EXCLUSIVE, so the reset waits on it (here until its
// deadline) instead of reading the table as empty and deleting.
func TestLegacyTrustResetWaitsForAnUncommittedInsert(t *testing.T) {
	f, r, o, drop := resetEnv(t)
	blocker, err := f.Owner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback() }()
	if _, err := blocker.Exec(`INSERT INTO authority.account_heads (account_id, state, seq, recovery_gen, susp_operator,
		susp_user, root_revoked, legacy_pin_revoked) VALUES ($1, 'absent', 0, 0, false, false, false, false)`, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	n, err := o.LegacyTrustReset(ctx, r.ID, drop)
	if err == nil || n != 0 {
		t.Fatalf("LegacyTrustReset beside an uncommitted insert = %d, %v; want it to wait and fail", n, err)
	}
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := installedSerials(t, f); !slices.Equal(got, []int64{1, 2}) {
		t.Fatalf("installed serials %v, want [1 2]", got)
	}
}

// Each refusal is ErrRefused with its own reason, and deletes nothing.
func TestLegacyTrustResetRefusals(t *testing.T) {
	digest := bytes.Repeat([]byte{7}, 48)
	sig := bytes.Repeat([]byte{1}, 96)
	for _, c := range []struct {
		name    string
		arrange func(t *testing.T, f *authoritydb.Fixture, r *authoritytest.Realm, drop [][]byte) (string, [][]byte)
		want    string
		serials []int64
	}{
		{"another realm", func(_ *testing.T, _ *authoritydb.Fixture, _ *authoritytest.Realm, drop [][]byte) (string, [][]byte) {
			return uuid.NewString(), drop
		}, "--realm is not this database's realm", []int64{1, 2}},
		{"legacy_population", func(t *testing.T, f *authoritydb.Fixture, r *authoritytest.Realm, drop [][]byte) (string, [][]byte) {
			mustExec(t, f.Owner, `INSERT INTO authority.legacy_population (account_id, legacy_ek_digest) VALUES ($1, $2)`, uuid.NewString(), digest)
			return r.ID, drop
		}, "the realm has served: legacy_population not empty", []int64{1, 2}},
		// account_heads has no foreign key to delegations, so only the
		// emptiness check stops this delete.
		{"account_heads", func(t *testing.T, f *authoritydb.Fixture, r *authoritytest.Realm, drop [][]byte) (string, [][]byte) {
			insertAbsentHead(t, f.Owner, uuid.NewString())
			return r.ID, drop
		}, "the realm has served: account_heads not empty", []int64{1, 2}},
		{"revoked_keys", func(t *testing.T, f *authoritydb.Fixture, r *authoritytest.Realm, drop [][]byte) (string, [][]byte) {
			mustExec(t, f.Owner, `INSERT INTO authority.revoked_keys (key_digest, kind) VALUES ($1, 'cak')`, digest)
			return r.ID, drop
		}, "the realm has served: revoked_keys not empty", []int64{1, 2}},
		{"successions", func(t *testing.T, f *authoritydb.Fixture, r *authoritytest.Realm, drop [][]byte) (string, [][]byte) {
			mustExec(t, f.Owner, `INSERT INTO authority.successions (prev_root_gen, bytes, sig_a, sig_b) VALUES (0, $1, $2, $2)`, []byte("x"), sig)
			return r.ID, drop
		}, "the realm has served: successions not empty", []int64{1, 2}},
		{"key_bindings", func(t *testing.T, f *authoritydb.Fixture, r *authoritytest.Realm, drop [][]byte) (string, [][]byte) {
			mustExec(t, f.Owner, `INSERT INTO authority.key_bindings (key_digest, account_id, role, first_seq) VALUES ($1, $2, 'root', 0)`, digest, uuid.NewString())
			return r.ID, drop
		}, "the realm has served: key_bindings not empty", []int64{1, 2}},
		{"request_ledger", func(t *testing.T, f *authoritydb.Fixture, r *authoritytest.Realm, drop [][]byte) (string, [][]byte) {
			mustExec(t, f.Owner, `INSERT INTO authority.request_ledger (account_id, request_id, intent_digest, code, cp_evidence)
				VALUES ($1, $2, $3, 'held', $4)`, uuid.NewString(), uuid.NewString(), digest, []byte("e"))
			return r.ID, drop
		}, "the realm has served: request_ledger not empty", []int64{1, 2}},
		{"an unlisted revision-1 row", func(_ *testing.T, _ *authoritydb.Fixture, r *authoritytest.Realm, drop [][]byte) (string, [][]byte) {
			return r.ID, drop[:1]
		}, "delegation 0:2 does not decode as contract v1 rev 2 and --drop does not list it", []int64{1, 2}},
		{"a listed row that decodes", func(t *testing.T, f *authoritydb.Fixture, r *authoritytest.Realm, drop [][]byte) (string, [][]byte) {
			d3 := r.NextDelegation(t)
			r.Install(t, f.App, d3)
			return r.ID, append(drop, ac.Digest(d3.Msg))
		}, "--drop lists delegation 0:3, which decodes as contract v1 rev 2", []int64{1, 2, 3}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, r, o, drop := resetEnv(t)
			realm, list := c.arrange(t, f, r, drop)
			n, err := o.LegacyTrustReset(liveCtx(t), realm, list)
			if n != 0 || !errors.Is(err, ErrRefused) || !strings.HasSuffix(err.Error(), "legacy-trust-reset: "+c.want) {
				t.Fatalf("LegacyTrustReset = %d, %v; want refused: %s", n, err, c.want)
			}
			if got := installedSerials(t, f); !slices.Equal(got, c.serials) {
				t.Fatalf("installed serials %v, want %v", got, c.serials)
			}
		})
	}
}
