package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/store"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/authoritydb"
)

// revision1Delegation is d's msg as 0.4.x encoded it: contract v1 revision 1,
// without required_caps, the last of rev 2's 21 positions.
func revision1Delegation(t *testing.T, d authoritytest.SignedDelegation) []byte {
	t.Helper()
	var pos []json.RawMessage
	if err := json.Unmarshal(d.Msg, &pos); err != nil || len(pos) != 21 {
		t.Fatalf("delegation: %d positions, %v", len(pos), err)
	}
	parts := make([][]byte, 20)
	for i := range parts {
		parts[i] = pos[i]
	}
	return append(append([]byte{'['}, bytes.Join(parts, []byte{','})...), ']')
}

// The upgrade path end to end on one database: a realm 0.4.x installed in
// revision 1 refuses serve with the upgrade's remedy; legacy-trust-reset
// removes the revision-1 row; serve, given the converted anchors and trust,
// then installs the rev-2 delegation and serves it.
func TestARevision1RealmServesAfterTheLegacyTrustReset(t *testing.T) {
	f := authoritydb.Setup(t)
	rl := authoritytest.NewRealm(t)
	f.SeedMeta(t, rl.ID)
	old := revision1Delegation(t, rl.Current)
	if _, err := f.App.Exec(`INSERT INTO authority.delegations (product_root_gen, serial, bytes, sig_a, sig_b, digest)
		VALUES (0, 1, $1, $2, $3, $4)`, old, authoritytest.SignRaw(t, rl.PrimaryA, old),
		authoritytest.SignRaw(t, rl.PrimaryB, old), ac.Digest(old)); err != nil {
		t.Fatal(err)
	}

	err := startRun(t, baseDeps(f, rl, trustOf(t, rl.Current))).result(t)
	var ee *ExitError
	if !errors.Is(err, store.ErrLegacyLayout) || !errors.As(err, &ee) || ee.Step != StepTrust || ee.Reason != ReasonTrust {
		t.Fatalf("serve over a revision-1 row = %v, want step trust, reason trust, ErrLegacyLayout", err)
	}

	o, err := store.OpenOwner(store.OwnerConfig{DB: f.Owner, Anchors: rl.AnchorBytes})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if n, err := o.LegacyTrustReset(ctx, rl.ID, [][]byte{ac.Digest(old)}); err != nil || n != 1 {
		t.Fatalf("LegacyTrustReset = %d, %v; want 1 row", n, err)
	}

	r := startRun(t, baseDeps(f, rl, trustOf(t, rl.Current)))
	r.ready(t)
	if m := getSigner(t, cpClient(t, rl.CPTLS, rl.TLSKey), r.addr); m.DelegationSerial != 1 || m.RealmID != rl.ID {
		t.Fatalf("/v1/signer after the upgrade: %+v", m)
	}
	if got := serials(t, f.App); !slices.Equal(got, []int64{1}) {
		t.Fatalf("installed serials %v, want [1]", got)
	}
	var installed []byte
	if err := f.App.QueryRow(`SELECT bytes FROM authority.delegations WHERE product_root_gen = 0 AND serial = 1`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(installed, rl.Current.Msg) {
		t.Fatal("serve installed other bytes than the converted rev-2 delegation")
	}
}
