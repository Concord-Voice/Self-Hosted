package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// rev1 is b, a canonical contract v1 rev 2 object, without the position rev 2
// added at index at (8 in the anchors, 20 in a delegation): the bytes 0.4.x
// wrote for the same content.
func rev1(t testing.TB, b []byte, at int) []byte {
	t.Helper()
	var pos []json.RawMessage
	if err := json.Unmarshal(b, &pos); err != nil || len(pos) <= at {
		t.Fatalf("rev1: %d positions, %v", len(pos), err)
	}
	pos = slices.Delete(pos, at, at+1)
	parts := make([][]byte, len(pos))
	for i, p := range pos {
		parts[i] = p
	}
	return append(append([]byte{'['}, bytes.Join(parts, []byte{','})...), ']')
}

// OpenOwner refuses anchors that do not decode as rev 2 with Open's text.
func TestOpenOwnerRefusesAnchorsThatAreNotRev2(t *testing.T) {
	r := authoritytest.NewRealm(t)
	o, err := OpenOwner(OwnerConfig{DB: new(sql.DB), Anchors: rev1(t, r.AnchorBytes, 8)})
	if o != nil || !errors.Is(err, ErrLegacyLayout) || !errors.Is(err, ErrTrustUnusable) || err.Error() != wantLegacyAnchors {
		t.Fatalf("OpenOwner = %v, %v; want %q", o, err, wantLegacyAnchors)
	}
	if _, err := OpenOwner(OwnerConfig{DB: new(sql.DB), Anchors: r.AnchorBytes}); err != nil {
		t.Fatalf("rev-2 anchors: %v", err)
	}
}

// The installed-row variant names the row and the decoder's reason, then the
// same remedy, and is ErrLegacyLayout and ErrTrustUnusable.
func TestInstalledLayoutErrorNamesTheRowAndTheRemedy(t *testing.T) {
	r := authoritytest.NewRealm(t)
	_, derr := ac.DecodeDelegation(rev1(t, r.Current.Msg, 20))
	if derr == nil {
		t.Fatal("a revision-1 delegation decoded as rev 2")
	}
	err := installedLayoutError(derr)
	want := "authority store: an installed delegation does not decode as contract v1 rev 2: " + derr.Error() + ". " +
		"An authority set up on 0.4.x must be converted: run concord-selfhost authority upgrade-contract, " +
		"then concord-selfhost authority renew (docs/self-hosting/authority-contract-upgrade.md)"
	if err.Error() != want || !errors.Is(err, ErrLegacyLayout) || !errors.Is(err, ErrTrustUnusable) {
		t.Fatalf("%q, want %q, ErrLegacyLayout and ErrTrustUnusable", err, want)
	}
	if errors.Is(ErrTrustUnusable, ErrLegacyLayout) || errors.Is(errors.New(strings.Clone(want)), ErrLegacyLayout) {
		t.Fatal("ErrLegacyLayout matches an error that is not a layout error")
	}
}

// B3-D3: the owner verbs run in the owner CLI against a store that holds no
// serve state, so a nil pool is refused at construction rather than at the
// first verb.
func TestOpenOwnerRefusesNilDB(t *testing.T) {
	o, err := OpenOwner(OwnerConfig{})
	if err == nil {
		t.Fatal("OpenOwner accepted a config with no database")
	}
	if o != nil {
		t.Fatalf("OpenOwner returned a non-nil *Owner alongside the error: %+v", o)
	}
}

// B3-D3: Operator is the four HTTP routes serve registers (§3.4). The other
// seven verbs are owner-CLI verbs and are methods of *Owner alone, so a
// serve process cannot be handed one.
func TestOperatorInterfaceIsTheFourRoutes(t *testing.T) {
	typ := reflect.TypeOf((*Operator)(nil)).Elem()
	if typ.Kind() != reflect.Interface {
		t.Fatalf("Operator is a %s, want an interface", typ.Kind())
	}
	got := make([]string, 0, typ.NumMethod())
	for i := range typ.NumMethod() {
		got = append(got, typ.Method(i).Name)
	}
	slices.Sort(got)
	want := []string{"InsertLegacyPopulation", "ReconcileHold", "ReconcileImport", "ReconcileRequired"}
	if typ.NumMethod() != 4 || !slices.Equal(got, want) {
		t.Fatalf("Operator has %d methods %v, want exactly %v", typ.NumMethod(), got, want)
	}
}

// B3-D6 maps each sentinel to a distinct exit reason and message, so a
// sentinel that wrapped or aliased another would send two different refusals
// down one path.
func TestOwnerSentinelsAreDistinct(t *testing.T) {
	sentinels := []struct {
		name string
		err  error
	}{
		{"ErrSealed", ErrSealed},
		{"ErrReconciled", ErrReconciled},
		{"ErrBadAuthz", ErrBadAuthz},
		{"ErrNotLeader", ErrNotLeader},
		{"ErrNotReplicated", ErrNotReplicated},
		{"ErrRefused", ErrRefused},
	}
	for _, s := range sentinels {
		if s.err == nil {
			t.Fatalf("%s is nil", s.name)
		}
		if !errors.Is(s.err, s.err) {
			t.Errorf("%s is not itself under errors.Is", s.name)
		}
	}
	for i, a := range sentinels {
		for j, b := range sentinels {
			if i != j && errors.Is(a.err, b.err) {
				t.Errorf("errors.Is(%s, %s) is true: the sentinels are not distinct", a.name, b.name)
			}
		}
	}
}
