package store

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/signer"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

func TestDoRConstantsAreVerbatim(t *testing.T) {
	if GPrimeMs != 86_400_000 || DrainGraceMs != 660_000 || RestoreMarginMs != 60_000 || ExtensionCapMs != 259_200_000 ||
		NCancelMs != 2_592_000_000 || VMs != 259_200_000 || VMs > 259_200_000 || CommitRate != 5 || CommitBurst != 50 ||
		DiskHardFloorBytes != 512<<20 || MutatingSlots != 4 || CancelReserveSlots != 2 || ReadSlots != 8 {
		t.Fatal("an authority-only constant drifted from DoR §2.3 / §3.3")
	}
	if RequestDeadlineTx.Milliseconds() != 8000 || RequestDeadlineRead.Milliseconds() != 4000 ||
		ReleasePollInterval.Milliseconds() != 10 || RolePollInterval.Milliseconds() != 5000 || TickInterval.Seconds() != 30 {
		t.Fatal("a timing constant drifted from DoR §2.3")
	}
}

func TestSelectHeadForUpdateIsSelectHeadLocked(t *testing.T) {
	if selectHeadForUpdate != selectHead+" FOR UPDATE" {
		t.Fatal("selectHeadForUpdate has drifted from selectHead, so lockHead and the reads would scan different columns")
	}
}

func TestErrorOutcomeCarriesTheEnvelope(t *testing.T) {
	o := errorOutcome(503, ac.ErrorReplication)
	e, err := ac.DecodeErrorEnvelope(o.Body)
	if err != nil || e.Code != "replication" || o.HTTP != 503 || o.Kind != KindError {
		t.Fatalf("errorOutcome = %+v, %v", o, err)
	}
}

// wantLegacyAnchors is the startup error for anchors that do not decode as
// contract v1 rev 2, exactly as the operator reads it.
const wantLegacyAnchors = "authority store: the anchors do not decode as contract v1 rev 2. An authority set up on 0.4.x " +
	"must be converted: run concord-selfhost authority upgrade-contract, then concord-selfhost authority renew " +
	"(docs/self-hosting/authority-contract-upgrade.md)"

// Open refuses 0.4.x anchors, and any other bytes that do not decode, with
// ErrLegacyLayout: the upgrade's remedy, and ErrTrustUnusable for serve's
// reason. Rev-2 anchors open, so the refusal is the layout's alone.
func TestOpenRefusesAnchorsThatAreNotRev2(t *testing.T) {
	r := authoritytest.NewRealm(t)
	cfg := Config{DB: new(sql.DB), Signer: r.RSK, Anchors: r.AnchorBytes, Hooks: Hooks{Statfs: func() (uint64, error) { return 1, nil }}}
	if _, err := Open(cfg); err != nil {
		t.Fatalf("rev-2 anchors: %v", err)
	}
	for name, b := range map[string][]byte{"revision 1": rev1(t, r.AnchorBytes, 8), "not anchors": []byte(`[]`)} {
		cfg.Anchors = b
		s, err := Open(cfg)
		if s != nil || !errors.Is(err, ErrLegacyLayout) || !errors.Is(err, ErrTrustUnusable) {
			t.Fatalf("%s: Open = %v, %v; want ErrLegacyLayout and ErrTrustUnusable", name, s, err)
		}
		if err.Error() != wantLegacyAnchors {
			t.Fatalf("%s: %q, want %q", name, err, wantLegacyAnchors)
		}
	}
}

func TestOpenRefusesAMissingStatfsSignerOrDB(t *testing.T) {
	s, _ := signer.GenerateP384()
	if _, err := Open(Config{Signer: s}); err == nil {
		t.Fatal("Open accepted a nil DB")
	}
}
