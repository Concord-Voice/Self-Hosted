// Package authorityinproc runs an account authority inside a test process:
// a realm from authoritytest, its database from authoritydb, and the store
// that signs answers, with the legacy population sealed so enroll_new is
// admitted. It is for tests only; no production package imports it.
package authorityinproc

import (
	"context"
	"database/sql"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/store"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/authoritydb"
)

// Authority is a running in-process authority.
type Authority struct {
	Realm *authoritytest.Realm
	Store *store.Store
	f     *authoritydb.Fixture
}

// confirmed is a replication probe that always confirms. The test cluster has
// no standby, so the seeded meta row does not require replication either.
type confirmed struct{}

func (confirmed) Replicated(context.Context, *sql.Conn, string) (bool, error) { return true, nil }

// Start sets the authority database up (AUTHORITY_TEST_DATABASE_URL), seeds
// its meta row, installs a new realm's delegation, opens the store and seals
// the empty legacy population, as the store's own tests do.
func Start(t testing.TB, opts ...authoritytest.RealmOption) *Authority {
	t.Helper()
	f := authoritydb.Setup(t)
	r := authoritytest.NewRealm(t, opts...)
	f.SeedMeta(t, r.ID)
	r.Install(t, f.App, r.Current)
	s, err := store.Open(store.Config{DB: f.App, Signer: r.RSK, Anchors: r.AnchorBytes, Probe: confirmed{},
		Hooks:      store.Hooks{Statfs: func() (uint64, error) { return 1 << 40, nil }},
		TxDeadline: 2 * time.Second, ReadDeadline: 2 * time.Second})
	if err != nil {
		t.Fatalf("authorityinproc: open the store: %v", err)
	}
	o, err := store.OpenOwner(store.OwnerConfig{DB: f.Owner, Anchors: r.AnchorBytes})
	if err != nil {
		t.Fatalf("authorityinproc: open the owner store: %v", err)
	}
	digest, err := ac.PopulationDigest(nil)
	if err != nil {
		t.Fatalf("authorityinproc: population digest: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := o.SealLegacy(ctx, digest); err != nil {
		t.Fatalf("authorityinproc: seal the legacy population: %v", err)
	}
	return &Authority{Realm: r, Store: s, f: f}
}

// Renew signs the realm's next delegation (serial+1, min_valid = serial) and
// installs it, so the authority signs under it from then on.
func (a *Authority) Renew(t testing.TB, opts ...authoritytest.RealmOption) authoritytest.SignedDelegation {
	t.Helper()
	next := a.Realm.NextDelegation(t, opts...)
	a.Realm.Install(t, a.f.App, next)
	return next
}

// Submit is the authority's POST /v1/transactions over body.
func (a *Authority) Submit(t testing.TB, body []byte) (status int, resp []byte) {
	t.Helper()
	out := a.Store.Submit(context.Background(), body)
	return out.HTTP, out.Body
}

// Status is account's signed status as the authority's head read serves it.
func (a *Authority) Status(t testing.TB, account string) []byte {
	t.Helper()
	out := a.Store.Head(context.Background(), account)
	h, err := ac.DecodeHead(out.Body)
	if out.HTTP != http.StatusOK || err != nil {
		t.Fatalf("authorityinproc: the head read answered %d %s: %v", out.HTTP, out.Code, err)
	}
	return h.Status
}

// Routes is POST /v1/transactions over Submit and the store's head read, for
// authoritytest.NewSignerServer.
func (a *Authority) Routes() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"POST /v1/transactions": func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				http.Error(w, "read", http.StatusBadRequest)
				return
			}
			out := a.Store.Submit(r.Context(), body)
			w.WriteHeader(out.HTTP)
			_, _ = w.Write(out.Body)
		},
		"GET /v1/accounts/{id}/head": func(w http.ResponseWriter, r *http.Request) {
			out := a.Store.Head(r.Context(), r.PathValue("id"))
			w.WriteHeader(out.HTTP)
			_, _ = w.Write(out.Body)
		},
	}
}
