package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/enroll"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/startup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityrelay"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
)

// deferredAuthorityEnroller lets NewRouter build the key enrollment routes
// before startup.Start runs the account-authority client. Start's enrollment
// factory binds the real enroller exactly once, before the HTTP listener
// starts. Until then, and for good with the client unset, both routes answer
// 404 authority_not_configured, as an unwired users handler does.
type deferredAuthorityEnroller struct {
	mu sync.RWMutex
	e  users.AuthorityEnroller
}

// Bind sets the enroller. Start's enrollment factory calls it once, with the
// enroller it built.
func (d *deferredAuthorityEnroller) Bind(e users.AuthorityEnroller) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.e = e
}

// Enroll is the bound enroller's Enroll, or 404 while unbound.
func (d *deferredAuthorityEnroller) Enroll(ctx context.Context, userID, tokenEpoch string, body []byte) (int, map[string]string) {
	e := d.bound()
	if e == nil {
		return authorityNotConfigured()
	}
	return e.Enroll(ctx, userID, tokenEpoch, body)
}

// Challenge is the bound enroller's Challenge, or 404 while unbound.
func (d *deferredAuthorityEnroller) Challenge(ctx context.Context, userID, tokenEpoch string) (int, map[string]string) {
	e := d.bound()
	if e == nil {
		return authorityNotConfigured()
	}
	return e.Challenge(ctx, userID, tokenEpoch)
}

func (d *deferredAuthorityEnroller) bound() users.AuthorityEnroller {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.e
}

func authorityNotConfigured() (int, map[string]string) {
	return http.StatusNotFound, map[string]string{"error": "Account authority is not configured", "code": "authority_not_configured"}
}

// deferredAuthorityRelay is the cancel relay's route, as
// deferredAuthorityEnroller is the enrollment's: 404 until the factory stores
// the relay.
type deferredAuthorityRelay struct {
	bound atomic.Pointer[authorityrelay.Relay]
}

func (d *deferredAuthorityRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if r := d.bound.Load(); r != nil {
		r.ServeHTTP(w, req)
		return
	}
	status, body := authorityNotConfigured()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// bindAuthorityRoutes is startup.Start's enrollment factory: it builds the
// enroller and the cancel relay over the started client, binds them for the
// routes, and returns the enroller so Start registers its receipt and runs its
// sweep. The relay gets no database. An error stops Start and binds neither.
func bindAuthorityRoutes(d *deferredAuthorityEnroller, relay *deferredAuthorityRelay, db *sql.DB,
	rdb redis.Cmdable) func(*startup.Running) (startup.Enrollment, error) {
	return func(r *startup.Running) (startup.Enrollment, error) {
		e, err := enroll.New(r, db)
		if err != nil {
			return nil, fmt.Errorf("build key enroller: %w", err)
		}
		cancels, err := authorityrelay.New(authorityrelay.Config{
			Live: r.Live(), Heads: r, Post: r.PostCancel, Record: r.RecordCancel, Redis: rdb, Failed: r.Failed,
		})
		if err != nil {
			return nil, fmt.Errorf("build cancel relay: %w", err)
		}
		r.Go(cancels.Run)
		d.Bind(e)
		relay.bound.Store(cancels)
		return e, nil
	}
}
