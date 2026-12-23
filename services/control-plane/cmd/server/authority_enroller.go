package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/enroll"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/startup"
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

// Bind sets the enroller. It refuses nil and a second bind.
func (d *deferredAuthorityEnroller) Bind(e users.AuthorityEnroller) error {
	if d == nil || e == nil {
		return errors.New("deferred authority enroller binding is incomplete")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.e != nil {
		return errors.New("deferred authority enroller is already bound")
	}
	d.e = e
	return nil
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

// bindAuthorityEnroller is startup.Start's enrollment factory: it builds the
// enroller over the started client and db, binds it to d for the routes, and
// returns it so Start registers its receipt and runs its sweep. An error stops
// Start and leaves d unbound.
func bindAuthorityEnroller(d *deferredAuthorityEnroller, db *sql.DB) func(*startup.Running) (startup.Enrollment, error) {
	return func(r *startup.Running) (startup.Enrollment, error) {
		if r == nil {
			return nil, errors.New("build key enroller: the client is not running")
		}
		e, err := enroll.New(r, db)
		if err != nil {
			return nil, fmt.Errorf("build key enroller: %w", err)
		}
		if err := d.Bind(e); err != nil {
			return nil, fmt.Errorf("bind key enroller: %w", err)
		}
		return e, nil
	}
}
