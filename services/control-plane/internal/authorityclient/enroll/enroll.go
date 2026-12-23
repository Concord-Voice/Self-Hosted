// Package enroll is the control plane's side of enroll_new beyond the
// signature: the route backend that signs and stores a client-built
// enroll_new, the receipt that verifies the authority's answer before it
// marks the account's key binding active, and the sweep that verifies an
// inconclusive receipt again (design:
// docs/superpowers/specs/2026-12-22-authority-enroll-new-design.md).
//
// The package reaches the outbox only through the worker's receipt hook,
// whose methods use standard types, so it never imports the outbox package.
// internal/api reaches it only through the users package's interface.
package enroll

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
)

// Runtime is what the package needs of the running authority client: the
// Live to sign and verify under, the logger, and the worker's Deliver for one
// row. Deliver returns the row's recorded state, or "pending" with a nil
// error while the row is pending.
type Runtime interface {
	Live() *authorityclient.Live
	Logger() *slog.Logger
	Deliver(ctx context.Context, accountID, requestID string) (state string, err error)
}

// Enroller is the route backend, the receipt and the sweep over one
// Runtime and the control plane's database.
type Enroller struct {
	rt   Runtime
	live *authorityclient.Live
	log  *slog.Logger
	db   *sql.DB
}

// New is an Enroller over rt and db. It refuses a nil input, and a Runtime
// with no Live or no logger.
func New(rt Runtime, db *sql.DB) (*Enroller, error) {
	if rt == nil || db == nil {
		return nil, errors.New("enroll: New needs a runtime and a database")
	}
	live, log := rt.Live(), rt.Logger()
	if live == nil || log == nil {
		return nil, errors.New("enroll: the runtime has no Live or no logger")
	}
	return &Enroller{rt: rt, live: live, log: log, db: db}, nil
}
