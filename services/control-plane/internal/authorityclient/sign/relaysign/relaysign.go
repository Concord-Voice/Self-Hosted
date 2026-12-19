// Package relaysign signs a relayed cancel. A client that cannot reach the
// control plane's authenticated routes relays its owner-signed cancel of a
// pending change, and the control plane adds its authorization so the
// authority accepts it.
//
// RelayCancelSign refuses every operation except cancel_pending, and builds
// the evidence itself: no factors, every bit 0, no credential epoch and a
// fresh salt. It takes no evidence argument, so nothing the relay holds can
// raise the authorization it signs. The owner's signature is the gate; the
// authority verifies it.
//
// The package uses no database, so a database writer can neither block nor
// delay a protective cancel. A test pins that database/sql and lib/pq stay
// out of its import closure.
package relaysign

import (
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/authz"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/cak"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

var (
	// ErrMalformed is relayed bytes that are not a `relay` carrying an
	// `intent`.
	ErrMalformed = errors.New("relaysign: the relayed request is malformed")
	// ErrNotCancel is a relayed intent whose op is not cancel_pending.
	ErrNotCancel = errors.New("relaysign: only cancel_pending may be relayed")
	// ErrRealm is a relayed intent for another realm.
	ErrRealm = errors.New("relaysign: the intent names another realm")
	// ErrTooLarge is a signed request over the transactions route's cap.
	ErrTooLarge = errors.New("relaysign: the signed request is over its route's cap")
)

// keyFor is the CAK of cfg; tests replace it.
var keyFor = func(cfg *authorityclient.Config) (authz.Signer, error) {
	k, err := cak.ForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return k, nil
}

// RelayCancelSign decodes the relayed `relay` bytes, refuses any op but
// cancel_pending and any realm but cfg's, and returns the `submit` bytes for
// /v1/transactions: the relayed intent and signatures with a `cp-authz`
// (actor user, asserted at receivedAt) over the constant evidence, signed
// with the CAK.
func RelayCancelSign(cfg *authorityclient.Config, relayed []byte, receivedAt time.Time) ([]byte, error) {
	if cfg == nil {
		return nil, cak.ErrNoConfig
	}
	r, err := ac.DecodeRelay(relayed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	in, err := ac.DecodeIntent(r.Intent)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if in.Op != ac.OpCancelPending {
		return nil, ErrNotCancel
	}
	if in.RealmID != cfg.RealmID {
		return nil, ErrRealm
	}
	k, err := keyFor(cfg)
	if err != nil {
		return nil, fmt.Errorf("relaysign: %w", err)
	}
	s, err := authz.Sign(k, authz.Input{
		RealmID: in.RealmID, AccountID: in.AccountID, RequestID: in.RequestID,
		IntentDigest: ac.Digest(r.Intent), AssertedAt: receivedAt, Evidence: authz.Constant(),
	})
	if err != nil {
		return nil, fmt.Errorf("relaysign: %w", err)
	}
	body := ac.Submit{
		Intent: r.Intent, SigCurrentRoot: r.SigCurrentRoot, LegacyPopSig: r.LegacyPopSig, LegacySPKI: r.LegacySPKI,
		CPAuthz: s.CPAuthz, CPAuthzSig: s.CPAuthzSig, CPEvidence: s.CPEvidence,
	}.Encode()
	if body == nil {
		return nil, fmt.Errorf("%w: submit", ErrMalformed)
	}
	if len(body) > send.RequestCapFor(send.EndpointTransactions) {
		return nil, ErrTooLarge
	}
	return body, nil
}
