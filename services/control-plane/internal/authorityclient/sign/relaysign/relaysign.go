// Package relaysign signs a relayed cancel. A client that cannot reach the
// control plane's authenticated routes relays its owner-signed cancel of a
// pending change, and the control plane adds its authorization so the
// authority accepts it.
//
// RelayCancelSign refuses every operation except cancel_pending, and builds
// the evidence itself: no factors, every bit 0, no credential epoch and a
// fresh salt. It takes no evidence argument, so nothing the relay holds can
// raise the authorization it signs. The owner's signature is the gate: the
// relay verifies it before it calls, and the authority verifies it again.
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
	// `intent` and exactly one canceller form.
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

// RelayCancelSign asks live for the Config to sign under at receivedAt, and
// refuses while signing is fenced (the error wraps
// authorityclient.ErrSigningFenced). It then decodes the relayed `relay`
// bytes, refuses any op but cancel_pending, any relay without exactly one
// canceller form and any realm but the Config's, and returns the `submit`
// bytes for /v1/transactions: the relayed intent and signatures with a
// `cp-authz` (actor user, asserted at receivedAt) over the constant evidence,
// signed with the CAK. A CAK that cannot be read, or one on disk other than
// the Config's, asks the poll to run at once. A fence that closes before the
// key step also wraps authorityclient.ErrSigningFenced.
func RelayCancelSign(live *authorityclient.Live, relayed []byte, receivedAt time.Time) ([]byte, error) {
	if live == nil {
		return nil, cak.ErrNoConfig
	}
	cfg, err := live.Signing(receivedAt)
	if err != nil {
		return nil, fmt.Errorf("relaysign: %w", err)
	}
	// CheckRelay is the contract's whole relay rule: a cancel_pending intent
	// and exactly one canceller form, sig_current_root or the legacy PoP pair.
	// It returns what it decoded with its refusal, so a readable intent for
	// another op is named as that.
	r, err := ac.CheckRelay(relayed)
	if err != nil {
		if in, ierr := ac.DecodeIntent(r.Intent); ierr == nil && in.Op != ac.OpCancelPending {
			return nil, ErrNotCancel
		}
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	in, err := ac.DecodeIntent(r.Intent)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if in.RealmID != cfg.RealmID {
		return nil, ErrRealm
	}
	k, err := keyFor(cfg)
	if err != nil {
		// A CAK that cannot be read, or another CAK on disk, asks the poll
		// to run at once and read the CAK again. A fence that closed since
		// Signing asks nothing.
		if !errors.Is(err, authorityclient.ErrSigningFenced) && !errors.Is(err, cak.ErrNotIssued) {
			live.Nudge()
		}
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
