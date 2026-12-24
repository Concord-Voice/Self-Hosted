package authorityclient

import (
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// Verdict is what VerifyPublished concludes about a published result.
type Verdict uint8

// The verdicts. Refused is the zero value, so a Verdict that was never
// assigned fails closed.
const (
	// VerdictRefused: the bundle does not verify. Never activate on it.
	VerdictRefused Verdict = iota
	// VerdictVerified: the bundle verifies from the account's genesis head
	// against the newest published Trust.
	VerdictVerified
	// VerdictInconclusive: no Trust is published (before the first read,
	// after a halt, during an outage), or the result names a delegation this
	// process has not read yet. Verify again later.
	VerdictInconclusive
	// VerdictSuperseded: the result was signed under a delegation the newest
	// Trust calls superseded (T7). Only a covering status clears it.
	VerdictSuperseded
)

// The closed signals a receipt reports; startup maps them to security events.
const (
	SignalReceiptRefused = "receipt_refused"
	SignalBindingBlocked = "binding_blocked"
)

// VerifyPublished verifies the published bundle b of a new account, account
// in realm, from its genesis head against the Trust of the newest trust read
// that did not halt, a read refused for signing included (spec § 7). It loads
// the snapshot once, and runs ac.VerifyBundle under
// verifyMu, since a Trust is not safe for concurrent mutation.
func (l *Live) VerifyPublished(b ac.Bundle, realm, account string) Verdict {
	t := l.snap.Load().trust
	if t == nil {
		return VerdictInconclusive
	}
	enc := b.Encode()
	if enc == nil {
		return VerdictRefused
	}
	l.verifyMu.Lock()
	defer l.verifyMu.Unlock()
	_, r := ac.VerifyBundle(t, t.HighWater(), ac.GenesisHead(realm, account), enc, nil)
	return verdictFor(r)
}

// verdictFor maps a verification Reason to a Verdict. Every reason but the
// three named here is a refusal, ok_accepted_pin included.
func verdictFor(r ac.Reason) Verdict {
	switch r {
	case ac.ReasonOK:
		return VerdictVerified
	case ac.ReasonDelegationUnknown:
		return VerdictInconclusive
	case ac.ReasonSupersededUncovered:
		return VerdictSuperseded
	default:
		return VerdictRefused
	}
}
