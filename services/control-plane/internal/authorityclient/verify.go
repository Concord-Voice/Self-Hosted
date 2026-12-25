package authorityclient

import (
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// Verdict is what VerifyPublished or VerifyCovered concludes about a published
// result.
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
	// process has not read yet. From VerifyCovered it is also every reason but
	// ok and fork, such as a status that is expired, held or forged. Verify
	// again later.
	VerdictInconclusive
	// VerdictSuperseded: the result was signed under a delegation the newest
	// Trust calls superseded (T7). Only a covering status clears it.
	VerdictSuperseded
	// VerdictForked: an authentic status of the account does not hold the
	// result: it names an earlier sequence, or another entry at the result's.
	// Only VerifyCovered returns it.
	VerdictForked
)

// The closed signals a receipt or a sweep reports; startup maps them to
// security events.
const (
	SignalReceiptRefused = "receipt_refused"
	SignalBindingBlocked = "binding_blocked"
	SignalHeadRollback   = "head_rollback"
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

// VerifyCovered is VerifyPublished with status, a signed status of the account
// that covers a result whose delegation was superseded (T7). The chain is b
// alone, so a verified status names b's entry as the account's head, is still
// valid and holds nothing against it. It returns the reason, and
// VerdictVerified for the reason ok, VerdictForked for fork and
// VerdictInconclusive for every other, never VerdictRefused: a cover can open a
// stored result, not refuse it.
func (l *Live) VerifyCovered(b ac.Bundle, realm, account string, status []byte) (Verdict, ac.Reason) {
	_, _, r := l.verifyChain(ac.GenesisHead(realm, account), ac.ChainInput{Bundles: [][]byte{b.Encode()}, Status: status})
	switch r {
	case ac.ReasonOK:
		return VerdictVerified, r
	case ac.ReasonFork:
		return VerdictForked, r
	default:
		return VerdictInconclusive, r
	}
}

// VerifyHead runs ac.VerifyChain over in from the head from, or from the
// account's genesis head in the configured realm when from is nil, against the
// published Trust. The use is history and the memory empty: this server never
// wraps a key, and past genesis the pin is part of the chain. Without a
// published Trust the reason is trust_halt, whatever in holds. The head was
// taken only when the status is Verified: a refusal returns from.
func (l *Live) VerifyHead(account string, from *ac.ChainHead, in ac.ChainInput) (ac.ChainHead, ac.VerifiedStatus, ac.Reason) {
	head := ac.GenesisHead(l.cfg.RealmID, account)
	if from != nil {
		head = *from
	}
	return l.verifyChain(head, in)
}

// verifyChain is ac.VerifyChain from head under verifyMu with the published
// Trust, which is nil without a trust read, and then nothing verifies.
func (l *Live) verifyChain(head ac.ChainHead, in ac.ChainInput) (ac.ChainHead, ac.VerifiedStatus, ac.Reason) {
	t := l.snap.Load().trust
	l.verifyMu.Lock()
	defer l.verifyMu.Unlock()
	next, status, _, r := ac.VerifyChain(t, t.HighWater(), head, in, ac.AccountMemory{}, l.now(), ac.UseHistory)
	return next, status, r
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
