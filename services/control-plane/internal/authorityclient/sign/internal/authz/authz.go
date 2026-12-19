// Package authz builds and signs the control plane's authorization of one
// request, the `cp-authz` and the private `cp-evidence` it binds, for the
// signing tree's entry points. It decides nothing: each entry point checks
// its own preconditions first and passes the evidence it may sign.
//
// Every authorization it signs names actor `user`. The evidence's request id
// and salt are always set here, the salt fresh from the system's random
// source, so a caller cannot choose either.
package authz

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// saltLen is cp-evidence #10's length.
const saltLen = 32

// Signer signs a message with the CAK: a 96-byte r‖s over SHA-384(msg).
type Signer interface {
	Sign(msg []byte) ([]byte, error)
}

// Input is what one authorization covers.
type Input struct {
	RealmID, AccountID, RequestID string
	// IntentDigest is the digest the authority deduplicates on: SHA-384 of
	// the intent, or of the device intent for a device request.
	IntentDigest []byte
	// AssertedAt is cp-authz #8, in Unix milliseconds; it must be after 1970.
	AssertedAt time.Time
	// Evidence is the cp-evidence to bind. Its request id and salt are
	// overwritten.
	Evidence ac.CPEvidence
}

// Signed is a signed authorization: the three submit fields it fills.
type Signed struct {
	CPAuthz, CPAuthzSig, CPEvidence []byte
}

var errEncode = errors.New("authz: the authorization does not encode")

// Constant is the relay paths' evidence: no factors, every bit 0 and no
// credential epoch. Sign adds the request id and a fresh salt. It takes no
// input, so nothing a caller holds can change it.
func Constant() ac.CPEvidence {
	return ac.CPEvidence{Factors: []string{}}
}

// Sign encodes in's evidence and cp-authz and signs the cp-authz with k.
func Sign(k Signer, in Input) (Signed, error) {
	ms := in.AssertedAt.UnixMilli()
	if ms <= 0 {
		return Signed{}, errors.New("authz: the asserted time is not after 1970")
	}
	ev := in.Evidence
	ev.RequestID = in.RequestID
	if ev.Factors == nil {
		ev.Factors = []string{}
	}
	ev.EvidenceSalt = make([]byte, saltLen)
	if _, err := rand.Read(ev.EvidenceSalt); err != nil {
		return Signed{}, fmt.Errorf("authz: salt: %w", err)
	}
	evidence := ev.Encode()
	if evidence == nil {
		return Signed{}, fmt.Errorf("%w: cp-evidence", errEncode)
	}
	authz := ac.CPAuthz{
		RealmID: in.RealmID, AccountID: in.AccountID, RequestID: in.RequestID,
		IntentDigest: in.IntentDigest, Actor: ac.ActorUser, AssertedAtMs: uint64(ms),
		EvidenceDigest: ac.Digest(evidence),
	}.Encode()
	if authz == nil {
		return Signed{}, fmt.Errorf("%w: cp-authz", errEncode)
	}
	sig, err := k.Sign(authz)
	if err != nil {
		return Signed{}, fmt.Errorf("authz: %w", err)
	}
	return Signed{CPAuthz: authz, CPAuthzSig: sig, CPEvidence: evidence}, nil
}
