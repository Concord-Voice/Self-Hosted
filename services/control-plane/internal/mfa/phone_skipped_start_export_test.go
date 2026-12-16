package mfa

import (
	"context"
	"time"
)

// SkipEnrollmentForTest reaches the narrow interval after a durable
// reservation and before provider.Start. It is test-only so production callers
// can never manufacture a skipped provider dispatch.
func (p *PhoneOperations) SkipEnrollmentForTest(ctx context.Context, r PhoneStartRequest, operationID string) (PhoneOperation, error) {
	channel, err := p.route(r.Route)
	if err != nil {
		return PhoneOperation{}, err
	}
	d, err := p.reserveSend(ctx, phoneSendRequest{
		userID: r.UserID, sessionID: r.SessionID, epoch: r.CredentialEpoch,
		operationID: operationID, candidate: r.Phone, consent: r.ConsentVersion,
		purpose: PhonePurposeEnrollment, route: r.Route,
	}, false)
	if err != nil {
		return PhoneOperation{}, err
	}
	d.deadline = time.Now().Add(-time.Second)
	return p.dispatchReserved(ctx, d, channel)
}

// SkipChallengeForTest cancels the caller after committing a login reservation.
func (p *PhoneOperations) SkipChallengeForTest(ctx context.Context, r PhoneChallengeStart) (PhoneOperation, error) {
	channel, err := p.route(r.Route)
	if err != nil {
		return PhoneOperation{}, err
	}
	d, err := p.reserveSend(ctx, phoneSendRequest{
		userID: r.UserID, jti: r.ChallengeJTI, epoch: r.CredentialEpoch, purpose: r.Purpose, route: r.Route,
	}, false)
	if err != nil {
		return PhoneOperation{}, err
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	return p.dispatchReserved(canceled, d, channel)
}
