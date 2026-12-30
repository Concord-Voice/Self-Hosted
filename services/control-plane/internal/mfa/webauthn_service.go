package mfa

import (
	"fmt"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

// WebAuthnService wraps the go-webauthn library for registration and authentication.
type WebAuthnService struct {
	wan *webauthn.WebAuthn
}

// NewWebAuthnService creates a WebAuthn relying party configuration.
func NewWebAuthnService(rpID, rpDisplayName string, rpOrigins []string) (*WebAuthnService, error) {
	cfg := &webauthn.Config{
		RPID:                              rpID,
		RPDisplayName:                     rpDisplayName,
		RPOrigins:                         rpOrigins,
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyReject,
	}

	wan, err := webauthn.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("create webauthn: %w", err)
	}

	return &WebAuthnService{wan: wan}, nil
}

// WebAuthnUser implements the webauthn.User interface for credential operations.
type WebAuthnUser struct {
	ID          []byte
	Name        string
	DisplayName string
	Credentials []webauthn.Credential
}

// WebAuthnID implements webauthn.User.
func (u *WebAuthnUser) WebAuthnID() []byte { return u.ID }

// WebAuthnName implements webauthn.User.
func (u *WebAuthnUser) WebAuthnName() string { return u.Name }

// WebAuthnDisplayName implements webauthn.User.
func (u *WebAuthnUser) WebAuthnDisplayName() string { return u.DisplayName }

// WebAuthnCredentials implements webauthn.User.
func (u *WebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// pinnedCredentialParameters restricts WebAuthn registration to ES256, RS256,
// and ES384 per ADR-0046 §6.9 / Tier-3 X1.
var pinnedCredentialParameters = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES384},
}

// BeginRegistration starts the WebAuthn credential creation ceremony.
// Returns the creation options (to send to the client) and session data (to store server-side).
func (s *WebAuthnService) BeginRegistration(user *WebAuthnUser, opts ...webauthn.RegistrationOption) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	allOpts := append([]webauthn.RegistrationOption{webauthn.WithCredentialParameters(pinnedCredentialParameters)}, opts...)
	return s.wan.BeginRegistration(user, allOpts...)
}

// FinishRegistration completes the WebAuthn credential creation ceremony.
// Validates the attestation response from the client and returns the new credential.
func (s *WebAuthnService) FinishRegistration(user *WebAuthnUser, sessionData webauthn.SessionData, request *http.Request) (*webauthn.Credential, error) {
	return s.wan.FinishRegistration(user, sessionData, request)
}

// FinishRegistrationParsed completes the WebAuthn credential creation ceremony
// and returns the parsed attestation alongside the created credential so
// callers can verify live AuthenticatorData flags (UP / UV) authoritatively.
func (s *WebAuthnService) FinishRegistrationParsed(user *WebAuthnUser, sessionData webauthn.SessionData, request *http.Request) (*webauthn.Credential, *protocol.ParsedCredentialCreationData, error) {
	parsed, err := protocol.ParseCredentialCreationResponse(request)
	if err != nil {
		return nil, nil, err
	}
	cred, err := s.wan.CreateCredential(user, sessionData, parsed)
	if err != nil {
		return nil, nil, err
	}
	return cred, parsed, nil
}

// BeginLogin starts the WebAuthn authentication ceremony.
// Returns the assertion options (to send to the client) and session data (to store server-side).
func (s *WebAuthnService) BeginLogin(user *WebAuthnUser, opts ...webauthn.LoginOption) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	return s.wan.BeginLogin(user, opts...)
}

// BeginDiscoverableLogin starts a client-side discoverable (passkey) login ceremony.
func (s *WebAuthnService) BeginDiscoverableLogin(opts ...webauthn.LoginOption) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	return s.wan.BeginDiscoverableLogin(opts...)
}

// ValidatePasskeyLogin verifies a discoverable passkey assertion and returns the
// resolved user, matched credential, and parsed assertion so callers inspect
// live AuthenticatorData flags (never latched UserVerified).
func (s *WebAuthnService) ValidatePasskeyLogin(handler webauthn.DiscoverableUserHandler, sessionData webauthn.SessionData, assertionBytes []byte) (webauthn.User, *webauthn.Credential, *protocol.ParsedCredentialAssertionData, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	user, cred, err := s.wan.ValidatePasskeyLogin(handler, sessionData, parsed)
	if err != nil {
		return nil, nil, nil, err
	}
	return user, cred, parsed, nil
}

// FinishLogin completes the WebAuthn authentication ceremony.
// Validates the assertion response and returns the matched credential (with updated sign count).
func (s *WebAuthnService) FinishLogin(user *WebAuthnUser, sessionData webauthn.SessionData, request *http.Request) (*webauthn.Credential, error) {
	return s.wan.FinishLogin(user, sessionData, request)
}

// FinishLoginParsed completes the WebAuthn authentication ceremony and returns
// the parsed assertion alongside the matched credential for live flag checks.
func (s *WebAuthnService) FinishLoginParsed(user *WebAuthnUser, sessionData webauthn.SessionData, request *http.Request) (*webauthn.Credential, *protocol.ParsedCredentialAssertionData, error) {
	parsed, err := protocol.ParseCredentialRequestResponse(request)
	if err != nil {
		return nil, nil, err
	}
	cred, err := s.wan.ValidateLogin(user, sessionData, parsed)
	if err != nil {
		return nil, nil, err
	}
	return cred, parsed, nil
}

// FinishLoginWithBytes completes the WebAuthn authentication ceremony using raw assertion bytes.
// Use this when the request body has already been consumed (e.g., by JSON binding).
func (s *WebAuthnService) FinishLoginWithBytes(user *WebAuthnUser, sessionData webauthn.SessionData, assertionBytes []byte) (*webauthn.Credential, error) {
	cred, _, err := s.FinishLoginWithBytesParsed(user, sessionData, assertionBytes)
	return cred, err
}

// FinishLoginWithBytesParsed completes the WebAuthn authentication ceremony
// using raw assertion bytes and returns the parsed assertion for live UV checks.
func (s *WebAuthnService) FinishLoginWithBytesParsed(user *WebAuthnUser, sessionData webauthn.SessionData, assertionBytes []byte) (*webauthn.Credential, *protocol.ParsedCredentialAssertionData, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionBytes)
	if err != nil {
		return nil, nil, err
	}
	cred, err := s.wan.ValidateLogin(user, sessionData, parsed)
	if err != nil {
		return nil, nil, err
	}
	return cred, parsed, nil
}
