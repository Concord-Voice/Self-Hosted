// Package phoneverify provides the narrow Twilio Verify v2 boundary used by
// phone MFA. It owns no account policy or persistence.
package phoneverify

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

const (
	verifyOrigin           = "https://verify.twilio.com"
	verifyServicesPath     = "/v2/Services/"
	verifyResponseMaxBytes = 64 * 1024
	contentTypeHeader      = "Content-Type"
)

var (
	// ErrDisabled means callers attempted to construct a provider for a disabled deployment.
	ErrDisabled = errors.New("phone verification is disabled")
	// ErrUnavailable covers transport and 5xx conditions. It never proves a send or check did not reach Twilio.
	ErrUnavailable = errors.New("phone verification is unavailable")
	// ErrRateLimited is a provider refusal that callers map to their existing local retry policy.
	ErrRateLimited = errors.New("phone verification is rate limited")
	// ErrTerminal reports a generic 404. It cannot prove cancellation.
	ErrTerminal = errors.New("phone verification is terminal")
	// ErrVerificationGone is specific to cancellation of a pinned verification.
	ErrVerificationGone = errors.New("phone verification no longer exists")
	// ErrRejected is a provider refusal without a safe public diagnostic.
	ErrRejected = errors.New("phone verification was rejected")
	// ErrInvalidResponse prevents a malformed or mismatched response from authorizing an action.
	ErrInvalidResponse = errors.New("phone verification response is invalid")
)

// Channel is the user-visible delivery route. Text is represented as Verify SMS;
// Twilio may deliver it as RCS under its configured automatic upgrade.
type Channel string

const (
	// ChannelText requests Twilio Verify SMS, with provider-managed RCS upgrade when configured.
	ChannelText Channel = "text"
	// ChannelWhatsApp requests Twilio Verify WhatsApp delivery.
	ChannelWhatsApp Channel = "whatsapp"
)

// Status is the fixed Verify state exposed to the MFA state machine.
type Status string

const (
	// StatusPending is a verification awaiting a submitted code.
	StatusPending Status = "pending"
	// StatusApproved is a provider-approved verification.
	StatusApproved Status = "approved"
	// StatusCanceled is a canceled verification.
	StatusCanceled Status = "canceled"
	// StatusExpired is an expired verification.
	StatusExpired Status = "expired"
	// StatusFailed is a provider-failed verification.
	StatusFailed Status = "failed"
	// StatusMaxed is a verification that exhausted provider check attempts.
	StatusMaxed Status = "max_attempts_reached"
	// StatusDeleted is a provider-deleted verification.
	StatusDeleted Status = "deleted"
)

// Provider starts and checks a provider verification. Local callers bind every
// request to their own durable account, purpose, factor revision and challenge.
type Provider interface {
	Start(context.Context, StartRequest) (Verification, error)
	Check(context.Context, CheckRequest) (CheckResult, error)
}

// Canceler is an optional capability for providers that can cancel an existing
// verification. It stays separate from Provider so existing test doubles and
// alternate providers remain valid.
type Canceler interface {
	Cancel(context.Context, CancelRequest) error
}

// StartRequest contains a canonical destination and an explicitly consented route.
type StartRequest struct {
	To      string
	Channel Channel
}

// Verification is the provider identity pinned by the local operation.
type Verification struct {
	SID     string
	Status  Status
	Channel Channel
}

// CheckRequest binds a submitted code to exactly one locally pinned Verify SID
// and the consented routes that can have produced its code.
type CheckRequest struct {
	VerificationSID string
	To              string
	Code            string
	AllowedChannels []Channel
}

// CancelRequest binds cancellation to one locally pinned Verify SID and the
// consented routes that could have produced its code.
type CancelRequest struct {
	VerificationSID string
	To              string
	AllowedChannels []Channel
}

// CheckResult contains only the terminal status necessary for the caller's
// local state machine. It intentionally excludes provider diagnostics.
type CheckResult struct {
	Status Status
}

// Client makes bounded form requests to the fixed Verify v2 origin.
type Client struct {
	client    *http.Client
	apiKeySID string
	secret    string
	serviceID string
}

// New validates a fully enabled immutable configuration and copies the HTTP
// client with redirects disabled. The maximum timeout is eight seconds.
func New(cfg config.PhoneMFAConfig, client *http.Client) (*Client, error) {
	if !cfg.Available() {
		return nil, ErrDisabled
	}
	if !validSID(cfg.APIKeySID, "SK") || !validSID(cfg.ServiceSID, "VA") || cfg.APIKeySecret == "" {
		return nil, ErrInvalidResponse
	}
	copyClient := http.Client{Timeout: 8 * time.Second}
	if client != nil {
		copyClient = *client
		if copyClient.Timeout <= 0 || copyClient.Timeout > 8*time.Second {
			copyClient.Timeout = 8 * time.Second
		}
	}
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Client{
		client:    &copyClient,
		apiKeySID: cfg.APIKeySID,
		secret:    cfg.APIKeySecret,
		serviceID: cfg.ServiceSID,
	}, nil
}

// NormalizeE164 accepts an international number with a leading plus and
// ordinary visual separators. It rejects national-format input because
// converting it requires a region-specific policy. This validates E.164-like
// syntax only; Verify proves whether a destination is reachable and possessed.
func NormalizeE164(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if len(value) < 2 || value[0] != '+' {
		return "", ErrRejected
	}
	digits := make([]byte, 0, 15)
	for _, character := range value[1:] {
		switch {
		case character >= '0' && character <= '9':
			digits = append(digits, byte(character))
		case character == ' ' || character == '-' || character == '(' || character == ')' || character == '.':
			continue
		default:
			return "", ErrRejected
		}
	}
	if len(digits) < 8 || len(digits) > 15 || digits[0] == '0' {
		return "", ErrRejected
	}
	return "+" + string(digits), nil
}

// MaskE164 returns a non-routable display value for an already validated number.
// The mask has a fixed width, so it shows the last four digits and never the
// number's length: a challenge offer returns it before any code is sent.
func MaskE164(value string) string {
	normalized, err := NormalizeE164(value)
	if err != nil {
		return ""
	}
	return "+*******" + normalized[len(normalized)-4:]
}

// Start creates one Verify verification using the caller's canonical destination.
func (c *Client) Start(ctx context.Context, request StartRequest) (Verification, error) {
	if c == nil {
		return Verification{}, ErrDisabled
	}
	to, err := NormalizeE164(request.To)
	if err != nil {
		return Verification{}, ErrRejected
	}
	channel, err := verifyChannel(request.Channel)
	if err != nil {
		return Verification{}, err
	}
	response, err := c.post(ctx, verifyServicesPath+c.serviceID+"/Verifications", url.Values{
		"To":      {to},
		"Channel": {channel},
	})
	if err != nil {
		return Verification{}, err
	}
	if response.SID == "" || !validSID(response.SID, "VE") || response.ServiceSID != c.serviceID ||
		response.To != to || response.Status != StatusPending || !responseChannelAllowed(response.Channel, []Channel{request.Channel}) {
		return Verification{}, ErrInvalidResponse
	}
	return Verification{SID: response.SID, Status: response.Status, Channel: request.Channel}, nil
}

// Check submits a code for one provider verification. The caller must provide
// the stored destination, so a response cannot cross an account boundary.
func (c *Client) Check(ctx context.Context, request CheckRequest) (CheckResult, error) {
	if c == nil {
		return CheckResult{}, ErrDisabled
	}
	to, err := NormalizeE164(request.To)
	if err != nil || !validSID(request.VerificationSID, "VE") || !validCode(request.Code) {
		return CheckResult{}, ErrRejected
	}
	if !requestedChannelsValid(request.AllowedChannels) {
		return CheckResult{}, ErrRejected
	}
	response, err := c.post(ctx, verifyServicesPath+c.serviceID+"/VerificationCheck", url.Values{
		"VerificationSid": {request.VerificationSID},
		"Code":            {request.Code},
	})
	if err != nil {
		return CheckResult{}, err
	}
	if response.SID != request.VerificationSID || response.ServiceSID != c.serviceID || response.To != to ||
		!knownStatus(response.Status) || !responseChannelAllowed(response.Channel, request.AllowedChannels) {
		return CheckResult{}, ErrInvalidResponse
	}
	return CheckResult{Status: response.Status}, nil
}

// Cancel cancels one provider verification. The caller must provide the stored
// destination and consented routes, so a response cannot cross an account boundary.
func (c *Client) Cancel(ctx context.Context, request CancelRequest) error {
	if c == nil {
		return ErrDisabled
	}
	to, err := NormalizeE164(request.To)
	if err != nil || !validSID(request.VerificationSID, "VE") {
		return ErrRejected
	}
	if !requestedChannelsValid(request.AllowedChannels) {
		return ErrRejected
	}
	response, err := c.post(ctx, verifyServicesPath+c.serviceID+"/Verifications/"+request.VerificationSID, url.Values{
		"Status": {string(StatusCanceled)},
	})
	if err != nil {
		return err
	}
	if response.SID != request.VerificationSID || response.ServiceSID != c.serviceID || response.To != to ||
		response.Status != StatusCanceled || !responseChannelAllowed(response.Channel, request.AllowedChannels) {
		return ErrInvalidResponse
	}
	return nil
}

type verifyResponse struct {
	SID        string `json:"sid"`
	ServiceSID string `json:"service_sid"`
	To         string `json:"to"`
	Status     Status `json:"status"`
	Channel    string `json:"channel"`
}

func (c *Client) post(ctx context.Context, path string, form url.Values) (verifyResponse, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, verifyOrigin+path, strings.NewReader(form.Encode()))
	if err != nil {
		return verifyResponse{}, ErrInvalidResponse
	}
	request.Header.Set(contentTypeHeader, "application/x-www-form-urlencoded")
	request.SetBasicAuth(c.apiKeySID, c.secret)

	response, err := c.client.Do(request)
	if err != nil {
		return verifyResponse{}, ErrUnavailable
	}
	defer func() {
		_ = response.Body.Close()
	}()
	if response.StatusCode == http.StatusNotFound && form.Get("Status") == string(StatusCanceled) {
		return verifyResponse{}, cancellationNotFound(response, path)
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64*1024))
		return verifyResponse{}, providerStatus(response.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, verifyResponseMaxBytes+1))
	if err != nil || len(body) > verifyResponseMaxBytes {
		return verifyResponse{}, ErrInvalidResponse
	}
	var decoded verifyResponse
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&decoded); err != nil {
		return verifyResponse{}, ErrInvalidResponse
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return verifyResponse{}, ErrInvalidResponse
	}
	return decoded, nil
}

// A 404 can also indicate a bad route. Only cancellation of the pinned
// resource can use this result, never a start or a code check.
func cancellationNotFound(response *http.Response, path string) error {
	values := response.Header.Values(contentTypeHeader)
	if len(values) != 1 {
		return ErrTerminal
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	if err != nil || mediaType != "application/json" {
		return ErrTerminal
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, verifyResponseMaxBytes+1))
	if err != nil || len(body) > verifyResponseMaxBytes {
		return ErrTerminal
	}
	var detail struct {
		Status   int    `json:"status"`
		Code     int    `json:"code"`
		Message  string `json:"message"`
		MoreInfo string `json:"more_info"`
	}
	// Reject duplicate names, trailing values and conflicting extra fields.
	if err := jsonv2.Unmarshal(body, &detail, jsonv2.RejectUnknownMembers(true)); err != nil || detail.Status != http.StatusNotFound {
		return ErrTerminal
	}
	switch detail.Code {
	case 60431: // Verify-specific missing verification
		return ErrVerificationGone
	case 20404: // Generic not found. Verify can omit the API version in its message.
		for _, resource := range []string{path, strings.TrimPrefix(path, "/v2")} {
			if detail.Message == "The requested resource "+resource+" was not found" {
				return ErrVerificationGone
			}
		}
	}
	return ErrTerminal
}

func verifyChannel(channel Channel) (string, error) {
	switch channel {
	case ChannelText:
		return "sms", nil
	case ChannelWhatsApp:
		return "whatsapp", nil
	default:
		return "", ErrRejected
	}
}

func requestedChannelsValid(channels []Channel) bool {
	if len(channels) == 0 {
		return false
	}
	for _, channel := range channels {
		if _, err := verifyChannel(channel); err != nil {
			return false
		}
	}
	return true
}

func responseChannelAllowed(response string, requested []Channel) bool {
	for _, channel := range requested {
		switch channel {
		case ChannelText:
			if response == "sms" || response == "rcs" {
				return true
			}
		case ChannelWhatsApp:
			if response == "whatsapp" || response == "sms" {
				return true
			}
		}
	}
	return false
}

func validSID(value, prefix string) bool {
	if len(value) != 34 || !strings.HasPrefix(value, prefix) {
		return false
	}
	for _, character := range value[len(prefix):] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') && (character < 'A' || character > 'F') {
			return false
		}
	}
	return true
}

func validCode(value string) bool {
	if len(value) < 4 || len(value) > 10 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') {
			return false
		}
	}
	return true
}

func knownStatus(status Status) bool {
	switch status {
	case StatusPending, StatusApproved, StatusCanceled, StatusExpired, StatusFailed, StatusMaxed, StatusDeleted:
		return true
	default:
		return false
	}
}

func providerStatus(status int) error {
	switch {
	case status == http.StatusNotFound:
		return ErrTerminal
	case status == http.StatusTooManyRequests:
		return ErrRateLimited
	case status >= 500:
		return ErrUnavailable
	default:
		return ErrRejected
	}
}

var _ Provider = (*Client)(nil)
var _ Canceler = (*Client)(nil)
