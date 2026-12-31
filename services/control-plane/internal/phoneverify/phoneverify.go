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

// Reason is why the provider refused to start a verification, named by what the
// account owner can do about it. Its value is the public API error code.
type Reason string

const (
	// ReasonNumberUnsupported means this number cannot receive codes.
	ReasonNumberUnsupported Reason = "phone_number_unsupported"
	// ReasonRouteUnavailable means the chosen route cannot deliver codes.
	ReasonRouteUnavailable Reason = "phone_route_unavailable"
	// ReasonTemporarilyBlocked means a provider fraud control blocked the send.
	ReasonTemporarilyBlocked Reason = "phone_temporarily_blocked"
	// ReasonOptedOut means the number's owner replied STOP to the sender.
	ReasonOptedOut Reason = "phone_opted_out"
	// ReasonRateLimited means the provider did not process the request.
	ReasonRateLimited Reason = "phone_rate_limited"
	// ReasonCredentials means the provider refused this deployment's API key.
	ReasonCredentials Reason = "phone_provider_credentials"
)

// startRejections lists the codes that, in the 4xx reply to Start itself, mean
// that no verification was created. A later delivery failure or fallback
// belongs to a verification that Start already returned. 60203 and 60212 are absent on purpose: they report other activity
// on the number, so a verification we do not know about may be live.
var startRejections = map[int]Reason{
	20003: ReasonCredentials,
	20429: ReasonRateLimited,
	21211: ReasonNumberUnsupported,
	21408: ReasonNumberUnsupported,
	21610: ReasonOptedOut,
	21614: ReasonNumberUnsupported,
	30630: ReasonOptedOut,
	60200: ReasonNumberUnsupported,
	60205: ReasonNumberUnsupported,
	60223: ReasonRouteUnavailable,
	60238: ReasonTemporarilyBlocked,
	60242: ReasonRouteUnavailable,
	60410: ReasonTemporarilyBlocked,
	60412: ReasonTemporarilyBlocked,
	60413: ReasonTemporarilyBlocked,
	60428: ReasonRouteUnavailable,
	60605: ReasonNumberUnsupported,
	68008: ReasonRouteUnavailable,
}

// Rejection is a definite refusal of Start: no verification exists and no code
// was sent. It carries no provider text, which can contain the number.
type Rejection struct {
	Reason Reason
	Code   int
}

// Known reports whether the provider code and classification are an exact
// pair from the Start allowlist, including for alternate Provider implementations.
func (r *Rejection) Known() bool {
	if r == nil {
		return false
	}
	reason, ok := startRejections[r.Code]
	return ok && reason == r.Reason
}

func (*Rejection) Error() string { return ErrRejected.Error() }

// Unwrap keeps errors.Is(err, ErrRejected) true.
func (*Rejection) Unwrap() error { return ErrRejected }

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

// nonUSAreaCodes lists the +1 area codes that belong to Canada, Bermuda and the
// Caribbean. United States territories are absent, so they count as US numbers.
// A code missing here is treated as a US number, so a new US area code works
// without a release. Source: libphonenumber metadata 9.0.46 and the Canadian
// non-geographic 6XX codes.
const nonUSAreaCodes = " 204 226 236 249 250 257 263 273 289 306 343 354 365 367 368 382 403 416 418 428 431 437 438" +
	" 450 468 474 506 514 519 548 579 581 584 587 600 604 613 622 633 639 644 647 655 672 677 683 688 705 709 742 753" +
	" 778 780 782 807 819 825 867 873 879 902 905 942" + // Canada
	" 242 246 264 268 284 345 441 473 649 658 664 721 758 767 784 809 829 849 868 869 876 " // Bermuda and the Caribbean

// IsUSNumber reports whether a NormalizeE164 result is a United States number.
// No area code starts with 0 or 1.
func IsUSNumber(e164 string) bool {
	return len(e164) == 12 && strings.HasPrefix(e164, "+1") && e164[2] >= '2' && !strings.Contains(nonUSAreaCodes, " "+e164[2:5]+" ")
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
	if form.Has("Channel") && response.StatusCode >= 400 && response.StatusCode < 500 {
		return verifyResponse{}, startRefusal(response)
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

// startRefusal returns a Rejection only for a well-formed provider error whose
// code proves that Start sent nothing. Every other 4xx stays uncertain.
func startRefusal(response *http.Response) error {
	uncertain := providerStatus(response.StatusCode)
	body, ok := providerErrorBody(response)
	if !ok {
		return uncertain
	}
	var detail struct {
		Status int `json:"status"`
		Code   int `json:"code"`
	}
	// Duplicate names and trailing values fail. Unknown members are allowed, so
	// a field the provider adds later does not make every refusal uncertain.
	if err := jsonv2.Unmarshal(body, &detail); err != nil || detail.Status != response.StatusCode {
		return uncertain
	}
	reason, known := startRejections[detail.Code]
	if !known {
		return uncertain
	}
	return &Rejection{Reason: reason, Code: detail.Code}
}

// providerErrorBody reads a bounded JSON error body with one content type.
func providerErrorBody(response *http.Response) ([]byte, bool) {
	values := response.Header.Values(contentTypeHeader)
	if len(values) != 1 {
		return nil, false
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	if err != nil || mediaType != "application/json" {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, verifyResponseMaxBytes+1))
	return body, err == nil && len(body) <= verifyResponseMaxBytes
}

// A 404 can also indicate a bad route. Only cancellation of the pinned
// resource can use this result, never a start or a code check.
func cancellationNotFound(response *http.Response, path string) error {
	body, ok := providerErrorBody(response)
	if !ok {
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
