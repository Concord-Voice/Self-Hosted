package phoneverify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testAPIKeySID = fmt.Sprintf("SK%032x", 0)

const (
	testServiceSID = "VA0123456789abcdef0123456789abcdef"
	testVerifySID  = "VE0123456789abcdef0123456789abcdef"
	testNumber     = "+14155550123"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func testProvider(t *testing.T, handler roundTripFunc) *Client {
	t.Helper()
	client, err := New(config.PhoneMFAConfig{
		Enabled:      true,
		APIKeySID:    testAPIKeySID,
		APIKeySecret: "test-secret",
		ServiceSID:   testServiceSID,
	}, &http.Client{Transport: handler})
	require.NoError(t, err)
	return client
}

func testHTTPResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func providerJSON(sid, serviceSID, to string, status Status) string {
	return providerJSONWithChannel(sid, serviceSID, to, status, "sms")
}

func providerJSONWithChannel(sid, serviceSID, to string, status Status, channel string) string {
	return fmt.Sprintf("{%q:%q,%q:%q,%q:%q,%q:%q,%q:%q}", "sid", sid, "service_sid", serviceSID, "to", to, "status", status, "channel", channel)
}

func TestNormalizeE164(t *testing.T) {
	t.Run("canonical number", func(t *testing.T) {
		got, err := NormalizeE164(testNumber)
		require.NoError(t, err)
		assert.Equal(t, testNumber, got)
	})
	for _, raw := range []string{"", "14155550123", "+0123", "+12x3", "+12 34", "+12345678901234567"} {
		t.Run(raw, func(t *testing.T) {
			_, err := NormalizeE164(raw)
			assert.ErrorIs(t, err, ErrRejected)
		})
	}
}

func TestMaskE164(t *testing.T) {
	assert.Equal(t, "+*******0123", MaskE164(testNumber))
	assert.Equal(t, "+*******5678", MaskE164("+12345678"), "the mask hides the number's length")
	assert.Equal(t, "+*******5678", MaskE164("+123456789015678"))
	assert.Empty(t, MaskE164("+12"))
	assert.Empty(t, MaskE164("+1234"))
	assert.Empty(t, MaskE164("not-a-number"))
}

func TestNewRejectsDisabledAndInvalidConfiguration(t *testing.T) {
	_, err := New(config.PhoneMFAConfig{}, nil)
	require.ErrorIs(t, err, ErrDisabled)
	_, err = New(config.PhoneMFAConfig{Enabled: true}, nil)
	require.ErrorIs(t, err, ErrInvalidResponse)
}

func TestNewBoundsCallerTimeout(t *testing.T) {
	provider, err := New(config.PhoneMFAConfig{
		Enabled: true, APIKeySID: testAPIKeySID, APIKeySecret: "test-secret", ServiceSID: testServiceSID,
	}, &http.Client{Timeout: time.Minute, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("not reached")
	})})
	require.NoError(t, err)
	assert.Equal(t, 8*time.Second, provider.client.Timeout)
}

func TestStartPinsProviderIdentityAndForm(t *testing.T) {
	provider := testProvider(t, func(request *http.Request) (*http.Response, error) {
		assert.Equal(t, http.MethodPost, request.Method)
		assert.Equal(t, "https://verify.twilio.com/v2/Services/"+testServiceSID+"/Verifications", request.URL.String())
		user, password, ok := request.BasicAuth()
		require.True(t, ok)
		assert.Equal(t, testAPIKeySID, user)
		assert.Equal(t, "test-secret", password)
		body, err := io.ReadAll(request.Body)
		require.NoError(t, err)
		form, err := url.ParseQuery(string(body))
		require.NoError(t, err)
		assert.Equal(t, testNumber, form.Get("To"))
		assert.Equal(t, "sms", form.Get("Channel"))
		return testHTTPResponse(http.StatusCreated, providerJSON(testVerifySID, testServiceSID, testNumber, StatusPending)), nil
	})
	verification, err := provider.Start(context.Background(), StartRequest{To: testNumber, Channel: ChannelText})
	require.NoError(t, err)
	assert.Equal(t, Verification{SID: testVerifySID, Status: StatusPending, Channel: ChannelText}, verification)
}

func TestStartRejectsMismatchedProviderResponse(t *testing.T) {
	provider := testProvider(t, func(*http.Request) (*http.Response, error) {
		return testHTTPResponse(http.StatusCreated, providerJSON(testVerifySID, testServiceSID, "+14155550124", StatusPending)), nil
	})
	_, err := provider.Start(context.Background(), StartRequest{To: testNumber, Channel: ChannelText})
	assert.ErrorIs(t, err, ErrInvalidResponse)
}

func TestStartValidatesProviderDeliveryChannel(t *testing.T) {
	tests := []struct {
		name    string
		request Channel
		body    string
		wantErr bool
	}{
		{name: "matching SMS", request: ChannelText, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusPending, "sms")},
		{name: "RCS upgrade", request: ChannelText, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusPending, "rcs")},
		{name: "WhatsApp SMS fallback", request: ChannelWhatsApp, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusPending, "sms")},
		{name: "mismatched RCS", request: ChannelWhatsApp, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusPending, "rcs"), wantErr: true},
		{name: "unconsented WhatsApp", request: ChannelText, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusPending, "whatsapp"), wantErr: true},
		{name: "unknown channel", request: ChannelText, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusPending, "call"), wantErr: true},
		{name: "missing channel", request: ChannelText, body: fmt.Sprintf("{%q:%q,%q:%q,%q:%q,%q:%q}", "sid", testVerifySID, "service_sid", testServiceSID, "to", testNumber, "status", StatusPending), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			provider := testProvider(t, func(*http.Request) (*http.Response, error) {
				calls++
				return testHTTPResponse(http.StatusCreated, tt.body), nil
			})
			verification, err := provider.Start(context.Background(), StartRequest{To: testNumber, Channel: tt.request})
			require.Equal(t, 1, calls, "one provider POST per start")
			if tt.wantErr {
				require.ErrorIs(t, err, ErrInvalidResponse)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.request, verification.Channel)
		})
	}
}

func TestCheckPinsSIDDestinationAndApprovedStatus(t *testing.T) {
	provider := testProvider(t, func(request *http.Request) (*http.Response, error) {
		assert.Equal(t, "https://verify.twilio.com/v2/Services/"+testServiceSID+"/VerificationCheck", request.URL.String())
		body, err := io.ReadAll(request.Body)
		require.NoError(t, err)
		form, err := url.ParseQuery(string(body))
		require.NoError(t, err)
		assert.Equal(t, testVerifySID, form.Get("VerificationSid"))
		assert.Equal(t, "123456", form.Get("Code"))
		assert.Empty(t, form.Get("To"))
		return testHTTPResponse(http.StatusOK, providerJSON(testVerifySID, testServiceSID, testNumber, StatusApproved)), nil
	})
	result, err := provider.Check(context.Background(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "123456", AllowedChannels: []Channel{ChannelText}})
	require.NoError(t, err)
	assert.Equal(t, StatusApproved, result.Status)
}

func TestCheckValidatesProviderDeliveryChannel(t *testing.T) {
	tests := []struct {
		name     string
		channels []Channel
		body     string
		wantErr  bool
	}{
		{name: "matching SMS", channels: []Channel{ChannelText}, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusApproved, "sms")},
		{name: "approved WhatsApp from consented cross-route retry", channels: []Channel{ChannelText, ChannelWhatsApp}, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusApproved, "whatsapp")},
		{name: "unconsented WhatsApp", channels: []Channel{ChannelText}, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusApproved, "whatsapp"), wantErr: true},
		{name: "unknown channel", channels: []Channel{ChannelText}, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusApproved, "call"), wantErr: true},
		{name: "missing channel", channels: []Channel{ChannelText}, body: fmt.Sprintf("{%q:%q,%q:%q,%q:%q,%q:%q}", "sid", testVerifySID, "service_sid", testServiceSID, "to", testNumber, "status", StatusApproved), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			provider := testProvider(t, func(*http.Request) (*http.Response, error) {
				calls++
				return testHTTPResponse(http.StatusOK, tt.body), nil
			})
			result, err := provider.Check(context.Background(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "123456", AllowedChannels: tt.channels})
			require.Equal(t, 1, calls, "one provider POST per check")
			if tt.wantErr {
				require.ErrorIs(t, err, ErrInvalidResponse)
				return
			}
			require.NoError(t, err)
			require.Equal(t, StatusApproved, result.Status)
		})
	}
}

func TestCancelPinsProviderIdentityAndForm(t *testing.T) {
	provider := testProvider(t, func(request *http.Request) (*http.Response, error) {
		assert.Equal(t, http.MethodPost, request.Method)
		assert.Equal(t, "https://verify.twilio.com/v2/Services/"+testServiceSID+"/Verifications/"+testVerifySID, request.URL.String())
		user, password, ok := request.BasicAuth()
		require.True(t, ok)
		assert.Equal(t, testAPIKeySID, user)
		assert.Equal(t, "test-secret", password)
		body, err := io.ReadAll(request.Body)
		require.NoError(t, err)
		form, err := url.ParseQuery(string(body))
		require.NoError(t, err)
		assert.Equal(t, "canceled", form.Get("Status"))
		return testHTTPResponse(http.StatusOK, providerJSON(testVerifySID, testServiceSID, testNumber, StatusCanceled)), nil
	})
	err := provider.Cancel(context.Background(), CancelRequest{VerificationSID: testVerifySID, To: testNumber, AllowedChannels: []Channel{ChannelText}})
	require.NoError(t, err)
}

func TestCancelValidatesProviderDeliveryChannel(t *testing.T) {
	tests := []struct {
		name     string
		channels []Channel
		body     string
		wantErr  bool
	}{
		{name: "matching SMS", channels: []Channel{ChannelText}, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusCanceled, "sms")},
		{name: "consented WhatsApp", channels: []Channel{ChannelText, ChannelWhatsApp}, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusCanceled, "whatsapp")},
		{name: "unconsented WhatsApp", channels: []Channel{ChannelText}, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusCanceled, "whatsapp"), wantErr: true},
		{name: "unknown channel", channels: []Channel{ChannelText}, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusCanceled, "call"), wantErr: true},
		{name: "wrong status", channels: []Channel{ChannelText}, body: providerJSONWithChannel(testVerifySID, testServiceSID, testNumber, StatusPending, "sms"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			provider := testProvider(t, func(*http.Request) (*http.Response, error) {
				calls++
				return testHTTPResponse(http.StatusOK, tt.body), nil
			})
			err := provider.Cancel(context.Background(), CancelRequest{VerificationSID: testVerifySID, To: testNumber, AllowedChannels: tt.channels})
			require.Equal(t, 1, calls, "one provider POST per cancel")
			if tt.wantErr {
				require.ErrorIs(t, err, ErrInvalidResponse)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestStartRejectsOversizedResponse(t *testing.T) {
	calls := 0
	provider := testProvider(t, func(*http.Request) (*http.Response, error) {
		calls++
		return testHTTPResponse(http.StatusCreated, providerJSON(testVerifySID, testServiceSID, testNumber, StatusPending)+strings.Repeat(" ", verifyResponseMaxBytes)), nil
	})
	_, err := provider.Start(context.Background(), StartRequest{To: testNumber, Channel: ChannelText})
	require.ErrorIs(t, err, ErrInvalidResponse)
	require.Equal(t, 1, calls)
}

func TestProviderRefusalsDoNotReturnSuccess(t *testing.T) {
	tests := []struct {
		name string
		call func(*Client) error
		err  error
	}{
		{"not found is terminal", func(p *Client) error {
			_, err := p.Check(context.Background(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "123456", AllowedChannels: []Channel{ChannelText}})
			return err
		}, ErrTerminal},
		{"not found cancellation is terminal", func(p *Client) error {
			return p.Cancel(context.Background(), CancelRequest{VerificationSID: testVerifySID, To: testNumber, AllowedChannels: []Channel{ChannelText}})
		}, ErrTerminal},
		{"rate limit is not approval", func(p *Client) error {
			_, err := p.Start(context.Background(), StartRequest{To: testNumber, Channel: ChannelText})
			return err
		}, ErrRateLimited},
		{"transport failure is unavailable", func(p *Client) error {
			_, err := p.Start(context.Background(), StartRequest{To: testNumber, Channel: ChannelText})
			return err
		}, ErrUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := roundTripFunc(func(*http.Request) (*http.Response, error) {
				switch tt.err {
				case ErrTerminal:
					return testHTTPResponse(http.StatusNotFound, ""), nil
				case ErrRateLimited:
					return testHTTPResponse(http.StatusTooManyRequests, ""), nil
				default:
					return nil, errors.New("synthetic network failure")
				}
			})
			assert.ErrorIs(t, tt.call(testProvider(t, handler)), tt.err)
		})
	}
}

func TestStartRejectsInvalidRequestBeforeTransport(t *testing.T) {
	called := false
	provider := testProvider(t, func(*http.Request) (*http.Response, error) {
		called = true
		return testHTTPResponse(http.StatusCreated, "{}"), nil
	})
	_, err := provider.Start(context.Background(), StartRequest{To: "14155550123", Channel: ChannelText})
	assert.ErrorIs(t, err, ErrRejected)
	assert.False(t, called)
}

func refusal(status int, contentType, body string) *http.Response {
	response := testHTTPResponse(status, body)
	response.Header.Set(contentTypeHeader, contentType)
	return response
}

func TestRejectionKnownRequiresExactAllowlistedPair(t *testing.T) {
	var missing *Rejection
	assert.False(t, missing.Known())
	assert.True(t, (&Rejection{Reason: ReasonNumberUnsupported, Code: 60205}).Known())
	assert.False(t, (&Rejection{Reason: ReasonNumberUnsupported, Code: 99999}).Known())
	assert.False(t, (&Rejection{Reason: ReasonRouteUnavailable, Code: 60205}).Known())
}

func TestStartClassifiesDefiniteRefusals(t *testing.T) {
	for code, reason := range startRejections {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			status := http.StatusForbidden
			if code == 20429 {
				status = http.StatusTooManyRequests
			}
			body := fmt.Sprintf(`{"code":%d,"message":"refused %s","more_info":"https://example.test","status":%d,"added_later":{"a":1}}`, code, testNumber, status)
			provider := testProvider(t, func(*http.Request) (*http.Response, error) {
				return refusal(status, "application/json; charset=utf-8", body), nil
			})
			_, err := provider.Start(t.Context(), StartRequest{To: testNumber, Channel: ChannelText})
			var rejection *Rejection
			require.ErrorAs(t, err, &rejection)
			assert.Equal(t, Rejection{Reason: reason, Code: code}, *rejection)
			require.ErrorIs(t, err, ErrRejected)
			assert.NotContains(t, err.Error(), testNumber)
		})
	}
}

func TestStartKeepsUnprovenFailuresUncertain(t *testing.T) {
	const jsonType = "application/json"
	repeated := refusal(http.StatusBadRequest, jsonType, `{"code":60200,"status":400}`)
	repeated.Header.Add(contentTypeHeader, jsonType)
	for _, tc := range []struct {
		name     string
		response *http.Response
		want     error
	}{
		{"max send attempts", refusal(429, jsonType, `{"code":60203,"status":429}`), ErrRateLimited},
		{"concurrent requests", refusal(429, jsonType, `{"code":60212,"status":429}`), ErrRateLimited},
		{"unlisted code", refusal(400, jsonType, `{"code":60299,"status":400}`), ErrRejected},
		{"status mismatch", refusal(403, jsonType, `{"code":60200,"status":400}`), ErrRejected},
		{"missing status", refusal(400, jsonType, `{"code":60200}`), ErrRejected},
		{"wrong content type", refusal(400, "text/html", `{"code":60200,"status":400}`), ErrRejected},
		{"repeated content type", repeated, ErrRejected},
		{"duplicate name", refusal(400, jsonType, `{"code":1,"code":60200,"status":400}`), ErrRejected},
		{"trailing value", refusal(400, jsonType, `{"code":60200,"status":400}{}`), ErrRejected},
		{"oversized", refusal(400, jsonType, `{"code":60200,"status":400}`+strings.Repeat(" ", verifyResponseMaxBytes)), ErrRejected},
		{"empty", refusal(400, jsonType, ""), ErrRejected},
		{"generic not found", refusal(404, jsonType, `{"code":20404,"status":404}`), ErrTerminal},
		{"server error with a listed code", refusal(500, jsonType, `{"code":60200,"status":500}`), ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := testProvider(t, func(*http.Request) (*http.Response, error) { return tc.response, nil })
			_, err := provider.Start(t.Context(), StartRequest{To: testNumber, Channel: ChannelText})
			require.ErrorIs(t, err, tc.want)
			var rejection *Rejection
			assert.NotErrorAs(t, err, &rejection)
		})
	}
}

func TestOnlyStartReturnsRejection(t *testing.T) {
	provider := testProvider(t, func(*http.Request) (*http.Response, error) {
		return refusal(400, "application/json", `{"code":60200,"status":400}`), nil
	})
	_, checkErr := provider.Check(t.Context(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "123456", AllowedChannels: []Channel{ChannelText}})
	cancelErr := provider.Cancel(t.Context(), CancelRequest{VerificationSID: testVerifySID, To: testNumber, AllowedChannels: []Channel{ChannelText}})
	for _, err := range []error{checkErr, cancelErr} {
		var rejection *Rejection
		require.ErrorIs(t, err, ErrRejected)
		assert.NotErrorAs(t, err, &rejection)
	}
}

func TestIsUSNumber(t *testing.T) {
	for number, want := range map[string]bool{
		"+12025550151":   true,
		"+17875550151":   true,  // Puerto Rico
		"+16715550151":   true,  // Guam
		"+12045550151":   false, // first listed code
		"+14165550151":   false, // Canada
		"+18765550151":   false, // last listed code
		"+442079460000":  false,
		"+4915112345678": false,
		"+1202555015":    false,
		"+10116834000":   false, // +1 011 is not an area code
		"+11995550151":   false,
		"":               false,
	} {
		assert.Equal(t, want, IsUSNumber(number), number)
	}
	for _, code := range strings.Fields("787 939 671 340 684 670") {
		assert.True(t, IsUSNumber("+1"+code+"5550100"), "United States territory %s", code)
	}
	for _, code := range strings.Fields("441 242 246 264 268 284 345 473 649 658 664 721 758 767 784 809 829 849 868 869 876") {
		assert.False(t, IsUSNumber("+1"+code+"5550100"), "Bermuda or Caribbean %s", code)
	}
}
