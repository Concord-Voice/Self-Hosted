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
	return fmt.Sprintf("{%q:%q,%q:%q,%q:%q,%q:%q}", "sid", sid, "service_sid", serviceSID, "to", to, "status", status)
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
	assert.Equal(t, "+****5678", MaskE164("+12345678"))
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
	result, err := provider.Check(context.Background(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "123456"})
	require.NoError(t, err)
	assert.Equal(t, StatusApproved, result.Status)
}

func TestProviderRefusalsDoNotReturnSuccess(t *testing.T) {
	tests := []struct {
		name string
		call func(*Client) error
		err  error
	}{
		{"not found is terminal", func(p *Client) error {
			_, err := p.Check(context.Background(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "123456"})
			return err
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
