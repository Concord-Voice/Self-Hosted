package phoneverify

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProviderContractMalformedAndHTTPResponsesFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		call   func(*Client) error
		status int
		body   string
		want   error
	}{
		{
			name: "trailing provider JSON is not an approval",
			call: func(p *Client) error {
				_, err := p.Start(context.Background(), StartRequest{To: testNumber, Channel: ChannelText})
				return err
			},
			status: http.StatusCreated, body: providerJSON(testVerifySID, testServiceSID, testNumber, StatusPending) + ` {}`,
			want: ErrInvalidResponse,
		},
		{
			name: "unknown check status is not an approval",
			call: func(p *Client) error {
				_, err := p.Check(context.Background(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "123456", AllowedChannels: []Channel{ChannelText}})
				return err
			},
			status: http.StatusOK, body: providerJSON(testVerifySID, testServiceSID, testNumber, Status("mystery")),
			want: ErrInvalidResponse,
		},
		{
			name: "mismatched cancellation response is rejected",
			call: func(p *Client) error {
				return p.Cancel(context.Background(), CancelRequest{VerificationSID: testVerifySID, To: "+14155550124", AllowedChannels: []Channel{ChannelText}})
			},
			status: http.StatusOK, body: providerJSON(testVerifySID, testServiceSID, testNumber, StatusCanceled),
			want: ErrInvalidResponse,
		},
		{
			name: "ordinary provider refusal is redacted",
			call: func(p *Client) error {
				_, err := p.Start(context.Background(), StartRequest{To: testNumber, Channel: ChannelText})
				return err
			},
			status: http.StatusBadRequest, body: `{"message":"provider diagnostic must stay private"}`,
			want: ErrRejected,
		},
		{
			name: "cancellation provider refusal is redacted",
			call: func(p *Client) error {
				return p.Cancel(context.Background(), CancelRequest{VerificationSID: testVerifySID, To: testNumber, AllowedChannels: []Channel{ChannelText}})
			},
			status: http.StatusBadRequest, body: `{"message":"provider diagnostic must stay private"}`,
			want: ErrRejected,
		},
		{
			name: "service fault is unavailable",
			call: func(p *Client) error {
				_, err := p.Start(context.Background(), StartRequest{To: testNumber, Channel: ChannelText})
				return err
			},
			status: http.StatusBadGateway, body: `temporary upstream failure`, want: ErrUnavailable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			provider := testProvider(t, func(*http.Request) (*http.Response, error) {
				calls++
				return testHTTPResponse(tc.status, tc.body), nil
			})
			err := tc.call(provider)
			require.ErrorIs(t, err, tc.want)
			assert.Equal(t, 1, calls)
			assert.NotContains(t, err.Error(), "provider diagnostic")
			assert.NotContains(t, err.Error(), testNumber)
		})
	}
}

func TestCancelRecognizesOnlyConfirmedMissingVerification(t *testing.T) {
	const resource = "/Services/" + testServiceSID + "/Verifications/" + testVerifySID
	const missing = `{"status":404,"code":60431,"message":"Verification not found","more_info":"https://www.twilio.com/docs/errors/60431"}`
	const jsonType = "application/json; charset=utf-8"
	notFound := func(path string) string {
		return `{"status":404,"code":20404,"message":"The requested resource ` + path + ` was not found"}`
	}
	for _, tc := range []struct {
		name        string
		body        string
		contentType string
		status      int
		want        error
	}{
		{"verification-specific code", missing, jsonType, 404, ErrVerificationGone},
		{"exact service resource", notFound(resource), jsonType, 404, ErrVerificationGone},
		{"exact versioned resource", notFound("/v2" + resource), jsonType, 404, ErrVerificationGone},
		{"another service", notFound(strings.Replace(resource, testServiceSID, "VA"+strings.Repeat("f", 32), 1)), jsonType, 404, ErrTerminal},
		{"another verification", notFound(strings.Replace(resource, testVerifySID, "VE"+strings.Repeat("f", 32), 1)), jsonType, 404, ErrTerminal},
		{"suffix", notFound(resource + "/other"), jsonType, 404, ErrTerminal},
		{"prefix", notFound("/proxy" + resource), jsonType, 404, ErrTerminal},
		{"generic not found", `{"status":404,"code":20404,"message":"Not found"}`, jsonType, 404, ErrTerminal},
		{"different code", strings.Replace(notFound(resource), "20404", "20400", 1), jsonType, 404, ErrTerminal},
		{"no status", `{"code":60431}`, jsonType, 404, ErrTerminal},
		{"wrong status", `{"code":60431,"status":500}`, jsonType, 404, ErrTerminal},
		{"duplicate code", `{"status":404,"code":20404,"code":60431}`, jsonType, 404, ErrTerminal},
		{"conflicting field", `{"status":404,"code":60431,"sid":"other"}`, jsonType, 404, ErrTerminal},
		{"trailing body", missing + " {}", jsonType, 404, ErrTerminal},
		{"truncated", missing[:len(missing)-1], jsonType, 404, ErrTerminal},
		{"oversized", missing + strings.Repeat(" ", verifyResponseMaxBytes), jsonType, 404, ErrTerminal},
		{"non-JSON response", missing, "text/html", 404, ErrTerminal},
		{"gateway", "<html>Not Found</html>", "text/html", 404, ErrTerminal},
		{"service failure", missing, jsonType, 503, ErrUnavailable},
		{"unauthorized", missing, jsonType, 401, ErrRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testProvider(t, func(r *http.Request) (*http.Response, error) {
				require.Equal(t, "/v2"+resource, r.URL.Path)
				resp := testHTTPResponse(tc.status, tc.body)
				resp.Header.Set("Content-Type", tc.contentType)
				return resp, nil
			})
			err := p.Cancel(t.Context(), CancelRequest{VerificationSID: testVerifySID, To: testNumber, AllowedChannels: []Channel{ChannelText}})
			require.ErrorIs(t, err, tc.want)
			assert.NotContains(t, err.Error(), testVerifySID)
			assert.NotContains(t, err.Error(), testServiceSID)
			assert.NotContains(t, err.Error(), testNumber)
		})
	}
}

func TestCancelRequiresOneContentType(t *testing.T) {
	for _, values := range [][]string{nil, {"application/json", "text/html"}, {"application/json", "application/json"}} {
		p := testProvider(t, func(*http.Request) (*http.Response, error) {
			resp := testHTTPResponse(http.StatusNotFound, `{"status":404,"code":60431}`)
			for _, value := range values {
				resp.Header.Add("Content-Type", value)
			}
			return resp, nil
		})
		err := p.Cancel(t.Context(), CancelRequest{VerificationSID: testVerifySID, To: testNumber, AllowedChannels: []Channel{ChannelText}})
		require.ErrorIs(t, err, ErrTerminal)
	}
}

func TestMissingVerificationIsNotCancellationOnStartOrCheck(t *testing.T) {
	p := testProvider(t, func(*http.Request) (*http.Response, error) {
		resp := testHTTPResponse(http.StatusNotFound, `{"status":404,"code":60431}`)
		resp.Header.Set("Content-Type", "application/json")
		return resp, nil
	})
	_, err := p.Start(t.Context(), StartRequest{To: testNumber, Channel: ChannelText})
	require.ErrorIs(t, err, ErrTerminal)
	_, err = p.Check(t.Context(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "123456", AllowedChannels: []Channel{ChannelText}})
	require.ErrorIs(t, err, ErrTerminal)
}

func TestProviderContractRejectsInvalidCheckBeforeTransport(t *testing.T) {
	calls := 0
	provider := testProvider(t, func(*http.Request) (*http.Response, error) {
		calls++
		return testHTTPResponse(http.StatusOK, "{}"), nil
	})
	_, err := provider.Check(context.Background(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "***", AllowedChannels: []Channel{ChannelText}})
	require.ErrorIs(t, err, ErrRejected)
	assert.Zero(t, calls)

	_, err = provider.Check(context.Background(), CheckRequest{VerificationSID: testVerifySID, To: testNumber, Code: "123456", AllowedChannels: nil})
	require.ErrorIs(t, err, ErrRejected)
	assert.Zero(t, calls)
	assert.NotContains(t, strings.ToLower(err.Error()), "code")
}

func TestProviderContractRejectsInvalidCancelBeforeTransport(t *testing.T) {
	calls := 0
	provider := testProvider(t, func(*http.Request) (*http.Response, error) {
		calls++
		return testHTTPResponse(http.StatusOK, "{}"), nil
	})

	for _, request := range []CancelRequest{
		{VerificationSID: "VE/invalid", To: testNumber, AllowedChannels: []Channel{ChannelText}},
		{VerificationSID: testVerifySID, To: "14155550123", AllowedChannels: []Channel{ChannelText}},
		{VerificationSID: testVerifySID, To: testNumber, AllowedChannels: nil},
		{VerificationSID: testVerifySID, To: testNumber, AllowedChannels: []Channel{"call"}},
	} {
		err := provider.Cancel(context.Background(), request)
		require.ErrorIs(t, err, ErrRejected)
		assert.Zero(t, calls)
	}
}
