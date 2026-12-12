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
			name: "ordinary provider refusal is redacted",
			call: func(p *Client) error {
				_, err := p.Start(context.Background(), StartRequest{To: testNumber, Channel: ChannelText})
				return err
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
