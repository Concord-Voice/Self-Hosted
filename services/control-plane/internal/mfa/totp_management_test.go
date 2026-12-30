package mfa

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeAuthenticatorName(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		allowEmpty bool
		want       string
		wantErr    bool
	}{
		{name: "blank with default", raw: "   ", allowEmpty: true, want: defaultAuthenticatorName},
		{name: "blank disallowed", raw: "   ", allowEmpty: false, wantErr: true},
		{name: "trimmed valid", raw: "  1Password  ", allowEmpty: false, want: "1Password"},
		{name: "unicode within 64 runes", raw: strings.Repeat("é", 64), allowEmpty: false, want: strings.Repeat("é", 64)},
		{name: "too long 65 runes", raw: strings.Repeat("a", 65), allowEmpty: false, wantErr: true},
		{name: "control char rejected", raw: "My\nApp", allowEmpty: false, wantErr: true},
		{name: "nul rejected", raw: "My\x00App", allowEmpty: false, wantErr: true},
		{name: "del rejected", raw: "My\x7fApp", allowEmpty: false, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeAuthenticatorName(tc.raw, tc.allowEmpty)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestBuildOTPAuthURL(t *testing.T) {
	_, err := buildOTPAuthURL("alice@example.com", "")
	require.Error(t, err)

	raw, err := buildOTPAuthURL("alice+tag@example.com", "JBSWY3DPEHPK3PXP")
	require.NoError(t, err)
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	require.Equal(t, "otpauth", parsed.Scheme)
	require.Equal(t, "totp", parsed.Host)
	require.Equal(t, "/"+totpIssuer+":alice+tag@example.com", parsed.Path)
	require.Equal(t, "JBSWY3DPEHPK3PXP", parsed.Query().Get("secret"))
	require.Equal(t, totpIssuer, parsed.Query().Get("issuer"))
	require.Equal(t, "SHA1", parsed.Query().Get("algorithm"))
	require.Equal(t, "6", parsed.Query().Get("digits"))
	require.Equal(t, "30", parsed.Query().Get("period"))
}

func TestSHA256HexDeterministic(t *testing.T) {
	a := sha256Hex("123456")
	b := sha256Hex("123456")
	c := sha256Hex("654321")
	require.Equal(t, a, b)
	require.NotEqual(t, a, c)
	require.Len(t, a, 64)
}
