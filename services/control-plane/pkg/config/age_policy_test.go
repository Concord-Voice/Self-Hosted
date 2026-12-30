package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateAgeLevel2VerifierURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "empty", input: "", want: ""},
		{name: "whitespace only", input: "   \t\n ", want: ""},
		{name: "valid https fqdn", input: "https://verify.example.com/age", want: "https://verify.example.com/age"},
		{name: "valid with outer whitespace and query", input: "  https://verify.example.com/start?flow=age  ", want: "https://verify.example.com/start?flow=age"},
		{name: "http rejected", input: "http://verify.example.com/age", wantErr: true},
		{name: "javascript rejected", input: "javascript:alert(1)", wantErr: true},
		{name: "internal whitespace rejected", input: "https://verify.example.com/age check", wantErr: true},
		{name: "control char rejected", input: "https://verify.example.com/\nage", wantErr: true},
		{name: "non-ascii rejected", input: "https://vérify.example.com/age", wantErr: true},
		{name: "userinfo rejected", input: "https://user:pass@verify.example.com/age", wantErr: true}, //nolint:gosec // G101: synthetic URL testing userinfo rejection // pragma: allowlist secret; trufflehog:ignore -- synthetic URL, not a credential
		{name: "fragment rejected", input: "https://verify.example.com/age#step1", wantErr: true},
		{name: "localhost rejected", input: "https://localhost/age", wantErr: true},
		{name: "dot localhost rejected", input: "https://foo.localhost/age", wantErr: true},
		{name: "dot local rejected", input: "https://verify.local/age", wantErr: true},
		{name: "dot internal rejected", input: "https://verify.internal/age", wantErr: true},
		{name: "single label host rejected", input: "https://verifier/age", wantErr: true},
		{name: "leading dot host rejected", input: "https://.example.com/age", wantErr: true},
		{name: "trailing dot host rejected", input: "https://example.com./age", wantErr: true},
		{name: "ipv4 loopback rejected", input: "https://127.0.0.1/age", wantErr: true},
		{name: "ipv4 shorthand rejected", input: "https://127.1/age", wantErr: true},
		{name: "ipv4 octal rejected", input: "https://0177.0.0.1/age", wantErr: true},
		{name: "ipv4 hex rejected", input: "https://0x7f.0.0.1/age", wantErr: true},
		{name: "backslash rejected", input: "https://verify.example.com\\@evil.example/age", wantErr: true},
		{name: "ipv4 private rejected", input: "https://10.0.0.1/age", wantErr: true},
		{name: "ipv4 metadata rejected", input: "https://169.254.169.254/latest", wantErr: true},
		{name: "ipv6 loopback rejected", input: "https://[::1]/age", wantErr: true},
		{name: "invalid url syntax", input: "https://verify.example.com/%zz", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ValidateAgeLevel2VerifierURL(tc.input)
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "AGE_LEVEL2_VERIFIER_URL")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
