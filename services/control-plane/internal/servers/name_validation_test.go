package servers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateServerName(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "valid ascii", raw: "Concord Community", want: "Concord Community"},
		{name: "valid trimmed unicode", raw: "  Café Server 🚀  ", want: "Café Server 🚀"},
		{name: "min 3 runes", raw: "abc", want: "abc"},
		{name: "max 100 multibyte runes", raw: strings.Repeat("é", 100), want: strings.Repeat("é", 100)},
		{name: "cr rejected", raw: "Bad\rName", wantErr: true},
		{name: "lf rejected", raw: "Bad\nName", wantErr: true},
		{name: "crlf rejected", raw: "Bad\r\nName", wantErr: true},
		{name: "nul rejected", raw: "Bad\x00Name", wantErr: true},
		{name: "tab rejected", raw: "Bad\tName", wantErr: true},
		{name: "del rejected", raw: "Bad\x7fName", wantErr: true},
		{name: "nel u0085 rejected", raw: "Bad\u0085Name", wantErr: true},
		{name: "line separator u2028 rejected", raw: "Bad\u2028Name", wantErr: true},
		{name: "paragraph separator u2029 rejected", raw: "Bad\u2029Name", wantErr: true},
		{name: "empty rejected", raw: "", wantErr: true},
		{name: "whitespace only rejected", raw: "   ", wantErr: true},
		{name: "fewer than 3 runes rejected", raw: "ab", wantErr: true},
		{name: "fewer than 3 runes after trim rejected", raw: "  ab  ", wantErr: true},
		{name: "over 100 runes rejected", raw: strings.Repeat("a", 101), wantErr: true},
		{name: "invalid utf8 rejected", raw: "bad\xffname", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateServerName(tc.raw)
			if tc.wantErr {
				require.Error(t, err)
				require.Empty(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
