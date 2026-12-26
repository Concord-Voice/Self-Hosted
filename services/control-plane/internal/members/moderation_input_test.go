package members

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateModerationReason(t *testing.T) {
	cases := []struct {
		name    string
		reason  string
		wantErr bool
	}{
		{"empty", "", false},
		{"plain", "ok", false},
		{"allowed whitespace", "line1\nline2\r\n\tx", false},
		{"only newlines", "\n\n", false},
		{"nul", "a\x00b", true},
		{"soh", "\x01", true},
		{"us", "\x1f", true},
		{"esc", "\x1b[31m", true},
		{"del", "a\x7fb", true},
		{"c1_nel", "a\u0085b", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateModerationReason(tc.reason)
			if tc.wantErr {
				assert.ErrorIs(t, err, errInvalidReason)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestTimeoutDuration(t *testing.T) {
	cases := []struct {
		seconds int64
		want    time.Duration
		ok      bool
	}{
		{59, 0, false},
		{60, 60 * time.Second, true},
		{604800, 604800 * time.Second, true},
		{604801, 0, false},
		{-1, 0, false},
		{math.MaxInt64, 0, false},
		{math.MaxInt64/1_000_000_000 + 1, 0, false},
	}
	for _, tc := range cases {
		got, ok := timeoutDuration(tc.seconds)
		assert.Equal(t, tc.ok, ok, "seconds=%d", tc.seconds)
		assert.Equal(t, tc.want, got, "seconds=%d", tc.seconds)
	}
}

func TestReasonBindingCountsRunes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	bind := func(reason string) error {
		body, err := json.Marshal(TimeoutMemberRequest{DurationSeconds: 60, Reason: reason})
		require.NoError(t, err)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		var req TimeoutMemberRequest
		return c.ShouldBindJSON(&req)
	}

	require.NoError(t, bind(strings.Repeat("é", 512)))

	err := bind(strings.Repeat("é", 513))
	require.Error(t, err)
	var verr validator.ValidationErrors
	assert.ErrorAs(t, err, &verr)
}
