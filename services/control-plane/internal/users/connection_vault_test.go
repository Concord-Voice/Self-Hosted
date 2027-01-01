package users

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validVaultCiphertext(size int) string {
	raw := make([]byte, size)
	for i := range raw {
		raw[i] = byte(i % 251)
	}
	return connectionVaultEnvelopePrefix + base64.StdEncoding.EncodeToString(raw)
}

func TestConnectionVaultCiphertextValidation(t *testing.T) {
	valid := validVaultCiphertext(28)
	assert.NoError(t, validateConnectionVaultCiphertext(valid))
	assert.NoError(t, validateConnectionVaultCiphertext(validVaultCiphertext(1024)))

	tests := []struct {
		name string
		data string
	}{
		{"empty", ""},
		{"missing b1 prefix", base64.StdEncoding.EncodeToString(make([]byte, 32))},
		{"wrong prefix", "m1:" + base64.StdEncoding.EncodeToString(make([]byte, 32))},
		{"newline inside payload", valid + "\n"},
		{"invalid base64", "b1:!!!not-base64!!!"},
		{"too short ciphertext", "b1:" + base64.StdEncoding.EncodeToString(make([]byte, 27))},
		{"oversize", "b1:" + strings.Repeat("A", connectionVaultMaxEncryptedDataBytes)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Error(t, validateConnectionVaultCiphertext(tc.data))
		})
	}

	t.Run("non-canonical base64", func(t *testing.T) {
		raw := make([]byte, 29)
		enc := []byte(base64.StdEncoding.EncodeToString(raw))
		// Flip an unused trailing bit before '=' padding so DecodeString accepts it
		// while canonical EncodeToString differs.
		enc[len(enc)-2] = 'B'
		payload := string(enc)
		decoded, err := base64.StdEncoding.DecodeString(payload)
		require.NoError(t, err)
		require.NotEqual(t, payload, base64.StdEncoding.EncodeToString(decoded))
		assert.Error(t, validateConnectionVaultCiphertext(connectionVaultEnvelopePrefix+payload))
	})
}

func TestConnectionVaultRequestDecodeAndValidate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	valid := validVaultCiphertext(32)

	t.Run("valid create request", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		body, _ := json.Marshal(map[string]any{"encrypted_data": valid, "expected_version": 0})
		c.Request = httptest.NewRequest(http.MethodPut, "/api/v1/users/me/connection-vault", bytes.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")

		req, err := decodeConnectionVaultRequest(c)
		require.NoError(t, err)
		norm, err := validateConnectionVaultRequest(req)
		require.NoError(t, err)
		assert.Equal(t, valid, norm.EncryptedData)
		assert.Equal(t, 0, norm.ExpectedVersion)
	})

	badBodies := []string{
		`{"encrypted_data":null,"expected_version":0}`,
		`{"encrypted_data":"` + valid + `","expected_version":null}`,
		`{"encrypted_data":"` + valid + `","expected_version":0,"extra":true}`,
		`{"encrypted_data":"` + valid + `"}`,
		`{"expected_version":0}`,
	}
	for _, raw := range badBodies {
		t.Run(raw, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPut, "/api/v1/users/me/connection-vault", strings.NewReader(raw))
			c.Request.Header.Set("Content-Type", "application/json")
			req, err := decodeConnectionVaultRequest(c)
			if err == nil {
				_, err = validateConnectionVaultRequest(req)
			}
			assert.Error(t, err)
		})
	}

	t.Run("negative expected_version rejected", func(t *testing.T) {
		v := -1
		_, err := validateConnectionVaultRequest(connectionVaultRequest{
			EncryptedData:   &valid,
			ExpectedVersion: &v,
		})
		assert.Error(t, err)
	})

	t.Run("max expected_version rejected on PUT to avoid overflow", func(t *testing.T) {
		v := connectionVaultMaxVersion
		_, err := validateConnectionVaultRequest(connectionVaultRequest{
			EncryptedData:   &valid,
			ExpectedVersion: &v,
		})
		assert.Error(t, err)
	})
}

func TestConnectionVaultParseDeleteExpectedVersion(t *testing.T) {
	v, err := parseDeleteExpectedVersion("1")
	require.NoError(t, err)
	assert.Equal(t, 1, v)

	v, err = parseDeleteExpectedVersion("2147483647")
	require.NoError(t, err)
	assert.Equal(t, connectionVaultMaxVersion, v)

	for _, bad := range []string{"", "0", "-1", "01", "abc", "2147483648", " 1"} {
		t.Run("bad_"+bad, func(t *testing.T) {
			_, err := parseDeleteExpectedVersion(bad)
			assert.Error(t, err)
		})
	}
}

func TestConnectionVaultSelfHostedRefused(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{instanceType: config.InstanceTypeSelfHosted}

	for _, tc := range []struct {
		name   string
		method string
		call   func(*gin.Context)
	}{
		{"GET", http.MethodGet, h.GetConnectionVault},
		{"PUT", http.MethodPut, h.UpdateConnectionVault},
		{"DELETE", http.MethodDelete, h.DeleteConnectionVault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(tc.method, "/api/v1/users/me/connection-vault", nil)
			tc.call(c)
			assert.Equal(t, http.StatusForbidden, w.Code)
			var body map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.Equal(t, "connection_vault_unavailable", body["code"])
		})
	}
}

func TestConnectionVaultChangePasswordSyncDomainsUnmarshalAndValidate(t *testing.T) {
	valid := validVaultCiphertext(40)
	base := func(extra string) string {
		return `{
			"preferences":{"expected_version":0},
			"saved_gifs":{"expected_version":0},
			"friend_organization":{"expected_version":0}` + extra + `}`
	}

	t.Run("omitted is valid for legacy client", func(t *testing.T) {
		var d changePasswordSyncDomains
		require.NoError(t, json.Unmarshal([]byte(base("")), &d))
		assert.Nil(t, d.ConnectionVault)
		assert.NoError(t, validateChangePasswordSyncDomains(&d))
	})

	t.Run("valid b1 rotation accepted", func(t *testing.T) {
		var d changePasswordSyncDomains
		raw := base(`,"connection_vault":{"expected_version":2,"encrypted_data":"` + valid + `"}`)
		require.NoError(t, json.Unmarshal([]byte(raw), &d))
		require.NotNil(t, d.ConnectionVault)
		assert.Equal(t, 2, d.ConnectionVault.ExpectedVersion)
		assert.NoError(t, validateChangePasswordSyncDomains(&d))
	})

	t.Run("verify-only preserve accepted", func(t *testing.T) {
		var d changePasswordSyncDomains
		raw := base(`,"connection_vault":{"expected_version":2}`)
		require.NoError(t, json.Unmarshal([]byte(raw), &d))
		assert.NoError(t, validateChangePasswordSyncDomains(&d))
	})

	t.Run("non-b1 ciphertext rejected", func(t *testing.T) {
		var d changePasswordSyncDomains
		raw := base(`,"connection_vault":{"expected_version":1,"encrypted_data":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `"}`)
		require.NoError(t, json.Unmarshal([]byte(raw), &d))
		assert.Error(t, validateChangePasswordSyncDomains(&d))
	})

	t.Run("null or missing version rejected", func(t *testing.T) {
		for _, extra := range []string{
			`,"connection_vault":null`,
			`,"connection_vault":{}`,
			`,"connection_vault":{"expected_version":1,"extra":1}`,
		} {
			var d changePasswordSyncDomains
			assert.Error(t, json.Unmarshal([]byte(base(extra)), &d))
		}
	})

	t.Run("connection vault domain rotation edge cases", func(t *testing.T) {
		assert.Error(t, validateConnectionVaultDomainRotation(&changePasswordDomainRotation{ExpectedVersion: -1}))
		assert.Error(t, validateConnectionVaultDomainRotation(&changePasswordDomainRotation{ExpectedVersion: connectionVaultMaxVersion + 1}))
		assert.Error(t, validateConnectionVaultDomainRotation(&changePasswordDomainRotation{ExpectedVersion: 0, EncryptedData: valid}))
	})
}

func TestConnectionVaultErrorHelpers(t *testing.T) {
	cause := assert.AnError
	opErr := connectionVaultOperation("update", cause)
	assert.Equal(t, "connection vault update failed", opErr.Error())
	assert.ErrorIs(t, opErr, cause)

	conflictErr := &connectionVaultVersionConflictError{CurrentVersion: 3}
	assert.Equal(t, "connection vault version conflict", conflictErr.Error())
}
