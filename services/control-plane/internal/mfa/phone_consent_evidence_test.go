package mfa_test

import (
	"database/sql"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// consentRecord is one phone consent event as an auditor would read it.
type consentRecord struct {
	ID, Action, Route, IP, Application, Version, Grant string
	Number                                             string
	Linked                                             bool
	Deadline                                           sql.NullTime
}

func consentRecords(t *testing.T, ts *testhelpers.TestServer) []consentRecord {
	t.Helper()
	ring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, ts.Config.MFAEncryptionKeysRetired)
	require.NoError(t, err)
	rows, err := ts.DB.Query(`SELECT consent_id, action, route, COALESCE(host(ip_address),''), COALESCE(client_application,''),
			COALESCE(client_version,''), COALESCE(grant_consent_id::text,''), user_id IS NOT NULL, retained_until,
			phone_ciphertext, phone_nonce, COALESCE(encryption_key_version,0)
		FROM phone_mfa_consent_events ORDER BY captured_at, action`)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var records []consentRecord
	for rows.Next() {
		var r consentRecord
		var ciphertext, nonce []byte
		var version int
		require.NoError(t, rows.Scan(&r.ID, &r.Action, &r.Route, &r.IP, &r.Application, &r.Version, &r.Grant, &r.Linked, &r.Deadline,
			&ciphertext, &nonce, &version))
		if version > 0 {
			r.Number, err = ring.OpenConsentPhoneForTest(r.ID, ciphertext, nonce, version)
			require.NoError(t, err)
		}
		records = append(records, r)
	}
	require.NoError(t, rows.Err())
	return records
}

func consentHeaders(token, platform, version string) http.Header {
	headers := testhelpers.AuthHeaders(token)
	if platform != "" {
		headers.Set("X-Concord-Client-Platform", platform)
	}
	headers.Set("X-Concord-Client-Version", version)
	return headers
}

func TestPhoneConsentRecordsTheRequestAndTheNumber(t *testing.T) {
	provider := &recordingPhoneProvider{}
	host, port, roots, _ := captureVerificationEmail(t, false)
	ts := testhelpers.SetupTestServerWithPhoneVerificationProviderAndSMTP(t, provider, host, port, roots)
	user := ts.CreateTestUser(t, "phone-consent-record")
	secret, _ := enrollTOTP(t, ts, user)
	consent := map[string]any{"password": testPassword, "mfa_code": phoneSettingsTOTPCode(t, secret),
		"phone": "+14155550127", "route": "text", "consent_version": ts.Config.PhoneMFA.ConsentVersion, "consented": true}
	start := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", consent, consentHeaders(user.AccessToken, "", "1.2.3"))
	require.Equal(t, http.StatusCreated, start.Code, start.Body.String())
	assert.NotContains(t, start.Body.String(), "4155550127")
	var operation struct {
		ID string `json:"enrollment_id"`
	}
	testhelpers.ParseJSON(t, start, &operation)
	readyPhoneResend(t, ts, operation.ID)
	// A route added on a retry is a new consent, so it stores the number too.
	_, err := phoneReplica(t, ts, provider).RetryEnrollment(testhelpers.WithAccessIdentity(t.Context(), t, user), user.ID,
		testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String(), operation.ID, config.PhoneMFARouteWhatsApp, ts.Config.PhoneMFA.ConsentVersion)
	require.NoError(t, err)

	records := consentRecords(t, ts)
	require.Len(t, records, 2)
	assert.NotEmpty(t, records[0].IP)
	for i, want := range []consentRecord{
		{Route: "text", Application: "desktop", Version: "1.2.3"},
		{Route: "whatsapp"},
	} {
		assert.Equal(t, "grant", records[i].Action)
		assert.Equal(t, want.Route, records[i].Route)
		assert.Equal(t, want.Application, records[i].Application)
		assert.Equal(t, want.Version, records[i].Version)
		assert.Equal(t, "+14155550127", records[i].Number)
	}
}

func TestPhoneWithdrawalRecordsItsOwnRequestAndNamesTheGrant(t *testing.T) {
	for _, path := range []string{"/api/v1/mfa/phone/disable", "/api/v1/mfa/email-sms/disable"} {
		t.Run(path, func(t *testing.T) {
			ts, _, user, secret, _ := phoneRecoveryFixture(t, nil)
			withdraw := ts.DoRequest(http.MethodPost, path, map[string]any{"password": testPassword,
				"mfa_code": phoneSettingsTOTPCode(t, secret)}, consentHeaders(user.AccessToken, "ios", "2.0.1"))
			require.Less(t, withdraw.Code, 300, withdraw.Body.String())

			records := consentRecords(t, ts)
			require.Len(t, records, 2)
			grant, withdrawal := records[0], records[1]
			require.Equal(t, "withdraw", withdrawal.Action)
			assert.Equal(t, grant.ID, withdrawal.Grant)
			assert.Equal(t, "ios", withdrawal.Application)
			assert.Equal(t, "2.0.1", withdrawal.Version)
			assert.NotEmpty(t, withdrawal.IP)
			assert.Empty(t, withdrawal.Number, "only the grant holds the number")
			assert.Equal(t, "+14155550123", grant.Number, "the number stays readable after withdrawal")
			assert.False(t, grant.Linked)
			assert.False(t, grant.Deadline.Time.Before(withdrawal.Deadline.Time), "the number must outlive the link to it")
		})
	}
}

func TestPhoneConsentNumberSurvivesAccountDeletionUntilItsDeadline(t *testing.T) {
	ts, _, user, _, _ := phoneRecoveryFixture(t, nil)
	_, err := ts.DB.Exec(`DELETE FROM users WHERE id=$1`, user.ID)
	require.NoError(t, err)
	records := consentRecords(t, ts)
	require.Len(t, records, 1)
	assert.False(t, records[0].Linked)
	assert.True(t, records[0].Deadline.Valid)
	assert.Equal(t, "+14155550123", records[0].Number)

	_, err = ts.DB.Exec(`UPDATE phone_mfa_consent_events SET captured_at=clock_timestamp()-interval '2 days',
		retained_until=clock_timestamp()-interval '1 day'`)
	require.NoError(t, err)
	_, err = mfa.CleanupExpiredPhoneMFA(t.Context(), ts.DB, 10)
	require.NoError(t, err)
	assert.Empty(t, consentRecords(t, ts))
}
