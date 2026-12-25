package mfa

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// OpenConsentPhoneForTest opens the number on a stored consent record.
func (k *Keyring) OpenConsentPhoneForTest(consentID string, ciphertext, nonce []byte, version int) (string, error) {
	return k.openConsentPhone(consentID, ciphertext, nonce, version)
}

func TestConsentPhoneOpensOnlyAsItsOwnRecord(t *testing.T) {
	ring, _ := phoneRekeyRings(t)
	const number = "+15555550100"
	consentID, userID := uuid.NewString(), uuid.NewString()
	ciphertext, nonce, version, err := ring.sealConsentPhone(consentID, number)
	require.NoError(t, err)
	opened, err := ring.openConsentPhone(consentID, ciphertext, nonce, version)
	require.NoError(t, err)
	assert.Equal(t, number, opened)

	_, err = ring.openConsentPhone(uuid.NewString(), ciphertext, nonce, version)
	require.ErrorIs(t, err, errPhoneCiphertext, "another record")
	for _, owner := range []string{userID, uuid.Nil.String()} {
		for _, enrollment := range []bool{false, true} {
			_, err = ring.openPhone(owner, consentID, enrollment, ciphertext, nonce, version)
			require.ErrorIs(t, err, errPhoneCiphertext, "a factor or a candidate")
		}
	}
	factor, factorNonce, version, err := ring.sealPhone(uuid.Nil.String(), consentID, false, number)
	require.NoError(t, err)
	_, err = ring.openConsentPhone(consentID, factor, factorNonce, version)
	require.ErrorIs(t, err, errPhoneCiphertext, "a factor is not a consent record")

	_, _, _, err = ring.sealConsentPhone("not-a-uuid", number)
	require.ErrorIs(t, err, errPhoneCiphertext)
	_, _, _, err = ring.sealConsentPhone(consentID, "555")
	require.ErrorIs(t, err, errPhoneCiphertext)
	_, err = ring.openConsentPhone("not-a-uuid", ciphertext, nonce, version)
	require.ErrorIs(t, err, errPhoneCiphertext)
}

func TestPhoneRequestSourceRecordsClaimsAsEvidence(t *testing.T) {
	for name, tc := range map[string]struct {
		platform, version, remote string
		web                       bool
		want                      phoneSource
		address                   string
	}{
		"desktop":              {"", "1.2.3", "192.0.2.7:1", false, phoneSource{"192.0.2.7", "192.0.2.7", "desktop", "1.2.3"}, "192.0.2.7"},
		"ios":                  {"ios", "1.2.3", "192.0.2.7:1", false, phoneSource{"192.0.2.7", "192.0.2.7", "ios", "1.2.3"}, "192.0.2.7"},
		"android, bad version": {"android", "one", "192.0.2.7:1", false, phoneSource{"192.0.2.7", "192.0.2.7", "android", ""}, "192.0.2.7"},
		"web without version":  {"", "", "192.0.2.7:1", true, phoneSource{"192.0.2.7", "192.0.2.7", "web", ""}, "192.0.2.7"},
		"unknown platform":     {"toaster", "1.2.3", "192.0.2.7:1", false, phoneSource{"192.0.2.7", "192.0.2.7", "", "1.2.3"}, "192.0.2.7"},
		"no claims":            {"", "", "[::ffff:192.0.2.7]:1", false, phoneSource{"192.0.2.7", "192.0.2.7", "", ""}, "192.0.2.7"},
		"ipv6":                 {"", "", "[2001:db8:5:6::7]:1", false, phoneSource{"2001:db8:5:6::7", "2001:db8:5:6::", "", ""}, "2001:db8:5:6::7"},
		"zoned address":        {"", "", "[fe80::1%eth0]:1", false, phoneSource{"", "unattributed", "", ""}, ""},
		"no address":           {"", "", "nowhere", false, phoneSource{"", "unattributed", "", ""}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			engine := gin.New()
			require.NoError(t, engine.SetTrustedProxies(nil))
			var got phoneSource
			engine.POST("/", func(c *gin.Context) {
				if tc.web {
					c.Set(middleware.WebClientOriginKey, true)
				}
			}, PhoneRequestSource, func(c *gin.Context) { got = phoneSourceFrom(c.Request.Context()) })
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.RemoteAddr = tc.remote
			req.Header.Set("X-Forwarded-For", "203.0.113.9")
			req.Header.Set(middleware.ClientPlatformHeader, tc.platform)
			req.Header.Set(middleware.ClientVersionHeader, tc.version)
			engine.ServeHTTP(httptest.NewRecorder(), req)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.address, got.address())
		})
	}
	assert.Equal(t, phoneSource{}, phoneSourceFrom(context.Background()))
}

func TestRekeyRewrapsConsentRecords(t *testing.T) {
	db, _, _, phone := seedPhoneRekeyFactor(t, true)
	oldRing, activeRing := phoneRekeyRings(t)
	insert := func(version int) string {
		consentID := uuid.NewString()
		ciphertext, nonce, _, err := oldRing.sealConsentPhone(consentID, phone)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO phone_mfa_consent_events
			(consent_id,destination_digest,action,route,consent_version,terms_url,privacy_url,retained_until,
				phone_ciphertext,phone_nonce,encryption_key_version)
			VALUES ($1,$2,'grant','text','v1','https://terms.test','https://privacy.test',clock_timestamp()+interval '1 day',$3,$4,$5)`,
			consentID, strings.Repeat("a", 64), ciphertext, nonce, version)
		require.NoError(t, err)
		return consentID
	}
	first, second := insert(1), insert(1)

	dry, err := RekeyPhoneFactors(context.Background(), db, activeRing, 1, true)
	require.NoError(t, err)
	assert.Equal(t, 1, dry.Scanned)
	assert.Equal(t, 2, dry.ConsentPending)
	assert.Equal(t, 3, dry.Pending)

	result, err := RekeyPhoneFactors(context.Background(), db, activeRing, 1, false)
	require.NoError(t, err)
	assert.Equal(t, 3, result.Rekeyed, "one factor and two records that belong to no account")
	assert.Zero(t, result.Pending)
	for _, consentID := range []string{first, second} {
		var ciphertext, nonce []byte
		var version int
		require.NoError(t, db.QueryRow(`SELECT phone_ciphertext,phone_nonce,encryption_key_version
			FROM phone_mfa_consent_events WHERE consent_id=$1`, consentID).Scan(&ciphertext, &nonce, &version))
		assert.Equal(t, activeRing.ActiveVersion(), version)
		opened, openErr := activeRing.openConsentPhone(consentID, ciphertext, nonce, version)
		require.NoError(t, openErr)
		assert.Equal(t, phone, opened)
	}

	lost := insert(3)
	result, err = RekeyPhoneFactors(context.Background(), db, activeRing, 10, false)
	require.NoError(t, err)
	assert.Equal(t, 1, result.ConsentPending)
	assert.Equal(t, 1, result.Pending, "the old key must stay while a record needs it")
	require.Len(t, result.Failed, 1)
	assert.Equal(t, lost, result.Failed[0].ConsentID)
	assert.Empty(t, result.Failed[0].FactorID)
}

// The rekey command runs before the consent migration during an upgrade.
func TestRekeyPhoneFactorsWorksBeforeTheConsentColumnsExist(t *testing.T) {
	_, _, factorID, _ := seedPhoneRekeyFactor(t, true)
	_, activeRing := phoneRekeyRings(t)
	owner := testdb.AdminDB(t)
	const schema = "phone_rekey_before_consent"
	drop := func() {
		_, err := owner.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`)
		require.NoError(t, err)
	}
	drop()
	t.Cleanup(drop)
	for _, statement := range []string{
		`CREATE SCHEMA ` + schema,
		`CREATE TABLE ` + schema + `.user_mfa_phone_factors (LIKE public.user_mfa_phone_factors INCLUDING ALL)`,
		`CREATE TABLE ` + schema + `.phone_mfa_operations (LIKE public.phone_mfa_operations INCLUDING ALL)`,
		`CREATE TABLE ` + schema + `.phone_mfa_consent_events (LIKE public.phone_mfa_consent_events)`,
		`ALTER TABLE ` + schema + `.phone_mfa_consent_events
			DROP COLUMN phone_ciphertext, DROP COLUMN phone_nonce, DROP COLUMN encryption_key_version`,
		`INSERT INTO ` + schema + `.user_mfa_phone_factors SELECT * FROM public.user_mfa_phone_factors`,
	} {
		_, err := owner.Exec(statement)
		require.NoError(t, err)
	}
	address, err := url.Parse(testdb.DatabaseURL())
	require.NoError(t, err)
	query := address.Query()
	query.Set("search_path", schema)
	address.RawQuery = query.Encode()
	old, err := sql.Open("postgres", address.String())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, old.Close()) })

	dry, err := RekeyPhoneFactors(t.Context(), old, activeRing, 10, true)
	require.NoError(t, err)
	assert.Equal(t, 1, dry.Pending)
	live, err := RekeyPhoneFactors(t.Context(), old, activeRing, 10, false)
	require.NoError(t, err)
	assert.Equal(t, 1, live.Rekeyed)
	assert.Zero(t, live.Pending)
	var version int
	require.NoError(t, old.QueryRow(`SELECT encryption_key_version FROM user_mfa_phone_factors WHERE factor_id=$1`, factorID).Scan(&version))
	assert.Equal(t, activeRing.ActiveVersion(), version)
}
