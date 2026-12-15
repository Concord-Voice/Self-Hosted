package users_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChangePasswordLinkPreviewPolicyAbsentAssertionDoesNotCreateRow(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "linkpolicyabsentrotation")
	domains := legacyLinkPreviewSyncDomains()
	domains["link_preview_policy"] = map[string]interface{}{"expected_version": 0}

	w := ts.DoRequest("POST", urlUsersMePassword, changePasswordBody(user, domains), testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var body struct {
		SyncDomainVersions map[string]int `json:"sync_domain_versions"`
	}
	testhelpers.ParseJSON(t, w, &body)
	require.Contains(t, body.SyncDomainVersions, "link_preview_policy")
	assert.Equal(t, 0, body.SyncDomainVersions["link_preview_policy"])
	_, _, found := readLinkPreviewPolicy(t, ts, user.ID)
	assert.False(t, found, "a version-zero rotation must only verify absence")
}

func TestChangePasswordLinkPreviewPolicyPreserveMarkerLeavesCiphertextUntouched(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "linkpolicypreserverotation")
	seedLinkPreviewPolicy(t, ts, user.ID, linkPreviewPolicyOld, 5)
	domains := legacyLinkPreviewSyncDomains()
	domains["link_preview_policy"] = map[string]interface{}{"expected_version": 5}

	w := ts.DoRequest("POST", urlUsersMePassword, changePasswordBody(user, domains), testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var body struct {
		SyncDomainVersions map[string]int `json:"sync_domain_versions"`
	}
	testhelpers.ParseJSON(t, w, &body)
	assert.Equal(t, 5, body.SyncDomainVersions["link_preview_policy"])
	ciphertext, version, found := readLinkPreviewPolicy(t, ts, user.ID)
	require.True(t, found)
	assert.Equal(t, linkPreviewPolicyOld, ciphertext)
	assert.Equal(t, 5, version)
}

func TestChangePasswordLegacyOmissionRequiresPolicyAwareClient(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "linkpolicyomitalldomains")
	seedLinkPreviewPolicy(t, ts, user.ID, linkPreviewPolicyOld, 2)

	w := ts.DoRequest("POST", urlUsersMePassword, changePasswordBody(user, nil), testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())

	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	assert.Equal(t, "client_update_required", body["code"])
	assertPasswordUnchanged(t, ts, user)
}

func TestChangePasswordStaleLinkPreviewPolicyRollsBackEarlierDomainRotation(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "linkpolicystalepassword")
	seedSyncDomainRow(t, ts, "user_preferences", user.ID, prefsOldCiphertext, 3)
	seedLinkPreviewPolicy(t, ts, user.ID, linkPreviewPolicyOld, 4)
	domains := legacyLinkPreviewSyncDomains()
	domains["preferences"] = map[string]interface{}{
		"encrypted_data":   prefsNewCiphertext,
		"expected_version": 3,
	}
	domains["link_preview_policy"] = map[string]interface{}{
		"encrypted_data":   linkPreviewPolicyNew,
		"expected_version": 5,
	}

	w := ts.DoRequest("POST", urlUsersMePassword, changePasswordBody(user, domains), testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())

	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	assert.Equal(t, "sync_domain_version_conflict", body["code"])
	assert.Equal(t, "link_preview_policy", body["domain"])
	assert.Equal(t, float64(4), body["current_version"])
	assertPasswordUnchanged(t, ts, user)

	prefsCiphertext, prefsVersion, prefsFound := readSyncDomainRow(t, ts, "user_preferences", user.ID)
	require.True(t, prefsFound)
	assert.Equal(t, prefsOldCiphertext, prefsCiphertext)
	assert.Equal(t, 3, prefsVersion)
	policyCiphertext, policyVersion, policyFound := readLinkPreviewPolicy(t, ts, user.ID)
	require.True(t, policyFound)
	assert.Equal(t, linkPreviewPolicyOld, policyCiphertext)
	assert.Equal(t, 4, policyVersion)
}

func TestChangePasswordRejectsInvalidLinkPreviewPolicyRotationShape(t *testing.T) {
	cases := []struct {
		name   string
		policy interface{}
	}{
		{"explicit null", nil},
		{"missing version", map[string]interface{}{}},
		{"null version", map[string]interface{}{"expected_version": nil}},
		{"null ciphertext", map[string]interface{}{"expected_version": 1, "encrypted_data": nil}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := setupTS(t)
			user := ts.CreateTestUser(t, "linkpolicyinvalidrotation")
			domains := legacyLinkPreviewSyncDomains()
			domains["link_preview_policy"] = tc.policy

			w := ts.DoRequest("POST", urlUsersMePassword, changePasswordBody(user, domains), testhelpers.AuthHeaders(user.AccessToken))
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assertPasswordUnchanged(t, ts, user)
		})
	}
}

func TestChangePasswordRotatesMaximumSizedLinkPreviewPolicy(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "linkpolicymaxrotation")
	seedLinkPreviewPolicy(t, ts, user.ID, linkPreviewPolicyOld, 1)
	maximumCiphertext := strings.Repeat("A", 196_608)
	domains := legacyLinkPreviewSyncDomains()
	domains["link_preview_policy"] = map[string]interface{}{
		"encrypted_data":   maximumCiphertext,
		"expected_version": 1,
	}

	w := ts.DoRequest("POST", urlUsersMePassword, changePasswordBody(user, domains), testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var body struct {
		SyncDomainVersions map[string]int `json:"sync_domain_versions"`
	}
	testhelpers.ParseJSON(t, w, &body)
	assert.Equal(t, 2, body.SyncDomainVersions["link_preview_policy"])
	ciphertext, version, found := readLinkPreviewPolicy(t, ts, user.ID)
	require.True(t, found)
	assert.Equal(t, maximumCiphertext, ciphertext)
	assert.Equal(t, 2, version)
}
