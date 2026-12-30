package mfa

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SetPhoneEvidenceWriterForTest replaces the restricted evidence sink for an
// external-package test. It is deliberately available only while tests build.
func SetPhoneEvidenceWriterForTest(p *PhoneOperations, w func(name string, line []byte) error) {
	p.writeEvidence = w
}

type phoneDispatchEvidence struct {
	Time         string `json:"time"`
	FailureClass string `json:"failure_class"`
	DispatchID   string `json:"dispatch_id"`
	Revision     int64  `json:"revision"`
}

type phoneRefusalEvidence struct {
	Time         string `json:"time"`
	FailureClass string `json:"failure_class"`
	Reason       string `json:"reason"`
	ProviderCode int    `json:"provider_code"`
	Route        string `json:"route"`
}

func evidenceCollector(lines *[][]byte) func(string, []byte) error {
	return func(_ string, line []byte) error {
		*lines = append(*lines, append([]byte(nil), line...))
		return nil
	}
}

func TestRecordUnfinishedPermitWritesOnlyCanonicalEvidence(t *testing.T) {
	var lines [][]byte
	p := &PhoneOperations{writeEvidence: evidenceCollector(&lines)}
	id := uuid.NewString()
	p.recordUnfinishedPermit(id, 17)
	require.Len(t, lines, 1)
	assert.True(t, bytes.HasSuffix(lines[0], []byte("\n")))

	var got phoneDispatchEvidence
	require.NoError(t, json.Unmarshal(lines[0], &got))
	assert.Equal(t, "phone_dispatch_permit_finish", got.FailureClass)
	assert.Equal(t, id, got.DispatchID)
	assert.EqualValues(t, 17, got.Revision)
	parsed, err := time.Parse(time.RFC3339Nano, got.Time)
	require.NoError(t, err)
	assert.Equal(t, time.UTC, parsed.Location())
	assert.JSONEq(t, `{"time":"`+got.Time+`","failure_class":"phone_dispatch_permit_finish","dispatch_id":"`+id+`","revision":17}`, string(lines[0]))
}

func TestRecordUnfinishedPermitRejectsInvalidCoordinates(t *testing.T) {
	for name, tc := range map[string]struct {
		id       string
		revision int64
	}{
		"noncanonical UUID": {id: "6ba7b810-9dad-11d1-80b4-00c04fd430c8", revision: 1},
		"revision zero":     {id: uuid.NewString(), revision: 0},
		"negative revision": {id: uuid.NewString(), revision: -1},
	} {
		t.Run(name, func(t *testing.T) {
			var lines [][]byte
			p := &PhoneOperations{writeEvidence: evidenceCollector(&lines)}
			p.recordUnfinishedPermit(tc.id, tc.revision)
			assert.Empty(t, lines)
		})
	}
}

func TestRecordProviderRefusalWritesOnlyCanonicalEvidence(t *testing.T) {
	var lines [][]byte
	p := &PhoneOperations{writeEvidence: evidenceCollector(&lines)}
	at := time.Date(2026, time.December, 26, 17, 4, 5, 123456789, time.UTC)
	p.recordProviderRefusal(at, config.PhoneMFARouteText, &phoneverify.Rejection{Reason: phoneverify.ReasonNumberUnsupported, Code: 60205})
	require.Len(t, lines, 1)
	assert.True(t, bytes.HasSuffix(lines[0], []byte("\n")))

	var got phoneRefusalEvidence
	require.NoError(t, json.Unmarshal(lines[0], &got))
	assert.Equal(t, at.Format(time.RFC3339Nano), got.Time)
	assert.Equal(t, "phone_provider_rejected", got.FailureClass)
	assert.Equal(t, "phone_number_unsupported", got.Reason)
	assert.Equal(t, 60205, got.ProviderCode)
	assert.Equal(t, "text", got.Route)
	assert.JSONEq(t, `{"time":"2026-12-26T17:04:05.123456789Z","failure_class":"phone_provider_rejected","reason":"phone_number_unsupported","provider_code":60205,"route":"text"}`, string(lines[0]))
}

func TestRecordProviderRefusalRejectsInvalidClassification(t *testing.T) {
	for name, tc := range map[string]struct {
		route     config.PhoneMFARoute
		rejection *phoneverify.Rejection
	}{
		"unknown route":         {route: "voice", rejection: &phoneverify.Rejection{Reason: phoneverify.ReasonNumberUnsupported, Code: 60205}},
		"unknown provider code": {route: config.PhoneMFARouteText, rejection: &phoneverify.Rejection{Reason: phoneverify.ReasonNumberUnsupported, Code: 99999}},
		"mismatched reason":     {route: config.PhoneMFARouteText, rejection: &phoneverify.Rejection{Reason: phoneverify.ReasonRouteUnavailable, Code: 60205}},
	} {
		t.Run(name, func(t *testing.T) {
			var lines [][]byte
			p := &PhoneOperations{writeEvidence: evidenceCollector(&lines)}
			p.recordProviderRefusal(time.Now().UTC(), tc.route, tc.rejection)
			assert.Empty(t, lines)
		})
	}
}

func TestPhoneEvidenceSinkFailureUsesFixedWarningOnly(t *testing.T) {
	logged := captureDefaultLog(t)
	privateBackendError := errors.New("credential=phone-evidence-private")
	p := &PhoneOperations{writeEvidence: func(string, []byte) error { return privateBackendError }}
	p.recordUnfinishedPermit(uuid.NewString(), 1)
	p.recordProviderRefusal(time.Now().UTC(), config.PhoneMFARouteText, &phoneverify.Rejection{Reason: phoneverify.ReasonNumberUnsupported, Code: 60205})
	line := logged.String()
	assert.Contains(t, line, "failure_class=phone_dispatch_evidence_unavailable")
	assert.NotContains(t, line, privateBackendError.Error())
	assert.NotContains(t, line, "error=")
	assert.NotContains(t, line, "dispatch_id=")
	assert.NotContains(t, line, "provider_code=")
}
