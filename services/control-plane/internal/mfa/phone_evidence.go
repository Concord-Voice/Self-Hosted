package mfa

import (
	"encoding/json"
	"log/slog"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
)

const (
	phoneDispatchFile   = "phone-dispatch.jsonl"
	phoneRefusalFile    = "phone-refusal.jsonl"
	permitFinishFailure = "phone_dispatch_permit_finish"
	providerRefused     = "phone_provider_rejected"
)

// The terminal record can be joined to one still-pending permit. Only emit
// it after the invocation has ended and the final removal attempt failed.
func (p *PhoneOperations) recordUnfinishedPermit(id string, revision int64) {
	at := time.Now().UTC()
	slog.Error("Phone dispatch permit not finished", "failure_class", permitFinishFailure)
	dispatch, err := uuid.Parse(id)
	if err != nil || dispatch.Version() != 4 || dispatch.Variant() != uuid.RFC4122 || dispatch.String() != id || revision <= 0 {
		phoneEvidenceUnavailable()
		return
	}
	line, err := json.Marshal(struct {
		Time       time.Time `json:"time"`
		Failure    string    `json:"failure_class"`
		DispatchID string    `json:"dispatch_id"`
		Revision   int64     `json:"revision"`
	}{at, permitFinishFailure, id, revision})
	if err != nil || p.writeEvidence == nil || p.writeEvidence(phoneDispatchFile, append(line, '\n')) != nil {
		phoneEvidenceUnavailable()
	}
}

// Refusals have their own file and size budget. Never include the dispatch
// reference, provider response text, destination, account or verification ID.
func (p *PhoneOperations) recordProviderRefusal(at time.Time, route config.PhoneMFARoute, rejection *phoneverify.Rejection) {
	slog.Warn("Phone provider refused a send", "failure_class", providerRefused)
	if (route != config.PhoneMFARouteText && route != config.PhoneMFARouteWhatsApp) || !rejection.Known() {
		phoneEvidenceUnavailable()
		return
	}
	line, err := json.Marshal(struct {
		Time    time.Time            `json:"time"`
		Failure string               `json:"failure_class"`
		Route   config.PhoneMFARoute `json:"route"`
		Reason  phoneverify.Reason   `json:"reason"`
		Code    int                  `json:"provider_code"`
	}{at.UTC(), providerRefused, route, rejection.Reason, rejection.Code})
	if err != nil || p.writeEvidence == nil || p.writeEvidence(phoneRefusalFile, append(line, '\n')) != nil {
		phoneEvidenceUnavailable()
	}
}

func phoneEvidenceUnavailable() {
	slog.Error("Phone dispatch evidence unavailable", "failure_class", "phone_dispatch_evidence_unavailable")
}
