package age

import (
	"errors"
	"slices"
	"time"
)

// ReconcileMode selects between normal ingest (PUT /api/v1/age/claim) and
// explicit rate-limited manual resync (POST /api/v1/age/resync).
type ReconcileMode int

const (
	// ModeIngest enforces strict more-restrictive-wins within a tier.
	ModeIngest ReconcileMode = iota
	// ModeResync allows the authoritative first SSO provider to replace its
	// prior flags (including promoting nsfw_auth false -> true) when assured_date
	// is non-decreasing.
	ModeResync
)

// Precedence sentinel errors mapped by the handler to deterministic HTTP statuses.
var (
	ErrResyncRequiresAssurance = errors.New("resync requires an SSO assurance claim")
	ErrProviderMismatch        = errors.New("assurance provider does not match authoritative provider")
	ErrStaleAssuranceDate      = errors.New("assured_date is older than stored assurance")
)

// StoredRecord represents the existing age_verification_records row for a user.
type StoredRecord struct {
	Exists                 bool
	ValidAge               bool
	NSFWAuth               bool
	JurisdictionObligation int
	ObligationSources      []string
	Confidence             string
	ConflictFlag           bool
	AssuranceSignature     string
	AssuranceProvider      string
	AssuredDate            *time.Time
	AttestationSignature   string
	AttestationDate        *time.Time
	ClientSignature        string
	ClientVersion          string
	SignatureKeyVersion    int
	CanonicalVersion       int
	LastChange             time.Time
}

// HasAssurance reports whether an authoritative SSO assurance has been recorded.
func (r StoredRecord) HasAssurance() bool {
	return r.Exists && r.AssuranceProvider != ""
}

// IncomingSignal is the validated, signature-verified claim being reconciled.
type IncomingSignal struct {
	ClaimKind              ClaimKind
	ValidAge               bool
	NSFWAuth               bool
	JurisdictionObligation int
	ObligationSources      []string
	Confidence             string
	ConflictFlag           bool
	AssuranceProvider      string
	AssuredDate            time.Time
	AttestationDate        time.Time
	Signature              string
	ClientVersion          string
	KeyVersion             int
	CanonicalVersion       int
}

// ReconcileOutcome describes the deterministic next record state and side effects.
type ReconcileOutcome struct {
	Next               StoredRecord
	Changed            bool
	ShouldDisable      bool
	ShouldKickNSFW     bool
	ShouldRecheckVoice bool
}

// Reconcile applies the Model A precedence rules (#61) purely in memory.
func Reconcile(existing StoredRecord, incoming IncomingSignal, mode ReconcileMode) (ReconcileOutcome, error) {
	if mode == ModeResync && incoming.ClaimKind != ClaimKindAssurance {
		return ReconcileOutcome{}, ErrResyncRequiresAssurance
	}
	if !existing.Exists {
		return finalizeOutcome(existing, buildInitialRecord(incoming), true), nil
	}
	if !existing.HasAssurance() {
		if incoming.ClaimKind == ClaimKindAssurance {
			return finalizeOutcome(existing, overwriteWithAssurance(existing, incoming), true), nil
		}
		return reconcileAttestationPair(existing, incoming), nil
	}
	if incoming.ClaimKind == ClaimKindAttestation {
		// Rule 1 (Model A strict tier dominance): attestation never mutates an assured record.
		return ReconcileOutcome{Next: existing, Changed: false}, nil
	}
	if mode == ModeResync {
		return reconcileResync(existing, incoming)
	}
	return reconcileAssuranceIngest(existing, incoming), nil
}

func buildInitialRecord(in IncomingSignal) StoredRecord {
	rec := StoredRecord{
		Exists:                 true,
		ValidAge:               in.ValidAge,
		NSFWAuth:               in.NSFWAuth,
		JurisdictionObligation: in.JurisdictionObligation,
		ObligationSources:      SortedUniqueSources(in.ObligationSources),
		Confidence:             normalizeConfidence(in.Confidence),
		ConflictFlag:           in.ConflictFlag,
		ClientSignature:        in.Signature,
		ClientVersion:          in.ClientVersion,
		SignatureKeyVersion:    in.KeyVersion,
		CanonicalVersion:       in.CanonicalVersion,
	}
	if in.ClaimKind == ClaimKindAssurance {
		d := in.AssuredDate.UTC()
		rec.AssuranceProvider = in.AssuranceProvider
		rec.AssuredDate = &d
		rec.AssuranceSignature = in.Signature
	} else {
		d := in.AttestationDate.UTC()
		rec.AttestationDate = &d
		rec.AttestationSignature = in.Signature
	}
	return rec
}

// overwriteWithAssurance drops the attestation: an attestation can no longer
// change an assured record, so its date and signature have no further use.
func overwriteWithAssurance(existing StoredRecord, in IncomingSignal) StoredRecord {
	d := in.AssuredDate.UTC()
	return StoredRecord{
		Exists:                 true,
		ValidAge:               in.ValidAge,
		NSFWAuth:               in.NSFWAuth,
		JurisdictionObligation: in.JurisdictionObligation,
		ObligationSources:      SortedUniqueSources(in.ObligationSources),
		Confidence:             normalizeConfidence(in.Confidence),
		ConflictFlag:           in.ConflictFlag,
		AssuranceProvider:      in.AssuranceProvider,
		AssuredDate:            &d,
		AssuranceSignature:     in.Signature,
		ClientSignature:        in.Signature,
		ClientVersion:          in.ClientVersion,
		SignatureKeyVersion:    in.KeyVersion,
		CanonicalVersion:       in.CanonicalVersion,
		LastChange:             existing.LastChange,
	}
}

func reconcileAttestationPair(existing StoredRecord, in IncomingSignal) ReconcileOutcome {
	next, changed := mergeRestrictiveFields(existing, in)
	if existing.AttestationSignature == "" {
		changed = true
	}
	if !changed {
		return ReconcileOutcome{Next: existing, Changed: false}
	}
	d := in.AttestationDate.UTC()
	next.AttestationDate = &d
	next.AttestationSignature = in.Signature
	next.ClientSignature = in.Signature
	next.ClientVersion = in.ClientVersion
	next.SignatureKeyVersion = in.KeyVersion
	next.CanonicalVersion = in.CanonicalVersion
	return finalizeOutcome(existing, next, true)
}

func reconcileAssuranceIngest(existing StoredRecord, in IncomingSignal) ReconcileOutcome {
	next, changed := mergeRestrictiveFields(existing, in)
	if !changed {
		return ReconcileOutcome{Next: existing, Changed: false}
	}
	// Rule 2: assurance_provider always remains pinned to the first SSO provider.
	if in.AssuranceProvider == existing.AssuranceProvider {
		next.AssuranceSignature = in.Signature
		d := maxTime(existing.AssuredDate, in.AssuredDate)
		next.AssuredDate = &d
	}
	next.ClientSignature = in.Signature
	next.ClientVersion = in.ClientVersion
	next.SignatureKeyVersion = in.KeyVersion
	next.CanonicalVersion = in.CanonicalVersion
	return finalizeOutcome(existing, next, true)
}

func reconcileResync(existing StoredRecord, in IncomingSignal) (ReconcileOutcome, error) {
	if in.AssuranceProvider != existing.AssuranceProvider {
		return ReconcileOutcome{}, ErrProviderMismatch
	}
	// Rule 2 + Rule 4 (Model A): AssuredDate is pinned to the authoritative first
	// provider so a same-date or newer resync from that provider can re-establish
	// its own authoritative flags (bounded by the fail-closed 3/24h rate limit).
	inDate := in.AssuredDate.UTC()
	if existing.AssuredDate != nil && inDate.Before(existing.AssuredDate.UTC()) {
		return ReconcileOutcome{}, ErrStaleAssuranceDate
	}
	sources := SortedUniqueSources(in.ObligationSources)
	conf := normalizeConfidence(in.Confidence)
	fieldsChanged := existing.ValidAge != in.ValidAge ||
		existing.NSFWAuth != in.NSFWAuth ||
		existing.JurisdictionObligation != in.JurisdictionObligation ||
		!slices.Equal(SortedUniqueSources(existing.ObligationSources), sources) ||
		normalizeConfidence(existing.Confidence) != conf ||
		existing.ConflictFlag != in.ConflictFlag
	dateAdvanced := existing.AssuredDate == nil || inDate.After(existing.AssuredDate.UTC())
	if !fieldsChanged && !dateAdvanced {
		return ReconcileOutcome{Next: existing, Changed: false}, nil
	}
	next := overwriteWithAssurance(existing, in)
	return finalizeOutcome(existing, next, true), nil
}

func mergeRestrictiveFields(existing StoredRecord, in IncomingSignal) (StoredRecord, bool) {
	next := existing
	validAge := existing.ValidAge && in.ValidAge
	nsfwAuth := existing.NSFWAuth && in.NSFWAuth
	obligation := max(existing.JurisdictionObligation, in.JurisdictionObligation)
	sources := unionSorted(existing.ObligationSources, in.ObligationSources)
	disagreed := existing.ValidAge != in.ValidAge || existing.NSFWAuth != in.NSFWAuth
	conflict := existing.ConflictFlag || in.ConflictFlag || disagreed
	conf := mergeConfidence(existing.Confidence, in.Confidence, conflict)

	changed := existing.ValidAge != validAge ||
		existing.NSFWAuth != nsfwAuth ||
		existing.JurisdictionObligation != obligation ||
		!slices.Equal(SortedUniqueSources(existing.ObligationSources), sources) ||
		normalizeConfidence(existing.Confidence) != conf ||
		existing.ConflictFlag != conflict

	next.ValidAge = validAge
	next.NSFWAuth = nsfwAuth
	next.JurisdictionObligation = obligation
	next.ObligationSources = sources
	next.ConflictFlag = conflict
	next.Confidence = conf
	return next, changed
}

func finalizeOutcome(existing, next StoredRecord, changed bool) ReconcileOutcome {
	shouldDisable := changed && !next.ValidAge
	shouldKickNSFW := changed && next.ValidAge && !next.NSFWAuth && (!existing.Exists || existing.NSFWAuth)
	return ReconcileOutcome{
		Next:               next,
		Changed:            changed,
		ShouldDisable:      shouldDisable,
		ShouldKickNSFW:     shouldKickNSFW,
		ShouldRecheckVoice: shouldDisable || shouldKickNSFW,
	}
}

func normalizeConfidence(c string) string {
	if isValidConfidence(c) {
		return c
	}
	return ConfidenceLow
}

func confidenceRank(c string) int {
	switch normalizeConfidence(c) {
	case ConfidenceHigh:
		return 2
	case ConfidenceMedium:
		return 1
	default:
		return 0
	}
}

func mergeConfidence(a, b string, conflict bool) string {
	if conflict {
		return ConfidenceLow
	}
	if confidenceRank(a) <= confidenceRank(b) {
		return normalizeConfidence(a)
	}
	return normalizeConfidence(b)
}

func unionSorted(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return []string{}
	}
	combined := make([]string, 0, len(a)+len(b))
	combined = append(combined, a...)
	combined = append(combined, b...)
	slices.Sort(combined)
	return slices.Compact(combined)
}

func maxTime(existing *time.Time, incoming time.Time) time.Time {
	inUTC := incoming.UTC()
	if existing == nil || inUTC.After(existing.UTC()) {
		return inUTC
	}
	return existing.UTC()
}
