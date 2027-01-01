package age

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const maxClaimBodyBytes = 16 << 10 // 16 KiB hard cap on claim/resync JSON payloads

var (
	errAlreadyDisabled      = errors.New("account already disabled")
	errProviderNotLinked    = errors.New("assurance provider not linked")
	errInvalidAssuranceSubj = errors.New("assurance subject hash mismatch")
)

// SessionDisconnector forcefully disconnects a user's live WebSocket sessions.
// Declared as an interface (satisfied by *websocket.Hub) to avoid an import cycle.
type SessionDisconnector interface {
	DisconnectUser(userID uuid.UUID)
	loginfamily.FamilyCloser
}

// VoiceNSFWEnforcer re-evaluates a user's live voice presence in NSFW channels
// after an age-verification claim revokes eligibility (#718).
type VoiceNSFWEnforcer interface {
	RecheckUserNSFW(userID string)
}

// Handler serves PUT /api/v1/age/claim (#1623, #61), POST /api/v1/age/resync (#61),
// GET /api/v1/age/status (#1763), and the static IP-blind GET /api/v1/age/policy (#60).
type Handler struct {
	db                *sql.DB
	redis             *redis.Client
	hub               SessionDisconnector
	log               *logger.Logger
	now               func() time.Time
	voiceNSFWEnforcer VoiceNSFWEnforcer
	level2VerifierURL string
	agePolicy         string
	policyJSON        []byte
}

// NewHandler builds the age-claim handler with the default fail-closed
// jurisdiction policy. now defaults to time.Now (overridable in tests).
func NewHandler(db *sql.DB, rdb *redis.Client, hub SessionDisconnector, log *logger.Logger) *Handler {
	return NewHandlerWithPolicy(db, rdb, hub, "", log)
}

// NewHandlerWithPolicy builds the age-claim handler and pre-marshals the
// static, IP-blind jurisdiction obligation policy once at startup.
func NewHandlerWithPolicy(db *sql.DB, rdb *redis.Client, hub SessionDisconnector, level2VerifierURL string, log *logger.Logger) *Handler {
	return &Handler{
		db:                db,
		redis:             rdb,
		hub:               hub,
		log:               log,
		now:               time.Now,
		level2VerifierURL: level2VerifierURL,
		agePolicy:         config.AgePolicyEnabled,
		policyJSON:        marshalPolicyJSONWithMode(level2VerifierURL, config.AgePolicyEnabled),
	}
}

// SetAgePolicy configures the deployment age policy and re-marshals the static
// GET /api/v1/age/policy payload at wiring time (never per-request).
func (h *Handler) SetAgePolicy(policy string) {
	if policy != config.AgePolicyDisabled {
		policy = config.AgePolicyEnabled
	}
	h.agePolicy = policy
	h.policyJSON = marshalPolicyJSONWithMode(h.level2VerifierURL, policy)
}

// SetVoiceNSFWEnforcer wires the enforcer used to evict ineligible live voice
// sessions when an age-verification claim revokes NSFW eligibility (#718).
func (h *Handler) SetVoiceNSFWEnforcer(e VoiceNSFWEnforcer) {
	h.voiceNSFWEnforcer = e
}

// claimRequest is the wire shape for v1 and v2 age claims. user_id is NEVER
// accepted from the body — it is taken from the authenticated context.
// Extra unknown outer JSON fields (such as legacy v1 unsigned assurance blocks)
// are intentionally ignored so v1 claims can never smuggle unsigned provenance.
type claimRequest struct {
	CanonicalVersion       int      `json:"canonical_version"`
	ValidAge               bool     `json:"valid_age"`
	NSFWAuth               bool     `json:"nsfw_auth"`
	JurisdictionObligation int      `json:"jurisdiction_obligation"`
	ObligationSources      []string `json:"obligation_sources"`
	Confidence             string   `json:"confidence"`
	ConflictFlag           bool     `json:"conflict_flag"`
	ClaimKind              string   `json:"claim_kind"`
	AssuranceProvider      string   `json:"assurance_provider"`
	AssuredDate            string   `json:"assured_date"`
	AssuranceSubHash       string   `json:"assurance_sub_hash"`
	AttestationDate        string   `json:"attestation_date"`
	Nonce                  string   `json:"nonce"`
	Timestamp              int64    `json:"timestamp"`
	KeyVersion             int      `json:"key_version"`
	ClientVersion          string   `json:"client_version"`
	Signature              string   `json:"signature"`
}

func (r claimRequest) toClaim(userID string) Claim {
	return Claim{
		CanonicalVersion:       r.CanonicalVersion,
		UserID:                 userID,
		ValidAge:               r.ValidAge,
		NSFWAuth:               r.NSFWAuth,
		JurisdictionObligation: r.JurisdictionObligation,
		ObligationSources:      r.ObligationSources,
		Confidence:             r.Confidence,
		ConflictFlag:           r.ConflictFlag,
		ClaimKind:              ClaimKind(r.ClaimKind),
		AssuranceProvider:      r.AssuranceProvider,
		AssuredDate:            r.AssuredDate,
		AssuranceSubHash:       r.AssuranceSubHash,
		AttestationDate:        r.AttestationDate,
		Nonce:                  r.Nonce,
		Timestamp:              r.Timestamp,
		KeyVersion:             r.KeyVersion,
		ClientVersion:          r.ClientVersion,
	}
}

type claimResponse struct {
	ValidAge               bool      `json:"valid_age"`
	NSFWAuth               bool      `json:"nsfw_auth"`
	JurisdictionObligation int       `json:"jurisdiction_obligation"`
	LastChange             time.Time `json:"last_change"`
	ClaimSource            string    `json:"claim_source"`
	AssuranceProvider      string    `json:"assurance_provider,omitempty"`
	ConflictFlag           bool      `json:"conflict_flag"`
	Changed                bool      `json:"changed"`
}

func fail(c *gin.Context, status int, code string) {
	c.JSON(status, gin.H{"error_code": code})
}

// SubmitClaim handles PUT /api/v1/age/claim (v1 backward-compatible + v2).
func (h *Handler) SubmitClaim(c *gin.Context) {
	h.handleClaimSubmission(c, ModeIngest)
}

// ResyncClaim handles POST /api/v1/age/resync (#61). Accepts only a v2 SSO
// assurance claim from the authoritative first provider.
func (h *Handler) ResyncClaim(c *gin.Context) {
	h.handleClaimSubmission(c, ModeResync)
}

func (h *Handler) handleClaimSubmission(c *gin.Context, mode ReconcileMode) {
	ctx := c.Request.Context()
	if h.agePolicy == config.AgePolicyDisabled {
		c.JSON(http.StatusConflict, gin.H{
			"error_code": "age_policy_disabled",
			"code":       "age_policy_disabled",
			"error":      "Age verification is disabled on this self-hosted instance",
		})
		return
	}

	// 1. authenticated user.
	userID := c.GetString("user_id")
	if userID == "" {
		fail(c, http.StatusUnauthorized, "unauthenticated")
		return
	}

	// 2. disabled-check FIRST (fail-closed). A disabled user can never write a claim.
	disabled, err := h.isDisabled(ctx, userID)
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if disabled {
		fail(c, http.StatusForbidden, "account_disabled")
		return
	}

	// 3. bounded JSON bind + field-shape validation.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxClaimBodyBytes)
	var req claimRequest
	if c.ShouldBindJSON(&req) != nil {
		fail(c, http.StatusBadRequest, "malformed")
		return
	}
	claim := req.toClaim(userID)
	if claim.Validate() != nil {
		fail(c, http.StatusBadRequest, "malformed")
		return
	}
	if mode == ModeResync && (claim.CanonicalVersion != CanonicalVersionV2 || claim.ClaimKind != ClaimKindAssurance) {
		fail(c, http.StatusBadRequest, "malformed")
		return
	}

	// 4. verify signature against the user's CURRENT key.
	pub, keyErr := LoadCurrentKey(ctx, h.db, userID, claim.KeyVersion)
	if handleKeyLoadError(c, keyErr) {
		return
	}
	if VerifySignature(pub, claim, req.Signature) != nil {
		fail(c, http.StatusUnprocessableEntity, "invalid_signature")
		return
	}

	// 5. timestamp + v2 claim-date window.
	now := h.now()
	if CheckTimestamp(now, claim.Timestamp) != nil || CheckClaimDates(now, claim) != nil {
		fail(c, http.StatusUnprocessableEntity, "stale_timestamp")
		return
	}

	// 6. single-use nonce (fail-closed).
	switch nonceErr := ClaimNonce(ctx, h.redis, userID, claim.Nonce); {
	case errors.Is(nonceErr, ErrReplayedNonce):
		fail(c, http.StatusConflict, "replayed_nonce")
		return
	case nonceErr != nil:
		fail(c, http.StatusServiceUnavailable, "unavailable")
		return
	}

	// 7. persist under user lock with Model A precedence (+ terminal disable if valid_age=false).
	outcome, persistErr := h.persistWithMode(ctx, claim, req.Signature, mode)
	if h.handlePersistError(c, persistErr) {
		return
	}

	claimSource := string(ClaimKindAttestation)
	if outcome.Next.HasAssurance() {
		claimSource = string(ClaimKindAssurance)
	}
	c.JSON(http.StatusOK, claimResponse{
		ValidAge:               outcome.Next.ValidAge,
		NSFWAuth:               outcome.Next.NSFWAuth,
		JurisdictionObligation: outcome.Next.JurisdictionObligation,
		LastChange:             outcome.Next.LastChange.UTC(),
		ClaimSource:            claimSource,
		AssuranceProvider:      outcome.Next.AssuranceProvider,
		ConflictFlag:           outcome.Next.ConflictFlag,
		Changed:                outcome.Changed,
	})
}

func handleKeyLoadError(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, ErrNoSigningKey):
		fail(c, http.StatusUnprocessableEntity, "no_signing_key")
		return true
	case errors.Is(err, ErrStaleKeyVersion):
		fail(c, http.StatusUnprocessableEntity, "stale_key_version")
		return true
	case errors.Is(err, ErrInvalidSignature):
		fail(c, http.StatusUnprocessableEntity, "invalid_signature")
		return true
	case err != nil:
		fail(c, http.StatusServiceUnavailable, "unavailable")
		return true
	default:
		return false
	}
}

func (h *Handler) handlePersistError(c *gin.Context, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, credepoch.ErrEpochMismatch):
		fail(c, http.StatusUnauthorized, "unauthenticated")
	case errors.Is(err, errAlreadyDisabled):
		fail(c, http.StatusForbidden, "account_disabled")
	case errors.Is(err, errProviderNotLinked):
		fail(c, http.StatusUnprocessableEntity, "provider_not_linked")
	case errors.Is(err, errInvalidAssuranceSubj):
		fail(c, http.StatusUnprocessableEntity, "invalid_assurance_subject")
	case errors.Is(err, ErrProviderMismatch):
		fail(c, http.StatusConflict, "provider_mismatch")
	case errors.Is(err, ErrStaleAssuranceDate):
		fail(c, http.StatusUnprocessableEntity, "stale_assurance_date")
	case errors.Is(err, ErrResyncRequiresAssurance):
		fail(c, http.StatusBadRequest, "malformed")
	default:
		h.log.Error("age: persist failed", "error", err)
		fail(c, http.StatusServiceUnavailable, "unavailable")
	}
	return true
}

// statusResponse is the wire shape for GET /api/v1/age/status. Identity-blind: it
// carries ONLY eligibility booleans and non-PII provenance metadata.
type statusResponse struct {
	Verified          bool       `json:"verified"`
	ValidAge          bool       `json:"valid_age"`
	NSFWAuth          bool       `json:"nsfw_auth"`
	ClaimSource       string     `json:"claim_source,omitempty"`
	AssuranceProvider string     `json:"assurance_provider,omitempty"`
	AssuredDate       *time.Time `json:"assured_date,omitempty"`
	LastChange        *time.Time `json:"last_change,omitempty"`
	ConflictFlag      *bool      `json:"conflict_flag,omitempty"`
}

// GetStatus handles GET /api/v1/age/status — the read-back companion to SubmitClaim.
func (h *Handler) GetStatus(c *gin.Context) {
	ctx := c.Request.Context()
	userID := c.GetString("user_id")
	if userID == "" {
		fail(c, http.StatusUnauthorized, "unauthenticated")
		return
	}

	var validAge, nsfwAuth, conflictFlag bool
	var assuranceProvider sql.NullString
	var assuredDate sql.NullTime
	var lastChange time.Time
	err := h.db.QueryRowContext(ctx,
		`SELECT valid_age, nsfw_auth, assurance_provider, assured_date, last_change, conflict_flag
		 FROM age_verification_records WHERE user_id = $1`,
		userID).Scan(&validAge, &nsfwAuth, &assuranceProvider, &assuredDate, &lastChange, &conflictFlag)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusOK, statusResponse{Verified: false})
		return
	}
	if err != nil {
		fail(c, http.StatusServiceUnavailable, "unavailable")
		return
	}

	claimSource := string(ClaimKindAttestation)
	if assuranceProvider.Valid && assuranceProvider.String != "" {
		claimSource = string(ClaimKindAssurance)
	}
	lc := lastChange.UTC()
	resp := statusResponse{
		Verified:     true,
		ValidAge:     validAge,
		NSFWAuth:     nsfwAuth,
		ClaimSource:  claimSource,
		LastChange:   &lc,
		ConflictFlag: &conflictFlag,
	}
	if assuranceProvider.Valid && assuranceProvider.String != "" {
		resp.AssuranceProvider = assuranceProvider.String
	}
	if assuredDate.Valid {
		ad := assuredDate.Time.UTC()
		resp.AssuredDate = &ad
	}
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) isDisabled(ctx context.Context, userID string) (bool, error) {
	n, err := h.redis.Exists(ctx, middleware.UserDisabledKey(userID)).Result()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// persist keeps the child-A 3-arg signature for existing characterization tests.
func (h *Handler) persist(ctx context.Context, claim Claim, sigB64 string) (time.Time, error) {
	outcome, err := h.persistWithMode(ctx, claim, sigB64, ModeIngest)
	if err != nil {
		return time.Time{}, err
	}
	return outcome.Next.LastChange, nil
}

func (h *Handler) persistWithMode(ctx context.Context, claim Claim, sigB64 string, mode ReconcileMode) (outcome ReconcileOutcome, err error) {
	incoming, err := signalFromClaim(claim, sigB64)
	if err != nil {
		return ReconcileOutcome{}, err
	}

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return ReconcileOutcome{}, err
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, loginfamily.NewError(loginfamily.ReasonSQLUnavailable, rollbackErr))
			outcome = ReconcileOutcome{}
		}
	}()

	id, err := uuid.Parse(claim.UserID)
	if err != nil {
		return ReconcileOutcome{}, loginfamily.NewError(loginfamily.ReasonAccessIdentity, err)
	}
	barrier, err := loginfamily.AcquireWriterBarrierTx(ctx, tx)
	if err != nil {
		return ReconcileOutcome{}, err
	}
	users, err := loginfamily.LockUsersTx(ctx, tx, barrier, []uuid.UUID{id}, loginfamily.UserNoKeyUpdate)
	if err != nil {
		return ReconcileOutcome{}, err
	}
	user, err := users.ForUser(id)
	if err != nil {
		return ReconcileOutcome{}, err
	}
	if err = guardRequestingFamilyTx(ctx, tx, id); err != nil {
		return ReconcileOutcome{}, err
	}

	var disabled bool
	if err = tx.QueryRowContext(ctx, `SELECT disabled FROM users WHERE id=$1`, id).Scan(&disabled); err != nil {
		return ReconcileOutcome{}, err
	}
	if disabled {
		return ReconcileOutcome{}, errAlreadyDisabled
	}

	if incoming.ClaimKind == ClaimKindAssurance {
		if err = verifySSOIdentityTx(ctx, tx, claim.UserID, claim.AssuranceProvider, claim.AssuranceSubHash); err != nil {
			return ReconcileOutcome{}, err
		}
	}

	existing, err := loadAgeRecordForUpdateTx(ctx, tx, claim.UserID)
	if err != nil {
		return ReconcileOutcome{}, err
	}
	outcome, err = Reconcile(existing, incoming, mode)
	if err != nil {
		return ReconcileOutcome{}, err
	}

	if !outcome.Changed {
		if err = tx.Commit(); err != nil {
			return ReconcileOutcome{}, err
		}
		return outcome, nil
	}

	var owners []loginfamily.DeliveryOwner
	if outcome.ShouldDisable {
		if owners, err = revokeForDisablementTx(ctx, tx, user); err != nil {
			return ReconcileOutcome{}, err
		}
	}

	lastChange, err := upsertAgeRecordTx(ctx, tx, claim.UserID, outcome.Next)
	if err != nil {
		return ReconcileOutcome{}, err
	}
	outcome.Next.LastChange = lastChange

	if outcome.ShouldDisable {
		if _, err = tx.ExecContext(ctx,
			`UPDATE users SET disabled=TRUE, disabled_reason='age_verification', disabled_at=NOW() WHERE id=$1`,
			claim.UserID); err != nil {
			return ReconcileOutcome{}, err
		}
	}

	if err = tx.Commit(); err != nil {
		return ReconcileOutcome{}, err
	}

	h.applyPostCommitEffects(ctx, claim.UserID, id, outcome, owners)
	return outcome, nil
}

func signalFromClaim(claim Claim, sigB64 string) (IncomingSignal, error) {
	in := IncomingSignal{
		ValidAge:               claim.ValidAge,
		NSFWAuth:               claim.NSFWAuth,
		JurisdictionObligation: claim.JurisdictionObligation,
		Signature:              sigB64,
		ClientVersion:          claim.ClientVersion,
		KeyVersion:             claim.KeyVersion,
		CanonicalVersion:       claim.CanonicalVersion,
	}
	if claim.CanonicalVersion == CanonicalVersion {
		// v1 claims ignore unsigned metadata and always classify as attestation-tier.
		in.ClaimKind = ClaimKindAttestation
		in.Confidence = ConfidenceLow
		in.ObligationSources = []string{}
		in.AttestationDate = time.Unix(claim.Timestamp, 0).UTC()
		return in, nil
	}

	in.ClaimKind = claim.ClaimKind
	in.ObligationSources = SortedUniqueSources(claim.ObligationSources)
	in.Confidence = claim.Confidence
	in.ConflictFlag = claim.ConflictFlag
	if claim.ClaimKind == ClaimKindAssurance {
		d, err := ParseClaimUTCDate(claim.AssuredDate)
		if err != nil {
			return IncomingSignal{}, err
		}
		in.AssuranceProvider = claim.AssuranceProvider
		in.AssuredDate = d.UTC()
		return in, nil
	}
	d, err := ParseClaimUTCDate(claim.AttestationDate)
	if err != nil {
		return IncomingSignal{}, err
	}
	in.AttestationDate = d.UTC()
	return in, nil
}

func verifySSOIdentityTx(ctx context.Context, tx *sql.Tx, userID, provider, gotSubHash string) error {
	if provider == "cvnet" {
		return errProviderNotLinked
	}
	var providerUserID string
	err := tx.QueryRowContext(ctx,
		`SELECT provider_user_id FROM user_sso_identities WHERE user_id = $1 AND provider = $2`,
		userID, provider).Scan(&providerUserID)
	if errors.Is(err, sql.ErrNoRows) {
		return errProviderNotLinked
	}
	if err != nil {
		return err
	}
	wantSubHash := ComputeAssuranceSubHash(provider, providerUserID)
	if subtle.ConstantTimeCompare([]byte(gotSubHash), []byte(wantSubHash)) != 1 {
		return errInvalidAssuranceSubj
	}
	return nil
}

func loadAgeRecordForUpdateTx(ctx context.Context, tx *sql.Tx, userID string) (StoredRecord, error) {
	var rec StoredRecord
	var sources pq.StringArray
	var assuranceSig, assuranceProv, attestationSig sql.NullString
	var assuredDate, attestationDate sql.NullTime
	err := tx.QueryRowContext(ctx, `
		SELECT valid_age, nsfw_auth, jurisdiction_obligation, obligation_sources,
		       confidence, conflict_flag, assurance_signature, assurance_provider,
		       assured_date, attestation_signature, attestation_date,
		       client_signature, client_version, signature_key_version,
		       canonical_version, last_change
		FROM age_verification_records
		WHERE user_id = $1
		FOR UPDATE`, userID).Scan(
		&rec.ValidAge, &rec.NSFWAuth, &rec.JurisdictionObligation, &sources,
		&rec.Confidence, &rec.ConflictFlag, &assuranceSig, &assuranceProv,
		&assuredDate, &attestationSig, &attestationDate,
		&rec.ClientSignature, &rec.ClientVersion, &rec.SignatureKeyVersion,
		&rec.CanonicalVersion, &rec.LastChange,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredRecord{Exists: false, ObligationSources: []string{}}, nil
	}
	if err != nil {
		return StoredRecord{}, err
	}
	rec.Exists = true
	rec.ObligationSources = SortedUniqueSources([]string(sources))
	rec.AssuranceSignature = assuranceSig.String
	rec.AssuranceProvider = assuranceProv.String
	rec.AttestationSignature = attestationSig.String
	if assuredDate.Valid {
		t := assuredDate.Time.UTC()
		rec.AssuredDate = &t
	}
	if attestationDate.Valid {
		t := attestationDate.Time.UTC()
		rec.AttestationDate = &t
	}
	return rec, nil
}

func upsertAgeRecordTx(ctx context.Context, tx *sql.Tx, userID string, rec StoredRecord) (time.Time, error) {
	var lastChange time.Time
	sources := SortedUniqueSources(rec.ObligationSources)
	err := tx.QueryRowContext(ctx, `
		INSERT INTO age_verification_records (
		  user_id, valid_age, nsfw_auth, jurisdiction_obligation,
		  obligation_sources, confidence, conflict_flag,
		  assurance_signature, assurance_provider, assured_date,
		  attestation_signature, attestation_date,
		  client_signature, client_version, signature_key_version,
		  canonical_version, last_change
		)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,NOW()
		WHERE NOT EXISTS (SELECT 1 FROM users WHERE id=$1 AND disabled=TRUE)
		ON CONFLICT (user_id) DO UPDATE SET
		  valid_age=$2, nsfw_auth=$3, jurisdiction_obligation=$4,
		  obligation_sources=$5, confidence=$6, conflict_flag=$7,
		  assurance_signature=$8, assurance_provider=$9, assured_date=$10,
		  attestation_signature=$11, attestation_date=$12,
		  client_signature=$13, client_version=$14, signature_key_version=$15,
		  canonical_version=$16, last_change=NOW()
		RETURNING last_change`,
		userID, rec.ValidAge, rec.NSFWAuth, rec.JurisdictionObligation,
		pq.Array(sources), normalizeConfidence(rec.Confidence), rec.ConflictFlag,
		nullableString(rec.AssuranceSignature), nullableString(rec.AssuranceProvider), nullableTime(rec.AssuredDate),
		nullableString(rec.AttestationSignature), nullableTime(rec.AttestationDate),
		rec.ClientSignature, rec.ClientVersion, rec.SignatureKeyVersion, rec.CanonicalVersion,
	).Scan(&lastChange)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, errAlreadyDisabled
	}
	if err != nil {
		return time.Time{}, err
	}
	return lastChange, nil
}

func nullableString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func nullableTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t.UTC(), Valid: true}
}

func (h *Handler) applyPostCommitEffects(ctx context.Context, userID string, id uuid.UUID, outcome ReconcileOutcome, owners []loginfamily.DeliveryOwner) {
	if outcome.ShouldDisable {
		h.applyCommittedDisablement(ctx, userID, id, owners)
	}
	if outcome.ShouldKickNSFW && h.hub != nil {
		h.hub.DisconnectUser(id)
	}
	if outcome.ShouldRecheckVoice && h.voiceNSFWEnforcer != nil {
		h.voiceNSFWEnforcer.RecheckUserNSFW(userID)
	}
}

func guardRequestingFamilyTx(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
	identity, ok := loginfamily.AccessIdentityFromContext(ctx)
	if !ok || identity.UserID != id {
		return credepoch.ErrEpochMismatch
	}
	if err := loginfamily.GuardLockedActorFamilyTx(ctx, tx, identity); err != nil {
		if errors.Is(err, loginfamily.ErrDenied) {
			return errors.Join(credepoch.ErrEpochMismatch, err)
		}
		return err
	}
	return nil
}

func revokeForDisablementTx(ctx context.Context, tx *sql.Tx, user loginfamily.UserAuthority) ([]loginfamily.DeliveryOwner, error) {
	targets, err := loginfamily.CaptureUserTargetsTx(ctx, tx, user, nil)
	if err != nil {
		return nil, err
	}
	revoked, err := loginfamily.RevokeFamiliesTx(ctx, tx, targets, loginfamily.AuthCause{Scope: loginfamily.ScopeUser, Reason: loginfamily.ReasonDisablement})
	if err != nil {
		return nil, err
	}
	return revoked.Owners, nil
}

func (h *Handler) applyCommittedDisablement(ctx context.Context, userID string, id uuid.UUID, owners []loginfamily.DeliveryOwner) {
	bgCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if setErr := h.redis.Set(bgCtx, middleware.UserDisabledKey(userID), "1", 0).Err(); setErr != nil {
		h.log.Error("age: denylist set failed", "error", setErr)
	}
	h.closeDisabledSessions(ctx, id, owners)
}

func (h *Handler) closeDisabledSessions(ctx context.Context, userID uuid.UUID, owners []loginfamily.DeliveryOwner) {
	if h.hub == nil {
		return
	}
	if len(owners) > 0 {
		err := loginfamily.CloseCommittedFamilies(ctx, h.db, h.hub, owners)
		if err == nil {
			return
		}
		h.log.Warn("age: exact family close failed; disconnecting user")
	}
	h.hub.DisconnectUser(userID)
}
