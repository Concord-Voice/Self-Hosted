package cvnetoidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	consentKeyPrefix   = "cvnet_oidc_consent:"
	codeKeyPrefix      = "cvnet_oidc_code:"
	headerCacheControl = "Cache-Control"

	consentTTL  = 5 * time.Minute
	authCodeTTL = 60 * time.Second
	idTokenTTL  = 5 * time.Minute

	maxOIDCBodyBytes = 16 * 1024
)

// HandlerDeps configures the CVNet OIDC identity provider endpoints.
type HandlerDeps struct {
	Enabled               bool
	Issuer                string
	AuthorizationEndpoint string
	PairwiseSecret        []byte
	Store                 *Store
	DB                    *sql.DB
	Redis                 redis.Cmdable
	Log                   *logger.Logger
}

// Handler serves /api/v1/oidc/* endpoints. When Enabled is false, every route
// fails closed with 404 oidc_issuer_disabled.
type Handler struct {
	deps HandlerDeps
}

// NewHandler creates a Handler for the CVNet OIDC issuer.
func NewHandler(deps HandlerDeps) *Handler {
	deps.Issuer = strings.TrimRight(strings.TrimSpace(deps.Issuer), "/")
	return &Handler{deps: deps}
}

type consentTicketRecord struct {
	UserID        string   `json:"user_id"`
	SessionID     string   `json:"session_id"`
	ClientID      string   `json:"client_id"`
	RedirectURI   string   `json:"redirect_uri"`
	GrantedScopes []string `json:"granted_scopes"`
	State         string   `json:"state"`
	Nonce         string   `json:"nonce"`
	CodeChallenge string   `json:"code_challenge"`
}

type authCodeRecord struct {
	UserID        string   `json:"user_id"`
	ClientID      string   `json:"client_id"`
	RedirectURI   string   `json:"redirect_uri"`
	GrantedScopes []string `json:"granted_scopes"`
	Nonce         string   `json:"nonce"`
	CodeChallenge string   `json:"code_challenge"`
	AuthTime      int64    `json:"auth_time"`
}

type authorizePreviewRequest struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	ResponseType        string `json:"response_type"`
	Scope               string `json:"scope"`
	State               string `json:"state"`
	Nonce               string `json:"nonce"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Prompt              string `json:"prompt"`
	Request             string `json:"request"`
	RequestURI          string `json:"request_uri"`
}

type authorizeRequest struct {
	ConsentTicket string `json:"consent_ticket"`
	Approved      bool   `json:"approved"`
}

type oidcUserState struct {
	Email         sql.NullString
	EmailVerified bool
	Disabled      bool
}

func (h *Handler) ensureEnabled(c *gin.Context) bool {
	if h.deps.Enabled && h.deps.Store != nil && h.deps.DB != nil && h.deps.Redis != nil {
		return true
	}
	setNoStoreHeaders(c)
	c.JSON(http.StatusNotFound, gin.H{"error_code": "oidc_issuer_disabled"})
	return false
}

func setNoStoreHeaders(c *gin.Context) {
	c.Header(headerCacheControl, "no-store")
	c.Header("Pragma", "no-cache")
	c.Header("Referrer-Policy", "no-referrer")
}

// Discovery serves GET /api/v1/oidc/.well-known/openid-configuration.
func (h *Handler) Discovery(c *gin.Context) {
	if !h.ensureEnabled(c) {
		return
	}
	c.Header(headerCacheControl, "public, max-age=300")
	c.JSON(http.StatusOK, gin.H{
		"issuer":                                         h.deps.Issuer,
		"authorization_endpoint":                         h.deps.AuthorizationEndpoint,
		"token_endpoint":                                 h.deps.Issuer + "/token",
		"jwks_uri":                                       h.deps.Issuer + "/jwks",
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code"},
		"subject_types_supported":                        []string{"pairwise"},
		"id_token_signing_alg_values_supported":          []string{SigningAlgES384},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"scopes_supported":                               []string{"openid", "email"},
		"claims_supported":                               []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "jti", "email", "email_verified"},
		"authorization_response_iss_parameter_supported": true,
	})
}

// JWKS serves GET /api/v1/oidc/jwks with public ES384 signing keys only.
func (h *Handler) JWKS(c *gin.Context) {
	if !h.ensureEnabled(c) {
		return
	}
	set, err := h.deps.Store.PublicJWKS(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "jwks_unavailable"})
		return
	}
	c.Header(headerCacheControl, "public, max-age=300")
	c.JSON(http.StatusOK, set)
}

// AuthorizePreview serves POST /api/v1/oidc/authorize/preview for an
// authenticated CVNet user, returning server-computed consent details and a
// single-use consent_ticket bound to that user and session.
func (h *Handler) AuthorizePreview(c *gin.Context) {
	if !h.ensureEnabled(c) {
		return
	}
	setNoStoreHeaders(c)
	userID := c.GetString("user_id")
	sessionID := middleware.TokenSessionID(c)
	if userID == "" || sessionID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "authentication_required"})
		return
	}

	var req authorizePreviewRequest
	if !decodeBoundedJSON(c, &req) {
		return
	}
	client, scopes, ok := h.validateAuthorizePreview(c, &req)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	user, err := h.loadUserState(ctx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "authentication_required"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "user_lookup_failed"})
		return
	}
	if user.Disabled {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "account_disabled"})
		return
	}

	ticket := randomBase64URL(32)
	rec := consentTicketRecord{
		UserID:        userID,
		SessionID:     sessionID,
		ClientID:      client.ClientID,
		RedirectURI:   req.RedirectURI,
		GrantedScopes: scopes,
		State:         req.State,
		Nonce:         req.Nonce,
		CodeChallenge: req.CodeChallenge,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "internal_error"})
		return
	}
	if err := h.deps.Redis.Set(ctx, consentKeyPrefix+tokenDigestHex(ticket), raw, consentTTL).Err(); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error_code": "redis_unavailable"})
		return
	}

	var sharedEmail any
	if slices.Contains(scopes, "email") && client.AllowEmailClaim && user.EmailVerified && user.Email.Valid {
		sharedEmail = user.Email.String
	}
	c.JSON(http.StatusOK, gin.H{
		"consent_ticket": ticket,
		"client": gin.H{
			"client_id":         client.ClientID,
			"public_service_id": client.PublicServiceID.String(),
			"display_name":      client.DisplayName,
			"service_origin":    client.ServiceOrigin,
		},
		"granted_scopes": scopes,
		"shared_claims": gin.H{
			"pairwise_subject": true,
			"email":            sharedEmail,
		},
		"disclosure": gin.H{
			"cvnet_participates_in_auth":   true,
			"service_identified_to_cvnet":  true,
			"unlinkability_not_guaranteed": true,
			"cvnet_credentials_not_shared": true,
		},
	})
}

func (h *Handler) validateAuthorizePreview(c *gin.Context, req *authorizePreviewRequest) (*Client, []string, bool) {
	if req.Prompt == "none" || req.Request != "" || req.RequestURI != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "unsupported authorize parameter"})
		return nil, nil, false
	}
	if req.ResponseType != "code" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported_response_type"})
		return nil, nil, false
	}
	if req.CodeChallengeMethod != "S256" || !ValidatePKCEChallenge(req.CodeChallenge) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "valid S256 code_challenge required"})
		return nil, nil, false
	}
	if len(req.State) == 0 || len(req.State) > 256 || !ValidateNonce(req.Nonce) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "state and valid nonce required"})
		return nil, nil, false
	}

	client, err := h.deps.Store.GetClientByClientID(c.Request.Context(), req.ClientID)
	if errors.Is(err, ErrClientNotFound) || (err == nil && client.Status != ClientStatusActive) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_client"})
		return nil, nil, false
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error"})
		return nil, nil, false
	}
	if err := ValidateClientRedirect(client, req.RedirectURI); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "redirect_uri not permitted"})
		return nil, nil, false
	}
	scopes, ok := validateRequestedScopes(req.Scope, client.AllowEmailClaim)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_scope"})
		return nil, nil, false
	}
	return client, scopes, true
}

func validateRequestedScopes(raw string, allowEmail bool) ([]string, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return nil, false
	}
	hasOpenID := false
	hasEmail := false
	for _, s := range fields {
		switch s {
		case "openid":
			hasOpenID = true
		case "email":
			if !allowEmail {
				return nil, false
			}
			hasEmail = true
		default:
			return nil, false
		}
	}
	if !hasOpenID {
		return nil, false
	}
	out := []string{"openid"}
	if hasEmail {
		out = append(out, "email")
	}
	return out, true
}

// Authorize serves POST /api/v1/oidc/authorize. Consumes the single-use
// consent_ticket bound to the authenticated CVNet user and either returns an
// access_denied redirect or mints a 60s single-use authorization code.
func (h *Handler) Authorize(c *gin.Context) {
	if !h.ensureEnabled(c) {
		return
	}
	setNoStoreHeaders(c)
	userID := c.GetString("user_id")
	sessionID := middleware.TokenSessionID(c)
	if userID == "" || sessionID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "authentication_required"})
		return
	}
	var req authorizeRequest
	if !decodeBoundedJSON(c, &req) {
		return
	}
	if strings.TrimSpace(req.ConsentTicket) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	ctx := c.Request.Context()
	ticket, ok := h.consumeConsentTicket(ctx, c, req.ConsentTicket, userID, sessionID)
	if !ok {
		return
	}
	if !req.Approved {
		c.JSON(http.StatusOK, gin.H{
			"error":        "access_denied",
			"state":        ticket.State,
			"iss":          h.deps.Issuer,
			"redirect_uri": ticket.RedirectURI,
			"redirect_to":  appendQueryParams(ticket.RedirectURI, map[string]string{"error": "access_denied", "state": ticket.State, "iss": h.deps.Issuer}),
		})
		return
	}

	client, err := h.deps.Store.GetClientByClientID(ctx, ticket.ClientID)
	if err != nil || client.Status != ClientStatusActive {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_client"})
		return
	}
	if err := ValidateClientRedirect(client, ticket.RedirectURI); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "redirect_uri not permitted"})
		return
	}
	user, err := h.loadUserState(ctx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "authentication_required"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error"})
		return
	}
	if user.Disabled {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "account_disabled"})
		return
	}

	authTime := h.resolveAuthTime(c, userID, sessionID)
	code := randomBase64URL(32)
	codeRec := authCodeRecord{
		UserID:        userID,
		ClientID:      ticket.ClientID,
		RedirectURI:   ticket.RedirectURI,
		GrantedScopes: ticket.GrantedScopes,
		Nonce:         ticket.Nonce,
		CodeChallenge: ticket.CodeChallenge,
		AuthTime:      authTime.Unix(),
	}
	codeBytes, err := json.Marshal(codeRec)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error"})
		return
	}
	if err := h.deps.Redis.Set(ctx, codeKeyPrefix+tokenDigestHex(code), codeBytes, authCodeTTL).Err(); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"code":         code,
		"state":        ticket.State,
		"iss":          h.deps.Issuer,
		"redirect_uri": ticket.RedirectURI,
		"redirect_to":  appendQueryParams(ticket.RedirectURI, map[string]string{"code": code, "state": ticket.State, "iss": h.deps.Issuer}),
	})
}

var compareAndDeleteConsentScript = redis.NewScript(
	`if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) else return 0 end`,
)

func (h *Handler) consumeConsentTicket(ctx context.Context, c *gin.Context, rawTicket, userID, sessionID string) (consentTicketRecord, bool) {
	var ticket consentTicketRecord
	key := consentKeyPrefix + tokenDigestHex(rawTicket)
	raw, err := h.deps.Redis.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "invalid or expired consent ticket"})
		return ticket, false
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return ticket, false
	}
	if err := json.Unmarshal(raw, &ticket); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return ticket, false
	}
	if subtle.ConstantTimeCompare([]byte(ticket.UserID), []byte(userID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(ticket.SessionID), []byte(sessionID)) != 1 {
		c.JSON(http.StatusForbidden, gin.H{"error": "access_denied"})
		return ticket, false
	}
	deleted, err := compareAndDeleteConsentScript.Run(ctx, h.deps.Redis, []string{key}, raw).Int64()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return ticket, false
	}
	if deleted == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "invalid or expired consent ticket"})
		return ticket, false
	}
	return ticket, true
}

// Token serves POST /api/v1/oidc/token (RFC 6749 §4.1.3, public client + PKCE S256).
// Returns an inert, non-JWT opaque access_token with zero CVNet API privilege
// alongside the signed ES384 id_token.
func (h *Handler) Token(c *gin.Context) {
	if !h.ensureEnabled(c) {
		return
	}
	setNoStoreHeaders(c)
	if c.GetHeader("Authorization") != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_client"})
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxOIDCBodyBytes)
	if err := c.Request.ParseForm(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if c.PostForm("client_secret") != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_client"})
		return
	}
	if c.PostForm("grant_type") != "authorization_code" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported_grant_type"})
		return
	}

	code := c.PostForm("code")
	clientID := c.PostForm("client_id")
	redirectURI := c.PostForm("redirect_uri")
	verifier := c.PostForm("code_verifier")
	if code == "" || clientID == "" || redirectURI == "" || verifier == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}

	ctx := c.Request.Context()
	rec, ok := h.consumeAuthCode(ctx, c, code, clientID, redirectURI, verifier)
	if !ok {
		return
	}

	idToken, ok := h.mintTokenResponseIDToken(ctx, c, &rec)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"access_token": "cvnet_inert_" + randomBase64URL(32),
		"token_type":   "Bearer",
		"expires_in":   int(idTokenTTL.Seconds()),
		"scope":        strings.Join(rec.GrantedScopes, " "),
		"id_token":     idToken,
	})
}

func (h *Handler) consumeAuthCode(ctx context.Context, c *gin.Context, code, clientID, redirectURI, verifier string) (authCodeRecord, bool) {
	var rec authCodeRecord
	raw, err := h.deps.Redis.GetDel(ctx, codeKeyPrefix+tokenDigestHex(code)).Bytes()
	if errors.Is(err, redis.Nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant"})
		return rec, false
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return rec, false
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant"})
		return rec, false
	}
	if subtle.ConstantTimeCompare([]byte(rec.ClientID), []byte(clientID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(rec.RedirectURI), []byte(redirectURI)) != 1 ||
		!VerifyPKCEVerifier(verifier, rec.CodeChallenge) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant"})
		return rec, false
	}
	return rec, true
}

func (h *Handler) mintTokenResponseIDToken(ctx context.Context, c *gin.Context, rec *authCodeRecord) (string, bool) {
	client, err := h.deps.Store.GetClientByClientID(ctx, rec.ClientID)
	if err != nil || client.Status != ClientStatusActive {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_client"})
		return "", false
	}
	user, err := h.loadUserState(ctx, rec.UserID)
	if err != nil || user.Disabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant"})
		return "", false
	}
	sub, err := DerivePairwiseSubject(h.deps.PairwiseSecret, client.PairwiseSectorSalt, client.ClientID, rec.UserID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error"})
		return "", false
	}
	activeKey, err := h.deps.Store.ActiveSigningKey(ctx)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return "", false
	}
	now := time.Now().UTC()
	claims := IDTokenClaims{
		Issuer:    h.deps.Issuer,
		Subject:   sub,
		Audience:  client.ClientID,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(idTokenTTL).Unix(),
		AuthTime:  rec.AuthTime,
		Nonce:     rec.Nonce,
		JTI:       uuid.NewString(),
	}
	if slices.Contains(rec.GrantedScopes, "email") && client.AllowEmailClaim && user.EmailVerified && user.Email.Valid {
		verified := true
		claims.Email = user.Email.String
		claims.EmailVerified = &verified
	}
	idToken, err := SignIDToken(activeKey, claims)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error"})
		return "", false
	}
	return idToken, true
}

func (h *Handler) loadUserState(ctx context.Context, userID string) (oidcUserState, error) {
	var state oidcUserState
	err := h.deps.DB.QueryRowContext(ctx,
		`SELECT email, email_verified, disabled FROM users WHERE id = $1`, userID,
	).Scan(&state.Email, &state.EmailVerified, &state.Disabled)
	return state, err
}

func (h *Handler) resolveAuthTime(c *gin.Context, userID, sessionID string) time.Time {
	if authTime, ok := middleware.TokenAuthTime(c); ok && !authTime.IsZero() {
		return authTime.UTC()
	}
	var createdAt time.Time
	err := h.deps.DB.QueryRowContext(c.Request.Context(), `
		SELECT lf.created_at
		  FROM login_family_sids lfs
		  JOIN login_families lf ON lf.family_id = lfs.family_id
		 WHERE lfs.sid = $1 AND lf.user_id = $2
		 LIMIT 1`,
		sessionID, userID,
	).Scan(&createdAt)
	if err == nil && !createdAt.IsZero() {
		return createdAt.UTC()
	}
	return time.Now().UTC()
}

func decodeBoundedJSON(c *gin.Context, dst any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxOIDCBodyBytes)
	dec := json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return false
	}
	return true
}

func appendQueryParams(base string, params map[string]string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func tokenDigestHex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randomBase64URL(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
