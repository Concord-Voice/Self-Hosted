package erasurehistory

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	lf "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

const previewLifetime = 10 * time.Minute
const reviewLifetime = 15 * time.Minute

// The manifest is private. Never serialize it into an API response. The
// revision vector protects authorship and context-set changes as well as
// existing rooms. The zero UUID covers indirect authorization inputs.
type manifest struct {
	Snapshot   Snapshot
	Generation uuid.UUID
	Revisions  map[uuid.UUID]int64
	Decisions  []Decision
	PreviewID  string
}

type identity struct {
	user, family uuid.UUID
	binding      []byte
	recipient    string
	verified     bool
}

func (s *Service) available() bool {
	if s == nil || s.DB == nil || s.Authority == nil || s.Qualify == nil {
		return false
	}
	c := s.Contract
	u, err := url.Parse(c.PolicyURL)
	return c.Realm != "" && c.Operator != "" && c.DisclosureVersion != "" && c.CapabilityVersion == "2" && len(c.Key) >= 32 && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

func fixedLosses() []string { return []string{"account", "profile", "access", "activity_history"} }

func randomSecret() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (s *Service) mac(purpose string, values ...any) []byte {
	h := hmac.New(sha256.New, s.Contract.Key)
	// Domains and tuple boundaries are unambiguous, including operator text.
	encoder := json.NewEncoder(h)
	if err := encoder.Encode(purpose); err != nil {
		panic(err)
	}
	for _, v := range values {
		if err := encoder.Encode(v); err != nil {
			panic(err)
		}
	}
	return h.Sum(nil)
}

func (s *Service) actor(ctx context.Context, a lf.AccessIdentity) (identity, error) {
	if !s.available() {
		return identity{}, ErrUnavailable
	}
	g, err := lf.ResolveVerifiedAccess(ctx, s.DB, a)
	if err != nil {
		if errors.Is(err, lf.ErrDenied) {
			return identity{}, ErrUnauthorized
		}
		return identity{}, ErrUnavailable
	}
	return identity{user: g.UserID, family: g.FamilyID}, nil
}

func (s *Service) bind(ctx context.Context, tx *sql.Tx, a lf.AccessIdentity, x *identity) error {
	var recipient sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT email, email_verified OR email IS NULL FROM users WHERE id=$1 AND NOT disabled`, a.UserID).Scan(&recipient, &x.verified)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return ErrUnavailable
	}
	x.recipient = recipient.String
	c := s.Contract
	x.binding = s.mac("identity", c.Realm, c.Operator, c.PolicyURL, c.CapabilityVersion, c.DisclosureVersion, a.UserID, x.family, a.CredentialEpoch, x.recipient, x.verified)
	return nil
}

func domains(user uuid.UUID, snap Snapshot) []string {
	ids := make([]string, 0, 2+len(snap.Contexts))
	ids = append(ids, uuid.Nil.String(), user.String())
	for _, c := range snap.Contexts {
		ids = append(ids, c.ID.String())
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// All missing counters are materialized at preparation, outside the
// admission lock. A new domain cannot slip through a FOR UPDATE gap.
func vector(ctx context.Context, tx *sql.Tx, ids []string, lock bool) (uuid.UUID, map[uuid.UUID]int64, error) {
	var generation uuid.UUID
	sentinel := "SELECT generation FROM erasure_history_tracking WHERE id"
	query := `SELECT domain_id, revision FROM erasure_history_revisions
 WHERE domain_id=ANY($1::uuid[]) ORDER BY domain_id`
	if lock {
		sentinel += " FOR SHARE"
		query += " FOR UPDATE"
	}
	if err := tx.QueryRowContext(ctx, sentinel).Scan(&generation); err != nil {
		return generation, nil, ErrUnavailable
	}
	rows, err := tx.QueryContext(ctx, query, pq.Array(ids))
	if err != nil {
		return generation, nil, ErrUnavailable
	}
	defer func() { _ = rows.Close() }()
	v := make(map[uuid.UUID]int64, len(ids))
	for rows.Next() {
		var id uuid.UUID
		var revision int64
		if err = rows.Scan(&id, &revision); err != nil {
			return generation, nil, ErrUnavailable
		}
		v[id] = revision
	}
	if rows.Err() != nil {
		return generation, nil, ErrUnavailable
	}
	if lock && len(v) != len(ids) {
		return generation, nil, ErrConflict
	}
	for _, id := range ids {
		k := uuid.MustParse(id)
		if _, ok := v[k]; !ok {
			v[k] = 0
		}
	}
	return generation, v, nil
}

func (s *Service) inventory(ctx context.Context, tx *sql.Tx, x identity) (manifest, string, error) {
	if !x.verified && s.Mailer == nil {
		return manifest{}, "", ErrUnavailable
	}
	snap, err := ResolveContexts(ctx, tx, x.user)
	if err != nil {
		return manifest{}, "", err
	}
	if len(snap.Contexts) > MaxContexts {
		return manifest{}, "", ErrUnavailable
	}
	generation, v, err := vector(ctx, tx, domains(x.user, snap), false)
	if err != nil {
		return manifest{}, "", err
	}
	m := manifest{Snapshot: snap, Generation: generation, Revisions: v, Decisions: []Decision{}}
	decisions, err := buildInventoryDecisions(snap)
	if err != nil {
		return manifest{}, "", err
	}
	m.Decisions = decisions
	if len(snap.Blockers) == 0 {
		if err = checkFormats(ctx, tx, x.user); err != nil {
			return manifest{}, "", err
		}
		if err = s.Qualify(ctx, tx, x.user, snap); err != nil {
			return manifest{}, "", err
		}
	}
	return m, hex.EncodeToString(s.mac("scope", x.binding, m)), nil
}

func buildInventoryDecisions(snap Snapshot) ([]Decision, error) {
	decisions := []Decision{}
	for _, c := range snap.Contexts {
		switch c.Effect {
		case "retire":
			decisions = append(decisions, Decision{ContextID: c.ID, Revision: c.Revision})
		case "transfer":
			if len(snap.Blockers) == 0 {
				return nil, ErrConflict
			}
		case "survive":
		default:
			if len(snap.Blockers) == 0 {
				return nil, ErrUnavailable
			}
		}
	}
	slices.SortFunc(decisions, func(a, b Decision) int { return strings.Compare(a.ContextID.String(), b.ContextID.String()) })
	return decisions, nil
}

func (s *Service) previewID(rev string, expires int64) string {
	return strconv.FormatInt(expires, 10) + "." + base64.RawURLEncoding.EncodeToString(s.mac("preview", rev, expires))
}
func (s *Service) fresh(p PrepareRequest) bool {
	raw, _, ok := strings.Cut(p.PreviewID, ".")
	expiry, err := strconv.ParseInt(raw, 10, 64)
	return ok && err == nil && expiry > time.Now().Unix() && hmac.Equal([]byte(p.PreviewID), []byte(s.previewID(p.Revision, expiry))) && p.CapabilityVersion == s.Contract.CapabilityVersion && p.DisclosureVersion == s.Contract.DisclosureVersion
}

// Preview reports the current scope and available choices without preparing an operation.
func (s *Service) Preview(ctx context.Context, a lf.AccessIdentity) (Preview, error) {
	x, err := s.actor(ctx, a)
	if err != nil {
		return Preview{}, err
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return Preview{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bind(ctx, tx, a, &x); err != nil {
		return Preview{}, err
	}
	m, rev, err := s.inventory(ctx, tx, x)
	if err != nil {
		return Preview{}, err
	}
	expires := time.Now().UTC().Add(previewLifetime).Truncate(time.Second)
	c := s.Contract
	p := Preview{PreviewID: s.previewID(rev, expires.Unix()), Revision: rev, ExpiresAt: expires, Operator: c.Operator, PolicyURL: c.PolicyURL, CapabilityVersion: c.CapabilityVersion, DisclosureVersion: c.DisclosureVersion, FixedLosses: fixedLosses(), AllowedActions: []Action{KeepEligible, PurgeAuthored}, Blockers: append([]string{}, m.Snapshot.Blockers...), ContextEffects: []Effect{}}
	for _, item := range m.Snapshot.Contexts {
		if item.Effect == "transfer" || item.Effect == "retire" {
			p.ContextEffects = append(p.ContextEffects, Effect{ContextID: item.ID, Kind: item.Kind, Revision: item.Revision, Effect: item.Effect})
		}
	}
	if len(p.Blockers) > 0 {
		p.AllowedActions = []Action{}
	}
	return p, nil
}
