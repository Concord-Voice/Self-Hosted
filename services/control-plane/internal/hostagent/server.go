// Package hostagent is the Concord Host Agent (#186): a root service on the
// self-hosted machine that runs a fixed set of concord-selfhost verbs, reads
// (#186) and write actions (#188), for the Admin Console. It listens only on a unix socket and accepts nothing but the
// actions below; the control-plane proxy is a convenience, not the gate.
package hostagent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Limits. Each is a ceiling a caller cannot raise.
const (
	maxCLIOutput     = 1 << 20 // status/health JSON
	maxLogLineBytes  = 4096
	maxLogLines      = 1000
	defaultLogLines  = 200
	maxInFlight      = 8
	maxFollowers     = 2
	readTimeout      = 30 * time.Second
	healthTimeout    = 60 * time.Second // health runs several probes with their own budgets
	followMaxRuntime = 10 * time.Minute
)

const (
	contentType               = "Content-Type"
	maxAuthorizationBeginBody = 1 << 10
)

// Services the agent will read logs for. Compose service names.
var logServices = map[string]bool{
	"control-plane": true,
	"media-plane":   true,
	"postgres":      true,
	"redis":         true,
	"nats":          true,
	"minio":         true,
	"coturn":        true,
}

// Runner runs the concord-selfhost CLI with args and copies its stdout to w.
// It returns the exit error, if any.
type Runner interface {
	Run(ctx context.Context, args []string, w io.Writer) error
}

// WriteRunner also passes input to the CLI on standard input.
type WriteRunner interface {
	Runner
	RunInput(ctx context.Context, args []string, input string, w io.Writer) error
}

// Server serves the agent's HTTP API on the unix socket.
type Server struct {
	run             Runner
	expectedPeerUID int
	authorizations  *AuthorizationStore
	audit           *Audit
	inFlight        chan struct{}
	followers       chan struct{}
	writes          *jobs  // nil unless EnableWrites was called
	managedBy       string // an appliance that owns writes; see SetManagedBy
	writesDisabled  bool   // writes are off because audit or trust is missing
	denials         denialLimiter
	alerts          *Alerter // nil when no alert destination is configured; writes are then refused
	// writeGrace is how long past an action's budget a response may take to
	// write before the connection is cut.
	writeGrace time.Duration
	followMax  time.Duration
}

// NewServer returns a Server that runs actions through r.
func NewServer(r Runner) *Server {
	return &Server{
		run:             r,
		expectedPeerUID: 10006,
		inFlight:        make(chan struct{}, maxInFlight),
		followers:       make(chan struct{}, maxFollowers),
		followMax:       followMaxRuntime,
		writeGrace:      5 * time.Second,
	}
}

// SetExpectedPeerUID accepts only an unprivileged numeric control-plane UID.
func (s *Server) SetExpectedPeerUID(uid int) error {
	if uid <= 0 || uint64(uid) > uint64(^uint32(0)) {
		return errors.New("invalid control-plane peer UID")
	}
	s.expectedPeerUID = uid
	return nil
}

// SetAuthorizationStore binds ceremonies to the same closed job parser used
// for execution. It is configured before the socket starts serving.
func (s *Server) SetAuthorizationStore(store *AuthorizationStore) error {
	if store == nil {
		return errors.New("authorizer unavailable")
	}
	store.jobs = s.writes
	s.authorizations = store
	return nil
}

// SetAudit installs the root-local durable audit before the listener serves.
func (s *Server) SetAudit(audit *Audit) error {
	if audit == nil {
		return errors.New("host-agent audit unavailable")
	}
	s.audit = audit
	if s.writes != nil {
		s.writes.audit = audit
		s.writes.admission = backupAdmissionPath(audit)
	}
	return nil
}

// DisableWrites makes every write-side route answer writes_disabled instead of
// unknown_action, so the console can say why. It is set before serving.
func (s *Server) DisableWrites() {
	s.writes = nil
	s.writesDisabled = true
}

// WritesEnabled reports whether write actions are being served.
func (s *Server) WritesEnabled() bool { return s.writes != nil }

// WritesDisabled reports whether write routes answer writes_disabled.
func (s *Server) WritesDisabled() bool { return s.writesDisabled }

// SetAlerter installs the out-of-band alert destination before serving.
func (s *Server) SetAlerter(alerts *Alerter) {
	s.alerts = alerts
	if s.writes != nil {
		s.writes.alerts = alerts
	}
}

// auditDenial records a denial through recordDenial, logging a failure.
func (s *Server) auditDenial(event AuditEvent) {
	if err := s.recordDenial(event, 0); err != nil {
		// The audit's errors are fixed strings and the fixed stream path.
		log.Printf("concord-agent: host-agent audit write failed: reason=%s: %v", event.Reason, err)
	}
}

// recordDenial coalesces denials: each (reason, action, admin, peer) key gets
// at most one audit record and one alert per window, and that record counts
// the denials dropped before it. It returns an error only when a due record
// could not be written; a coalesced denial returns nil.
func (s *Server) recordDenial(event AuditEvent, uid int) error {
	record, suppressed := s.denials.admit(denialKey{reason: event.Reason, action: event.Action, adminID: event.AdminID, uid: uid})
	if !record {
		return nil
	}
	event.Suppressed = suppressed
	var err error
	if s.audit == nil {
		err = errors.New("host-agent audit unavailable")
	} else {
		err = s.audit.Write(event)
	}
	s.alerts.Enqueue(AlertEvent{Outcome: "denied", Reason: event.Reason, Action: event.Action, AdminID: event.AdminID, JobID: event.JobID, Suppressed: suppressed})
	return err
}

const (
	denialWindow   = time.Minute
	maxDenialKeys  = 256
	unknownPeerUID = -1
	overflowDenial = -2
)

// denialKey identifies one kind of denial. Its fields come from the closed
// audit vocabulary, a canonical admin UUID and a peer UID.
type denialKey struct {
	reason  string
	action  string
	adminID string
	uid     int
}

// denialLimiter keeps any caller that can reach the socket from filling the
// bounded audit with denial records: each key gets at most one record per
// window. Keys past maxDenialKeys share one overflow key per reason, and the
// reasons are a closed list, so the map stays bounded.
type denialLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[denialKey]*denialEntry
}

type denialEntry struct {
	windowStart time.Time
	suppressed  int
}

// admit reports whether a denial for key is recorded now and how many denials
// for it were dropped since its last record.
func (l *denialLimiter) admit(key denialKey) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	if l.entries == nil {
		l.entries = make(map[denialKey]*denialEntry)
	}
	entry, ok := l.entries[key]
	if !ok {
		for k, e := range l.entries {
			if now.Sub(e.windowStart) >= denialWindow && e.suppressed == 0 {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= maxDenialKeys {
			key = denialKey{reason: key.reason, uid: overflowDenial}
			if entry, ok = l.entries[key]; ok {
				return l.step(entry, now)
			}
		}
		l.entries[key] = &denialEntry{windowStart: now}
		return true, 0
	}
	return l.step(entry, now)
}

func (l *denialLimiter) step(entry *denialEntry, now time.Time) (bool, int) {
	if now.Sub(entry.windowStart) < denialWindow {
		entry.suppressed++
		return false, 0
	}
	suppressed := entry.suppressed
	entry.windowStart, entry.suppressed = now, 0
	return true, suppressed
}

// ServeHTTP routes three GET reads and, once enabled, the write actions and
// their jobs; everything else is refused here, whatever the proxy in front
// allowed.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	peer, ok := peerFromContext(r.Context())
	if !ok || peer.UID != s.expectedPeerUID {
		uid := unknownPeerUID
		if ok {
			uid = peer.UID
		}
		event := AuditEvent{Action: requestAction(r.URL.Path), Outcome: "denied", Reason: "peer_forbidden"}
		if err := s.recordDenial(event, uid); err != nil {
			log.Printf("concord-agent: host-agent audit write failed: reason=%s: %v", event.Reason, err)
		}
		// A refused peer gets no keep-alive, so it cannot hold a connection slot.
		w.Header().Set("Connection", "close")
		refuse(w, http.StatusForbidden, "peer_forbidden")
		return
	}
	if r.URL.Path == "/v1/authorizers/login-assertion" {
		s.handleLoginAssertion(w, r)
		return
	}
	if s.refuseWriteGate(w, r.URL.Path) || s.handleWriteRoute(w, r) {
		return
	}
	handle, action := s.readRoute(r.URL.Path)
	if handle == nil {
		refuse(w, http.StatusNotFound, "unknown_action")
		return
	}
	if r.Method != http.MethodGet {
		refuse(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	select {
	case s.inFlight <- struct{}{}:
		defer func() { <-s.inFlight }()
	default:
		refuse(w, http.StatusTooManyRequests, "busy")
		return
	}
	// A client that stops reading must not hold a slot past the action's own
	// budget; the run's timeout cannot interrupt a blocked write.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(healthTimeout + s.writeGrace))
	outcome := handle(w, r)
	log.Printf("concord-agent: action=%s outcome=%s", action, outcome)
}

const authorizationsPath = "/v1/authorizations"

// refuseWriteGate refuses a write route, or the authorization begin that
// precedes one, when this agent cannot run writes. It reports whether it
// refused.
func (s *Server) refuseWriteGate(w http.ResponseWriter, path string) bool {
	if !writePath(path) && path != authorizationsPath {
		return false
	}
	switch {
	case s.managedBy != "":
		s.refuseManaged(w)
	case s.writes == nil && s.writesDisabled:
		refuse(w, http.StatusServiceUnavailable, "writes_disabled")
	case s.writes != nil && s.alerts == nil:
		// With one key for login and host actions, the out-of-band alert is
		// the only detection control for a control plane that spends a
		// harvested login tap on a host action: no write, and no key tap for
		// one, without it.
		refuse(w, http.StatusServiceUnavailable, "alerts_not_configured")
	default:
		return false
	}
	return true
}

func requestAction(path string) string {
	action, _ := strings.CutPrefix(path, "/v1/actions/")
	return actionName(action)
}

func (s *Server) handleWriteRoute(w http.ResponseWriter, r *http.Request) bool {
	if s.writes == nil {
		return false
	}
	switch r.URL.Path {
	case authorizationsPath:
		s.handleAuthorizationBegin(w, r)
	case "/v1/backups":
		s.handleBackups(w, r)
	case "/v1/jobs":
		s.handleJobs(w, r, "")
	default:
		if action, ok := strings.CutPrefix(r.URL.Path, "/v1/actions/"); ok && !strings.Contains(action, "/") {
			s.handleWrite(w, r, action)
		} else if id, ok := strings.CutPrefix(r.URL.Path, "/v1/jobs/"); ok && id != "" {
			s.handleJobs(w, r, id)
		} else {
			return false
		}
	}
	return true
}

func (s *Server) readRoute(path string) (func(http.ResponseWriter, *http.Request) string, string) {
	switch path {
	case "/v1/status":
		return s.status, "status"
	case "/v1/health":
		return s.health, "health"
	case "/v1/logs":
		return s.logs, "logs"
	default:
		return nil, ""
	}
}

func (s *Server) handleAuthorizationBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		refuse(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if s.authorizations == nil {
		s.auditDenial(AuditEvent{Outcome: "denied", Reason: "begin_denied"})
		refuse(w, http.StatusServiceUnavailable, "authorizer_unavailable")
		return
	}
	var body struct {
		AdminID   string        `json:"admin_id"`
		Action    string        `json:"action"`
		Arguments actionRequest `json:"arguments"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthorizationBeginBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		s.auditDenial(AuditEvent{Outcome: "denied", Reason: "begin_denied"})
		refuse(w, http.StatusBadRequest, "invalid_authorization")
		return
	}
	if dec.Decode(new(any)) != io.EOF {
		s.auditDenial(AuditEvent{Outcome: "denied", Reason: "begin_denied"})
		refuse(w, http.StatusBadRequest, "invalid_authorization")
		return
	}
	handle, options, err := s.authorizations.Begin(body.AdminID, body.Action, body.Arguments)
	if err != nil {
		reason := "begin_denied"
		if errors.Is(err, errNoActionCredential) {
			reason = "no_action_credential"
		}
		s.auditDenial(AuditEvent{Action: actionName(body.Action), Outcome: "denied", Reason: reason, AdminID: canonicalAuditAdminID(body.AdminID)})
		var no *refusal
		switch {
		case errors.As(err, &no):
			// The request itself was refused (bad arguments, missing archive,
			// untrusted backups): pass its own status and reason through.
			refuse(w, no.code, no.reason)
		case errors.Is(err, ErrAuthorizationBusy):
			refuse(w, http.StatusTooManyRequests, "authorization_busy")
		case errors.Is(err, ErrAuthorizerUnavailable):
			refuse(w, http.StatusServiceUnavailable, "authorizer_unavailable")
		default:
			refuse(w, http.StatusForbidden, "authorization_denied")
		}
		return
	}
	writeJSON(w, map[string]any{"handle": handle, "options": options})
}

func refuse(w http.ResponseWriter, code int, reason string) {
	w.Header().Set(contentType, "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set(contentType, "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// runJSON runs args and decodes the CLI's JSON into dst. A non-zero exit is
// accepted when the output still decodes: `health` exits 1 when a check fails.
func (s *Server) runJSON(r *http.Request, timeout time.Duration, args []string, dst any) bool {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	var out limitedBuffer
	out.max = maxCLIOutput
	runErr := s.run.Run(ctx, args, &out)
	if out.overflow {
		return false
	}
	dec := json.NewDecoder(&out.buf)
	if err := dec.Decode(dst); err != nil {
		return false
	}
	var ee interface{ ExitCode() int }
	return runErr == nil || (errors.As(runErr, &ee) && ee.ExitCode() == 1)
}

// Only these fields leave the agent; the CLI already restricts their values.
type statusDoc struct {
	Schema   int `json:"schema"`
	Services []struct {
		Service  string `json:"service"`
		Name     string `json:"name"`
		State    string `json:"state"`
		Health   string `json:"health"`
		Image    string `json:"image"`
		ExitCode *int   `json:"exit_code"`
	} `json:"services"`
}

type healthDoc struct {
	Schema int `json:"schema"`
	Checks []struct {
		Name string `json:"name"`
		OK   bool   `json:"ok"`
	} `json:"checks"`
	Warnings []string `json:"warnings,omitempty"`
	OK       bool     `json:"ok"`
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) string {
	var doc statusDoc
	if !s.runJSON(r, readTimeout, []string{"status", "--json"}, &doc) || doc.Schema != 1 {
		refuse(w, http.StatusBadGateway, "status_unavailable")
		return "error"
	}
	writeJSON(w, doc)
	return "ok"
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) string {
	var doc healthDoc
	if !s.runJSON(r, healthTimeout, []string{"health", "--json"}, &doc) || doc.Schema != 1 {
		refuse(w, http.StatusBadGateway, "health_unavailable")
		return "error"
	}
	writeJSON(w, doc)
	return "ok"
}

// logQuery validates a logs request; reason is set when it is refused.
func logQuery(r *http.Request) (service string, lines int, follow bool, reason string) {
	q := r.URL.Query()
	service = q.Get("service")
	if !logServices[service] {
		return "", 0, false, "unknown_service"
	}
	lines = defaultLogLines
	if v := q.Get("lines"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLogLines {
			return "", 0, false, "invalid_lines"
		}
		lines = n
	}
	switch q.Get("follow") {
	case "", "0":
	case "1":
		follow = true
	default:
		return "", 0, false, "invalid_follow"
	}
	return service, lines, follow, ""
}

// copyLines writes sanitised lines to w: at most limit of them unless
// following, flushing each one when following. It returns how many it wrote
// and false if the client could not be written to.
func copyLines(w http.ResponseWriter, sc *bufio.Scanner, limit int, follow bool) (int, bool) {
	flusher, _ := w.(http.Flusher)
	written := 0
	for sc.Scan() {
		if !follow && written >= limit {
			continue // drain; never send more than asked
		}
		if _, err := io.WriteString(w, SanitizeLogLine(sc.Text())+"\n"); err != nil {
			return written, false
		}
		written++
		if flusher != nil && follow {
			flusher.Flush()
		}
	}
	return written, true
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) string {
	service, lines, follow, reason := logQuery(r)
	if reason != "" {
		refuse(w, http.StatusBadRequest, reason)
		return "refused"
	}

	args := []string{"logs", "--no-follow", "--tail", strconv.Itoa(lines), service}
	timeout := readTimeout
	if follow {
		select {
		case s.followers <- struct{}{}:
			defer func() { <-s.followers }()
		default:
			refuse(w, http.StatusTooManyRequests, "too_many_followers")
			return "busy"
		}
		args = []string{"logs", "--tail", strconv.Itoa(lines), service}
		timeout = s.followMax
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout + s.writeGrace))

	w.Header().Set(contentType, "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := s.run.Run(ctx, args, pw)
		_ = pw.CloseWithError(err)
		done <- err
	}()
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	written, ok := copyLines(w, sc, lines, follow)
	if !ok {
		cancel()
	}
	// A deadline (followMax) or a client that went away ends a run normally;
	// anything else is a real failure and must not look like an empty log.
	stopped := r.Context().Err() != nil || (follow && ctx.Err() != nil)
	cancel()
	_ = pr.Close()
	runErr := <-done
	// The scanner's other errors are the run's own error, passed through the
	// pipe, so only an over-long line is a separate failure.
	if (runErr != nil && !stopped) || errors.Is(sc.Err(), bufio.ErrTooLong) {
		if written == 0 {
			refuse(w, http.StatusBadGateway, "logs_unavailable")
		} else {
			// The status is already sent; say in-band that lines are missing so
			// a cut-off log never reads as complete.
			_, _ = io.WriteString(w, truncatedMarker)
		}
		return "error"
	}
	return "ok"
}

// truncatedMarker ends a log reply that failed after lines were sent, so the
// console shows the log as cut off instead of complete.
const truncatedMarker = "[concord-agent: output incomplete]\n"

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-_]`)

// SanitizeLogLine removes terminal escapes, control characters (tab kept) and
// invisible format characters such as bidi overrides,
// and caps the length, so a log line cannot drive a terminal or forge lines.
func SanitizeLogLine(s string) string {
	s = ansiEscape.ReplaceAllString(s, "")
	out := make([]rune, 0, len(s))
	size := 0
	for _, c := range s {
		if c == '\t' || (c >= 0x20 && c != 0x7f && (c < 0x80 || c > 0x9f) && c != 0x2028 && c != 0x2029 && c != 0xfffd && !unicode.Is(unicode.Cf, c)) {
			if size += len(string(c)); size > maxLogLineBytes {
				break
			}
			out = append(out, c)
		}
	}
	return string(out)
}

type limitedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
	// keepRunning drops all output from the first write past max instead of
	// failing the write, so a command whose run must not be cut short (the
	// installer) is not killed by a broken pipe.
	keepRunning bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	// ponytail: keepRunning cuts at the first overflow and keeps the head; keep
	// a tail ring too if the installer's closing next steps ever get cut.
	if b.overflow || b.buf.Len()+len(p) > b.max {
		b.overflow = true
		if b.keepRunning {
			return len(p), nil
		}
		return 0, errors.New("output too large")
	}
	return b.buf.Write(p)
}
