// Command concord-agent is the Concord Host Agent (#186). It runs as root under
// systemd and serves a fixed set of concord-selfhost actions on a
// unix socket that only root and the concord-agent group can open. On a host
// with no .env it also serves the first-run setup wizard over HTTPS (#187).
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/netutil"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/hostagent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
)

const (
	defaultSocket = "/run/concord-agent/agent.sock"
	defaultGroup  = "concord-agent"
	// The setup wizard (#187) listens on every interface: the operator opens
	// it from another machine on the LAN.
	defaultSetupAddr = ":9443"
	defaultWizardDir = "/usr/share/concord-agent/wizard"
	// setupTokenFile sits beside the socket, in the agent's own 0750
	// directory, and is itself 0600 root: the journal is readable by the adm
	// and systemd-journal groups, so the token never goes there.
	setupTokenFile = "setup-token"
	// writeMarkerFile exists while a write action runs; the package scripts
	// read it so an upgrade does not restart the agent mid-restore.
	writeMarkerFile = "write-in-progress"
	// backupAdmissionFile is where earlier releases kept the backup admission
	// state. It now lives beside the host-agent audit, which survives a reboot;
	// a copy left here by an upgrade is tolerated and no longer read.
	backupAdmissionFile = "backup-last-admitted"
	// backupAdmissionTempPrefix is the CreateTemp prefix earlier releases used
	// while publishing backupAdmissionFile here; a crash can leave one behind.
	backupAdmissionTempPrefix = ".backup-admission-"
	// setupMaxConns bounds the TLS connections a LAN client can hold open.
	setupMaxConns          = 16
	setupMaxConnsPerSource = 4
	setupWriteTimeout      = 30 * time.Second
	// agentMaxConns bounds the control plane's connections to the agent socket.
	// Other socket-group peers share agentMaxOtherConns, so they cannot use up
	// the control plane's slots; they still reach the handler to be audited.
	agentMaxConns      = 32
	agentMaxOtherConns = 4
	// agentIOTimeout bounds each request's body read and response write. The
	// long read routes extend their own write deadline.
	agentIOTimeout = 30 * time.Second
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "authorizer" {
		os.Exit(runAuthorizerCLI(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "alert" {
		os.Exit(runAlertCLI(os.Args[2:], os.Stdout, os.Stderr))
	}
	os.Exit(run())
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func expectedControlPlaneUID() (int, error) {
	value, err := strconv.Atoi(envOr("CONCORD_AGENT_CONTROL_PLANE_UID", "10006"))
	if err != nil || value <= 0 || uint64(value) > (1<<32)-1 {
		return 0, errors.New("invalid CONCORD_AGENT_CONTROL_PLANE_UID")
	}
	return value, nil
}

func run() int {
	cli := os.Getenv("CONCORD_AGENT_CLI")
	resolved, err := hostagent.CheckTrusted(cli)
	if err != nil {
		log.Printf("concord-agent: startup failed: untrusted cli: %v", err)
		return 1
	}
	grp, err := user.LookupGroup(envOr("CONCORD_AGENT_GROUP", defaultGroup))
	if err != nil {
		log.Printf("concord-agent: startup failed: group: %v", err)
		return 1
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		log.Print("concord-agent: startup failed: group id")
		return 1
	}
	uid, err := expectedControlPlaneUID()
	if err != nil {
		log.Print("concord-agent: startup failed: invalid control-plane peer UID")
		return 1
	}
	sock := envOr("CONCORD_AGENT_SOCKET", defaultSocket)
	ln, err := listen(sock, gid)
	if err != nil {
		log.Printf("concord-agent: startup failed: socket: %v", err)
		return 1
	}

	agent := hostagent.NewServer(hostagent.ExecRunner{CLI: cli})
	if err := agent.SetExpectedPeerUID(uid); err != nil {
		log.Print("concord-agent: startup failed: invalid control-plane peer UID")
		return 1
	}
	audit, auditErr := hostagent.OpenAudit(hostagent.HostAgentAuditPath)
	if auditErr != nil {
		// The audit's errors carry fixed strings and the fixed stream path only.
		log.Printf("concord-agent: host-agent audit unavailable; writes disabled: %v", auditErr)
	} else if err := agent.SetAudit(audit); err != nil {
		log.Print("concord-agent: startup failed: host-agent audit")
		return 1
	}
	// Login assertions need the root trust projection even when host writes are disabled.
	trusted := configureAuthorizerTrust(agent, authorizerPath)
	if err := configureWriteAccess(agent, cli, resolved, sock, audit != nil, trusted, os.Getenv("CONCORD_AGENT_MANAGED_BY")); err != nil {
		log.Printf("concord-agent: startup failed: %v", err)
		return 1
	}
	srv := newAgentServer(agent)
	ln = capConns(srv, ln, func(conn net.Conn) bool {
		peer, ok := hostagent.PeerUID(conn)
		return ok && peer == uid
	}, agentMaxConns, agentMaxOtherConns)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	configureAlerts(ctx, agent)
	// The server's trust and write state is fixed once it serves. An agent
	// that started without usable trust (no authorizer file before the first
	// import) restarts itself once the file would load, instead of waiting
	// for an operator. Its writes are off until then, so no job is cut short.
	var restartForTrust atomic.Bool
	if !trusted {
		go func() {
			if waitForTrust(ctx, trustPollInterval, func() bool { return authorizerTrustReady(authorizerPath) }) {
				log.Print("concord-agent: authorizer trust is now available; restarting to enable it")
				restartForTrust.Store(true)
				stop()
			}
		}()
	}
	// Setup mode is an extra listener; the socket serves either way, so a
	// setup failure is logged and the agent carries on.
	if _, _, err := startSetup(ctx, resolved, envOr("CONCORD_AGENT_SETUP_ADDR", defaultSetupAddr),
		envOr("CONCORD_AGENT_WIZARD_DIR", defaultWizardDir), filepath.Join(filepath.Dir(sock), setupTokenFile),
		hostagent.SetupWindow); err != nil {
		log.Printf("concord-agent: setup mode unavailable: %v", err)
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx) // best-effort: the agent is exiting
	}()
	log.Print("concord-agent: listening")
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("concord-agent: serve: %v", err)
		return 1
	}
	if restartForTrust.Load() {
		return exitTrustReady
	}
	return 0
}

func newAgentServer(agent http.Handler) *http.Server {
	return &http.Server{
		Handler:           agent,
		ConnContext:       hostagent.PeerConnContext,
		ReadHeaderTimeout: 5 * time.Second,
		// Bound body reads, including net/http's post-handler drain for
		// rejected methods and bodyless GETs. net/http clears this deadline
		// once the body hits EOF, so it never cancels a long handler.
		ReadTimeout: agentIOTimeout,
		// Bound responses to a client that stops reading; health and log
		// follow extend their own deadline per request.
		WriteTimeout:   agentIOTimeout,
		MaxHeaderBytes: 8 << 10,
		IdleTimeout:    60 * time.Second,
	}
}

// connCap closes connections past their pool's limit at accept. It does not
// wrap them, as netutil.LimitListener does, because the peer check needs the
// raw *net.UnixConn. srv's ConnState returns a slot when a connection ends.
type connCap struct {
	net.Listener
	trusted   func(net.Conn) bool
	own, rest chan struct{}
	pools     sync.Map // net.Conn -> its pool
}

func capConns(srv *http.Server, ln net.Listener, trusted func(net.Conn) bool, own, rest int) net.Listener {
	c := &connCap{Listener: ln, trusted: trusted, own: make(chan struct{}, own), rest: make(chan struct{}, rest)}
	srv.ConnState = func(conn net.Conn, state http.ConnState) {
		if state != http.StateClosed && state != http.StateHijacked {
			return
		}
		if pool, ok := c.pools.LoadAndDelete(conn); ok {
			<-pool.(chan struct{})
		}
	}
	return c
}

func (c *connCap) Accept() (net.Conn, error) {
	for {
		conn, err := c.Listener.Accept()
		if err != nil {
			return nil, err
		}
		pool := c.rest
		if c.trusted(conn) {
			pool = c.own
		}
		select {
		case pool <- struct{}{}:
			c.pools.Store(conn, pool)
			return conn, nil
		default:
			_ = conn.Close()
		}
	}
}

// configureAlerts installs the out-of-band alert destination. The alert is the
// only detection control for a control plane that spends a harvested login tap
// on a host action, so a missing, unsafe or invalid alert file leaves no
// alerter and the agent refuses every write with alerts_not_configured; reads
// and login keep working. It is reported once here.
func configureAlerts(ctx context.Context, agent *hostagent.Server) {
	alerts, err := hostagent.LoadAlerter(ctx)
	switch {
	case errors.Is(err, hostagent.ErrAlertNotConfigured):
		log.Printf("concord-agent: warning: no %s; host writes are refused until an out-of-band alert destination is configured", hostagent.AlertConfigPath)
		return
	case err != nil:
		// The loader's errors are fixed strings; the URL never reaches them.
		log.Printf("concord-agent: warning: alert destination unavailable; host writes are refused: %v", err)
		return
	}
	agent.SetAlerter(alerts)
	log.Print("concord-agent: host actions are alerted out of band")
}

// runAlertCLI serves `concord-agent alert test`: it sends one test alert to
// the configured destination and reports the outcome.
func runAlertCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "test" {
		_, _ = fmt.Fprintln(stderr, "usage: concord-agent alert test")
		return 2
	}
	if os.Geteuid() != 0 {
		_, _ = fmt.Fprintln(stderr, "concord-agent alert test: run as root")
		return 1
	}
	alerts, err := hostagent.LoadAlerterForTest()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "concord-agent alert test: %v\n", err)
		return 1
	}
	return sendTestAlert(alerts, stdout, stderr)
}

func sendTestAlert(alerts *hostagent.Alerter, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := alerts.Send(ctx, hostagent.AlertEvent{Outcome: "test"}); err != nil {
		_, _ = fmt.Fprintf(stderr, "concord-agent alert test: delivery failed: class=%s\n", hostagent.AlertFailureClass(err))
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "concord-agent alert test: delivered")
	return 0
}

// configureAuthorizerTrust enables peer-gated login assertions without granting
// write authority. Missing or unsafe trust leaves the endpoint unavailable.
func configureAuthorizerTrust(agent *hostagent.Server, path string) bool {
	// The trust file holds public keys only; its load errors name the path
	// and the failed check, never key material.
	authorizers, err := hostagent.LoadAuthorizers(path)
	if err != nil {
		log.Printf("concord-agent: authorizer trust unavailable; login and writes disabled: %v", err)
		return false
	}
	rpID, origins, err := authorizers.RPConfig()
	if err != nil {
		log.Printf("concord-agent: authorizer RP configuration unavailable; login and writes disabled: %v", err)
		return false
	}
	verifier, err := mfa.NewWebAuthnService(rpID, "Concord Voice Admin", origins)
	if err != nil {
		log.Printf("concord-agent: authorizer verifier unavailable; login and writes disabled: %v", err)
		return false
	}
	if err := agent.SetAuthorizationStore(hostagent.NewAuthorizationStore(authorizers, verifier, time.Now)); err != nil {
		log.Print("concord-agent: authorizer store unavailable; login and writes disabled")
		return false
	}
	return true
}

// trustPollInterval is how often an agent that started without usable
// authorizer trust checks again.
// ponytail: polls, not inotify; enabling 10 s after a first import is enough.
const trustPollInterval = 10 * time.Second

// exitTrustReady is the exit status after trust became available. It is not
// 0, so systemd's Restart=on-failure starts the agent again with trust on.
const exitTrustReady = 75

// authorizerTrustReady reports whether configureAuthorizerTrust would now
// succeed for path, without installing anything.
func authorizerTrustReady(path string) bool {
	authorizers, err := hostagent.LoadAuthorizers(path)
	if err != nil {
		return false
	}
	rpID, origins, err := authorizers.RPConfig()
	if err != nil {
		return false
	}
	_, err = mfa.NewWebAuthnService(rpID, "Concord Voice Admin", origins)
	return err == nil
}

// waitForTrust checks ready every interval and returns true once it reports
// true, or false when ctx ends first.
func waitForTrust(ctx context.Context, every time.Duration, ready func() bool) bool {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			if ready() {
				return true
			}
		}
	}
}

// configureWriteAccess leaves the agent read-only unless its local audit and
// root-confirmed WebAuthn trust root are both available.
func configureWriteAccess(agent *hostagent.Server, cli, resolved, sock string, auditAvailable, trusted bool, appliance string) error {
	// An appliance (TrueNAS) runs the containers itself; its own UI owns every
	// write, so the console only reads.
	if appliance != "" {
		if !agent.SetManagedBy(appliance) {
			return errors.New("unknown CONCORD_AGENT_MANAGED_BY")
		}
		return nil
	}
	if !auditAvailable || !trusted {
		agent.DisableWrites()
		return nil
	}
	// Writes report progress on stderr. The CLI's backups directory is three
	// levels above the trusted executable, like .env.
	agent.EnableWrites(hostagent.ExecRunner{CLI: cli, Combined: true},
		filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(resolved))), "backups"),
		filepath.Join(filepath.Dir(sock), writeMarkerFile))
	return nil
}

// startSetup serves the first-run wizard over HTTPS when the install root
// (three levels above the CLI) has no .env. It returns a nil address when the
// host is already installed. The listener closes after a successful install,
// after window, or when ctx ends; done is closed once it has. The wizard
// address with its token goes to tokenFile, which is removed on close.
func startSetup(ctx context.Context, cli, addr, assets, tokenFile string, window time.Duration) (net.Addr, <-chan struct{}, error) {
	_ = os.Remove(tokenFile) // a token from an earlier run is dead
	deploy := filepath.Dir(cli)
	envPath := filepath.Join(filepath.Dir(filepath.Dir(deploy)), ".env")
	if !hostagent.Needed(envPath) {
		return nil, nil, nil
	}
	// The page reads the token, so only root may change what it is built from.
	assets, err := hostagent.CheckTrustedTree(assets)
	if err != nil {
		return nil, nil, fmt.Errorf("untrusted wizard directory: %w", err)
	}
	installer := hostagent.ExecRunner{CLI: filepath.Join(deploy, "install-selfhost.sh"), Combined: true}
	setup, token, err := hostagent.NewSetup(installer, envPath, assets)
	if err != nil {
		return nil, nil, err
	}
	cfg, fingerprint, err := hostagent.SelfSignedTLS(time.Now())
	if err != nil {
		return nil, nil, err
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	port := 0
	if a, ok := tcp.Addr().(*net.TCPAddr); ok {
		port = a.Port
	}
	if err := writeTokenFile(tokenFile, fmt.Sprintf("https://<this-host>:%d/#token=%s\n", port, token)); err != nil {
		_ = tcp.Close()
		return nil, nil, err
	}
	ln := tls.NewListener(netutil.LimitListener(limitPerSource(tcp, setupMaxConnsPerSource), setupMaxConns), cfg)
	srv := newSetupServer(setup)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("concord-agent: setup: serve: %v", err)
		}
	}()
	go func() {
		timer := time.NewTimer(window)
		defer timer.Stop()
		select {
		case <-setup.Done():
		case <-timer.C:
			log.Print("concord-agent: setup window ended; restart the agent for a new token")
		case <-ctx.Done():
		}
		setup.Expire()
		_ = os.Remove(tokenFile) // best-effort: the token is dead either way
		// An install already running may finish: it writes .env atomically.
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 11*time.Minute)
		defer cancel()
		_ = srv.Shutdown(sctx) // best-effort: Serve returns either way
	}()
	log.Printf("concord-agent: setup mode on port %d; the wizard address with its one-time token is in %s (root only)", port, tokenFile)
	log.Printf("concord-agent: setup certificate SHA-256 fingerprint %s; setup closes in %s", fingerprint, window)
	return ln.Addr(), done, nil
}

func newSetupServer(setup http.Handler) *http.Server {
	return &http.Server{
		Handler:           setup,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      setupWriteTimeout,
		MaxHeaderBytes:    8 << 10,
		IdleTimeout:       60 * time.Second,
	}
}

// writeTokenFile creates path afresh as 0600, refusing anything already there.
func writeTokenFile(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // fixed path beside the socket
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// staleAdmissionTemp matches only os.CreateTemp names for the backup
// admission state: the fixed prefix followed by its random decimal suffix.
func staleAdmissionTemp(name string) bool {
	suffix, ok := strings.CutPrefix(name, backupAdmissionTempPrefix)
	if !ok || suffix == "" {
		return false
	}
	for _, c := range suffix {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// sweepStale removes a leftover marker or temporary file, but only a regular
// file owned by the agent's own user (root under systemd); anything else in
// the directory is refused rather than deleted.
func sweepStale(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || !ok || int64(sys.Uid) != int64(os.Geteuid()) {
		return fmt.Errorf("socket directory %s holds an unexpected %s; use a dedicated directory", filepath.Dir(path), filepath.Base(path))
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	log.Printf("concord-agent: removed stale %s from the socket directory", filepath.Base(path))
	return nil
}

// listen opens the socket with no window in which it is world-accessible:
// the directory is 0750 root:group (owner is the agent, root under systemd), the umask makes the socket 0600, and it is
// then handed to the group as 0660.
func listen(path string, gid int) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	// The directory is chowned and chmodded below, so it must be one the
	// agent owns outright: refuse a shared directory such as /run.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		switch name := e.Name(); {
		case name == filepath.Base(path) || name == setupTokenFile || name == backupAdmissionFile:
		case name == writeMarkerFile || staleAdmissionTemp(name):
			// A crashed write or admission commit leaves these behind.
			if err := sweepStale(filepath.Join(dir, name)); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("socket directory %s is not empty; use a dedicated directory", dir)
		}
	}
	if err := os.Chown(dir, os.Geteuid(), gid); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o750); err != nil { //nolint:gosec // a directory needs its search bit for the group
		return nil, err
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("socket path exists and is not a socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chown(path, os.Geteuid(), gid); err != nil {
		_ = ln.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil { //nolint:gosec // the concord-agent group must be able to connect
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}
