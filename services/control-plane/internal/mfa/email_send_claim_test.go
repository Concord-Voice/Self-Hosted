package mfa

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql/driver"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

var emailVerificationCodePattern = regexp.MustCompile(`font-family:monospace">(\d{6})</div>`)

// mockEmailSMTP is a local STARTTLS-capable SMTP server used to test real
// email delivery and SMTP failure rollback without dev-mode shortcuts.
type mockEmailSMTP struct {
	addr       string
	roots      *x509.CertPool
	deliveries atomic.Int32
	failNext   atomic.Bool
	mu         sync.Mutex
	msgs       []string
}

func startMockEmailSMTP(t *testing.T) *mockEmailSMTP {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost", "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	parsedCert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(parsedCert)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	srv := &mockEmailSMTP{
		addr:  ln.Addr().String(),
		roots: roots,
	}

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go srv.handleConn(conn, tlsCfg)
		}
	}()

	return srv
}

func (s *mockEmailSMTP) handleConn(conn net.Conn, tlsCfg *tls.Config) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	write := func(line string) { _, _ = fmt.Fprintf(conn, "%s\r\n", line) }

	write("220 localhost ESMTP mock")

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		upper := strings.ToUpper(cmd)

		switch {
		case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
			write("250-localhost")
			write("250-STARTTLS")
			write("250 OK")
		case upper == "STARTTLS":
			write("220 Ready to start TLS")
			tlsConn := tls.Server(conn, tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			r = bufio.NewReader(conn)
			write = func(resp string) { _, _ = fmt.Fprintf(conn, "%s\r\n", resp) }
		case strings.HasPrefix(upper, "MAIL FROM:"):
			write("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			write("250 OK")
		case upper == "DATA":
			if s.failNext.CompareAndSwap(true, false) {
				write("451 Requested action aborted: temporary delivery failure")
				return
			}
			write("354 Start mail input")
			var body strings.Builder
			for {
				dataLine, dataErr := r.ReadString('\n')
				if dataErr != nil {
					return
				}
				if strings.TrimSpace(dataLine) == "." {
					break
				}
				body.WriteString(dataLine)
			}
			s.mu.Lock()
			s.msgs = append(s.msgs, body.String())
			s.mu.Unlock()
			s.deliveries.Add(1)
			write("250 OK")
		case upper == "QUIT":
			write("221 Bye")
			return
		default:
			write("500 Unrecognized command")
		}
	}
}

func (s *mockEmailSMTP) service(t *testing.T) *email.Service {
	t.Helper()
	host, portStr, err := net.SplitHostPort(s.addr)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	svc := email.NewService(&config.Config{
		SMTPHost:    host,
		SMTPPort:    port,
		SMTPFrom:    "noreply@concord.test",
		Environment: "test",
	}, logger.New("test"))
	svc.SetTrustedRoots(s.roots)
	return svc
}

func (s *mockEmailSMTP) deliveryCount() int32 {
	return s.deliveries.Load()
}

func (s *mockEmailSMTP) lastCode(t *testing.T) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.NotEmpty(t, s.msgs, "expected at least one delivered email")
	msg := s.msgs[len(s.msgs)-1]
	matches := emailVerificationCodePattern.FindStringSubmatch(msg)
	require.Len(t, matches, 2, "expected 6-digit verification code in email body")
	return matches[1]
}

// failSetOnceHook fails the first Redis SET on a key matching prefix and
// lets subsequent commands pass through for retry testing.
type failSetOnceHook struct {
	prefix string
	fired  atomic.Bool
	hits   atomic.Int32
}

func (*failSetOnceHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (*failSetOnceHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *failSetOnceHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if args := cmd.Args(); cmd.Name() == "set" && len(args) > 1 {
			if key, ok := args[1].(string); ok && strings.HasPrefix(key, h.prefix) {
				if h.fired.CompareAndSwap(false, true) {
					h.hits.Add(1)
					err := errors.New("simulated redis set failure")
					cmd.SetErr(err)
					return err
				}
			}
		}
		return next(ctx, cmd)
	}
}

// failEvalHook fails evalsha/eval whose KEYS[1] starts with prefix using a
// fixed error message that does not echo keys or arguments.
type failEvalHook struct {
	prefix string
	hits   atomic.Int32
}

func (*failEvalHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (*failEvalHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *failEvalHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if args := cmd.Args(); (cmd.Name() == "evalsha" || cmd.Name() == "eval") && len(args) > 3 {
			if key, ok := args[3].(string); ok && strings.HasPrefix(key, h.prefix) {
				h.hits.Add(1)
				err := errors.New("simulated redis eval failure")
				cmd.SetErr(err)
				return err
			}
		}
		return next(ctx, cmd)
	}
}

// beforeEvalOnceHook runs fn once immediately before the first evalsha/eval
// targeting a key with prefix.
type beforeEvalOnceHook struct {
	prefix string
	once   sync.Once
	hits   atomic.Int32
	fn     func()
}

func (*beforeEvalOnceHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (*beforeEvalOnceHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *beforeEvalOnceHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if args := cmd.Args(); (cmd.Name() == "evalsha" || cmd.Name() == "eval") && len(args) > 3 {
			if key, ok := args[3].(string); ok && strings.HasPrefix(key, h.prefix) {
				h.once.Do(func() {
					h.hits.Add(1)
					h.fn()
				})
			}
		}
		return next(ctx, cmd)
	}
}

type emailClaimFixture struct {
	h          *Handler
	redis      *redis.Client
	cleanRedis *redis.Client
	completer  *recordingLoginCompleter
	smtp       *mockEmailSMTP
	token      string
	jti        string
}

func newEmailClaimFixture(t *testing.T) *emailClaimFixture {
	t.Helper()
	smtpSrv := startMockEmailSMTP(t)
	h, redisClient := scriptedHandler(
		t,
		&mfaEventDB{},
		"test",
		scriptedAnswer{match: "SELECT email_mfa_enabled, email_mfa_target_id::text, email FROM users", values: []driver.Value{false, nil, "email-fixture@example.test"}},
	)
	opts := *redisClient.Options()
	cleanRedis := redis.NewClient(&opts)
	t.Cleanup(func() { require.NoError(t, cleanRedis.Close()) })

	completer := &recordingLoginCompleter{}
	h.SetLoginCompleter(completer)
	h.SetEmailService(smtpSrv.service(t))

	token, jti := loginChallenge(t, h)
	require.NoError(t, cleanRedis.Set(context.Background(), fmt.Sprintf(redisKeyEmailSmsEnabledEmail, enrollUser), "1", 0).Err())

	return &emailClaimFixture{
		h:          h,
		redis:      redisClient,
		cleanRedis: cleanRedis,
		completer:  completer,
		smtp:       smtpSrv,
		token:      token,
		jti:        jti,
	}
}

func (f *emailClaimFixture) send() *httptest.ResponseRecorder {
	resp := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(resp)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/email/send", strings.NewReader(`{"mfa_challenge_token":"`+f.token+`"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	f.h.SendEmailMFACode(c)
	return resp
}

func (f *emailClaimFixture) verify(code string) *httptest.ResponseRecorder {
	return verifyWith(f.h, `{"mfa_challenge_token":"`+f.token+`","method":"email","code":"`+code+`"}`)
}

func (f *emailClaimFixture) exists(t *testing.T, key string) bool {
	t.Helper()
	n, err := f.cleanRedis.Exists(context.Background(), key).Result()
	require.NoError(t, err)
	return n > 0
}

func TestSendEmailMFACodeConcurrentClaimsOnce(t *testing.T) {
	const workers = 8
	const barrierCount int32 = workers

	f := newEmailClaimFixture(t)
	barrier := newCmdBarrierHook("set", "mfa_email_sent:", barrierCount, 5*time.Second)
	f.redis.AddHook(barrier)

	codes := make([]int, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			codes[idx] = f.send().Code
		}(i)
	}
	close(start)
	wg.Wait()

	require.Equal(t, barrierCount, barrier.arrived.Load(), "all workers must contend on the SetNX claim simultaneously")

	statuses := make(map[int]int)
	for _, code := range codes {
		statuses[code]++
	}
	require.Equal(t, map[int]int{
		http.StatusOK:              1,
		http.StatusTooManyRequests: workers - 1,
	}, statuses)
	require.Equal(t, int32(1), f.smtp.deliveryCount(), "email delivery must be invoked exactly once")

	claimVal, err := f.cleanRedis.Get(context.Background(), "mfa_email_sent:"+f.jti).Result()
	require.NoError(t, err)
	_, err = uuid.Parse(claimVal)
	require.NoError(t, err, "send claim value must be a valid UUID owner token")
	require.NotEqual(t, "1", claimVal)

	sentCode := f.smtp.lastCode(t)
	verifyResp := f.verify(sentCode)
	require.Equal(t, http.StatusOK, verifyResp.Code, verifyResp.Body.String())
	require.True(t, f.completer.called)
}

func TestSendEmailMFACodeOwnerTokenRNGFailureFailsClosed(t *testing.T) {
	f := newEmailClaimFixture(t)
	orig := newEmailSendOwnerToken
	newEmailSendOwnerToken = func() (string, error) {
		return "", errors.New("simulated rng failure")
	}
	t.Cleanup(func() { newEmailSendOwnerToken = orig })

	resp := f.send()
	require.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
	require.Equal(t, int32(0), f.smtp.deliveryCount())
	require.False(t, f.exists(t, "mfa_email_sent:"+f.jti))
	require.False(t, f.exists(t, "mfa_email_login:"+f.jti))
}

func TestSendEmailMFACodeRedisClaimFailureSendsNothing(t *testing.T) {
	f := newEmailClaimFixture(t)
	hook, hits := sfFault("set", "mfa_email_sent:")
	f.redis.AddHook(hook)

	resp := f.send()

	sfRequireFired(t, hits)
	require.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
	require.Equal(t, int32(0), f.smtp.deliveryCount())
	require.False(t, f.exists(t, "mfa_email_login:"+f.jti))
	require.False(t, f.exists(t, "mfa_email_sent:"+f.jti))
}

func TestSendEmailMFACodeCodeStoreFailureReleasesClaimAndAllowsRetry(t *testing.T) {
	f := newEmailClaimFixture(t)
	storeFail := &failSetOnceHook{prefix: "mfa_email_login:"}
	var rollbackHits atomic.Int32
	f.redis.AddHook(storeFail)
	f.redis.AddHook(newEvalKeyCounterHook("mfa_email_sent:", &rollbackHits))

	first := f.send()

	require.Equal(t, int32(1), storeFail.hits.Load(), "the code store fault must fire")
	require.Equal(t, http.StatusInternalServerError, first.Code, first.Body.String())
	require.Equal(t, int32(0), f.smtp.deliveryCount())
	require.GreaterOrEqual(t, rollbackHits.Load(), int32(1), "releaseEmailSendScript must run after code store failure")
	require.False(t, f.exists(t, "mfa_email_sent:"+f.jti), "claim must be released so the user can retry")
	require.False(t, f.exists(t, "mfa_email_login:"+f.jti))

	retry := f.send()
	require.Equal(t, http.StatusOK, retry.Code, retry.Body.String())
	require.Equal(t, int32(1), f.smtp.deliveryCount())

	sentCode := f.smtp.lastCode(t)
	verifyResp := f.verify(sentCode)
	require.Equal(t, http.StatusOK, verifyResp.Code, verifyResp.Body.String())
	require.True(t, f.completer.called)
}

func TestSendEmailMFACodeRollbackFailureEmitsBoundedDependencyEvent(t *testing.T) {
	f := newEmailClaimFixture(t)
	storeFail := &failSetOnceHook{prefix: "mfa_email_login:"}
	rollbackFail := &failEvalHook{prefix: "mfa_email_sent:"}
	recorder := &securityEventRecorder{}
	f.h.SetSecurityEvents(recorder)
	f.redis.AddHook(storeFail)
	f.redis.AddHook(rollbackFail)

	response := f.send()

	require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
	require.Equal(t, int32(1), storeFail.hits.Load(), "the code-store fault must reach its rollback")
	require.Equal(t, int32(1), rollbackFail.hits.Load(), "the rollback fault must fire")
	require.Equal(t, []securityevent.Event{{
		EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded,
		Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable,
	}}, recorder.events)
	requireSerializedEventPrivacy(t, recorder.events)
}

func TestSendEmailMFACodeDeliveryFailureReleasesClaimAndCodeAndAllowsRetry(t *testing.T) {
	f := newEmailClaimFixture(t)
	f.smtp.failNext.Store(true)

	first := f.send()

	require.Equal(t, http.StatusInternalServerError, first.Code, first.Body.String())
	var body struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &body))
	require.Equal(t, "Failed to send verification email", body.Error)
	require.Equal(t, int32(0), f.smtp.deliveryCount())
	require.False(t, f.exists(t, "mfa_email_sent:"+f.jti), "claim must be released on delivery failure")
	require.False(t, f.exists(t, "mfa_email_login:"+f.jti), "stored code must be cleared on delivery failure")

	retry := f.send()
	require.Equal(t, http.StatusOK, retry.Code, retry.Body.String())
	require.Equal(t, int32(1), f.smtp.deliveryCount())

	sentCode := f.smtp.lastCode(t)
	verifyResp := f.verify(sentCode)
	require.Equal(t, http.StatusOK, verifyResp.Code, verifyResp.Body.String())
	require.True(t, f.completer.called)
}

func TestReleaseEmailSendRollbackFailureHasNoRoutineLog(t *testing.T) {
	var buf bytes.Buffer
	_, redisClient := newEnrollmentRedis(t)
	hook := &failEvalHook{prefix: "mfa_email_sent:"}
	redisClient.AddHook(hook)

	h := NewHandler(nil, redisClient, logger.NewWithWriter(&buf), nil, "test", nil, "test")

	const (
		jti  = "jti-sensitive-marker-111"
		code = "948271"
	)
	claimID := uuid.NewString()
	sentKey := "mfa_email_sent:" + jti
	codeKey := "mfa_email_login:" + jti
	require.NoError(t, redisClient.Set(context.Background(), codeKey, code, emailCodeTTL).Err())

	err := h.releaseEmailSend(context.Background(), claimID, sentKey, codeKey)

	require.Equal(t, int32(1), hook.hits.Load(), "releaseEmailSendScript fault must fire")
	require.Error(t, err, "the rollback failure must remain observable to the restricted-event caller")
	require.Empty(t, buf.String(), "rollback failure must not fall back to routine output")
}

func TestSendEmailMFACodeStaleRollbackProtectsNewerOwnerAndCode(t *testing.T) {
	f := newEmailClaimFixture(t)
	f.smtp.failNext.Store(true)

	ownerB := uuid.NewString()
	const codeB = "654321"
	sentKey := "mfa_email_sent:" + f.jti
	codeKey := "mfa_email_login:" + f.jti

	hook := &beforeEvalOnceHook{
		prefix: "mfa_email_sent:",
		fn: func() {
			ctx := context.Background()
			ownerA, err := f.cleanRedis.Get(ctx, sentKey).Result()
			require.NoError(t, err)
			_, err = uuid.Parse(ownerA)
			require.NoError(t, err)
			require.NotEqual(t, ownerB, ownerA)

			require.NoError(t, f.cleanRedis.Set(ctx, sentKey, ownerB, emailCodeTTL).Err())
			require.NoError(t, f.cleanRedis.Set(ctx, codeKey, codeB, emailCodeTTL).Err())
		},
	}
	f.redis.AddHook(hook)

	resp := f.send()

	require.Equal(t, int32(1), hook.hits.Load(), "intercept hook before releaseEmailSendScript must fire")
	require.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
	require.Equal(t, int32(0), f.smtp.deliveryCount())

	gotOwner, err := f.cleanRedis.Get(context.Background(), sentKey).Result()
	require.NoError(t, err)
	require.Equal(t, ownerB, gotOwner, "stale rollback must not delete or overwrite Owner B's claim")

	gotCode, err := f.cleanRedis.Get(context.Background(), codeKey).Result()
	require.NoError(t, err)
	require.Equal(t, codeB, gotCode, "stale rollback must not delete Owner B's stored login code")

	verifyResp := f.verify(codeB)
	require.Equal(t, http.StatusOK, verifyResp.Code, verifyResp.Body.String())
	require.True(t, f.completer.called)
}
