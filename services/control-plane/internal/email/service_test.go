package email

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testHost       = "127.0.0.1"
	testFrom       = "noreply@concord.test"
	testOwnerEmail = "owner@example.com"
	testUserEmail  = "user@example.com"
	smtpOK         = "250 OK"
)

// ── Helpers ─────────────────────────────────────────────────────────────────

func newDevService() *Service {
	cfg := &config.Config{
		SMTPHost:    "", // empty = dev mode
		Environment: "development",
	}
	return NewService(cfg, logger.New("test"))
}

// selfSignedTLS generates a self-signed TLS certificate for the mock SMTP server.
func selfSignedTLS() *tls.Config {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost", testHost},
		IPAddresses:  []net.IP{net.ParseIP(testHost)},
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, _ := tls.X509KeyPair(certPEM, keyPEM)
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12} //nolint:gosec // test-only self-signed cert
}

// mockSMTPServer starts a local SMTP server that supports STARTTLS.
// Returns the listener address and a function to retrieve the captured message.
type smtpCapture struct {
	mu   sync.Mutex
	msgs []string
}

func (c *smtpCapture) add(msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, msg)
}

func (c *smtpCapture) last() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.msgs) == 0 {
		return ""
	}
	return c.msgs[len(c.msgs)-1]
}

type mockSMTPOpts struct {
	advertiseSTARTTLS bool
	rejectAuth        bool
}

func startMockSMTP(t *testing.T, opts mockSMTPOpts) (addr string, capture *smtpCapture) {
	t.Helper()
	tlsCfg := selfSignedTLS()
	ln, err := net.Listen("tcp", testHost+":0")
	require.NoError(t, err)
	capture = &smtpCapture{}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			go handleSMTPConn(conn, tlsCfg, capture, opts)
		}
	}()

	return ln.Addr().String(), capture
}

func handleSMTPConn(conn net.Conn, tlsCfg *tls.Config, capture *smtpCapture, opts mockSMTPOpts) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	write := func(s string) { _, _ = fmt.Fprintf(conn, "%s\r\n", s) }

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
			if opts.advertiseSTARTTLS {
				write("250-STARTTLS")
			}
			write("250-AUTH PLAIN LOGIN")
			write(smtpOK)

		case upper == "STARTTLS":
			if !opts.advertiseSTARTTLS {
				write("502 Not supported")
				continue
			}
			write("220 Ready to start TLS")
			tlsConn := tls.Server(conn, tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			r = bufio.NewReader(conn)
			write = func(s string) { _, _ = fmt.Fprintf(conn, "%s\r\n", s) }

		case strings.HasPrefix(upper, "AUTH"):
			if opts.rejectAuth {
				write("535 Authentication failed")
				continue
			}
			write("235 Authentication successful")

		case strings.HasPrefix(upper, "MAIL FROM:"):
			write(smtpOK)

		case strings.HasPrefix(upper, "RCPT TO:"):
			write(smtpOK)

		case upper == "DATA":
			write("354 Start mail input")
			var body strings.Builder
			for {
				dataLine, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(dataLine) == "." {
					break
				}
				body.WriteString(dataLine)
			}
			capture.add(body.String())
			write(smtpOK)

		case upper == "QUIT":
			write("221 Bye")
			return

		default:
			write("500 Unrecognized command")
		}
	}
}

// newProdService creates a service pointing at the given mock SMTP address.
func newProdService(addr string) *Service {
	host, port, _ := net.SplitHostPort(addr)
	p := 0
	_, _ = fmt.Sscanf(port, "%d", &p)
	return &Service{
		host:      host,
		port:      p,
		username:  "testuser",
		password:  "testpass", //nolint:gosec // test credential
		from:      testFrom,
		log:       logger.New("test"),
		devMode:   false,
		tlsConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // test-only: self-signed cert
	}
}

// ── Existing Tests ──────────────────────────────────────────────────────────

func TestNewServiceDevMode(t *testing.T) {
	svc := newDevService()
	assert.True(t, svc.IsDevMode())
	assert.True(t, svc.devMode)
}

func TestNewServiceProductionMode(t *testing.T) {
	cfg := &config.Config{
		SMTPHost:     "smtp.example.com",
		SMTPPort:     587,
		SMTPUsername: "user",
		SMTPPassword: "pass",
		SMTPFrom:     "noreply@example.com",
	}
	svc := NewService(cfg, logger.New("test"))
	assert.False(t, svc.IsDevMode())
}

func TestSendVerificationCodeDevMode(t *testing.T) {
	svc := newDevService()
	err := svc.SendVerificationCode("test@example.com", "123456")
	assert.NoError(t, err)
}

func TestSendRecoveryCodeDevMode(t *testing.T) {
	svc := newDevService()
	err := svc.SendRecoveryCode("test@example.com", "654321", 15)
	assert.NoError(t, err)
}

func TestSendOwnershipTransferNotificationDevMode(t *testing.T) {
	svc := newDevService()
	err := svc.SendOwnershipTransferNotification(
		testOwnerEmail,
		"My Server",
		"newowner",
		"token-abc-123",
	)
	assert.NoError(t, err)
}

func TestSendAccountErasureConfirmationDevModeFailsClosed(t *testing.T) {
	svc := newDevService()

	err := svc.SendAccountErasureConfirmation(
		testUserEmail,
		"concord://account-erasure/confirm/00000000-0000-4000-8000-000000000001/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	)

	require.ErrorIs(t, err, ErrDeliveryNotConfigured)
}

// Without SMTP, only development and test may log what they would have sent.
// Anywhere else every send fails and the secret never reaches the log: a
// recovery code resets the account, and staging runs without SMTP (security
// review, PR #3460).
func TestDevModeLogsCodesOnlyInDevelopmentAndTest(t *testing.T) {
	sends := map[string]func(*Service) error{
		"verification": func(s *Service) error { return s.SendVerificationCode(testUserEmail, "123456") },
		"recovery":     func(s *Service) error { return s.SendRecoveryCode(testUserEmail, "123456", 15) },
		"recovery key": func(s *Service) error { return s.SendRecoveryKey(testUserEmail, "123456", 15) },
		"ownership": func(s *Service) error {
			return s.SendOwnershipTransferNotification(testOwnerEmail, "Srv", "new", "123456")
		},
	}
	for _, env := range []string{"development", "test", "staging", "production", "", "Development"} {
		allowed := env == "development" || env == "test"
		for name, send := range sends {
			t.Run(fmt.Sprintf("%q/%s", env, name), func(t *testing.T) {
				var logs bytes.Buffer
				svc := NewService(&config.Config{Environment: env}, logger.NewWithWriter(&logs))
				require.True(t, svc.IsDevMode(), "no SMTP is still dev mode, whatever the environment")

				err := send(svc)

				if allowed {
					require.NoError(t, err)
					require.Contains(t, logs.String(), "123456")
					return
				}
				require.ErrorIs(t, err, ErrDeliveryNotConfigured)
				require.NotContains(t, logs.String(), "123456", "the secret must not be logged")
			})
		}
	}
}

func TestSendTemplatedEmailInvalidFrom(t *testing.T) {
	svc := &Service{
		from:    "invalid-email",
		devMode: false,
	}
	err := svc.sendTemplatedEmail("to@example.com", "Test", verificationTmpl, map[string]string{"Code": "123456"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid from address")
}

func TestSendTemplatedEmailInvalidTo(t *testing.T) {
	svc := &Service{
		from:    "valid@example.com",
		devMode: false,
	}
	err := svc.sendTemplatedEmail("invalid-email", "Test", verificationTmpl, map[string]string{"Code": "123456"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid to address")
}

func TestTemplatesLoad(t *testing.T) {
	assert.NotNil(t, verificationTmpl)
	assert.NotNil(t, recoveryTmpl)
	assert.NotNil(t, ownershipTransferTmpl)
	assert.NotNil(t, accountErasureConfirmationTmpl)
	assert.NotNil(t, accountChangeRecoveryNoticeTmpl)
}

// ── Production Path Tests (mock SMTP) ───────────────────────────────────────

func TestSendVerificationCodeProd(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)

	err := svc.SendVerificationCode(testUserEmail, "987654")
	require.NoError(t, err)

	msg := capture.last()
	assert.Contains(t, msg, "987654", "message body should contain the verification code")
	assert.Contains(t, msg, "verify your email", "message body should contain verification prompt")
	assert.Contains(t, msg, "Subject: Your Concord verification code")
	assert.Contains(t, msg, "From: ")
	assert.Contains(t, msg, "To: ")
	assert.Contains(t, msg, "MIME-Version: 1.0")
	assert.Contains(t, msg, "Content-Type: text/html")
}

func TestSendRecoveryCodeProd(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)

	err := svc.SendRecoveryCode(testUserEmail, "112233", 15)
	require.NoError(t, err)

	msg := capture.last()
	assert.Contains(t, msg, "112233", "message body should contain the recovery code")
	assert.Contains(t, msg, "recover your account", "message body should contain recovery prompt")
	assert.Contains(t, msg, "Subject: Your Concord account recovery code")
}

func TestSendOwnershipTransferProd(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)

	err := svc.SendOwnershipTransferNotification(
		testOwnerEmail,
		"Test Server",
		"newowner42",
		"reversal-token-xyz",
	)
	require.NoError(t, err)

	msg := capture.last()
	assert.Contains(t, msg, "Test Server")
	assert.Contains(t, msg, "newowner42")
	assert.Contains(t, msg, "reversal-token-xyz")
	assert.Contains(t, msg, "Subject: Ownership transfer initiated for Test Server")
}

func TestSendAccountErasureConfirmationProd(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)
	confirmationURL := "concord://account-erasure/confirm/00000000-0000-4000-8000-000000000001/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	err := svc.SendAccountErasureConfirmation(testUserEmail, confirmationURL)
	require.NoError(t, err)

	msg := capture.last()
	assert.Contains(t, msg, confirmationURL)
	assert.Contains(t, msg, "Confirm account erasure")
	assert.Contains(t, msg, "Subject: Confirm your Concord account erasure")
}

func TestSendAccountErasureConfirmationRejectsUnexpectedLink(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)
	const (
		prefix = "concord://account-erasure/confirm/"
		id     = "00000000-0000-4000-8000-000000000001"
		token  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	)

	for name, link := range map[string]string{
		"other scheme":          "https://example.test/not-an-erasure-link",
		"javascript":            "javascript:alert(1)",
		"attribute break-out":   prefix + id + "/x\"onmouseover=\"alert(1)",
		"too long":              prefix + id + "/" + token + strings.Repeat("A", 200),
		"line break":            prefix + id + "/" + token + "\r\n",
		"other host":            "concord://other/confirm/" + id + "/" + token,
		"user info":             "concord://user@account-erasure/confirm/" + id + "/" + token,
		"query":                 prefix + id + "/" + token + "?x=1",
		"fragment":              prefix + id + "/" + token + "#x",
		"escaped path":          prefix + id + "/" + token[:40] + "%41AA",
		"other action":          "concord://account-erasure/verify/" + id + "/" + token,
		"missing token":         prefix + id,
		"short request id":      prefix + id[:35] + "/" + token,
		"request id dash moved": prefix + "00000000a0000-4000-8000-000000000001/" + token,
		"uppercase request id":  prefix + strings.ToUpper("0000000a-0000-4000-8000-000000000001") + "/" + token,
		"short token":           prefix + id + "/" + token[:42],
		"token bad character":   prefix + id + "/" + token[:42] + "+",
	} {
		require.Error(t, svc.SendAccountErasureConfirmation(testUserEmail, link), name)
	}
	assert.Empty(t, capture.last(), "a refused link sends no email")
}

// ── Sanitization Tests ──────────────────────────────────────────────────────

func TestSubjectSanitization(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)

	// Inject CRLF into subject via ownership transfer (which builds dynamic subjects)
	err := svc.SendOwnershipTransferNotification(
		testOwnerEmail,
		"Evil\r\nBcc: attacker@evil.com\r\nSubject: Hijacked",
		"newowner",
		"token",
	)
	require.NoError(t, err)

	msg := capture.last()
	// Extract SMTP headers (everything before the first blank line)
	headerEnd := strings.Index(msg, "\r\n\r\n")
	require.Greater(t, headerEnd, 0, "message should have header/body separator")
	headers := msg[:headerEnd]

	// Verify no injected header lines — Bcc: must not appear at line start
	for _, line := range strings.Split(headers, "\r\n") {
		assert.False(t, strings.HasPrefix(line, "Bcc:"), "injected Bcc header should not exist")
	}
	// Subject should be collapsed onto one line (CRLFs stripped from server name)
	assert.Contains(t, headers, "Subject: Ownership transfer initiated for Evil")
}

func TestServerNameSanitization(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)

	err := svc.SendOwnershipTransferNotification(
		testOwnerEmail,
		"Server\r\nName",
		"newowner",
		"token",
	)
	require.NoError(t, err)

	msg := capture.last()
	// Subject should not contain the raw CRLF
	assert.NotContains(t, msg, "Subject: Ownership transfer initiated for Server\r\nName")
}

// ── Template Rendering Tests ────────────────────────────────────────────────

func TestTemplateRenderingVerification(t *testing.T) {
	var body strings.Builder
	err := verificationTmpl.Execute(&body, map[string]string{"Code": "TESTCODE"})
	require.NoError(t, err)
	html := body.String()
	assert.Contains(t, html, "TESTCODE")
	assert.Contains(t, html, "verify your email")
	assert.Contains(t, html, "10 minutes")
	assert.Contains(t, html, "<!DOCTYPE html>")
}

func TestTemplateRenderingRecovery(t *testing.T) {
	var body strings.Builder
	err := recoveryTmpl.Execute(&body, map[string]any{"Code": "RECOVERME", "Minutes": 10})
	require.NoError(t, err)
	html := body.String()
	assert.Contains(t, html, "RECOVERME")
	assert.Contains(t, html, "recover your account")
}

func TestTemplateRenderingOwnershipTransfer(t *testing.T) {
	var body strings.Builder
	err := ownershipTransferTmpl.Execute(&body, map[string]string{
		"ServerName":       "My Cool Server",
		"NewOwnerUsername": "alice",
		"ReversalToken":    "abc-def-123",
	})
	require.NoError(t, err)
	html := body.String()
	assert.Contains(t, html, "My Cool Server")
	assert.Contains(t, html, "alice")
	assert.Contains(t, html, "abc-def-123")
	assert.Contains(t, html, "24 hours")
}

// ── SMTP Error Path Tests ───────────────────────────────────────────────────

func TestSendMailNoSTARTTLS(t *testing.T) {
	addr, _ := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: false})
	svc := newProdService(addr)

	err := svc.SendVerificationCode(testUserEmail, "123456")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "STARTTLS")
}

func TestSendMailAuthFailure(t *testing.T) {
	addr, _ := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true, rejectAuth: true})
	svc := newProdService(addr)

	err := svc.SendVerificationCode(testUserEmail, "123456")
	require.Error(t, err)
	assert.Regexp(t, `^SMTP auth: server answered \d{3}$`, err.Error())
}

// Of a server's reply only the code is kept.
func TestSMTPStepErrorDropsTheServerText(t *testing.T) {
	reply := fmt.Errorf("wrapped: %w", &textproto.Error{Code: 550, Msg: "no such user " + testUserEmail})
	assert.EqualError(t, smtpStepError("SMTP RCPT TO", reply), "SMTP RCPT TO: server answered 550")
	malformed := textproto.ProtocolError("invalid response code: no such user " + testUserEmail)
	assert.EqualError(t, smtpStepError("SMTP RCPT TO", malformed), "SMTP RCPT TO: malformed server reply")
	require.ErrorIs(t, smtpStepError("SMTP DATA", io.EOF), io.EOF)
}

func TestSendMailDialFailure(t *testing.T) {
	svc := &Service{
		host:    testHost,
		port:    1, // nothing listening
		from:    testFrom,
		log:     logger.New("test"),
		devMode: false,
	}
	err := svc.SendVerificationCode(testUserEmail, "123456")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dial SMTP")
}

func TestSendMailNoAuth(t *testing.T) {
	// Service with no username should skip AUTH step
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	host, port, _ := net.SplitHostPort(addr)
	p := 0
	_, _ = fmt.Sscanf(port, "%d", &p)
	svc := &Service{
		host:      host,
		port:      p,
		username:  "", // no auth
		password:  "",
		from:      testFrom,
		log:       logger.New("test"),
		devMode:   false,
		tlsConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // test-only: self-signed cert
	}
	err := svc.SendVerificationCode(testUserEmail, "123456")
	require.NoError(t, err)
	assert.NotEmpty(t, capture.last())
}

func TestRecoveryKeyTemplateRendersKeyAndMinutes(t *testing.T) {
	var body strings.Builder
	err := recoveryKeyTmpl.Execute(&body, map[string]any{"Key": "abcDEF_123-key", "Minutes": 60})
	require.NoError(t, err)
	html := body.String()
	assert.Contains(t, html, "abcDEF_123-key")
	assert.Contains(t, html, "expires in 60 minutes")
	assert.Contains(t, html, "Paste this key")
}

func TestRecoveryTemplateRendersMinutes(t *testing.T) {
	var body strings.Builder
	err := recoveryTmpl.Execute(&body, map[string]any{"Code": "123456", "Minutes": 15})
	require.NoError(t, err)
	assert.Contains(t, body.String(), "expires in 15 minutes")
}

func TestSendRecoveryKeyWithoutDeliveryFails(t *testing.T) {
	svc := NewService(&config.Config{SMTPHost: "", Environment: "production"}, logger.New("test"))
	require.ErrorIs(t, svc.SendRecoveryKey(testUserEmail, "key", 15), ErrDeliveryNotConfigured)
}

func TestSendRecoveryKeyProd(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)
	require.NoError(t, svc.SendRecoveryKey(testUserEmail, "Zm9vYmFyYmF6cXV4", 15))
	msg := capture.last()
	assert.Contains(t, msg, "Zm9vYmFyYmF6cXV4")
	assert.Contains(t, msg, "Your Concord account recovery key")
}

func TestSendPromotionalGrant_ProdSanitizesAndEscapes(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)
	err := svc.SendPromotionalGrant(testUserEmail, PromotionalGrantParams{
		Subject:       "Hello\r\nBcc: evil@example.com",
		Username:      "<script>alert(1)</script>",
		Headline:      "Welcome to v1.0",
		Message:       "Enjoy 60 days\r\non us.",
		PlanLabel:     "Hypersonic (Mach 1)",
		DurationLabel: "60 days",
		ExpiresLabel:  "April 1, 2027",
		Code:          "V1-ABCDE-FGHIJ-KLMNP",
	})
	require.NoError(t, err)
	msg := capture.last()
	assert.NotContains(t, msg, "\r\nBcc:")
	assert.NotContains(t, msg, "<script>")
	assert.Contains(t, msg, "&lt;script&gt;alert(1)&lt;/script&gt;")
	assert.Contains(t, msg, "Enjoy 60 dayson us.")
	assert.Contains(t, msg, "Your 60 days period starts when you redeem this code")
	assert.Contains(t, msg, "V1-ABCDE-FGHIJ-KLMNP")
	assert.Contains(t, msg, "Hypersonic (Mach 1)")
	assert.Contains(t, msg, "April 1, 2027")
}

func TestSendPromotionalGrant_DevModeNeverLogsSecretAndProdRefusesUnsetSMTP(t *testing.T) {
	secret := "V1-SECRET-NEVER-LOG"
	svcProd := NewService(&config.Config{SMTPHost: "", Environment: "production"}, logger.New("test"))
	require.ErrorIs(t, svcProd.SendPromotionalGrant(testUserEmail, PromotionalGrantParams{Code: secret}), ErrDeliveryNotConfigured)

	svcStaging := NewService(&config.Config{SMTPHost: "", Environment: "staging"}, logger.New("test"))
	require.ErrorIs(t, svcStaging.SendPromotionalGrant(testUserEmail, PromotionalGrantParams{Code: secret}), ErrDeliveryNotConfigured)

	svcDev := NewService(&config.Config{SMTPHost: "", Environment: "development"}, logger.New("test"))
	require.NoError(t, svcDev.SendPromotionalGrant(testUserEmail, PromotionalGrantParams{
		Subject:       "Test",
		PlanLabel:     "Hypersonic (Mach 1)",
		DurationLabel: "60 days",
		ExpiresLabel:  "April 1, 2027",
		Code:          secret,
	}))
}

func TestSendAccountChangeRecoveryNoticeDevModeFailsClosed(t *testing.T) {
	svc := newDevService()
	err := svc.SendAccountChangeRecoveryNotice(testUserEmail, "email", "https://concordvoice.chat/recovery")
	require.ErrorIs(t, err, ErrDeliveryNotConfigured)
}

func TestSendAccountChangeRecoveryNoticeProd(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)

	t.Run("email change with portal URL", func(t *testing.T) {
		portal := "https://concordvoice.chat/recovery"
		require.NoError(t, svc.SendAccountChangeRecoveryNotice(testUserEmail, "email", portal))
		msg := capture.last()
		assert.Contains(t, msg, "Subject: Security alert: your Concord Voice email was changed")
		assert.Contains(t, msg, "primary email address")
		assert.Contains(t, msg, "24 hours")
		assert.Contains(t, msg, "compromised")
		assert.Contains(t, msg, "different trusted device and network")
		assert.Contains(t, msg, `href="`+portal+`"`)
		assert.Contains(t, msg, "concordvoice.chat")
		assert.NotContains(t, msg, portal+"?")
		assert.NotContains(t, msg, "token=")
	})

	t.Run("password change with portal URL", func(t *testing.T) {
		portal := "https://concordvoice.chat/recovery"
		require.NoError(t, svc.SendAccountChangeRecoveryNotice(testUserEmail, "password", portal))
		msg := capture.last()
		assert.Contains(t, msg, "Subject: Security alert: your Concord Voice password was changed")
		assert.Contains(t, msg, "Your account password was changed")
		assert.Contains(t, msg, "24 hours")
		assert.Contains(t, msg, `href="`+portal+`"`)
	})

	t.Run("empty portal URL omits link and instructs to open app", func(t *testing.T) {
		require.NoError(t, svc.SendAccountChangeRecoveryNotice(testUserEmail, "email", ""))
		msg := capture.last()
		assert.Contains(t, msg, "Open the Concord Voice app and start the Recovery flow")
		assert.NotContains(t, msg, "Open Recovery Portal")
		assert.NotContains(t, msg, `href=""`)
	})
}

func TestSendAccountChangeRecoveryNoticeValidation(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)

	for _, kind := range []string{"", "username", "email\r\n", "EMAIL", "phone"} {
		require.ErrorContains(t, svc.SendAccountChangeRecoveryNotice(testUserEmail, kind, "https://concordvoice.chat/recovery"), "invalid account change kind", kind)
	}

	for name, portal := range map[string]string{ //nolint:gosec // negative test cases for rejected URL shapes
		"http scheme":   "http://concordvoice.chat/recovery",
		"javascript":    "javascript:alert(1)",
		"missing host":  "https:///recovery",
		"with query":    "https://concordvoice.chat/recovery?token=secret",
		"force query":   "https://concordvoice.chat/recovery?",
		"with fragment": "https://concordvoice.chat/recovery#x",
		"with userinfo": "https://user:pass@concordvoice.chat/recovery", // pragma: allowlist secret; trufflehog:ignore -- synthetic URL fixture
		"crlf":          "https://concordvoice.chat/recovery\r\n",
	} {
		require.ErrorContains(t, svc.SendAccountChangeRecoveryNotice(testUserEmail, "email", portal), "invalid recovery portal URL", name)
	}

	require.ErrorContains(t, svc.SendAccountChangeRecoveryNotice("victim@example.com\r\nBcc: evil@example.com", "email", "https://concordvoice.chat/recovery"), "invalid to address")
	assert.Empty(t, capture.last(), "rejected calls must not send email")
}

func TestSendSecurityNoticeWithoutDeliveryFails(t *testing.T) {
	svc := NewService(&config.Config{SMTPHost: "", Environment: "production"}, logger.New("test"))
	require.ErrorIs(t, svc.SendSecurityNotice(testUserEmail, "Security alert", "Your authenticator changed."), ErrDeliveryNotConfigured)
}

func TestSendSecurityNoticeDevMode(t *testing.T) {
	svc := newDevService()
	require.NoError(t, svc.SendSecurityNotice(testUserEmail, "Security\r\nalert", "Your authenticator changed."))
}

func TestSendSecurityNoticeRejectsControlCharsInRecipient(t *testing.T) {
	svc := NewService(&config.Config{SMTPHost: "smtp.example.test", SMTPFrom: testFrom, Environment: "production"}, logger.New("test"))
	err := svc.SendSecurityNotice("bad\r\n@example.com", "Security alert", "Body")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "control character")
}

func TestSendSecurityNoticeProd(t *testing.T) {
	addr, capture := startMockSMTP(t, mockSMTPOpts{advertiseSTARTTLS: true})
	svc := newProdService(addr)
	require.NoError(t, svc.SendSecurityNotice(testUserEmail, "Security <alert>", "Authenticator changed & verified."))
	msg := capture.last()
	assert.Contains(t, msg, "Security &lt;alert&gt;")
	assert.Contains(t, msg, "Authenticator changed &amp; verified.")
	assert.Contains(t, msg, "To: <"+testUserEmail+">")
}

func TestSendSecurityNoticeAddressValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		from    string
		to      string
		wantErr string
	}{
		{name: "control char in from", from: "bad\r\n@example.com", to: testUserEmail, wantErr: "control character"},
		{name: "invalid from address", from: "not-an-address", to: testUserEmail, wantErr: "invalid from address"},
		{name: "invalid to address", from: testFrom, to: "not-an-address", wantErr: "invalid to address"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(&config.Config{SMTPHost: "smtp.example.test", SMTPFrom: tc.from, Environment: "production"}, logger.New("test"))
			err := svc.SendSecurityNotice(tc.to, "Security alert", "Body")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}
