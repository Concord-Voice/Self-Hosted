// Package email provides email sending functionality for user verification and notifications.
package email

import (
	"crypto/tls"
	"crypto/x509"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

//go:embed templates/*.html
var templateFS embed.FS

var verificationTmpl = template.Must(template.ParseFS(templateFS, "templates/verification.html"))
var recoveryTmpl = template.Must(template.ParseFS(templateFS, "templates/recovery.html"))
var recoveryKeyTmpl = template.Must(template.ParseFS(templateFS, "templates/recovery_key.html"))
var ownershipTransferTmpl = template.Must(template.ParseFS(templateFS, "templates/ownership_transfer.html"))
var accountErasureConfirmationTmpl = template.Must(template.ParseFS(templateFS, "templates/account_erasure_confirmation.html"))
var promotionalGrantTmpl = template.Must(template.ParseFS(templateFS, "templates/promotional_grant.html"))
var accountChangeRecoveryNoticeTmpl = template.Must(template.ParseFS(templateFS, "templates/account_change_recovery_notice.html"))

// PromotionalGrantParams holds the rendered content for a promotional
// redemption-code email. Code is secret-bearing and is never logged.
type PromotionalGrantParams struct {
	Subject       string
	Username      string
	Headline      string
	Message       string
	PlanLabel     string
	DurationLabel string
	ExpiresLabel  string
	Code          string
}

const (
	errInvalidFromAddr = "invalid from address: %w"
	errInvalidToAddr   = "invalid to address: %w"
	headerFrom         = "From: "
	mimeVersion        = "MIME-Version: 1.0\r\n"
	contentTypeHTML    = "Content-Type: text/html; charset=UTF-8\r\n"
	forbiddenAddrChars = "\r\n\x00"
)

// ErrDeliveryNotConfigured is returned for a send when SMTP is unset outside
// development and test.
var ErrDeliveryNotConfigured = errors.New("email delivery is not configured")

// Service sends emails via SMTP. When SMTPHost is empty (dev mode), codes are
// logged to stdout instead of sent, but only when the environment is exactly
// development or test. Anywhere else a send fails instead: a logged code or
// reversal token is a credential in the logs, and staging runs without SMTP.
type Service struct {
	host      string
	port      int
	username  string
	password  string // #nosec G101 -- struct field name, not a secret
	from      string
	log       *logger.Logger
	devMode   bool
	logCodes  bool        // devMode in development or test
	tlsConfig *tls.Config // nil = default (verify against system CAs); set in tests only
}

// NewService creates an email service from the application config.
func NewService(cfg *config.Config, log *logger.Logger) *Service {
	devMode := cfg.SMTPHost == ""
	return &Service{
		host:     cfg.SMTPHost,
		port:     cfg.SMTPPort,
		username: cfg.SMTPUsername,
		password: cfg.SMTPPassword, // #nosec G101 -- loaded from env, not hardcoded
		from:     cfg.SMTPFrom,
		log:      log,
		devMode:  devMode,
		logCodes: devMode && (cfg.Environment == "development" || cfg.Environment == "test"),
	}
}

// SetTrustedRoots supplies a CA pool for the configured SMTP host.
func (s *Service) SetTrustedRoots(roots *x509.CertPool) {
	if roots != nil {
		s.tlsConfig = &tls.Config{RootCAs: roots, ServerName: s.host, MinVersion: tls.VersionTLS12}
	}
}

func canonicalizeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func stripControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, s)
}

// sendTemplatedEmail renders a template with data, builds the message, and sends it.
func (s *Service) sendTemplatedEmail(to, subject string, tmpl *template.Template, data interface{}) error {
	// Sanitize subject to prevent SMTP header injection
	subject = stripControlChars(subject)

	var body strings.Builder
	if err := tmpl.Execute(&body, data); err != nil {
		return fmt.Errorf("render email template: %w", err)
	}

	if strings.ContainsAny(s.from, forbiddenAddrChars) {
		return fmt.Errorf(errInvalidFromAddr, errors.New("control character in address"))
	}
	if strings.ContainsAny(to, forbiddenAddrChars) {
		return fmt.Errorf(errInvalidToAddr, errors.New("control character in address"))
	}

	fromAddr, err := mail.ParseAddress(s.from)
	if err != nil {
		return fmt.Errorf(errInvalidFromAddr, err)
	}
	toAddr, err := mail.ParseAddress(to)
	if err != nil {
		return fmt.Errorf(errInvalidToAddr, err)
	}

	msg := headerFrom + fromAddr.String() + "\r\n" +
		"To: " + toAddr.String() + "\r\n" +
		"Subject: " + subject + "\r\n" +
		mimeVersion +
		contentTypeHTML +
		"\r\n" +
		canonicalizeCRLF(body.String())

	return s.sendMail(fromAddr.Address, toAddr.Address, msg)
}

// SendVerificationCode sends a 6-digit verification code to the given email address.
func (s *Service) SendVerificationCode(to, code string) error {
	if s.devMode {
		if !s.logCodes {
			return ErrDeliveryNotConfigured
		}
		s.log.Info("DEV MODE — email verification code", "to", to, "code", code)
		return nil
	}
	return s.sendTemplatedEmail(to, "Your Concord verification code", verificationTmpl, map[string]string{"Code": code})
}

// SendSecurityNotice sends a plain-HTML security alert email without any
// embedded code, secret, or credential material.
func (s *Service) SendSecurityNotice(to, subject, message string) error {
	subject = stripControlChars(subject)
	if s.devMode {
		if !s.logCodes {
			return ErrDeliveryNotConfigured
		}
		s.log.Info("DEV MODE — security notice email", "to", to, "subject", subject)
		return nil
	}
	if strings.ContainsAny(s.from, forbiddenAddrChars) {
		return fmt.Errorf(errInvalidFromAddr, errors.New("control character in address"))
	}
	if strings.ContainsAny(to, forbiddenAddrChars) {
		return fmt.Errorf(errInvalidToAddr, errors.New("control character in address"))
	}
	fromAddr, err := mail.ParseAddress(s.from)
	if err != nil {
		return fmt.Errorf(errInvalidFromAddr, err)
	}
	toAddr, err := mail.ParseAddress(to)
	if err != nil {
		return fmt.Errorf(errInvalidToAddr, err)
	}
	htmlBody := "<!DOCTYPE html><html><body><h2>" + template.HTMLEscapeString(subject) +
		"</h2><p>" + template.HTMLEscapeString(message) + "</p></body></html>"
	msg := headerFrom + fromAddr.String() + "\r\n" +
		"To: " + toAddr.String() + "\r\n" +
		"Subject: " + subject + "\r\n" +
		mimeVersion +
		contentTypeHTML +
		"\r\n" +
		canonicalizeCRLF(htmlBody)
	return s.sendMail(fromAddr.Address, toAddr.Address, msg)
}

// SendRecoveryCode sends a 6-digit account recovery code that expires in
// minutes.
func (s *Service) SendRecoveryCode(to, code string, minutes int) error {
	if s.devMode {
		if !s.logCodes {
			return ErrDeliveryNotConfigured
		}
		s.log.Info("DEV MODE — account recovery code", "to", to, "code", code)
		return nil
	}
	return s.sendTemplatedEmail(to, "Your Concord account recovery code", recoveryTmpl, map[string]any{"Code": code, "Minutes": minutes})
}

// SendRecoveryKey sends a single-use account recovery key that expires in
// minutes.
func (s *Service) SendRecoveryKey(to, key string, minutes int) error {
	if s.devMode {
		if !s.logCodes {
			return ErrDeliveryNotConfigured
		}
		s.log.Info("DEV MODE — account recovery key", "to", to, "key", key)
		return nil
	}
	return s.sendTemplatedEmail(to, "Your Concord account recovery key", recoveryKeyTmpl, map[string]any{"Key": key, "Minutes": minutes})
}

// SendAccountErasureConfirmation sends the one-use deep link that confirms an
// unverified-email account's freshly authenticated erasure intent. The link is
// secret-bearing, so unlike development verification codes it is never logged.
func (s *Service) SendAccountErasureConfirmation(to, confirmationURL string) error {
	if s.devMode {
		return ErrDeliveryNotConfigured
	}
	safeURL, err := accountErasureConfirmationURL(confirmationURL)
	if err != nil {
		return err
	}
	return s.sendTemplatedEmail(to, "Confirm your Concord account erasure", accountErasureConfirmationTmpl, struct {
		ConfirmationURL template.URL
	}{ConfirmationURL: safeURL})
}

// SendAccountChangeRecoveryNotice sends a tokenless security notice informing
// the user that their primary email or password was changed and that they have
// 24 hours to enter Recovery Mode if unauthorized. changeKind must be "email"
// or "password". portalURL, when non-empty, must be a static HTTPS URL with no
// userinfo, query parameters, or fragment.
func (s *Service) SendAccountChangeRecoveryNotice(to, changeKind, portalURL string) error {
	if s.devMode {
		return ErrDeliveryNotConfigured
	}
	var changeLabel, subject string
	switch changeKind {
	case "email":
		changeLabel = "primary email address"
		subject = "Security alert: your Concord Voice email was changed"
	case "password":
		changeLabel = "password"
		subject = "Security alert: your Concord Voice password was changed"
	default:
		return errors.New("invalid account change kind")
	}
	if err := validateRecoveryPortalURL(portalURL); err != nil {
		return err
	}
	// The template writes "https://" itself, so the link cannot use another
	// scheme. A valid, non-empty URL always starts with those eight characters.
	portalAddress := ""
	if portalURL != "" {
		portalAddress = portalURL[len("https://"):]
	}
	return s.sendTemplatedEmail(to, subject, accountChangeRecoveryNoticeTmpl, struct {
		ChangeLabel   string
		PortalAddress string
	}{
		ChangeLabel:   changeLabel,
		PortalAddress: portalAddress,
	})
}

func validateRecoveryPortalURL(raw string) error {
	if raw == "" {
		return nil
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return errors.New("invalid recovery portal URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return errors.New("invalid recovery portal URL")
	}
	return nil
}

// accountErasureConfirmationURL validates the only custom-protocol link this
// service is permitted to render as a trusted template URL. This check is what
// allows the deep link through html/template's deliberate non-HTTP scheme
// filter without turning the email service into a generic trusted-link sender.
func accountErasureConfirmationURL(raw string) (template.URL, error) {
	if len(raw) > 256 || strings.ContainsAny(raw, "\x00\r\n") {
		return "", errors.New("invalid account erasure confirmation URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "concord" || parsed.Host != "account-erasure" || parsed.User != nil ||
		parsed.Opaque != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.EscapedPath() != parsed.Path {
		return "", errors.New("invalid account erasure confirmation URL")
	}
	parts := strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/")
	if len(parts) != 3 || parts[0] != "confirm" || !canonicalAccountErasureRequestID(parts[1]) ||
		!canonicalAccountErasureToken(parts[2]) {
		return "", errors.New("invalid account erasure confirmation URL")
	}
	return template.URL(raw), nil // #nosec G203 -- strict closed-shape validation above permits this exact custom-protocol link
}

func canonicalAccountErasureRequestID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index := 0; index < len(value); index++ {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if value[index] != '-' {
				return false
			}
			continue
		}
		if (value[index] < '0' || value[index] > '9') && (value[index] < 'a' || value[index] > 'f') {
			return false
		}
	}
	return true
}

func canonicalAccountErasureToken(value string) bool {
	if len(value) != 43 {
		return false
	}
	for index := 0; index < len(value); index++ {
		valid := (value[index] >= 'A' && value[index] <= 'Z') ||
			(value[index] >= 'a' && value[index] <= 'z') ||
			(value[index] >= '0' && value[index] <= '9') || value[index] == '-' || value[index] == '_'
		if !valid {
			return false
		}
	}
	return true
}

// smtpStepError wraps the error of one SMTP step. Of a server's reply it keeps
// only the code.
func smtpStepError(step string, err error) error {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return fmt.Errorf("%s: server answered %d", step, reply.Code)
	}
	var malformed textproto.ProtocolError
	if errors.As(err, &malformed) {
		return fmt.Errorf("%s: malformed server reply", step)
	}
	return fmt.Errorf("%s: %w", step, err)
}

// sendMail handles the SMTP connection and message delivery.
func (s *Service) sendMail(from, to, msg string) error {
	addr := net.JoinHostPort(s.host, fmt.Sprintf("%d", s.port))

	auth := smtp.PlainAuth("", s.username, s.password, s.host)
	tlsCfg := s.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12} // #nosec G402 -- using server name verification
	}

	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return fmt.Errorf("dial SMTP: %w", err)
	}
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		_ = conn.Close()
		return fmt.Errorf("set SMTP deadline: %w", err)
	}

	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		_ = conn.Close()
		return smtpStepError("create SMTP client", err)
	}
	defer func() { _ = client.Close() }()

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(tlsCfg); err != nil {
			return smtpStepError("STARTTLS", err)
		}
	} else {
		return fmt.Errorf("SMTP server does not support STARTTLS — refusing to send codes over plaintext")
	}

	if s.username != "" {
		if err := client.Auth(auth); err != nil {
			return smtpStepError("SMTP auth", err)
		}
	}

	if err := client.Mail(from); err != nil {
		return smtpStepError("SMTP MAIL FROM", err)
	}
	if err := client.Rcpt(to); err != nil {
		return smtpStepError("SMTP RCPT TO", err)
	}
	w, err := client.Data()
	if err != nil {
		return smtpStepError("SMTP DATA", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return smtpStepError("SMTP write", err)
	}
	if err := w.Close(); err != nil {
		return smtpStepError("SMTP close data", err)
	}

	if err := client.Quit(); err != nil {
		return smtpStepError("SMTP QUIT", err)
	}
	return nil
}

// SendOwnershipTransferNotification sends an ownership transfer notification to the server owner.
func (s *Service) SendOwnershipTransferNotification(to, serverName, newOwnerUsername, reversalToken string) error {
	if s.devMode {
		if !s.logCodes {
			return ErrDeliveryNotConfigured
		}
		s.log.Info("DEV MODE — ownership transfer notification",
			"to", to, "server", serverName, "new_owner", newOwnerUsername, "reversal_token", reversalToken)
		return nil
	}

	// Sanitize server name and new owner username to strip control characters
	safeServerName := stripControlChars(serverName)
	safeNewOwner := stripControlChars(newOwnerUsername)

	return s.sendTemplatedEmail(to, "Ownership transfer initiated for "+safeServerName, ownershipTransferTmpl, map[string]string{
		"ServerName":       safeServerName,
		"NewOwnerUsername": safeNewOwner,
		"ReversalToken":    reversalToken,
	})
}

// SendPromotionalGrant sends a single-use promotional redemption code email.
// The code is secret-bearing, so unlike verification codes it is never logged
// even in development or test mode.
func (s *Service) SendPromotionalGrant(to string, p PromotionalGrantParams) error {
	safeSubject := stripControlChars(p.Subject)
	safe := PromotionalGrantParams{
		Subject:       safeSubject,
		Username:      stripControlChars(p.Username),
		Headline:      stripControlChars(p.Headline),
		Message:       stripControlChars(p.Message),
		PlanLabel:     stripControlChars(p.PlanLabel),
		DurationLabel: stripControlChars(p.DurationLabel),
		ExpiresLabel:  stripControlChars(p.ExpiresLabel),
		Code:          stripControlChars(p.Code),
	}
	if s.devMode {
		if !s.logCodes {
			return ErrDeliveryNotConfigured
		}
		s.log.Info("DEV MODE — promotional grant email",
			"to", to,
			"plan", safe.PlanLabel,
			"duration", safe.DurationLabel,
			"expires", safe.ExpiresLabel,
		)
		return nil
	}
	return s.sendTemplatedEmail(to, safeSubject, promotionalGrantTmpl, safe)
}

// IsDevMode returns true when the service is operating without a real SMTP server.
func (s *Service) IsDevMode() bool {
	return s.devMode
}
