package accountrecovery

import (
	"context"
	"log/slog"
	"strings"
	"time"
)

// NoticeInput describes the tokenless recovery notification to send post-commit.
type NoticeInput struct {
	Recipients []string
	ChangeKind string
}

// DeduplicateRecipients trims whitespace, drops empty entries, and deduplicates
// case-insensitively while preserving first-seen order and trimmed casing.
func DeduplicateRecipients(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// NotifyRecoveryWindowOpened dispatches the tokenless "Verification and Recovery"
// notice email on a detached 10-second context. Failures are logged with a fixed
// failure_class only (never recipient addresses or error strings containing PII).
func (s *Service) NotifyRecoveryWindowOpened(ctx context.Context, in NoticeInput) {
	if s == nil || s.mailer == nil {
		return
	}
	recipients := DeduplicateRecipients(in.Recipients)
	if len(recipients) == 0 {
		return
	}

	noticeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()

	changeKind := normalizeNoticeChangeKind(in.ChangeKind)
	for _, to := range recipients {
		if noticeCtx.Err() != nil {
			if s.log != nil {
				s.log.Warn("account recovery notice skipped", slog.String("failure_class", "recovery_notice_timeout"))
			}
			return
		}
		if err := s.mailer.SendAccountChangeRecoveryNotice(to, changeKind, s.portalURL); err != nil {
			if s.log != nil {
				s.log.Warn("account recovery notice send failed", slog.String("failure_class", "recovery_notice_send_failed"))
			}
		}
	}
}

func normalizeNoticeChangeKind(raw string) string {
	switch strings.TrimSpace(raw) {
	case string(TriggerEmailChange), "email":
		return "email"
	case string(TriggerPasswordChange), string(TriggerForgotPasswordChange), string(TriggerForgotPasswordReset), "password":
		return "password"
	default:
		return strings.TrimSpace(raw)
	}
}
