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

// NotifyRecoveryWindowOpened sends the tokenless "Verification and Recovery"
// notice email in the background, so a slow mail server never delays the
// response. It has 10 seconds and outlives the request.
func (s *Service) NotifyRecoveryWindowOpened(ctx context.Context, in NoticeInput) {
	if s == nil || s.mailer == nil {
		return
	}
	recipients := DeduplicateRecipients(in.Recipients)
	if len(recipients) == 0 {
		return
	}
	go func() {
		noticeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		s.sendRecoveryNotices(noticeCtx, recipients, in.ChangeKind)
	}()
}

// sendRecoveryNotices logs a failure with a fixed failure_class only, never a
// recipient address or an error string.
func (s *Service) sendRecoveryNotices(noticeCtx context.Context, recipients []string, changeKind string) {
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
