package members

import (
	"errors"
	"time"
	"unicode"
)

const (
	minTimeoutSeconds int64 = 60
	maxTimeoutSeconds int64 = 604800
)

var errInvalidReason = errors.New("reason contains invalid characters")

// validateModerationReason rejects NUL, DEL, and C0/C1 control characters
// other than horizontal tab, line feed, and carriage return.
func validateModerationReason(reason string) error {
	for _, r := range reason {
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
			return errInvalidReason
		}
	}
	return nil
}

// timeoutDuration validates seconds as an integer before converting to
// time.Duration, preventing signed overflow on large inputs.
func timeoutDuration(seconds int64) (time.Duration, bool) {
	if seconds < minTimeoutSeconds || seconds > maxTimeoutSeconds {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}
