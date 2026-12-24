package main

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDispatchControlPlaneSubcommandRoutesSiblings(t *testing.T) {
	type call struct {
		name string
		args []string
	}
	var calls []call
	runners := controlPlaneSubcommandRunners{
		admin: func(args []string) int {
			calls = append(calls, call{name: "admin", args: args})
			return 7
		},
		activityHistory: func(args []string) int {
			calls = append(calls, call{name: "activity-history", args: args})
			return 9
		},
	}

	code, handled := dispatchControlPlaneSubcommandWithRunners(
		[]string{"control-plane", "admin", "bootstrap"}, runners,
	)
	if !handled || code != 7 || len(calls) != 1 || calls[0].name != "admin" ||
		len(calls[0].args) != 1 || calls[0].args[0] != "bootstrap" {
		t.Fatalf("admin dispatch = code:%d handled:%v calls:%v", code, handled, calls)
	}

	calls = nil
	code, handled = dispatchControlPlaneSubcommandWithRunners(
		[]string{"control-plane", "activity-history", "preflight", "--confirm-drained"}, runners,
	)
	if !handled || code != 9 || len(calls) != 1 || calls[0].name != "activity-history" ||
		strings.Join(calls[0].args, " ") != "preflight --confirm-drained" {
		t.Fatalf("activity-history dispatch = code:%d handled:%v calls:%v", code, handled, calls)
	}

	calls = nil
	runners.phoneMFA = func(args []string) int {
		calls = append(calls, call{name: "phone-mfa", args: args})
		return 11
	}
	code, handled = dispatchControlPlaneSubcommandWithRunners(
		[]string{"control-plane", "phone-mfa", "validate", "--require-enabled"}, runners,
	)
	if !handled || code != 11 || len(calls) != 1 || calls[0].name != "phone-mfa" ||
		strings.Join(calls[0].args, " ") != "validate --require-enabled" {
		t.Fatalf("phone-mfa dispatch = code:%d handled:%v calls:%v", code, handled, calls)
	}

	for _, args := range [][]string{
		nil,
		{"control-plane"},
		{"control-plane", "serve"},
	} {
		calls = nil
		code, handled = dispatchControlPlaneSubcommandWithRunners(args, runners)
		if handled || code != 0 || len(calls) != 0 {
			t.Fatalf("ordinary startup dispatch for %v = code:%d handled:%v calls:%v", args, code, handled, calls)
		}
	}
}

func TestRunPhoneMFAValidationUsesOnlyProvidedEnvironment(t *testing.T) {
	values := map[string]string{
		"PHONE_MFA_ENABLED":                "true",
		"TWILIO_VERIFY_API_KEY_SID":        "SK" + strings.Repeat("0", 32),
		"TWILIO_VERIFY_API_KEY_SECRET":     strings.Repeat("x", 32),
		"TWILIO_VERIFY_SERVICE_SID":        "VA0123456789abcdef0123456789abcdef",
		"PHONE_MFA_DESTINATION_HMAC_KEY":   strings.Repeat("k", 32),
		"PHONE_MFA_CONSENT_VERSION":        "test-consent",
		"PHONE_MFA_TERMS_URL":              "https://operator.example.test/terms",
		"PHONE_MFA_PRIVACY_URL":            "https://operator.example.test/privacy",
		"PHONE_MFA_ROUTES":                 "text",
		"PHONE_MFA_CONSENT_RETENTION_DAYS": "30",
		"MFA_ENCRYPTION_KEY":               strings.Repeat("ab", 32),
	}
	lookup := func(key string) (string, bool) { value, ok := values[key]; return value, ok }

	if got := runPhoneMFAValidation([]string{"--require-enabled"}, lookup); got != 0 {
		t.Fatalf("validation exit = %d, want 0", got)
	}
	if got := runPhoneMFAValidation([]string{"--unexpected"}, lookup); got != 64 {
		t.Fatalf("invalid validation args exit = %d, want 64", got)
	}
	if got := runPhoneMFAValidation([]string{"--require-enabled"}, func(string) (string, bool) { return "", false }); got != 1 {
		t.Fatalf("incomplete validation exit = %d, want 1", got)
	}

	for _, raw := range []string{"", " "} {
		t.Run("explicit key version "+strconv.Quote(raw), func(t *testing.T) {
			versioned := make(map[string]string, len(values)+1)
			for key, value := range values {
				versioned[key] = value
			}
			versioned["MFA_ENCRYPTION_KEY_VERSION"] = raw
			code, stdout, stderr := capturePhoneMFAControlOutput(t, func() int {
				return runPhoneMFAValidation([]string{"--require-enabled"}, func(key string) (string, bool) { value, ok := versioned[key]; return value, ok })
			})
			assert.Equal(t, 1, code)
			assert.Empty(t, stdout)
			assert.Equal(t, "phone MFA validation failed: MFA_ENCRYPTION_KEY_VERSION must be an integer\n", stderr)
		})
	}

	// A bad setting is named; its value never reaches the output.
	const badValue = "zz-not-a-valid-setting-zz"
	for _, tc := range []struct{ key, name string }{
		{"MFA_ENCRYPTION_KEY", "MFA_ENCRYPTION_KEY"},
		{"PHONE_MFA_CONSENT_RETENTION_DAYS", "PHONE_MFA_CONSENT_RETENTION_DAYS"},
	} {
		t.Run("names "+tc.key, func(t *testing.T) {
			bad := make(map[string]string, len(values))
			for key, value := range values {
				bad[key] = value
			}
			bad[tc.key] = badValue
			code, stdout, stderr := capturePhoneMFAControlOutput(t, func() int {
				return runPhoneMFAValidation([]string{"--require-enabled"}, func(key string) (string, bool) { value, ok := bad[key]; return value, ok })
			})
			assert.Equal(t, 1, code)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, "phone MFA validation failed: ")
			assert.Contains(t, stderr, tc.name)
			assert.NotContains(t, stderr, badValue)
		})
	}
}

func TestDispatchControlPlaneSubcommandProductionWrapperLeavesStartupUnhandled(t *testing.T) {
	code, handled := dispatchControlPlaneSubcommand([]string{"control-plane"})
	if code != 0 || handled {
		t.Fatalf("production dispatch wrapper = code:%d handled:%v", code, handled)
	}
}

func TestDispatchControlPlaneSubcommandUnknownNonEmptyReturnsUsageExit64(t *testing.T) {
	code, handled := dispatchControlPlaneSubcommandWithRunners(
		[]string{"control-plane", "unknown-subcommand"}, controlPlaneSubcommandRunners{},
	)
	if !handled || code != 64 {
		t.Fatalf("unknown dispatch = code:%d handled:%v, want exit 64 and handled", code, handled)
	}
}

func TestMainDispatchesControlPlaneSubcommandsBeforeConfigLoad(t *testing.T) {
	source, err := os.ReadFile("main.go") // #nosec G304 -- fixed test-only source path
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	text := string(source)
	dispatch := strings.Index(text, "dispatchControlPlaneSubcommand(os.Args)")
	load := strings.Index(text, "config.Load()")
	if dispatch < 0 || load < 0 || dispatch >= load {
		t.Fatalf("subcommand dispatch=%d must precede config load=%d", dispatch, load)
	}
	if strings.Contains(text, `os.Args[1] == "admin"`) {
		t.Fatal("main retains the retired admin-only dispatch branch")
	}
}

func TestMainPassesRoomPlacementConfigToRouter(t *testing.T) {
	source, err := os.ReadFile("main.go") // #nosec G304 -- fixed test-only source path
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	if !strings.Contains(string(source), "RoomPlacementEnabled: cfg.RoomPlacementEnabled") {
		t.Fatal("server router dependencies must receive the explicit room placement config gate")
	}
}
