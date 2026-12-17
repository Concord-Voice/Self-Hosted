package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	_ "github.com/lib/pq" // registers the PostgreSQL driver for this local operator command
)

const (
	phoneMFAControlTimeout    = 10 * time.Second
	phoneMFAValidationFailure = "phone MFA validation failed"
)

func runPhoneMFAControl(args []string) int {
	if len(args) == 0 {
		return phoneMFAControlUsage()
	}
	if args[0] == "validate" {
		return runPhoneMFAValidation(args[1:], os.LookupEnv)
	}
	if !slices.Contains([]string{"close", "status", "reopen", "resolve"}, args[0]) {
		return phoneMFAControlUsage()
	}
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if databaseURL == "" {
		fmt.Fprintln(os.Stderr, "phone MFA control database URL is required")
		return 1
	}
	db, err := sql.Open("postgres", databaseURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "phone MFA control database unavailable")
		return 1
	}
	defer func() { _ = db.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), phoneMFAControlTimeout)
	defer cancel()
	return runPhoneMFAControlVerb(ctx, db, args)
}

func runPhoneMFAValidation(args []string, lookup func(string) (string, bool)) int {
	requireEnabled := slices.Equal(args, []string{"--require-enabled"})
	if len(args) != 0 && !requireEnabled {
		return phoneMFAControlUsage()
	}
	phone, err := config.LoadPhoneMFAValidationConfig(lookup, requireEnabled)
	if err != nil {
		// The config package's validation errors name settings, never values.
		fmt.Fprintf(os.Stderr, "%s: %v\n", phoneMFAValidationFailure, err)
		return 1
	}
	if !phone.Enabled {
		fmt.Println("phone MFA disabled")
		return 0
	}
	version, err := phoneMFAKeyVersion(lookup)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: MFA_ENCRYPTION_KEY_VERSION must be an integer\n", phoneMFAValidationFailure)
		return 1
	}
	active, _ := lookup("MFA_ENCRYPTION_KEY")
	retired, _ := lookup("MFA_ENCRYPTION_KEYS_RETIRED")
	if _, err := mfa.ParseKeyring(active, version, retired); err != nil {
		// A keyring error can quote key material, so print only the setting it names.
		fmt.Fprintf(os.Stderr, "%s: %s is invalid\n", phoneMFAValidationFailure, keyringErrorSetting(err))
		return 1
	}
	fmt.Println("phone MFA configuration valid")
	return 0
}

func phoneMFAKeyVersion(lookup func(string) (string, bool)) (int, error) {
	raw, present := lookup("MFA_ENCRYPTION_KEY_VERSION")
	if !present {
		return 1, nil
	}
	return strconv.Atoi(raw)
}

func runPhoneMFAControlVerb(ctx context.Context, db *sql.DB, args []string) int {
	if len(args) == 0 {
		return phoneMFAControlUsage()
	}
	var (
		state phonedispatch.State
		err   error
	)
	switch args[0] {
	case "status":
		if len(args) != 1 {
			return phoneMFAControlUsage()
		}
		state, err = phonedispatch.Status(ctx, db)
	case "close":
		if len(args) != 1 {
			return phoneMFAControlUsage()
		}
		state, err = phonedispatch.Close(ctx, db)
	case "reopen":
		revision, ok := phoneMFARevisionArg(args)
		if !ok {
			return phoneMFAControlUsage()
		}
		state, err = phonedispatch.Reopen(ctx, db, revision)
	case "resolve":
		revision, ok := phoneMFARevisionArg(args)
		if !ok {
			return phoneMFAControlUsage()
		}
		var resolved []phonedispatch.Resolved
		state, resolved, err = phonedispatch.Resolve(ctx, db, revision)
		// The operator's record of every permit removed by hand.
		for _, r := range resolved {
			fmt.Printf("phone MFA dispatch permit resolved dispatch_id=%s revision=%d created_at=%s\n",
				r.DispatchID, r.Revision, r.CreatedAt.UTC().Format(time.RFC3339))
		}
	default:
		return phoneMFAControlUsage()
	}
	return reportPhoneMFAControl(args[0], state, err)
}

// phoneMFARevisionArg parses `<verb> --revision N`.
func phoneMFARevisionArg(args []string) (int64, bool) {
	if len(args) != 3 || args[1] != "--revision" {
		return 0, false
	}
	revision, err := strconv.ParseInt(args[2], 10, 64)
	return revision, err == nil && revision >= 1
}

// keyringErrorSetting names the setting a keyring error is about. Its message
// can quote key material, so only the leading setting name is ever printed.
func keyringErrorSetting(err error) string {
	for _, name := range []string{"MFA_ENCRYPTION_KEYS_RETIRED", "MFA_ENCRYPTION_KEY_VERSION", "MFA_ENCRYPTION_KEY"} {
		if strings.HasPrefix(err.Error(), name) {
			return name
		}
	}
	return "the MFA encryption keyring"
}

// phoneMFAControlErrorClass maps a control error to a fixed class. The error
// text itself can carry connection details, so it is never printed.
func phoneMFAControlErrorClass(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, phonedispatch.ErrGateChanged), errors.Is(err, sql.ErrNoRows):
		return "gate_changed"
	default:
		return "database"
	}
}

func reportPhoneMFAControl(verb string, state phonedispatch.State, err error) int {
	if errors.Is(err, phonedispatch.ErrCloseNotCommitted) {
		// Admission may still be open: nothing was closed.
		fmt.Fprintf(os.Stderr, "phone MFA dispatch closure not committed error_class=%s\n", phoneMFAControlErrorClass(err))
		return 1
	}
	if err != nil && verb != "close" {
		fmt.Fprintf(os.Stderr, "phone MFA dispatch control refused error_class=%s\n", phoneMFAControlErrorClass(err))
		return 1
	}
	if verb == "resolve" && err == nil && state.Pending != 0 {
		// resolve closed nothing: these permits are too young to remove.
		fmt.Fprintf(os.Stderr, "phone MFA dispatch permits still outstanding: %d\n", state.Pending)
		_ = printPhoneMFAControlState(os.Stderr, state)
		return 1
	}
	if err != nil || (!state.Open && state.Pending != 0) {
		// The closure committed; earlier senders may still start until
		// pending reaches 0 at the closed revision.
		msg := fmt.Sprintf("phone MFA dispatch closure unconfirmed: committed, waiting on %d unresolved permit(s)", state.Pending)
		if state.Revision == 0 {
			msg = "phone MFA dispatch closure unconfirmed: committed, permit count unknown"
		}
		if err != nil {
			msg += " error_class=" + phoneMFAControlErrorClass(err)
		}
		fmt.Fprintln(os.Stderr, msg)
		_ = printPhoneMFAControlState(os.Stderr, state)
		return 1
	}
	if printPhoneMFAControlState(os.Stdout, state) != nil {
		return 1
	}
	return 0
}

func printPhoneMFAControlState(w io.Writer, state phonedispatch.State) error {
	if state.Revision == 0 {
		return nil
	}
	_, err := fmt.Fprintf(w, "phone MFA dispatch revision=%d admission_open=%t pending=%d\n", state.Revision, state.Open, state.Pending)
	return err
}

func phoneMFAControlUsage() int {
	fmt.Fprintln(os.Stderr, "usage: control-plane phone-mfa validate [--require-enabled]|status|close|reopen --revision N|resolve --revision N")
	return 64
}
