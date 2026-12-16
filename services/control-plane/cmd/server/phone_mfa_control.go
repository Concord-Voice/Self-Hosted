package main

import (
	"context"
	"database/sql"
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
	if args[0] != "close" && args[0] != "status" && args[0] != "reopen" {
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
		fmt.Fprintln(os.Stderr, phoneMFAValidationFailure)
		return 1
	}
	if !phone.Enabled {
		fmt.Println("phone MFA disabled")
		return 0
	}
	version, err := phoneMFAKeyVersion(lookup)
	if err != nil {
		fmt.Fprintln(os.Stderr, phoneMFAValidationFailure)
		return 1
	}
	active, _ := lookup("MFA_ENCRYPTION_KEY")
	retired, _ := lookup("MFA_ENCRYPTION_KEYS_RETIRED")
	if _, err := mfa.ParseKeyring(active, version, retired); err != nil {
		fmt.Fprintln(os.Stderr, phoneMFAValidationFailure)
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
		if len(args) != 3 || args[1] != "--revision" {
			return phoneMFAControlUsage()
		}
		revision, parseErr := strconv.ParseInt(args[2], 10, 64)
		if parseErr != nil || revision < 1 {
			return phoneMFAControlUsage()
		}
		state, err = phonedispatch.Reopen(ctx, db, revision)
	default:
		return phoneMFAControlUsage()
	}
	return reportPhoneMFAControl(args[0], state, err)
}

func reportPhoneMFAControl(verb string, state phonedispatch.State, err error) int {
	if err != nil && verb != "close" {
		fmt.Fprintln(os.Stderr, "phone MFA dispatch control refused")
		return 1
	}
	if err != nil || (!state.Open && state.Pending != 0) {
		fmt.Fprintln(os.Stderr, "phone MFA dispatch closure unconfirmed")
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
	fmt.Fprintln(os.Stderr, "usage: control-plane phone-mfa validate [--require-enabled]|status|close|reopen --revision N")
	return 64
}
