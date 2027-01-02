// Command mfa-rekey re-encrypts stored TOTP seeds, verified phone factors and the
// numbers in phone consent records to the active MFA_ENCRYPTION_KEY_VERSION (#2307, #616).
//
// Authorization model: this tool requires direct DATABASE_URL access — it is an
// operator-on-the-box utility, the same trust level as cmd/issue-codes and
// cmd/migrate. Possession of the production DB connection string IS the
// privilege. It additionally needs the MFA_ENCRYPTION_KEY* env values (the
// keyring) to re-seal rows; it never prints key material.
//
// Typical rotation flow (see [internal]mfa-key-rotation.md):
//
//	mfa-rekey --dry-run     # count rows pending re-encryption
//	mfa-rekey               # re-seal them under the active version
//
// Exit status of a live run: 0 on convergence; 1 if any row remains under a
// non-active key, could not be decrypted (those rows are reported on stderr and
// left untouched), or the run aborted (its partial result, failed rows
// included, is still printed); 2 on usage errors. Re-run until it exits 0, and
// retire the old key only after that.
//
// --dry-run is a report, not a convergence check: it exits 0 whenever the count
// succeeds, however many rows are pending. Gate key retirement on a live run's
// exit status, never on a dry run's.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	_ "github.com/joho/godotenv/autoload" // dotenv autoload for DATABASE_URL + MFA_* vars
	_ "github.com/lib/pq"                 // postgres driver

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

// rekeyOptions groups the CLI flags (mirrors cmd/issue-codes' issueOptions).
type rekeyOptions struct {
	DryRun    bool
	BatchSize int
}

func main() {
	os.Exit(runMain(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// runMain is the testable orchestration behind main: parse flags, build the
// keyring, connect, run the backfill, report. It returns the process exit code
// (0 converged or dry run counted, 1 rows remain, some rows failed, or the run
// aborted, 2 setup/usage error) instead of calling os.Exit, so an integration
// test can drive it against a real DB. Setup errors go to stderr — never key material.
func runMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mfa-rekey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts, err := parseFlags(fs, args)
	if err != nil {
		// parseFlags already wrote the specifics to stderr (fs.Output). Bail
		// BEFORE connecting so a typo (e.g. --batch-size nope, an unknown flag,
		// or a stray positional arg) can never proceed to a live rekey.
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "failed to load configuration: %v\n", err)
		return 2
	}
	ring, err := mfa.ParseKeyring(cfg.MFAEncryptionKey, cfg.MFAEncryptionKeyVersion, cfg.MFAEncryptionKeysRetired)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid MFA encryption keyring: %v\n", err)
		return 2
	}

	db, err := sql.Open("postgres", cfg.DatabaseURL)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "open database: %v\n", err)
		return 2
	}
	defer func() { _ = db.Close() }()

	// Bound the startup health check so a stalled database (accepting the TCP
	// connection but never responding) cannot hang the tool indefinitely. The
	// 30-minute runCtx below governs the backfill itself.
	pingCtx, pingCancel := context.WithTimeout(ctx, 15*time.Second)
	defer pingCancel()
	if err := db.PingContext(pingCtx); err != nil {
		_, _ = fmt.Fprintf(stderr, "ping database: %v\n", err)
		return 2
	}

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()

	res, err := mfa.Rekey(runCtx, db, ring, opts.BatchSize, opts.DryRun)
	if err != nil {
		// An aborted live run still reports what it did before the abort. The
		// undecryptable rows matter most: they are the operator's remediation
		// list, and nothing else records them. A dry run has no partial result.
		if !opts.DryRun {
			_, _ = fmt.Fprintln(stdout, "rekey aborted; partial result:")
			_ = report(res, false, ring.ActiveVersion(), stdout, stderr)
			// The aborted run never reached its convergence check, so the
			// partial result says nothing about how many rows remain.
			_, _ = fmt.Fprintln(stderr, "PENDING: unknown (run aborted before the convergence check); re-run mfa-rekey")
		}
		_, _ = fmt.Fprintf(stderr, "rekey: %v\n", err)
		return 1
	}
	phoneRes, err := mfa.RekeyPhoneFactors(runCtx, db, ring, opts.BatchSize, opts.DryRun)
	if err != nil {
		if !opts.DryRun {
			_, _ = fmt.Fprintln(stdout, "phone factor rekey aborted; partial result:")
			_ = reportPhone(phoneRes, false, ring.ActiveVersion(), stdout, stderr)
			_, _ = fmt.Fprintln(stderr, "PENDING: unknown (phone factor run aborted before the convergence check); re-run mfa-rekey")
		}
		_, _ = fmt.Fprintf(stderr, "phone factor rekey: %v\n", err)
		return 1
	}
	code := report(res, opts.DryRun, ring.ActiveVersion(), stdout, stderr)
	if phoneCode := reportPhone(phoneRes, opts.DryRun, ring.ActiveVersion(), stdout, stderr); phoneCode != 0 {
		code = phoneCode
	}
	return code
}

// parseFlags reads CLI flags from args (explicit FlagSet for testability,
// mirroring cmd/issue-codes). It returns an error on an unparseable flag or any
// unexpected positional argument, so the caller can refuse to run against
// production data. On error, the specifics are already written to fs.Output().
func parseFlags(fs *flag.FlagSet, args []string) (rekeyOptions, error) {
	dryRun := fs.Bool("dry-run", false, "Report the pending row count; mutate nothing")
	batchSize := fs.Int("batch-size", 100, "Rows fetched per batch")
	if err := fs.Parse(args); err != nil {
		return rekeyOptions{}, err // ContinueOnError already printed it to fs.Output()
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(fs.Output(), "unexpected argument(s): %s\n", strings.Join(fs.Args(), " "))
		return rekeyOptions{}, fmt.Errorf("unexpected argument(s): %s", strings.Join(fs.Args(), " "))
	}
	return rekeyOptions{DryRun: *dryRun, BatchSize: *batchSize}, nil
}

// report prints the result summary and returns the process exit code.
// Failed rows go to stderr with the user UUID and sealed version (operator
// remediation data — never key material).
func report(res mfa.RekeyResult, dryRun bool, activeVersion int, stdout, stderr io.Writer) int {
	if dryRun {
		_, _ = fmt.Fprintf(stdout, "dry-run: %d row(s) pending re-encryption to version %d\n", res.Scanned, activeVersion)
		reportSnapshots(res.SnapshotPending, stdout)
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "rekeyed %d, skipped %d (changed concurrently), failed %d\n", res.Rekeyed, res.Skipped, len(res.Failed))
	for _, f := range res.Failed {
		_, _ = fmt.Fprintf(stderr, "FAILED user=%s sealed_version=%d: %v\n", f.UserID, f.SealedVersion, f.Err)
	}
	if res.Pending > 0 {
		_, _ = fmt.Fprintf(stderr,
			"PENDING: %d row(s) still require a non-active key (includes the %d FAILED above); re-run mfa-rekey and do not retire the old key until this is 0\n",
			res.Pending, len(res.Failed))
	}
	reportSnapshots(res.SnapshotPending, stderr)
	if res.Pending > 0 || res.SnapshotPending > 0 || len(res.Failed) > 0 {
		return 1
	}
	return 0
}

// reportSnapshots names the account recovery snapshots that block key
// retirement. mfa-rekey never re-seals them; they expire unless an account is
// in active recovery.
func reportSnapshots(n int, w io.Writer) {
	if n > 0 {
		_, _ = fmt.Fprintf(w, "PENDING: %d live account recovery snapshot(s) still require an older key. They expire within 7 days unless an account is in active recovery. Retain the old key and rerun mfa-rekey until this is 0.\n", n)
	}
}

func reportPhone(res mfa.PhoneRekeyResult, dryRun bool, activeVersion int, stdout, stderr io.Writer) int {
	if !res.SchemaAvailable {
		_, _ = fmt.Fprintln(stdout, "phone MFA schema is not installed; skipped phone factor rekey")
		return 0
	}
	if dryRun {
		_, _ = fmt.Fprintf(stdout, "phone dry-run: %d active factor(s) need re-encryption to version %d. %d live enrollment/replacement candidate(s) still require an older key. %d consent record(s) need re-encryption.\n", res.Scanned, activeVersion, res.CandidatePending, res.ConsentPending)
		reportSnapshots(res.SnapshotPending, stdout)
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "phone factors and consent records rekeyed %d, skipped %d (changed concurrently), failed %d\n", res.Rekeyed, res.Skipped, len(res.Failed))
	for _, failure := range res.Failed {
		label, id := "phone_factor", failure.FactorID
		if failure.ConsentID != "" {
			label, id = "phone_consent", failure.ConsentID
		}
		_, _ = fmt.Fprintf(stderr, "FAILED %s=%s sealed_version=%d: %v\n", label, id, failure.SealedVersion, failure.Err)
	}
	if res.Pending > 0 {
		_, _ = fmt.Fprintf(stderr, "PENDING: %d active factor(s), %d live enrollment/replacement candidate(s) and %d consent record(s) still require an older key. Wait for candidates to complete or expire and rerun mfa-rekey. Retain the old key until all three counts are zero.\n", res.Pending-res.CandidatePending-res.ConsentPending, res.CandidatePending, res.ConsentPending)
	}
	reportSnapshots(res.SnapshotPending, stderr)
	if res.Pending > 0 || res.SnapshotPending > 0 || len(res.Failed) > 0 {
		return 1
	}
	return 0
}
