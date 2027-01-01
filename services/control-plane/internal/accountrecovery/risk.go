package accountrecovery

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Fixed classifier reasons returned by AssessDeviceRisk.
const (
	RiskReasonSessionUnknown         = "session_unknown"
	RiskReasonSessionMachineMismatch = "session_machine_mismatch"
	RiskReasonSessionIPMismatch      = "session_ip_mismatch"
	RiskReasonTrustedRecoveryDevice  = "trusted_recovery_device"
	RiskReasonKnownDeviceHistory     = "known_device_history"
	RiskReasonNewAccountGrace        = "new_account_grace"
	RiskReasonUnseenDevice           = "unseen_device"
	RiskReasonDBError                = "db_error"
)

// DeviceSignal carries the request and session signals inspected by AssessDeviceRisk.
type DeviceSignal struct {
	UserID         string
	RefreshTokenID string
	MachineID      string
	IPAddress      string
	UserAgent      string
}

// DeviceRiskResult reports whether secondary MFA is required and the fixed reason.
type DeviceRiskResult struct {
	Risky  bool
	Reason string
}

// AssessDeviceRisk runs the 5-step risky/unseen-device classifier outside any
// mutating transaction. Database errors fail closed with Risky: true.
func AssessDeviceRisk(ctx context.Context, db *sql.DB, sig DeviceSignal) (DeviceRiskResult, error) {
	if db == nil || strings.TrimSpace(sig.UserID) == "" {
		return DeviceRiskResult{Risky: true, Reason: RiskReasonDBError}, ErrInvalidInput
	}

	reqMachineID := strings.TrimSpace(sig.MachineID)
	reqIP := strings.TrimSpace(sig.IPAddress)
	reqUA := strings.TrimSpace(sig.UserAgent)

	// Step 1: Active session signal mismatch (stolen-token replay).
	risky, reason, err := checkSessionSignalMismatch(ctx, db, sig.UserID, strings.TrimSpace(sig.RefreshTokenID), reqMachineID, reqIP)
	if err != nil {
		return DeviceRiskResult{Risky: true, Reason: RiskReasonDBError}, err
	}
	if risky {
		return DeviceRiskResult{Risky: true, Reason: reason}, nil
	}

	// Step 2: Trusted recovery device match (>= 24h). A device designated just
	// now proves nothing: the person asking may have designated it.
	if reqMachineID != "" {
		var trusted bool
		err = db.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM trusted_recovery_devices
				WHERE user_id = $1 AND machine_id = $2
				  AND designated_at <= NOW() - INTERVAL '24 hours'
			)`, sig.UserID, reqMachineID).Scan(&trusted)
		if err != nil {
			return DeviceRiskResult{Risky: true, Reason: RiskReasonDBError}, fmt.Errorf("accountrecovery: check trusted recovery device: %w", err)
		}
		if trusted {
			return DeviceRiskResult{Risky: false, Reason: RiskReasonTrustedRecoveryDevice}, nil
		}
	}

	// Step 3: Previously seen device history (>= 24h). The age of the login
	// family doesn't count: a refresh can move an old session to a new device.
	seen, err := checkDeviceHistory(ctx, db, sig.UserID, reqMachineID, reqIP, reqUA)
	if err != nil {
		return DeviceRiskResult{Risky: true, Reason: RiskReasonDBError}, err
	}
	if seen {
		return DeviceRiskResult{Risky: false, Reason: RiskReasonKnownDeviceHistory}, nil
	}

	// Step 4: New-account initial session grace (< 24h since signup) with no
	// sign of another device on an earlier refresh_tokens row.
	inGrace, err := checkNewAccountGrace(ctx, db, sig.UserID, strings.TrimSpace(sig.RefreshTokenID), reqMachineID)
	if err != nil {
		return DeviceRiskResult{Risky: true, Reason: RiskReasonDBError}, err
	}
	if inGrace {
		return DeviceRiskResult{Risky: false, Reason: RiskReasonNewAccountGrace}, nil
	}

	// Step 5: Default fail-closed to risky.
	return DeviceRiskResult{Risky: true, Reason: RiskReasonUnseenDevice}, nil
}

// checkSessionSignalMismatch compares the request with the refresh row of the
// caller's own session. A rotated row still describes that session, so a
// revoked one is read too. A session with no row at all is judged risky.
func checkSessionSignalMismatch(ctx context.Context, db *sql.DB, userID, refreshTokenID, reqMachineID, reqIP string) (bool, string, error) {
	if refreshTokenID == "" {
		return true, RiskReasonSessionUnknown, nil
	}
	var storedMachineID, storedIP string
	err := db.QueryRowContext(ctx, `
		SELECT COALESCE(machine_id, ''), COALESCE(host(ip_address), '')
		FROM refresh_tokens
		WHERE id = $1 AND user_id = $2`,
		refreshTokenID, userID,
	).Scan(&storedMachineID, &storedIP)
	if errors.Is(err, sql.ErrNoRows) {
		return true, RiskReasonSessionUnknown, nil
	}
	if err != nil {
		return true, RiskReasonDBError, fmt.Errorf("accountrecovery: check active session signals: %w", err)
	}

	storedMachineID = strings.TrimSpace(storedMachineID)
	storedIP = strings.TrimSpace(storedIP)

	if storedMachineID != reqMachineID {
		return true, RiskReasonSessionMachineMismatch, nil
	}
	if storedMachineID == "" && storedIP != "" && reqIP != "" && storedIP != reqIP {
		return true, RiskReasonSessionIPMismatch, nil
	}
	return false, "", nil
}

// checkDeviceHistory looks for the device on a session at least 24 hours old.
// sessions.SweepRevokedSignals clears the machine ID of a rotated session after
// an hour, so most devices look new (ADR 0046): the check errs on the strict
// side, and needs its own record of devices before the switch is turned on. The
// sweep also cuts the address to its network, and such a row matches no device.
func checkDeviceHistory(ctx context.Context, db *sql.DB, userID, reqMachineID, reqIP, reqUA string) (bool, error) {
	var seen bool
	var err error
	if reqMachineID != "" {
		err = db.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM refresh_tokens
				WHERE user_id = $1
				  AND machine_id = $2
				  AND created_at <= NOW() - INTERVAL '24 hours'
			)`, userID, reqMachineID).Scan(&seen)
	} else if reqIP != "" && reqUA != "" {
		err = db.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM refresh_tokens
				WHERE user_id = $1
				  AND COALESCE(machine_id, '') = ''
				  AND host(ip_address) = $2
				  AND masklen(ip_address) = CASE family(ip_address) WHEN 4 THEN 32 ELSE 128 END
				  AND COALESCE(user_agent, '') = $3
				  AND created_at <= NOW() - INTERVAL '24 hours'
			)`, userID, reqIP, reqUA).Scan(&seen)
	} else {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("accountrecovery: check device history: %w", err)
	}
	return seen, nil
}

// checkNewAccountGrace passes the first device of an account under 24 hours old.
// A session of another login with no machine ID may have been on another device:
// sessions.SweepRevokedSignals clears the ID an hour after the session ends.
func checkNewAccountGrace(ctx context.Context, db *sql.DB, userID, refreshTokenID, reqMachineID string) (bool, error) {
	var youngAccount bool
	err := db.QueryRowContext(ctx, `
		SELECT created_at > NOW() - INTERVAL '24 hours'
		FROM users
		WHERE id = $1`, userID).Scan(&youngAccount)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("accountrecovery: check account age: %w", err)
	}
	if !youngAccount {
		return false, nil
	}

	var otherMachine bool
	err = db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM refresh_tokens r
			WHERE r.user_id = $1
			  AND r.id <> $3
			  AND CASE WHEN COALESCE(r.machine_id, '') <> '' THEN r.machine_id <> $2
			      ELSE NOT EXISTS (
				SELECT 1
				FROM login_family_sids other
				JOIN login_family_sids own ON own.family_id = other.family_id
				WHERE other.sid = r.id AND own.sid = $3) END
		)`, userID, reqMachineID, refreshTokenID).Scan(&otherMachine)
	if err != nil {
		return false, fmt.Errorf("accountrecovery: check other machine ids: %w", err)
	}
	return !otherMachine, nil
}
