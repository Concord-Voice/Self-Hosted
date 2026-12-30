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
	RiskReasonSessionMachineMismatch = "session_machine_mismatch"
	RiskReasonSessionIPMismatch      = "session_ip_mismatch"
	RiskReasonTrustedRecoveryDevice  = "trusted_recovery_device"
	RiskReasonEstablishedLoginFamily = "established_login_family"
	RiskReasonKnownDeviceHistory     = "known_device_history"
	RiskReasonNewAccountGrace        = "new_account_grace"
	RiskReasonUnseenDevice           = "unseen_device"
	RiskReasonDBError                = "db_error"
)

// DeviceSignal carries the request and session signals inspected by AssessDeviceRisk.
type DeviceSignal struct {
	UserID         string
	LoginFamilyID  string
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

// AssessDeviceRisk runs the 6-step risky/unseen-device classifier outside any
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

	// Step 2: Trusted recovery device match.
	if reqMachineID != "" {
		var trusted bool
		err = db.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM trusted_recovery_devices
				WHERE user_id = $1 AND machine_id = $2
			)`, sig.UserID, reqMachineID).Scan(&trusted)
		if err != nil {
			return DeviceRiskResult{Risky: true, Reason: RiskReasonDBError}, fmt.Errorf("accountrecovery: check trusted recovery device: %w", err)
		}
		if trusted {
			return DeviceRiskResult{Risky: false, Reason: RiskReasonTrustedRecoveryDevice}, nil
		}
	}

	// Step 3: Established login family (>= 24h) with no step-1 mismatch.
	if familyID := strings.TrimSpace(sig.LoginFamilyID); familyID != "" {
		var established bool
		err = db.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM login_families
				WHERE family_id = $1
				  AND user_id = $2
				  AND terminal_at IS NULL
				  AND created_at <= NOW() - INTERVAL '24 hours'
			)`, familyID, sig.UserID).Scan(&established)
		if err != nil {
			return DeviceRiskResult{Risky: true, Reason: RiskReasonDBError}, fmt.Errorf("accountrecovery: check login family age: %w", err)
		}
		if established {
			return DeviceRiskResult{Risky: false, Reason: RiskReasonEstablishedLoginFamily}, nil
		}
	}

	// Step 4: Previously seen device history (>= 24h).
	seen, err := checkDeviceHistory(ctx, db, sig.UserID, reqMachineID, reqIP, reqUA)
	if err != nil {
		return DeviceRiskResult{Risky: true, Reason: RiskReasonDBError}, err
	}
	if seen {
		return DeviceRiskResult{Risky: false, Reason: RiskReasonKnownDeviceHistory}, nil
	}

	// Step 5: New-account initial session grace (< 24h since signup) with no
	// other distinct machine_id on an earlier refresh_tokens row.
	inGrace, err := checkNewAccountGrace(ctx, db, sig.UserID, reqMachineID)
	if err != nil {
		return DeviceRiskResult{Risky: true, Reason: RiskReasonDBError}, err
	}
	if inGrace {
		return DeviceRiskResult{Risky: false, Reason: RiskReasonNewAccountGrace}, nil
	}

	// Step 6: Default fail-closed to risky.
	return DeviceRiskResult{Risky: true, Reason: RiskReasonUnseenDevice}, nil
}

func checkSessionSignalMismatch(ctx context.Context, db *sql.DB, userID, refreshTokenID, reqMachineID, reqIP string) (bool, string, error) {
	var (
		storedMachineID string
		storedIP        string
		err             error
	)

	if refreshTokenID != "" {
		err = db.QueryRowContext(ctx, `
			SELECT COALESCE(machine_id, ''), COALESCE(host(ip_address), '')
			FROM refresh_tokens
			WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
			refreshTokenID, userID,
		).Scan(&storedMachineID, &storedIP)
	} else {
		err = db.QueryRowContext(ctx, `
			SELECT COALESCE(machine_id, ''), COALESCE(host(ip_address), '')
			FROM refresh_tokens
			WHERE user_id = $1 AND revoked_at IS NULL
			ORDER BY last_used_at DESC NULLS LAST, created_at DESC
			LIMIT 1`,
			userID,
		).Scan(&storedMachineID, &storedIP)
	}

	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return true, RiskReasonDBError, fmt.Errorf("accountrecovery: check active session signals: %w", err)
	}

	storedMachineID = strings.TrimSpace(storedMachineID)
	storedIP = strings.TrimSpace(storedIP)

	if storedMachineID != "" && storedMachineID != reqMachineID {
		return true, RiskReasonSessionMachineMismatch, nil
	}
	if storedMachineID == "" && reqMachineID == "" && storedIP != "" && reqIP != "" && storedIP != reqIP {
		return true, RiskReasonSessionIPMismatch, nil
	}
	return false, "", nil
}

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

func checkNewAccountGrace(ctx context.Context, db *sql.DB, userID, reqMachineID string) (bool, error) {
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
			FROM refresh_tokens
			WHERE user_id = $1
			  AND COALESCE(machine_id, '') <> ''
			  AND machine_id <> $2
		)`, userID, reqMachineID).Scan(&otherMachine)
	if err != nil {
		return false, fmt.Errorf("accountrecovery: check other machine ids: %w", err)
	}
	return !otherMachine, nil
}
