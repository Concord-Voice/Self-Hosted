package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// legacy-trust-reset is the owner step of the 0.4.x upgrade
// (docs/self-hosting/authority-contract-upgrade.md). A 0.4.x authority
// installed its delegations in contract v1 revision 1, which LoadTrust
// refuses (ErrLegacyLayout), and delegations are never deleted: the guard
// refuses DELETE for every role. The converter re-signs the same delegations
// in revision 2 at the same serials, so serve can install them only once the
// revision-1 rows are gone. This verb removes exactly those rows, and only
// from a realm that has served nothing, which 0.4.x could not have done: no
// account, event, binding, ledger entry, legacy population, revoked key or
// succession.

const verbLegacyReset = "legacy-trust-reset"

// legacyUsedTables names each table that must be empty and is not. The names
// are fixed text, never input.
const legacyUsedTables = `SELECT name FROM (VALUES
	('account_heads', EXISTS (SELECT FROM authority.account_heads)),
	('account_events', EXISTS (SELECT FROM authority.account_events)),
	('device_events', EXISTS (SELECT FROM authority.device_events)),
	('key_bindings', EXISTS (SELECT FROM authority.key_bindings)),
	('request_ledger', EXISTS (SELECT FROM authority.request_ledger)),
	('legacy_population', EXISTS (SELECT FROM authority.legacy_population)),
	('revoked_keys', EXISTS (SELECT FROM authority.revoked_keys)),
	('successions', EXISTS (SELECT FROM authority.successions))
	) AS t(name, used) WHERE used ORDER BY name`

// LegacyTrustReset is legacy-trust-reset --realm <uuid> --drop <digest>...:
// with serve stopped, in one owner transaction, it deletes every installed
// delegation that does not decode as contract v1 rev 2, each of which drop
// must list by its msg digest (SHA-384 of the row's bytes). It refuses, and
// changes nothing, unless meta names realm, every such row is listed, no
// listed row decodes, and, when there is a row to delete, every table
// legacyUsedTables reads is empty. A listed digest that matches no row is not
// an error, and with no row to delete the tables are not read, so a re-run
// after the rows are gone is a no-op that returns 0 even once serve has
// written to them. The rows are deleted between disabling delegations_guard
// and enabling it again, in the same transaction: a failure anywhere rolls
// the guard back with the rows. It returns how many rows it deleted.
func (o *Owner) LegacyTrustReset(ctx context.Context, realm string, drop [][]byte) (int, error) {
	var n int
	err := o.stopped(ctx, verbLegacyReset, nil, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		n, err = legacyReset(ctx, tx, realm, drop)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// legacyRow is an installed delegation the reset deletes, by its key.
type legacyRow struct{ gen, serial int64 }

// legacyReset is LegacyTrustReset's transaction. Its first statement locks meta.
func legacyReset(ctx context.Context, tx *sql.Tx, realm string, drop [][]byte) (int, error) {
	var metaRealm string
	err := tx.QueryRowContext(ctx, `SELECT realm_id::text FROM authority.meta WHERE id = 1 FOR UPDATE`).Scan(&metaRealm)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNoMeta
	}
	if err != nil {
		return 0, fmt.Errorf("authority store: %s: meta: %w", verbLegacyReset, err)
	}
	if metaRealm != realm {
		return 0, refused(verbLegacyReset, "--realm is not this database's realm")
	}
	rows, err := legacyRows(ctx, tx, drop)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	used, err := legacyUsed(ctx, tx)
	if err != nil {
		return 0, err
	}
	if len(used) > 0 {
		return 0, refused(verbLegacyReset, "the realm has served: "+strings.Join(used, ", ")+" not empty")
	}
	return len(rows), deleteLegacyRows(ctx, tx, rows)
}

// legacyLockUsed locks every table legacyUsedTables reads in SHARE mode,
// which conflicts with the ROW EXCLUSIVE an insert takes: ServeLock does not
// exclude the owner's write verbs, so without it a row could commit between
// the emptiness test and the delete. It is held to the end of the transaction.
const legacyLockUsed = `LOCK TABLE authority.account_heads, authority.account_events, authority.device_events,
	authority.key_bindings, authority.request_ledger, authority.legacy_population, authority.revoked_keys,
	authority.successions IN SHARE MODE`

// legacyUsed locks the tables that must be empty, then returns the names of
// those that are not.
func legacyUsed(ctx context.Context, tx *sql.Tx) ([]string, error) {
	if _, err := tx.ExecContext(ctx, legacyLockUsed); err != nil {
		return nil, fmt.Errorf("authority store: %s: lock the tables: %w", verbLegacyReset, err)
	}
	rs, err := tx.QueryContext(ctx, legacyUsedTables)
	if err != nil {
		return nil, fmt.Errorf("authority store: %s: tables: %w", verbLegacyReset, err)
	}
	defer func() { _ = rs.Close() }()
	var used []string
	for rs.Next() {
		var name string
		if err := rs.Scan(&name); err != nil {
			return nil, fmt.Errorf("authority store: %s: tables: %w", verbLegacyReset, err)
		}
		used = append(used, name)
	}
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("authority store: %s: tables: %w", verbLegacyReset, err)
	}
	return used, nil
}

// legacyRows locks every installed delegation and returns those to delete:
// the rows that do not decode as rev 2, each of which drop must list. A row
// is matched by the digest of the bytes it holds, not by its digest column.
func legacyRows(ctx context.Context, tx *sql.Tx, drop [][]byte) ([]legacyRow, error) {
	listed := make(map[string]bool, len(drop))
	for _, d := range drop {
		listed[string(d)] = true
	}
	rs, err := tx.QueryContext(ctx, `SELECT product_root_gen, serial, bytes FROM authority.delegations
		ORDER BY product_root_gen, serial FOR UPDATE`)
	if err != nil {
		return nil, fmt.Errorf("authority store: %s: delegations: %w", verbLegacyReset, err)
	}
	defer func() { _ = rs.Close() }()
	var out []legacyRow
	for rs.Next() {
		var r legacyRow
		var msg []byte
		if err := rs.Scan(&r.gen, &r.serial, &msg); err != nil {
			return nil, fmt.Errorf("authority store: %s: delegations: %w", verbLegacyReset, err)
		}
		_, derr := ac.DecodeDelegation(msg)
		isListed := listed[string(ac.Digest(msg))]
		switch {
		case derr == nil && isListed:
			return nil, refused(verbLegacyReset, fmt.Sprintf("--drop lists delegation %d:%d, which decodes as contract v1 rev 2", r.gen, r.serial))
		case derr != nil && !isListed:
			return nil, refused(verbLegacyReset, fmt.Sprintf("delegation %d:%d does not decode as contract v1 rev 2 and --drop does not list it", r.gen, r.serial))
		case derr != nil && isListed:
			out = append(out, r)
		}
	}
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("authority store: %s: delegations: %w", verbLegacyReset, err)
	}
	return out, nil
}

// deleteLegacyRows deletes rows with delegations_guard disabled, then
// enables it again. ALTER TABLE is transactional, so a rollback restores the
// guard as well as the rows.
func deleteLegacyRows(ctx context.Context, tx *sql.Tx, rows []legacyRow) error {
	if _, err := tx.ExecContext(ctx, `ALTER TABLE authority.delegations DISABLE TRIGGER delegations_guard`); err != nil {
		return fmt.Errorf("authority store: %s: disable the guard: %w", verbLegacyReset, err)
	}
	for _, r := range rows {
		res, err := tx.ExecContext(ctx, `DELETE FROM authority.delegations WHERE product_root_gen = $1 AND serial = $2`, r.gen, r.serial)
		if err != nil {
			return fmt.Errorf("authority store: %s: delete %d:%d: %w", verbLegacyReset, r.gen, r.serial, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("authority store: %s: delete %d:%d: rows affected: %w", verbLegacyReset, r.gen, r.serial, err)
		}
		if n != 1 {
			return fmt.Errorf("authority store: %s: delete %d:%d removed %d rows", verbLegacyReset, r.gen, r.serial, n)
		}
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE authority.delegations ENABLE TRIGGER delegations_guard`); err != nil {
		return fmt.Errorf("authority store: %s: enable the guard: %w", verbLegacyReset, err)
	}
	return nil
}
