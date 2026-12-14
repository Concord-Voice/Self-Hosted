package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/opsmetrics"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

type openAdminOpsMetricsReaderFunc func(
	context.Context,
	*sql.DB,
	string,
) (opsmetrics.Reader, func(context.Context) error, error)

type ensureAdminOpsMetricsReaderDisabledFunc func(context.Context, *sql.DB) error

// deferredAdminOpsMetricsReader lets NewRouter build the closed admin route
// surface before the process-ephemeral database login exists. Main binds the
// restricted reader exactly once after every fatal-prone constructor returns
// and before the HTTP listener starts.
type deferredAdminOpsMetricsReader struct {
	mu     sync.RWMutex
	reader opsmetrics.Reader
}

func (reader *deferredAdminOpsMetricsReader) Bind(bound opsmetrics.Reader) error {
	if reader == nil || bound == nil {
		return errors.New("deferred admin operations metrics reader binding is incomplete")
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if reader.reader != nil {
		return errors.New("deferred admin operations metrics reader is already bound")
	}
	reader.reader = bound
	return nil
}

func (reader *deferredAdminOpsMetricsReader) Latest(
	ctx context.Context,
	nodeID string,
	notBefore time.Time,
) ([]opsmetrics.Point, error) {
	bound, err := reader.boundReader()
	if err != nil {
		return nil, err
	}
	return bound.Latest(ctx, nodeID, notBefore)
}

func (reader *deferredAdminOpsMetricsReader) Series(
	ctx context.Context,
	nodeID string,
	key opsmetrics.MetricKey,
	start, end time.Time,
) ([]opsmetrics.Bucket, error) {
	bound, err := reader.boundReader()
	if err != nil {
		return nil, err
	}
	return bound.Series(ctx, nodeID, key, start, end)
}

func (reader *deferredAdminOpsMetricsReader) boundReader() (opsmetrics.Reader, error) {
	if reader == nil {
		return nil, errors.New("deferred admin operations metrics reader is unavailable")
	}
	reader.mu.RLock()
	defer reader.mu.RUnlock()
	if reader.reader == nil {
		return nil, errors.New("deferred admin operations metrics reader is unavailable")
	}
	return reader.reader, nil
}

type adminOpsMetricsReaderRuntime struct {
	reader  opsmetrics.Reader
	closeFn func(context.Context) error
	mu      sync.Mutex
	stopped bool
}

func (runtime *adminOpsMetricsReaderRuntime) Reader() opsmetrics.Reader {
	if runtime == nil {
		return nil
	}
	return runtime.reader
}

// Stop is idempotent after a successful cleanup. A failed cleanup remains
// retryable so the deferred fallback can use a fresh context.
func (runtime *adminOpsMetricsReaderRuntime) Stop(ctx context.Context) error {
	if runtime == nil || runtime.closeFn == nil {
		return nil
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if runtime.stopped {
		return nil
	}
	if err := runtime.closeFn(ctx); err != nil {
		return err
	}
	runtime.stopped = true
	return nil
}

// reconcileAdminOpsMetricsReaderAtBoot revokes any reader credential an
// unclean prior exit left behind. In migrations verify mode it writes nothing:
// the reader role is a cluster resource the live colour is still using, and
// disabling its login terminates that colour's reader sessions.
func reconcileAdminOpsMetricsReaderAtBoot(
	ctx context.Context,
	migrationsVerify bool,
	adminDB *sql.DB,
	ensureReaderDisabled ensureAdminOpsMetricsReaderDisabledFunc,
) error {
	if ensureReaderDisabled == nil {
		return errors.New("admin operations metrics reader reconciliation is incomplete")
	}
	if migrationsVerify {
		return nil
	}
	return ensureReaderDisabled(ctx, adminDB)
}

// configureAdminOpsMetricsReader opens the restricted reader when both features
// are enabled and otherwise disables its login. In migrations verify mode it
// does neither and returns a stopped runtime whose Stop writes nothing: opening
// rotates the shared role's password and closing or disabling sets NOLOGIN and
// terminates every reader session, either of which breaks the live colour's
// reader.
func configureAdminOpsMetricsReader(
	ctx context.Context,
	cfg *config.Config,
	adminDB *sql.DB,
	migrationsVerify bool,
	openReader openAdminOpsMetricsReaderFunc,
	ensureReaderDisabled ensureAdminOpsMetricsReaderDisabledFunc,
) (*adminOpsMetricsReaderRuntime, error) {
	if cfg == nil || openReader == nil || ensureReaderDisabled == nil {
		return nil, errors.New("admin operations metrics reader configuration is incomplete")
	}
	if migrationsVerify {
		return &adminOpsMetricsReaderRuntime{stopped: true}, nil
	}
	if !cfg.AdminConsoleEnabled || !cfg.OpsMetrics.Enabled {
		if err := ensureReaderDisabled(ctx, adminDB); err != nil {
			return nil, fmt.Errorf("ensure admin operations metrics reader login is disabled: %w", err)
		}
		return &adminOpsMetricsReaderRuntime{stopped: true}, nil
	}

	reader, closeFn, err := openReader(ctx, adminDB, cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("open restricted admin operations metrics reader: %w", err)
	}
	if reader == nil || closeFn == nil {
		if closeFn != nil {
			err = closeFn(ctx)
		}
		return nil, errors.Join(errors.New("restricted admin operations metrics reader is incomplete"), err)
	}
	return &adminOpsMetricsReaderRuntime{reader: reader, closeFn: closeFn}, nil
}

func openAdminOpsMetricsReader(
	ctx context.Context,
	adminDB *sql.DB,
	databaseURL string,
) (opsmetrics.Reader, func(context.Context) error, error) {
	connection, err := database.OpenOpsMetricsReaderConnection(ctx, adminDB, databaseURL)
	if err != nil {
		return nil, nil, err
	}
	reader, err := opsmetrics.NewPostgresReader(connection.DB)
	if err != nil {
		return nil, nil, errors.Join(err, connection.Close(ctx))
	}
	// The reader credential lasts one day. Renew it hourly while the reader is
	// enabled; Close stops the loop before it disables the login.
	ticker := time.NewTicker(adminOpsMetricsReaderRenewInterval)
	stopRenewal := startAdminOpsMetricsReaderRenewal(ticker.C, func(renewCtx context.Context) error {
		return database.RenewOpsMetricsReaderLogin(renewCtx, adminDB)
	}, func(error) {
		slog.Default().Warn("admin operations metrics reader renewal failed; retrying next interval",
			"reason", "renew_refused")
	})
	closeFn := func(closeCtx context.Context) error {
		stopRenewal()
		ticker.Stop()
		return connection.Close(closeCtx)
	}
	return reader, closeFn, nil
}

// adminOpsMetricsReaderRenewInterval is how often the control plane renews the
// one-day reader credential.
const adminOpsMetricsReaderRenewInterval = time.Hour

// startAdminOpsMetricsReaderRenewal calls renew once per tick until the
// returned stop function runs. A failed renewal is reported and retried on the
// next tick. stop is idempotent and waits for the loop to exit.
func startAdminOpsMetricsReaderRenewal(
	ticks <-chan time.Time,
	renew func(context.Context) error,
	onError func(error),
) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background()) // NOSONAR -- the returned stop owns cancel
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticks:
				if err := renew(ctx); err != nil && ctx.Err() == nil && onError != nil {
					onError(err)
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(cancel)
		<-done
	}
}
