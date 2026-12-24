package media

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// fixedDiskStatFS mirrors opsmetrics' fixedStatFS test seam (host_reader_test.go)
// so DiskWatermark's occupancy math can be driven deterministically without a
// real filesystem.
func fixedDiskStatFS(blocks, available uint64) diskStatFSFunc {
	return func(_ string, stat *syscall.Statfs_t) error {
		stat.Blocks = blocks
		stat.Bavail = available
		return nil
	}
}

var errFakeDiskStatFS = errors.New("disk watermark test: statfs failed")

func failingDiskStatFS(_ string, _ *syscall.Statfs_t) error {
	return errFakeDiskStatFS
}

// --- nil-receiver safety ---------------------------------------------------

func TestDiskWatermark_NilReceiver_AlwaysAllows(t *testing.T) {
	var w *DiskWatermark

	err := w.Check()

	assert.NoError(t, err, "a nil *DiskWatermark must behave as 'no watermark configured'")
}

// --- occupancyPercent arithmetic (mirrors opsmetrics.readDiskPercent) ------

func TestDiskWatermark_OccupancyPercent_ComputesFromBlocksAndAvailable(t *testing.T) {
	w := newDiskWatermark("/", false, fixedDiskStatFS(100, 25), logger.NewWithWriter(&bytes.Buffer{}))

	percent, err := w.occupancyPercent("/")

	require.NoError(t, err)
	assert.InDelta(t, 75.0, percent, 0.0001)
}

func TestDiskWatermark_OccupancyPercent_ZeroBlocksErrors(t *testing.T) {
	w := newDiskWatermark("/", false, fixedDiskStatFS(0, 0), logger.NewWithWriter(&bytes.Buffer{}))

	_, err := w.occupancyPercent("/")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "zero blocks")
}

func TestDiskWatermark_OccupancyPercent_AvailableExceedsTotalErrors(t *testing.T) {
	// A statfs result claiming more available blocks than total blocks is
	// nonsensical and must be treated as a read failure (fail-open via Check),
	// never as a negative or wrapped-around percentage.
	w := newDiskWatermark("/", false, fixedDiskStatFS(100, 150), logger.NewWithWriter(&bytes.Buffer{}))

	_, err := w.occupancyPercent("/")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceed")
}

func TestDiskWatermark_OccupancyPercent_PropagatesStatFSError(t *testing.T) {
	w := newDiskWatermark("/", false, failingDiskStatFS, logger.NewWithWriter(&bytes.Buffer{}))

	_, err := w.occupancyPercent("/")

	require.Error(t, err)
	assert.ErrorIs(t, err, errFakeDiskStatFS)
}

// --- Check(): below warn threshold -----------------------------------------

func TestDiskWatermark_Check_BelowWarnThreshold_AllowsSilently(t *testing.T) {
	var logBuf bytes.Buffer
	// 59% occupied: strictly below diskWatermarkWarnPercent (60).
	w := newDiskWatermark("/", false, fixedDiskStatFS(100, 41), logger.NewWithWriter(&logBuf))

	err := w.Check()

	assert.NoError(t, err)
	assert.Empty(t, logBuf.String(), "occupancy below the warn threshold must not log anything")
}

// --- Check(): warn threshold (SaaS and self-hosted behave identically) ----

func TestDiskWatermark_Check_AtWarnThreshold_WarnsButAllows(t *testing.T) {
	var logBuf bytes.Buffer
	// Exactly 60%: diskWatermarkWarnPercent boundary, inclusive per Check's >=.
	w := newDiskWatermark("/", false, fixedDiskStatFS(100, 40), logger.NewWithWriter(&logBuf))

	err := w.Check()

	assert.NoError(t, err)
	assert.Contains(t, logBuf.String(), "warn threshold")
}

func TestDiskWatermark_Check_JustBelowRefuseThreshold_WarnsButAllows(t *testing.T) {
	var logBuf bytes.Buffer
	// 74%: above warn, strictly below diskWatermarkRefusePercent (75).
	w := newDiskWatermark("/", false, fixedDiskStatFS(100, 26), logger.NewWithWriter(&logBuf))

	err := w.Check()

	assert.NoError(t, err, "occupancy below the refuse threshold must never refuse, even on SaaS")
	assert.Contains(t, logBuf.String(), "warn threshold")
}

// --- Check(): refuse threshold, SaaS (selfHosted=false) --------------------

func TestDiskWatermark_Check_AtRefuseThreshold_SaaS_Refuses(t *testing.T) {
	var logBuf bytes.Buffer
	// Exactly 75%: diskWatermarkRefusePercent boundary, inclusive per Check's >=.
	w := newDiskWatermark("/", false, fixedDiskStatFS(100, 25), logger.NewWithWriter(&logBuf))

	err := w.Check()

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrAttachmentStorageAtCapacity)
	assert.Contains(t, logBuf.String(), "Refusing attachment write")
}

func TestDiskWatermark_Check_AboveRefuseThreshold_SaaS_Refuses(t *testing.T) {
	// 90%: well past the refuse threshold.
	w := newDiskWatermark("/", false, fixedDiskStatFS(100, 10), logger.NewWithWriter(&bytes.Buffer{}))

	err := w.Check()

	assert.ErrorIs(t, err, ErrAttachmentStorageAtCapacity)
}

// --- Check(): refuse threshold, self-hosted (selfHosted=true) --------------
//
// Self-hosted / dev / air-gapped deployments have nowhere to fail over to
// (MinIO is their sole, permanent backend under ADR-0038), so they only ever
// warn at the refuse threshold -- they must never receive
// ErrAttachmentStorageAtCapacity. This is the scoping rule (a) branch.

func TestDiskWatermark_Check_AtRefuseThreshold_SelfHosted_AllowsButWarns(t *testing.T) {
	var logBuf bytes.Buffer
	w := newDiskWatermark("/", true, fixedDiskStatFS(100, 25), logger.NewWithWriter(&logBuf))

	err := w.Check()

	assert.NoError(t, err, "self-hosted deployments must never be refused a write")
	assert.Contains(t, logBuf.String(), "self-hosted deployments never refuse")
	assert.NotContains(t, strings.ToLower(logBuf.String()), "refusing",
		"a self-hosted allow must not be logged with SaaS's refusal message")
}

func TestDiskWatermark_Check_AboveRefuseThreshold_SelfHosted_AllowsButWarns(t *testing.T) {
	// 99%: far past the refuse threshold -- self-hosted still must not refuse.
	w := newDiskWatermark("/", true, fixedDiskStatFS(100, 1), logger.NewWithWriter(&bytes.Buffer{}))

	err := w.Check()

	assert.NoError(t, err)
}

// --- Check(): statfs failure fails open -------------------------------------

func TestDiskWatermark_Check_StatFSError_FailsOpen(t *testing.T) {
	var logBuf bytes.Buffer
	w := newDiskWatermark("/", false, failingDiskStatFS, logger.NewWithWriter(&logBuf))

	err := w.Check()

	assert.NoError(t, err, "a monitoring failure must never become a hard refusal")
	assert.Contains(t, logBuf.String(), "allowing the attachment write")
}

func TestDiskWatermark_Check_StatFSError_FailsOpenEvenWhenSelfHosted(t *testing.T) {
	w := newDiskWatermark("/", true, failingDiskStatFS, logger.NewWithWriter(&bytes.Buffer{}))

	err := w.Check()

	assert.NoError(t, err)
}

func TestDiskWatermark_Check_StatFSError_NilLoggerDoesNotPanic(t *testing.T) {
	w := newDiskWatermark("/", false, failingDiskStatFS, nil)

	assert.NotPanics(t, func() {
		err := w.Check()
		assert.NoError(t, err)
	})
}

// --- NewDiskWatermark: real wiring ------------------------------------------

func TestNewDiskWatermark_UsesRealStatfsOnRootPath(t *testing.T) {
	// Proves NewDiskWatermark actually wires syscall.Statfs against "/" rather
	// than a stub -- occupancy on any live filesystem is a value in [0, 100].
	w := NewDiskWatermark(false, logger.NewWithWriter(&bytes.Buffer{}))

	percent, err := w.occupancyPercent("/")

	require.NoError(t, err)
	assert.GreaterOrEqual(t, percent, 0.0)
	assert.LessOrEqual(t, percent, 100.0)
}

func TestNewDiskWatermark_CheckDoesNotPanicOnRealDisk(t *testing.T) {
	w := NewDiskWatermark(false, logger.NewWithWriter(&bytes.Buffer{}))

	assert.NotPanics(t, func() {
		_ = w.Check()
	})
}

// --- CheckStaging: screenshot staging refuses later than object writes ------

type recordedWatermarkEvents struct{ outcomes []securityevent.Outcome }

func (r *recordedWatermarkEvents) Emit(_ context.Context, event securityevent.Event) {
	r.outcomes = append(r.outcomes, event.Outcome)
}

func TestDiskWatermark_CheckStaging_Thresholds(t *testing.T) {
	tests := []struct {
		name       string
		available  uint64
		selfHosted bool
		wantErr    bool
	}{
		{name: "attachment threshold allows staging", available: 25},
		{name: "just below staging threshold allows", available: 11},
		{name: "staging threshold refuses", available: 10, wantErr: true},
		{name: "full disk refuses", available: 0, wantErr: true},
		{name: "self-hosted never refuses", available: 0, selfHosted: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newDiskWatermark("/", tt.selfHosted, fixedDiskStatFS(100, tt.available), logger.NewWithWriter(&bytes.Buffer{}))
			err := w.CheckStaging()
			if tt.wantErr {
				require.ErrorIs(t, err, ErrAttachmentStorageAtCapacity)
				return
			}
			require.NoError(t, err)
		})
	}
	var unset *DiskWatermark
	require.NoError(t, unset.CheckStaging())
}

func TestDiskWatermark_SeparateStoreDisk(t *testing.T) {
	full := map[string]uint64{"/": 5, "/store": 60} // available blocks of 100
	w := newDiskWatermark("/", false, func(path string, stat *syscall.Statfs_t) error {
		if path == "/missing" {
			return syscall.ENOENT
		}
		return fixedDiskStatFS(100, full[path])(path, stat)
	}, logger.NewWithWriter(&bytes.Buffer{}))
	w.SetStorePath("")
	require.Error(t, w.Check(), "without a store path, MinIO shares the root disk")

	w.SetStorePath("/missing")
	require.Error(t, w.Check(), "an unreadable store path must not turn the check off")

	w.SetStorePath("/store")
	require.NoError(t, w.Check(), "a full root disk must not refuse writes to MinIO's own volume")
	require.Error(t, w.CheckStaging())

	full["/"], full["/store"] = 60, 5
	require.Error(t, w.Check())
	require.NoError(t, w.CheckStaging(), "a full MinIO volume must not refuse PostgreSQL staging")
}

func TestDiskWatermark_UnreadableStorePathIsReported(t *testing.T) {
	var logBuf bytes.Buffer
	w := NewDiskWatermark(false, logger.NewWithWriter(&logBuf))
	w.SetStorePath(t.TempDir())
	require.Empty(t, logBuf.String())

	w.SetStorePath(t.TempDir() + "/missing")
	assert.Contains(t, logBuf.String(), "level=ERROR")
	assert.Contains(t, logBuf.String(), "STORAGE_DISK_PATH is not readable")
}

func TestDiskWatermark_CheckStaging_DoesNotReportAttachmentRecovery(t *testing.T) {
	available := uint64(20)
	w := newDiskWatermark("/", false, func(path string, stat *syscall.Statfs_t) error {
		return fixedDiskStatFS(100, available)(path, stat)
	}, logger.NewWithWriter(&bytes.Buffer{}))
	events := &recordedWatermarkEvents{}
	w.SetSecurityEvents(events)

	require.Error(t, w.Check())
	require.NoError(t, w.CheckStaging())
	assert.Equal(t, []securityevent.Outcome{securityevent.OutcomeDenied}, events.outcomes,
		"attachments are still refused at 80 percent, so staging must not report recovery")

	available = 50
	require.NoError(t, w.Check())
	assert.Equal(t, []securityevent.Outcome{securityevent.OutcomeDenied, securityevent.OutcomeRestored}, events.outcomes)

	// Both refuse, then the disk falls to 80 percent: only staging recovers.
	events.outcomes, available = nil, 8
	require.Error(t, w.Check())
	require.Error(t, w.CheckStaging())
	available = 20
	require.NoError(t, w.CheckStaging())
	assert.Equal(t, []securityevent.Outcome{securityevent.OutcomeDenied, securityevent.OutcomeDenied}, events.outcomes)
	available = 50
	require.NoError(t, w.Check())
	assert.Equal(t, securityevent.OutcomeRestored, events.outcomes[len(events.outcomes)-1])
}
