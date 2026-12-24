package media

// Shared-disk occupancy watermark for MinIO-backed attachment writes
// (#2759 unit A1).
//
// SaaS runs MinIO single-node, single-drive, command `server /data`, with no
// erasure coding. Where its volume shares the host disk with Postgres (+ its
// WAL archive), Redis and NATS, and MinIO fills that disk, Postgres stops
// accepting writes: an unbounded,
// unquota-ed, user-driven upload path can cause a database outage. This
// watermark is the acute mitigation. It is independent of, and does not
// attempt, the real per-tier storage-pool quota
// (entitlements.MaxServerStoragePoolBytes, currently
// entitlements.ServerStoragePoolUnset on every SaaS row) -- that needs the
// server_storage_usage accounting tracked by #1523.
//
// Two disks can matter. PostgreSQL's bytes land on the host's root disk. MinIO's
// land there too unless it has a volume of its own, which STORAGE_DISK_PATH then
// names. Check reads MinIO's disk and CheckStaging reads the root disk, so a full
// disk refuses only the writes that would land on it.
//
// The thresholds are CONSTANTS, not config fields: pkg/config/config.go
// is owned by a parallel workstream this wave, and the ADR that introduces
// this gate fixes these numbers deliberately.
import (
	"context"
	"errors"
	"fmt"
	"sync"
	"syscall"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const (
	// diskWatermarkWarnPercent is the occupancy at which every deployment
	// shape (SaaS, self-hosted, dev, air-gapped) logs a warning. Crossing
	// it alone never refuses a write.
	diskWatermarkWarnPercent = 60.0

	// diskWatermarkRefusePercent is the occupancy at which SaaS refuses NEW
	// attachment writes. Self-hosted / dev / air-gapped deployments only
	// ever warn at this threshold too -- MinIO is their sole, permanent
	// object-storage backend (ADR-0038) with nowhere to fail over to, so
	// refusing there would stop the product from accepting attachments
	// during ordinary growth. See DiskWatermark.Check.
	diskWatermarkRefusePercent = 75.0

	// diskWatermarkStagingRefusePercent is the occupancy at which SaaS refuses
	// NEW feedback screenshots, which are staged in PostgreSQL. It is higher
	// than the attachment threshold because total staged bytes are capped at
	// 512 MiB (feedbackscreenshots), so they cannot fill the disk by
	// themselves the way unbounded attachment writes can.
	diskWatermarkStagingRefusePercent = 90.0

	// diskWatermarkPath is the root disk, which holds PostgreSQL. It is also
	// the default for MinIO's disk: without a volume of its own, MinIO's named
	// Docker volume shares the host disk, whose block counts statfs reports
	// from inside any container under the default overlay2 storage driver (the
	// same thing `docker exec <ctr> df -h /` shows). SetStorePath overrides it
	// for MinIO.
	diskWatermarkPath = "/"
)

// ErrAttachmentStorageAtCapacity is returned by DiskWatermark.Check and
// CheckStaging when a SaaS deployment's disk is at or above the refuse
// threshold for that write. It is never returned for a self-hosted deployment
// -- see scoping rule (a) above.
var ErrAttachmentStorageAtCapacity = errors.New("media: attachment storage at capacity")

// diskStatFSFunc mirrors the injectable seam in
// internal/opsmetrics/host_reader.go (statFSFunc there) so this gate is
// unit-testable without touching a real filesystem. Kept local rather than
// imported: the opsmetrics seam type and readDiskPercent are unexported, and
// this package must not reach into opsmetrics internals to get them.
type diskStatFSFunc func(path string, stat *syscall.Statfs_t) error

// DiskWatermark gates NEW attachment writes on shared-disk occupancy.
//
// It deliberately has no opinion on tier-1 profile media (avatars/,
// server-icons/, dm-icons/) -- those stay writable at any occupancy under
// ADR-0038. The exemption is structural: only the attachment-write call
// sites (UploadAttachment, InitUploadSession) consult a DiskWatermark: it
// is not a parameter a tier-1 call site could accidentally pass.
type DiskWatermark struct {
	path       string
	storePath  string
	statFS     diskStatFSFunc
	selfHosted bool
	log        *logger.Logger
	mu         sync.Mutex
	events     securityevent.Emitter
	// Check and CheckStaging can read different disks and thresholds, so each
	// has its own refusal state.
	refusing        bool
	stagingRefusing bool
}

// NewDiskWatermark builds a watermark check for the root disk (see
// SetStorePath for MinIO's) using the real syscall.Statfs. selfHosted should be
// config.IsSelfHostedInstance(cfg.InstanceType) at the call site -- see
// scoping rule (a): self-hosted / dev / air-gapped deployments only warn,
// they never refuse.
func NewDiskWatermark(selfHosted bool, log *logger.Logger) *DiskWatermark {
	return newDiskWatermark(diskWatermarkPath, selfHosted, syscall.Statfs, log)
}

// newDiskWatermark is the injectable-seam constructor for tests.
func newDiskWatermark(path string, selfHosted bool, statFS diskStatFSFunc, log *logger.Logger) *DiskWatermark {
	return &DiskWatermark{path: path, storePath: path, statFS: statFS, selfHosted: selfHosted, log: log, events: securityevent.Discard}
}

// SetStorePath points Check at the disk MinIO writes to. An empty path keeps the
// default, a MinIO that shares the root disk. Call it before the gate is in use.
//
// Check allows writes when it cannot read its disk, so a wrong path would turn
// the gate off. An unreadable path is reported and the root disk stays in use.
func (w *DiskWatermark) SetStorePath(path string) {
	if path == "" {
		return
	}
	if _, err := w.occupancyPercent(path); err != nil {
		if w.log != nil {
			w.log.Error("STORAGE_DISK_PATH is not readable; the disk check for object storage writes reads the root disk",
				"path", path, "error", err)
		}
		return
	}
	w.storePath = path
}

// SetSecurityEvents injects bounded Nightwatch telemetry without changing the watermark constructor.
func (w *DiskWatermark) SetSecurityEvents(events securityevent.Emitter) {
	if events == nil {
		events = securityevent.Discard
	}
	w.mu.Lock()
	w.events = events
	w.mu.Unlock()
}

// transitionRefusing changes the refusal state and snapshots the configured
// emitter. It reports whether the change left neither gate refusing: both emit
// the same event, so one gate's recovery must not hide the other's refusal.
// Callers must emit after this method returns so an external emitter
// cannot run while the watermark lock is held.
func (w *DiskWatermark) transitionRefusing(state *bool, refusing bool) (securityevent.Emitter, bool) {
	w.mu.Lock()
	changed := *state != refusing
	*state = refusing
	recovered := changed && !w.refusing && !w.stagingRefusing
	events := w.events
	w.mu.Unlock()
	return events, recovered
}

func (w *DiskWatermark) recoverRefusal(state *bool) {
	events, recovered := w.transitionRefusing(state, false)
	if recovered {
		events.Emit(context.Background(), securityevent.Event{EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeRestored, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonDiskWatermark})
	}
}

// occupancyPercent reads the occupancy of the disk at path as a 0-100 value, using the
// identical blocks/blocks-available computation as
// opsmetrics.readDiskPercent.
func (w *DiskWatermark) occupancyPercent(path string) (float64, error) {
	var stat syscall.Statfs_t
	if err := w.statFS(path, &stat); err != nil {
		return 0, fmt.Errorf("disk watermark: read filesystem usage: %w", err)
	}
	if stat.Blocks == 0 {
		return 0, errors.New("disk watermark: filesystem has zero blocks")
	}
	if stat.Bavail > stat.Blocks {
		return 0, errors.New("disk watermark: available filesystem blocks exceed total")
	}
	return float64(stat.Blocks-stat.Bavail) / float64(stat.Blocks) * 100, nil
}

// Check evaluates whether a NEW write to MinIO should proceed. A nil
// receiver is treated as "no watermark configured" and always allows the
// write, so callers can hold an unset *DiskWatermark exactly like the
// existing optional opsCounter/sessionRedis fields on Handler.
//
// A statfs failure FAILS OPEN (logs and allows the write): treating a
// monitoring failure as a hard refusal would turn an observability outage
// into an availability outage for every attachment upload, which is a worse
// failure mode than temporarily missing this guard.
func (w *DiskWatermark) Check() error {
	if w == nil {
		return nil
	}
	return w.check("attachment write", w.storePath, diskWatermarkRefusePercent, &w.refusing)
}

// CheckStaging is Check for feedback screenshots staged in PostgreSQL: it reads
// the root disk and refuses at diskWatermarkStagingRefusePercent.
func (w *DiskWatermark) CheckStaging() error {
	if w == nil {
		return nil
	}
	return w.check("feedback screenshot", w.path, diskWatermarkStagingRefusePercent, &w.stagingRefusing)
}

func (w *DiskWatermark) check(write, path string, refusePercent float64, state *bool) error {
	percent, err := w.occupancyPercent(path)
	if err != nil {
		if w.log != nil {
			w.log.Warn("Could not read shared-disk occupancy; allowing the "+write, "path", path, "error", err)
		}
		return nil
	}

	if percent >= refusePercent {
		if w.selfHosted {
			if w.log != nil {
				w.log.Warn("Shared-disk occupancy at or above the refuse threshold; self-hosted deployments never refuse the "+write,
					"path", path, "occupancy_percent", percent, "threshold_percent", refusePercent)
			}
			w.recoverRefusal(state)
			return nil
		}
		if w.log != nil {
			w.log.Warn("Refusing "+write+": shared-disk occupancy at or above the refuse threshold",
				"path", path, "occupancy_percent", percent, "threshold_percent", refusePercent)
		}
		events, _ := w.transitionRefusing(state, true)
		events.Emit(context.Background(), securityevent.Event{EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDiskWatermark})
		return ErrAttachmentStorageAtCapacity
	}

	if percent >= diskWatermarkWarnPercent && w.log != nil {
		w.log.Warn("Shared-disk occupancy at or above the warn threshold",
			"path", path, "occupancy_percent", percent, "threshold_percent", diskWatermarkWarnPercent)
	}
	w.recoverRefusal(state)
	return nil
}
