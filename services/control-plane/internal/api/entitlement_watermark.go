//nolint:revive // "api" is the established package name shared with router.go.
package api

import (
	"container/list"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	defaultEntitlementWatermarkMaxEntries = 100_000
	defaultEntitlementWatermarkTTL        = 10 * time.Minute
)

type entitlementWatermarkEntry struct {
	userID           uuid.UUID
	version          int64
	downgradeVersion int64
	updatedAt        time.Time
}

// EntitlementWatermark maintains a bounded per-replica monotonic version
// watermark per user so cross-replica NATS fan-out neither double-acts on the
// origin nor applies stale/replayed tier-change events.
type EntitlementWatermark struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	entries    map[uuid.UUID]*list.Element
	order      *list.List
}

// NewEntitlementWatermark constructs a bounded per-replica watermark tracker.
func NewEntitlementWatermark() *EntitlementWatermark {
	return newEntitlementWatermarkWithBounds(defaultEntitlementWatermarkMaxEntries, defaultEntitlementWatermarkTTL)
}

func newEntitlementWatermarkWithBounds(maxEntries int, ttl time.Duration) *EntitlementWatermark {
	if maxEntries <= 0 {
		maxEntries = defaultEntitlementWatermarkMaxEntries
	}
	if ttl <= 0 {
		ttl = defaultEntitlementWatermarkTTL
	}
	return &EntitlementWatermark{
		maxEntries: maxEntries,
		ttl:        ttl,
		entries:    make(map[uuid.UUID]*list.Element),
		order:      list.New(),
	}
}

// Accept records version if it is strictly newer than the last seen version
// for userID within the retention TTL, returning false for stale or duplicate
// versions. An out-of-order downgrade event is still accepted once if its
// version exceeds the last handled downgradeVersion, so a newer lateral update
// cannot suppress a pending revocation.
func (w *EntitlementWatermark) Accept(userID uuid.UUID, version int64, isDowngrade bool, now time.Time) bool {
	if w == nil || userID == uuid.Nil || version <= 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	w.evictExpiredLocked(now)
	if elem, exists := w.entries[userID]; exists {
		entry := elem.Value.(*entitlementWatermarkEntry)
		if version > entry.version {
			entry.version = version
			if isDowngrade && version > entry.downgradeVersion {
				entry.downgradeVersion = version
			}
			entry.updatedAt = now
			w.order.MoveToFront(elem)
			return true
		}
		if isDowngrade && version > entry.downgradeVersion {
			entry.downgradeVersion = version
			entry.updatedAt = now
			w.order.MoveToFront(elem)
			return true
		}
		return false
	}

	w.insertLocked(userID, version, isDowngrade, now)
	return true
}

// Record stores version monotonically when local fallback delivery runs on the
// origin replica so a delayed NATS echo is deduplicated.
func (w *EntitlementWatermark) Record(userID uuid.UUID, version int64, isDowngrade bool, now time.Time) {
	if w == nil || userID == uuid.Nil || version <= 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	w.evictExpiredLocked(now)
	if elem, exists := w.entries[userID]; exists {
		entry := elem.Value.(*entitlementWatermarkEntry)
		if version > entry.version {
			entry.version = version
		}
		if isDowngrade && version > entry.downgradeVersion {
			entry.downgradeVersion = version
		}
		entry.updatedAt = now
		w.order.MoveToFront(elem)
		return
	}
	w.insertLocked(userID, version, isDowngrade, now)
}

func (w *EntitlementWatermark) insertLocked(userID uuid.UUID, version int64, isDowngrade bool, now time.Time) {
	for w.order.Len() >= w.maxEntries {
		back := w.order.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(*entitlementWatermarkEntry)
		delete(w.entries, evicted.userID)
		w.order.Remove(back)
	}
	var downgradeVersion int64
	if isDowngrade {
		downgradeVersion = version
	}
	elem := w.order.PushFront(&entitlementWatermarkEntry{
		userID:           userID,
		version:          version,
		downgradeVersion: downgradeVersion,
		updatedAt:        now,
	})
	w.entries[userID] = elem
}

func (w *EntitlementWatermark) evictExpiredLocked(now time.Time) {
	for {
		back := w.order.Back()
		if back == nil {
			return
		}
		entry := back.Value.(*entitlementWatermarkEntry)
		if now.Sub(entry.updatedAt) <= w.ttl {
			return
		}
		delete(w.entries, entry.userID)
		w.order.Remove(back)
	}
}
