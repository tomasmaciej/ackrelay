package ticket

import (
	"container/heap"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type revocationKey struct {
	userID   string
	deviceID string
}

type revocationEntry struct {
	key     revocationKey
	cutoff  time.Time
	expires time.Time
	index   int
}

type revocationHeap []*revocationEntry

func (h revocationHeap) Len() int           { return len(h) }
func (h revocationHeap) Less(i, j int) bool { return h[i].expires.Before(h[j].expires) }
func (h revocationHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *revocationHeap) Push(v any) {
	e := v.(*revocationEntry)
	e.index = len(*h)
	*h = append(*h, e)
}
func (h *revocationHeap) Pop() any {
	a := *h
	i := len(a) - 1
	e := a[i]
	a[i] = nil
	e.index = -1
	*h = a[:i]
	return e
}

// revocationCache is protected by Manager.mu. Never evict unexpired entries to
// admit new revocations, so revoked credentials cannot be resurrected.
type revocationCache struct {
	entries map[revocationKey]*revocationEntry
	expiry  revocationHeap
}

func newRevocationCache() revocationCache {
	return revocationCache{entries: make(map[revocationKey]*revocationEntry)}
}

func (r *revocationCache) purge(now time.Time) int {
	n := 0
	for len(r.expiry) > 0 && !r.expiry[0].expires.After(now) {
		e := heap.Pop(&r.expiry).(*revocationEntry)
		delete(r.entries, e.key)
		n++
	}
	return n
}

func (r *revocationCache) revoke(key revocationKey, cutoff, expires, now time.Time, max int) error {
	r.purge(now)
	if e, ok := r.entries[key]; ok {
		if cutoff.After(e.cutoff) {
			e.cutoff = cutoff
		}
		if expires.After(e.expires) {
			e.expires = expires
			heap.Fix(&r.expiry, e.index)
		}
		return nil
	}
	if len(r.entries) >= max {
		return domain.ErrCapacity
	}
	e := &revocationEntry{key: key, cutoff: cutoff, expires: expires}
	r.entries[key] = e
	heap.Push(&r.expiry, e)
	return nil
}

func (r *revocationCache) isRevoked(userID, deviceID string, issuedAt, now time.Time) bool {
	r.purge(now)
	if e, ok := r.entries[revocationKey{userID: userID}]; ok && !issuedAt.After(e.cutoff) {
		return true
	}
	if deviceID != "" {
		if e, ok := r.entries[revocationKey{userID: userID, deviceID: deviceID}]; ok && !issuedAt.After(e.cutoff) {
			return true
		}
	}
	return false
}
