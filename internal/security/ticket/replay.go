package ticket

import (
	"container/heap"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type entry struct {
	nonce   string
	expires time.Time
}
type expiryHeap []entry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expires.Before(h[j].expires) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(v any)        { *h = append(*h, v.(entry)) }
func (h *expiryHeap) Pop() any {
	a := *h
	i := len(a) - 1
	v := a[i]
	a[i] = entry{}
	*h = a[:i]
	return v
}

// replayCache is protected by Manager.mu. Never evict unexpired entries to admit new tickets.
type replayCache struct {
	used   map[string]struct{}
	expiry expiryHeap
}

func newReplayCache() replayCache { return replayCache{used: make(map[string]struct{})} }
func (r *replayCache) purge(now time.Time) int {
	n := 0
	for len(r.expiry) > 0 && !r.expiry[0].expires.After(now) {
		v := heap.Pop(&r.expiry).(entry)
		delete(r.used, v.nonce)
		n++
	}
	return n
}
func (r *replayCache) consume(nonce string, expires, now time.Time, max int) error {
	r.purge(now)
	if _, ok := r.used[nonce]; ok {
		return domain.ErrTicketReplay
	}
	if len(r.used) >= max {
		return domain.ErrCapacity
	}
	r.used[nonce] = struct{}{}
	heap.Push(&r.expiry, entry{nonce, expires})
	return nil
}
