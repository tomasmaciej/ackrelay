package connection

import (
	"context"
	"math"
	"net/netip"
	"sync"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

// TrafficConfig bounds aggregate work across the two client transports. A
// fraction of the raw-byte budget is reserved for pre-authentication traffic.
type TrafficConfig struct {
	BytesRate, BytesBurst, ACKRate, ACKBurst, ControlRate, ControlBurst int
	SourceSharePercent                                                  int
}

func DefaultTrafficConfig() TrafficConfig {
	return TrafficConfig{BytesRate: 64 << 20, BytesBurst: 128 << 20, ACKRate: 100000, ACKBurst: 100000, ControlRate: 10000, ControlBurst: 20000, SourceSharePercent: 25}
}
func (c TrafficConfig) Validate() error {
	if c.BytesRate < 2 || c.BytesRate > 1<<30 || c.BytesBurst < 2 || c.BytesBurst > 1<<30 || c.SourceSharePercent < 0 || c.SourceSharePercent > 100 {
		return domain.ErrInvalidLimits
	}
	for _, v := range []int{c.ACKRate, c.ACKBurst, c.ControlRate, c.ControlBurst} {
		if v < 1 || v > 1000000 {
			return domain.ErrInvalidLimits
		}
	}
	return nil
}
func (c TrafficConfig) sourceShare() int {
	if c.SourceSharePercent == 0 {
		return 25
	}
	return c.SourceSharePercent
}
func sourcePart(n, share int) int { return max(1, int(int64(n)*int64(share)/100)) }

// The pre-auth pool has one eighth of the total rate and burst (at least one).
// Their sum never exceeds the configured total. Do not lend across phases.
func splitBytes(n int) (established, preAuth int) { preAuth = max(1, n/8); return n - preAuth, preAuth }
func (c TrafficConfig) ByteBurstFor(preAuth, source bool) int {
	established, pending := splitBytes(c.BytesBurst)
	n := established
	if preAuth {
		n = pending
	}
	if source {
		n = sourcePart(n, c.sourceShare())
	}
	return n
}

type TrafficClass uint8

const (
	TrafficBytes TrafficClass = iota
	TrafficACK
	TrafficControl
	TrafficPreAuthBytes
	TrafficClassCount
)

func (c TrafficClass) String() string {
	switch c {
	case TrafficBytes:
		return "bytes"
	case TrafficACK:
		return "ack"
	case TrafficControl:
		return "control"
	case TrafficPreAuthBytes:
		return "preauth_bytes"
	default:
		return "unknown"
	}
}

type TrafficStats struct{ Allowed, Rejected, LocalRejected, SourceRejected, Paced [TrafficClassCount]uint64 }
type trafficBucket struct {
	mu                                                      sync.Mutex
	bucket                                                  ackLimiter
	allowed, rejected, localRejected, sourceRejected, paced uint64
}
type TrafficBudget struct {
	buckets [TrafficClassCount]trafficBucket
	limits  [TrafficClassCount][2]int
	share   int
	peerMu  sync.Mutex
	peers   map[netip.Addr]*TrafficPeer
}

// TrafficPeer is shared across listeners using the same traffic budget. Its
// lifetime is bounded by the existing source tables. It must not be copied.
type TrafficPeer struct {
	owner   *TrafficBudget
	refs    int // guarded by owner.peerMu
	buckets [TrafficClassCount]ackLimiter
}

func NewTrafficBudget(c TrafficConfig) (*TrafficBudget, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	er, pr := splitBytes(c.BytesRate)
	eb, pb := splitBytes(c.BytesBurst)
	b := &TrafficBudget{limits: [TrafficClassCount][2]int{{er, eb}, {c.ACKRate, c.ACKBurst}, {c.ControlRate, c.ControlBurst}, {pr, pb}}, share: c.sourceShare(), peers: make(map[netip.Addr]*TrafficPeer)}
	now := time.Now()
	for i, v := range b.limits {
		b.buckets[i].bucket = newAckLimiter(v[0], v[1], now)
	}
	return b, nil
}
func (b *TrafficBudget) newPeer(now time.Time) *TrafficPeer {
	if b == nil {
		return nil
	}
	p := &TrafficPeer{owner: b}
	for i, v := range b.limits {
		p.buckets[i] = newAckLimiter(sourcePart(v[0], b.share), sourcePart(v[1], b.share), now)
	}
	return p
}

// Source tables retain one reference per entry, not per connection. They only
// release an entry after all its local sockets close and quotas refill.
func (b *TrafficBudget) retainPeer(ip netip.Addr, now time.Time) *TrafficPeer {
	if b == nil {
		return nil
	}
	b.peerMu.Lock()
	defer b.peerMu.Unlock()
	p := b.peers[ip]
	if p == nil {
		p = b.newPeer(now)
		b.peers[ip] = p
	}
	p.refs++
	return p
}
func (b *TrafficBudget) releasePeer(ip netip.Addr) {
	if b == nil {
		return
	}
	b.peerMu.Lock()
	defer b.peerMu.Unlock()
	p := b.peers[ip]
	p.refs--
	if p.refs == 0 {
		delete(b.peers, ip)
	}
}

func (p *TrafficPeer) refilled(now time.Time) bool {
	if p == nil {
		return true
	}
	for i := range p.buckets {
		g := &p.owner.buckets[i]
		g.mu.Lock()
		v := &p.buckets[i]
		v.refill(now)
		full := v.tokens >= v.burst
		g.mu.Unlock()
		if !full {
			return false
		}
	}
	return true
}

const maxTrafficWait = 100 * time.Millisecond

// delayFor returns the delay needed to reserve n tokens. It does not consume any.
func delayFor(l *ackLimiter, now time.Time, n int) (time.Duration, bool) {
	return tokenDelay(l, now, n, maxTrafficWait)
}

func tokenDelay(l *ackLimiter, now time.Time, n int, maxDelay time.Duration) (time.Duration, bool) {
	l.refill(now)
	if float64(n) > l.burst {
		return 0, false
	}
	deficit := float64(n) - l.tokens
	if deficit <= 0 {
		return 0, true
	}
	// Check in floating point before conversion (avoids duration overflow).
	ns := deficit / l.rate * float64(time.Second)
	if ns > float64(maxDelay) {
		return 0, false
	}
	return time.Duration(math.Ceil(ns)), true
}

// Reserve atomically charges source and global capacity, with bounded future
// debt. Cancellation does not refund a reservation: the debt refills naturally,
// avoiding over-crediting later reservations. No waiting queue is allocated.
// A source denial cannot consume the global bucket. The caller must wait until
// the returned time before processing the reserved units.
func (b *TrafficBudget) Reserve(p *TrafficPeer, c TrafficClass, n int, wait time.Duration) (time.Time, bool) {
	if b == nil {
		return time.Now(), true
	}
	if c >= TrafficClassCount || n <= 0 || wait < 0 || wait > maxTrafficWait || (p != nil && p.owner != b) {
		return time.Time{}, false
	}
	g := &b.buckets[c]
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	var localDelay time.Duration
	if p != nil {
		var ok bool
		localDelay, ok = delayFor(&p.buckets[c], now, n)
		if !ok || localDelay > wait {
			g.sourceRejected++
			return time.Time{}, false
		}
	}
	globalDelay, ok := delayFor(&g.bucket, now, n)
	if !ok || globalDelay > wait {
		g.rejected++
		return time.Time{}, false
	}
	g.bucket.tokens -= float64(n)
	if p != nil {
		p.buckets[c].tokens -= float64(n)
	}
	g.allowed += uint64(n)
	return now.Add(max(globalDelay, localDelay)), true
}

// Limit the amount of unaccounted data held by a reader. A reader does not
// reserve tokens while blocked on an idle socket; even tiny configured bursts
// can make progress without waiting for more tokens than the bucket can hold.
func (b *TrafficBudget) readSize(p *TrafficPeer, class TrafficClass, n int) int {
	if b == nil {
		return n
	}
	n = min(n, 4096, b.limits[class][1])
	if p != nil {
		n = min(n, sourcePart(b.limits[class][1], b.share))
	}
	return n
}

// chargeRead charges a completed read only when both buckets have capacity.
// A depleted global bucket requests pacing, never an overload disconnect.
// No future debt or idle-socket reservation is retained on this path.
func (b *TrafficBudget) chargeRead(p *TrafficPeer, class TrafficClass, n int, paced bool) (retryAt time.Time, err error) {
	if b == nil {
		return time.Time{}, nil
	}
	g := &b.buckets[class]
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	var localDelay time.Duration
	if p != nil {
		var ok bool
		localDelay, ok = delayFor(&p.buckets[class], now, n)
		if !ok {
			g.sourceRejected++
			return time.Time{}, domain.ErrCapacity
		}
	}
	// Recheck at least once per second; a bounded chunk can need longer at
	// deliberately tiny rates. No global tokens are spent until it fits.
	globalDelay, ok := tokenDelay(&g.bucket, now, n, time.Second)
	if !ok {
		globalDelay = time.Second
	}
	if delay := max(localDelay, globalDelay); delay > 0 {
		if !paced {
			g.paced++
		}
		return now.Add(delay), nil
	}
	g.bucket.tokens -= float64(n)
	if p != nil {
		p.buckets[class].tokens -= float64(n)
	}
	g.allowed += uint64(n)
	return time.Time{}, nil
}

func (b *TrafficBudget) Allow(c TrafficClass, n int) bool { return b.AllowPeer(nil, c, n) }
func (b *TrafficBudget) AllowPeer(p *TrafficPeer, c TrafficClass, n int) bool {
	_, ok := b.Reserve(p, c, n, 0)
	return ok
}

// Wait applies bounded pacing to established ACKs. On exhaustion, callers may
// discard an ACK without closing an unrelated session. The backend can retry.
func (b *TrafficBudget) Wait(ctx context.Context, p *TrafficPeer, c TrafficClass, n int) bool {
	if ctx.Err() != nil {
		return false
	}
	at, ok := b.Reserve(p, c, n, maxTrafficWait)
	if !ok {
		return false
	}
	if delay := time.Until(at); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
		}
	}
	return ctx.Err() == nil
}
func (b *TrafficBudget) RejectLocal(c TrafficClass) {
	if b == nil || c >= TrafficClassCount {
		return
	}
	v := &b.buckets[c]
	v.mu.Lock()
	v.localRejected++
	v.mu.Unlock()
}
func (b *TrafficBudget) Snapshot() TrafficStats {
	var s TrafficStats
	for i := range b.buckets {
		v := &b.buckets[i]
		v.mu.Lock()
		s.Allowed[i], s.Rejected[i], s.LocalRejected[i], s.SourceRejected[i], s.Paced[i] = v.allowed, v.rejected, v.localRejected, v.sourceRejected, v.paced
		v.mu.Unlock()
	}
	return s
}
