package connection

import (
	"sync"
	"time"
)

// FrameLimiter limits frames on a connection. It is safe across callbacks.
type FrameLimiter struct {
	mu     sync.Mutex
	bucket ackLimiter
}

func NewFrameLimiter(rate, burst int) *FrameLimiter {
	return &FrameLimiter{bucket: newAckLimiter(rate, burst, time.Now())}
}
func (l *FrameLimiter) Allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bucket.allow(time.Now())
}

// ackLimiter is a token bucket; callers serialize access. It never waits for tokens.
type ackLimiter struct {
	rate, burst, tokens float64
	last                time.Time
}

func newAckLimiter(rate, burst int, now time.Time) ackLimiter {
	return ackLimiter{rate: float64(rate), burst: float64(burst), tokens: float64(burst), last: now}
}
func (l *ackLimiter) allow(now time.Time) bool { return l.allowN(now, 1) }
func (l *ackLimiter) allowN(now time.Time, n int) bool {
	if l.rate == 0 {
		return true
	}
	l.refill(now)
	if l.tokens < float64(n) {
		return false
	}
	l.tokens -= float64(n)
	return true
}

func (l *ackLimiter) refill(now time.Time) {
	if now.After(l.last) {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
		l.last = now
	}
}
