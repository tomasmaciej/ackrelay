package connection

import (
	"context"
	"sync"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

// Gate admits connections up to the configured limits and coordinates
// shutdown: Close stops admissions and cancels every admitted connection's
// context, Wait blocks until all of them have been released.
type Gate struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu                                 sync.Mutex
	draining                           bool
	closed                             bool
	active                             int // admitted and not yet released
	handshakes                         int // admitted and handshake not yet done
	rejectedCapacity, rejectedShutdown uint64
	handshakeResults                   [HandshakeResultCount]uint64
}

// NewGate validates cfg and returns a ready Gate.
func NewGate(cfg Config) (*Gate, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Gate{cfg: cfg, ctx: ctx, cancel: cancel, done: make(chan struct{})}, nil
}

// Admission is one admitted connection. Both methods are idempotent and safe
// for concurrent use; Release must always be called (typically deferred).
// An Admission must not be copied.
type Admission struct {
	g             *Gate
	handshakeOnce sync.Once
	releaseOnce   sync.Once
}

// Admit reserves a connection slot. It fails with domain.ErrShuttingDown after
// StopAdmission or Close, and with domain.ErrCapacity when a limit is reached.
func (g *Gate) Admit() (*Admission, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.draining || g.closed {
		g.rejectedShutdown++
		return nil, domain.ErrShuttingDown
	}
	if g.active >= g.cfg.MaxConnections || g.handshakes >= g.cfg.MaxHandshakes {
		g.rejectedCapacity++
		return nil, domain.ErrCapacity
	}
	g.active++
	g.handshakes++
	return &Admission{g: g}, nil
}

// Context is cancelled when the Gate is closed.
func (a *Admission) Context() context.Context { return a.g.ctx }

// HandshakeDone frees the handshake slot, keeping the connection slot.
func (a *Admission) HandshakeDone() { a.finishHandshake(HandshakeReady) }

// HandshakeFailed records the stage once and releases the pending slot.
func (a *Admission) HandshakeFailed(reason HandshakeResult) {
	if reason == HandshakeReady || reason >= HandshakeResultCount {
		reason = HandshakeAborted
	}
	a.finishHandshake(reason)
}
func (a *Admission) finishHandshake(reason HandshakeResult) {
	a.handshakeOnce.Do(func() { a.g.mu.Lock(); a.g.handshakes--; a.g.handshakeResults[reason]++; a.g.mu.Unlock() })
}

// Release frees everything held by the admission.
func (a *Admission) Release() {
	a.releaseOnce.Do(func() {
		a.HandshakeFailed(HandshakeAborted)
		g := a.g
		g.mu.Lock()
		defer g.mu.Unlock()
		g.active--
		if g.closed && g.active == 0 {
			close(g.done)
		}
	})
}

// StopAdmission rejects new connections without cancelling existing admissions.
func (g *Gate) StopAdmission() {
	g.mu.Lock()
	g.draining = true
	g.mu.Unlock()
}

// Close stops admissions and cancels all admitted connections. Idempotent.
func (g *Gate) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	g.closed = true
	g.cancel()
	if g.active == 0 {
		close(g.done)
	}
}

// Wait blocks until the Gate is closed and every admission is released, or ctx
// ends.
func (g *Gate) Wait(ctx context.Context) error {
	select {
	case <-g.done:
		return nil
	default:
	}
	select {
	case <-g.done:
		return nil
	case <-ctx.Done():
		select {
		case <-g.done:
			return nil
		default:
			return ctx.Err()
		}
	}
}

// Stats returns the current number of admitted connections and of those still
// in handshake. Intended for metrics and tests.
func (g *Gate) Stats() (active, handshakes int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active, g.handshakes
}

type GateStats struct {
	Active, Handshakes                 int
	RejectedCapacity, RejectedShutdown uint64
	HandshakeResults                   [HandshakeResultCount]uint64
}

func (g *Gate) Snapshot() GateStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return GateStats{Active: g.active, Handshakes: g.handshakes, RejectedCapacity: g.rejectedCapacity, RejectedShutdown: g.rejectedShutdown, HandshakeResults: g.handshakeResults}
}

type HandshakeResult uint8

const (
	HandshakeReady HandshakeResult = iota
	HandshakeAborted
	HandshakeTLS
	HandshakeProtocol
	HandshakeAuth
	HandshakeUpgrade
	HandshakeRegistry
	HandshakeWriteReady
	HandshakeResultCount
)

func (r HandshakeResult) String() string {
	switch r {
	case HandshakeReady:
		return "ready"
	case HandshakeTLS:
		return "tls"
	case HandshakeProtocol:
		return "protocol"
	case HandshakeAuth:
		return "auth"
	case HandshakeUpgrade:
		return "upgrade"
	case HandshakeRegistry:
		return "registry"
	case HandshakeWriteReady:
		return "write_ready"
	default:
		return "aborted"
	}
}

// WSAuthStats counts authenticated WebSocket handshakes by credential method.
type WSAuthStats struct {
	Query, Hello uint64
}
