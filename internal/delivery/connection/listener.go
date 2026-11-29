package connection

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

// LimitedListener holds one slot for every accepted socket until the socket is
// closed, including TLS/HTTP handshakes and hijacked WebSocket connections.
// Closing the listener stops accepts but does not close admitted sockets; Abort
// also interrupts their I/O. There is no userspace queue waiting for admission.
type LimitedListener struct {
	net.Listener
	slots               chan struct{}
	done                chan struct{}
	once                sync.Once
	closeErr            error
	mu                  sync.Mutex
	conns               map[*limitedConn]struct{}
	aborted             bool
	rate, burst         int
	rateRejected        atomic.Uint64
	sources             *sourceTable
	traffic             *TrafficBudget
	sourceRejected      [sourceRejectionCount]uint64
	accepted            uint64
	pending, maxPending int
	pendingRejected     uint64
	pendingClosed       uint64
}

type ListenerStats struct {
	Active, Limit                                                                          int
	RateRejected                                                                           uint64
	Accepted                                                                               uint64
	TrackedSources                                                                         int
	Pending, PendingLimit                                                                  int
	PendingClosed, PendingRejected, SourcePendingRejected                                  uint64
	SourceCapacityRejected, SourceRateRejected, SourceTableRejected, SourceInvalidRejected uint64
}

func LimitListener(l net.Listener, maxConnections, rate, burst int) *LimitedListener {
	return &LimitedListener{Listener: l, slots: make(chan struct{}, maxConnections), done: make(chan struct{}), conns: make(map[*limitedConn]struct{}), rate: rate, burst: burst}
}

// LimitListenerWithSources enables bounded direct-peer admission before TLS.
func LimitListenerWithSources(l net.Listener, maxConnections, maxPending, rate, burst int, sources SourceConfig, traffic *TrafficBudget) (*LimitedListener, error) {
	if err := sources.Validate(); err != nil {
		return nil, err
	}
	if maxConnections < 1 || maxConnections > 100000 || maxPending < 0 || maxPending > maxConnections || rate < 0 || burst < 0 || (rate == 0) != (burst == 0) {
		return nil, domain.ErrInvalidLimits
	}
	v := LimitListener(l, maxConnections, rate, burst)
	v.sources = newSourceTable(sources)
	v.traffic = traffic
	if v.sources != nil {
		v.sources.traffic = traffic
	}
	v.maxPending = maxPending
	return v, nil
}

func (l *LimitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.accept()
		if err != nil {
			return nil, err
		}
		if c != nil {
			return c, nil
		}
	}
}

// A nil connection and nil error means a rejected peer; keep accepting.
func (l *LimitedListener) accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case l.slots <- struct{}{}:
	}
	// Only retry explicitly temporary Accept errors, with bounded backoff.
	var c net.Conn
	var err error
	for i := 0; ; i++ {
		c, err = l.Listener.Accept()
		if err == nil {
			break
		}
		var temporary net.Error
		if i >= 4 || !errors.As(err, &temporary) || !temporary.Temporary() {
			<-l.slots
			return nil, err
		}
		timer := time.NewTimer((5 * time.Millisecond) << i)
		select {
		case <-l.done:
			timer.Stop()
			<-l.slots
			return nil, net.ErrClosed
		case <-timer.C:
		}
	}
	wrapped := &limitedConn{Conn: c, owner: l, limiter: newAckLimiter(l.rate, l.burst, time.Now()), closedCh: make(chan struct{}), deadlineChanged: make(chan struct{})}
	l.mu.Lock()
	select {
	case <-l.done:
		l.mu.Unlock()
		c.Close()
		<-l.slots
		return nil, net.ErrClosed
	default:
	}
	if l.aborted {
		l.mu.Unlock()
		c.Close()
		<-l.slots
		return nil, net.ErrClosed
	}
	pending := l.maxPending > 0
	source, reason := l.sources.acquire(c.RemoteAddr(), time.Now(), pending)
	if reason != sourceAllowed {
		l.sourceRejected[reason]++
		l.mu.Unlock()
		_ = c.Close()
		<-l.slots
		return nil, nil
	}
	if pending && l.pending >= l.maxPending {
		l.pendingRejected++
		l.sources.release(source, true, time.Now())
		l.mu.Unlock()
		_ = c.Close()
		<-l.slots
		return nil, nil
	}
	wrapped.source = source
	wrapped.pending = pending
	wrapped.established.Store(!pending)
	if pending {
		l.pending++
	}
	l.accepted++
	l.conns[wrapped] = struct{}{}
	l.mu.Unlock()
	return wrapped, nil
}

func (l *LimitedListener) Close() error {
	l.once.Do(func() { close(l.done); l.closeErr = l.Listener.Close() })
	return l.closeErr
}

func (l *LimitedListener) Abort() {
	_ = l.Close()
	l.mu.Lock()
	l.aborted = true
	all := make([]*limitedConn, 0, len(l.conns))
	for c := range l.conns {
		all = append(all, c)
	}
	l.mu.Unlock()
	for _, c := range all {
		_ = c.Close()
	}
}

func (l *LimitedListener) Stats() ListenerStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	if l.sources != nil {
		l.sources.prune(time.Now())
		n = len(l.sources.entries)
	}
	return ListenerStats{Active: len(l.conns), Limit: cap(l.slots), RateRejected: l.rateRejected.Load(), Accepted: l.accepted, TrackedSources: n, Pending: l.pending, PendingLimit: l.maxPending, PendingClosed: l.pendingClosed, PendingRejected: l.pendingRejected, SourcePendingRejected: l.sourceRejected[sourcePending], SourceCapacityRejected: l.sourceRejected[sourceCapacity], SourceRateRejected: l.sourceRejected[sourceRate], SourceTableRejected: l.sourceRejected[sourceTableFull], SourceInvalidRejected: l.sourceRejected[sourceInvalid]}
}

type limitedConn struct {
	net.Conn
	owner           *LimitedListener
	once            sync.Once
	closeErr        error
	mu              sync.Mutex
	readMu          sync.Mutex
	readFailed      bool
	limiter         ackLimiter
	source          *sourceEntry
	pending         bool
	established     atomic.Bool
	closedCh        chan struct{}
	readDeadline    time.Time
	deadlineChanged chan struct{}
}

func (c *limitedConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	n, err, terminate := c.read(p)
	if terminate {
		c.readFailed = true
	}
	c.readMu.Unlock()
	if terminate {
		_ = c.Close()
	}
	return n, err
}

func (c *limitedConn) read(p []byte) (int, error, bool) {
	if c.readFailed {
		return 0, net.ErrClosed, false
	}
	class := TrafficPreAuthBytes
	if c.established.Load() {
		class = TrafficBytes
	}
	traffic, peer := c.owner.traffic, c.peer()
	n, err := c.Conn.Read(p[:traffic.readSize(peer, class, len(p))])
	if n == 0 {
		return n, err, false
	}
	c.mu.Lock()
	allowed := c.limiter.allowN(time.Now(), n)
	c.mu.Unlock()
	if !allowed {
		traffic.RejectLocal(class)
		c.owner.rateRejected.Add(1)
		return 0, domain.ErrProtocolViolation, true
	}
	for paced := false; ; paced = true {
		select {
		case <-c.closedCh:
			return 0, net.ErrClosed, false
		default:
		}
		at, limitErr := traffic.chargeRead(peer, class, n, paced)
		if limitErr != nil {
			c.owner.rateRejected.Add(1)
			return 0, limitErr, true
		}
		if at.IsZero() {
			return n, err, false
		}
		if e := c.waitReadReservation(at); e != nil {
			// Bytes are already in the caller's buffer. An actual deadline or
			// close is terminal; returning a partial unaccounted stream is unsafe.
			return 0, e, true
		}
	}
}

func (c *limitedConn) peer() *TrafficPeer {
	if c.source == nil {
		return nil
	}
	return c.source.peer
}

// Respect the caller deadline while a bounded read waits for traffic capacity.
// Close or a deadline change interrupts the wait.
func (c *limitedConn) waitReadReservation(at time.Time) error {
	for {
		c.mu.Lock()
		deadline, changed := c.readDeadline, c.deadlineChanged
		c.mu.Unlock()
		select {
		case <-c.closedCh:
			return net.ErrClosed
		default:
		}
		now := time.Now()
		if !deadline.IsZero() && !deadline.After(now) {
			return os.ErrDeadlineExceeded
		}
		if !at.After(now) {
			return nil
		}
		wake := at
		if !deadline.IsZero() && deadline.Before(wake) {
			wake = deadline
		}
		timer := time.NewTimer(time.Until(wake))
		select {
		case <-c.closedCh:
			timer.Stop()
			return net.ErrClosed
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
	}
}
func (c *limitedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	c.updateReadDeadline(t)
	return nil
}
func (c *limitedConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Conn.SetDeadline(t); err != nil {
		return err
	}
	c.updateReadDeadline(t)
	return nil
}
func (c *limitedConn) updateReadDeadline(t time.Time) {
	c.readDeadline = t
	close(c.deadlineChanged)
	c.deadlineChanged = make(chan struct{})
}

func (c *limitedConn) Close() error {
	c.once.Do(func() {
		close(c.closedCh)
		c.closeErr = c.Conn.Close()
		// Do not release the source entry while a read can still charge it.
		c.readMu.Lock()
		defer c.readMu.Unlock()
		l := c.owner
		l.mu.Lock()
		delete(l.conns, c)
		l.sources.release(c.source, c.pending, time.Now())
		if c.pending {
			l.pendingClosed++
			l.pending--
			c.pending = false
		}
		l.mu.Unlock()
		<-l.slots
	})
	return c.closeErr
}

// MarkEstablished returns the pre-authentication slot only after successful Ready.
// TLS wrappers are unwrapped without trusting application headers.
func MarkEstablished(c net.Conn) {
	if v, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = v.NetConn()
	}
	if v, ok := c.(*limitedConn); ok {
		l := v.owner
		l.mu.Lock()
		defer l.mu.Unlock()
		if !v.pending {
			return
		}
		v.pending = false
		v.established.Store(true)
		l.pending--
		if v.source != nil {
			v.source.pending--
		}
	}
}

type socketKey struct{}

// WithSocket is used by http.Server.ConnContext before the TLS handshake.
func WithSocket(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, socketKey{}, c)
}
func MarkHTTPSocketEstablished(ctx context.Context) {
	if c, ok := ctx.Value(socketKey{}).(net.Conn); ok {
		MarkEstablished(c)
	}
}

// PeerForSocket returns the bounded direct-source scope, if enabled.
func PeerForSocket(c net.Conn) *TrafficPeer {
	if v, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = v.NetConn()
	}
	if v, ok := c.(*limitedConn); ok {
		return v.peer()
	}
	return nil
}
func PeerForHTTP(ctx context.Context) *TrafficPeer {
	if c, ok := ctx.Value(socketKey{}).(net.Conn); ok {
		return PeerForSocket(c)
	}
	return nil
}
