package connection

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func listenForTest(t *testing.T, max, rate, burst int) *LimitedListener {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	v := LimitListener(l, max, rate, burst)
	t.Cleanup(v.Abort)
	return v
}
func dialForTest(t *testing.T, l net.Listener) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(time.Second))
	return c
}
func TestLimitedListenerBoundsPreAuthSocketsAndRecovers(t *testing.T) {
	l := listenForTest(t, 1, 0, 0)
	a := dialForTest(t, l)
	_ = a
	first, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer first.Close()
	_ = dialForTest(t, l)
	next := make(chan net.Conn, 1)
	errs := make(chan error, 1)
	go func() {
		c, e := l.Accept()
		if e != nil {
			errs <- e
			return
		}
		next <- c
	}()
	select {
	case c := <-next:
		c.Close()
		t.Fatal("accepted beyond capacity")
	case e := <-errs:
		t.Fatal(e)
	case <-time.After(20 * time.Millisecond):
	}
	if l.Stats().Active != 1 {
		t.Fatal(l.Stats())
	}
	first.Close()
	first.Close()
	select {
	case c := <-next:
		defer c.Close()
		if l.Stats().Active != 1 {
			t.Fatal(l.Stats())
		}
	case e := <-errs:
		t.Fatal(e)
	case <-time.After(time.Second):
		t.Fatal("slot not released")
	}
	l.Abort()
	if l.Stats().Active != 0 {
		t.Fatal(l.Stats())
	}
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
func TestLimitedListenerAbortInterruptsAdmittedRead(t *testing.T) {
	l := listenForTest(t, 1, 0, 0)
	_ = dialForTest(t, l)
	c, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	done := make(chan error, 1)
	go func() { _, e := c.Read(make([]byte, 1)); done <- e }()
	l.Abort()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("read succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("read not interrupted")
	}
}
func TestLimitedListenerByteRateCoversControlTraffic(t *testing.T) {
	l := listenForTest(t, 1, 1, 3)
	p := dialForTest(t, l)
	c, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := p.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 4)); !errors.Is(err, domain.ErrProtocolViolation) {
		t.Fatal(err)
	}
	if s := l.Stats(); s.RateRejected != 1 || s.Active != 0 {
		t.Fatal(s)
	}
}

type transientError struct{}

func (transientError) Error() string   { return "temporary accept" }
func (transientError) Timeout() bool   { return false }
func (transientError) Temporary() bool { return true }

type failingListener struct {
	net.Listener
	remaining int
	permanent error
}

func (l *failingListener) Accept() (net.Conn, error) {
	if l.remaining > 0 {
		l.remaining--
		return nil, transientError{}
	}
	if l.permanent != nil {
		return nil, l.permanent
	}
	return l.Listener.Accept()
}
func TestLimitedListenerRetriesOnlyTemporaryAccept(t *testing.T) {
	raw, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	f := &failingListener{Listener: raw, remaining: 2}
	l := LimitListener(f, 1, 0, 0)
	defer l.Abort()
	_ = dialForTest(t, l)
	c, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	boom := errors.New("permanent")
	f.permanent = boom
	if _, e = l.Accept(); !errors.Is(e, boom) {
		t.Fatal(e)
	}
	if l.Stats().Active != 0 {
		t.Fatal(l.Stats())
	}
}

// Four sources nearly drain the established pool. The independent socket
// must wait for refill, not be disconnected by the old 100 ms global cutoff.
func TestLimitedListenerPacesIndependentSocket(t *testing.T) {
	l, traffic := pacedListener(t)
	peer := dialForTest(t, l)
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if !traffic.AllowPeer(traffic.newPeer(time.Now()), TrafficBytes, 17) {
			t.Fatal("setup")
		}
	}
	if _, err := peer.Write([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "1234" {
		t.Fatalf("read %q: %v", buf, err)
	}
	stats := traffic.Snapshot()
	if stats.Allowed[TrafficBytes] != 72 || stats.Paced[TrafficBytes] == 0 || stats.SourceRejected[TrafficBytes] != 0 || stats.Rejected[TrafficBytes] != 0 || l.Stats().Active != 1 {
		t.Fatal(stats, l.Stats())
	}
}

func pacedListener(t *testing.T) (*LimitedListener, *TrafficBudget) {
	t.Helper()
	traffic, err := NewTrafficBudget(TrafficConfig{BytesRate: 8, BytesBurst: 80, ACKRate: 4, ACKBurst: 4, ControlRate: 4, ControlBurst: 4, SourceSharePercent: 25})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := LimitListenerWithSources(raw, 4, 0, 0, 0, DefaultSourceConfig(), traffic)
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	t.Cleanup(l.Abort)
	return l, traffic
}

func TestLimitedListenerPacingInterruptsOnDeadlineOrClose(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		name := "close"
		if deadline {
			name = "deadline"
		}
		t.Run(name, func(t *testing.T) {
			l, traffic := pacedListener(t)
			peer := dialForTest(t, l)
			c, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if !traffic.Allow(TrafficBytes, 70) {
				t.Fatal("setup")
			}
			if _, err := peer.Write([]byte("1234")); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := c.Read(make([]byte, 4)); done <- err }()
			until := time.Now().Add(time.Second)
			for traffic.Snapshot().Paced[TrafficBytes] == 0 && time.Now().Before(until) {
				time.Sleep(time.Millisecond)
			}
			if traffic.Snapshot().Paced[TrafficBytes] == 0 {
				t.Fatal("read not paced")
			}
			if deadline {
				if err := c.SetReadDeadline(time.Now()); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := c.Close(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				if deadline && !errors.Is(err, os.ErrDeadlineExceeded) || !deadline && !errors.Is(err, net.ErrClosed) {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("paced read not interrupted")
			}
			if traffic.Snapshot().Allowed[TrafficBytes] != 70 || l.Stats().Active != 0 {
				t.Fatal(traffic.Snapshot(), l.Stats())
			}
		})
	}
}

func TestLimitedListenerSharesTrafficQuotaAcrossListeners(t *testing.T) {
	first, traffic := pacedListener(t)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	second, err := LimitListenerWithSources(raw, 4, 0, 0, 0, DefaultSourceConfig(), traffic)
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	defer second.Abort()
	_ = dialForTest(t, first)
	a, err := first.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_ = dialForTest(t, second)
	b, err := second.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	p, q := PeerForSocket(a), PeerForSocket(b)
	if p == nil || p != q {
		t.Fatal("same direct IP has different traffic quotas")
	}
	if !traffic.AllowPeer(p, TrafficACK, 1) || traffic.AllowPeer(q, TrafficACK, 1) {
		t.Fatal("source quota reset on another listener")
	}
}

func TestLimitedListenerIdleReadDoesNotReserveTraffic(t *testing.T) {
	l, traffic := pacedListener(t)
	_ = dialForTest(t, l)
	idle, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	peer := dialForTest(t, l)
	active, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	done := make(chan error, 1)
	go func() { _, err := idle.Read(make([]byte, 17)); done <- err }()
	// Wait until the idle reader owns its read lock, without spending tokens.
	until := time.Now().Add(time.Second)
	for idle.(*limitedConn).readMu.TryLock() {
		idle.(*limitedConn).readMu.Unlock()
		if time.Now().After(until) {
			t.Fatal("idle reader did not start")
		}
		time.Sleep(time.Millisecond)
	}
	if traffic.Snapshot().Allowed[TrafficBytes] != 0 {
		t.Fatal("idle reservation")
	}
	if err := active.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(active, buf); err != nil || string(buf) != "x" {
		t.Fatal(err)
	}
	if err := idle.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("idle read unexpectedly returned bytes")
		}
	case <-time.After(time.Second):
		t.Fatal("idle read leaked")
	}
}
