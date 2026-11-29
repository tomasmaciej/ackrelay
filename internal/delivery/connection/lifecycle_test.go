package connection

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

type faultInjectingWire struct {
	readErr, writeErr, pingErr error
	reads                      chan domain.Acknowledgement
	writes                     chan domain.Delivery
	closed                     chan struct{}
	closeOnce                  sync.Once
	pingBlocks                 bool
	readStarted                chan struct{}
	readOnce                   sync.Once
	reason                     domain.CloseReason
}

func (w *faultInjectingWire) Read(ctx context.Context) (domain.Acknowledgement, error) {
	if w.readStarted != nil {
		w.readOnce.Do(func() { close(w.readStarted) })
	}
	if w.readErr != nil {
		return domain.Acknowledgement{}, w.readErr
	}
	select {
	case a := <-w.reads:
		return a, nil
	case <-w.closed:
		return domain.Acknowledgement{}, net.ErrClosed
	case <-ctx.Done():
		return domain.Acknowledgement{}, ctx.Err()
	}
}
func (w *faultInjectingWire) Write(ctx context.Context, d domain.Delivery) error {
	if w.writeErr != nil {
		return w.writeErr
	}
	select {
	case w.writes <- d:
		return nil
	case <-w.closed:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (w *faultInjectingWire) Ping(ctx context.Context) error {
	if w.pingBlocks {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.closed:
			return net.ErrClosed
		}
	}
	return w.pingErr
}
func (w *faultInjectingWire) Close(reason domain.CloseReason) {
	w.closeOnce.Do(func() { w.reason = reason; close(w.closed) })
}
func TestRun_ClosesSessionAndWireOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name              string
		read, write, ping error
		reason            domain.CloseReason
	}{
		{"normal", io.EOF, nil, nil, domain.CloseNormal},
		{"truncated", io.ErrUnexpectedEOF, nil, nil, domain.CloseProtocolError},
		{"oversize", domain.ErrFrameTooLarge, nil, nil, domain.CloseProtocolError},
		{"protocol", domain.ErrProtocolViolation, nil, nil, domain.CloseProtocolError},
		{"capacity", domain.ErrCapacity, nil, nil, domain.CloseCapacity},
		{"read", errors.New("read"), nil, nil, domain.CloseTransportError},
		{"write", nil, errors.New("write"), nil, domain.CloseTransportError},
		{"heartbeat", nil, nil, errors.New("ping"), domain.CloseHeartbeatTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			c.HeartbeatInterval = 10 * time.Millisecond
			a, e := ack.NewTracker(ack.DefaultConfig())
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			s, e := session.New(domain.SessionInfo{ID: "s", UserID: "u", Transport: domain.TransportTCP}, c.Session)
			if e != nil {
				t.Fatal(e)
			}
			w := &faultInjectingWire{readErr: tc.read, writeErr: tc.write, pingErr: tc.ping, reads: make(chan domain.Acknowledgement), writes: make(chan domain.Delivery, 1), closed: make(chan struct{})}
			if tc.write != nil && !s.Enqueue(domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "test"}}) {
				t.Fatal("enqueue")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := Run(ctx, s, w, a, c); err != nil {
				t.Fatal(err)
			}
			if s.Reason() != tc.reason {
				t.Fatalf("close reason %s, expected %s", s.Reason(), tc.reason)
			}
			select {
			case <-w.closed:
			default:
				t.Fatal("wire not closed")
			}
		})
	}
}

func TestRun_UsesAuthenticatedSessionIdentityForAcknowledgements(t *testing.T) {
	cfg := DefaultConfig()
	tracker, err := ack.NewTracker(ack.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer tracker.Close()
	sess, err := session.New(domain.SessionInfo{ID: "authenticated", UserID: "user", Transport: domain.TransportTCP}, cfg.Session)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	attempt, err := tracker.Begin(ctx, "delivery", "event", []string{"authenticated", "other"}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.Finish()
	attempt.ConfirmEnqueue("authenticated", true)
	attempt.ConfirmEnqueue("other", true)
	attempt.Seal()
	wire := &faultInjectingWire{reads: make(chan domain.Acknowledgement, 1), writes: make(chan domain.Delivery, 1), closed: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); Run(ctx, sess, wire, tracker, cfg) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("connection did not stop")
		}
	}()
	wire.reads <- domain.Acknowledgement{DeliveryID: attempt.ReceiptID("authenticated"), EventID: "event", SessionID: "other"}
	for {
		results, changed, finished, err := attempt.Snapshot()
		if results["other"].Acknowledged {
			t.Fatal("client-supplied identity was trusted")
		}
		if results["authenticated"].Acknowledged {
			return
		}
		if finished {
			t.Fatalf("attempt finished without authenticated ACK: %v", err)
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

type ackerFunc func(domain.Acknowledgement) bool

func (f ackerFunc) Ack(a domain.Acknowledgement) bool { return f(a) }

func TestRun_Lifecycle(t *testing.T) {
	for _, name := range []string{"parent cancellation", "external close", "write deadline", "heartbeat deadline", "invalid runtime"} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.WriteTimeout = 20 * time.Millisecond
			cfg.HeartbeatInterval = 10 * time.Millisecond
			cfg.HeartbeatTimeout = 20 * time.Millisecond
			sess, err := session.New(domain.SessionInfo{ID: "s", UserID: "u", Transport: domain.TransportTCP}, cfg.Session)
			if err != nil {
				t.Fatal(err)
			}
			wire := &faultInjectingWire{closed: make(chan struct{}), reads: make(chan domain.Acknowledgement), writes: make(chan domain.Delivery)}
			parent, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			want := domain.CloseShutdown
			switch name {
			case "external close":
				want = domain.CloseAdministrative
			case "write deadline":
				want = domain.CloseTransportError
				sess.Enqueue(domain.Delivery{ID: "d"})
			case "heartbeat deadline":
				want = domain.CloseHeartbeatTimeout
				wire.pingBlocks = true
			case "invalid runtime":
				want = ""
				cfg.HeartbeatInterval = 0
			}
			done := make(chan error, 1)
			go func() {
				done <- Run(parent, sess, wire, ackerFunc(func(domain.Acknowledgement) bool { return true }), cfg)
			}()
			switch name {
			case "parent cancellation":
				cancel()
			case "external close":
				sess.Close(want)
			}
			select {
			case err := <-done:
				if name == "invalid runtime" {
					if !errors.Is(err, domain.ErrInvalidLimits) {
						t.Fatal(err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Run did not stop")
			}
			if sess.Reason() != want || wire.reason != want {
				t.Fatalf("session=%s wire=%s want=%s", sess.Reason(), wire.reason, want)
			}
		})
	}
}

func TestRun_ParentCancelWhileReading(t *testing.T) {
	cfg := DefaultConfig()
	sess, err := session.New(domain.SessionInfo{ID: "s", UserID: "u", Transport: domain.TransportTCP}, cfg.Session)
	if err != nil {
		t.Fatal(err)
	}
	wire := &faultInjectingWire{readStarted: make(chan struct{}), closed: make(chan struct{})}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(parent, sess, wire, ackerFunc(func(domain.Acknowledgement) bool { return true }), cfg)
	}()
	select {
	case <-wire.readStarted:
	case <-time.After(time.Second):
		t.Fatal("reader not started")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not stop")
	}
	if sess.Reason() != domain.CloseShutdown || wire.reason != domain.CloseShutdown {
		t.Fatalf("session=%s wire=%s", sess.Reason(), wire.reason)
	}
}

func TestRun_RejectsACKBurstBeforeTracker(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxAcksPerSecond = 1
	cfg.AckBurst = 1
	sess, err := session.New(domain.SessionInfo{ID: "s", UserID: "u", Transport: domain.TransportTCP}, cfg.Session)
	if err != nil {
		t.Fatal(err)
	}
	w := &faultInjectingWire{closed: make(chan struct{}), reads: make(chan domain.Acknowledgement, 2)}
	w.reads <- domain.Acknowledgement{DeliveryID: "d1", EventID: "e"}
	w.reads <- domain.Acknowledgement{DeliveryID: "d2", EventID: "e"}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	n := 0
	if err := Run(ctx, sess, w, ackerFunc(func(domain.Acknowledgement) bool { n++; return true }), cfg); err != nil {
		t.Fatal(err)
	}
	if n != 1 || sess.Reason() != domain.CloseProtocolError {
		t.Fatalf("tracker calls=%d, reason=%s", n, sess.Reason())
	}
}
