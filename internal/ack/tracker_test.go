package ack

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func tracker(t *testing.T) *Tracker {
	t.Helper()
	v, e := NewTracker(DefaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(v.Close)
	return v
}
func begin(t *testing.T, tr *Tracker, ctx context.Context, id string, sessions ...string) *Attempt {
	t.Helper()
	a, e := tr.Begin(ctx, id, "event", sessions, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.Finish)
	return a
}
func ackFor(a *Attempt, s string) domain.Acknowledgement {
	return domain.Acknowledgement{DeliveryID: a.ReceiptID(s), EventID: "event", SessionID: s}
}
func TestAuthorizationAndEarlyAck(t *testing.T) {
	tr := tracker(t)
	a := begin(t, tr, context.Background(), "d", "a", "b")
	b := begin(t, tr, context.Background(), "other", "a")
	if tr.Ack(ackFor(a, "unknown")) || tr.Ack(domain.Acknowledgement{DeliveryID: a.ReceiptID("a"), EventID: "wrong", SessionID: "a"}) {
		t.Fatal("unauthorized")
	}
	if tr.Ack(ackFor(a, "a")) || tr.Ack(ackFor(a, "b")) {
		t.Fatal("ACK before enqueue")
	}
	if !a.StartEnqueue("a") || !tr.Ack(ackFor(a, "a")) || tr.Ack(ackFor(a, "b")) {
		t.Fatal("invalid provisional ACK")
	}
	if tr.Ack(domain.Acknowledgement{DeliveryID: a.ReceiptID("a"), EventID: "event", SessionID: "b"}) {
		t.Fatal("cross-session receipt")
	}
	r, _, _, _ := a.Snapshot()
	if r["a"].Acknowledged {
		t.Fatal("provisional ACK counted")
	}
	a.ConfirmEnqueue("a", true)
	a.ConfirmEnqueue("b", false)
	a.Seal()
	r, _, _, _ = a.Snapshot()
	if !r["a"].Acknowledged || r["b"].Acknowledged || tr.Ack(ackFor(a, "b")) {
		t.Fatal(r)
	}
	r, _, _, _ = b.Snapshot()
	if r["a"].Acknowledged {
		t.Fatal("cross attempt")
	}
	a.Finish()
	if tr.Ack(ackFor(a, "a")) {
		t.Fatal("late ack")
	}
}
func TestDisconnectAndNotification(t *testing.T) {
	tr := tracker(t)
	a := begin(t, tr, context.Background(), "d", "a", "b")
	a.ConfirmEnqueue("a", true)
	a.ConfirmEnqueue("b", true)
	a.Seal()
	tr.Ack(ackFor(a, "a"))
	_, ch, _, _ := a.Snapshot()
	tr.Disconnect("a")
	tr.Disconnect("b")
	select {
	case <-ch:
	default:
		t.Fatal("missing notification")
	}
	r, _, _, _ := a.Snapshot()
	if !r["a"].Acknowledged || !r["b"].Disconnected || tr.Ack(ackFor(a, "b")) {
		t.Fatal(r)
	}
}
func TestTimeoutCancellationShutdown(t *testing.T) {
	tr := tracker(t)
	a, e := tr.Begin(context.Background(), "timeout", "event", []string{"a"}, 10*time.Millisecond)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case <-a.Done():
	case <-time.After(time.Second):
		t.Fatal("timeout leaked")
	}
	_, _, done, e := a.Snapshot()
	if !done || e != nil || tr.Ack(ackFor(a, "a")) {
		t.Fatal(done, e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := begin(t, tr, ctx, "cancel", "a")
	cancel()
	<-b.Done()
	_, _, _, e = b.Snapshot()
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	c := begin(t, tr, context.Background(), "close", "a")
	tr.Close()
	<-c.Done()
	_, _, _, e = c.Snapshot()
	if !errors.Is(e, domain.ErrShuttingDown) || tr.Stats().PendingSessions != 0 {
		t.Fatal(e, tr.Stats())
	}
	if _, e = tr.Begin(context.Background(), "new", "event", []string{"a"}, time.Second); !errors.Is(e, domain.ErrShuttingDown) {
		t.Fatal(e)
	}
}
func TestLimits(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxAttempts = 2
	cfg.MaxPendingSessions = 2
	cfg.MaxSessionsPerAttempt = 2
	tr, e := NewTracker(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer tr.Close()
	a := begin(t, tr, context.Background(), "d", "a", "b")
	if _, e = tr.Begin(context.Background(), "d", "event", []string{"a"}, time.Second); !errors.Is(e, ErrDuplicateAttempt) {
		t.Fatal(e)
	}
	if _, e = tr.Begin(context.Background(), "x", "event", []string{"a"}, time.Second); !errors.Is(e, domain.ErrCapacity) {
		t.Fatal(e)
	}
	a.Finish()
	if _, e = tr.Begin(context.Background(), "x", "event", []string{"a", "a"}, time.Second); !errors.Is(e, ErrInvalidAttempt) {
		t.Fatal(e)
	}
	if tr.Stats().PendingSessions != 0 {
		t.Fatal(tr.Stats())
	}
	begin(t, tr, context.Background(), "x", "a")
}
func TestConcurrent(t *testing.T) {
	tr := tracker(t)
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		a := begin(t, tr, context.Background(), id, "a", "b")
		wg.Add(3)
		go func() { defer wg.Done(); a.ConfirmEnqueue("a", true); a.ConfirmEnqueue("b", false); a.Seal() }()
		go func() { defer wg.Done(); tr.Ack(ackFor(a, "a")); tr.Ack(ackFor(a, "b")) }()
		go func() { defer wg.Done(); a.Snapshot(); tr.Disconnect("b") }()
	}
	wg.Wait()
	tr.Close()
	if tr.Stats().ActiveAttempts != 0 || tr.Stats().PendingSessions != 0 {
		t.Fatal(tr.Stats())
	}
}
func TestValidationAndSeal(t *testing.T) {
	if _, e := NewTracker(Config{}); !errors.Is(e, domain.ErrInvalidLimits) {
		t.Fatal(e)
	}
	tr := tracker(t)
	if _, e := tr.Begin(context.Background(), "", "event", []string{"a"}, time.Second); !errors.Is(e, ErrInvalidAttempt) {
		t.Fatal(e)
	}
	if _, e := tr.Begin(context.Background(), "x", "event", []string{"a"}, 0); !errors.Is(e, domain.ErrInvalidAckTimeout) {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := tr.Begin(ctx, "x", "event", []string{"a"}, time.Second); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	a := begin(t, tr, context.Background(), "d", "a", "b")
	tr.Ack(ackFor(a, "b"))
	if !a.ConfirmEnqueue("a", true) || a.ConfirmEnqueue("a", false) || a.ConfirmEnqueue("unknown", true) {
		t.Fatal("confirm")
	}
	a.Seal()
	a.Seal()
	if a.ConfirmEnqueue("b", true) || tr.Ack(ackFor(a, "b")) {
		t.Fatal("sealed")
	}
	a.Finish()
	a.Finish()
	if tr.Stats().PendingSessions != 0 {
		t.Fatal(tr.Stats())
	}
}

func TestTracker_IndependentCapacityLimits(t *testing.T) {
	for _, tc := range []struct {
		name          string
		configure     func(*Config)
		first, second []string
	}{
		{"attempt count", func(c *Config) { c.MaxAttempts = 1 }, []string{"a"}, []string{"b"}},
		{"sessions per attempt", func(c *Config) { c.MaxSessionsPerAttempt = 1 }, nil, []string{"a", "b"}},
		{"pending pairs", func(c *Config) { c.MaxPendingSessions = 2 }, []string{"a", "b"}, []string{"a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.configure(&cfg)
			tr, err := NewTracker(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer tr.Close()
			if tc.first != nil {
				begin(t, tr, context.Background(), "first", tc.first...)
			}
			before := tr.Stats()
			if _, err := tr.Begin(context.Background(), "second", "event", tc.second, time.Second); !errors.Is(err, domain.ErrCapacity) {
				t.Fatalf("want capacity, got %v", err)
			}
			if tr.Stats() != before {
				t.Fatal("rejected attempt changed reservations")
			}
		})
	}
}

func TestACKReasonCounters(t *testing.T) {
	tr := tracker(t)
	a := begin(t, tr, context.Background(), "d", "a", "b")
	tr.Ack(domain.Acknowledgement{DeliveryID: "missing"})
	wrong := ackFor(a, "a")
	wrong.EventID = "wrong"
	tr.Ack(wrong)
	wrong = ackFor(a, "a")
	wrong.SessionID = "b"
	tr.Ack(wrong)
	tr.Ack(ackFor(a, "a"))
	a.StartEnqueue("a")
	tr.Ack(ackFor(a, "a"))
	tr.Ack(ackFor(a, "a"))
	forceDeadline(a)
	tr.Ack(ackFor(a, "a"))
	s := tr.Stats()
	if s.AcceptedACKs != 1 || s.DuplicateACKs != 1 || s.RejectedACKs != 5 {
		t.Fatal(s)
	}
	for _, n := range s.RejectionReasons {
		if n != 1 {
			t.Fatal(s)
		}
	}
}
