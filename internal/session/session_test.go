package session

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func makeSession(t *testing.T, c Config) *Session {
	t.Helper()
	s, e := New(domain.SessionInfo{ID: "s", UserID: "u", Transport: domain.TransportTCP}, c)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func TestQueue(t *testing.T) {
	s := makeSession(t, Config{QueueSize: 2, MaxQueuedBytes: 100})
	d := domain.Delivery{ID: "a", Event: domain.Event{PayloadJSON: []byte("abc")}}
	if !s.Enqueue(d) {
		t.Fatal("enqueue")
	}
	d.Event.PayloadJSON[0] = 'x'
	d.ID = "b"
	if !s.Enqueue(d) {
		t.Fatal("enqueue")
	}
	a, e := s.Next(context.Background())
	if e != nil || a.ID != "a" || string(a.Event.PayloadJSON) != "abc" {
		t.Fatal(a, e)
	}
	a, e = s.Next(context.Background())
	if e != nil || a.ID != "b" {
		t.Fatal(a, e)
	}
	if n, b := s.Pending(); n != 0 || b != 0 {
		t.Fatal(n, b)
	}
}

func TestBackpressure(t *testing.T) {
	for _, c := range []Config{{QueueSize: 1, MaxQueuedBytes: 100}, {QueueSize: 10, MaxQueuedBytes: 1}} {
		s := makeSession(t, c)
		d := domain.Delivery{ID: "a"}
		if !s.Enqueue(d) || s.Enqueue(d) {
			t.Fatal("limit")
		}
		if s.Reason() != domain.CloseSlowConsumer {
			t.Fatal(s.Reason())
		}
		s.Close(domain.CloseNormal)
		if s.Reason() != domain.CloseSlowConsumer {
			t.Fatal("reason overwritten")
		}
		if _, e := s.Next(context.Background()); !errors.Is(e, domain.ErrConnectionClosed) {
			t.Fatal(e)
		}
	}
}

func TestCancellationAndConcurrentClose(t *testing.T) {
	s := makeSession(t, DefaultConfig())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := s.Next(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	var w sync.WaitGroup
	for i := 0; i < 100; i++ {
		w.Add(1)
		go func() { defer w.Done(); s.Enqueue(domain.Delivery{ID: "x"}); s.Close(domain.CloseNormal) }()
	}
	w.Wait()
	<-s.Done()
	if s.Enqueue(domain.Delivery{}) {
		t.Fatal("closed")
	}
}
