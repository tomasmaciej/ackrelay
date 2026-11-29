package session

import (
	"context"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestQueue_PreservesFIFOAcrossWraparound(t *testing.T) {
	s := makeSession(t, Config{QueueSize: 3, MaxQueuedBytes: 100})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	put := func(id string) {
		t.Helper()
		if !s.Enqueue(domain.Delivery{ID: id}) {
			t.Fatalf("enqueue %s", id)
		}
	}
	take := func(id string) {
		t.Helper()
		d, err := s.Next(ctx)
		if err != nil || d.ID != id {
			t.Fatalf("got %q, %v; want %q", d.ID, err, id)
		}
	}
	put("a")
	put("b")
	put("c")
	take("a")
	take("b")
	put("d")
	put("e")
	take("c")
	take("d")
	take("e")
	if n, b := s.Pending(); n != 0 || b != 0 {
		t.Fatalf("pending: %d, %d", n, b)
	}
}

func TestQueue_AcceptsExactByteLimit(t *testing.T) {
	s := makeSession(t, Config{QueueSize: 3, MaxQueuedBytes: 4})
	if !s.Enqueue(domain.Delivery{ID: "a", Event: domain.Event{PayloadJSON: []byte("123")}}) {
		t.Fatal("exact limit rejected")
	}
	if n, b := s.Pending(); n != 1 || b != 4 {
		t.Fatalf("pending: %d, %d", n, b)
	}
	if s.Enqueue(domain.Delivery{ID: "b"}) {
		t.Fatal("accepted beyond byte limit")
	}
	if s.Reason() != domain.CloseSlowConsumer {
		t.Fatal(s.Reason())
	}
	if n, b := s.Pending(); n != 0 || b != 0 {
		t.Fatalf("queue not discarded: %d, %d", n, b)
	}
}

func TestNext_WakesOnEnqueue(t *testing.T) {
	s := makeSession(t, DefaultConfig())
	defer s.Close(domain.CloseNormal)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	type result struct {
		d   domain.Delivery
		err error
	}
	results := make(chan result, 1)
	go func() { d, err := s.Next(ctx); results <- result{d, err} }()
	if !s.Enqueue(domain.Delivery{ID: "a"}) {
		t.Fatal("enqueue failed")
	}
	select {
	case got := <-results:
		if got.err != nil || got.d.ID != "a" {
			t.Fatalf("got %+v", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
