package session

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestBudgetIncludesInFlightAndReleasesExactlyOnce(t *testing.T) {
	d := domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "t", PayloadJSON: []byte(`{"value":1}`)}}
	charge := deliveryCharge(deliverySize(d), domain.TransportTCP)
	budget, err := NewBudget(2 * charge)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{QueueSize: 1, MaxQueuedBytes: 1024, Budget: budget}
	a, b := makeSession(t, cfg), makeSession(t, cfg)
	defer a.Close(domain.CloseNormal)
	defer b.Close(domain.CloseNormal)
	if !a.Enqueue(d) || b.Enqueue(d) || b.Reason() != "" {
		t.Fatal("global budget must reject without closing healthy session")
	}
	if s := budget.Stats(); s.QueuedMessages != 1 || s.QueuedBytes != int64(deliverySize(d)) || s.InFlight != 0 {
		t.Fatal(s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	failure := errors.New("write failed")
	go func() {
		done <- a.Consume(ctx, func(got domain.Delivery) error {
			close(entered)
			<-release
			if string(got.PayloadBytes()) != string(d.Event.PayloadJSON) {
				t.Error("corrupt payload")
			}
			return failure
		})
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if got := budget.Stats().UsedBytes; got != 2*queueSlotCharge+charge {
		t.Errorf("in-flight charge lost: %d", got)
	}
	if s := budget.Stats(); s.QueuedMessages != 0 || s.QueuedBytes != 0 || s.InFlight != 1 {
		t.Fatal(s)
	}
	a.Close(domain.CloseShutdown)
	a.Close(domain.CloseNormal)
	if b.Enqueue(d) {
		t.Error("in-flight reservation was released by Close")
	}
	close(release)
	if err := <-done; !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if !b.Enqueue(d) {
		t.Fatal("capacity not recovered")
	}
	b.Close(domain.CloseNormal)
	if s := budget.Stats(); s.UsedBytes != 0 || s.Rejected != 2 || s.QueuedBytes != 0 || s.QueuedMessages != 0 || s.InFlight != 0 {
		t.Fatal(s)
	}
}

func TestBudgetConcurrentSessionsAndClose(t *testing.T) {
	b, _ := NewBudget(32 << 10)
	cfg := Config{QueueSize: 4, MaxQueuedBytes: 2048, Budget: b}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := New(domain.SessionInfo{ID: "s", UserID: "u", Transport: domain.TransportTCP}, cfg)
			if errors.Is(err, domain.ErrCapacity) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close(domain.CloseNormal)
			d := domain.Delivery{ID: "d", Event: domain.Event{PayloadJSON: make([]byte, 128)}}
			for j := 0; j < 20; j++ {
				if s.Enqueue(d) {
					if _, err := s.Next(context.Background()); err != nil {
						t.Error(err)
					}
				}
				v := b.Stats()
				if v.UsedBytes < 0 || v.UsedBytes > v.LimitBytes {
					t.Error(v)
				}
			}
		}()
	}
	wg.Wait()
	if s := b.Stats(); s.UsedBytes != 0 || s.QueuedMessages != 0 || s.QueuedBytes != 0 || s.InFlight != 0 {
		t.Fatal(b.Stats())
	}
}

func TestFrozenPayloadSharedWithoutMutableAlias(t *testing.T) {
	original := []byte(`{"value":1}`)
	d := (domain.Delivery{ID: "d", Event: domain.Event{PayloadJSON: original}}).Freeze()
	a, b := makeSession(t, DefaultConfig()), makeSession(t, DefaultConfig())
	defer a.Close(domain.CloseNormal)
	defer b.Close(domain.CloseNormal)
	original[9] = '2'
	if !a.Enqueue(d) || !b.Enqueue(d) {
		t.Fatal("enqueue")
	}
	x, err := a.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	x.Event.PayloadJSON[9] = '3'
	y, err := b.Next(context.Background())
	if err != nil || string(y.Event.PayloadJSON) != `{"value":1}` {
		t.Fatal(y, err)
	}
}
