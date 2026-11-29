package session

import (
	"context"
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestIdleRingsCannotConsumeDeliveryBudget(t *testing.T) {
	b, err := NewBudgetWithRingLimit(1<<20, 512<<10)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{QueueSize: 1024, MaxQueuedBytes: 128 << 10, Budget: b}
	var sessions []*Session
	for i := 0; i < 4; i++ {
		s := makeSession(t, cfg)
		sessions = append(sessions, s)
		defer s.Close(domain.CloseNormal)
	}
	if _, err := New(sessions[0].Info(), cfg); !errors.Is(err, domain.ErrCapacity) {
		t.Fatalf("ring overflow: %v", err)
	}
	d := domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "t", PayloadJSON: make([]byte, 64<<10)}}
	if !sessions[0].Enqueue(d) {
		t.Fatal("idle rings starved delivery")
	}
	if v := b.Stats(); v.RingUsedBytes != v.RingLimitBytes || v.DeliveryUsedBytes <= 0 {
		t.Fatal(v)
	}
	if err := sessions[0].Consume(context.Background(), func(domain.Delivery) error {
		if b.Stats().DeliveryUsedBytes == 0 {
			t.Error("in-flight charge released early")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		s.Close(domain.CloseNormal)
	}
	if v := b.Stats(); v.UsedBytes != 0 || v.InFlight != 0 || v.QueuedMessages != 0 {
		t.Fatal(v)
	}
}
func TestAcceptACKLinearizesWithClose(t *testing.T) {
	s := makeSession(t, DefaultConfig())
	entered, release, accepted, closed := make(chan struct{}), make(chan struct{}), make(chan bool, 1), make(chan struct{})
	go func() {
		accepted <- s.AcceptACK(domain.Acknowledgement{SessionID: "untrusted"}, func(a domain.Acknowledgement) bool {
			if a.SessionID != s.Info().ID {
				t.Error("untrusted session ID")
			}
			close(entered)
			<-release
			return true
		})
	}()
	<-entered
	go func() { s.Close(domain.CloseAdministrative); close(closed) }()
	close(release)
	if !<-accepted {
		t.Fatal("ack started before close must be accepted")
	}
	<-closed
	if s.AcceptACK(domain.Acknowledgement{}, func(domain.Acknowledgement) bool { t.Error("callback after close"); return true }) {
		t.Fatal("accepted after close")
	}
}
