package registry

import (
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestPreparedReservationRoutableAndRollback(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxConnections = 1
	cfg.MaxPerUser = 1
	r, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop(t, r)
	old := makeS(t, "old", "u", "d")
	if err := r.Register(old); err != nil {
		t.Fatal(err)
	}
	replacement := makeS(t, "new", "u", "d")
	a, err := r.Reserve(replacement)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Cancel()
	if err := a.Prepare(); err != nil {
		t.Fatal(err)
	}
	target := domain.Target{UserID: "u", SessionID: "new"}
	got, err := r.Resolve(target)
	if err != nil || len(got) != 1 || got[0] != replacement {
		t.Fatalf("before Ready: %v %v", got, err)
	}
	if !got[0].Enqueue(domain.Delivery{ID: "d", Event: domain.Event{ID: "e", Type: "t", PayloadJSON: []byte(`{}`)}}) {
		t.Fatal("prepared queue rejected")
	}
	if old.Reason() != "" {
		t.Fatal("old session replaced early")
	}
	a.Cancel()
	if old.Reason() != "" || replacement.Reason() == "" {
		t.Fatal("rollback failed")
	}
	if got, _ := r.Resolve(target); len(got) != 0 {
		t.Fatal("aborted session routable")
	}
	final := makeS(t, "final", "u", "d")
	b, err := r.Reserve(final)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Cancel()
	if err := b.Prepare(); err != nil {
		t.Fatal(err)
	}
	if err := b.Activate(); err != nil {
		t.Fatal(err)
	}
	if old.Reason() != domain.CloseReplaced {
		t.Fatal(old.Reason())
	}
	if got, _ := r.Resolve(domain.Target{UserID: "u"}); len(got) != 1 || got[0] != final {
		t.Fatal(got)
	}
}
func TestDisconnectInvalidatesPendingReservation(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		t.Run(map[bool]string{false: "reserved", true: "prepared"}[prepared], func(t *testing.T) {
			r, _ := New(DefaultConfig(), nil, nil)
			defer stop(t, r)
			s := makeS(t, "pending", "u", "d")
			a, err := r.Reserve(s)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Cancel()
			if prepared {
				if err := a.Prepare(); err != nil {
					t.Fatal(err)
				}
			}
			res, err := r.Disconnect(domain.Target{UserID: "u", SessionID: "pending"})
			if err != nil || res.MatchedConnections != 1 || res.ClosingConnections != 1 {
				t.Fatal(res, err)
			}
			if s.Reason() != domain.CloseAdministrative || !errors.Is(a.Activate(), domain.ErrConnectionClosed) {
				t.Fatal("reservation survived Disconnect")
			}
		})
	}
}
func TestStopAdmissionCancelsPendingKeepsCommitted(t *testing.T) {
	r, _ := New(DefaultConfig(), nil, nil)
	defer stop(t, r)
	old := makeS(t, "old", "u", "d")
	if err := r.Register(old); err != nil {
		t.Fatal(err)
	}
	s := makeS(t, "pending", "u", "d")
	a, err := r.Reserve(s)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Cancel()
	if err := a.Prepare(); err != nil {
		t.Fatal(err)
	}
	r.StopAdmission()
	if old.Reason() != "" || s.Reason() != domain.CloseShutdown || !errors.Is(a.Activate(), domain.ErrShuttingDown) {
		t.Fatal("drain contract")
	}
	n := makeS(t, "new", "u", "d")
	defer n.Close(domain.CloseNormal)
	if _, err := r.Reserve(n); !errors.Is(err, domain.ErrShuttingDown) {
		t.Fatal(err)
	}
	if got, _ := r.Resolve(domain.Target{UserID: "u"}); len(got) != 1 || got[0] != old {
		t.Fatal(got)
	}
}
