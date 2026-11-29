package registry

import (
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestReservationDoesNotReplaceUntilActivated(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxConnections = 1
	cfg.MaxPerUser = 1
	r, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop(t, r)
	old := makeS(t, "old", "u", "device")
	if err := r.Register(old); err != nil {
		t.Fatal(err)
	}
	pending := makeS(t, "pending", "u", "device")
	a, err := r.Reserve(pending)
	if err != nil {
		t.Fatal(err)
	}
	assertOld := func() {
		t.Helper()
		s, e := r.Resolve(domain.Target{UserID: "u"})
		if e != nil || len(s) != 1 || s[0] != old || old.Reason() != "" {
			t.Fatal(s, e, old.Reason())
		}
	}
	assertOld()
	competitor := makeS(t, "competitor", "u", "device")
	defer competitor.Close(domain.CloseNormal)
	if _, err := r.Reserve(competitor); !errors.Is(err, domain.ErrCapacity) {
		t.Fatal(err)
	}
	// A failed Ready is cancelled without replacing the active session.
	a.Cancel()
	pending.Close(domain.CloseTransportError)
	assertOld()
	a, err = r.Reserve(competitor)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Cancel()
	assertOld()
	if err := a.Activate(); err != nil {
		t.Fatal(err)
	}
	s, e := r.Resolve(domain.Target{UserID: "u"})
	if e != nil || len(s) != 1 || s[0] != competitor || old.Reason() != domain.CloseReplaced {
		t.Fatal(s, e, old.Reason())
	}
}
func TestPendingReservationClosedOnShutdown(t *testing.T) {
	r, _ := New(DefaultConfig(), nil, nil)
	s := makeS(t, "pending", "u", "")
	a, e := r.Reserve(s)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Cancel()
	stop(t, r)
	if s.Reason() != domain.CloseShutdown || !errors.Is(a.Activate(), domain.ErrShuttingDown) {
		t.Fatal(s.Reason())
	}
}

func TestReservationStatsDistinguishRoutingPhases(t *testing.T) {
	r, err := New(DefaultConfig(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop(t, r)
	s := makeS(t, "phase", "u", "d")
	a, err := r.Reserve(s)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Cancel()
	check := func(reserved, prepared, committed int) {
		t.Helper()
		v := r.Stats()
		if v.ReservedConnections != reserved || v.PreparedConnections != prepared || v.CommittedConnections != committed || v.ActiveConnections != prepared+committed {
			t.Fatal(v)
		}
	}
	check(1, 0, 0)
	if err := a.Prepare(); err != nil {
		t.Fatal(err)
	}
	check(0, 1, 0)
	if err := a.Activate(); err != nil {
		t.Fatal(err)
	}
	check(0, 0, 1)
	if _, err := r.Disconnect(domain.Target{UserID: "u"}); err != nil {
		t.Fatal(err)
	}
	check(0, 0, 0)
}
