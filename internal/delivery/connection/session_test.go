package connection

import (
	"errors"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

func TestNewSession_AuthenticatedClaims(t *testing.T) {
	r, err := registry.New(registry.DefaultConfig(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.CloseAll()
	claims := domain.TicketClaims{UserID: "u", DeviceID: "d", Transport: domain.TransportTCP, ClientKind: "native"}
	now := time.Unix(123, 0)
	s, err := newSession(claims, session.DefaultConfig(), r, func() (string, error) { return "s", nil }, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	want := domain.SessionInfo{ID: "s", UserID: "u", DeviceID: "d", Transport: domain.TransportTCP, ClientKind: "native", ConnectedAt: now}
	if s.Info() != want {
		t.Fatalf("info: %+v", s.Info())
	}
	if sessions, _ := r.Resolve(domain.Target{UserID: "u"}); len(sessions) != 1 {
		t.Fatal("session not registered")
	}
}
func TestNewSession_GeneratorError(t *testing.T) {
	boom := errors.New("entropy")
	s, err := newSession(domain.TicketClaims{}, session.DefaultConfig(), nil, func() (string, error) { return "", boom }, time.Now)
	if s != nil || !errors.Is(err, boom) {
		t.Fatalf("got %v %v", s, err)
	}
}
func TestNewSession_InvalidConfiguration(t *testing.T) {
	r, err := registry.New(registry.DefaultConfig(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.CloseAll()
	if s, err := NewSession(domain.TicketClaims{UserID: "u", Transport: domain.TransportTCP}, session.Config{}, r); s != nil || !errors.Is(err, domain.ErrInvalidLimits) {
		t.Fatalf("got %v %v", s, err)
	}
}
func TestNewSession_ClosedRegistry(t *testing.T) {
	r, err := registry.New(registry.DefaultConfig(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.CloseAll()
	if s, err := NewSession(domain.TicketClaims{UserID: "u", Transport: domain.TransportTCP}, session.DefaultConfig(), r); s != nil || !errors.Is(err, domain.ErrShuttingDown) {
		t.Fatalf("got %v %v", s, err)
	}
}
