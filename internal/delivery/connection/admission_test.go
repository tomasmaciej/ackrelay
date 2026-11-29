package connection

import (
	"context"
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

func TestGateWait_HonorsCanceledContextWhileOpen(t *testing.T) {
	c := DefaultConfig()
	g, e := NewGate(c)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(g.Wait(ctx), context.Canceled) {
		t.Fatal("wait must honor cancellation")
	}
}

func TestNewSession_RejectsInvalidConfigurationAndClosedRegistry(t *testing.T) {
	c := DefaultConfig()
	r, e := registry.New(registry.DefaultConfig(), nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer r.CloseAll()
	claims := domain.TicketClaims{UserID: "u", Transport: domain.TransportTCP}
	if _, e = NewSession(claims, session.Config{}, r); !errors.Is(e, domain.ErrInvalidLimits) {
		t.Fatal(e)
	}
	r.CloseAll()
	if _, e = NewSession(claims, c.Session, r); !errors.Is(e, domain.ErrShuttingDown) {
		t.Fatal(e)
	}
}
