package dispatch

import (
	"context"
	"errors"
	"testing"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestNewPublishService_RejectsInvalidDependenciesAndLimits(t *testing.T) {
	_, a, r := setup(t, DefaultConfig())
	if _, e := NewPublishService(nil, a, DefaultConfig(), nil); e == nil {
		t.Fatal("nil registry accepted")
	}
	c := DefaultConfig()
	c.MaxCandidates = 0
	if _, e := NewPublishService(r, a, c, nil); !errors.Is(e, domain.ErrInvalidLimits) {
		t.Fatal(e)
	}
}
func TestAdministrativeOperations_RejectEmptyTargets(t *testing.T) {
	s, _, _ := setup(t, DefaultConfig())
	if _, e := s.Presence(domain.PresenceRequest{}); !errors.Is(e, domain.ErrInvalidRecipients) {
		t.Fatal(e)
	}
	if _, e := s.Disconnect(domain.Target{}); !errors.Is(e, domain.ErrInvalidRecipients) {
		t.Fatal(e)
	}
}
func TestWait_HonorsCanceledContextWhileServiceIsOpen(t *testing.T) {
	s, _, _ := setup(t, DefaultConfig())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(s.Wait(ctx), context.Canceled) {
		t.Fatal("wait ignored cancellation")
	}
}
