// Package dispatch implements gateway delivery policies and administration.
package dispatch

import (
	"errors"
	"sync"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
)

type PublishService struct {
	registry *registry.Registry
	acks     *ack.Tracker
	cfg      PublishConfig
	observer domain.Observer
	mu       sync.Mutex
	active   int
	closing  bool
	drained  chan struct{}
}

func NewPublishService(reg *registry.Registry, tracker *ack.Tracker, cfg PublishConfig, observer domain.Observer) (*PublishService, error) {
	if reg == nil || tracker == nil {
		return nil, errors.New("registry and ack tracker required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &PublishService{registry: reg, acks: tracker, cfg: cfg, observer: observer, drained: make(chan struct{})}, nil
}

// MaxTargets exposes the configured cardinality bound to transport adapters
// so they can reject oversized requests before allocating mapped targets.
func (s *PublishService) MaxTargets() int { return s.cfg.Limits.MaxTargets }

func (s *PublishService) Presence(req domain.PresenceRequest) (domain.PresenceResult, error) {
	if err := req.Target.Validate(s.cfg.Limits); err != nil {
		return domain.PresenceResult{}, err
	}
	return s.registry.Presence(req)
}
func (s *PublishService) Disconnect(target domain.Target) (domain.DisconnectResult, error) {
	if err := target.Validate(s.cfg.Limits); err != nil {
		return domain.DisconnectResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return domain.DisconnectResult{}, domain.ErrShuttingDown
	}
	return s.registry.Disconnect(target)
}
