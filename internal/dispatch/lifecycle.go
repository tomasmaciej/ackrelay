package dispatch

import (
	"context"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func (s *PublishService) admit() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return domain.ErrShuttingDown
	}
	if s.active >= s.cfg.MaxConcurrentPublishes {
		return domain.ErrCapacity
	}
	s.active++
	return nil
}

func (s *PublishService) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if s.closing && s.active == 0 && s.activeDisconnects == 0 {
		close(s.drained)
	}
}

func (s *PublishService) admitDisconnect() (TicketRevoker, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return nil, domain.ErrShuttingDown
	}
	s.activeDisconnects++
	return s.revoker, nil
}

func (s *PublishService) releaseDisconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeDisconnects--
	if s.closing && s.active == 0 && s.activeDisconnects == 0 {
		close(s.drained)
	}
}

// Close stops admission without cancelling in-flight publications or disconnects.
func (s *PublishService) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closing {
		s.closing = true
		if s.active == 0 && s.activeDisconnects == 0 {
			close(s.drained)
		}
	}
}

func (s *PublishService) Wait(ctx context.Context) error {
	select {
	case <-s.drained:
		return nil
	case <-ctx.Done():
		select {
		case <-s.drained:
			return nil
		default:
			return ctx.Err()
		}
	}
}

type Stats struct {
	ActivePublishes int
	Closing         bool
}

func (s *PublishService) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{ActivePublishes: s.active, Closing: s.closing}
}
