package connection

import (
	"fmt"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/infra/id"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/session"
)

// NewSession creates a session for authenticated claims and registers it. On
// any failure the session is closed and not left registered.
func NewSession(c domain.TicketClaims, cfg session.Config, r *registry.Registry) (*session.Session, error) {
	return newSession(c, cfg, r, id.New, time.Now)
}

// newSession is NewSession with an injectable ID generator and clock.
func newSession(
	c domain.TicketClaims,
	cfg session.Config,
	r *registry.Registry,
	newID func() (string, error),
	now func() time.Time,
) (*session.Session, error) {
	s, err := createSession(c, cfg, newID, now)
	if err != nil {
		return nil, err
	}
	if err := r.Register(s); err != nil {
		s.Close(domain.CloseNormal)
		return nil, err
	}
	return s, nil
}

// PrepareSession reserves registry capacity without making a session routable.
func PrepareSession(c domain.TicketClaims, cfg session.Config, r *registry.Registry) (*session.Session, *registry.Reservation, error) {
	s, err := createSession(c, cfg, id.New, time.Now)
	if err != nil {
		return nil, nil, err
	}
	a, err := r.Reserve(s)
	if err != nil {
		s.Close(domain.CloseNormal)
		return nil, nil, err
	}
	return s, a, nil
}

func createSession(c domain.TicketClaims, cfg session.Config, newID func() (string, error), now func() time.Time) (*session.Session, error) {
	sid, err := newID()
	if err != nil {
		return nil, fmt.Errorf("generate session ID: %w", err)
	}
	s, err := session.New(domain.SessionInfo{
		ID:          sid,
		UserID:      c.UserID,
		DeviceID:    c.DeviceID,
		Transport:   c.Transport,
		ClientKind:  c.ClientKind,
		ConnectedAt: now(),
	}, cfg)
	if err != nil {
		return nil, err
	}
	return s, nil
}
