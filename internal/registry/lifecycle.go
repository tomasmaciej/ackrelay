package registry

import (
	"context"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func (r *Registry) watch(e *entry) {
	defer r.wg.Done()
	<-e.s.Done()
	r.mu.Lock()
	r.removeLocked(e)
	if r.pending[e.info.ID] == e {
		delete(r.pending, e.info.ID)
	}
	r.mu.Unlock()
	if r.tracker != nil {
		r.tracker.Disconnect(e.info.ID)
	}
	if r.observer != nil {
		r.observer.SessionClosed(e.info.Transport, e.s.Reason())
	}
}

func (r *Registry) Disconnect(t domain.Target) (domain.DisconnectResult, error) {
	if err := t.Validate(domain.DefaultLimits()); err != nil {
		return domain.DisconnectResult{}, err
	}
	r.mu.Lock()
	es := r.matchesLocked(t)
	// Prepared reservations are already in the routing index; add only invisible ones.
	for _, e := range r.pending {
		if r.byID[e.info.ID] == e {
			continue
		}
		if e.info.UserID == t.UserID && (t.DeviceID == "" || t.DeviceID == e.info.DeviceID) && (t.SessionID == "" || t.SessionID == e.info.ID) && !closed(e.s) {
			es = append(es, e)
		}
	}
	for _, e := range es {
		delete(r.pending, e.info.ID)
		r.removeLocked(e)
		e.s.Close(domain.CloseAdministrative)
	}
	r.mu.Unlock()
	return domain.DisconnectResult{MatchedConnections: uint32(len(es)), ClosingConnections: uint32(len(es))}, nil
}

type Stats struct {
	ActiveConnections, Users, Devices                              int
	ReservedConnections, PreparedConnections, CommittedConnections int
	Closing                                                        bool
}

// Stats reports registry phases, not network readiness. Indexed sessions
// include prepared and committed entries and may briefly include closed sessions.
func (r *Registry) Stats() Stats {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := Stats{ActiveConnections: len(r.byID), Users: len(r.byUser), Devices: len(r.byDevice), Closing: r.closing}
	for id, e := range r.pending {
		if r.byID[id] == e {
			s.PreparedConnections++
		} else {
			s.ReservedConnections++
		}
	}
	s.CommittedConnections = s.ActiveConnections - s.PreparedConnections
	return s
}

// StopAdmission rejects new reservations and cancels pending handshakes, while
// leaving committed sessions available for outstanding ACKs.
func (r *Registry) StopAdmission() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.draining = true
	for id, e := range r.pending {
		delete(r.pending, id)
		r.removeLocked(e)
		e.s.Close(domain.CloseShutdown)
	}
}

// CloseAll permanently rejects new registrations. Wait waits for disconnect callbacks, not network writers.
func (r *Registry) CloseAll() {
	r.mu.Lock()
	if r.closing {
		r.mu.Unlock()
		return
	}
	r.closing = true
	es := make([]*entry, 0, len(r.byID)+len(r.pending))
	for id, e := range r.pending {
		es = append(es, e)
		r.removeLocked(e)
		delete(r.pending, id)
	}
	for _, e := range r.byID {
		es = append(es, e)
		r.removeLocked(e)
	}
	r.mu.Unlock()
	for _, e := range es {
		e.s.Close(domain.CloseShutdown)
	}
	go func() { r.wg.Wait(); close(r.stopped) }()
}

func (r *Registry) Wait(ctx context.Context) error {
	select {
	case <-r.stopped:
		return nil
	default:
	}
	select {
	case <-r.stopped:
		return nil
	case <-ctx.Done():
		select {
		case <-r.stopped:
			return nil
		default:
			return ctx.Err()
		}
	}
}
