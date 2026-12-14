package registry

import (
	"sync"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type DisconnectObserver interface{ Disconnect(string) }
type deviceKey struct{ user, device string }
type entry struct {
	s    domain.Session
	info domain.SessionInfo
}
type Registry struct {
	mu       sync.RWMutex
	cfg      Config
	limits   domain.Limits
	byID     map[string]*entry
	pending  map[string]*entry
	byUser   map[string]map[string]*entry
	byDevice map[deviceKey]map[string]*entry
	draining bool
	closing  bool
	wg       sync.WaitGroup
	stopped  chan struct{}
	tracker  DisconnectObserver
	observer domain.Observer
}

func New(cfg Config, tracker DisconnectObserver, observer domain.Observer) (*Registry, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Registry{
		cfg:      cfg,
		limits:   cfg.limits(),
		byID:     make(map[string]*entry),
		pending:  make(map[string]*entry),
		byUser:   make(map[string]map[string]*entry),
		byDevice: make(map[deviceKey]map[string]*entry),
		tracker:  tracker,
		observer: observer,
		stopped:  make(chan struct{}),
	}, nil
}

func closed(s domain.Session) bool {
	select {
	case <-s.Done():
		return true
	default:
		return false
	}
}

// Register immediately reserves and activates a session. Network handshakes use
// Reserve and Activate separately so a failed Ready write cannot replace a peer.
func (r *Registry) Register(s domain.Session) error {
	reservation, err := r.Reserve(s)
	if err != nil {
		return err
	}
	defer reservation.Cancel()
	return reservation.Activate()
}

// Reservation owns a pending registry slot. Prepare makes it routable before Ready;
// Activate commits replacement after Ready. Cancel rolls back a pending slot.
type Reservation struct {
	r *Registry
	e *entry
}

func (r *Registry) Reserve(s domain.Session) (*Reservation, error) {
	if s == nil {
		return nil, domain.ErrInvalidRecipients
	}
	i := s.Info()
	if err := i.Validate(r.limits); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.draining {
		return nil, domain.ErrShuttingDown
	}
	if closed(s) {
		return nil, domain.ErrConnectionClosed
	}
	if r.byID[i.ID] != nil || r.pending[i.ID] != nil {
		return nil, domain.ErrSessionCollision
	}
	if r.cfg.ReplaceDevice && i.DeviceID != "" {
		for _, e := range r.pending {
			if e.info.UserID == i.UserID && e.info.DeviceID == i.DeviceID {
				return nil, domain.ErrCapacity
			}
		}
	}
	e := &entry{s: s, info: i}
	r.pending[i.ID] = e
	total, user := r.projectedLocked(i.UserID)
	if total > r.cfg.MaxConnections || user > r.cfg.MaxPerUser {
		r.pruneClosedLocked(r.byID)
		total, user = r.projectedLocked(i.UserID)
	}
	if total > r.cfg.MaxConnections || user > r.cfg.MaxPerUser {
		delete(r.pending, i.ID)
		return nil, domain.ErrCapacity
	}
	return &Reservation{r: r, e: e}, nil
}

// Projected size includes pending reservations and excludes active sessions that
// they will replace. A device can have at most one pending replacement.
func (r *Registry) projectedLocked(userID string) (int, int) {
	total, user := len(r.byID), len(r.byUser[userID])
	for _, e := range r.pending {
		if r.byID[e.info.ID] != e {
			total++
			if e.info.UserID == userID {
				user++
			}
		}
		if r.cfg.ReplaceDevice && e.info.DeviceID != "" {
			for _, old := range r.byDevice[deviceKey{e.info.UserID, e.info.DeviceID}] {
				if old == e {
					continue
				}
				total--
				if e.info.UserID == userID {
					user--
				}
			}
		}
	}
	return total, user
}

// Cancel discards queued deliveries for an uncommitted reservation, but never
// closes its previous device session. No-op after Activate.
func (a *Reservation) Cancel() {
	r, e := a.r, a.e
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending[e.info.ID] == e {
		delete(r.pending, e.info.ID)
		r.removeLocked(e)
		e.s.Close(domain.CloseTransportError)
	}
}

// Prepare publishes a routable queue before the Ready write. The transport must
// not start the delivery writer until Ready has been written successfully.
func (a *Reservation) Prepare() error {
	r, e := a.r, a.e
	r.mu.Lock()
	if r.closing || r.draining {
		r.mu.Unlock()
		return domain.ErrShuttingDown
	}
	if r.pending[e.info.ID] != e || closed(e.s) {
		r.mu.Unlock()
		return domain.ErrConnectionClosed
	}
	if r.byID[e.info.ID] == e {
		r.mu.Unlock()
		return nil
	}
	r.addLocked(e)
	r.wg.Add(1)
	r.mu.Unlock()
	r.startWatcher(e)
	return nil
}

func (r *Registry) startWatcher(e *entry) {
	if r.observer != nil {
		r.observer.SessionOpened(e.info.Transport)
	}
	go r.watch(e)
}

func (a *Reservation) Activate() error {
	r, e := a.r, a.e
	r.mu.Lock()
	if r.closing || r.draining {
		r.mu.Unlock()
		return domain.ErrShuttingDown
	}
	if r.pending[e.info.ID] != e || closed(e.s) {
		r.mu.Unlock()
		return domain.ErrConnectionClosed
	}
	prepared := r.byID[e.info.ID] == e
	delete(r.pending, e.info.ID)
	for _, old := range r.replacementsLocked(e.info) {
		if old == e {
			continue
		}
		r.removeLocked(old)
		old.s.Close(domain.CloseReplaced)
	}
	if !prepared {
		r.addLocked(e)
		r.wg.Add(1)
	}
	r.mu.Unlock()
	if !prepared {
		r.startWatcher(e)
	}
	return nil
}
