package session

import (
	"sync"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type Session struct {
	info                     domain.SessionInfo
	mu                       sync.Mutex
	queue                    []domain.Delivery
	head                     int
	count                    int
	queuedBytes              int
	maxQueuedBytes           int
	budget                   *Budget
	ringCharge, queuedCharge int64
	done                     chan struct{}
	notEmpty                 chan struct{}
	reason                   domain.CloseReason
}

var _ domain.Session = (*Session)(nil)

func New(info domain.SessionInfo, cfg Config) (*Session, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := info.Validate(domain.DefaultLimits()); err != nil {
		return nil, err
	}
	if info.ConnectedAt.IsZero() {
		info.ConnectedAt = time.Now()
	}
	ringCharge := int64(cfg.QueueSize) * queueSlotCharge
	if !cfg.Budget.reserveRing(ringCharge) {
		return nil, domain.ErrCapacity
	}
	return &Session{
		info:   info,
		budget: cfg.Budget, ringCharge: ringCharge,
		queue:          make([]domain.Delivery, cfg.QueueSize),
		maxQueuedBytes: cfg.MaxQueuedBytes,
		done:           make(chan struct{}),
		notEmpty:       make(chan struct{}, 1),
	}, nil
}

func (s *Session) Info() domain.SessionInfo { return s.info }

func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) Reason() domain.CloseReason {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reason
}

func (s *Session) Close(reason domain.CloseReason) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked(reason)
}

func (s *Session) closeLocked(reason domain.CloseReason) {
	if s.reason != "" {
		return
	}
	if reason == "" {
		reason = domain.CloseNormal
	}
	s.reason = reason
	s.queue = nil
	s.budget.queueDelta(-int64(s.count), -int64(s.queuedBytes))
	s.budget.releaseRing(s.ringCharge)
	s.budget.releaseDelivery(s.queuedCharge)
	s.ringCharge, s.queuedCharge = 0, 0
	s.head = 0
	s.count = 0
	s.queuedBytes = 0
	close(s.done)
}

// AcceptACK serializes tracker admission with logical Close. The callback must
// not call back into the session or registry. The authenticated ID is authoritative.
func (s *Session) AcceptACK(a domain.Acknowledgement, accept func(domain.Acknowledgement) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reason != "" {
		return false
	}
	a.SessionID = s.info.ID
	return accept(a)
}
