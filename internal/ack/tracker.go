// Package ack tracks ephemeral, session-authorized delivery acknowledgements.
package ack

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type Tracker struct {
	mu                          sync.Mutex
	cfg                         Config
	active                      map[string]*Attempt
	receipts                    map[string]*Attempt
	bySession                   map[string]map[*Attempt]struct{}
	pending                     int
	closed                      bool
	rejectedACKs                uint64
	acceptedACKs, duplicateACKs uint64
	rejectionReasons            [ACKRejectionCount]uint64
}

type Stats struct {
	ActiveAttempts, PendingSessions int
	Closed                          bool
	RejectedACKs                    uint64
	AcceptedACKs, DuplicateACKs     uint64
	RejectionReasons                [ACKRejectionCount]uint64
}

func NewTracker(cfg Config) (*Tracker, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Tracker{
		cfg:       cfg,
		active:    make(map[string]*Attempt),
		receipts:  make(map[string]*Attempt),
		bySession: make(map[string]map[*Attempt]struct{}),
	}, nil
}

// Begin reserves all candidate sessions and generates independent random receipt IDs.
// The attempt ID is internal and must never be used as a wire receipt.
func (t *Tracker) Begin(ctx context.Context, deliveryID, eventID string, sessionIDs []string, timeout time.Duration) (*Attempt, error) {
	if ctx == nil || len(deliveryID) == 0 || len(eventID) == 0 || len(deliveryID) > t.cfg.MaxIDBytes || len(eventID) > t.cfg.MaxIDBytes || len(sessionIDs) == 0 {
		return nil, ErrInvalidAttempt
	}
	if timeout <= 0 || timeout > t.cfg.MaxTimeout {
		return nil, domain.ErrInvalidAckTimeout
	}
	if len(sessionIDs) > t.cfg.MaxSessionsPerAttempt || len(sessionIDs) > t.cfg.MaxPendingSessions {
		return nil, domain.ErrCapacity
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if t.closed {
		return nil, domain.ErrShuttingDown
	}
	if _, ok := t.active[deliveryID]; ok {
		return nil, ErrDuplicateAttempt
	}
	if len(t.active) >= t.cfg.MaxAttempts || len(sessionIDs) > t.cfg.MaxPendingSessions-t.pending {
		return nil, domain.ErrCapacity
	}
	a := &Attempt{
		tracker:  t,
		ctx:      ctx,
		id:       deliveryID,
		eventID:  eventID,
		deadline: time.Now().Add(timeout),
		sessions: make(map[string]sessionState, len(sessionIDs)),
		done:     make(chan struct{}),
	}
	entropy := make([]byte, 16*len(sessionIDs))
	if _, err := rand.Read(entropy); err != nil {
		return nil, err
	}
	seenReceipts := make(map[string]struct{}, len(sessionIDs))
	for j, id := range sessionIDs {
		_, duplicate := a.sessions[id]
		if len(id) == 0 || len(id) > t.cfg.MaxIDBytes || duplicate {
			return nil, ErrInvalidAttempt
		}
		receipt := hex.EncodeToString(entropy[16*j : 16*(j+1)])
		if _, duplicate := seenReceipts[receipt]; duplicate || t.receipts[receipt] != nil {
			return nil, ErrDuplicateAttempt
		}
		seenReceipts[receipt] = struct{}{}
		a.sessions[id] = sessionState{receipt: receipt}
	}
	t.active[deliveryID] = a
	t.pending += len(a.sessions)
	for id, state := range a.sessions {
		t.receipts[state.receipt] = a
		if t.bySession[id] == nil {
			t.bySession[id] = make(map[*Attempt]struct{})
		}
		t.bySession[id][a] = struct{}{}
	}
	a.timer = time.AfterFunc(time.Until(a.deadline), func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		a.expireLocked()
	})
	a.stopContext = context.AfterFunc(ctx, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		a.finishLocked(ctx.Err())
	})
	return a, nil
}

// Ack takes the session ID from authenticated server-side connection state.
// An early ACK is provisional until ConfirmEnqueue reports success.
func (t *Tracker) Ack(ack domain.Acknowledgement) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.receipts[ack.DeliveryID]
	if a == nil {
		return t.rejectACK(ACKUnknownOrFinished)
	}
	if a.eventID != ack.EventID {
		return t.rejectACK(ACKEventMismatch)
	}
	if a.expireLocked() {
		return t.rejectACK(ACKExpired)
	}
	state, exists := a.sessions[ack.SessionID]
	if !exists || state.receipt != ack.DeliveryID {
		return t.rejectACK(ACKSessionMismatch)
	}
	if state.disconnected || (state.confirmed && !state.queued) || (!state.confirmed && a.inFlight != ack.SessionID) {
		return t.rejectACK(ACKNotEligible)
	}
	if !state.acked {
		t.acceptedACKs++
		state.acked = true
		a.sessions[ack.SessionID] = state
		a.notifyLocked()
	} else {
		t.duplicateACKs++
	}
	return true
}

// A removed receipt is indistinguishable from an unknown one without retaining history.
type ACKRejection uint8

const (
	ACKUnknownOrFinished ACKRejection = iota
	ACKEventMismatch
	ACKExpired
	ACKSessionMismatch
	ACKNotEligible
	ACKRejectionCount
)

func (r ACKRejection) String() string {
	switch r {
	case ACKUnknownOrFinished:
		return "unknown_or_finished"
	case ACKEventMismatch:
		return "event_mismatch"
	case ACKExpired:
		return "expired"
	case ACKSessionMismatch:
		return "session_mismatch"
	case ACKNotEligible:
		return "not_eligible"
	default:
		return "unknown"
	}
}
func (t *Tracker) rejectACK(reason ACKRejection) bool {
	t.rejectedACKs++
	t.rejectionReasons[reason]++
	return false
}

// Disconnect removes a session from future ACK eligibility. Previously accepted
// ACKs remain valid. Session IDs must never be reused. Registry must synchronize
// session selection/Begin with disconnect notifications or check Done afterwards.
func (t *Tracker) Disconnect(sessionID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for a := range t.bySession[sessionID] {
		if a.expireLocked() {
			continue
		}
		s := a.sessions[sessionID]
		if !s.disconnected {
			s.disconnected = true
			a.sessions[sessionID] = s
			a.notifyLocked()
		}
	}
}

func (t *Tracker) Stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Stats{ActiveAttempts: len(t.active), PendingSessions: t.pending, Closed: t.closed, RejectedACKs: t.rejectedACKs, AcceptedACKs: t.acceptedACKs, DuplicateACKs: t.duplicateACKs, RejectionReasons: t.rejectionReasons}
}
func (t *Tracker) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	for _, a := range t.active {
		a.finishLocked(domain.ErrShuttingDown)
	}
}
