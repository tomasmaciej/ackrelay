package ack

import (
	"context"
	"time"
)

type sessionState struct {
	receipt                                string
	queued, confirmed, acked, disconnected bool
}
type Attempt struct {
	tracker          *Tracker
	ctx              context.Context
	id, eventID      string
	deadline         time.Time
	sessions         map[string]sessionState
	changed          chan struct{}
	done             chan struct{}
	sealed, finished bool
	inFlight         string
	timedOut         bool
	timer            *time.Timer
	stopContext      func() bool
	err              error
}
type SessionResult struct {
	Queued, Acknowledged, Disconnected bool
}

// ReceiptID returns the opaque wire ID for a candidate. Only that candidate may ACK it.
func (a *Attempt) ReceiptID(sessionID string) string {
	a.tracker.mu.Lock()
	defer a.tracker.mu.Unlock()
	return a.sessions[sessionID].receipt
}

// StartEnqueue authorizes one synchronous enqueue before the ACK deadline.
// Pair a successful call with ConfirmEnqueue, even if the deadline expires.
// Only one enqueue may be in flight per attempt; always defer Finish after Begin.
func (a *Attempt) StartEnqueue(sessionID string) bool { _, ok := a.startEnqueue(sessionID); return ok }

// StartReceipt authorizes enqueue and returns its session-bound wire receipt.
func (a *Attempt) StartReceipt(sessionID string) (string, bool) { return a.startEnqueue(sessionID) }

func (a *Attempt) startEnqueue(sessionID string) (string, bool) {
	t := a.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if a.expireLocked() || a.sealed || a.inFlight != "" {
		return "", false
	}
	s, exists := a.sessions[sessionID]
	if !exists || s.confirmed {
		return "", false
	}
	a.inFlight = sessionID
	return s.receipt, true
}

// ConfirmEnqueue records the actual result. An enqueue authorized before the
// deadline may finish afterwards, but no ACK received after the deadline counts.
// Direct confirmations without StartEnqueue remain valid before the deadline.
func (a *Attempt) ConfirmEnqueue(sessionID string, accepted bool) bool {
	t := a.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	a.expireLocked()
	if a.finished || a.sealed || (a.inFlight != "" && a.inFlight != sessionID) || (a.timedOut && a.inFlight != sessionID) {
		return false
	}
	s, exists := a.sessions[sessionID]
	if !exists || s.confirmed {
		return false
	}
	s.confirmed = true
	s.queued = accepted
	if !accepted {
		s.acked = false
	}
	a.sessions[sessionID] = s
	a.inFlight = ""
	if a.timedOut {
		a.finishLocked(nil)
	} else {
		a.notifyLocked()
	}
	return true
}

// Seal marks all unconfirmed candidates rejected and ends the enqueue phase.
func (a *Attempt) Seal() {
	t := a.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if a.expireLocked() || a.sealed || a.inFlight != "" {
		return
	}
	a.sealed = true
	for id, s := range a.sessions {
		if !s.confirmed {
			s.confirmed = true
			s.acked = false
			a.sessions[id] = s
		}
	}
	a.notifyLocked()
}

// Snapshot returns independent copies and a change notification channel. Callers
// evaluate all overlapping targets together, then select on changed or ctx.Done.
// A terminal snapshot has a closed changed channel and finished=true.
func (a *Attempt) Snapshot() (results map[string]SessionResult, changed <-chan struct{}, finished bool, err error) {
	t := a.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	results = make(map[string]SessionResult, len(a.sessions))
	changed, finished, err = a.snapshotLocked(results)
	return
}

// SnapshotInto overwrites a caller-owned, nonnil map with the current results.
// The map must not be used concurrently by the caller. Notifications broadcast
// to all observers and are created only when an active snapshot requests one.
func (a *Attempt) SnapshotInto(dst map[string]SessionResult) (changed <-chan struct{}, finished bool, err error) {
	t := a.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	return a.snapshotLocked(dst)
}

func (a *Attempt) snapshotLocked(dst map[string]SessionResult) (changed <-chan struct{}, finished bool, err error) {
	a.expireLocked()
	for id, s := range a.sessions {
		dst[id] = SessionResult{Queued: s.queued, Acknowledged: s.queued && s.acked, Disconnected: s.disconnected}
	}
	if len(dst) > len(a.sessions) {
		for id := range dst {
			if _, ok := a.sessions[id]; !ok {
				delete(dst, id)
			}
		}
	}
	if a.finished {
		return a.done, true, a.err
	}
	if a.changed == nil {
		a.changed = make(chan struct{})
	}
	return a.changed, false, a.err
}
func (a *Attempt) Done() <-chan struct{} { return a.done }

// Finish releases reservations when all targets have been resolved, even if
// some candidate sessions have not acknowledged. Always defer Finish after Begin.
func (a *Attempt) Finish() {
	t := a.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	a.finishLocked(nil)
}

// expireLocked reports whether new ACKs and enqueues are no longer eligible.
// A timed-out attempt with an in-flight enqueue remains reserved only until
// its confirmation, explicit Finish, context cancellation, or tracker shutdown.
func (a *Attempt) expireLocked() bool {
	if !a.finished {
		if err := a.ctx.Err(); err != nil {
			a.finishLocked(err)
		} else if !time.Now().Before(a.deadline) {
			a.timedOut = true
			if a.inFlight == "" {
				a.finishLocked(nil)
			}
		}
	}
	return a.finished || a.timedOut
}
func (a *Attempt) notifyLocked() {
	if a.changed != nil {
		close(a.changed)
		a.changed = nil
	}
}
func (a *Attempt) finishLocked(err error) {
	if a.finished {
		return
	}
	a.finished = true
	a.err = err
	if a.timer != nil {
		a.timer.Stop()
	}
	if a.stopContext != nil {
		a.stopContext()
	}
	t := a.tracker
	delete(t.active, a.id)
	t.pending -= len(a.sessions)
	for id, state := range a.sessions {
		delete(t.receipts, state.receipt)
		delete(t.bySession[id], a)
		if len(t.bySession[id]) == 0 {
			delete(t.bySession, id)
		}
	}
	a.notifyLocked()
	close(a.done)
}
