package ack

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestAttempt_SnapshotIsIndependent(t *testing.T) {
	tr := tracker(t)
	a := begin(t, tr, context.Background(), "delivery", "session")
	a.ConfirmEnqueue("session", true)
	results, changed, _, _ := a.Snapshot()
	if !tr.Ack(ackFor(a, "session")) {
		t.Fatal("ACK rejected")
	}
	select {
	case <-changed:
	default:
		t.Fatal("missing change notification")
	}
	if results["session"].Acknowledged {
		t.Fatal("previous snapshot changed")
	}
	delete(results, "session")
	current, _, _, _ := a.Snapshot()
	if !current["session"].Acknowledged {
		t.Fatal("snapshot mutation affected attempt")
	}
}

func TestAttempt_DeadlineRejectsAckBeforeTimerRuns(t *testing.T) {
	tr := tracker(t)
	a := begin(t, tr, context.Background(), "delivery", "session")
	a.ConfirmEnqueue("session", true)
	tr.mu.Lock()
	a.timer.Stop()
	a.deadline = time.Now().Add(-time.Second)
	tr.mu.Unlock()
	if tr.Ack(ackFor(a, "session")) {
		t.Fatal("late ACK accepted")
	}
	if a.ConfirmEnqueue("session", true) {
		t.Fatal("terminal attempt changed")
	}
	results, changed, finished, err := a.Snapshot()
	if !finished || err != nil || results["session"].Acknowledged || !results["session"].Queued {
		t.Fatalf("unexpected terminal state: %v %v %v", results, finished, err)
	}
	select {
	case <-changed:
	default:
		t.Fatal("terminal notification not closed")
	}
	if tr.Stats().PendingSessions != 0 {
		t.Fatal("reservation leaked")
	}
}

func forceDeadline(a *Attempt) {
	a.tracker.mu.Lock()
	a.timer.Stop()
	a.deadline = time.Now().Add(-time.Second)
	a.tracker.mu.Unlock()
}

func TestAttempt_InFlightEnqueueAtDeadline(t *testing.T) {
	for _, tc := range []struct {
		name            string
		early, accepted bool
	}{
		{"early-ack", true, true}, {"rejected-enqueue", true, false}, {"late-ack", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := tracker(t)
			a := begin(t, tr, context.Background(), "delivery", "a", "b")
			if !a.StartEnqueue("a") || a.StartEnqueue("b") || a.ConfirmEnqueue("b", true) {
				t.Fatal("invalid enqueue authorization")
			}
			if tc.early && !tr.Ack(ackFor(a, "a")) {
				t.Fatal("early ACK rejected")
			}
			forceDeadline(a)
			if tr.Ack(ackFor(a, "a")) || a.StartEnqueue("b") {
				t.Fatal("accepted work after deadline")
			}
			_, _, finished, err := a.Snapshot()
			if finished || err != nil || tr.Stats().PendingSessions != 2 {
				t.Fatal("in-flight enqueue finalized prematurely")
			}
			if !a.ConfirmEnqueue("a", tc.accepted) {
				t.Fatal("authorized enqueue not recorded")
			}
			a.Seal()
			results, ch, finished, err := a.Snapshot()
			want := SessionResult{Queued: tc.accepted, Acknowledged: tc.early && tc.accepted}
			if !finished || err != nil || results["a"] != want || results["b"] != (SessionResult{}) {
				t.Fatalf("got %v, finished=%v err=%v; want %v", results, finished, err, want)
			}
			select {
			case <-ch:
			default:
				t.Fatal("terminal notification open")
			}
			if a.ConfirmEnqueue("a", false) || tr.Stats().PendingSessions != 0 || tr.Stats().ActiveAttempts != 0 {
				t.Fatal("terminal state changed or leaked")
			}
		})
	}
}

func TestAttempt_InFlightCancellationReleasesCapacity(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		tr := tracker(t)
		ctx, cancel := context.WithCancel(context.Background())
		a := begin(t, tr, ctx, "delivery", "a")
		if !a.StartEnqueue("a") {
			t.Fatal("start rejected")
		}
		forceDeadline(a)
		// Observe the deadline before cancellation to exercise the deferred finalization path.
		if tr.Ack(ackFor(a, "a")) {
			t.Fatal("late ACK accepted")
		}
		want := error(context.Canceled)
		if shutdown {
			tr.Close()
			want = domain.ErrShuttingDown
		} else {
			cancel()
		}
		select {
		case <-a.Done():
		case <-time.After(time.Second):
			t.Fatal("attempt not released")
		}
		_, _, finished, err := a.Snapshot()
		cancel()
		if !finished || !errors.Is(err, want) || a.ConfirmEnqueue("a", true) || tr.Stats().PendingSessions != 0 {
			t.Fatalf("finished=%v err=%v stats=%+v", finished, err, tr.Stats())
		}
	}
}

func TestSnapshotInto_ReusesBufferAndBroadcasts(t *testing.T) {
	tr := tracker(t)
	a := begin(t, tr, context.Background(), "delivery", "a", "b")
	a.ConfirmEnqueue("a", true)
	a.ConfirmEnqueue("b", true)
	a.Seal()
	dst := map[string]SessionResult{"stale": {Acknowledged: true}}
	ch, finished, err := a.SnapshotInto(dst)
	if finished || err != nil || len(dst) != 2 || !dst["a"].Queued || dst["a"].Acknowledged {
		t.Fatal(dst, finished, err)
	}
	if _, ok := dst["stale"]; ok {
		t.Fatal("stale entry retained")
	}
	_, second, _, _ := a.Snapshot()
	if ch != second {
		t.Fatal("observers did not share notification")
	}
	if !tr.Ack(ackFor(a, "a")) || !tr.Ack(ackFor(a, "b")) {
		t.Fatal("ACK rejected")
	}
	for _, observer := range []<-chan struct{}{ch, second} {
		select {
		case <-observer:
		default:
			t.Fatal("missing broadcast")
		}
	}
	next, finished, err := a.SnapshotInto(dst)
	if finished || err != nil || next == ch || !dst["a"].Acknowledged || !dst["b"].Acknowledged {
		t.Fatal(dst, finished, err)
	}
	select {
	case <-next:
		t.Fatal("new notification already closed")
	default:
	}
	a.Finish()
	select {
	case <-next:
	default:
		t.Fatal("finish did not notify")
	}
	terminal, finished, err := a.SnapshotInto(dst)
	if !finished || err != nil || terminal != a.Done() {
		t.Fatal("not terminal")
	}
}
