package app

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPublicationDrainBudget(t *testing.T) {
	for _, tc := range []struct{ total, want time.Duration }{{40 * time.Second, 30 * time.Second}, {3 * time.Second, 1500 * time.Millisecond}} {
		if got := publicationDrainBudget(tc.total); got != tc.want {
			t.Fatalf("budget: %v want %v", got, tc.want)
		}
	}
}

func TestWaitListeners_PrefersCompleted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results := make(chan error, 2)
	results <- nil
	results <- nil
	if err := waitListeners(ctx, results, 2); err != nil {
		t.Fatal(err)
	}
	if err := waitListeners(ctx, results, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestWaitDone_PrefersCompleted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	close(done)
	if err := waitDone(ctx, done); err != nil {
		t.Fatal(err)
	}
	if err := waitDone(ctx, make(chan struct{})); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestWaitListenersRetainsEveryUnexpectedError(t *testing.T) {
	a, b := errors.New("one"), errors.New("two")
	ch := make(chan error, 3)
	ch <- a
	ch <- nil
	ch <- b
	err := waitListeners(context.Background(), ch, 3)
	if !errors.Is(err, a) || !errors.Is(err, b) {
		t.Fatal(err)
	}
}
