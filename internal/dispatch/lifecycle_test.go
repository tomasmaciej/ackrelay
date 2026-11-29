package dispatch

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestWait_PrefersCompletedShutdown(t *testing.T) {
	s, _, _ := setup(t, DefaultConfig())
	s.Close()
	s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 100; i++ {
		if err := s.Wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

type completionObserver struct {
	domain.Observer
	complete func()
}

func (o completionObserver) DeliveryCompleted(domain.DeliveryMode, domain.DeliveryStatus) {}
func (o completionObserver) PublishCompleted(domain.DeliveryMode, time.Duration, bool)    { o.complete() }

func TestPublish_ObserverCompletesBeforeRelease(t *testing.T) {
	s, _, _ := setup(t, DefaultConfig())
	called := false
	s.observer = completionObserver{complete: func() {
		called = true
		if s.Stats().ActivePublishes != 1 {
			t.Error("publication released before observation")
		}
		s.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := s.Wait(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Wait returned before observer completion: %v", err)
		}
	}}
	if _, err := s.Publish(context.Background(), request(domain.DeliveryModeBestEffort)); err != nil {
		t.Fatal(err)
	}
	if !called || s.Stats().ActivePublishes != 0 {
		t.Fatal("observer or release missing")
	}
	if err := s.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}

type partialFailureObserver struct {
	completionObserver
	partial, failed int
}

func (o *partialFailureObserver) PublishPartialFailure(domain.DeliveryMode) { o.partial++ }
func (o *partialFailureObserver) PublishFailed(domain.DeliveryMode)         { o.failed++ }
func TestPartialFailureObservation(t *testing.T) {
	s, _, r := setup(t, DefaultConfig())
	x := add(t, r, "s", "")
	obs := &partialFailureObserver{completionObserver: completionObserver{complete: func() {}}}
	s.observer = obs
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := async(s, ctx, request(domain.DeliveryModeRequireAck))
	next(t, x)
	cancel()
	if o := await(t, ch); !errors.Is(o.e, context.Canceled) {
		t.Fatal(o)
	}
	if obs.partial != 1 || obs.failed != 1 {
		t.Fatal(obs.partial, obs.failed)
	}
	if _, err := s.Publish(ctx, request(domain.DeliveryModeRequireAck)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if obs.partial != 1 || obs.failed != 2 {
		t.Fatal(obs.partial, obs.failed)
	}
}
