package registry

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

type heldObserver struct {
	first  atomic.Bool
	opened chan struct{}
	resume chan struct{}
	closed chan domain.CloseReason
}

func (o *heldObserver) SessionOpened(domain.Transport) {
	if o.first.CompareAndSwap(false, true) {
		close(o.opened)
		<-o.resume
	}
}
func (o *heldObserver) SessionClosed(_ domain.Transport, reason domain.CloseReason) {
	o.closed <- reason
}
func (*heldObserver) DeliveryCompleted(domain.DeliveryMode, domain.DeliveryStatus) {}
func (*heldObserver) PublishCompleted(domain.DeliveryMode, time.Duration, bool)    {}

func TestRegister_ClosedSessionDoesNotConsumeCapacity(t *testing.T) {
	for _, sameUser := range []bool{false, true} {
		name := "global"
		if sameUser {
			name = "user"
		}
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.MaxConnections = 1
			if sameUser {
				cfg.MaxConnections = 2
				cfg.MaxPerUser = 1
			}
			obs := &heldObserver{opened: make(chan struct{}), resume: make(chan struct{}), closed: make(chan domain.CloseReason, 2)}
			r, err := New(cfg, nil, obs)
			if err != nil {
				t.Fatal(err)
			}
			a := makeS(t, "a", "u", "")
			registered := make(chan error, 1)
			go func() { registered <- r.Register(a) }()
			var once sync.Once
			release := func() { once.Do(func() { close(obs.resume) }) }
			defer func() { release(); stop(t, r) }()
			select {
			case <-obs.opened:
			case <-time.After(time.Second):
				t.Fatal("registration not observed")
			}
			a.Close(domain.CloseSlowConsumer)
			user := "v"
			if sameUser {
				user = "u"
			}
			b := makeS(t, "b", user, "")
			if err := r.Register(b); err != nil {
				t.Fatal(err)
			}
			if stats := r.Stats(); stats.ActiveConnections != 1 {
				t.Fatal(stats)
			}
			if got, err := r.Resolve(domain.Target{UserID: user}); err != nil || len(got) != 1 || got[0] != b {
				t.Fatalf("resolve: %v %v", got, err)
			}
			r.CloseAll()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := r.Wait(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("wait before callbacks: %v", err)
			}
			release()
			select {
			case err := <-registered:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("registration did not finish")
			}
			stop(t, r)
			reasons := map[domain.CloseReason]int{}
			for i := 0; i < 2; i++ {
				select {
				case reason := <-obs.closed:
					reasons[reason]++
				default:
					t.Fatal("missing close callback")
				}
			}
			if reasons[domain.CloseSlowConsumer] != 1 || reasons[domain.CloseShutdown] != 1 {
				t.Fatal(reasons)
			}
		})
	}
}

func TestWait_PrefersCompletedShutdown(t *testing.T) {
	r, err := New(DefaultConfig(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop(t, r)
	r.CloseAll()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.Wait(ctx); err != nil {
		t.Fatal(err)
	}
}
