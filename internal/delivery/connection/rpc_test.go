package connection

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func awaitRPC(t *testing.T, a *RPCAdmission, n int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for a.Snapshot().Active != n {
		if time.Now().After(deadline) {
			t.Fatal(a.Snapshot())
		}
		time.Sleep(time.Millisecond)
	}
}
func TestRPCAdmissionIsolationAndCancellation(t *testing.T) {
	a, err := NewRPCAdmission(2, DefaultRPCLimits())
	if err != nil {
		t.Fatal(err)
	}
	acquire := func(m RPCMethod) (*RPCLease, context.CancelFunc, error) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		l, e := a.Acquire(ctx, m, cancel)
		return l, cancel, e
	}
	p, cancel, err := acquire(RPCPublish)
	if err != nil || !p.Begin() {
		t.Fatal(err)
	}
	if _, _, err := acquire(RPCPublish); !errors.Is(err, domain.ErrCapacity) {
		t.Fatal(err)
	}
	h, stop, err := acquire(RPCHealth)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := acquire(RPCMintTicket); !errors.Is(err, domain.ErrCapacity) {
		t.Fatal(err)
	}
	cancel()
	if a.Snapshot().Active != 2 {
		t.Fatal("processing reservation released early")
	}
	stop()
	awaitRPC(t, a, 1)
	if h.Begin() {
		t.Fatal("cancelled lease began")
	}
	p.End(true)
	p.End(false)
	awaitRPC(t, a, 0)
	a.RejectAuth(RPCHealth)
	a.RejectUnknown()
	s := a.Snapshot()
	if s.Methods[RPCPublish].Failed != 1 || s.Methods[RPCPublish].CapacityRejected != 1 || s.Methods[RPCHealth].CancelledBeforeStart != 1 || s.Methods[RPCHealth].AuthRejected != 1 || s.Methods[RPCUnknown].UnknownRejected != 1 {
		t.Fatal(s)
	}
}
func TestRPCLeaseCancellationRace(t *testing.T) {
	a, err := NewRPCAdmission(4, DefaultRPCLimits())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		l, err := a.Acquire(ctx, RPCHealth, cancel)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); cancel() }()
		go func() {
			defer wg.Done()
			if l.Begin() {
				l.End(false)
			}
		}()
		wg.Wait()
		awaitRPC(t, a, 0)
	}
	s := a.Snapshot().Methods[RPCHealth]
	if s.Accepted != 200 || s.Completed+s.CancelledBeforeStart != 200 {
		t.Fatal(s)
	}
}
