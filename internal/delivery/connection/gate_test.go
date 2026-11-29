package connection

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"
)

func TestGate_AdmissionLifecycle(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxConnections = 3
	cfg.MaxHandshakes = 1
	g, err := NewGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	a, err := g.Admit()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Release()
	if _, err = g.Admit(); !errors.Is(err, domain.ErrCapacity) {
		t.Fatalf("handshake limit: %v", err)
	}
	a.HandshakeDone()
	a.HandshakeDone()
	b, err := g.Admit()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Release()
	if _, err = g.Admit(); !errors.Is(err, domain.ErrCapacity) {
		t.Fatalf("handshake limit after double release: %v", err)
	}
	b.HandshakeDone()
	c, err := g.Admit()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	c.HandshakeDone()
	if _, err = g.Admit(); !errors.Is(err, domain.ErrCapacity) {
		t.Fatalf("connection limit: %v", err)
	}
	g.Close()
	g.Close()
	if a.Context().Err() != context.Canceled {
		t.Fatal("context not cancelled")
	}
	if _, err = g.Admit(); !errors.Is(err, domain.ErrShuttingDown) {
		t.Fatal(err)
	}
	a.Release()
	a.Release()
	c.Release()
	if active, handshakes := g.Stats(); active != 1 || handshakes != 0 {
		t.Fatalf("stats: %d %d", active, handshakes)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := g.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("premature Wait: %v", err)
	}
	b.Release()
	if err := g.Wait(ctx); err != nil {
		t.Fatal(err)
	}
}
func TestGate_ConcurrentAdmissions(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxConnections = 8
	cfg.MaxHandshakes = 3
	g, err := NewGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				a, err := g.Admit()
				if errors.Is(err, domain.ErrCapacity) {
					continue
				}
				if err != nil {
					t.Error(err)
					return
				}
				active, hs := g.Stats()
				if active > 8 || hs > 3 || active < 1 || hs < 0 {
					t.Errorf("stats: %d %d", active, hs)
				}
				a.HandshakeDone()
				a.Release()
			}
		}()
	}
	wg.Wait()
	if a, h := g.Stats(); a != 0 || h != 0 {
		t.Fatalf("leaked admission: %d %d", a, h)
	}
	g.Close()
	if err := g.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}
func TestGate_WaitOpenAndIdleClose(t *testing.T) {
	g, err := NewGate(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(g.Wait(ctx), context.Canceled) {
		t.Fatal("open gate returned")
	}
	g.Close()
	g.Close()
	if err := g.Wait(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestGate_StopAdmissionPreservesEstablishedContext(t *testing.T) {
	g, err := NewGate(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	a, err := g.Admit()
	if err != nil {
		t.Fatal(err)
	}
	a.HandshakeDone()
	g.StopAdmission()
	g.StopAdmission()
	if a.Context().Err() != nil {
		t.Fatal("existing admission cancelled")
	}
	if _, err := g.Admit(); !errors.Is(err, domain.ErrShuttingDown) {
		t.Fatalf("admit: %v", err)
	}
	g.Close()
	if a.Context().Err() == nil {
		t.Fatal("close did not cancel admission")
	}
	a.Release()
	if err := g.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}
