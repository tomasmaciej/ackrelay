package tcpclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

func TestBackoffConfigValidationAndDelay(t *testing.T) {
	if err := DefaultBackoffConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []BackoffConfig{
		{Initial: 0, Max: time.Second, Multiplier: 2},
		{Initial: time.Second, Max: 500 * time.Millisecond, Multiplier: 2},
		{Initial: time.Second, Max: 2 * time.Second, Multiplier: 0.5},
		{Initial: time.Second, Max: 2 * time.Second, Multiplier: 2, Jitter: -0.1},
		{Initial: time.Second, Max: 2 * time.Second, Multiplier: 2, Jitter: 1.1},
		{Initial: time.Second, Max: 2 * time.Second, Multiplier: 2, MaxRetries: -1},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("accepted invalid backoff: %+v", bad)
		}
	}

	b := BackoffConfig{
		Initial:    100 * time.Millisecond,
		Max:        500 * time.Millisecond,
		Multiplier: 2.0,
		Jitter:     0.25,
	}
	// Deterministic extremes: r=1 -> base, r=0 -> base*(1-Jitter).
	if got := b.delay(1, func() float64 { return 1.0 }); got != 100*time.Millisecond {
		t.Fatalf("attempt 1 max: %v", got)
	}
	if got := b.delay(1, func() float64 { return 0.0 }); got != 75*time.Millisecond {
		t.Fatalf("attempt 1 min: %v", got)
	}
	if got := b.delay(2, func() float64 { return 1.0 }); got != 200*time.Millisecond {
		t.Fatalf("attempt 2 max: %v", got)
	}
	// Capped at Max even for huge attempt counts (overflow-safe).
	if got := b.delay(1000, func() float64 { return 1.0 }); got != 500*time.Millisecond {
		t.Fatalf("attempt 1000 cap: %v", got)
	}
}

func TestClientReconnectsWithFreshTicketsAfterDrop(t *testing.T) {
	var connNum atomic.Int32
	var seenTickets sync.Map
	addr := startMockTCPServer(t, nil, func(c net.Conn) {
		n := connNum.Add(1)
		hello := acceptMockHandshake(t, c, fmt.Sprintf("sess-%d", n))
		if hello == nil {
			return
		}
		if _, dup := seenTickets.LoadOrStore(hello.GetTicket(), struct{}{}); dup {
			t.Errorf("reused single-use ticket %q", hello.GetTicket())
			return
		}
		if err := frame.WriteMessage(c, &pb.ServerFrame{
			Body: &pb.ServerFrame_Delivery{Delivery: &pb.Delivery{
				DeliveryId:  fmt.Sprintf("del-%d", n),
				AckRequired: true,
				Event:       &pb.Event{EventId: fmt.Sprintf("ev-%d", n), EventType: "test"},
			}},
		}, frame.DefaultMaxFrameBytes); err != nil {
			return
		}
		var cf pb.ClientFrame
		if err := frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes); err != nil {
			return
		}
		if n == 1 {
			// Abruptly disconnect first session to trigger reconnect.
			_ = c.Close()
			return
		}
		// Keep second session open until client cancels.
		_ = frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes)
	})

	var ticketCounter atomic.Int32
	var connected []string
	var disconnected int
	var reconnectErrors int
	var mu sync.Mutex

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cl, err := New(addr, func(ctx context.Context) (string, error) {
		n := ticketCounter.Add(1)
		// Fail once on ticket #2 to verify TicketProvider retry handling.
		if n == 2 {
			return "", errors.New("temporary backend outage")
		}
		return fmt.Sprintf("ticket-%d", n), nil
	},
		WithInsecure(),
		WithReconnect(BackoffConfig{
			Initial:    15 * time.Millisecond,
			Max:        50 * time.Millisecond,
			Multiplier: 2.0,
			Jitter:     0.2,
		}),
		WithOnConnect(func(sessionID string) {
			mu.Lock()
			connected = append(connected, sessionID)
			mu.Unlock()
		}),
		WithOnDisconnect(func(string, error) {
			mu.Lock()
			disconnected++
			mu.Unlock()
		}),
		WithOnReconnectError(func(int, error, time.Duration) {
			mu.Lock()
			reconnectErrors++
			mu.Unlock()
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	var received []string
	err = cl.Run(ctx, func(hctx context.Context, sess *Session, d *pb.Delivery) error {
		if err := sess.AckDelivery(hctx, d); err != nil {
			return err
		}
		received = append(received, d.GetEvent().GetEventId())
		if len(received) == 2 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 || received[0] != "ev-1" || received[1] != "ev-2" {
		t.Fatalf("received=%v", received)
	}
	if len(connected) != 2 || connected[0] != "sess-1" || connected[1] != "sess-2" {
		t.Fatalf("connected=%v", connected)
	}
	if disconnected != 2 || reconnectErrors < 2 {
		t.Fatalf("disconnected=%d reconnectErrors=%d", disconnected, reconnectErrors)
	}
}

func TestClientMaxRetriesAndHandlerError(t *testing.T) {
	t.Run("max retries exhausted", func(t *testing.T) {
		boom := errors.New("ticket service down")
		var attempts atomic.Int32
		cl, err := New("127.0.0.1:9000", func(context.Context) (string, error) {
			attempts.Add(1)
			return "", boom
		}, WithInsecure(), WithReconnect(BackoffConfig{
			Initial:    5 * time.Millisecond,
			Max:        10 * time.Millisecond,
			Multiplier: 1.5,
			MaxRetries: 2,
		}))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = cl.Run(ctx, func(context.Context, *Session, *pb.Delivery) error { return nil })
		if !errors.Is(err, ErrMaxRetriesExceeded) || !errors.Is(err, boom) {
			t.Fatalf("want ErrMaxRetriesExceeded wrapping boom, got %v", err)
		}
		// Initial attempt + 2 retries = 3 total calls.
		if attempts.Load() != 3 {
			t.Fatalf("attempts=%d, want 3", attempts.Load())
		}
	})

	t.Run("handler error stops Run without reconnecting", func(t *testing.T) {
		addr := startMockTCPServer(t, nil, func(c net.Conn) {
			if acceptMockHandshake(t, c, "sess-handler-err") == nil {
				return
			}
			_ = frame.WriteMessage(c, &pb.ServerFrame{
				Body: &pb.ServerFrame_Delivery{Delivery: &pb.Delivery{
					DeliveryId: "d1",
					Event:      &pb.Event{EventId: "e1", EventType: "t"},
				}},
			}, frame.DefaultMaxFrameBytes)
			var cf pb.ClientFrame
			_ = frame.ReadMessage(c, &cf, frame.DefaultMaxFrameBytes)
		})
		handlerBoom := errors.New("processing failed")
		var tickets atomic.Int32
		cl, err := New(addr, func(context.Context) (string, error) {
			tickets.Add(1)
			return "tok", nil
		}, WithInsecure(), WithDefaultReconnect())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = cl.Run(ctx, func(context.Context, *Session, *pb.Delivery) error {
			return handlerBoom
		})
		if !errors.Is(err, handlerBoom) || tickets.Load() != 1 {
			t.Fatalf("err=%v tickets=%d", err, tickets.Load())
		}
	})
}
