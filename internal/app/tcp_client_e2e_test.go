package app

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/pkg/tcpclient"
)

func TestGatewayTCPClientTLSHighLevelKeepaliveAndReconnect(t *testing.T) {
	g := startGatewayConfigured(t, true, func(c *config.Config) {
		// Short heartbeat interval to verify automatic Pong keepalive end-to-end.
		c.Native.HeartbeatInterval = 150 * time.Millisecond
		c.Native.WriteTimeout = 200 * time.Millisecond
		c.Native.HeartbeatTimeout = 600 * time.Millisecond
	}, nil)

	connectedCh := make(chan string, 4)
	cl, err := tcpclient.New(g.tcp, func(ctx context.Context) (string, error) {
		res, err := g.backend.MintTicket(ctx, &pb.MintTicketRequest{
			UserId:     "test",
			DeviceId:   "native-sdk",
			Transport:  pb.Transport_TRANSPORT_TCP,
			ClientKind: "sdk-e2e",
		})
		if err != nil {
			return "", err
		}
		return res.GetTicket(), nil
	},
		tcpclient.WithTLSConfig(g.tls),
		tcpclient.WithReconnect(tcpclient.BackoffConfig{
			Initial:    25 * time.Millisecond,
			Max:        100 * time.Millisecond,
			Multiplier: 2.0,
			Jitter:     0.2,
		}),
		tcpclient.WithOnConnect(func(sessionID string) {
			connectedCh <- sessionID
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	runCtx, cancelRun := context.WithCancel(g.ctx)
	var received atomic.Int32
	var runErr error
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		runErr = cl.Run(runCtx, func(ctx context.Context, sess *tcpclient.Session, d *pb.Delivery) error {
			received.Add(1)
			return sess.AckDelivery(ctx, d)
		})
	}()
	t.Cleanup(func() {
		cancelRun()
		select {
		case <-runDone:
			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				t.Errorf("tcpclient Run: %v", runErr)
			}
		case <-time.After(5 * time.Second):
			t.Error("tcpclient Run did not stop")
		}
	})

	// Wait for initial session establishment.
	var firstSession string
	select {
	case firstSession = <-connectedCh:
	case <-g.ctx.Done():
		t.Fatal("initial TCP connect timeout")
	}

	// Let at least two server heartbeat cycles pass to verify automatic Pong handling.
	time.Sleep(400 * time.Millisecond)

	// Publish first event with REQUIRE_ACK; tcpclient handles and ACKs automatically.
	req1 := request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK)
	req1.Event.EventId = "tcp-sdk-1"
	g.outcome(t, g.publish(req1), pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)

	// Force disconnect from backend; tcpclient must mint a fresh ticket and reconnect.
	disc, err := g.backend.Disconnect(g.ctx, &pb.DisconnectRequest{
		Target: &pb.Target{UserId: "test", Selector: &pb.Target_DeviceId{DeviceId: "native-sdk"}},
	})
	if err != nil || disc.GetClosingConnections() != 1 {
		t.Fatalf("disconnect: %v %v", disc, err)
	}

	var secondSession string
	select {
	case secondSession = <-connectedCh:
	case <-g.ctx.Done():
		t.Fatal("reconnect timeout after administrative disconnect")
	}
	if secondSession == "" || secondSession == firstSession {
		t.Fatalf("expected new session ID after reconnect, got %q (first %q)", secondSession, firstSession)
	}

	// Publish second event after reconnect.
	req2 := request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK)
	req2.Event.EventId = "tcp-sdk-2"
	g.outcome(t, g.publish(req2), pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)

	if got := received.Load(); got != 2 {
		t.Fatalf("received=%d, want 2", got)
	}
	cancelRun()
	select {
	case <-runDone:
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("clean stop returned %v, want context.Canceled", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tcpclient Run did not exit on cancel")
	}
}
