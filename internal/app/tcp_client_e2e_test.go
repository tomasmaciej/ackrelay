package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/config"
	"github.com/tomasmaciej/ackrelay/pkg/tcpclient"
)

func scrapeMetricUint64(t *testing.T, hc *http.Client, adminAddr, metricPrefix string) uint64 {
	t.Helper()
	resp, err := hc.Get("http://" + adminAddr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, metricPrefix+" ") {
			v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, metricPrefix)), 10, 64)
			if err != nil {
				t.Fatalf("parse metric %q: %v", line, err)
			}
			return v
		}
	}
	t.Fatalf("metric %q not found in /metrics", metricPrefix)
	return 0
}

func TestGatewayTCPClientTLSHighLevelKeepaliveAndReconnect(t *testing.T) {
	g := startGatewayConfigured(t, true, func(c *config.Config) {
		// Minimum validated heartbeat bounds so multiple real Ping/Pong round-trips
		// complete rapidly and deterministically in the E2E test.
		c.Native.WriteTimeout = 100 * time.Millisecond
		c.Native.HeartbeatInterval = 100 * time.Millisecond
		c.Native.HeartbeatTimeout = 200 * time.Millisecond
	}, nil)

	connectedCh := make(chan string, 16)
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
			select {
			case connectedCh <- sessionID:
			default:
			}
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

	// Deterministically verify at least 2 full server Ping -> client Pong cycles
	// via gateway metrics rather than an arbitrary sleep.
	hc := &http.Client{Timeout: time.Second}
	defer hc.CloseIdleConnections()
	const pingSuccessMetric = `ackrelay_transport_io_total{transport="tcp",operation="ping",result="success"}`
	const pingTimeoutMetric = `ackrelay_transport_io_total{transport="tcp",operation="ping",result="timeout"}`
	for {
		if scrapeMetricUint64(t, hc, g.admin, pingSuccessMetric) >= 2 {
			break
		}
		select {
		case <-g.ctx.Done():
			t.Fatal("timed out waiting for TCP Ping/Pong keepalive completions")
		case <-time.After(15 * time.Millisecond):
		}
	}
	if timeouts := scrapeMetricUint64(t, hc, g.admin, pingTimeoutMetric); timeouts != 0 {
		t.Fatalf("unexpected TCP ping timeouts: %d", timeouts)
	}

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

func TestGatewayTCPClientReconnectsWhenDisconnectedMidHandlerE2E(t *testing.T) {
	g := startGateway(t, true)
	connectedCh := make(chan string, 16)
	cl, err := tcpclient.New(g.tcp, func(ctx context.Context) (string, error) {
		res, err := g.backend.MintTicket(ctx, &pb.MintTicketRequest{
			UserId:     "test",
			DeviceId:   "native-mid-handler",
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
			Initial:    20 * time.Millisecond,
			Max:        100 * time.Millisecond,
			Multiplier: 2.0,
		}),
		tcpclient.WithOnConnect(func(sessionID string) {
			select {
			case connectedCh <- sessionID:
			default:
			}
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	handlerEntered := make(chan struct{})
	releaseHandler := make(chan struct{})
	runCtx, cancelRun := context.WithCancel(g.ctx)
	var runErr error
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		runErr = cl.Run(runCtx, func(ctx context.Context, sess *tcpclient.Session, d *pb.Delivery) error {
			if d.GetEvent().GetEventId() == "mid-drop-1" {
				close(handlerEntered)
				select {
				case <-releaseHandler:
				case <-ctx.Done():
					return ctx.Err()
				}
				select {
				case <-sess.Done():
				case <-ctx.Done():
					return ctx.Err()
				}
				// Returning AckDelivery error (ErrClosed) must trigger reconnect.
				return sess.AckDelivery(ctx, d)
			}
			return sess.AckDelivery(ctx, d)
		})
	}()
	t.Cleanup(func() {
		cancelRun()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Error("tcpclient Run did not stop")
		}
	})

	var firstSession string
	select {
	case firstSession = <-connectedCh:
	case <-g.ctx.Done():
		t.Fatal("initial connect timeout")
	}

	req1 := request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK)
	req1.Event.EventId = "mid-drop-1"
	pub1 := g.publish(req1)

	select {
	case <-handlerEntered:
	case <-g.ctx.Done():
		t.Fatal("handler did not receive first delivery")
	}
	if _, err := g.backend.Disconnect(g.ctx, &pb.DisconnectRequest{
		Target: &pb.Target{UserId: "test", Selector: &pb.Target_DeviceId{DeviceId: "native-mid-handler"}},
	}); err != nil {
		t.Fatal(err)
	}
	close(releaseHandler)
	g.outcome(t, pub1, pb.DeliveryStatus_DELIVERY_STATUS_DISCONNECTED, 1)

	var secondSession string
	select {
	case secondSession = <-connectedCh:
	case <-g.ctx.Done():
		t.Fatal("client did not reconnect after mid-handler disconnect")
	}
	if secondSession == "" || secondSession == firstSession {
		t.Fatalf("expected new session ID after reconnect, got %q", secondSession)
	}

	req2 := request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK)
	req2.Event.EventId = "mid-drop-2"
	g.outcome(t, g.publish(req2), pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)

	cancelRun()
	select {
	case <-runDone:
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("clean stop returned %v, want context.Canceled", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tcpclient Run did not stop")
	}
}
