package tcp

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"

	"google.golang.org/protobuf/proto"
)

func newTestTCPDependencies(t *testing.T) (*registry.Registry, *ack.Tracker, *ticket.Manager) {
	t.Helper()
	tracker, err := ack.NewTracker(ack.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tracker.Close)
	reg, err := registry.New(registry.DefaultConfig(), tracker, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		reg.CloseAll()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := reg.Wait(ctx); err != nil {
			t.Errorf("registry shutdown: %v", err)
		}
	})
	tickets, err := ticket.NewManager(ticket.DefaultConfig(), ticket.KeySet{ActiveID: "primary", Keys: map[string][]byte{"primary": make([]byte, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	return reg, tracker, tickets
}

type tcpServerFixture struct {
	addr          string
	maxFrameBytes uint32
	registry      *registry.Registry
	tracker       *ack.Tracker
	tickets       *ticket.Manager
}

func startTestTCPServer(t *testing.T, cfg Config) *tcpServerFixture {
	t.Helper()
	reg, tracker, tickets := newTestTCPDependencies(t)
	srv, err := New(cfg, reg, tracker, tickets)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		srv.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	t.Cleanup(func() {
		// Closing the listener also covers a failure before Serve takes ownership.
		srv.Close()
		_ = listener.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Wait(ctx); err != nil {
			t.Errorf("TCP shutdown: %v", err)
		}
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, domain.ErrShuttingDown) {
				t.Errorf("TCP Serve: %v", err)
			}
		case <-ctx.Done():
			t.Errorf("TCP Serve did not stop: %v", ctx.Err())
		}
	})
	return &tcpServerFixture{addr: listener.Addr().String(), maxFrameBytes: cfg.MaxFrameBytes, registry: reg, tracker: tracker, tickets: tickets}
}

func (f *tcpServerFixture) dial(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", f.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err = conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}
func (f *tcpServerFixture) send(t *testing.T, conn net.Conn, message proto.Message) {
	t.Helper()
	if err := frame.WriteMessage(conn, message, f.maxFrameBytes); err != nil {
		t.Fatalf("write client frame: %v", err)
	}
}
func (f *tcpServerFixture) receive(t *testing.T, conn net.Conn) *pb.ServerFrame {
	t.Helper()
	var message pb.ServerFrame
	if err := frame.ReadMessage(conn, &message, f.maxFrameBytes); err != nil {
		t.Fatalf("decode server frame: %v", err)
	}
	return &message
}
func (f *tcpServerFixture) mint(t *testing.T, transport domain.Transport) string {
	t.Helper()
	token, _, err := f.tickets.Mint("user", transport, "native", "terminal", 0)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
func (f *tcpServerFixture) connect(t *testing.T) (net.Conn, string) {
	t.Helper()
	conn := f.dial(t)
	f.send(t, conn, &pb.ClientHello{ProtocolVersion: 1, Ticket: f.mint(t, domain.TransportTCP)})
	ready := f.receive(t, conn).GetReady()
	if ready == nil || ready.GetProtocolVersion() != 1 || ready.GetSessionId() == "" {
		t.Fatalf("expected READY for protocol v1, got %v", ready)
	}
	deadline := time.Now().Add(time.Second)
	for {
		sessions, err := f.registry.Resolve(domain.Target{UserID: "user", SessionID: ready.GetSessionId()})
		if err == nil && len(sessions) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session activation timeout")
		}
		time.Sleep(time.Millisecond)
	}
	return conn, ready.GetSessionId()
}
func (f *tcpServerFixture) requirePeerClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_, err := frame.ReadFrame(conn, f.maxFrameBytes)
	if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("expected peer to close the connection, got %v", err)
	}
}
func plaintextTestConfig() Config { cfg := DefaultConfig(); cfg.Insecure = true; return cfg }

func TestServer_RejectsInvalidHandshakesWithoutRegisteringSession(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hello func(*testing.T, *tcpServerFixture) *pb.ClientHello
	}{
		{"unsupported protocol version", func(t *testing.T, f *tcpServerFixture) *pb.ClientHello {
			return &pb.ClientHello{ProtocolVersion: 2, Ticket: f.mint(t, domain.TransportTCP)}
		}},
		{"invalid ticket", func(t *testing.T, f *tcpServerFixture) *pb.ClientHello {
			return &pb.ClientHello{ProtocolVersion: 1, Ticket: "invalid"}
		}},
		{"ticket bound to WebSocket", func(t *testing.T, f *tcpServerFixture) *pb.ClientHello {
			return &pb.ClientHello{ProtocolVersion: 1, Ticket: f.mint(t, domain.TransportWebSocket)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startTestTCPServer(t, plaintextTestConfig())
			conn := f.dial(t)
			f.send(t, conn, tc.hello(t, f))
			f.requirePeerClosed(t, conn)
			if count := f.registry.Stats().ActiveConnections; count != 0 {
				t.Fatalf("rejected handshake registered %d sessions", count)
			}
		})
	}
}

func TestServer_DeliversEventAndRecordsAcknowledgement(t *testing.T) {
	f := startTestTCPServer(t, plaintextTestConfig())
	conn, sessionID := f.connect(t)
	sessions, err := f.registry.Resolve(domain.Target{UserID: "user", DeviceID: "terminal"})
	if err != nil || len(sessions) != 1 || sessions[0].Info().ID != sessionID {
		t.Fatalf("unexpected registered sessions: %v, %v", sessions, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	attempt, err := f.tracker.Begin(ctx, "delivery", "event", []string{sessionID}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.Finish()
	event := domain.Event{ID: "event", Type: "message.created", PayloadJSON: []byte(`{"message_id":42}`)}
	if !attempt.StartEnqueue(sessionID) {
		t.Fatal("start enqueue")
	}
	receipt := attempt.ReceiptID(sessionID)
	if !sessions[0].Enqueue(domain.Delivery{ID: receipt, AckRequired: true, Event: event}) {
		t.Fatal("session rejected event")
	}
	attempt.ConfirmEnqueue(sessionID, true)
	attempt.Seal()
	delivery := f.receive(t, conn).GetDelivery()
	if delivery == nil || delivery.GetDeliveryId() != receipt || !delivery.GetAckRequired() || delivery.GetEvent().GetEventId() != event.ID || delivery.GetEvent().GetEventType() != event.Type || string(delivery.GetEvent().GetPayloadJson()) != string(event.PayloadJSON) {
		t.Fatalf("unexpected event frame: %v", delivery)
	}
	f.send(t, conn, &pb.ClientFrame{Body: &pb.ClientFrame_Ack{Ack: &pb.Ack{DeliveryId: delivery.GetDeliveryId(), EventId: delivery.GetEvent().GetEventId()}}})
	for {
		results, changed, finished, err := attempt.Snapshot()
		if results[sessionID].Acknowledged {
			return
		}
		if finished {
			t.Fatalf("attempt finished without ACK: %v", err)
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func TestServer_ContinuesHeartbeatAfterMatchingPong(t *testing.T) {
	cfg := plaintextTestConfig()
	cfg.Connection.HeartbeatInterval = 100 * time.Millisecond
	f := startTestTCPServer(t, cfg)
	conn, _ := f.connect(t)
	// A second PING proves that the first heartbeat completed, not merely that
	// a PONG frame could be written by the client.
	for i := 0; i < 2; i++ {
		ping := f.receive(t, conn).GetPing()
		if ping == nil {
			t.Fatal("expected PING")
		}
		f.send(t, conn, &pb.ClientFrame{Body: &pb.ClientFrame_Pong{Pong: &pb.Pong{Nonce: ping.GetNonce() ^ 1}}})
		f.send(t, conn, &pb.ClientFrame{Body: &pb.ClientFrame_Pong{Pong: &pb.Pong{Nonce: ping.GetNonce()}}})
	}
}

func TestServer_ClosesConnectionOnMalformedAcknowledgement(t *testing.T) {
	f := startTestTCPServer(t, plaintextTestConfig())
	conn, _ := f.connect(t)
	f.send(t, conn, &pb.ClientFrame{Body: &pb.ClientFrame_Ack{Ack: &pb.Ack{EventId: "event"}}})
	f.requirePeerClosed(t, conn)
}
