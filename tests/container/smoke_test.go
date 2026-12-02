//go:build container

// Package container_test verifies a built gateway through its public protocols.
// The runner supplies an isolated network namespace, TLS trust and test credentials.
package container_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/pkg/client"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	grpcAddr = "127.0.0.1:50051"
	webAddr  = "127.0.0.1:8080"
	tcpAddr  = "127.0.0.1:9000"
	adminURL = "http://127.0.0.1:9090"
	webUser  = "smoke-web"
	tcpUser  = "smoke-tcp"
)

func TestContainerSmoke(t *testing.T) {
	token := os.Getenv("GRPC_SERVICE_TOKEN")
	if token == "" {
		t.Fatal("GRPC_SERVICE_TOKEN is required; run scripts/smoke-container.sh")
	}
	pem, err := os.ReadFile("/smoke/server.crt")
	if err != nil {
		t.Fatalf("read test trust anchor: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid test trust anchor")
	}
	// Use only the disposable test trust anchor; never bypass certificate verification.
	tc := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	t.Run("Admin", testAdmin)
	if t.Failed() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	backend, err := client.New(client.Config{Address: grpcAddr, ServiceToken: token, TLS: tc.Clone()})
	if err != nil {
		t.Fatalf("create backend client: %v", err)
	}
	defer backend.Close()
	if !t.Run("Authentication", func(t *testing.T) {
		health, err := backend.Health(ctx, &pb.HealthRequest{})
		if err != nil || !health.GetReady() {
			t.Fatalf("authenticated Health: ready=%v, error=%v", health.GetReady(), err)
		}
		bad, err := client.New(client.Config{Address: grpcAddr, ServiceToken: "invalid-" + token, TLS: tc.Clone()})
		if err != nil {
			t.Fatalf("create unauthorized client: %v", err)
		}
		defer bad.Close()
		if _, err := bad.Health(ctx, &pb.HealthRequest{}); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("invalid token: got %s, want Unauthenticated", status.Code(err))
		}
	}) {
		return
	}

	t.Run("RequireACKAcrossTransports", func(t *testing.T) {
		web, webSession := connectWebSocket(t, ctx, backend, tc)
		native, tcpSession := connectTCP(t, ctx, backend, tc)
		if webSession == tcpSession {
			t.Fatal("distinct clients received the same session ID")
		}
		// Distinct user targets require an ACK from each transport. Two sessions
		// under a single user target would not exercise that delivery contract.
		req := &pb.PublishRequest{
			Event:        &pb.Event{EventId: "smoke-event", EventType: "smoke", PayloadJson: []byte(`{"ok":true}`)},
			Targets:      []*pb.Target{{UserId: webUser}, {UserId: tcpUser}},
			DeliveryMode: pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK,
			AckTimeoutMs: 10000,
		}
		type outcome struct {
			response *pb.PublishResponse
			err      error
		}
		// Publish waits for ACKs, so receive and acknowledge while the RPC is in flight.
		publishCtx, stopPublish := context.WithCancel(ctx)
		defer stopPublish()
		result := make(chan outcome, 1)
		go func() {
			r, err := backend.Publish(publishCtx, req)
			result <- outcome{r, err}
		}()

		webDeliveryID := acknowledgeWebSocket(t, ctx, web, req.Event)
		tcpDeliveryID := acknowledgeTCP(t, native, req.Event)
		if webDeliveryID == tcpDeliveryID {
			t.Fatal("delivery IDs must differ across sessions")
		}
		select {
		case got := <-result:
			if got.err != nil {
				t.Fatalf("Publish: %v", got.err)
			}
			checkOutcome(t, got.response, map[string]string{webUser: webSession, tcpUser: tcpSession})
		case <-ctx.Done():
			t.Fatalf("waiting for Publish: %v", ctx.Err())
		}
		if err := web.Close(ws.StatusNormalClosure, ""); err != nil {
			t.Fatalf("WebSocket close: %v", err)
		}
	})
}

func testAdmin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	hc := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: rejectRedirect}
	// Readiness is polled with a deadline instead of assuming a fixed startup time.
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, adminURL+"/readyz", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := hc.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("gateway readiness timeout (last error: %v)", err)
		case <-time.After(200 * time.Millisecond):
		}
	}
	for _, endpoint := range []struct {
		path string
		code int
	}{{"/healthz", http.StatusNoContent}, {"/metrics", http.StatusOK}} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, adminURL+endpoint.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", endpoint.path, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if err != nil || resp.StatusCode != endpoint.code {
			t.Fatalf("%s: status=%d, error=%v", endpoint.path, resp.StatusCode, err)
		}
		if endpoint.path == "/metrics" && !strings.Contains(string(body), "\nackrelay_") && !strings.HasPrefix(string(body), "ackrelay_") {
			t.Fatal("metrics response contains no AckRelay samples")
		}
	}
}

func rejectRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func mintTicket(t *testing.T, ctx context.Context, backend *client.Client, user string, transport pb.Transport) string {
	t.Helper()
	// Tickets are transport-bound and single-use; mint one per connection attempt.
	r, err := backend.MintTicket(ctx, &pb.MintTicketRequest{UserId: user, DeviceId: "smoke", Transport: transport})
	if err != nil || r.GetTicket() == "" {
		t.Fatalf("MintTicket for %s: %s", user, status.Code(err))
	}
	return r.GetTicket()
}

func connectWebSocket(t *testing.T, ctx context.Context, backend *client.Client, tc *tls.Config) (*ws.Conn, string) {
	t.Helper()
	ticket := mintTicket(t, ctx, backend, webUser, pb.Transport_TRANSPORT_WEBSOCKET)
	transport := &http.Transport{TLSClientConfig: tc.Clone()}
	t.Cleanup(transport.CloseIdleConnections)
	conn, resp, err := ws.Dial(ctx, "wss://"+webAddr+"/ws?ticket="+url.QueryEscape(ticket), &ws.DialOptions{HTTPClient: &http.Client{Transport: transport, CheckRedirect: rejectRedirect}})
	if err != nil {
		// Dial errors may include the URL and its secret ticket.
		if resp != nil {
			t.Fatalf("WSS handshake failed: HTTP %d", resp.StatusCode)
		}
		t.Fatalf("WSS connection failed (%T)", err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	var ready struct {
		Type    string `json:"type"`
		Version uint32 `json:"protocol_version"`
		Session string `json:"session_id"`
	}
	readWebSocket(t, ctx, conn, &ready)
	if ready.Type != "ready" || ready.Version != frame.ProtocolVersion || ready.Session == "" {
		t.Fatal("invalid WebSocket Ready")
	}
	t.Log("WSS Ready received")
	return conn, ready.Session
}

func readWebSocket(t *testing.T, ctx context.Context, conn *ws.Conn, dst any) {
	t.Helper()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("WebSocket read: %v", err)
	}
	if typ != ws.MessageText {
		t.Fatalf("unexpected WebSocket message type: %v", typ)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		t.Fatalf("decode WebSocket message: %v", err)
	}
}

func connectTCP(t *testing.T, ctx context.Context, backend *client.Client, tc *tls.Config) (*tls.Conn, string) {
	t.Helper()
	ticket := mintTicket(t, ctx, backend, tcpUser, pb.Transport_TRANSPORT_TCP)
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: tc.Clone()}
	raw, err := dialer.DialContext(ctx, "tcp", tcpAddr)
	if err != nil {
		t.Fatalf("native TLS connection: %v", err)
	}
	conn := raw.(*tls.Conn)
	t.Cleanup(func() { _ = conn.Close() })
	if conn.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatal("native TLS version is not TLS 1.3")
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatalf("TCP deadline: %v", err)
	}
	writeTCP(t, conn, &pb.ClientHello{ProtocolVersion: frame.ProtocolVersion, Ticket: ticket})
	ready := readTCP(t, conn).GetReady()
	if ready.GetProtocolVersion() != frame.ProtocolVersion || ready.GetSessionId() == "" {
		t.Fatal("invalid native Ready")
	}
	t.Log("native TCP TLS 1.3 Ready received")
	return conn, ready.GetSessionId()
}

func writeTCP(t *testing.T, conn net.Conn, m proto.Message) {
	t.Helper()
	if err := frame.WriteMessage(conn, m, frame.DefaultMaxFrameBytes); err != nil {
		t.Fatalf("native frame write: %v", err)
	}
}

func readTCP(t *testing.T, conn net.Conn) *pb.ServerFrame {
	t.Helper()
	f := new(pb.ServerFrame)
	if err := frame.ReadMessage(conn, f, frame.DefaultMaxFrameBytes); err != nil {
		t.Fatalf("native frame read: %v", err)
	}
	return f
}

func acknowledgeWebSocket(t *testing.T, ctx context.Context, conn *ws.Conn, event *pb.Event) string {
	t.Helper()
	var delivery struct {
		Type     string `json:"type"`
		ID       string `json:"delivery_id"`
		Required bool   `json:"ack_required"`
		Event    struct {
			ID      string          `json:"id"`
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		} `json:"event"`
	}
	readWebSocket(t, ctx, conn, &delivery)
	if delivery.Type != "event" || !delivery.Required || delivery.ID == "" || delivery.Event.ID != event.GetEventId() || delivery.Event.Type != event.GetEventType() {
		t.Fatal("unexpected WebSocket delivery envelope")
	}
	checkPayload(t, delivery.Event.Payload)
	ack, err := json.Marshal(map[string]string{"type": "ack", "delivery_id": delivery.ID, "event_id": delivery.Event.ID})
	if err != nil {
		t.Fatalf("encode WebSocket ACK: %v", err)
	}
	if err := conn.Write(ctx, ws.MessageText, ack); err != nil {
		t.Fatalf("WebSocket ACK: %v", err)
	}
	return delivery.ID
}

func acknowledgeTCP(t *testing.T, conn net.Conn, event *pb.Event) string {
	t.Helper()
	for {
		f := readTCP(t, conn)
		if p := f.GetPing(); p != nil {
			writeTCP(t, conn, &pb.ClientFrame{Body: &pb.ClientFrame_Pong{Pong: &pb.Pong{Nonce: p.GetNonce()}}})
			continue
		}
		d := f.GetDelivery()
		if !d.GetAckRequired() || d.GetDeliveryId() == "" || d.GetEvent().GetEventId() != event.GetEventId() || d.GetEvent().GetEventType() != event.GetEventType() {
			t.Fatal("unexpected native delivery envelope")
		}
		checkPayload(t, d.GetEvent().GetPayloadJson())
		writeTCP(t, conn, &pb.ClientFrame{Body: &pb.ClientFrame_Ack{Ack: &pb.Ack{DeliveryId: d.GetDeliveryId(), EventId: d.GetEvent().GetEventId()}}})
		return d.GetDeliveryId()
	}
}

func checkPayload(t *testing.T, data []byte) {
	t.Helper()
	// JSON representation can differ across transports; compare decoded content.
	var payload map[string]bool
	if err := json.Unmarshal(data, &payload); err != nil || len(payload) != 1 || !payload["ok"] {
		t.Fatalf("unexpected event payload: %v", err)
	}
}

func checkOutcome(t *testing.T, response *pb.PublishResponse, sessions map[string]string) {
	t.Helper()
	if !response.GetPolicySatisfied() || len(response.GetDeliveries()) != len(sessions) {
		t.Fatalf("unexpected Publish policy or target count: satisfied=%v, count=%d", response.GetPolicySatisfied(), len(response.GetDeliveries()))
	}
	seen := make(map[string]bool, len(sessions))
	for _, result := range response.GetDeliveries() {
		user := result.GetTarget().GetUserId()
		wantSession, ok := sessions[user]
		if !ok || seen[user] {
			t.Fatalf("unexpected or duplicate Publish target: %q", user)
		}
		// Verify the actual session that satisfied each target, not just the status.
		if result.GetStatus() != pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED || result.GetMatchedConnections() != 1 || result.GetQueuedConnections() != 1 || result.GetAcknowledgedSessionId() != wantSession {
			t.Fatalf("target %q: status=%s, matched=%d, queued=%d, correct ACK session=%v", user, result.GetStatus(), result.GetMatchedConnections(), result.GetQueuedConnections(), result.GetAcknowledgedSessionId() == wantSession)
		}
		seen[user] = true
	}
}
