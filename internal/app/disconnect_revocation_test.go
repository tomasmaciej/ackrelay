package app

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"

	ws "github.com/coder/websocket"
)

func dialTCPWithTicket(t *testing.T, addr, tok string) (net.Conn, *pb.Ready, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return nil, nil, err
	}
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		c.Close()
		return nil, nil, err
	}
	if err := sendProto(c, &pb.ClientHello{ProtocolVersion: 1, Ticket: tok}); err != nil {
		c.Close()
		return nil, nil, err
	}
	var f pb.ServerFrame
	if err := frame.ReadMessage(c, &f, frame.DefaultMaxFrameBytes); err != nil {
		c.Close()
		return nil, nil, err
	}
	return c, f.GetReady(), nil
}

func TestGatewayDisconnectRevokesUnusedTickets(t *testing.T) {
	g := startGateway(t, false)

	// Connect an active session on dev1 and pre-mint unused WS + TCP tickets for dev1 and dev2.
	activeDev1 := g.webClient(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "dev1"))
	unusedDev1WS := g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "dev1")
	unusedDev1TCP := g.mint(t, pb.Transport_TRANSPORT_TCP, "dev1")
	unusedDev2WS := g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "dev2")
	unusedDev2TCP := g.mint(t, pb.Transport_TRANSPORT_TCP, "dev2")

	// 1. Device-scoped disconnect for dev1 closes activeDev1 and revokes unused dev1 tickets only.
	dr, err := g.backend.Disconnect(g.ctx, &pb.DisconnectRequest{
		Target: &pb.Target{UserId: "test", Selector: &pb.Target_DeviceId{DeviceId: "dev1"}},
	})
	if err != nil || dr.GetClosingConnections() != 1 {
		t.Fatalf("device disconnect: %v %v", dr, err)
	}
	if _, _, err := activeDev1.Read(g.ctx); ws.CloseStatus(err) != ws.StatusPolicyViolation {
		t.Fatalf("active dev1 not closed: %v", err)
	}
	if c, err := g.dialWS(unusedDev1WS); err == nil {
		c.CloseNow()
		t.Fatal("revoked dev1 WS ticket accepted")
	}
	if c, ready, err := dialTCPWithTicket(t, g.tcp, unusedDev1TCP); err == nil || ready != nil {
		if c != nil {
			c.Close()
		}
		t.Fatalf("revoked dev1 TCP ticket accepted: ready=%v err=%v", ready, err)
	}

	// Unrelated dev2 ticket remains valid.
	dev2Conn, dev2SessionID := g.webClientWithID(t, unusedDev2WS)

	// 2. Session-scoped disconnect closes dev2Conn but does NOT revoke unusedDev2TCP.
	dr, err = g.backend.Disconnect(g.ctx, &pb.DisconnectRequest{
		Target: &pb.Target{UserId: "test", Selector: &pb.Target_SessionId{SessionId: dev2SessionID}},
	})
	if err != nil || dr.GetClosingConnections() != 1 {
		t.Fatalf("session disconnect: %v %v", dr, err)
	}
	if _, _, err := dev2Conn.Read(g.ctx); ws.CloseStatus(err) != ws.StatusPolicyViolation {
		t.Fatalf("session disconnect did not close dev2Conn: %v", err)
	}
	tcpDev2, ready, err := dialTCPWithTicket(t, g.tcp, unusedDev2TCP)
	if err != nil || ready == nil || ready.GetSessionId() == "" {
		t.Fatalf("session disconnect wrongly revoked unused TCP ticket: ready=%v err=%v", ready, err)
	}
	defer tcpDev2.Close()

	// 3. User-wide disconnect revokes all previously minted unused tickets across transports.
	preUserWS := g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "dev3")
	preUserTCP := g.mint(t, pb.Transport_TRANSPORT_TCP, "dev4")
	dr, err = g.backend.Disconnect(g.ctx, &pb.DisconnectRequest{Target: &pb.Target{UserId: "test"}})
	if err != nil || dr.GetClosingConnections() != 1 {
		t.Fatalf("user disconnect: %v %v", dr, err)
	}
	if c, err := g.dialWS(preUserWS); err == nil {
		c.CloseNow()
		t.Fatal("user-revoked WS ticket accepted")
	}
	if c, ready, err := dialTCPWithTicket(t, g.tcp, preUserTCP); err == nil || ready != nil {
		if c != nil {
			c.Close()
		}
		t.Fatalf("user-revoked TCP ticket accepted: ready=%v err=%v", ready, err)
	}

	// 4. Fresh ticket minted after Disconnect connects and acknowledges deliveries normally.
	freshWS := g.webClient(t, g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "dev1"))
	ch := g.publish(request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK))
	d := g.readWS(t, freshWS)
	g.ackWS(t, freshWS, d)
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)

	// 5. Verify revocation metrics are exposed on /metrics.
	hc := &http.Client{Timeout: time.Second}
	defer hc.CloseIdleConnections()
	resp, err := hc.Get("http://" + g.admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	body := string(bodyBytes)
	if !strings.Contains(body, "ackrelay_ticket_revocation_entries 2\n") ||
		!strings.Contains(body, `ackrelay_ticket_rejected_total{reason="revoked"} 4`+"\n") {
		t.Fatalf("unexpected revocation metrics in:\n%s", body)
	}
}
