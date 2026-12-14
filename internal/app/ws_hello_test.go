package app

import (
	"encoding/json"
	"net/http"
	"testing"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/config"

	ws "github.com/coder/websocket"
)

func (g *testGateway) dialWSHello(t *testing.T, token string) (*ws.Conn, string) {
	t.Helper()
	scheme := "ws"
	opts := &ws.DialOptions{}
	if g.tls != nil {
		scheme = "wss"
		opts.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: g.tls.Clone()}}
	}
	c, _, err := ws.Dial(g.ctx, scheme+"://"+g.web+"/ws", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	b, err := json.Marshal(map[string]any{"type": "hello", "protocol_version": 1, "ticket": token})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Write(g.ctx, ws.MessageText, b); err != nil {
		t.Fatal(err)
	}
	typ, data, err := c.Read(g.ctx)
	var r struct {
		Type    string `json:"type"`
		Version int    `json:"protocol_version"`
		Session string `json:"session_id"`
	}
	if err != nil || typ != ws.MessageText || json.Unmarshal(data, &r) != nil || r.Type != "ready" || r.Version != 1 || r.Session == "" {
		t.Fatalf("invalid Ready after hello: %s %v", data, err)
	}
	return c, r.Session
}

func TestGatewayWebSocketHelloAuthTLSAndDisableQueryTicket(t *testing.T) {
	g := startGatewayConfigured(t, true, func(c *config.Config) {
		c.WSAllowQueryTicket = false
	}, nil)

	token := g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web-hello")

	// Query-string auth is rejected when WSAllowQueryTicket=false without consuming the ticket.
	if c, err := g.dialWS(token); err == nil {
		c.CloseNow()
		t.Fatal("query-string ticket accepted while WSAllowQueryTicket=false")
	}

	// First-frame hello auth over WSS (TLS 1.3) establishes the session and processes REQUIRE_ACK.
	c, sid := g.dialWSHello(t, token)
	if sid == "" {
		t.Fatal("missing session ID")
	}
	ch := g.publish(request(pb.DeliveryMode_DELIVERY_MODE_REQUIRE_ACK))
	d := g.readWS(t, c)
	if !d.AckRequired {
		t.Fatal("missing ACK requirement")
	}
	g.ackWS(t, c, d)
	g.outcome(t, ch, pb.DeliveryStatus_DELIVERY_STATUS_ACKNOWLEDGED, 1)

	// Unused ticket revoked by Disconnect is rejected during hello auth.
	revokedTok := g.mint(t, pb.Transport_TRANSPORT_WEBSOCKET, "web-revoked")
	if _, err := g.backend.Disconnect(g.ctx, &pb.DisconnectRequest{
		Target: &pb.Target{UserId: "test", Selector: &pb.Target_DeviceId{DeviceId: "web-revoked"}},
	}); err != nil {
		t.Fatal(err)
	}
	opts := &ws.DialOptions{HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: g.tls.Clone()}}}
	rc, _, err := ws.Dial(g.ctx, "wss://"+g.web+"/ws", opts)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.CloseNow()
	b, _ := json.Marshal(map[string]any{"type": "hello", "protocol_version": 1, "ticket": revokedTok})
	if err := rc.Write(g.ctx, ws.MessageText, b); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rc.Read(g.ctx); ws.CloseStatus(err) != ws.StatusPolicyViolation {
		t.Fatalf("revoked ticket over hello not rejected: %v", err)
	}
}
