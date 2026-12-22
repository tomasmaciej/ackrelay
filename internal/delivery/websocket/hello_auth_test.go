package websocket

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
)

func newTestWSFixture(t *testing.T, configure func(*Config)) (*httptest.Server, *Handler, *registry.Registry, *ticket.Manager) {
	t.Helper()
	a, err := ack.NewTracker(ack.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	reg, err := registry.New(registry.DefaultConfig(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		reg.CloseAll()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = reg.Wait(ctx)
	})
	m, err := ticket.NewManager(ticket.DefaultConfig(), ticket.KeySet{
		ActiveID: "primary",
		Keys:     map[string][]byte{"primary": make([]byte, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	if configure != nil {
		configure(&cfg)
	}
	h, err := New(cfg, reg, a, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		h.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = h.Wait(ctx)
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, h, reg, m
}

func waitGateStats(t *testing.T, h *Handler, check func(connection.GateStats) bool) connection.GateStats {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s := h.AdmissionStats()
		if check(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected handshake stats: %+v", s)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHandlerHelloAuthAndQueryTicketDisable(t *testing.T) {
	srv, h, reg, m := newTestWSFixture(t, func(c *Config) {
		c.DisableQueryTicket = true
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"

	token, _, err := m.Mint("u1", domain.TransportWebSocket, "browser", "dev1", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Query-string ticket is rejected with 401 and does NOT consume the ticket.
	_, resp, err := ws.Dial(ctx, wsURL+"?ticket="+token, nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query ticket should fail 401 when disabled: resp=%v err=%v", resp, err)
	}

	// Same unconsumed ticket succeeds via first-frame hello auth.
	c, _, err := ws.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial for hello auth: %v", err)
	}
	defer c.CloseNow()
	hello, _ := json.Marshal(map[string]any{"type": "hello", "protocol_version": 1, "ticket": token})
	if err := c.Write(ctx, ws.MessageText, hello); err != nil {
		t.Fatal(err)
	}
	typ, body, err := c.Read(ctx)
	if err != nil || typ != ws.MessageText {
		t.Fatalf("read ready: %v %v", typ, err)
	}
	var ready struct {
		Type    string `json:"type"`
		Version int    `json:"protocol_version"`
		Session string `json:"session_id"`
	}
	if err := json.Unmarshal(body, &ready); err != nil || ready.Type != "ready" || ready.Version != 1 || ready.Session == "" {
		t.Fatalf("invalid ready: %s %v", body, err)
	}
	// Ready is written before reservation.Activate and admission.HandshakeDone complete
	// on the server goroutine; wait for post-Ready activation to settle deterministically.
	waitGateStats(t, h, func(s connection.GateStats) bool {
		return s.Handshakes == 0 && s.HandshakeResults[connection.HandshakeReady] == 1
	})
	if stats := reg.Stats(); stats.ActiveConnections != 1 || stats.CommittedConnections != 1 {
		t.Fatalf("expected 1 committed active session, got %+v", stats)
	}

	// Replaying the same ticket over hello auth is rejected.
	replay, _, err := ws.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.CloseNow()
	if err := replay.Write(ctx, ws.MessageText, hello); err != nil {
		t.Fatal(err)
	}
	if _, _, err := replay.Read(ctx); ws.CloseStatus(err) != ws.StatusPolicyViolation {
		t.Fatalf("replay not rejected with policy violation: %v", err)
	}
}

func TestHandlerHelloAuthRejectsMalformedTimeoutAndCrossOrigin(t *testing.T) {
	srv, h, reg, m := newTestWSFixture(t, func(c *Config) {
		c.Connection.HandshakeTimeout = 150 * time.Millisecond
		c.OriginPatterns = []string{"allowed.example"}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"

	// 1. Cross-origin upgrade is rejected with 403 before accepting the WebSocket.
	_, resp, err := ws.Dial(ctx, wsURL, &ws.DialOptions{HTTPHeader: http.Header{"Origin": []string{"https://evil.example"}}})
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin hello dial got resp=%v err=%v", resp, err)
	}

	allowedOpts := &ws.DialOptions{HTTPHeader: http.Header{"Origin": []string{"https://allowed.example"}}}

	// 2. Malformed hello frame closes with PolicyViolation and registers no session.
	c, _, err := ws.Dial(ctx, wsURL, allowedOpts)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Write(ctx, ws.MessageText, []byte(`{"type":"ack","delivery_id":"d","event_id":"e"}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Read(ctx); ws.CloseStatus(err) != ws.StatusPolicyViolation {
		t.Fatalf("malformed hello status: %v", err)
	}
	c.CloseNow()

	// 3. Silent client times out within HandshakeTimeout and releases handshake slot.
	silent, _, err := ws.Dial(ctx, wsURL, allowedOpts)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.CloseNow()
	if _, _, err := silent.Read(ctx); err == nil {
		t.Fatal("silent hello client was not closed")
	}

	// 4. TCP-bound ticket presented over WebSocket hello is rejected.
	tcpTok, _, err := m.Mint("u1", domain.TransportTCP, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	wrongTr, _, err := ws.Dial(ctx, wsURL, allowedOpts)
	if err != nil {
		t.Fatal(err)
	}
	defer wrongTr.CloseNow()
	b, _ := json.Marshal(map[string]any{"type": "hello", "ticket": tcpTok})
	if err := wrongTr.Write(ctx, ws.MessageText, b); err != nil {
		t.Fatal(err)
	}
	if _, _, err := wrongTr.Read(ctx); ws.CloseStatus(err) != ws.StatusPolicyViolation {
		t.Fatalf("wrong transport ticket status: %v", err)
	}

	waitGateStats(t, h, func(s connection.GateStats) bool {
		return s.Active == 0 && s.Handshakes == 0
	})
	if reg.Stats().ActiveConnections != 0 {
		t.Fatalf("leaked state: reg=%+v gate=%+v", reg.Stats(), h.AdmissionStats())
	}
}

func TestHandlerHelloLimitExceedsEstablishedLimitAndTightensAfterAuth(t *testing.T) {
	srv, _, _, m := newTestWSFixture(t, func(c *Config) {
		c.MaxMessageBytes = 256
		c.MaxHandshakeMessageBytes = 4096
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"

	// Craft a valid ticket whose hello frame exceeds MaxMessageBytes (256) but fits MaxHandshakeMessageBytes.
	longID := strings.Repeat("u", 100)
	token, _, err := m.Mint(longID, domain.TransportWebSocket, domain.ClientKind(longID), longID, 0)
	if err != nil {
		t.Fatal(err)
	}
	hello, _ := json.Marshal(map[string]any{"type": "hello", "protocol_version": 1, "ticket": token})
	if len(hello) <= 256 {
		t.Fatalf("test setup: hello frame len=%d not > 256", len(hello))
	}

	c, _, err := ws.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if err := c.Write(ctx, ws.MessageText, hello); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Read(ctx); err != nil {
		t.Fatalf("valid large hello frame rejected: %v", err)
	}

	// Once established, sending > MaxMessageBytes (256) must be rejected with StatusMessageTooBig (1009).
	bigAck := `{"type":"ack","delivery_id":"d","event_id":"e","pad":"` + strings.Repeat("x", 300) + `"}`
	if err := c.Write(ctx, ws.MessageText, []byte(bigAck)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Read(ctx); ws.CloseStatus(err) != ws.StatusMessageTooBig {
		t.Fatalf("established read limit not tightened: %v", err)
	}
}

func TestHandlerPreAuthCloseBoundedForSilentPeer(t *testing.T) {
	srv, h, _, _ := newTestWSFixture(t, func(c *Config) {
		c.Connection.HandshakeTimeout = 300 * time.Millisecond
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"

	c, _, err := ws.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()

	// Wait part of HandshakeTimeout, send malformed JSON, and never read the
	// server's close frame. The server must release the handshake slot well
	// below the 5-second established close timeout.
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if err := c.Write(ctx, ws.MessageText, []byte("{")); err != nil {
		t.Fatal(err)
	}
	waitGateStats(t, h, func(s connection.GateStats) bool {
		return s.Active == 0 && s.Handshakes == 0
	})
	elapsed := time.Since(start)
	if elapsed >= time.Second {
		t.Fatalf("pre-auth close took too long for silent peer: %v", elapsed)
	}
}

func TestHandlerAuthStatsTracksOnlyAuthenticatedHandshakes(t *testing.T) {
	srv, h, _, m := newTestWSFixture(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"

	// Failed query and hello attempts must not increment AuthStats.
	_, _, _ = ws.Dial(ctx, wsURL+"?ticket=invalid", nil)
	bad, _, err := ws.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = bad.Write(ctx, ws.MessageText, []byte(`{"type":"hello","ticket":"invalid"}`))
	_, _, _ = bad.Read(ctx)
	bad.CloseNow()

	// Successful query auth.
	qTok, _, err := m.Mint("u1", domain.TransportWebSocket, "", "q1", 0)
	if err != nil {
		t.Fatal(err)
	}
	qConn, _, err := ws.Dial(ctx, wsURL+"?ticket="+qTok, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer qConn.CloseNow()
	if _, _, err := qConn.Read(ctx); err != nil {
		t.Fatal(err)
	}

	// Successful hello auth.
	hTok, _, err := m.Mint("u1", domain.TransportWebSocket, "", "h1", 0)
	if err != nil {
		t.Fatal(err)
	}
	hConn, _, err := ws.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hConn.CloseNow()
	hello, _ := json.Marshal(map[string]any{"type": "hello", "protocol_version": 1, "ticket": hTok})
	if err := hConn.Write(ctx, ws.MessageText, hello); err != nil {
		t.Fatal(err)
	}
	if _, _, err := hConn.Read(ctx); err != nil {
		t.Fatal(err)
	}

	stats := h.AuthStats()
	if stats.Query != 1 || stats.Hello != 1 {
		t.Fatalf("unexpected AuthStats: %+v", stats)
	}
}
