package websocket

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path"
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

func TestHandler_RejectsUnsupportedMethodsUnauthenticatedRequestsAndShutdown(t *testing.T) {
	a, e := ack.NewTracker(ack.DefaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	r, e := registry.New(registry.DefaultConfig(), a, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer r.CloseAll()
	m, e := ticket.NewManager(ticket.DefaultConfig(), ticket.KeySet{ActiveID: "primary", Keys: map[string][]byte{"primary": make([]byte, 32)}})
	if e != nil {
		t.Fatal(e)
	}
	c := DefaultConfig()
	if _, e = New(c, nil, a, m); e == nil {
		t.Fatal("nil registry accepted")
	}
	h, e := New(c, r, a, m)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	check := func(method string, want int) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "/ws", nil))
		if w.Code != want {
			t.Fatalf("%s got %d want %d", method, w.Code, want)
		}
	}
	check(http.MethodPost, 405)
	check(http.MethodGet, 401)
	h.Close()
	check(http.MethodGet, 503)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e = h.Wait(ctx); e != nil {
		t.Fatal(e)
	}
}

func TestHandlerInvalidUpgradeDoesNotConsumeTicket(t *testing.T) {
	a, err := ack.NewTracker(ack.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	reg, err := registry.New(registry.DefaultConfig(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.CloseAll()
	m, err := ticket.NewManager(ticket.DefaultConfig(), ticket.KeySet{ActiveID: "primary", Keys: map[string][]byte{"primary": make([]byte, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(DefaultConfig(), reg, a, m)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	token, _, err := m.Mint("u", domain.TransportWebSocket, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/ws?ticket="+token, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code == http.StatusSwitchingProtocols || w.Code == http.StatusUnauthorized {
		t.Fatalf("unexpected HTTP status %d", w.Code)
	}
	r = httptest.NewRequest(http.MethodGet, "http://example.test/ws?ticket="+token, nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	r.Header.Set("Origin", "https://other.example.test")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin upgrade got %d", w.Code)
	}
	if _, err = m.Verify(token, domain.TransportWebSocket); err != nil {
		t.Fatalf("failed upgrade consumed valid ticket: %v", err)
	}
}

func TestHandlerEscapesLiteralIPv6Origin(t *testing.T) {
	a, err := ack.NewTracker(ack.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	reg, err := registry.New(registry.DefaultConfig(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.CloseAll()
	m, err := ticket.NewManager(ticket.DefaultConfig(), ticket.KeySet{ActiveID: "primary", Keys: map[string][]byte{"primary": make([]byte, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.OriginPatterns = []string{"[::1]:443"}
	h, err := New(cfg, reg, a, m)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if matched, err := path.Match(h.cfg.OriginPatterns[0], "[::1]:443"); err != nil || !matched {
		t.Fatalf("literal IPv6 did not match: %v %v", matched, err)
	}
	if matched, _ := path.Match(h.cfg.OriginPatterns[0], "1:443"); matched {
		t.Fatal("IPv6 was interpreted as a wildcard")
	}
	if cfg.OriginPatterns[0] != "[::1]:443" {
		t.Fatal("constructor mutated caller configuration")
	}
}

func TestHandlerRejectsPingFlood(t *testing.T) {
	a, e := ack.NewTracker(ack.DefaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	reg, e := registry.New(registry.DefaultConfig(), a, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer reg.CloseAll()
	m, e := ticket.NewManager(ticket.DefaultConfig(), ticket.KeySet{ActiveID: "primary", Keys: map[string][]byte{"primary": make([]byte, 32)}})
	if e != nil {
		t.Fatal(e)
	}
	cfg := DefaultConfig()
	cfg.Connection.MaxControlFramesPerSecond = 1
	cfg.Connection.ControlFrameBurst = 1
	budget, e := connection.NewTrafficBudget(connection.DefaultTrafficConfig())
	if e != nil {
		t.Fatal(e)
	}
	cfg.Connection.Traffic = budget
	h, e := New(cfg, reg, a, m)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	srv := httptest.NewServer(h)
	defer srv.Close()
	token, _, e := m.Mint("u", domain.TransportWebSocket, "", "", 0)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, _, e := ws.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/ws?ticket="+token, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseNow()
	if _, _, e = c.Read(ctx); e != nil {
		t.Fatal(e)
	}
	c.CloseRead(ctx)
	if e = c.Ping(ctx); e != nil {
		t.Fatalf("first control frame: %v", e)
	}
	for i := 0; i < 32; i++ {
		if e = c.Ping(ctx); e != nil {
			break
		}
	}
	if e == nil || budget.Snapshot().LocalRejected[connection.TrafficControl] == 0 {
		t.Fatal("PING quota did not close the socket", e, budget.Snapshot())
	}
	if ctx.Err() != nil {
		t.Fatal("control quota did not interrupt I/O")
	}
}
