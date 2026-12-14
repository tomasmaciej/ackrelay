package websocket

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	wire "github.com/tomasmaciej/ackrelay/internal/infra/websocket"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"

	ws "github.com/coder/websocket"
)

type Config struct {
	Connection              connection.Config
	MaxMessageBytes         int64
	MaxOutboundMessageBytes int64
	OriginPatterns          []string
}

func DefaultConfig() Config {
	return Config{Connection: connection.DefaultConfig(), MaxMessageBytes: 4 << 10, MaxOutboundMessageBytes: 512 << 10}
}

type Handler struct {
	cfg     Config
	gate    *connection.Gate
	reg     *registry.Registry
	tracker *ack.Tracker
	tickets *ticket.Manager
}

func New(c Config, r *registry.Registry, t *ack.Tracker, m *ticket.Manager) (*Handler, error) {
	if r == nil || t == nil || m == nil || c.MaxMessageBytes <= 0 || c.MaxMessageBytes > 16<<20 {
		return nil, domain.ErrInvalidLimits
	}
	if c.MaxOutboundMessageBytes == 0 {
		c.MaxOutboundMessageBytes = 512 << 10
	}
	if c.MaxOutboundMessageBytes < 256 || c.MaxOutboundMessageBytes > 16<<20 {
		return nil, domain.ErrInvalidLimits
	}
	// The library uses path.Match; escape brackets in literal IPv6 hosts.
	patterns := make([]string, len(c.OriginPatterns))
	escape := strings.NewReplacer("[", `\[`, "]", `\]`)
	for i, origin := range c.OriginPatterns {
		if !security.ValidOrigin(origin) {
			return nil, domain.ErrInvalidLimits
		}
		patterns[i] = escape.Replace(origin)
	}
	c.OriginPatterns = patterns
	g, e := connection.NewGate(c.Connection)
	if e != nil {
		return nil, e
	}
	return &Handler{cfg: c, gate: g, reg: r, tracker: t, tickets: m}, nil
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	admission, e := h.gate.Admit()
	if e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	defer admission.Release()
	ctx := admission.Context()
	w.Header().Set("Cache-Control", "no-store")
	values := r.URL.Query()["ticket"]
	if len(values) != 1 {
		admission.HandshakeFailed(connection.HandshakeAuth)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	token := values[0]
	if e := h.tickets.Check(token, domain.TransportWebSocket); e != nil {
		admission.HandshakeFailed(connection.HandshakeAuth)
		http.Error(w, "unauthorized", 401)
		return
	}
	// The callbacks run synchronously in the library reader. Abort the socket,
	// not the WebSocket close handshake, to avoid re-entering the read lock.
	var p *wire.Wire
	var rejected atomic.Bool
	cfg := h.cfg.Connection
	cfg.Peer = connection.PeerForHTTP(r.Context())
	control := connection.NewFrameLimiter(h.cfg.Connection.MaxControlFramesPerSecond, h.cfg.Connection.ControlFrameBurst)
	allowControl := func() bool {
		if rejected.Load() {
			return false
		}
		local := control.Allow()
		if !local {
			h.cfg.Connection.Traffic.RejectLocal(connection.TrafficControl)
		}
		if local {
			return true
		}
		if rejected.CompareAndSwap(false, true) && p != nil {
			p.Abort()
		}
		return false
	}
	p, e = wire.Accept(w, r, &ws.AcceptOptions{OriginPatterns: h.cfg.OriginPatterns, OnPingReceived: func(context.Context, []byte) bool {
		return allowControl() && cfg.Traffic.AllowPeer(cfg.Peer, connection.TrafficControl, 1)
	}, OnPongReceived: func(context.Context, []byte) { allowControl() }}, h.cfg.MaxMessageBytes)
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeUpgrade)
		return
	}
	defer p.Close(domain.CloseTransportError)
	p.SetOutboundLimit(h.cfg.MaxOutboundMessageBytes)
	if ctx.Err() != nil {
		p.Close(domain.CloseShutdown)
		return
	}
	claims, e := h.tickets.Verify(token, domain.TransportWebSocket)
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeAuth)
		p.Close(domain.CloseProtocolError)
		return
	}
	s, reservation, e := connection.PrepareSession(claims, h.cfg.Connection.Session, h.reg)
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeRegistry)
		if errors.Is(e, domain.ErrShuttingDown) {
			p.Close(domain.CloseShutdown)
		} else {
			p.Close(domain.CloseTransportError)
		}
		return
	}
	defer s.Close(domain.CloseNormal)
	defer reservation.Cancel()
	if e := h.tickets.CheckNotRevoked(claims); e != nil {
		admission.HandshakeFailed(connection.HandshakeAuth)
		p.Close(domain.CloseAdministrative)
		return
	}
	if e := reservation.Prepare(); e != nil {
		admission.HandshakeFailed(connection.HandshakeRegistry)
		return
	}
	hc, cancel := context.WithTimeout(ctx, h.cfg.Connection.HandshakeTimeout)
	e = p.Ready(hc, s.Info().ID)
	cancel()
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeWriteReady)
		if ctx.Err() != nil {
			s.Close(domain.CloseShutdown)
		} else {
			s.Close(domain.CloseTransportError)
		}
		return
	}
	if ctx.Err() != nil {
		s.Close(domain.CloseShutdown)
		return
	}
	if e := reservation.Activate(); e != nil {
		admission.HandshakeFailed(connection.HandshakeRegistry)
		if reason := s.Reason(); reason != "" {
			p.Close(reason)
		}
		return
	}
	admission.HandshakeDone()
	connection.MarkHTTPSocketEstablished(r.Context())
	connection.Run(ctx, s, p, h.tracker, cfg)
}
func (h *Handler) Close()                         { h.gate.Close() }
func (h *Handler) Wait(ctx context.Context) error { return h.gate.Wait(ctx) }

func (h *Handler) StopAdmission() { h.gate.StopAdmission() }

func (h *Handler) AdmissionStats() connection.GateStats { return h.gate.Snapshot() }
