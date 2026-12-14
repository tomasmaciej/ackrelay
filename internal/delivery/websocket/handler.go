package websocket

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	wire "github.com/tomasmaciej/ackrelay/internal/infra/websocket"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"

	ws "github.com/coder/websocket"
)

// preAuthCloseTimeout bounds the WebSocket close handshake on unauthenticated
// or pre-session rejections so silent peers cannot hold handshake/pending slots.
const preAuthCloseTimeout = 250 * time.Millisecond

type Config struct {
	Connection               connection.Config
	MaxMessageBytes          int64
	MaxOutboundMessageBytes  int64
	MaxHandshakeMessageBytes int64
	OriginPatterns           []string
	// DisableQueryTicket rejects ?ticket= query-string authentication and
	// requires clients to authenticate via the first-frame hello message.
	DisableQueryTicket bool
}

func DefaultConfig() Config {
	return Config{
		Connection:               connection.DefaultConfig(),
		MaxMessageBytes:          4 << 10,
		MaxOutboundMessageBytes:  512 << 10,
		MaxHandshakeMessageBytes: 8192 + 256,
	}
}

type Handler struct {
	cfg       Config
	gate      *connection.Gate
	reg       *registry.Registry
	tracker   *ack.Tracker
	tickets   *ticket.Manager
	authQuery atomic.Uint64
	authHello atomic.Uint64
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
	if c.MaxHandshakeMessageBytes == 0 {
		c.MaxHandshakeMessageBytes = max(c.MaxMessageBytes, 8192+256)
	}
	if c.MaxHandshakeMessageBytes < c.MaxMessageBytes || c.MaxHandshakeMessageBytes > 16<<20 {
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

func isWebSocketUpgrade(r *http.Request) bool {
	return headerHasToken(r.Header.Values("Connection"), "upgrade") &&
		headerHasToken(r.Header.Values("Upgrade"), "websocket")
}

func headerHasToken(values []string, token string) bool {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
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
	var queryToken string
	var useHelloAuth bool
	switch len(values) {
	case 0:
		if !isWebSocketUpgrade(r) {
			admission.HandshakeFailed(connection.HandshakeAuth)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		useHelloAuth = true
	case 1:
		if h.cfg.DisableQueryTicket {
			admission.HandshakeFailed(connection.HandshakeAuth)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		queryToken = values[0]
		if e := h.tickets.Check(queryToken, domain.TransportWebSocket); e != nil {
			admission.HandshakeFailed(connection.HandshakeAuth)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	default:
		admission.HandshakeFailed(connection.HandshakeAuth)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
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
	readLimit := h.cfg.MaxMessageBytes
	if useHelloAuth {
		readLimit = h.cfg.MaxHandshakeMessageBytes
	}
	p, e = wire.Accept(w, r, &ws.AcceptOptions{OriginPatterns: h.cfg.OriginPatterns, OnPingReceived: func(context.Context, []byte) bool {
		return allowControl() && cfg.Traffic.AllowPeer(cfg.Peer, connection.TrafficControl, 1)
	}, OnPongReceived: func(context.Context, []byte) { allowControl() }}, readLimit)
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeUpgrade)
		return
	}
	deadline := time.Now().Add(h.cfg.Connection.HandshakeTimeout)
	closePreAuth := func(reason domain.CloseReason) {
		closeDeadline := deadline
		if capped := time.Now().Add(preAuthCloseTimeout); capped.Before(closeDeadline) {
			closeDeadline = capped
		}
		p.CloseWithDeadline(reason, closeDeadline)
	}
	established := false
	defer func() {
		if established {
			p.Close(domain.CloseTransportError)
		} else {
			closePreAuth(domain.CloseTransportError)
		}
	}()
	p.SetOutboundLimit(h.cfg.MaxOutboundMessageBytes)
	if ctx.Err() != nil {
		closePreAuth(domain.CloseShutdown)
		return
	}
	token := queryToken
	if useHelloAuth {
		hc, cancel := context.WithDeadline(ctx, deadline)
		token, e = p.ReadHello(hc)
		cancel()
		if e != nil {
			if ctx.Err() != nil {
				closePreAuth(domain.CloseShutdown)
			} else if errors.Is(e, domain.ErrProtocolViolation) || errors.Is(e, domain.ErrFrameTooLarge) {
				admission.HandshakeFailed(connection.HandshakeProtocol)
				closePreAuth(domain.CloseProtocolError)
			} else {
				admission.HandshakeFailed(connection.HandshakeProtocol)
				closePreAuth(domain.CloseTransportError)
			}
			return
		}
		if e := p.SetReadLimit(h.cfg.MaxMessageBytes); e != nil {
			admission.HandshakeFailed(connection.HandshakeProtocol)
			closePreAuth(domain.CloseTransportError)
			return
		}
	}
	claims, e := h.tickets.Verify(token, domain.TransportWebSocket)
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeAuth)
		closePreAuth(domain.CloseProtocolError)
		return
	}
	s, reservation, e := connection.PrepareSession(claims, h.cfg.Connection.Session, h.reg)
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeRegistry)
		if errors.Is(e, domain.ErrShuttingDown) {
			closePreAuth(domain.CloseShutdown)
		} else {
			closePreAuth(domain.CloseTransportError)
		}
		return
	}
	defer s.Close(domain.CloseNormal)
	defer reservation.Cancel()
	if e := h.tickets.CheckNotRevoked(claims); e != nil {
		admission.HandshakeFailed(connection.HandshakeAuth)
		closePreAuth(domain.CloseAdministrative)
		return
	}
	if useHelloAuth {
		h.authHello.Add(1)
	} else {
		h.authQuery.Add(1)
	}
	if e := reservation.Prepare(); e != nil {
		admission.HandshakeFailed(connection.HandshakeRegistry)
		if reason := s.Reason(); reason != "" {
			closePreAuth(reason)
		} else if errors.Is(e, domain.ErrShuttingDown) {
			closePreAuth(domain.CloseShutdown)
		} else {
			closePreAuth(domain.CloseTransportError)
		}
		return
	}
	hc, cancel := context.WithDeadline(ctx, deadline)
	e = p.Ready(hc, s.Info().ID)
	cancel()
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeWriteReady)
		if ctx.Err() != nil {
			s.Close(domain.CloseShutdown)
			closePreAuth(domain.CloseShutdown)
		} else {
			s.Close(domain.CloseTransportError)
			closePreAuth(domain.CloseTransportError)
		}
		return
	}
	if ctx.Err() != nil {
		s.Close(domain.CloseShutdown)
		closePreAuth(domain.CloseShutdown)
		return
	}
	if e := reservation.Activate(); e != nil {
		admission.HandshakeFailed(connection.HandshakeRegistry)
		if reason := s.Reason(); reason != "" {
			closePreAuth(reason)
		} else if errors.Is(e, domain.ErrShuttingDown) {
			closePreAuth(domain.CloseShutdown)
		} else {
			closePreAuth(domain.CloseTransportError)
		}
		return
	}
	established = true
	admission.HandshakeDone()
	connection.MarkHTTPSocketEstablished(r.Context())
	connection.Run(ctx, s, p, h.tracker, cfg)
}
func (h *Handler) Close()                         { h.gate.Close() }
func (h *Handler) Wait(ctx context.Context) error { return h.gate.Wait(ctx) }

func (h *Handler) StopAdmission() { h.gate.StopAdmission() }

func (h *Handler) AdmissionStats() connection.GateStats { return h.gate.Snapshot() }

func (h *Handler) AuthStats() connection.WSAuthStats {
	return connection.WSAuthStats{Query: h.authQuery.Load(), Hello: h.authHello.Load()}
}
