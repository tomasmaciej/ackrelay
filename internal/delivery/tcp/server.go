package tcp

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"

	"github.com/tomasmaciej/ackrelay/internal/ack"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	"github.com/tomasmaciej/ackrelay/internal/registry"
	"github.com/tomasmaciej/ackrelay/internal/security/ticket"
)

type Server struct {
	cfg      Config
	gate     *connection.Gate
	reg      *registry.Registry
	tracker  *ack.Tracker
	tickets  *ticket.Manager
	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

func New(c Config, r *registry.Registry, t *ack.Tracker, m *ticket.Manager) (*Server, error) {
	if r == nil || t == nil || m == nil || c.MaxFrameBytes < 1024 || c.MaxFrameBytes > 16<<20 || (!c.Insecure && c.TLS == nil) || (c.Insecure && c.TLS != nil) {
		return nil, domain.ErrInvalidLimits
	}
	if c.MaxInboundFrameBytes == 0 {
		c.MaxInboundFrameBytes = min(c.MaxFrameBytes, 4096)
	}
	if c.MaxHandshakeFrameBytes == 0 {
		c.MaxHandshakeFrameBytes = min(c.MaxFrameBytes, 16384)
	}
	if c.MaxInboundFrameBytes < 128 || c.MaxInboundFrameBytes > c.MaxFrameBytes || c.MaxHandshakeFrameBytes < 256 || c.MaxHandshakeFrameBytes > c.MaxFrameBytes {
		return nil, domain.ErrInvalidLimits
	}
	if c.TLS != nil {
		if c.TLS.MinVersion > tls.VersionTLS13 || (c.TLS.MaxVersion != 0 && c.TLS.MaxVersion < tls.VersionTLS13) {
			return nil, domain.ErrInvalidLimits
		}
		c.TLS = c.TLS.Clone()
		c.TLS.MinVersion = tls.VersionTLS13
	}
	g, e := connection.NewGate(c.Connection)
	if e != nil {
		return nil, e
	}
	return &Server{cfg: c, gate: g, reg: r, tracker: t, tickets: m}, nil
}
func (s *Server) Serve(l net.Listener) error {
	s.mu.Lock()
	if s.closed || s.listener != nil {
		s.mu.Unlock()
		l.Close()
		return domain.ErrShuttingDown
	}
	s.listener = l
	s.mu.Unlock()
	defer l.Close()
	for {
		c, e := l.Accept()
		if e != nil {
			if errors.Is(e, net.ErrClosed) {
				return nil
			}
			return e
		}
		admission, e := s.gate.Admit()
		if e != nil {
			c.Close()
			continue
		}
		go func() { defer admission.Release(); s.handle(admission.Context(), c, admission) }()
	}
}
func (s *Server) Close() {
	s.gate.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.listener != nil {
		s.listener.Close()
	}
}
func (s *Server) Wait(ctx context.Context) error { return s.gate.Wait(ctx) }

func (s *Server) StopAdmission() { s.gate.StopAdmission() }

func (s *Server) AdmissionStats() connection.GateStats { return s.gate.Snapshot() }
