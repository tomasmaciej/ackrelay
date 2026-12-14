package tcp

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

func (s *Server) handle(ctx context.Context, c net.Conn, admission *connection.Admission) {
	defer c.Close()
	raw := c
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline := time.Now().Add(s.cfg.Connection.HandshakeTimeout)
	if c.SetDeadline(deadline) != nil {
		return
	}
	if s.cfg.TLS != nil {
		tc := tls.Server(c, s.cfg.TLS)
		if tc.HandshakeContext(ctx) != nil {
			admission.HandshakeFailed(connection.HandshakeTLS)
			return
		}
		c = tc
	}
	var h pb.ClientHello
	if frame.ReadMessage(c, &h, s.cfg.MaxHandshakeFrameBytes) != nil || h.ProtocolVersion != frame.ProtocolVersion {
		admission.HandshakeFailed(connection.HandshakeProtocol)
		return
	}
	claims, e := s.tickets.Verify(h.Ticket, domain.TransportTCP)
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeAuth)
		return
	}
	sess, reservation, e := connection.PrepareSession(claims, s.cfg.Connection.Session, s.reg)
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeRegistry)
		return
	}
	defer sess.Close(domain.CloseNormal)
	defer reservation.Cancel()
	if e := s.tickets.CheckNotRevoked(claims); e != nil {
		admission.HandshakeFailed(connection.HandshakeAuth)
		return
	}
	if e := reservation.Prepare(); e != nil {
		admission.HandshakeFailed(connection.HandshakeRegistry)
		return
	}
	cfg := s.cfg.Connection
	cfg.Peer = connection.PeerForSocket(raw)
	w := &wire{peer: cfg.Peer, raw: raw, c: c, max: s.cfg.MaxFrameBytes, lock: make(chan struct{}, 1), pong: make(chan uint64, 1), inbound: s.cfg.MaxInboundFrameBytes, control: connection.NewFrameLimiter(s.cfg.Connection.MaxControlFramesPerSecond, s.cfg.Connection.ControlFrameBurst), traffic: s.cfg.Connection.Traffic}
	hc, cancel := context.WithDeadline(ctx, deadline)
	e = w.send(hc, &pb.ServerFrame{Body: &pb.ServerFrame_Ready{Ready: &pb.Ready{ProtocolVersion: frame.ProtocolVersion, SessionId: sess.Info().ID}}})
	cancel()
	if e != nil {
		admission.HandshakeFailed(connection.HandshakeWriteReady)
		if ctx.Err() != nil {
			sess.Close(domain.CloseShutdown)
		} else {
			sess.Close(domain.CloseTransportError)
		}
		return
	}
	if c.SetDeadline(time.Time{}) != nil {
		sess.Close(domain.CloseTransportError)
		return
	}
	if !stop() || ctx.Err() != nil {
		sess.Close(domain.CloseShutdown)
		return
	}
	if e := reservation.Activate(); e != nil {
		admission.HandshakeFailed(connection.HandshakeRegistry)
		return
	}
	admission.HandshakeDone()
	connection.MarkEstablished(raw)
	connection.Run(ctx, sess, w, s.tracker, cfg)
}
