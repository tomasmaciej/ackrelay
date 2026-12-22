package tcpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

const maxQueuedPongs = 16

type writeReq struct {
	ctx   context.Context
	frame *pb.ClientFrame
	done  chan error
}

// Session manages a single authenticated native TCP connection.
// All socket writes (Ack and Pong) are serialized on an internal writer
// goroutine; incoming Ping frames are answered automatically while Deliveries
// are surfaced through Deliveries().
type Session struct {
	conn             net.Conn
	sessionID        string
	maxFrameBytes    uint32
	writeTimeout     time.Duration
	readTimeout      time.Duration
	maxPendingWrites int

	deliveries chan *pb.Delivery

	wqMu     sync.Mutex
	pongs    []uint64
	acks     []writeReq
	closing  bool
	stopped  bool
	wqNotify chan struct{}

	errMu          sync.Mutex
	termErr        error
	closedByCaller bool

	stopOnce  sync.Once
	stop      chan struct{}
	writeDone chan struct{}
	readDone  chan struct{}
	done      chan struct{}
}

// Dial connects to addr, negotiates verified TLS 1.3 (unless WithInsecure is
// specified), performs the ClientHello -> Ready handshake with ticket, and
// starts the session's background read and serialized write loops.
func Dial(ctx context.Context, addr, ticket string, opts ...Option) (*Session, error) {
	cfg, err := applyOptions(opts)
	if err != nil {
		return nil, err
	}
	return dialWithOptions(ctx, addr, ticket, cfg)
}

func dialWithOptions(ctx context.Context, addr, ticket string, cfg options) (*Session, error) {
	if ctx == nil {
		return nil, errors.New("tcpclient: context required")
	}
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("tcpclient: address required")
	}
	if ticket == "" {
		return nil, errors.New("tcpclient: ticket required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	dialFn := cfg.dialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: cfg.dialTimeout}
		dialFn = d.DialContext
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, cfg.dialTimeout)
	rawConn, err := dialFn(dialCtx, "tcp", addr)
	cancelDial()
	if err != nil {
		return nil, err
	}

	conn := rawConn
	handshakeDeadline := time.Now().Add(cfg.handshakeTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(handshakeDeadline) {
		handshakeDeadline = dl
	}
	hsCtx, cancelHS := context.WithDeadline(ctx, handshakeDeadline)
	defer cancelHS()

	if !cfg.insecure {
		var tc *tls.Config
		if cfg.tlsConfig != nil {
			tc = cfg.tlsConfig.Clone()
		} else {
			tc = &tls.Config{}
		}
		tc.MinVersion = tls.VersionTLS13
		if tc.ServerName == "" {
			if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
				tc.ServerName = host
			}
		}
		tlsConn := tls.Client(rawConn, tc)
		if err := tlsConn.HandshakeContext(hsCtx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("tcpclient: TLS handshake: %w", err)
		}
		conn = tlsConn
	}

	stopAbort := context.AfterFunc(hsCtx, func() { _ = conn.Close() })
	defer stopAbort()

	if err := conn.SetDeadline(handshakeDeadline); err != nil {
		_ = conn.Close()
		return nil, err
	}
	hello := &pb.ClientHello{
		ProtocolVersion: frame.ProtocolVersion,
		Ticket:          ticket,
	}
	if err := frame.WriteMessage(conn, hello, cfg.maxFrameBytes); err != nil {
		_ = conn.Close()
		if hsCtx.Err() != nil {
			return nil, hsCtx.Err()
		}
		return nil, fmt.Errorf("tcpclient: send ClientHello: %w", err)
	}

	var readyFrame pb.ServerFrame
	if err := frame.ReadMessage(conn, &readyFrame, cfg.maxFrameBytes); err != nil {
		_ = conn.Close()
		if hsCtx.Err() != nil {
			return nil, hsCtx.Err()
		}
		return nil, fmt.Errorf("tcpclient: read Ready: %w", err)
	}
	ready := readyFrame.GetReady()
	if ready == nil || ready.GetProtocolVersion() != frame.ProtocolVersion || ready.GetSessionId() == "" {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: invalid Ready frame", frame.ErrProtocolViolation)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !stopAbort() || hsCtx.Err() != nil {
		_ = conn.Close()
		return nil, hsCtx.Err()
	}

	s := &Session{
		conn:             conn,
		sessionID:        ready.GetSessionId(),
		maxFrameBytes:    cfg.maxFrameBytes,
		writeTimeout:     cfg.writeTimeout,
		readTimeout:      cfg.readTimeout,
		maxPendingWrites: cfg.maxPendingWrites,
		deliveries:       make(chan *pb.Delivery, cfg.deliveryBuffer),
		wqNotify:         make(chan struct{}, 1),
		stop:             make(chan struct{}),
		writeDone:        make(chan struct{}),
		readDone:         make(chan struct{}),
		done:             make(chan struct{}),
	}
	go s.writeLoop()
	go s.readLoop()
	return s, nil
}

// SessionID returns the server-assigned session identifier from Ready.
func (s *Session) SessionID() string {
	if s == nil {
		return ""
	}
	return s.sessionID
}

// Deliveries returns the bounded channel of incoming server deliveries.
// The channel is closed when the session terminates.
func (s *Session) Deliveries() <-chan *pb.Delivery {
	if s == nil {
		return nil
	}
	return s.deliveries
}

// Done is closed after both internal read and write loops have exited.
func (s *Session) Done() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.done
}

// Err returns the terminal transport or protocol error that ended the session,
// or nil if the session is still open or was closed cleanly via Close.
func (s *Session) Err() error {
	if s == nil {
		return ErrClosed
	}
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.termErr
}

// Ack sends an application-level acknowledgement for deliveryID and eventID.
// It is safe for concurrent use alongside other Ack calls, automatic Pongs,
// and Close, and returns once the frame has been written to the socket.
func (s *Session) Ack(ctx context.Context, deliveryID, eventID string) error {
	if s == nil {
		return ErrClosed
	}
	if deliveryID == "" || eventID == "" {
		return ErrInvalidAck
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	req := writeReq{
		ctx: ctx,
		frame: &pb.ClientFrame{
			Body: &pb.ClientFrame_Ack{
				Ack: &pb.Ack{
					DeliveryId: deliveryID,
					EventId:    eventID,
				},
			},
		},
		done: make(chan error, 1),
	}

	s.wqMu.Lock()
	if s.stopped || s.closing {
		s.wqMu.Unlock()
		return ErrClosed
	}
	if len(s.acks) >= s.maxPendingWrites {
		s.wqMu.Unlock()
		return ErrWriteQueueFull
	}
	s.acks = append(s.acks, req)
	s.signalWriteLocked()
	s.wqMu.Unlock()

	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// AckDelivery acknowledges delivery when delivery.GetAckRequired() is true.
// For best-effort deliveries (AckRequired == false), it returns nil without writing.
func (s *Session) AckDelivery(ctx context.Context, delivery *pb.Delivery) error {
	if delivery == nil {
		return ErrInvalidAck
	}
	if !delivery.GetAckRequired() {
		return nil
	}
	return s.Ack(ctx, delivery.GetDeliveryId(), delivery.GetEvent().GetEventId())
}

// Close rejects new Ack calls, flushes any already-queued outbound frames
// within ctx, closes the underlying connection (sending TLS close_notify or
// TCP FIN), and waits for internal goroutines to exit. Close is idempotent.
func (s *Session) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.wqMu.Lock()
	s.closing = true
	s.signalWriteLocked()
	s.wqMu.Unlock()

	var waitErr error
	select {
	case <-s.writeDone:
	case <-ctx.Done():
		waitErr = ctx.Err()
		s.abort(waitErr)
	}

	if waitErr == nil {
		s.errMu.Lock()
		if s.termErr == nil {
			s.closedByCaller = true
		}
		s.errMu.Unlock()
		s.shutdownTransport()
	}

	select {
	case <-s.done:
		return waitErr
	case <-ctx.Done():
		s.shutdownTransport()
		return ctx.Err()
	}
}

func (s *Session) signalWriteLocked() {
	select {
	case s.wqNotify <- struct{}{}:
	default:
	}
}

func (s *Session) enqueuePong(nonce uint64) {
	s.wqMu.Lock()
	defer s.wqMu.Unlock()
	if s.stopped || s.closing {
		return
	}
	if len(s.pongs) >= maxQueuedPongs {
		copy(s.pongs, s.pongs[1:])
		s.pongs[len(s.pongs)-1] = nonce
	} else {
		s.pongs = append(s.pongs, nonce)
	}
	s.signalWriteLocked()
}

func (s *Session) fail(err error) {
	if err != nil {
		s.errMu.Lock()
		if s.termErr == nil && !s.closedByCaller {
			s.termErr = err
		}
		s.errMu.Unlock()
	}
	s.shutdownTransport()
}

func (s *Session) abort(err error) {
	s.fail(err)
}

func (s *Session) shutdownTransport() {
	s.wqMu.Lock()
	s.stopped = true
	s.signalWriteLocked()
	s.wqMu.Unlock()
	s.stopOnce.Do(func() {
		close(s.stop)
		_ = s.conn.Close()
	})
}

func (s *Session) readLoop() {
	defer func() {
		close(s.deliveries)
		close(s.readDone)
		<-s.writeDone
		close(s.done)
	}()

	for {
		if s.readTimeout > 0 {
			if err := s.conn.SetReadDeadline(time.Now().Add(s.readTimeout)); err != nil {
				s.fail(err)
				return
			}
		}
		var msg pb.ServerFrame
		if err := frame.ReadMessage(s.conn, &msg, s.maxFrameBytes); err != nil {
			s.fail(err)
			return
		}
		switch v := msg.Body.(type) {
		case *pb.ServerFrame_Ping:
			if v.Ping == nil {
				s.fail(fmt.Errorf("%w: empty Ping frame", frame.ErrProtocolViolation))
				return
			}
			s.enqueuePong(v.Ping.GetNonce())
		case *pb.ServerFrame_Delivery:
			d := v.Delivery
			if d == nil || d.GetDeliveryId() == "" || d.GetEvent() == nil || d.GetEvent().GetEventId() == "" || d.GetEvent().GetEventType() == "" {
				s.fail(fmt.Errorf("%w: invalid Delivery frame", frame.ErrProtocolViolation))
				return
			}
			select {
			case s.deliveries <- d:
			case <-s.stop:
				return
			}
		default:
			s.fail(fmt.Errorf("%w: unexpected server frame", frame.ErrProtocolViolation))
			return
		}
	}
}

func (s *Session) writeLoop() {
	defer close(s.writeDone)

	failRemaining := func(reqs []writeReq) {
		for _, r := range reqs {
			r.done <- ErrClosed
		}
	}

	for {
		s.wqMu.Lock()
		if s.stopped {
			rem := s.acks
			s.acks = nil
			s.pongs = nil
			s.wqMu.Unlock()
			failRemaining(rem)
			return
		}
		if len(s.pongs) > 0 {
			nonce := s.pongs[0]
			s.pongs = s.pongs[1:]
			if len(s.pongs) == 0 {
				s.pongs = nil
			}
			s.wqMu.Unlock()
			pongFrame := &pb.ClientFrame{Body: &pb.ClientFrame_Pong{Pong: &pb.Pong{Nonce: nonce}}}
			if err := s.writeFrame(pongFrame); err != nil {
				s.fail(err)
			}
			continue
		}
		if len(s.acks) > 0 {
			req := s.acks[0]
			s.acks[0] = writeReq{}
			s.acks = s.acks[1:]
			if len(s.acks) == 0 {
				s.acks = nil
			}
			s.wqMu.Unlock()
			if err := req.ctx.Err(); err != nil {
				req.done <- err
				continue
			}
			if err := s.writeFrame(req.frame); err != nil {
				req.done <- err
				s.fail(err)
				continue
			}
			req.done <- nil
			continue
		}
		if s.closing {
			s.wqMu.Unlock()
			return
		}
		s.wqMu.Unlock()

		select {
		case <-s.wqNotify:
		case <-s.stop:
		}
	}
}

func (s *Session) writeFrame(msg *pb.ClientFrame) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.writeTimeout)); err != nil {
		return err
	}
	return frame.WriteMessage(s.conn, msg, s.maxFrameBytes)
}
