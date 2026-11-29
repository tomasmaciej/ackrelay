package tcp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"

	pb "github.com/tomasmaciej/ackrelay/api/gen/notification/v1"
	"github.com/tomasmaciej/ackrelay/internal/delivery/connection"
	"github.com/tomasmaciej/ackrelay/internal/domain"
	frame "github.com/tomasmaciej/ackrelay/pkg/protocol/tcp"
)

type wire struct {
	raw          net.Conn
	c            net.Conn
	max          uint32
	lock         chan struct{}
	pong         chan uint64
	pongMu       sync.Mutex
	pingActive   bool
	expectedPong uint64
	inbound      uint32
	control      *connection.FrameLimiter
	traffic      *connection.TrafficBudget
	peer         *connection.TrafficPeer
}

func (w *wire) Close(_ domain.CloseReason) { w.raw.Close() }
func (w *wire) send(ctx context.Context, m *pb.ServerFrame) error {
	select {
	case w.lock <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-w.lock }()
	if e := ctx.Err(); e != nil {
		return e
	}
	d, _ := ctx.Deadline()
	if e := w.c.SetWriteDeadline(d); e != nil {
		return e
	}
	return frame.WriteMessage(w.c, m, w.max)
}
func (w *wire) Write(ctx context.Context, d domain.Delivery) error {
	event := &pb.Event{EventId: d.Event.ID, EventType: d.Event.Type, PayloadJson: d.PayloadBytes()}
	delivery := &pb.Delivery{DeliveryId: d.ID, AckRequired: d.AckRequired, Event: event}
	return w.send(ctx, &pb.ServerFrame{Body: &pb.ServerFrame_Delivery{Delivery: delivery}})
}

// Read is interrupted by Close; Run closes the socket before cancelling its I/O context.
func (w *wire) Read(ctx context.Context) (domain.Acknowledgement, error) {
	for {
		if err := ctx.Err(); err != nil {
			return domain.Acknowledgement{}, err
		}
		var m pb.ClientFrame
		limit := w.inbound
		if limit == 0 {
			limit = w.max
		}
		if err := frame.ReadMessage(w.c, &m, limit); err != nil {
			// Preserve the public error while translating to the lifecycle's domain categories.
			switch {
			case errors.Is(err, frame.ErrFrameTooLarge):
				err = fmt.Errorf("%w: %w", domain.ErrFrameTooLarge, err)
			case errors.Is(err, frame.ErrProtocolViolation):
				err = fmt.Errorf("%w: %w", domain.ErrProtocolViolation, err)
			}
			return domain.Acknowledgement{}, err
		}

		if a := m.GetAck(); a != nil && a.DeliveryId != "" && a.EventId != "" {
			return domain.Acknowledgement{DeliveryID: a.DeliveryId, EventID: a.EventId}, nil
		}
		if p := m.GetPong(); p != nil {
			if w.control != nil && !w.control.Allow() {
				w.traffic.RejectLocal(connection.TrafficControl)
				return domain.Acknowledgement{}, domain.ErrProtocolViolation
			}
			w.pongMu.Lock()
			matched := w.pingActive && p.Nonce == w.expectedPong
			if matched {
				w.pingActive = false
				select {
				case w.pong <- p.Nonce:
				default:
				}
			}
			w.pongMu.Unlock()
			if !matched {
				w.traffic.AllowPeer(w.peer, connection.TrafficControl, 1)
			}
			continue
		}
		return domain.Acknowledgement{}, domain.ErrProtocolViolation
	}
}
func (w *wire) Ping(ctx context.Context) error {
	var b [8]byte
	if _, e := rand.Read(b[:]); e != nil {
		return e
	}
	n := binary.BigEndian.Uint64(b[:])
	w.pongMu.Lock()
	select {
	case <-w.pong:
	default:
	}
	w.expectedPong = n
	w.pingActive = true
	w.pongMu.Unlock()
	defer func() { w.pongMu.Lock(); w.pingActive = false; w.pongMu.Unlock() }()
	if e := w.send(ctx, &pb.ServerFrame{Body: &pb.ServerFrame_Ping{Ping: &pb.Ping{Nonce: n}}}); e != nil {
		return fmt.Errorf("%w: %w", connection.ErrHeartbeatWrite, e)
	}
	for {
		select {
		case p := <-w.pong:
			if p == n {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
