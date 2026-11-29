package websocket

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tomasmaciej/ackrelay/internal/domain"

	ws "github.com/coder/websocket"
)

const closeHandshakeTimeout = 5 * time.Second

// Wire adapts a WebSocket connection to the gateway's connection contract.
// Read must not be called concurrently. Ping requires an active reader.
// Cancelling Read or Write may close the connection; acknowledgement
// timeouts must be managed outside Wire. Construct server wires using Accept.
type Wire struct {
	conn             *ws.Conn
	raw              net.Conn
	maxMessageBytes  int64
	maxOutboundBytes int64
	closeOnce        sync.Once
	aborted          atomic.Bool
}

// NewWire sets the inbound message limit before the connection is used.
func NewWire(conn *ws.Conn, maxMessageBytes int64) (*Wire, error) {
	if conn == nil {
		return nil, errors.New("websocket: nil connection")
	}
	if err := validateReadLimit(maxMessageBytes); err != nil {
		return nil, err
	}
	conn.SetReadLimit(maxMessageBytes)
	return &Wire{conn: conn, maxMessageBytes: maxMessageBytes, maxOutboundBytes: 512 << 10}, nil
}

func validateReadLimit(maxMessageBytes int64) error {
	if maxMessageBytes <= 0 || maxMessageBytes == math.MaxInt64 {
		return domain.ErrInvalidLimits
	}
	return nil
}

// Ready announces the session before deliveries are sent.
func (w *Wire) Ready(ctx context.Context, sessionID string) error {
	data, err := encodeReady(sessionID)
	if err != nil {
		return err
	}
	return w.conn.Write(ctx, ws.MessageText, data)
}

// SetOutboundLimit is called before the connection workers start.
func (w *Wire) SetOutboundLimit(n int64) { w.maxOutboundBytes = n }

func (w *Wire) Write(ctx context.Context, d domain.Delivery) error {
	data, err := encodeDelivery(d)
	if err != nil {
		return fmt.Errorf("encode delivery %q: %w", d.ID, err)
	}
	if int64(len(data)) > w.maxOutboundBytes {
		return domain.ErrFrameTooLarge
	}
	return w.conn.Write(ctx, ws.MessageText, data)
}

// Read distinguishes application protocol violations from WebSocket I/O errors.
func (w *Wire) Read(ctx context.Context) (domain.Acknowledgement, error) {
	typ, data, err := w.conn.Read(ctx)
	if w.aborted.Load() {
		return domain.Acknowledgement{}, domain.ErrProtocolViolation
	}
	if int64(len(data)) > w.maxMessageBytes {
		if err != nil {
			return domain.Acknowledgement{}, fmt.Errorf("%w: %w", domain.ErrFrameTooLarge, err)
		}
		return domain.Acknowledgement{}, domain.ErrFrameTooLarge
	}
	if err != nil {
		switch ws.CloseStatus(err) {
		case ws.StatusNormalClosure, ws.StatusGoingAway, ws.StatusNoStatusRcvd:
			return domain.Acknowledgement{}, io.EOF
		case ws.StatusMessageTooBig:
			return domain.Acknowledgement{}, fmt.Errorf("%w: %w", domain.ErrFrameTooLarge, err)
		case ws.StatusProtocolError, ws.StatusUnsupportedData, ws.StatusInvalidFramePayloadData, ws.StatusPolicyViolation:
			return domain.Acknowledgement{}, fmt.Errorf("%w: %w", domain.ErrProtocolViolation, err)
		}
		// An EOF without a WebSocket close frame is an abnormal disconnect.
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return domain.Acknowledgement{}, fmt.Errorf("%w: %v", net.ErrClosed, err)
		}
		return domain.Acknowledgement{}, err
	}
	if typ != ws.MessageText {
		return domain.Acknowledgement{}, fmt.Errorf("%w: expected text message, got %v", domain.ErrProtocolViolation, typ)
	}
	return decodeAck(data)
}

func (w *Wire) Ping(ctx context.Context) error { return w.conn.Ping(ctx) }

// Close performs a closing handshake when the connection is still usable.
// Server wires created by Accept also bound network I/O during the handshake.
func (w *Wire) Close(reason domain.CloseReason) {
	w.closeOnce.Do(func() {
		// The library may drain data outside its own read context during Close.
		if w.raw != nil {
			if err := w.raw.SetDeadline(time.Now().Add(closeHandshakeTimeout)); err != nil {
				_ = w.raw.Close()
				_ = w.conn.CloseNow()
				return
			}
		}
		switch reason {
		case domain.CloseNormal:
			_ = w.conn.Close(ws.StatusNormalClosure, string(reason))
		case domain.CloseShutdown:
			_ = w.conn.Close(ws.StatusGoingAway, string(reason))
		case domain.CloseCapacity:
			_ = w.conn.Close(ws.StatusTryAgainLater, string(reason))
		case domain.CloseAdministrative, domain.CloseReplaced, domain.CloseSlowConsumer, domain.CloseProtocolError:
			_ = w.conn.Close(ws.StatusPolicyViolation, string(reason))
		default:
			_ = w.conn.CloseNow()
		}
	})
}

// Abort interrupts the raw socket without entering WebSocket's read/write locks.
// Only use from server-side callbacks after Accept has returned.
func (w *Wire) Abort() {
	w.aborted.Store(true)
	if w.raw != nil {
		_ = w.raw.SetDeadline(time.Now())
		_ = w.raw.Close()
	}
}
