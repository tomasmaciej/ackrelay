package domain

import "time"

// Transport identifies the wire protocol used by a client session.
type Transport string

// Supported client transports.
const (
	TransportWebSocket Transport = "websocket"
	TransportTCP       Transport = "tcp"
)

// Informs whether the transport is supported.
func (t Transport) Valid() bool { return t == TransportWebSocket || t == TransportTCP }

// ClientKind is an optional application-defined label, independent of transport.
type ClientKind string

// SessionInfo describes the authenticated identity and metadata of a session.
type SessionInfo struct {
	ID          string
	UserID      string
	DeviceID    string
	Transport   Transport
	ClientKind  ClientKind
	ConnectedAt time.Time
}

// CloseReason identifies why a session was closed.
type CloseReason string

// Session closure reasons.
const (
	CloseNormal           CloseReason = "normal"
	CloseSlowConsumer     CloseReason = "slow_consumer"
	CloseReplaced         CloseReason = "replaced"
	CloseAdministrative   CloseReason = "administrative"
	CloseShutdown         CloseReason = "shutdown"
	CloseProtocolError    CloseReason = "protocol_error"
	CloseTransportError   CloseReason = "transport_error"
	CloseHeartbeatTimeout CloseReason = "heartbeat_timeout"
	CloseCapacity         CloseReason = "capacity"
)

// Session is the transport-independent contract for an active connection.
// Implementations must support concurrent use.
type Session interface {
	// Info returns the session identity and metadata.
	Info() SessionInfo
	// Enqueue attempts to accept a delivery without waiting for network I/O.
	// It must not mutate the supplied delivery. Freeze snapshots mutable data;
	// use PayloadBytes or Materialize to access a frozen delivery.
	Enqueue(Delivery) bool
	// Close logically closes the session without waiting for network I/O.
	Close(CloseReason)
	// Done is closed when the session is logically closed.
	Done() <-chan struct{}
	Reason() CloseReason
}
